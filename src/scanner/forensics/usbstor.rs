use crate::report::{FindingCategory, ScanFinding, ScanReport, VerdictLevel};
use crate::scanner::forensics::{format_filetime, was_executed_in_current_session};
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::FreeLibrary;
use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetDriveTypeW};
use windows_sys::Win32::System::Diagnostics::Debug::{SetThreadErrorMode, SEM_FAILCRITICALERRORS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, KEY_READ, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
};

const ERROR_MORE_DATA: u32 = 234;
const ERROR_NO_MORE_ITEMS: u32 = 259;

struct HKeyGuard(HKEY);

impl Drop for HKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

struct ThreadErrorModeGuard {
    old_mode: u32,
    active: bool,
}

impl ThreadErrorModeGuard {
    fn suppress_critical_errors() -> Self {
        let mut old_mode = 0u32;
        let ok = unsafe { SetThreadErrorMode(SEM_FAILCRITICALERRORS, &mut old_mode) != 0 };
        Self {
            old_mode,
            active: ok,
        }
    }
}

impl Drop for ThreadErrorModeGuard {
    fn drop(&mut self) {
        if self.active {
            unsafe {
                SetThreadErrorMode(self.old_mode, std::ptr::null_mut());
            }
        }
    }
}

pub fn scan_usbstor(report: &mut ScanReport) {
    scan_usbstor_registry(report);
    scan_mountpoints2_registry(report);
    scan_active_drives(report);
    scan_network_shares_and_nodrives(report);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceConnectionStatus {
    Connected,
    Disconnected,
    Unknown,
}

#[allow(non_camel_case_types, non_snake_case)]
type CM_Locate_DevNodeW_Fn =
    unsafe extern "system" fn(pdnDevInst: *mut u32, pDeviceID: *const u16, ulFlags: u32) -> u32;

#[allow(non_camel_case_types, non_snake_case)]
type CM_Get_DevNode_Status_Fn = unsafe extern "system" fn(
    pulStatus: *mut u32,
    pulProblemNumber: *mut u32,
    dnDevInst: u32,
    ulFlags: u32,
) -> u32;

static CFGMGR32_API: OnceLock<Option<(CM_Locate_DevNodeW_Fn, CM_Get_DevNode_Status_Fn)>> =
    OnceLock::new();

fn get_cfgmgr32_api() -> Option<(CM_Locate_DevNodeW_Fn, CM_Get_DevNode_Status_Fn)> {
    *CFGMGR32_API.get_or_init(|| unsafe {
        let cfgmgr32 =
            windows_sys::Win32::System::LibraryLoader::LoadLibraryA(b"cfgmgr32.dll\0".as_ptr());
        if cfgmgr32.is_null() {
            return None;
        }

        let p_locate = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
            cfgmgr32,
            b"CM_Locate_DevNodeW\0".as_ptr(),
        );
        let p_status = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
            cfgmgr32,
            b"CM_Get_DevNode_Status\0".as_ptr(),
        );

        match (p_locate, p_status) {
            (Some(f_locate), Some(f_status)) => Some((
                std::mem::transmute::<_, CM_Locate_DevNodeW_Fn>(f_locate),
                std::mem::transmute::<_, CM_Get_DevNode_Status_Fn>(f_status),
            )),
            _ => {
                FreeLibrary(cfgmgr32);
                None
            }
        }
    })
}

/// Queries Windows SetupAPI / Configuration Manager (cfgmgr32.dll) to determine
/// whether a device is physically present/connected in the live hardware tree,
/// or disconnected (phantom device node, Code 45).
pub fn query_device_pnp_status(pnp_id: &str) -> DeviceConnectionStatus {
    let Some((cm_locate, cm_get_status)) = get_cfgmgr32_api() else {
        return DeviceConnectionStatus::Unknown;
    };

    let mut dev_id_w: Vec<u16> = pnp_id.encode_utf16().collect();
    dev_id_w.push(0);

    const CM_LOCATE_DEVNODE_NORMAL: u32 = 0x00000000;
    const CM_LOCATE_DEVNODE_PHANTOM: u32 = 0x00000001;
    const CR_SUCCESS: u32 = 0;
    const DN_STARTED: u32 = 0x00000008;
    const CM_PROB_PHANTOM: u32 = 45;

    unsafe {
        // 1. Try normal lookup (present in live hardware tree)
        let mut dev_inst: u32 = 0;
        let ret_normal = cm_locate(&mut dev_inst, dev_id_w.as_ptr(), CM_LOCATE_DEVNODE_NORMAL);
        if ret_normal == CR_SUCCESS {
            let mut status: u32 = 0;
            let mut problem: u32 = 0;
            let ret_st = cm_get_status(&mut status, &mut problem, dev_inst, 0);
            if ret_st == CR_SUCCESS {
                if problem == CM_PROB_PHANTOM {
                    return DeviceConnectionStatus::Disconnected;
                }
                if (status & DN_STARTED) != 0 || problem == 0 {
                    return DeviceConnectionStatus::Connected;
                }
            }
            return DeviceConnectionStatus::Unknown;
        }

        // 2. Normal lookup failed (not present live) - try phantom lookup.
        // Only report Disconnected when CM_Get_DevNode_Status explicitly succeeds with CM_PROB_PHANTOM (45).
        let mut phantom_inst: u32 = 0;
        let ret_phantom = cm_locate(
            &mut phantom_inst,
            dev_id_w.as_ptr(),
            CM_LOCATE_DEVNODE_PHANTOM,
        );
        if ret_phantom == CR_SUCCESS {
            let mut status: u32 = 0;
            let mut problem: u32 = 0;
            let ret_st = cm_get_status(&mut status, &mut problem, phantom_inst, 0);
            if ret_st == CR_SUCCESS && problem == CM_PROB_PHANTOM {
                return DeviceConnectionStatus::Disconnected;
            }
        }

        DeviceConnectionStatus::Unknown
    }
}

enum EnumKeyResult {
    Entry(String, u64),
    Skip,
    Done,
}

unsafe fn enum_subkey_with_time(
    h_key: HKEY,
    index: u32,
    name_buf: &mut Vec<u16>,
) -> EnumKeyResult {
    const MAX_KEY_CHARS: usize = 4096;
    unsafe {
        loop {
            let mut name_len = name_buf.len() as u32;
            let mut last_write_time = windows_sys::Win32::Foundation::FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };

            let ret = RegEnumKeyExW(
                h_key,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut last_write_time,
            );

            if ret == ERROR_MORE_DATA {
                if name_buf.len() < MAX_KEY_CHARS {
                    let new_len = (name_buf.len() * 2).min(MAX_KEY_CHARS);
                    name_buf.resize(new_len, 0);
                    continue;
                }
                return EnumKeyResult::Skip;
            }

            if ret == ERROR_NO_MORE_ITEMS || ret != 0 {
                return EnumKeyResult::Done;
            }

            let actual_len = (name_len as usize).min(name_buf.len());
            let name = String::from_utf16_lossy(&name_buf[..actual_len]);
            let ft_raw = ((last_write_time.dwHighDateTime as u64) << 32)
                | (last_write_time.dwLowDateTime as u64);
            return EnumKeyResult::Entry(name, ft_raw);
        }
    }
}

unsafe fn query_reg_string(h_key: HKEY, value_name: &str) -> Option<String> {
    const MAX_VAL_BYTES: usize = 64 * 1024;
    let val_w: Vec<u16> = format!("{}\0", value_name).encode_utf16().collect();
    let mut data_buf = vec![0u8; 512];

    unsafe {
        loop {
            let mut val_size = data_buf.len() as u32;
            let mut val_type = 0u32;

            let res = RegQueryValueExW(
                h_key,
                val_w.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                data_buf.as_mut_ptr(),
                &mut val_size,
            );

            if res == ERROR_MORE_DATA {
                let needed = val_size as usize;
                if needed > data_buf.len() && needed <= MAX_VAL_BYTES {
                    data_buf.resize(needed, 0);
                    continue;
                }
                return None;
            }

            if res != 0 || (val_type != REG_SZ && val_type != REG_EXPAND_SZ) {
                return None;
            }

            let actual_bytes = (val_size as usize).min(data_buf.len());
            if actual_bytes < 2 {
                return None;
            }

            let mut u16_chars = Vec::with_capacity(actual_bytes / 2);
            for chunk in data_buf[..actual_bytes].chunks_exact(2) {
                let ch = u16::from_le_bytes([chunk[0], chunk[1]]);
                if ch == 0 {
                    break;
                }
                u16_chars.push(ch);
            }

            let s = String::from_utf16_lossy(&u16_chars)
                .trim_end_matches('\0')
                .to_string();
            return if s.is_empty() { None } else { Some(s) };
        }
    }
}

/// Checks DEVPKEY_Device_LastRemovalDate ({83da6326-97a6-4088-9453-a1923f573b29}\0067) if accessible.
unsafe fn query_last_removal_filetime(h_dev: HKEY, inst_name: &str) -> Option<u64> {
    let sub_w: Vec<u16> = format!(
        "{}\\Properties\\{{83da6326-97a6-4088-9453-a1923f573b29}}\\0067\0",
        inst_name
    )
    .encode_utf16()
    .collect();

    unsafe {
        let mut h_prop = std::ptr::null_mut();
        if RegOpenKeyExW(h_dev, sub_w.as_ptr(), 0, KEY_READ, &mut h_prop) != 0 {
            return None;
        }
        let _guard = HKeyGuard(h_prop);

        let mut buf = [0u8; 8];
        let mut size = buf.len() as u32;
        let mut val_type = 0u32;
        let res = RegQueryValueExW(
            h_prop,
            [0u16].as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            buf.as_mut_ptr(),
            &mut size,
        );
        if res == 0 && size == 8 {
            Some(u64::from_le_bytes(buf))
        } else {
            None
        }
    }
}

/// Skanuje klucz rejestru HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR
/// to detect USB mass storage devices (flash drives, external drives).
fn scan_usbstor_registry(report: &mut ScanReport) {
    let usbstor_root: Vec<u16> = "SYSTEM\\CurrentControlSet\\Enum\\USBSTOR\0"
        .encode_utf16()
        .collect();

    unsafe {
        let mut h_root = std::ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            usbstor_root.as_ptr(),
            0,
            KEY_READ,
            &mut h_root,
        ) != 0
        {
            return;
        }
        let _root_guard = HKeyGuard(h_root);

        let mut dev_index = 0u32;
        let mut dev_name = vec![0u16; 256];

        loop {
            match enum_subkey_with_time(h_root, dev_index, &mut dev_name) {
                EnumKeyResult::Entry(device_key, _) => {
                    scan_usbstor_device(h_root, &device_key, report);
                    dev_index += 1;
                }
                EnumKeyResult::Skip => {
                    dev_index += 1;
                }
                EnumKeyResult::Done => break,
            }
        }
    }
}

unsafe fn scan_usbstor_device(h_root: HKEY, device_key: &str, report: &mut ScanReport) {
    let dev_w: Vec<u16> = format!("{}\0", device_key).encode_utf16().collect();
    let mut h_dev = std::ptr::null_mut();

    unsafe {
        if RegOpenKeyExW(h_root, dev_w.as_ptr(), 0, KEY_READ, &mut h_dev) != 0 {
            return;
        }
        let _dev_guard = HKeyGuard(h_dev);

        let mut inst_index = 0u32;
        let mut inst_name = vec![0u16; 256];

        loop {
            let (serial, ft_raw) = match enum_subkey_with_time(h_dev, inst_index, &mut inst_name) {
                EnumKeyResult::Entry(s, ft) => (s, ft),
                EnumKeyResult::Skip => {
                    inst_index += 1;
                    continue;
                }
                EnumKeyResult::Done => break,
            };

            let friendly_name =
                query_friendly_name(h_dev, &serial).unwrap_or_else(|| device_key.to_string());

            let in_session = was_executed_in_current_session(ft_raw);
            let time_str =
                format_filetime(ft_raw).unwrap_or_else(|| "Brak znacznika czasu".to_string());

            let pnp_id = format!("USBSTOR\\{}\\{}", device_key, serial);
            let pnp_status = query_device_pnp_status(&pnp_id);

            let removal_ft = query_last_removal_filetime(h_dev, &serial);
            let corroborated_removal = removal_ft
                .map(was_executed_in_current_session)
                .unwrap_or(false);

            if in_session || corroborated_removal {
                match pnp_status {
                    DeviceConnectionStatus::Disconnected => {
                        // Downgrade LastWriteTime-only phantom findings to Warning (Windows PnP/updates can touch LastWriteTime);
                        // escalate to Detection only when corroborated by explicit LastRemovalDate property in current session.
                        let verdict = if corroborated_removal {
                            VerdictLevel::Detection
                        } else {
                            VerdictLevel::Warning
                        };

                        let mut finding = ScanFinding::new(
                            "USB Storage Device Unplugged / Disconnected in Current Session (Evasion Indicator)",
                            FindingCategory::TamperingAndAntiForensics,
                            verdict,
                            if corroborated_removal {
                                format!(
                                    "Wykryto zewnętrzną pamięć masową USB ({}), dla której właściwości PnP potwierdziły odłączenie w bieżącej sesji systemu Windows (CM_PROB_PHANTOM 45). Jest to silny wskaźnik ukrywania cheatów na pendrive.",
                                    friendly_name
                                )
                            } else {
                                format!(
                                    "Wykryto odłączoną pamięć masową USB ({}, CM_PROB_PHANTOM 45) z aktualizacją znacznika LastWriteTime klucza USBSTOR w bieżącej sesji. Wymaga ręcznej weryfikacji (znacznik LastWriteTime może też zostać zaktualizowany przez Windows PnP).",
                                    friendly_name
                                )
                            },
                        )
                        .with_evidence("Urządzenie USB", friendly_name.clone())
                        .with_evidence(
                            "Status sprzętowy PnP",
                            "ODŁĄCZONE (Brak urządzenia w porcie USB / Kod stanu: CM_PROB_PHANTOM 45)".to_string(),
                        )
                        .with_evidence("Identyfikator sprzętowy PnP", pnp_id.clone())
                        .with_evidence("Numer seryjny / Instancja", serial.clone())
                        .with_evidence("Czas ostatniej aktywności / modyfikacji rejestru", time_str.clone());

                        if let Some(rem_ft) = removal_ft {
                            if let Some(rem_str) = format_filetime(rem_ft) {
                                finding = finding.with_evidence(
                                    "Potwierdzony czas odłączenia (DEVPKEY_Device_LastRemovalDate)",
                                    rem_str,
                                );
                            }
                        }

                        report.add(finding);
                    }
                    DeviceConnectionStatus::Connected => {
                        // Only report if there is an active removable drive with media to avoid false positives on audio/headset dongles
                        if has_any_active_removable_media() {
                            report.add(
                                ScanFinding::new(
                                    "Active USB Storage Device Connected in Current Session",
                                    FindingCategory::TamperingAndAntiForensics,
                                    VerdictLevel::Warning,
                                    format!(
                                        "Wykryto zewnętrzną pamięć USB ({}), która jest OBECNIE PODŁĄCZONA do komputera i była aktywna w bieżącej sesji systemu Windows.",
                                        friendly_name
                                    ),
                                )
                                .with_evidence("Urządzenie USB", friendly_name.clone())
                                .with_evidence(
                                    "Status sprzętowy PnP",
                                    "PODŁĄCZONE (Wpięte w port USB, aktywne w systemie Windows)".to_string(),
                                )
                                .with_evidence("Identyfikator sprzętowy PnP", pnp_id.clone())
                                .with_evidence("Numer seryjny / Instancja", serial.clone())
                                .with_evidence("Czas ostatniej aktywności / modyfikacji rejestru", time_str.clone()),
                            );
                        }
                    }
                    DeviceConnectionStatus::Unknown => {
                        if has_any_active_removable_media() {
                            report.add(
                                ScanFinding::new(
                                    "USB Storage Device Connected in Current Session",
                                    FindingCategory::TamperingAndAntiForensics,
                                    VerdictLevel::Warning,
                                    format!(
                                        "Wykryto podłączenie zewnętrznej pamięci USB w bieżącej sesji systemu Windows: {}. Cheaty i injectory są często uruchamiane z pendrive'a i odłączane przed sprawdzeniem.",
                                        friendly_name
                                    ),
                                )
                                .with_evidence("Urządzenie USB", friendly_name.clone())
                                .with_evidence("Identyfikator sprzętowy", device_key.to_string())
                                .with_evidence("Numer seryjny / Instancja", serial.clone())
                                .with_evidence("Czas ostatniej modyfikacji / podłączenia", time_str),
                            );
                        }
                    }
                }
            }

            inst_index += 1;
        }
    }
}

unsafe fn query_friendly_name(h_dev: HKEY, inst_name: &str) -> Option<String> {
    let inst_w: Vec<u16> = format!("{}\0", inst_name).encode_utf16().collect();
    let mut h_inst = std::ptr::null_mut();

    unsafe {
        if RegOpenKeyExW(h_dev, inst_w.as_ptr(), 0, KEY_READ, &mut h_inst) != 0 {
            return None;
        }
        let _guard = HKeyGuard(h_inst);
        query_reg_string(h_inst, "FriendlyName")
    }
}

#[derive(Debug, PartialEq, Eq)]
enum MountPointKind {
    UncShare(String),
    DriveLetter(String),
    VolumeGuid(String),
    Other,
}

fn classify_mountpoint2_key(key_str: &str) -> MountPointKind {
    // 1. UNC network share keys in MountPoints2 start with "##" (e.g. ##192.168.1.100#share or ##UNC#server#share)
    if let Some(rest) = key_str.strip_prefix("##") {
        let trimmed = rest.trim_start_matches('#');
        if !trimmed.is_empty() && trimmed.contains('#') {
            return MountPointKind::UncShare(format!("\\\\{}", trimmed.replace('#', "\\")));
        }
        return MountPointKind::Other;
    }

    // 2. Drive letters in MountPoints2 are single ASCII alphabetic keys (e.g. "D", "E")
    if key_str.len() == 1 && key_str.as_bytes()[0].is_ascii_alphabetic() {
        return MountPointKind::DriveLetter(format!("{}:", key_str.to_ascii_uppercase()));
    }

    // 3. Volume GUID mount points (e.g. "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}")
    if key_str.starts_with('{') && key_str.ends_with('}') && key_str.len() > 2 {
        return MountPointKind::VolumeGuid(key_str.to_string());
    }

    MountPointKind::Other
}

/// Scans volume mount points in HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2
fn scan_mountpoints2_registry(report: &mut ScanReport) {
    let mp_root: Vec<u16> =
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2\0"
            .encode_utf16()
            .collect();

    unsafe {
        let mut h_root = std::ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            mp_root.as_ptr(),
            0,
            KEY_READ,
            &mut h_root,
        ) != 0
        {
            return;
        }
        let _root_guard = HKeyGuard(h_root);

        let mut index = 0u32;
        let mut name_buf = vec![0u16; 256];

        loop {
            let (key_str, ft_raw) = match enum_subkey_with_time(h_root, index, &mut name_buf) {
                EnumKeyResult::Entry(k, ft) => (k, ft),
                EnumKeyResult::Skip => {
                    index += 1;
                    continue;
                }
                EnumKeyResult::Done => break,
            };

            let in_session = was_executed_in_current_session(ft_raw);
            if in_session {
                let time_str = format_filetime(ft_raw).unwrap_or_else(|| "Brak daty".to_string());

                match classify_mountpoint2_key(&key_str) {
                    MountPointKind::UncShare(share_path) => {
                        report.add(
                            ScanFinding::new(
                                "Network Share Mounted via SMB / net use in Current Session",
                                FindingCategory::TamperingAndAntiForensics,
                                VerdictLevel::Warning,
                                format!(
                                    "Zarejestrowano dostęp/montowanie zdalnego udziału sieciowego SMB w bieżącej sesji: {}. Technika ta bywa stosowana do uruchamiania cheata bezpośrednio ze zdalnego zasobu lub telefonu i natychmiastowego odłączania go przed sprawdzeniem.",
                                    share_path
                                ),
                            )
                            .with_evidence("Ścieżka sieciowa UNC", share_path)
                            .with_evidence("Czas zamontowania / aktywności", time_str)
                            .with_evidence("Klucz rejestru", format!("MountPoints2\\{}", key_str)),
                        );
                    }
                    MountPointKind::DriveLetter(clean_name)
                    | MountPointKind::VolumeGuid(clean_name) => {
                        if !clean_name.eq_ignore_ascii_case("C:") {
                            report.add(
                                ScanFinding::new(
                                    "Removable / External Volume Mounted in Current Session",
                                    FindingCategory::WindowsForensics,
                                    VerdictLevel::Information,
                                    format!(
                                        "Zarejestrowano montowanie wolumenu {} w bieżącej sesji systemu.",
                                        clean_name
                                    ),
                                )
                                .with_evidence("Punkt montowania (MountPoint)", clean_name)
                                .with_evidence("Czas zamontowania / aktywności", time_str),
                            );
                        }
                    }
                    MountPointKind::Other => {}
                }
            }

            index += 1;
        }
    }
}

/// Checks whether there is any active removable drive with readable media present (total_bytes > 0).
fn has_any_active_removable_media() -> bool {
    const DRIVE_REMOVABLE: u32 = 2;
    let _err_mode_guard = ThreadErrorModeGuard::suppress_critical_errors();

    for letter in b'A'..=b'Z' {
        let root_str = format!("{}:\\\0", letter as char);
        let root_w: Vec<u16> = root_str.encode_utf16().collect();
        if unsafe { GetDriveTypeW(root_w.as_ptr()) } == DRIVE_REMOVABLE {
            let mut free_avail = 0u64;
            let mut total_bytes = 0u64;
            let mut total_free = 0u64;
            let has_media = unsafe {
                GetDiskFreeSpaceExW(
                    root_w.as_ptr(),
                    &mut free_avail,
                    &mut total_bytes,
                    &mut total_free,
                ) != 0
                    && total_bytes > 0
            };
            if has_media {
                return true;
            }
        }
    }
    false
}

/// Scans active drive letters (A:-Z:) for removable (DRIVE_REMOVABLE = 2) and network (DRIVE_REMOTE = 4) media.
/// For removable drives, verifies that the drive actually contains readable media (total_bytes > 0).
/// This prevents false positives on empty card readers, virtual drives, and wireless headset dongles
/// that register a dummy removable drive letter without any media.
fn scan_active_drives(report: &mut ScanReport) {
    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_REMOTE: u32 = 4;
    let _err_mode_guard = ThreadErrorModeGuard::suppress_critical_errors();

    for letter in b'A'..=b'Z' {
        let root_str = format!("{}:\\\0", letter as char);
        let root_w: Vec<u16> = root_str.encode_utf16().collect();

        let drive_type = unsafe { GetDriveTypeW(root_w.as_ptr()) };
        if drive_type == DRIVE_REMOVABLE {
            let mut free_avail = 0u64;
            let mut total_bytes = 0u64;
            let mut total_free = 0u64;

            let has_media = unsafe {
                GetDiskFreeSpaceExW(
                    root_w.as_ptr(),
                    &mut free_avail,
                    &mut total_bytes,
                    &mut total_free,
                ) != 0
                    && total_bytes > 0
            };

            // If the drive is not ready (ERROR_NOT_READY) or has size 0, it's an empty slot / headset dongle!
            if !has_media {
                continue;
            }

            let size_gb = total_bytes as f64 / 1_073_741_824.0;
            report.add(
                ScanFinding::new(
                    "Active Removable Drive (USB) Connected",
                    FindingCategory::TamperingAndAntiForensics,
                    VerdictLevel::Warning,
                    format!(
                        "W systemie znajduje się obecnie podłączony aktywny nośnik wymienny USB: {}:\\ ({:.2} GB)",
                        letter as char, size_gb
                    ),
                )
                .with_evidence("Litera dysku", format!("{}:\\", letter as char))
                .with_evidence("Pojemność nośnika", format!("{:.2} GB", size_gb))
                .with_evidence(
                    "Typ nośnika",
                    "DRIVE_REMOVABLE (Pamięć flash USB / Dysk zewnętrzny)".to_string(),
                ),
            );
        } else if drive_type == DRIVE_REMOTE {
            report.add(
                ScanFinding::new(
                    "Active Remote Network Drive (SMB) Connected",
                    FindingCategory::TamperingAndAntiForensics,
                    VerdictLevel::Warning,
                    format!(
                        "W systemie znajduje się obecnie aktywny zdalny dysk sieciowy: {}:\\",
                        letter as char
                    ),
                )
                .with_evidence("Litera dysku", format!("{}:\\", letter as char))
                .with_evidence(
                    "Typ nośnika",
                    "DRIVE_REMOTE (Udział sieciowy SMB/WebDAV)".to_string(),
                ),
            );
        }
    }
}

/// Scans registry for hidden drives (NoDrives) and network mapping history (HKCU\Network)
fn scan_network_shares_and_nodrives(report: &mut ScanReport) {
    scan_nodrives_policy(report);
    scan_hkcu_network(report);
}

fn scan_nodrives_policy(report: &mut ScanReport) {
    let policy_paths = [
        (
            HKEY_CURRENT_USER,
            "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\0",
            "HKCU",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\0",
            "HKLM",
        ),
    ];

    for (root_key, path, hive_name) in policy_paths {
        let path_w: Vec<u16> = path.encode_utf16().collect();
        unsafe {
            let mut h_key = std::ptr::null_mut();
            if RegOpenKeyExW(root_key, path_w.as_ptr(), 0, KEY_READ, &mut h_key) == 0 {
                let _guard = HKeyGuard(h_key);
                let val_w: Vec<u16> = "NoDrives\0".encode_utf16().collect();
                let mut raw = [0u8; 4];
                let mut size = raw.len() as u32;
                let mut val_type = 0u32;

                let res = RegQueryValueExW(
                    h_key,
                    val_w.as_ptr(),
                    std::ptr::null_mut(),
                    &mut val_type,
                    raw.as_mut_ptr(),
                    &mut size,
                );

                if res == 0
                    && size == 4
                    && (val_type == REG_DWORD || val_type == REG_BINARY)
                {
                    let data = u32::from_le_bytes(raw);
                    if data > 0 {
                        let mut hidden = Vec::new();
                        for i in 0..26 {
                            if (data & (1 << i)) != 0 {
                                hidden.push(format!("{}:", (b'A' + i as u8) as char));
                            }
                        }

                        if !hidden.is_empty() {
                            report.add(
                                ScanFinding::new(
                                    "Disk Hiding Policy Active (NoDrives)",
                                    FindingCategory::TamperingAndAntiForensics,
                                    VerdictLevel::Detection,
                                    format!(
                                        "W rejestrze systemowym ({}\\Policies\\Explorer) wykryto aktywną polisę NoDrives celowo ukrywającą litery dysków: {}. Jest to technika anti-forensics stosowana do zatajenia dysków lub udziałów sieciowych z cheatami.",
                                        hive_name, hidden.join(", ")
                                    ),
                                )
                                .with_evidence("Ukryte litery dysków", hidden.join(", "))
                                .with_evidence("Wartość NoDrives", format!("0x{:08X}", data))
                                .with_evidence(
                                    "Gałąź rejestru",
                                    format!("{}\\{}", hive_name, path.trim_end_matches('\0')),
                                ),
                            );
                        }
                    }
                }
            }
        }
    }
}

fn scan_hkcu_network(report: &mut ScanReport) {
    let net_root: Vec<u16> = "Network\0".encode_utf16().collect();
    unsafe {
        let mut h_root = std::ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            net_root.as_ptr(),
            0,
            KEY_READ,
            &mut h_root,
        ) != 0
        {
            return;
        }
        let _root_guard = HKeyGuard(h_root);

        let mut index = 0u32;
        let mut name_buf = vec![0u16; 64];

        loop {
            let letter = match enum_subkey_with_time(h_root, index, &mut name_buf) {
                EnumKeyResult::Entry(l, _) => l,
                EnumKeyResult::Skip => {
                    index += 1;
                    continue;
                }
                EnumKeyResult::Done => break,
            };

            let letter_w: Vec<u16> = format!("{}\0", letter).encode_utf16().collect();
            let mut h_drive = std::ptr::null_mut();
            if RegOpenKeyExW(h_root, letter_w.as_ptr(), 0, KEY_READ, &mut h_drive) == 0 {
                let _drive_guard = HKeyGuard(h_drive);

                if let Some(remote_path) = query_reg_string(h_drive, "RemotePath") {
                    report.add(
                        ScanFinding::new(
                            "Persistent Mapped Network Drive in Registry",
                            FindingCategory::WindowsForensics,
                            VerdictLevel::Information,
                            format!(
                                "W rejestrze Windows zarejestrowano trwały zmapowany dysk sieciowy {}: -> {}",
                                letter, remote_path
                            ),
                        )
                        .with_evidence("Litera dysku", format!("{}:", letter))
                        .with_evidence("Ścieżka zdalna (RemotePath)", remote_path),
                    );
                }
            }

            index += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_device_pnp_status_query() {
        // Querying a completely non-existent device should return Unknown, never panic
        let status =
            query_device_pnp_status("USBSTOR\\Disk&Ven_Fake&Prod_Fake&Rev_0000\\123456789&0");
        assert!(matches!(
            status,
            DeviceConnectionStatus::Disconnected | DeviceConnectionStatus::Unknown
        ));
    }

    #[test]
    fn test_classify_mountpoint2_key_utf8_safe() {
        assert_eq!(
            classify_mountpoint2_key("D"),
            MountPointKind::DriveLetter("D:".to_string())
        );
        assert_eq!(
            classify_mountpoint2_key("e"),
            MountPointKind::DriveLetter("E:".to_string())
        );
        assert_eq!(
            classify_mountpoint2_key("##192.168.1.10#share"),
            MountPointKind::UncShare(r"\\192.168.1.10\share".to_string())
        );
        assert_eq!(
            classify_mountpoint2_key("{12345678-1234-1234-1234-1234567890ab}"),
            MountPointKind::VolumeGuid("{12345678-1234-1234-1234-1234567890ab}".to_string())
        );
        // Must never panic on non-ASCII multi-byte UTF-8 keys starting with "##"
        assert_eq!(classify_mountpoint2_key("##żółć"), MountPointKind::Other);
    }
}
