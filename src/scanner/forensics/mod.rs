pub mod amcache;
pub mod bam;
pub mod jumplists;
pub mod muicache;
pub mod pcasvc;
pub mod powershell;
pub mod prefetch;
pub mod recent_lnk;
pub mod recycle_bin;
pub mod shimcache;
pub mod userassist;
pub mod usn;
pub mod usbstor;
pub mod virtual_drives;
pub mod wer;

use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::File;
use std::io::Read;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::SystemTime;
use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};

static DEVICE_MAP: OnceLock<HashMap<String, String>> = OnceLock::new();

/// Returns the Windows system root directory (from %SystemRoot% or %WINDIR%, defaulting to C:\Windows)
pub fn system_root() -> String {
    let raw = std::env::var("SystemRoot")
        .or_else(|_| std::env::var("WINDIR"))
        .unwrap_or_else(|_| "C:\\Windows".to_string());
    let cleaned = raw.trim().replace('/', "\\");
    cleaned.trim_end_matches('\\').to_string()
}

/// Retrieves NT Device path mapping (e.g. \Device\HarddiskVolume3) to DOS drive letters (e.g. C:)
pub fn get_device_map() -> &'static HashMap<String, String> {
    DEVICE_MAP.get_or_init(|| {
        let mut map = HashMap::new();
        let mut target_buf = [0u16; 1024];

        for drive_letter in b'A'..=b'Z' {
            let drive_str = format!("{}:\0", drive_letter as char);
            let drive_utf16: Vec<u16> = drive_str.encode_utf16().collect();

            unsafe {
                let len = QueryDosDeviceW(drive_utf16.as_ptr(), target_buf.as_mut_ptr(), 1024);
                if len > 0 {
                    let target_str = String::from_utf16_lossy(&target_buf[..len as usize]);
                    if let Some(first_target) = target_str.split('\0').next() {
                        if !first_target.is_empty() {
                            map.insert(first_target.to_lowercase(), format!("{}:", drive_letter as char));
                        }
                    }
                }
            }
        }
        map
    })
}

/// Resolves known Windows folder GUIDs (e.g. from UserAssist registry) to real paths
pub fn resolve_known_folder_guid(path: &str) -> String {
    let resolved = path.to_string();
    let user_profile = std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\Default".to_string());
    let local_appdata = std::env::var("LOCALAPPDATA")
        .unwrap_or_else(|_| format!("{}\\AppData\\Local", user_profile));
    let roaming_appdata = std::env::var("APPDATA")
        .unwrap_or_else(|_| format!("{}\\AppData\\Roaming", user_profile));
    let sys_root = system_root();
    let program_files = std::env::var("ProgramFiles")
        .unwrap_or_else(|_| "C:\\Program Files".to_string());
    let program_files_x86 = std::env::var("ProgramFiles(x86)")
        .unwrap_or_else(|_| "C:\\Program Files (x86)".to_string());

    let guid_replacements = [
        ("{374de290-123f-4565-9164-39c4925e467b}", format!("{}\\Downloads", user_profile)), // FOLDERID_Downloads
        ("{b4bfcc3a-db2c-424c-b029-7fe99a87c641}", format!("{}\\Desktop", user_profile)),   // FOLDERID_Desktop
        ("{fdd39ad0-238f-46af-adb4-6c85480369c7}", format!("{}\\Documents", user_profile)), // FOLDERID_Documents
        ("{5e6c858f-0e22-4760-9afe-ea3317b67173}", user_profile),                           // FOLDERID_Profile
        ("{f1b32785-6ba8-412d-983c-3e19c0c2c1d9}", local_appdata),                          // FOLDERID_LocalAppData
        ("{3eb685db-65f9-4cf6-a03a-e3ef65729f3d}", roaming_appdata),                        // FOLDERID_RoamingAppData
        ("{f38bf404-1d43-42f2-9305-67de0b28fc23}", sys_root.clone()),                       // FOLDERID_Windows
        ("{1ac14e77-02e7-4e5d-b744-2eb1ae5198b7}", format!("{}\\System32", sys_root)),      // FOLDERID_System
        ("{d65231b0-b2f1-4857-a4ce-a8e7c6ea7d27}", format!("{}\\SysWOW64", sys_root)),      // FOLDERID_SystemX86
        ("{905e63b6-c1bf-494e-b29c-65b732d3d21a}", program_files.clone()),                  // FOLDERID_ProgramFiles
        ("{6d809377-6af0-444b-8957-a3773f02200e}", program_files),                          // FOLDERID_ProgramFilesX64
        ("{7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e}", program_files_x86),                      // FOLDERID_ProgramFilesX86
    ];

    for (guid, folder) in &guid_replacements {
        if resolved.len() >= guid.len()
            && resolved.is_char_boundary(guid.len())
            && resolved[..guid.len()].eq_ignore_ascii_case(guid)
        {
            return format!("{}{}", folder, &resolved[guid.len()..]);
        }
    }

    resolved
}

fn strip_ascii_prefix_boundary<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() < prefix.len() || !s.is_char_boundary(prefix.len()) {
        return None;
    }
    if !s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        return None;
    }
    let rest = &s[prefix.len()..];
    if rest.is_empty() || rest.starts_with('\\') {
        Some(rest)
    } else {
        None
    }
}

/// Normalizes an NT / Device path to a standard Windows path (e.g. C:\Users\...)
pub fn normalize_device_path(path: &str) -> String {
    let mut clean = resolve_known_folder_guid(path.trim()).replace('/', "\\");

    if clean.starts_with("\\??\\") || clean.starts_with("\\\\?\\") {
        clean = clean[4..].to_string();
    } else if clean.starts_with("??\\") {
        clean = clean[3..].to_string();
    }

    if clean.len() >= 8
        && clean.is_char_boundary(8)
        && clean[..8].eq_ignore_ascii_case("\\device\\")
    {
        let map = get_device_map();
        let mut entries: Vec<(&String, &String)> = map.iter().collect();
        entries.sort_by(|a, b| b.0.len().cmp(&a.0.len()));

        for (dev, drive) in entries {
            if let Some(remainder) = strip_ascii_prefix_boundary(&clean, dev) {
                return format!("{}{}", drive, remainder);
            }
        }
    }

    clean
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WinTrustGuid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
struct WinTrustFileInfo {
    cb_struct: u32,
    pcwsz_file_path: *const u16,
    h_file: *mut c_void,
    pg_known_subject: *mut WinTrustGuid,
}

#[repr(C)]
struct WinTrustCatalogInfo {
    cb_struct: u32,
    dw_catalog_version: u32,
    pcwsz_catalog_file_path: *const u16,
    pcwsz_member_tag: *const u16,
    pcwsz_member_file_path: *const u16,
    h_member_file: *mut c_void,
    pb_calculated_file_hash: *mut u8,
    cb_calculated_file_hash: u32,
    pc_catalog_context: *const c_void,
    h_cat_admin: *mut c_void,
}

#[repr(C)]
struct WinTrustData {
    cb_struct: u32,
    p_policy_callback_data: *mut c_void,
    p_sip_client_data: *mut c_void,
    dw_ui_choice: u32,
    fdw_revocation_checks: u32,
    dw_union_choice: u32,
    p_info: *mut c_void,
    dw_state_action: u32,
    h_wvt_state_data: *mut c_void,
    pwsz_url_reference: *mut u16,
    dw_prov_flags: u32,
    dw_ui_context: u32,
    p_signature_settings: *mut c_void,
}

#[repr(C)]
struct CatalogInfo {
    cb_struct: u32,
    wsz_catalog_file: [u16; 260],
}

type WinVerifyTrustFn = unsafe extern "system" fn(
    hwnd: *mut c_void,
    pg_action_id: *mut WinTrustGuid,
    p_wvt_data: *mut c_void,
) -> i32;

type CryptCatAdminAcquireContext2Fn = unsafe extern "system" fn(
    ph_cat_admin: *mut *mut c_void,
    pg_subsystem: *const WinTrustGuid,
    pwsz_hash_algorithm: *const u16,
    p_strong_hash_policy: *const c_void,
    dw_flags: u32,
) -> i32;

type CryptCatAdminReleaseContextFn = unsafe extern "system" fn(
    h_cat_admin: *mut c_void,
    dw_flags: u32,
) -> i32;

type CryptCatAdminCalcHashFromFileHandle2Fn = unsafe extern "system" fn(
    h_cat_admin: *mut c_void,
    h_file: *mut c_void,
    pcb_hash: *mut u32,
    pb_hash: *mut u8,
    dw_flags: u32,
) -> i32;

type CryptCatAdminEnumCatalogFromHashFn = unsafe extern "system" fn(
    h_cat_admin: *mut c_void,
    pb_hash: *const u8,
    cb_hash: u32,
    dw_flags: u32,
    ph_prev_cat_info: *mut *mut c_void,
) -> *mut c_void;

type CryptCatCatalogInfoFromContextFn = unsafe extern "system" fn(
    h_cat_info: *mut c_void,
    ps_cat_info: *mut CatalogInfo,
    dw_flags: u32,
) -> i32;

type CryptCatAdminReleaseCatalogContextFn = unsafe extern "system" fn(
    h_cat_admin: *mut c_void,
    h_cat_info: *mut c_void,
    dw_flags: u32,
) -> i32;

#[repr(C)]
struct CryptProviderSgnrPrefix {
    cb_struct: u32,
    sft_verify_as_of_low: u32,
    sft_verify_as_of_high: u32,
    cs_cert_chain: u32,
    pas_cert_chain: *const c_void,
}

type WtHelperProvDataFromStateDataFn = unsafe extern "system" fn(h_state_data: *mut c_void) -> *mut c_void;

type WtHelperGetProvSignerFromChainFn = unsafe extern "system" fn(
    p_prov_data: *mut c_void,
    idx_signer: u32,
    f_counter_signer: i32,
    idx_counter_signer: u32,
) -> *mut CryptProviderSgnrPrefix;

struct WinTrustApi {
    win_verify_trust: WinVerifyTrustFn,
    wt_helper_prov_data: Option<WtHelperProvDataFromStateDataFn>,
    wt_helper_get_signer: Option<WtHelperGetProvSignerFromChainFn>,
    cat_acquire_context2: Option<CryptCatAdminAcquireContext2Fn>,
    cat_release_context: Option<CryptCatAdminReleaseContextFn>,
    cat_calc_hash2: Option<CryptCatAdminCalcHashFromFileHandle2Fn>,
    cat_enum_from_hash: Option<CryptCatAdminEnumCatalogFromHashFn>,
    cat_info_from_context: Option<CryptCatCatalogInfoFromContextFn>,
    cat_release_catalog_context: Option<CryptCatAdminReleaseCatalogContextFn>,
}

static WINTRUST_API: OnceLock<Option<WinTrustApi>> = OnceLock::new();

fn get_wintrust_api() -> Option<&'static WinTrustApi> {
    WINTRUST_API
        .get_or_init(|| unsafe {
            let module = LoadLibraryA(b"wintrust.dll\0".as_ptr());
            if module.is_null() {
                return None;
            }
            let p_verify = GetProcAddress(module, b"WinVerifyTrust\0".as_ptr())?;
            let win_verify_trust: WinVerifyTrustFn = std::mem::transmute(p_verify);
            let wt_helper_prov_data = GetProcAddress(module, b"WTHelperProvDataFromStateData\0".as_ptr())
                .map(|p| std::mem::transmute(p));
            let wt_helper_get_signer = GetProcAddress(module, b"WTHelperGetProvSignerFromChain\0".as_ptr())
                .map(|p| std::mem::transmute(p));

            let cat_acquire_context2 = GetProcAddress(module, b"CryptCATAdminAcquireContext2\0".as_ptr())
                .map(|p| std::mem::transmute(p));
            let cat_release_context = GetProcAddress(module, b"CryptCATAdminReleaseContext\0".as_ptr())
                .map(|p| std::mem::transmute(p));
            let cat_calc_hash2 = GetProcAddress(module, b"CryptCATAdminCalcHashFromFileHandle2\0".as_ptr())
                .map(|p| std::mem::transmute(p));
            let cat_enum_from_hash = GetProcAddress(module, b"CryptCATAdminEnumCatalogFromHash\0".as_ptr())
                .map(|p| std::mem::transmute(p));
            let cat_info_from_context = GetProcAddress(module, b"CryptCATCatalogInfoFromContext\0".as_ptr())
                .map(|p| std::mem::transmute(p));
            let cat_release_catalog_context = GetProcAddress(module, b"CryptCATAdminReleaseCatalogContext\0".as_ptr())
                .map(|p| std::mem::transmute(p));

            Some(WinTrustApi {
                win_verify_trust,
                wt_helper_prov_data,
                wt_helper_get_signer,
                cat_acquire_context2,
                cat_release_context,
                cat_calc_hash2,
                cat_enum_from_hash,
                cat_info_from_context,
                cat_release_catalog_context,
            })
        })
        .as_ref()
}

/// Rejects 1-certificate chains (leaf cert directly installed as self-signed in Trusted Root store).
/// Legitimate commercial and Microsoft Authenticode signatures always chain through at least 2 certificates.
unsafe fn has_valid_cert_chain(api: &WinTrustApi, h_wvt_state_data: *mut c_void) -> bool {
    let (Some(get_prov_data), Some(get_signer)) = (api.wt_helper_prov_data, api.wt_helper_get_signer) else {
        return true;
    };
    if h_wvt_state_data.is_null() {
        return false;
    }
    unsafe {
        let p_prov_data = get_prov_data(h_wvt_state_data);
        if p_prov_data.is_null() {
            return false;
        }
        let p_signer = get_signer(p_prov_data, 0, 0, 0);
        if p_signer.is_null() {
            return false;
        }
        let sgnr = &*p_signer;
        sgnr.cb_struct >= std::mem::size_of::<CryptProviderSgnrPrefix>() as u32
            && sgnr.cs_cert_chain >= 2
    }
}

const WINTRUST_ACTION_GENERIC_VERIFY_V2: WinTrustGuid = WinTrustGuid {
    data1: 0x00AA_C56B,
    data2: 0xCD44,
    data3: 0x11D0,
    data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
};

const DRIVER_ACTION_VERIFY: WinTrustGuid = WinTrustGuid {
    data1: 0xF750_E6C3,
    data2: 0x38EE,
    data3: 0x11D1,
    data4: [0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
};

const WTD_UI_NONE: u32 = 2;
const WTD_REVOKE_NONE: u32 = 0;
const WTD_CHOICE_FILE: u32 = 1;
const WTD_CHOICE_CATALOG: u32 = 2;
const WTD_STATEACTION_VERIFY: u32 = 1;
const WTD_STATEACTION_CLOSE: u32 = 2;
const WTD_REVOCATION_CHECK_NONE: u32 = 0x0000_0010;
const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x0000_1000;

unsafe fn verify_catalog_signature(api: &WinTrustApi, path: &Path, path_w: &[u16]) -> bool {
    let (
        Some(acquire_ctx),
        Some(release_ctx),
        Some(calc_hash),
        Some(enum_cat),
        Some(cat_info_fn),
        Some(release_cat),
    ) = (
        api.cat_acquire_context2,
        api.cat_release_context,
        api.cat_calc_hash2,
        api.cat_enum_from_hash,
        api.cat_info_from_context,
        api.cat_release_catalog_context,
    )
    else {
        return false;
    };

    let file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let raw_handle = file.as_raw_handle() as *mut c_void;
    let sha256_w: Vec<u16> = "SHA256\0".encode_utf16().collect();
    let hash_algs: [*const u16; 2] = [sha256_w.as_ptr(), std::ptr::null()];
    let invalid_hwnd = (-1isize) as *mut c_void;

    unsafe {
        for &alg_ptr in &hash_algs {
            let mut h_cat_admin: *mut c_void = std::ptr::null_mut();
            if acquire_ctx(
                &mut h_cat_admin,
                &DRIVER_ACTION_VERIFY,
                alg_ptr,
                std::ptr::null(),
                0,
            ) == 0
                || h_cat_admin.is_null()
            {
                continue;
            }

            let mut hash_len = 0u32;
            let _ = calc_hash(h_cat_admin, raw_handle, &mut hash_len, std::ptr::null_mut(), 0);
            if hash_len == 0 || hash_len > 128 {
                release_ctx(h_cat_admin, 0);
                continue;
            }

            let mut hash = vec![0u8; hash_len as usize];
            if calc_hash(h_cat_admin, raw_handle, &mut hash_len, hash.as_mut_ptr(), 0) == 0 {
                release_ctx(h_cat_admin, 0);
                continue;
            }
            hash.truncate(hash_len as usize);

            let mut member_tag = String::with_capacity(hash.len() * 2 + 1);
            for b in &hash {
                use std::fmt::Write;
                let _ = write!(member_tag, "{:02X}", b);
            }
            member_tag.push('\0');
            let member_tag_w: Vec<u16> = member_tag.encode_utf16().collect();

            let mut prev_cat: *mut c_void = std::ptr::null_mut();
            let mut verified = false;

            loop {
                let h_cat_info = enum_cat(
                    h_cat_admin,
                    hash.as_ptr(),
                    hash.len() as u32,
                    0,
                    &mut prev_cat,
                );
                if h_cat_info.is_null() {
                    break;
                }

                let mut cat_info = CatalogInfo {
                    cb_struct: std::mem::size_of::<CatalogInfo>() as u32,
                    wsz_catalog_file: [0u16; 260],
                };
                if cat_info_fn(h_cat_info, &mut cat_info, 0) != 0 {
                    let mut wtc_info = WinTrustCatalogInfo {
                        cb_struct: std::mem::size_of::<WinTrustCatalogInfo>() as u32,
                        dw_catalog_version: 0,
                        pcwsz_catalog_file_path: cat_info.wsz_catalog_file.as_ptr(),
                        pcwsz_member_tag: member_tag_w.as_ptr(),
                        pcwsz_member_file_path: path_w.as_ptr(),
                        h_member_file: raw_handle,
                        pb_calculated_file_hash: hash.as_mut_ptr(),
                        cb_calculated_file_hash: hash.len() as u32,
                        pc_catalog_context: std::ptr::null(),
                        h_cat_admin,
                    };

                    let mut action_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                    let mut trust_data = WinTrustData {
                        cb_struct: std::mem::size_of::<WinTrustData>() as u32,
                        p_policy_callback_data: std::ptr::null_mut(),
                        p_sip_client_data: std::ptr::null_mut(),
                        dw_ui_choice: WTD_UI_NONE,
                        fdw_revocation_checks: WTD_REVOKE_NONE,
                        dw_union_choice: WTD_CHOICE_CATALOG,
                        p_info: &mut wtc_info as *mut _ as *mut c_void,
                        dw_state_action: WTD_STATEACTION_VERIFY,
                        h_wvt_state_data: std::ptr::null_mut(),
                        pwsz_url_reference: std::ptr::null_mut(),
                        dw_prov_flags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
                        dw_ui_context: 0,
                        p_signature_settings: std::ptr::null_mut(),
                    };

                    let status = (api.win_verify_trust)(
                        invalid_hwnd,
                        &mut action_guid,
                        &mut trust_data as *mut _ as *mut c_void,
                    );
                    let chain_ok = status == 0 && has_valid_cert_chain(api, trust_data.h_wvt_state_data);

                    trust_data.dw_state_action = WTD_STATEACTION_CLOSE;
                    let _ = (api.win_verify_trust)(
                        invalid_hwnd,
                        &mut action_guid,
                        &mut trust_data as *mut _ as *mut c_void,
                    );

                    if chain_ok {
                        verified = true;
                        release_cat(h_cat_admin, h_cat_info, 0);
                        break;
                    }
                }

                prev_cat = h_cat_info;
            }

            release_ctx(h_cat_admin, 0);
            if verified {
                return true;
            }
        }
    }

    false
}

/// Checks whether a PE executable (.exe / .dll) has a cryptographically valid Authenticode
/// (embedded or Windows catalog) digital signature via offline WinVerifyTrust.
pub fn is_pe_signed(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }

    let Some(api) = get_wintrust_api() else {
        return false;
    };

    let path_str = match path.to_str() {
        Some(s) if !s.is_empty() => s,
        _ => return false,
    };
    let mut path_w: Vec<u16> = path_str.encode_utf16().collect();
    path_w.push(0);

    let invalid_hwnd = (-1isize) as *mut c_void;

    unsafe {
        let mut file_info = WinTrustFileInfo {
            cb_struct: std::mem::size_of::<WinTrustFileInfo>() as u32,
            pcwsz_file_path: path_w.as_ptr(),
            h_file: std::ptr::null_mut(),
            pg_known_subject: std::ptr::null_mut(),
        };

        let mut action_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let mut trust_data = WinTrustData {
            cb_struct: std::mem::size_of::<WinTrustData>() as u32,
            p_policy_callback_data: std::ptr::null_mut(),
            p_sip_client_data: std::ptr::null_mut(),
            dw_ui_choice: WTD_UI_NONE,
            fdw_revocation_checks: WTD_REVOKE_NONE,
            dw_union_choice: WTD_CHOICE_FILE,
            p_info: &mut file_info as *mut _ as *mut c_void,
            dw_state_action: WTD_STATEACTION_VERIFY,
            h_wvt_state_data: std::ptr::null_mut(),
            pwsz_url_reference: std::ptr::null_mut(),
            dw_prov_flags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
            dw_ui_context: 0,
            p_signature_settings: std::ptr::null_mut(),
        };

        let status = (api.win_verify_trust)(
            invalid_hwnd,
            &mut action_guid,
            &mut trust_data as *mut _ as *mut c_void,
        );
        let chain_ok = status == 0 && has_valid_cert_chain(api, trust_data.h_wvt_state_data);

        trust_data.dw_state_action = WTD_STATEACTION_CLOSE;
        let _ = (api.win_verify_trust)(
            invalid_hwnd,
            &mut action_guid,
            &mut trust_data as *mut _ as *mut c_void,
        );

        if chain_ok {
            return true;
        }

        // Fallback to Windows catalog signature verification (for OS binaries like svchost.exe)
        verify_catalog_signature(api, path, &path_w)
    }
}

/// Checks whether a path is located in volatile / cheat-associated directories
pub fn is_volatile_directory(path: &str) -> bool {
    let lower = path.replace('/', "\\").to_lowercase();

    // Check writable Windows staging folders BEFORE excluding :\windows\
    if lower.contains("\\windows\\temp\\")
        || lower.contains("\\windows\\tasks\\")
        || lower.contains("\\windows\\tracing\\")
        || lower.contains("\\windows\\debug\\")
    {
        return true;
    }

    // Exclude trusted system folders
    if lower.contains(":\\program files")
        || lower.contains(":\\program files (x86)")
        || lower.contains(":\\windows\\")
    {
        return false;
    }

    // Temporary, Downloads, Desktop, Public folders and staging directories with write permissions
    if lower.contains("\\downloads\\")
        || lower.contains("\\pobrane\\")
        || lower.contains("\\temp\\")
        || lower.contains("\\tmp\\")
        || lower.contains("\\desktop\\")
        || lower.contains("\\pulpit\\")
        || lower.contains("\\inetcache\\")
        || lower.contains("\\users\\public\\")
        || lower.contains("\\perflogs\\")
    {
        return true;
    }

    // Files executed directly from the root of a user profile (e.g. C:\Users\User\cheat.exe)
    if let Some(pos) = lower.find("\\users\\") {
        let after_users = &lower[pos + 7..];
        if let Some(first_slash) = after_users.find('\\') {
            let user_sub = &after_users[first_slash + 1..];
            // If there is no further slash, the file resides directly in C:\Users\<user>\
            if !user_sub.contains('\\') {
                return true;
            }
        }
    }

    false
}

/// Checks whether a file is masquerading as a critical Windows system process
pub fn is_fake_system_executable(path: &str) -> Option<&'static str> {
    let clean = path.replace('/', "\\");
    let mut trimmed = clean.trim();
    if trimmed.starts_with(r"\\?\") || trimmed.starts_with(r"\??\") {
        trimmed = &trimmed[4..];
    }
    let lower = trimmed.to_lowercase();
    let path_obj = Path::new(&lower);
    let file_name = path_obj.file_name().and_then(|n| n.to_str())?;
    let parent_str = path_obj
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("")
        .trim_end_matches('\\');

    let sys_root = system_root().to_lowercase();
    let sys32 = format!("{}\\system32", sys_root);
    let syswow64 = format!("{}\\syswow64", sys_root);
    let winsxs_prefix = format!("{}\\winsxs\\", sys_root);

    let fake_targets: &[(&str, bool)] = &[
        ("svchost.exe", false),
        ("csrss.exe", false),
        ("lsass.exe", false),
        ("smss.exe", false),
        ("services.exe", false),
        ("winlogon.exe", false),
        ("taskhostw.exe", false),
        ("explorer.exe", true), // explorer.exe legitimately lives directly in %SystemRoot%
        ("runtimebroker.exe", false),
        ("dwm.exe", false),
        ("conhost.exe", false),
        ("spoolsv.exe", false),
        ("audiodg.exe", false),
        ("fontdrvhost.exe", false),
        ("sihost.exe", false),
        ("smartscreen.exe", false),
        ("taskmgr.exe", false),
        ("securityhealthservice.exe", false),
    ];

    for &(target_exe, allow_sysroot) in fake_targets {
        if file_name == target_exe {
            let is_legit = parent_str == sys32
                || parent_str == syswow64
                || (allow_sysroot && parent_str == sys_root)
                || parent_str.starts_with(&winsxs_prefix);
            if !is_legit {
                return Some(target_exe);
            }
        }
    }

    None
}

const MAX_SCANNER_BINARY_SIZE: u64 = 100 * 1024 * 1024; // 100 MB upper bound

struct CurrentScannerIdentity {
    canon_path: Option<PathBuf>,
    stripped_path: Option<String>,
    file_size: Option<u64>,
    sha256: Option<[u8; 32]>,
}

static CURRENT_SCANNER_INFO: OnceLock<CurrentScannerIdentity> = OnceLock::new();

fn compute_file_sha256(path: &Path) -> Option<[u8; 32]> {
    let meta = path.metadata().ok()?;
    if meta.len() == 0 || meta.len() > MAX_SCANNER_BINARY_SIZE {
        return None;
    }
    let mut file = File::open(path).ok()?;
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_SCANNER_BINARY_SIZE {
            return None;
        }
        hasher.update(&buf[..n]);
    }
    Some(hasher.finalize().into())
}

fn get_current_scanner_identity() -> &'static CurrentScannerIdentity {
    CURRENT_SCANNER_INFO.get_or_init(|| {
        if let Ok(curr) = std::env::current_exe() {
            let canon = curr.canonicalize().ok().unwrap_or_else(|| curr.clone());
            let canon_str = canon.to_string_lossy().to_string();
            let stripped = canon_str
                .strip_prefix(r"\\?\")
                .unwrap_or(&canon_str)
                .to_string();
            let file_size = curr.metadata().ok().map(|m| m.len());
            let sha256 = compute_file_sha256(&curr);
            CurrentScannerIdentity {
                canon_path: Some(canon),
                stripped_path: Some(stripped),
                file_size,
                sha256,
            }
        } else {
            CurrentScannerIdentity {
                canon_path: None,
                stripped_path: None,
                file_size: None,
                sha256: None,
            }
        }
    })
}

/// Cryptographic and canonical-path verification ensuring the specified file is the authentic
/// running Grind Scanner binary. Prevents evasion via renaming cheats or embedding fake strings.
pub fn is_authentic_scanner_executable(path_or_name: &str) -> bool {
    let clean = path_or_name.trim().replace('/', "\\");
    let clean_stripped = clean
        .strip_prefix(r"\\?\")
        .or_else(|| clean.strip_prefix(r"\??\"))
        .unwrap_or(&clean);

    let target_path = Path::new(clean_stripped);
    let identity = get_current_scanner_identity();

    // 1. Compare canonical path against current_exe()
    if let Some(ref curr_canon) = identity.canon_path {
        if let Ok(target_canon) = target_path.canonicalize() {
            if target_canon == *curr_canon {
                return true;
            }
        }
    }

    if let Some(ref curr_stripped) = identity.stripped_path {
        if clean_stripped.eq_ignore_ascii_case(curr_stripped) && target_path.is_file() {
            return true;
        }
    }

    // 2. Compare SHA-256 hash against current_exe() (with strict size check <= 100 MB)
    if let (Some(expected_size), Some(expected_hash)) = (identity.file_size, identity.sha256) {
        if target_path.is_file() {
            if let Ok(meta) = target_path.metadata() {
                if meta.len() == expected_size && meta.len() <= MAX_SCANNER_BINARY_SIZE {
                    if let Some(target_hash) = compute_file_sha256(target_path) {
                        if target_hash == expected_hash {
                            return true;
                        }
                    }
                }
            }
        }
    }

    false
}

/// Checks whether a path / filename belongs to trusted tools, game platforms, or anticheats.
/// Protected against masquerading (Anti-Masquerading):
/// If a file is in a volatile directory (Desktop, Downloads, Temp) or is an unsigned PE file,
/// it will NEVER be considered trusted!
pub fn is_whitelisted_executable(path_or_name: &str) -> bool {
    let clean = path_or_name.replace('/', "\\");
    let lower = clean.to_lowercase();

    // 1. Check if it is the authentic running Grind Scanner instance (canonical path / SHA-256)
    if is_authentic_scanner_executable(&clean) {
        return true;
    }

    // 2. Masquerading protection:
    // Files in Desktop, Downloads, Temp, or writable Windows staging folders are NEVER trusted
    if is_volatile_directory(&lower) {
        return false;
    }

    // 3. If the file exists on disk as a PE binary (.exe / .dll), it must have a valid Authenticode signature
    let path = Path::new(path_or_name);
    if path.is_file() && !is_pe_signed(path) {
        return false;
    }

    // 4. Official Windows API set system libraries (.dll) and legitimate Windows/Office components
    if (lower.starts_with("api-ms-win-") && lower.ends_with(".dll"))
        || (lower.starts_with("ext-ms-win-") && lower.ends_with(".dll"))
        || lower == "webview2loader.dll"
        || lower == "loguploader.dll"
        || lower == "onedrivepatcher.exe"
    {
        return true;
    }

    let is_binary_name = lower.ends_with(".exe") || lower.ends_with(".dll") || lower.ends_with(".jar") || lower.ends_with(".pf");

    // 5. Legitimate anticheats (must reside in Program Files, game directory or be an official FriendlyAppName in MuiCache)
    let is_anticheat_name = lower.contains("easyanticheat")
        || lower.contains("easy anti-cheat")
        || lower.contains("easy anti cheat")
        || lower.contains("battleye")
        || lower.contains("vanguard")
        || lower.contains("faceit")
        || lower.contains("ricochet")
        || lower.contains("punkbuster");

    if is_anticheat_name {
        // If binary file (.exe/.dll/.jar/.pf), MUST originate from an official installation folder!
        if is_binary_name {
            if lower.contains(":\\") {
                return (lower.contains("program files")
                    || lower.contains("steamapps")
                    || lower.contains("epic games")
                    || lower.contains("origin games")
                    || lower.contains("ubisoft"))
                    && !is_volatile_directory(&lower);
            }
            // A bare file name without an installation path CANNOT be automatically trusted (masquerading risk)
            return false;
        }
        // Text description / metadata (e.g. MuiCache FriendlyAppName "Easy Anti-Cheat Bootstrapper")
        return true;
    }

    // 6. Games and platforms containing substrings prone to confusion with cheats (e.g. "Grim Dawn" containing "grim")
    if lower.contains("grim dawn") || lower.contains("tomb raider") || lower.contains("apex") {
        if lower.contains(":\\") {
            return (lower.contains("steamapps") || lower.contains("program files") || lower.contains("epic games") || lower.contains("origin"))
                && !is_volatile_directory(&lower);
        }
        // Bare filename (e.g. "apex.exe" on Desktop) cannot be whitelisted
        return false;
    }

    // 7. Official game distribution platforms (only in Program Files)
    if (lower.contains("steamapps")
        || lower.contains("epic games")
        || lower.contains("riot client")
        || lower.contains("gog galaxy")
        || lower.contains("ubisoft connect")
        || lower.contains("ea desktop")
        || lower.contains("ea games")
        || lower.contains("origin.exe")
        || lower.contains("start_protected_game.exe"))
        && lower.contains("program files")
    {
        return true;
    }

    false
}

/// Checks if a cheat keyword appears in a path or filename on a word/token boundary.
/// Prevents collisions such as:
/// - "weedclient" -> "dclient" (false match due to 'e' before 'dclient')
/// - "downloadclient" -> "dclient" (false match due to 'd')
/// - "sakura" -> "kura" (false match due to 'a')
/// - "evaporate" -> "vape"
/// - "fabric-loader" -> "loader"
pub fn is_cheat_keyword_match(path_or_name: &str, keyword: &str) -> bool {
    if keyword.is_empty() {
        return false;
    }

    let lower = path_or_name.to_lowercase();
    let kw = keyword.to_lowercase();

    let mut start = 0;
    while start < lower.len() {
        let Some(pos) = lower[start..].find(&kw) else {
            break;
        };
        let abs_pos = start + pos;
        let end_pos = abs_pos + kw.len();
        let next_step = lower[abs_pos..]
            .chars()
            .next()
            .map_or(1, |c| c.len_utf8());

        // 1. Character before keyword: cannot be an ASCII letter (e.g. 'e' in 'weedclient' disqualifies 'dclient')
        let prefix_char = if abs_pos > 0 {
            lower[..abs_pos].chars().next_back()
        } else {
            None
        };

        let prefix_ok = match prefix_char {
            Some(c) => !c.is_ascii_alphabetic(),
            None => true,
        };

        if !prefix_ok {
            start = abs_pos + next_step;
            continue;
        }

        // 2. Character after keyword:
        let suffix_char = lower[end_pos..].chars().next();
        let suffix_ok = match suffix_char {
            Some(c) => {
                // Allowed: separators, digits (versions e.g. vape4, dclient1.21), end of name
                if !c.is_ascii_alphabetic() {
                    true
                } else if kw == "inject" || kw == "destruct" || kw == "clean" {
                    // For base words like "inject", "destruct", "clean", allow grammatical extensions
                    true
                } else if (kw == "vape" || kw == "kura" || kw == "drip") && (c == 'v' || c == 'l') {
                    // e.g. vapev4, driplite
                    true
                } else {
                    false
                }
            }
            None => true,
        };

        if prefix_ok && suffix_ok {
            // 3. Apply benign exclusions ONLY to the matched path segment / basename
            // (never the full path, so e.g. \Downloads\my_loader.exe still matches "loader")
            let seg_start = lower[..abs_pos]
                .rfind(|c| c == '\\' || c == '/')
                .map_or(0, |i| i + 1);
            let seg_end = lower[end_pos..]
                .find(|c| c == '\\' || c == '/')
                .map_or(lower.len(), |i| end_pos + i);
            let segment = &lower[seg_start..seg_end];

            if kw == "loader"
                && (segment.contains("fabric-loader")
                    || segment.contains("forge-loader")
                    || segment.contains("neoforge")
                    || segment.contains("download")
                    || segment.contains("webview")
                    || segment.contains("vulkan"))
            {
                start = abs_pos + next_step;
                continue;
            }
            if kw == "cleaner"
                && (segment.contains("diskcleaner")
                    || segment.contains("windowscleaner")
                    || segment.contains("systemcleaner")
                    || segment.contains("ccleaner"))
            {
                start = abs_pos + next_step;
                continue;
            }
            if kw == "kura" && segment.contains("sakura") {
                start = abs_pos + next_step;
                continue;
            }
            if kw == "vape" && segment.contains("evaporat") {
                start = abs_pos + next_step;
                continue;
            }

            return true;
        }

        start = abs_pos + next_step;
    }

    false
}

/// Formats standard SystemTime into human-readable local date and time (with relative elapsed time)
pub fn format_system_time(st: SystemTime) -> String {
    let utc_dt: chrono::DateTime<chrono::Utc> = st.into();
    let local_dt: chrono::DateTime<chrono::Local> = utc_dt.with_timezone(&chrono::Local);
    let formatted = local_dt.format("%Y-%m-%d %H:%M:%S").to_string();

    let elapsed_str = match st.elapsed() {
        Ok(d) => {
            let secs = d.as_secs();
            let days = secs / 86400;
            let hours = (secs % 86400) / 3600;
            let mins = (secs % 3600) / 60;
            if days > 0 {
                format!(" ({}d {}h temu)", days, hours)
            } else if hours > 0 {
                format!(" ({}h {}m temu)", hours, mins)
            } else if mins > 0 {
                format!(" ({}m temu)", mins)
            } else {
                " (przed chwilą)".to_string()
            }
        }
        Err(_) => String::new(),
    };

    format!("{}{}", formatted, elapsed_str)
}

/// Converts Windows FILETIME (100ns intervals since 1601) to human-readable local date and time
pub fn format_filetime(ft: u64) -> Option<String> {
    const WINDOWS_TICK: u64 = 10_000_000;
    const SEC_TO_UNIX_EPOCH: u64 = 11_644_473_600;
    const TICKS_TO_UNIX_EPOCH: u64 = SEC_TO_UNIX_EPOCH * WINDOWS_TICK;

    if ft < TICKS_TO_UNIX_EPOCH {
        return None;
    }

    let ticks = ft - TICKS_TO_UNIX_EPOCH;
    let secs = ticks / WINDOWS_TICK;
    let nanos = (ticks % WINDOWS_TICK) * 100;

    let secs_i64 = i64::try_from(secs).ok()?;
    let utc_dt = chrono::DateTime::from_timestamp(secs_i64, nanos as u32)?;
    let local_dt: chrono::DateTime<chrono::Local> = utc_dt.with_timezone(&chrono::Local);
    let formatted = local_dt.format("%Y-%m-%d %H:%M:%S").to_string();

    let now_secs = chrono::Utc::now().timestamp().max(0) as u64;
    let elapsed_str = if now_secs >= secs {
        let diff = now_secs - secs;
        let days = diff / 86400;
        let hours = (diff % 86400) / 3600;
        let mins = (diff % 3600) / 60;
        if days > 0 {
            format!(" ({}d {}h temu)", days, hours)
        } else if hours > 0 {
            format!(" ({}h {}m temu)", hours, mins)
        } else if mins > 0 {
            format!(" ({}m temu)", mins)
        } else {
            " (przed chwilą)".to_string()
        }
    } else {
        String::new()
    };

    Some(format!("{}{}", formatted, elapsed_str))
}

/// Returns estimated system boot time as a Unix timestamp (UTC seconds)
pub fn get_boot_unix_timestamp() -> u64 {
    let uptime_ms = unsafe {
        windows_sys::Win32::System::SystemInformation::GetTickCount64()
    };
    let uptime_secs = uptime_ms / 1000;
    let now_secs = chrono::Utc::now().timestamp().max(0) as u64;
    now_secs.saturating_sub(uptime_secs)
}

/// Converts Windows FILETIME (100ns intervals since 1601) to Unix timestamp (UTC seconds)
pub fn filetime_to_unix_secs(ft: u64) -> Option<u64> {
    const WINDOWS_TICK: u64 = 10_000_000;
    const SEC_TO_UNIX_EPOCH: u64 = 11_644_473_600;
    const TICKS_TO_UNIX_EPOCH: u64 = SEC_TO_UNIX_EPOCH * WINDOWS_TICK;

    if ft < TICKS_TO_UNIX_EPOCH {
        return None;
    }

    let ticks = ft - TICKS_TO_UNIX_EPOCH;
    Some(ticks / WINDOWS_TICK)
}

/// Checks if a given FILETIME indicates execution in the current system session (since Windows boot)
pub fn was_executed_in_current_session(ft: u64) -> bool {
    if let Some(exec_secs) = filetime_to_unix_secs(ft) {
        let boot_secs = get_boot_unix_timestamp();
        let now_secs = chrono::Utc::now().timestamp().max(0) as u64;
        // Allow 60s before boot and 5 minutes into future for NTP clock skew
        exec_secs >= boot_secs.saturating_sub(60) && exec_secs <= now_secs.saturating_add(300)
    } else {
        false
    }
}

/// Checks if SystemTime falls within the current system session (since Windows boot)
pub fn is_system_time_in_current_session(st: SystemTime) -> bool {
    let now = SystemTime::now();
    if let Ok(elapsed) = now.duration_since(st) {
        let uptime_ms = unsafe {
            windows_sys::Win32::System::SystemInformation::GetTickCount64()
        };
        let uptime_secs = uptime_ms / 1000;
        elapsed.as_secs() <= uptime_secs.saturating_add(60)
    } else if let Ok(ahead) = st.duration_since(now) {
        // Allow up to 5 minutes of future clock skew
        ahead.as_secs() <= 300
    } else {
        false
    }
}

/// Checks if a Prefetch file associated with the given executable exists in %SystemRoot%\Prefetch
/// and returns the most recently modified Prefetch timestamp along with current session status.
pub fn check_prefetch_for_executable(exe_name: &str) -> Option<(u64, bool)> {
    let prefetch_dir = PathBuf::from(system_root()).join("Prefetch");
    if !prefetch_dir.is_dir() {
        return None;
    }

    let clean_exe = exe_name.trim();
    if clean_exe.is_empty() {
        return None;
    }
    // Windows Prefetch truncates executable names to 29 characters before the '-<HASH>.pf' suffix
    let truncated_exe: String = clean_exe.to_uppercase().chars().take(29).collect();
    let prefix = format!("{}-", truncated_exe);

    let mut best: Option<(u64, bool)> = None;

    if let Ok(entries) = std::fs::read_dir(&prefetch_dir) {
        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().to_uppercase();
            if fname.starts_with(&prefix) && fname.ends_with(".PF") {
                if let Ok(meta) = entry.metadata() {
                    if let Ok(mod_time) = meta.modified() {
                        if let Ok(dur) = mod_time.duration_since(std::time::UNIX_EPOCH) {
                            const TICKS_TO_UNIX_EPOCH: u64 = 11_644_473_600 * 10_000_000;
                            let ft = TICKS_TO_UNIX_EPOCH
                                .saturating_add(dur.as_secs().saturating_mul(10_000_000))
                                .saturating_add(dur.subsec_nanos() as u64 / 100);
                            let is_current = is_system_time_in_current_session(mod_time);
                            if best.is_none_or(|(best_ft, _)| ft > best_ft) {
                                best = Some((ft, is_current));
                            }
                        }
                    }
                }
            }
        }
    }

    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_fake_system_executable_hardening() {
        assert_eq!(is_fake_system_executable(r"C:\Users\admin\Desktop\svchost.exe"), Some("svchost.exe"));
        assert_eq!(is_fake_system_executable("C:/Users/admin/Downloads/explorer.exe"), Some("explorer.exe"));
        assert_eq!(is_fake_system_executable(r"\\?\C:\Users\admin\AppData\Local\Temp\taskmgr.exe"), Some("taskmgr.exe"));
        assert_eq!(is_fake_system_executable(r"\??\C:\Users\Public\conhost.exe"), Some("conhost.exe"));
        assert_eq!(is_fake_system_executable(r"C:\PerfLogs\spoolsv.exe"), Some("spoolsv.exe"));
        assert_eq!(is_fake_system_executable(r"C:\Windows\Temp\explorer.exe"), Some("explorer.exe"));
        assert_eq!(is_fake_system_executable(r"C:\Users\admin\Desktop\windows\syswow64\svchost.exe"), Some("svchost.exe"));

        // Genuine Windows system locations
        assert_eq!(is_fake_system_executable(r"C:\Windows\System32\svchost.exe"), None);
        assert_eq!(is_fake_system_executable(r"C:\Windows\SysWOW64\svchost.exe"), None);
        assert_eq!(is_fake_system_executable(r"C:\Windows\explorer.exe"), None);
        assert_eq!(is_fake_system_executable(r"C:\Windows\System32\taskmgr.exe"), None);
        assert_eq!(is_fake_system_executable(r"C:\Windows\WinSxS\amd64_microsoft-windows-explorer\explorer.exe"), None);
    }

    #[test]
    fn test_is_whitelisted_executable_anti_masquerading() {
        // Bare filename without an installation path cannot be trusted
        assert!(!is_whitelisted_executable("easyanticheat.exe"));
        assert!(!is_whitelisted_executable("battleye.exe"));
        assert!(!is_whitelisted_executable("apex.exe"));
        assert!(!is_whitelisted_executable("grim dawn.exe"));

        // proc-macro naming must NOT bypass detection
        assert!(!is_whitelisted_executable(r"C:\Users\admin\Downloads\proc_macro_cheat.exe"));
        assert!(!is_whitelisted_executable("proc-macro-loader.exe"));

        // Files in volatile folders (Desktop, Downloads, Temp, Public, Windows\Temp, Windows\Tasks) are ALWAYS rejected
        assert!(!is_whitelisted_executable(r"C:\Users\admin\Desktop\EasyAntiCheat.exe"));
        assert!(!is_whitelisted_executable(r"C:\Users\admin\Downloads\Apex.exe"));
        assert!(!is_whitelisted_executable(r"C:\Users\Public\BattlEye.exe"));
        assert!(!is_whitelisted_executable(r"C:\Windows\Tasks\easyanticheat.exe"));
        assert!(!is_whitelisted_executable(r"C:\Windows\Temp\easyanticheat.exe"));

        // Official installations in Program Files
        assert!(is_whitelisted_executable(r"C:\Program Files (x86)\EasyAntiCheat\EasyAntiCheat.exe"));
        assert!(is_whitelisted_executable(r"C:\Program Files\Epic Games\Fortnite\FortniteGame\Binaries\Win64\EasyAntiCheat\EasyAntiCheat_EOS_Setup.exe"));

        // MuiCache FriendlyAppName (descriptive text, not a binary file)
        assert!(is_whitelisted_executable("Easy Anti-Cheat Bootstrapper"));
    }

    #[test]
    fn test_is_volatile_directory() {
        // Legitimate per-user installation folders in AppData
        assert!(!is_volatile_directory(r"C:\Users\User\AppData\Local\Dawn\Dawn (Feather)\Dawn (Feather).exe"));
        assert!(!is_volatile_directory(r"C:\Users\User\AppData\Local\Discord\app-1.0.9171\Discord.exe"));
        assert!(!is_volatile_directory(r"C:\Users\User\AppData\Roaming\Spotify\Spotify.exe"));
        assert!(!is_volatile_directory(r"C:\Program Files\Steam\steam.exe"));

        // Volatile directories including writable Windows staging folders
        assert!(is_volatile_directory(r"C:\Users\User\Desktop\cheat.exe"));
        assert!(is_volatile_directory(r"C:\Users\User\Downloads\cheat.exe"));
        assert!(is_volatile_directory(r"C:\Users\User\AppData\Local\Temp\cheat.exe"));
        assert!(is_volatile_directory(r"C:\Users\Public\cheat.exe"));
        assert!(is_volatile_directory(r"C:\PerfLogs\driver.sys"));
        assert!(is_volatile_directory(r"C:\Users\User\cheat.exe")); // directly in user profile root
        assert!(is_volatile_directory(r"C:\Windows\Temp\stage.exe"));
        assert!(is_volatile_directory(r"C:\Windows\Tasks\stage.exe"));
        assert!(is_volatile_directory(r"C:\Windows\Tracing\stage.exe"));
        assert!(is_volatile_directory(r"C:\Windows\Debug\stage.exe"));
    }

    #[test]
    fn test_cheat_keyword_match_segment_exclusions() {
        assert!(!is_cheat_keyword_match("C:\\Users\\User\\Downloads\\my_loader.exe", ""));
        assert!(is_cheat_keyword_match("C:\\Users\\User\\Downloads\\my_loader.exe", "loader"));
        assert!(!is_cheat_keyword_match("C:\\Users\\User\\Downloads\\fabric-loader-0.15.jar", "loader"));
        assert!(!is_cheat_keyword_match("C:\\Users\\User\\Downloads\\ccleaner.exe", "cleaner"));
        assert!(is_cheat_keyword_match("C:\\Users\\User\\Downloads\\vape_cleaner.exe", "cleaner"));
    }

    #[test]
    fn test_resolve_known_folder_guid_downloads() {
        let resolved = resolve_known_folder_guid("{374de290-123f-4565-9164-39c4925e467b}\\cheat.exe");
        assert!(resolved.to_lowercase().ends_with("\\downloads\\cheat.exe"));
    }

    #[test]
    fn test_grind_scanner_self_authentication_and_anti_masquerading() {
        // 1. Current test/scanner process is always authentic
        if let Ok(curr) = std::env::current_exe() {
            let curr_str = curr.to_string_lossy().to_string();
            if curr_str.to_lowercase().contains("grind_scanner") {
                assert!(is_authentic_scanner_executable(&curr_str));
                assert!(is_whitelisted_executable(&curr_str));
            }
        }

        // 2. Masquerading: fake file named grind_scanner.exe on Desktop (does not match current binary)
        // MUST be rejected and CANNOT be whitelisted!
        assert!(!is_authentic_scanner_executable(r"C:\Users\admin\Desktop\fake_nonexistent_grind_scanner.exe"));
        assert!(!is_whitelisted_executable(r"C:\Users\admin\Desktop\fake_nonexistent_grind_scanner.exe"));
    }

    #[test]
    fn test_winverifytrust_signed_system_binary_and_fake_pe_rejection() {
        let kernel32 = PathBuf::from(format!("{}\\System32\\kernel32.dll", system_root()));
        if kernel32.is_file() {
            assert!(
                is_pe_signed(&kernel32),
                "Authentic Microsoft-signed kernel32.dll must pass WinVerifyTrust + cert chain >= 2 check"
            );
        }

        // Fake PE with non-zero Security Directory bytes (would have bypassed the old fake header check!)
        let fake_pe = std::env::temp_dir().join("grind_scanner_fake_signed_test.dll");
        let mut bytes = vec![0u8; 512];
        bytes[0] = b'M';
        bytes[1] = b'Z';
        bytes[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x80 + 24..0x80 + 26].copy_from_slice(&0x20Bu16.to_le_bytes()); // PE32+
        bytes[0x80 + 24 + 144..0x80 + 24 + 148].copy_from_slice(&0x200u32.to_le_bytes()); // fake cert_rva
        bytes[0x80 + 24 + 148..0x80 + 24 + 152].copy_from_slice(&0x100u32.to_le_bytes()); // fake cert_size
        let _ = std::fs::write(&fake_pe, &bytes);
        assert!(
            !is_pe_signed(&fake_pe),
            "Spoofed PE with fake non-zero Security Directory must fail WinVerifyTrust"
        );
        let _ = std::fs::remove_file(&fake_pe);
    }
}

