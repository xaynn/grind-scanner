use crate::report::{FindingCategory, ScanFinding, ScanReport, VerdictLevel};
use std::collections::HashSet;
use std::path::Path;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_CLASSES_ROOT,
    HKEY_CURRENT_USER, HKEY_USERS, KEY_READ, REG_EXPAND_SZ, REG_SZ,
};

const ERROR_MORE_DATA: u32 = 234;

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

/// Scans Windows Shell MuiCache cache
/// for executed cheats, cleaners, and tools, distinguishing current vs historical sessions.
pub fn scan_muicache(report: &mut ScanReport) {
    let mut reported_paths = HashSet::new();

    // 1. Check HKCU (most common and reliable location for current user)
    scan_muicache_at_key(
        HKEY_CURRENT_USER,
        "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache",
        "HKEY_CURRENT_USER",
        &mut reported_paths,
        report,
    );

    // 2. Check HKCR as fallback / classes extension
    scan_muicache_at_key(
        HKEY_CLASSES_ROOT,
        "Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache",
        "HKEY_CLASSES_ROOT",
        &mut reported_paths,
        report,
    );

    // 3. If scanner has elevated privileges, check user profiles under HKEY_USERS
    scan_all_users_muicache(&mut reported_paths, report);
}

fn scan_all_users_muicache(reported_paths: &mut HashSet<String>, report: &mut ScanReport) {
    unsafe {
        let mut h_users = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_USERS, [0u16].as_ptr(), 0, KEY_READ, &mut h_users) != 0 {
            return;
        }
        let _users_guard = HKeyGuard(h_users);

        let mut subkey_name = vec![0u16; 256];
        let mut index = 0u32;
        const MAX_SUBKEY_CHARS: usize = 4096;

        loop {
            let mut subkey_len = subkey_name.len() as u32;
            let ret = RegEnumKeyExW(
                h_users,
                index,
                subkey_name.as_mut_ptr(),
                &mut subkey_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );

            if ret == ERROR_MORE_DATA {
                if subkey_name.len() < MAX_SUBKEY_CHARS {
                    let new_len = (subkey_name.len() * 2).min(MAX_SUBKEY_CHARS);
                    subkey_name.resize(new_len, 0);
                    continue;
                }
                index += 1;
                continue;
            }

            if ret != 0 {
                break;
            }

            let actual_len = (subkey_len as usize).min(subkey_name.len());
            let sid_str = String::from_utf16_lossy(&subkey_name[..actual_len]);

            // Other users' MuiCache resides in HKEY_USERS\<SID>_Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache
            // Support both local/AD SIDs (S-1-5-21-) and Entra ID / Azure AD SIDs (S-1-12-1-)
            let is_user_classes_sid = (sid_str.starts_with("S-1-5-21-")
                || sid_str.starts_with("S-1-12-1-"))
                && sid_str.ends_with("_Classes");

            if is_user_classes_sid {
                let mui_subpath = format!(
                    "{}\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache",
                    sid_str
                );
                scan_muicache_at_key(
                    HKEY_USERS,
                    &mui_subpath,
                    &format!("HKEY_USERS\\{}", sid_str),
                    reported_paths,
                    report,
                );
            }

            index += 1;
        }
    }
}

fn scan_muicache_at_key(
    root: HKEY,
    subpath: &str,
    location_desc: &str,
    reported_paths: &mut HashSet<String>,
    report: &mut ScanReport,
) {
    let subpath_w: Vec<u16> = format!("{}\0", subpath).encode_utf16().collect();

    unsafe {
        let mut h_key = std::ptr::null_mut();
        if RegOpenKeyExW(root, subpath_w.as_ptr(), 0, KEY_READ, &mut h_key) != 0 {
            return;
        }
        let _key_guard = HKeyGuard(h_key);

        let suspicious_keywords = [
            "vape", "drip", "ravenbplus", "raven_b", "ravenclient", "slinky", "kura", "autoclicker",
            "dopeclicker", "vroomclicker", "inject", "cheat", "processhacker", "doomsday", "prestige",
            "imnotcheatingyouare", "marlow", "liquidbounce", "grimclient", "grim_client", "riseclient",
            "rise_client", "pulsarclient", "solarclient", "solar_client", "vengeance", "astralclient",
            "astral_client", "epstein", "calcium", "dclient", "dqrkis", "darkis", "trillium",
            "argonclient", "argon_client", "lvstrng", "noxx", "pulseclient", "pulse_client",
            "22qq", "meraclient", "cleaner", "wipe", "destruct", "self_destruct", "journal_clean",
        ];

        let mut val_index = 0u32;
        let mut val_name = vec![0u16; 2048];
        let mut val_data = vec![0u8; 2048];
        const MAX_NAME_CHARS: usize = 32_768;
        const MAX_DATA_BYTES: usize = 256 * 1024;

        loop {
            let mut val_len = val_name.len() as u32;
            let mut val_type = 0u32;
            let mut val_data_len = val_data.len() as u32;

            let ret = RegEnumValueW(
                h_key,
                val_index,
                val_name.as_mut_ptr(),
                &mut val_len,
                std::ptr::null_mut(),
                &mut val_type,
                val_data.as_mut_ptr(),
                &mut val_data_len,
            );

            if ret == ERROR_MORE_DATA {
                let mut resized = false;
                if (val_data_len as usize) > val_data.len()
                    && (val_data_len as usize) <= MAX_DATA_BYTES
                {
                    val_data.resize(val_data_len as usize, 0);
                    resized = true;
                }
                if (!resized || (val_len as usize) + 1 >= val_name.len())
                    && val_name.len() < MAX_NAME_CHARS
                {
                    let new_len = (val_name.len() * 2).min(MAX_NAME_CHARS);
                    val_name.resize(new_len, 0);
                    resized = true;
                }
                if resized {
                    continue;
                }
                val_index += 1;
                continue;
            }

            if ret != 0 {
                break;
            }

            let actual_name_len = (val_len as usize).min(val_name.len());
            let actual_data_len = (val_data_len as usize).min(val_data.len());
            let raw_name = String::from_utf16_lossy(&val_name[..actual_name_len]);

            // Extract clean path and property type (.FriendlyAppName / .ApplicationCompany)
            let (clean_raw_path, prop_kind) = parse_muicache_val_name(&raw_name);
            let normalized_path = super::normalize_device_path(&clean_raw_path);
            let norm_lower = normalized_path.to_lowercase();

            let file_name = Path::new(&normalized_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_lowercase();

            // Read value data (application display name or company)
            let data_str = parse_registry_string(val_type, &val_data[..actual_data_len]);
            let data_lower = data_str.to_lowercase();

            // Only whitelist based on the executable path itself (never attacker-controlled PE metadata like FriendlyAppName)
            let is_whitelisted =
                norm_lower.is_empty() || super::is_whitelisted_executable(&norm_lower);

            if !is_whitelisted {
                // 1. Check for system process masquerading (e.g. svchost.exe in Temp / Downloads)
                if let Some(fake_name) = super::is_fake_system_executable(&normalized_path) {
                    let file_exists = Path::new(&normalized_path).exists();
                    let mut in_current_session = false;

                    if file_exists {
                        if let Ok(meta) = std::fs::metadata(&normalized_path) {
                            for t in [meta.modified().ok(), meta.created().ok()].into_iter().flatten() {
                                if super::is_system_time_in_current_session(t) {
                                    in_current_session = true;
                                    break;
                                }
                            }
                        }
                    }

                    if !in_current_session && !file_name.is_empty() {
                        if let Some((_, is_curr_sess)) = check_prefetch_for_executable(&file_name) {
                            if is_curr_sess {
                                in_current_session = true;
                            }
                        }
                    }

                    // Ignore historical masquerading from before the last PC reboot
                    if in_current_session && reported_paths.insert(norm_lower.clone()) {
                        let status_desc = if file_exists {
                            "Plik wciąż obecny na dysku"
                        } else {
                            "Plik został usunięty z dysku po uruchomieniu (Anti-Forensics)"
                        };

                        let finding = ScanFinding::new(
                            "Masqueraded System Process Recorded in MuiCache",
                            FindingCategory::WindowsForensics,
                            VerdictLevel::Detection,
                            format!(
                                "Windows Shell MuiCache zarejestrował wykonanie pliku podszywającego się pod proces systemowy w bieżącej sesji: {}",
                                normalized_path
                            ),
                        )
                        .with_evidence("Program Path", normalized_path.clone())
                        .with_evidence("Masqueraded As", fake_name.to_string())
                        .with_evidence("Stan pliku", status_desc.to_string())
                        .with_evidence("Lokalizacja rejestru", location_desc.to_string());

                        report.add(finding);
                    }

                    val_index += 1;
                    continue;
                }

                // 2. Check cheat / cleaner keywords in path OR in display name (FriendlyAppName)
                for trigger in &suspicious_keywords {
                    // Anti false-positive: if keyword is "cheat" and name contains "anti", skip
                    if *trigger == "cheat" && (norm_lower.contains("anti") || data_lower.contains("anti")) {
                        continue;
                    }

                    if super::is_cheat_keyword_match(&norm_lower, trigger)
                        || super::is_cheat_keyword_match(&data_lower, trigger)
                    {
                        let file_exists = Path::new(&normalized_path).exists();

                        // Check execution time and correlation with current system session (excluding atime)
                        let mut in_current_session = false;
                        let mut time_evidence = None;

                        if file_exists {
                            if let Ok(meta) = std::fs::metadata(&normalized_path) {
                                let mod_time = meta.modified().ok();
                                let crt_time = meta.created().ok();

                                for t in [mod_time, crt_time].into_iter().flatten() {
                                    if super::is_system_time_in_current_session(t) {
                                        in_current_session = true;
                                        time_evidence = Some(super::format_system_time(t));
                                        break;
                                    }
                                }

                                if time_evidence.is_none() {
                                    if let Some(t) = mod_time.or(crt_time) {
                                        time_evidence = Some(super::format_system_time(t));
                                    }
                                }
                            }
                        }

                        // Korelacja z plikiem Prefetch (.pf)
                        if !in_current_session && !file_name.is_empty() {
                            if let Some((pf_ft, is_curr_sess)) = check_prefetch_for_executable(&file_name) {
                                if is_curr_sess {
                                    in_current_session = true;
                                    time_evidence = super::format_filetime(pf_ft);
                                } else if time_evidence.is_none() {
                                    time_evidence = super::format_filetime(pf_ft);
                                }
                            }
                        }

                        // Ignore historical executions from before PC reboot
                        if !in_current_session {
                            break;
                        }

                        if reported_paths.insert(norm_lower.clone()) {
                            let status_desc = if file_exists {
                                "Plik obecny na dysku"
                            } else {
                                "Plik usunięty w bieżącej sesji"
                            };
                            let scope_desc =
                                "Bieżąca sesja systemu (uruchomiony lub modyfikowany PO starcie PC)";
                            let title =
                                "Active Unauthorized Tool / Injector Executed in Current Session (MuiCache)";

                            let mut finding = ScanFinding::new(
                                title,
                                FindingCategory::WindowsForensics,
                                VerdictLevel::Detection,
                                format!(
                                    "Windows Shell MuiCache zarejestrował ślad wykonania aplikacji GUI w bieżącej sesji: {}",
                                    normalized_path
                                ),
                            )
                            .with_evidence("Program Path", normalized_path.clone())
                            .with_evidence("Stan na dysku", status_desc.to_string())
                            .with_evidence("Zakres czasowy sesji", scope_desc.to_string())
                            .with_evidence("Lokalizacja rejestru", location_desc.to_string())
                            .with_evidence("Matched Keyword", trigger.to_string());

                            if let Some(ref t_str) = time_evidence {
                                finding = finding.with_evidence(
                                    "Czas ostatniej aktywności / modyfikacji",
                                    t_str.clone(),
                                );
                            }

                            if !data_str.is_empty() && !data_str.starts_with('@') {
                                finding = finding.with_evidence(
                                    match prop_kind {
                                        MuiPropKind::FriendlyAppName => {
                                            "Nazwa aplikacji (FriendlyAppName)"
                                        }
                                        MuiPropKind::ApplicationCompany => {
                                            "Firma aplikacji (ApplicationCompany)"
                                        }
                                        MuiPropKind::DirectName => "Opis z rejestru",
                                    },
                                    data_str.clone(),
                                );
                            }

                            report.add(finding);
                        }
                        break;
                    }
                }
            }

            val_index += 1;
        }
    }
}

fn check_prefetch_for_executable(exe_name: &str) -> Option<(u64, bool)> {
    super::check_prefetch_for_executable(exe_name)
}

enum MuiPropKind {
    FriendlyAppName,
    ApplicationCompany,
    DirectName,
}

fn parse_muicache_val_name(val_name: &str) -> (String, MuiPropKind) {
    const FRIENDLY_SUFFIX: &str = ".friendlyappname";
    const COMPANY_SUFFIX: &str = ".applicationcompany";

    let lower = val_name.to_ascii_lowercase();
    if lower.ends_with(FRIENDLY_SUFFIX) {
        let cut = val_name.len() - FRIENDLY_SUFFIX.len();
        (val_name[..cut].to_string(), MuiPropKind::FriendlyAppName)
    } else if lower.ends_with(COMPANY_SUFFIX) {
        let cut = val_name.len() - COMPANY_SUFFIX.len();
        (val_name[..cut].to_string(), MuiPropKind::ApplicationCompany)
    } else {
        (val_name.to_string(), MuiPropKind::DirectName)
    }
}

fn parse_registry_string(val_type: u32, data: &[u8]) -> String {
    if (val_type == REG_SZ || val_type == REG_EXPAND_SZ) && data.len() >= 2 {
        let u16_len = data.len() / 2;
        let mut u16_chars = Vec::with_capacity(u16_len);
        for chunk in data.chunks_exact(2) {
            let ch = u16::from_le_bytes([chunk[0], chunk[1]]);
            if ch == 0 {
                break;
            }
            u16_chars.push(ch);
        }
        String::from_utf16_lossy(&u16_chars).trim().to_string()
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_muicache_val_name() {
        let (path, kind) = parse_muicache_val_name("C:\\Tools\\Vape.exe.FriendlyAppName");
        assert_eq!(path, "C:\\Tools\\Vape.exe");
        assert!(matches!(kind, MuiPropKind::FriendlyAppName));

        let (path_ci, kind_ci) = parse_muicache_val_name("C:\\Tools\\Vape.exe.friendlyappname");
        assert_eq!(path_ci, "C:\\Tools\\Vape.exe");
        assert!(matches!(kind_ci, MuiPropKind::FriendlyAppName));

        let (path2, kind2) = parse_muicache_val_name("C:\\Tools\\Test.exe.ApplicationCompany");
        assert_eq!(path2, "C:\\Tools\\Test.exe");
        assert!(matches!(kind2, MuiPropKind::ApplicationCompany));

        let (path3, kind3) = parse_muicache_val_name("C:\\Tools\\Direct.exe");
        assert_eq!(path3, "C:\\Tools\\Direct.exe");
        assert!(matches!(kind3, MuiPropKind::DirectName));
    }

    #[test]
    fn test_parse_registry_string() {
        let utf16_bytes: Vec<u8> = "Vape v4\0"
            .encode_utf16()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let parsed = parse_registry_string(REG_SZ, &utf16_bytes);
        assert_eq!(parsed, "Vape v4");
    }

    #[test]
    fn test_anticheat_whitelisted_by_path_not_friendly_name() {
        let legit_path = "c:\\program files\\ea games\\apex\\start_protected_game.exe";
        assert!(
            super::super::is_whitelisted_executable(legit_path),
            "Official Easy Anti-Cheat executable path should be whitelisted!"
        );

        let spoofed_cheat_path = "c:\\users\\player\\desktop\\vape.exe";
        assert!(
            !super::super::is_whitelisted_executable(spoofed_cheat_path),
            "Cheat on Desktop must NOT be whitelisted even if FriendlyAppName is spoofed!"
        );
    }
}
