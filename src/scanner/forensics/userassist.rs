use crate::report::{FindingCategory, ScanFinding, ScanReport, VerdictLevel};
use std::collections::HashSet;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_USERS,
    KEY_READ, REG_BINARY,
};

const ERROR_SUCCESS: u32 = 0;
const ERROR_MORE_DATA: u32 = 234;
const ERROR_NO_MORE_ITEMS: u32 = 259;

/// Decodes ROT-13 encoded string (used by Windows UserAssist)
pub fn decode_rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='m' | 'A'..='M' => ((c as u8) + 13) as char,
            'n'..='z' | 'N'..='Z' => ((c as u8) - 13) as char,
            _ => c,
        })
        .collect()
}

pub fn scan_userassist(report: &mut ScanReport) {
    let mut reported_paths = HashSet::new();

    // 1. Scan current user hive (HKCU)
    scan_userassist_root(
        HKEY_CURRENT_USER,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist",
        &mut reported_paths,
        report,
    );

    // 2. Scan all loaded user SIDs under HKEY_USERS (covers UAC-elevated admin vs standard user sessions)
    unsafe {
        let mut sid_index = 0u32;
        let mut sid_name = [0u16; 256];
        loop {
            let mut sid_len = sid_name.len() as u32;
            let ret = RegEnumKeyExW(
                HKEY_USERS,
                sid_index,
                sid_name.as_mut_ptr(),
                &mut sid_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            if ret == ERROR_NO_MORE_ITEMS {
                break;
            }
            sid_index += 1;
            if ret != ERROR_SUCCESS {
                continue;
            }

            let sid_str = String::from_utf16_lossy(&sid_name[..sid_len as usize]);
            let sid_lower = sid_str.to_lowercase();
            if sid_lower.ends_with("_classes") {
                continue;
            }

            let subpath = format!(
                "{}\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist",
                sid_str
            );
            scan_userassist_root(HKEY_USERS, &subpath, &mut reported_paths, report);
        }
    }
}

fn scan_userassist_root(
    hive: HKEY,
    subpath: &str,
    reported_paths: &mut HashSet<String>,
    report: &mut ScanReport,
) {
    let base_key: Vec<u16> = format!("{}\0", subpath).encode_utf16().collect();

    unsafe {
        let mut h_base = std::ptr::null_mut();
        if RegOpenKeyExW(hive, base_key.as_ptr(), 0, KEY_READ, &mut h_base) != ERROR_SUCCESS {
            return;
        }

        let mut guid_index = 0u32;
        let mut guid_name = [0u16; 128];

        loop {
            let mut guid_len = guid_name.len() as u32;
            let ret = RegEnumKeyExW(
                h_base,
                guid_index,
                guid_name.as_mut_ptr(),
                &mut guid_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            if ret == ERROR_NO_MORE_ITEMS {
                break;
            }
            guid_index += 1;
            if ret != ERROR_SUCCESS {
                continue;
            }

            let guid_str = String::from_utf16_lossy(&guid_name[..guid_len as usize]);
            scan_userassist_guid(h_base, &guid_str, reported_paths, report);
        }

        RegCloseKey(h_base);
    }
}

unsafe fn scan_userassist_guid(
    h_base: HKEY,
    guid: &str,
    reported_paths: &mut HashSet<String>,
    report: &mut ScanReport,
) {
    let count_subpath: Vec<u16> = format!("{}\\{}\0", guid, "Count")
        .encode_utf16()
        .collect();

    unsafe {
        let mut h_count = std::ptr::null_mut();
        if RegOpenKeyExW(
            h_base,
            count_subpath.as_ptr(),
            0,
            KEY_READ,
            &mut h_count,
        ) != ERROR_SUCCESS
        {
            return;
        }

        let mut val_index = 0u32;
        let mut val_name = vec![0u16; 1024];
        let mut val_data = vec![0u8; 2048];
        let mut val_type = 0u32;

        let suspicious_triggers = [
            "vape", "drip", "ravenbplus", "raven_b", "ravenclient", "slinky", "kura", "autoclicker",
            "dopeclicker", "vroomclicker", "inject", "cheat", "processhacker", "string_cleaner",
            "vape_cleaner", "doomsday", "prestige", "imnotcheatingyouare", "marlow",
            "liquidbounce", "grimclient", "grim_client", "riseclient", "rise_client",
            "pulsarclient", "solarclient", "solar_client", "vengeance", "astralclient",
            "astral_client", "epstein", "calcium", "dclient", "dqrkis", "darkis", "trillium",
            "argonclient", "argon_client", "lvstrng", "noxx", "pulseclient", "pulse_client", "pulse-client",
            "22qq", "22qqclient", "22qq_client",
            "meraclient", "mera_client", "mera-client",
        ];

        loop {
            let mut val_len = val_name.len() as u32;
            let mut val_data_len = val_data.len() as u32;

            let ret = RegEnumValueW(
                h_count,
                val_index,
                val_name.as_mut_ptr(),
                &mut val_len,
                std::ptr::null_mut(),
                &mut val_type,
                val_data.as_mut_ptr(),
                &mut val_data_len,
            );

            if ret == ERROR_NO_MORE_ITEMS {
                break;
            }

            if ret == ERROR_MORE_DATA {
                // Resize buffer and retry the SAME val_index so large entries like UEME_CTLSESSION (~1612B) never abort enumeration
                let mut resized = false;
                if (val_data_len as usize) > val_data.len() && (val_data_len as usize) <= 1024 * 1024 {
                    val_data.resize(val_data_len as usize, 0);
                    resized = true;
                }
                if !resized && val_name.len() < 32768 {
                    val_name.resize(val_name.len() * 2, 0);
                    resized = true;
                }
                if resized {
                    continue;
                }
                val_index += 1;
                continue;
            }

            if ret != ERROR_SUCCESS {
                break;
            }

            val_index += 1;

            if val_type != REG_BINARY {
                continue;
            }

            let raw_name = String::from_utf16_lossy(&val_name[..val_len as usize]);
            let decoded_name = decode_rot13(&raw_name);
            if decoded_name.eq_ignore_ascii_case("UEME_CTLSESSION")
                || decoded_name.eq_ignore_ascii_case("UEME_CTLUSER")
            {
                continue;
            }

            let normalized = super::normalize_device_path(&decoded_name);
            let norm_lower = normalized.to_lowercase();

            let is_exec = norm_lower.ends_with(".exe")
                || norm_lower.ends_with(".jar")
                || norm_lower.ends_with(".dll")
                || norm_lower.ends_with(".bat")
                || norm_lower.ends_with(".cmd");

            // Skip trusted processes and anticheats
            if !super::is_whitelisted_executable(&norm_lower) {
                let data_len = (val_data_len as usize).min(val_data.len());
                // UserAssist binary structure:
                // Offset 4..8: Run count (u32)
                let run_count = if data_len >= 8 {
                    u32::from_le_bytes(val_data[4..8].try_into().unwrap_or([0; 4]))
                } else {
                    0
                };

                // Offset 60..68: Last execution timestamp (FILETIME u64)
                let (last_run, in_current_session) = if data_len >= 68 {
                    let ft = u64::from_le_bytes(val_data[60..68].try_into().unwrap_or([0; 8]));
                    (super::format_filetime(ft), super::was_executed_in_current_session(ft))
                } else {
                    (None, false)
                };

                // 1. Check for system process masquerading (ONLY in current system session)
                if let Some(fake_name) = super::is_fake_system_executable(&normalized) {
                    if in_current_session && reported_paths.insert(norm_lower.clone()) {
                        let mut finding = ScanFinding::new(
                            "Masqueraded System Process in Current Session (UserAssist)",
                            FindingCategory::WindowsForensics,
                            VerdictLevel::Warning,
                            format!("UserAssist records GUI execution of fake system executable during current session: {}", normalized),
                        )
                        .with_evidence("Program Path", normalized.clone())
                        .with_evidence("Masqueraded As", fake_name.to_string())
                        .with_evidence("Session Scope", "Bieżąca sesja systemu (od ostatniego startu PC)".to_string())
                        .with_evidence("Run Count", format!("{}x", run_count));

                        if let Some(ref lr) = last_run {
                            finding = finding.with_evidence("Last Executed", lr.clone());
                        }

                        report.add(finding);
                    }
                    continue;
                }

                // 2. Check cheat keywords (ONLY in current system session)
                let mut matched_trigger = false;
                for trigger in &suspicious_triggers {
                    if *trigger == "cheat" && norm_lower.contains("anti") {
                        continue;
                    }
                    if super::is_cheat_keyword_match(&norm_lower, trigger) {
                        // Ignore historical executions from before PC reboot
                        if !in_current_session {
                            matched_trigger = true;
                            break;
                        }

                        if reported_paths.insert(norm_lower.clone()) {
                            let title = "Active Cheat Execution in Current Session (UserAssist)";
                            let verdict = VerdictLevel::Detection;
                            let scope_desc = "Bieżąca sesja systemu (uruchomiony PO starcie PC)";

                            let mut finding = ScanFinding::new(
                                title,
                                FindingCategory::WindowsForensics,
                                verdict,
                                format!("UserAssist history records GUI execution of: {}", normalized),
                            )
                            .with_evidence("Program Path", normalized.clone())
                            .with_evidence("Matched Keyword", trigger.to_string())
                            .with_evidence("Session Scope", scope_desc.to_string())
                            .with_evidence("Run Count", format!("{}x", run_count));

                            if let Some(ref lr) = last_run {
                                finding = finding.with_evidence("Last Executed", lr.clone());
                            }

                            report.add(finding);
                        }
                        matched_trigger = true;
                        break;
                    }
                }

                // 3. Check volatile directories (Downloads, Temp, Desktop) - ONLY IN CURRENT SYSTEM SESSION!
                if !matched_trigger && in_current_session && is_exec && super::is_volatile_directory(&normalized) {
                    let file_path = std::path::Path::new(&normalized);
                    if !file_path.exists() {
                        if reported_paths.insert(norm_lower.clone()) {
                            let mut finding = ScanFinding::new(
                                "Deleted Executable Record in UserAssist (Potential Self-Destruct)",
                                FindingCategory::WindowsForensics,
                                VerdictLevel::Warning,
                                format!("UserAssist records GUI execution from volatile directory during current session, but file was deleted: {}", normalized),
                            )
                            .with_evidence("Program Path", normalized.clone())
                            .with_evidence("Disk Status", "File deleted / missing (Self-destruct trace)".to_string())
                            .with_evidence("Session Scope", "Bieżąca sesja systemu (od ostatniego startu PC)".to_string())
                            .with_evidence("Run Count", format!("{}x", run_count));

                            if let Some(ref lr) = last_run {
                                finding = finding.with_evidence("Last Executed", lr.clone());
                            }

                            report.add(finding);
                        }
                    } else if norm_lower.ends_with(".exe") || norm_lower.ends_with(".dll") {
                        if !super::is_pe_signed(file_path) {
                            if reported_paths.insert(norm_lower.clone()) {
                                let mut finding = ScanFinding::new(
                                    "Unsigned Executable Run in Current Session (UserAssist)",
                                    FindingCategory::WindowsForensics,
                                    VerdictLevel::Warning,
                                    format!("UserAssist records GUI execution of unsigned executable during current session: {}", normalized),
                                )
                                .with_evidence("Program Path", normalized.clone())
                                .with_evidence("Digital Signature", "None (Unsigned binary)".to_string())
                                .with_evidence("Session Scope", "Bieżąca sesja systemu (od ostatniego startu PC)".to_string())
                                .with_evidence("Run Count", format!("{}x", run_count));

                                if let Some(ref lr) = last_run {
                                    finding = finding.with_evidence("Last Executed", lr.clone());
                                }

                                report.add(finding);
                            }
                        }
                    }
                }
            }
        }

        RegCloseKey(h_count);
    }
}
