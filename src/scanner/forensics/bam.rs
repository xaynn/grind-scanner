use crate::report::{FindingCategory, ScanFinding, ScanReport, VerdictLevel};
use std::collections::HashSet;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
    REG_BINARY,
};

const ERROR_SUCCESS: u32 = 0;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_MORE_DATA: u32 = 234;
const ERROR_NO_MORE_ITEMS: u32 = 259;

pub fn scan_bam(report: &mut ScanReport) {
    let candidate_roots = [
        ("BAM", "SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings"),
        ("BAM", "SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings"),
        ("DAM", "SYSTEM\\CurrentControlSet\\Services\\dam\\State\\UserSettings"),
        ("DAM", "SYSTEM\\CurrentControlSet\\Services\\dam\\UserSettings"),
    ];

    let mut reported_paths = HashSet::new();
    let mut any_access_denied = false;

    for &(source_label, root_str) in &candidate_roots {
        let bam_root: Vec<u16> = format!("{}\0", root_str).encode_utf16().collect();

        unsafe {
            let mut h_root = std::ptr::null_mut();
            let open_res = RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                bam_root.as_ptr(),
                0,
                KEY_READ,
                &mut h_root,
            );
            if open_res != ERROR_SUCCESS {
                if open_res == ERROR_ACCESS_DENIED {
                    any_access_denied = true;
                }
                continue;
            }

            // Iterate User SIDs under UserSettings
            let mut index = 0u32;
            let mut subkey_name = [0u16; 256];

            loop {
                let mut subkey_len = subkey_name.len() as u32;
                let ret = RegEnumKeyExW(
                    h_root,
                    index,
                    subkey_name.as_mut_ptr(),
                    &mut subkey_len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                );
                if ret == ERROR_NO_MORE_ITEMS {
                    break;
                }
                index += 1;
                if ret != ERROR_SUCCESS {
                    continue;
                }

                let sid_str = String::from_utf16_lossy(&subkey_name[..subkey_len as usize]);
                if scan_user_bam(h_root, source_label, &sid_str, &mut reported_paths, report) {
                    any_access_denied = true;
                }
            }

            RegCloseKey(h_root);
        }
    }

    if any_access_denied {
        report.add(
            ScanFinding::new(
                "BAM/DAM Registry Access Denied",
                FindingCategory::WindowsForensics,
                VerdictLevel::Information,
                "Reading one or more BAM/DAM UserSettings registry keys was denied (Win32 Err: 5). Run the scanner as Administrator for full execution history coverage.",
            )
            .with_evidence("Registry Path", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\{bam,dam}\\State\\UserSettings".to_string()),
        );
    }
}

/// Returns `true` if `ERROR_ACCESS_DENIED` was encountered.
unsafe fn scan_user_bam(
    h_root: HKEY,
    source_label: &str,
    sid: &str,
    reported_paths: &mut HashSet<String>,
    report: &mut ScanReport,
) -> bool {
    unsafe {
        let sid_w: Vec<u16> = format!("{}\0", sid).encode_utf16().collect();
        let mut h_user = std::ptr::null_mut();

        let open_res = RegOpenKeyExW(
            h_root,
            sid_w.as_ptr(),
            0,
            KEY_READ,
            &mut h_user,
        );
        if open_res != ERROR_SUCCESS {
            return open_res == ERROR_ACCESS_DENIED;
        }

        let mut val_index = 0u32;
        let mut val_name = vec![0u16; 1024];
        let mut val_data = vec![0u8; 256];
        let mut val_type = 0u32;

        let suspicious_names = [
            "vape", "drip", "ravenbplus", "raven_b", "ravenclient", "slinky", "kura", "autoclicker",
            "dopeclicker", "vroomclicker", "inject", "injector", "cheat", "processhacker", "cheatengine", "doomsday", "prestige",
            "imnotcheatingyouare", "marlow", "liquidbounce", "grimclient", "grim_client", "riseclient",
            "rise_client", "pulsarclient", "solarclient", "solar_client", "vengeance", "astralclient",
            "astral_client", "epstein", "calcium", "dclient", "dqrkis", "darkis", "trillium",
            "argonclient", "argon_client", "lvstrng", "noxx", "pulseclient", "pulse_client", "pulse-client",
            "22qq", "22qqclient", "22qq_client",
            "meraclient", "mera_client", "mera-client",
            "loader", "cleaner", "wipe", "destruct", "selfdestruct", "self_destruct", "bypass", "reach_mod",
        ];

        loop {
            let mut val_len = val_name.len() as u32;
            let mut val_data_len = val_data.len() as u32;

            let ret = RegEnumValueW(
                h_user,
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

            // Only process REG_BINARY entries (skip Version / SequenceNumber REG_DWORD metadata)
            if val_type != REG_BINARY {
                continue;
            }

            let exe_path = String::from_utf16_lossy(&val_name[..val_len as usize]);
            let normalized = super::normalize_device_path(&exe_path);
            let norm_lower = normalized.to_lowercase();

            // Skip trusted processes and anticheat installers (e.g. EasyAntiCheat, BattlEye)
            if !super::is_whitelisted_executable(&norm_lower) {
                let data_len = (val_data_len as usize).min(val_data.len());
                // The first 8 bytes in the BAM/DAM REG_BINARY value represent the last execution FILETIME
                let (last_run, in_current_session) = if data_len >= 8 {
                    let ft = u64::from_le_bytes(val_data[..8].try_into().unwrap_or([0; 8]));
                    (super::format_filetime(ft), super::was_executed_in_current_session(ft))
                } else {
                    (None, false)
                };

                // 1. Check for system process masquerading (ONLY in the current system session)
                if let Some(fake_name) = super::is_fake_system_executable(&normalized) {
                    if in_current_session && reported_paths.insert(norm_lower.clone()) {
                        let mut finding = ScanFinding::new(
                            format!("Masqueraded System Process in Current Session ({})", source_label),
                            FindingCategory::WindowsForensics,
                            VerdictLevel::Warning,
                            format!("{} recorded execution of fake system executable during the current Windows session: {}", source_label, normalized),
                        )
                        .with_evidence("Program Path", normalized.clone())
                        .with_evidence("Masqueraded As", fake_name.to_string())
                        .with_evidence("Session Scope", "Bieżąca sesja systemu (od ostatniego startu PC)".to_string())
                        .with_evidence("User SID", sid.to_string());

                        if let Some(ref lr) = last_run {
                            finding = finding.with_evidence("Last Execution Time", lr.clone());
                        }

                        report.add(finding);
                    }
                    continue;
                }

                // 2. Check cheat keywords (distinguishing current vs historical session)
                let mut matched_trigger = false;
                for trigger in &suspicious_names {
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
                            let title = format!("Active Cheat Execution in Current Session ({})", source_label);
                            let verdict = VerdictLevel::Detection;
                            let scope_desc = "Bieżąca sesja systemu (uruchomiony PO starcie PC)";

                            let mut finding = ScanFinding::new(
                                title,
                                FindingCategory::WindowsForensics,
                                verdict,
                                format!("Background/Desktop Activity Monitor ({}) recorded execution of: {}", source_label, normalized),
                            )
                            .with_evidence("Program Path", normalized.clone())
                            .with_evidence("Matched Keyword", trigger.to_string())
                            .with_evidence("Session Scope", scope_desc.to_string())
                            .with_evidence("User SID", sid.to_string());

                            if let Some(ref lr) = last_run {
                                finding = finding.with_evidence("Last Execution Time", lr.clone());
                            }

                            report.add(finding);
                        }
                        matched_trigger = true;
                        break;
                    }
                }

                // 3. Check volatile directories (Downloads, Temp, Desktop) - ONLY IN CURRENT SYSTEM SESSION!
                if !matched_trigger && in_current_session && super::is_volatile_directory(&normalized) {
                    let file_path = std::path::Path::new(&normalized);
                    if !file_path.exists() {
                        if reported_paths.insert(norm_lower.clone()) {
                            let mut finding = ScanFinding::new(
                                format!("Deleted Executable Record in {} (Potential Self-Destruct)", source_label),
                                FindingCategory::WindowsForensics,
                                VerdictLevel::Warning,
                                format!("{} recorded execution from volatile directory during current session, but file was deleted: {}", source_label, normalized),
                            )
                            .with_evidence("Program Path", normalized.clone())
                            .with_evidence("Disk Status", "File deleted / missing (Self-destruct trace)".to_string())
                            .with_evidence("Session Scope", "Bieżąca sesja systemu (od ostatniego startu PC)".to_string())
                            .with_evidence("User SID", sid.to_string());

                            if let Some(ref lr) = last_run {
                                finding = finding.with_evidence("Last Execution Time", lr.clone());
                            }

                            report.add(finding);
                        }
                    } else if norm_lower.ends_with(".exe") || norm_lower.ends_with(".dll") {
                        if !super::is_pe_signed(file_path) {
                            if reported_paths.insert(norm_lower.clone()) {
                                let mut finding = ScanFinding::new(
                                    format!("Unsigned Executable Run in Current Session ({})", source_label),
                                    FindingCategory::WindowsForensics,
                                    VerdictLevel::Warning,
                                    format!("{} records execution of unsigned executable during the current Windows session: {}", source_label, normalized),
                                )
                                .with_evidence("Program Path", normalized.clone())
                                .with_evidence("Digital Signature", "None (Unsigned binary)".to_string())
                                .with_evidence("Session Scope", "Bieżąca sesja systemu (od ostatniego startu PC)".to_string())
                                .with_evidence("User SID", sid.to_string());

                                if let Some(ref lr) = last_run {
                                    finding = finding.with_evidence("Last Execution Time", lr.clone());
                                }

                                report.add(finding);
                            }
                        }
                    }
                }
            }
        }

        RegCloseKey(h_user);
        false
    }
}
