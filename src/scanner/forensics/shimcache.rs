use crate::report::{FindingCategory, ScanFinding, ScanReport, VerdictLevel};
use std::collections::HashSet;
use std::path::Path;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY_LOCAL_MACHINE, KEY_READ,
};

const ERROR_SUCCESS: u32 = 0;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_MORE_DATA: u32 = 234;

pub fn scan_shimcache(report: &mut ScanReport) {
    let subkey: Vec<u16> = "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache\0"
        .encode_utf16()
        .collect();

    unsafe {
        let mut h_key = std::ptr::null_mut();
        let open_res = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_READ,
            &mut h_key,
        );
        if open_res != ERROR_SUCCESS {
            if open_res == ERROR_ACCESS_DENIED {
                report.add(
                    ScanFinding::new(
                        "ShimCache (AppCompatCache) Access Denied",
                        FindingCategory::WindowsForensics,
                        VerdictLevel::Information,
                        "Reading HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache requires Administrator privileges (Win32 Err: 5).",
                    )
                    .with_evidence("Registry Key", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache".to_string()),
                );
            }
            return;
        }

        let val_name: Vec<u16> = "AppCompatCache\0".encode_utf16().collect();
        let mut val_type = 0u32;
        let mut val_size = 0u32;

        // First query required buffer size
        let size_res = RegQueryValueExW(
            h_key,
            val_name.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            std::ptr::null_mut(),
            &mut val_size,
        );
        if size_res != ERROR_SUCCESS || val_size == 0 {
            if size_res == ERROR_ACCESS_DENIED {
                report.add(
                    ScanFinding::new(
                        "ShimCache (AppCompatCache) Access Denied",
                        FindingCategory::WindowsForensics,
                        VerdictLevel::Information,
                        "Querying AppCompatCache registry value requires Administrator privileges (Win32 Err: 5).",
                    )
                    .with_evidence("Registry Value", "AppCompatCache".to_string()),
                );
            }
            RegCloseKey(h_key);
            return;
        }

        // Read value with retry on ERROR_MORE_DATA and exact truncation to returned val_size
        let mut buffer = Vec::new();
        let mut success = false;
        for _ in 0..4 {
            if val_size == 0 || val_size > 64 * 1024 * 1024 {
                break;
            }
            buffer.resize(val_size as usize, 0);
            let read_res = RegQueryValueExW(
                h_key,
                val_name.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                buffer.as_mut_ptr(),
                &mut val_size,
            );
            if read_res == ERROR_SUCCESS {
                buffer.truncate((val_size as usize).min(buffer.len()));
                success = true;
                break;
            } else if read_res == ERROR_MORE_DATA {
                continue;
            } else {
                if read_res == ERROR_ACCESS_DENIED {
                    report.add(
                        ScanFinding::new(
                            "ShimCache (AppCompatCache) Access Denied",
                            FindingCategory::WindowsForensics,
                            VerdictLevel::Information,
                            "Reading AppCompatCache registry value was denied (Win32 Err: 5).",
                        )
                        .with_evidence("Registry Value", "AppCompatCache".to_string()),
                    );
                }
                break;
            }
        }

        RegCloseKey(h_key);

        if success {
            parse_shimcache_entries(&buffer, report);
        }
    }
}

struct ShimEntry {
    path: String,
    filetime: u64,
}

fn decode_utf16le_safe(bytes: &[u8]) -> String {
    let u16s: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&u16s)
}

fn extract_shim_entries(buffer: &[u8]) -> Vec<ShimEntry> {
    let mut entries = Vec::new();
    let mut offset = 0usize;

    // Windows 10 & 11 AppCompatCache "10ts" parser (extracts path and file mtime FILETIME)
    // Layout: [0..4] "10ts", [4..8] unknown, [8..12] data_size (payload after 12-byte header),
    //         [12..14] path_len (bytes), [14..14+path_len] UTF-16LE path, [..+8] FILETIME mtime
    while offset + 22 <= buffer.len() {
        if &buffer[offset..offset + 4] == b"10ts" {
            let entry_size = u32::from_le_bytes(buffer[offset + 8..offset + 12].try_into().unwrap_or([0; 4])) as usize;
            let path_len = u16::from_le_bytes(buffer[offset + 12..offset + 14].try_into().unwrap_or([0; 2])) as usize;

            let total_entry_len = 12usize.checked_add(entry_size);
            let next_offset = total_entry_len.and_then(|len| offset.checked_add(len));

            if path_len > 0 && path_len % 2 == 0 {
                if let Some(ft_start) = offset.checked_add(14).and_then(|v| v.checked_add(path_len)) {
                    if let Some(ft_end) = ft_start.checked_add(8) {
                        if ft_end <= buffer.len() {
                            let path_bytes = &buffer[offset + 14..offset + 14 + path_len];
                            let path_str = decode_utf16le_safe(path_bytes);
                            let ft = u64::from_le_bytes(
                                buffer[ft_start..ft_end].try_into().unwrap_or([0; 8]),
                            );
                            entries.push(ShimEntry {
                                path: path_str,
                                filetime: ft,
                            });
                        }
                    }
                }
            }

            if let Some(next) = next_offset {
                if entry_size >= 10 && next <= buffer.len() && next > offset {
                    offset = next;
                    continue;
                }
            }
        }
        offset += 1;
    }

    // Fallback for other Windows formats (safe unaligned UTF-16LE decoding)
    if entries.is_empty() {
        let text = decode_utf16le_safe(buffer);
        for part in text.split('\0') {
            let trimmed = part.trim();
            if trimmed.len() >= 4 {
                entries.push(ShimEntry {
                    path: trimmed.to_string(),
                    filetime: 0,
                });
            }
        }
    }

    entries
}

fn parse_shimcache_entries(buffer: &[u8], report: &mut ScanReport) {
    if buffer.len() < 128 {
        return;
    }

    let entries = extract_shim_entries(buffer);

    let suspicious_triggers = [
        "vape", "drip", "ravenbplus", "raven_b", "ravenclient", "slinky", "kura", "autoclicker",
        "dopeclicker", "vroomclicker", "inject", "injector", "cheat", "processhacker", "cheatengine",
        "string_cleaner", "vape_cleaner", "cheat_cleaner",
        "doomsday", "prestige", "imnotcheatingyouare", "marlow",
        "liquidbounce", "grimclient", "grim_client", "riseclient", "rise_client",
        "pulsarclient", "solarclient", "solar_client", "vengeance",
        "astralclient", "astral_client", "epstein", "calcium", "dclient", "dqrkis", "darkis", "trillium",
        "argonclient", "argon_client", "lvstrng", "noxx", "pulseclient", "pulse_client", "pulse-client",
        "22qq", "22qqclient", "22qq_client",
        "meraclient", "mera_client", "mera-client",
        "loader", "cleaner", "wipe", "destruct", "selfdestruct", "self_destruct", "bypass", "reach_mod",
    ];

    let mut reported_paths = HashSet::new();

    for entry in entries {
        let trimmed = entry.path.trim();
        if trimmed.len() < 4 {
            continue;
        }

        let is_path = (trimmed.len() >= 3 && trimmed.as_bytes()[1] == b':' && trimmed.as_bytes()[2] == b'\\')
            || trimmed.starts_with("\\Device\\")
            || trimmed.starts_with("??\\")
            || trimmed.starts_with("\\??\\");

        if !is_path {
            continue;
        }

        let lower = trimmed.to_lowercase();
        if !(lower.ends_with(".exe") || lower.ends_with(".jar") || lower.ends_with(".dll")) {
            continue;
        }

        // Skip trusted programs and anticheats
        if super::is_whitelisted_executable(&lower) {
            continue;
        }

        let normalized = super::normalize_device_path(trimmed);
        let norm_lower = normalized.to_lowercase();

        if super::is_whitelisted_executable(&norm_lower) {
            continue;
        }

        let file_path = Path::new(&normalized);
        let file_name = file_path.file_name().and_then(|n| n.to_str()).unwrap_or("");

        // Note: ShimCache stores the file's PE/filesystem Last Modified Time (mtime), NOT execution time.
        let mtime_str = if entry.filetime != 0 {
            super::format_filetime(entry.filetime)
        } else {
            None
        };
        let mtime_in_current_session =
            entry.filetime != 0 && super::was_executed_in_current_session(entry.filetime);

        let prefetch_corr = if !file_name.is_empty() && norm_lower.ends_with(".exe") {
            super::check_prefetch_for_executable(file_name)
        } else {
            None
        };
        let prefetch_in_current_session = prefetch_corr.is_some_and(|(_, curr)| curr);
        let in_current_session = mtime_in_current_session || prefetch_in_current_session;

        // 1. Check for system process masquerading (ONLY in current session)
        if let Some(fake_name) = super::is_fake_system_executable(&normalized) {
            if in_current_session && reported_paths.insert(norm_lower.clone()) {
                let mut finding = ScanFinding::new(
                    "Masqueraded System Process in Current Session (ShimCache)",
                    FindingCategory::WindowsForensics,
                    VerdictLevel::Warning,
                    format!("ShimCache records fake system executable: {}", normalized),
                )
                .with_evidence("Cached Executable Path", normalized.clone())
                .with_evidence("Masqueraded As", fake_name.to_string())
                .with_evidence("Session Scope", "Bieżąca sesja systemu (od ostatniego startu PC)".to_string());

                if let Some(ref mt) = mtime_str {
                    finding = finding.with_evidence("File Last Modified Time (ShimCache)", mt.clone());
                }

                report.add(finding);
            }
            continue;
        }

        // 2. Check known cheat keywords
        // Do NOT drop cheat keyword hits merely because the file's mtime predates current boot
        // (older compiled binaries executed today still retain their old mtime in ShimCache!).
        let mut trigger_matched = false;
        for trigger in &suspicious_triggers {
            if *trigger == "cheat" && norm_lower.contains("anti") {
                continue;
            }
            if super::is_cheat_keyword_match(&norm_lower, trigger) {
                if reported_paths.insert(norm_lower.clone()) {
                    let (title, verdict, scope_desc) = if in_current_session {
                        (
                            "Active Cheat Execution in Current Session (ShimCache)",
                            VerdictLevel::Detection,
                            "Bieżąca sesja systemu (potwierdzona przez mtime / Prefetch)",
                        )
                    } else {
                        (
                            "Cheat Executable Recorded in ShimCache (Unverified Session / Historical mtime)",
                            VerdictLevel::Warning,
                            "ShimCache przechowuje czas modyfikacji pliku (mtime), nie czas uruchomienia",
                        )
                    };

                    let mut finding = ScanFinding::new(
                        title,
                        FindingCategory::WindowsForensics,
                        verdict,
                        format!("AppCompatCache contains cheat-associated binary path: {}", normalized),
                    )
                    .with_evidence("Cached Executable Path", normalized.clone())
                    .with_evidence("Matched Keyword", trigger.to_string())
                    .with_evidence("Session Scope", scope_desc.to_string());

                    if let Some(ref mt) = mtime_str {
                        finding = finding.with_evidence("File Last Modified Time (ShimCache)", mt.clone());
                    }
                    if let Some((pf_ft, true)) = prefetch_corr {
                        if let Some(pf_str) = super::format_filetime(pf_ft) {
                            finding = finding.with_evidence("Prefetch Last Run", pf_str);
                        }
                    }

                    report.add(finding);
                }
                trigger_matched = true;
                break;
            }
        }

        if trigger_matched {
            continue;
        }

        // 3. Check volatile directories (Downloads, Temp, Desktop) - ONLY IN CURRENT SYSTEM SESSION!
        if in_current_session && super::is_volatile_directory(&normalized) {
            if !file_path.exists() {
                if reported_paths.insert(norm_lower.clone()) {
                    let mut finding = ScanFinding::new(
                        "Deleted Executable Record in Current Session (ShimCache)",
                        FindingCategory::WindowsForensics,
                        VerdictLevel::Warning,
                        format!("ShimCache records volatile-directory executable that was deleted: {}", normalized),
                    )
                    .with_evidence("Cached Executable Path", normalized.clone())
                    .with_evidence("Disk Status", "File deleted / missing (Self-destruct trace)".to_string())
                    .with_evidence("Session Scope", "Bieżąca sesja systemu (od ostatniego startu PC)".to_string());

                    if let Some(ref mt) = mtime_str {
                        finding = finding.with_evidence("File Last Modified Time (ShimCache)", mt.clone());
                    }

                    report.add(finding);
                }
            } else if norm_lower.ends_with(".exe") || norm_lower.ends_with(".dll") {
                if !super::is_pe_signed(file_path) {
                    if reported_paths.insert(norm_lower.clone()) {
                        let mut finding = ScanFinding::new(
                            "Unsigned Executable Run in Current Session (ShimCache)",
                            FindingCategory::WindowsForensics,
                            VerdictLevel::Warning,
                            format!("ShimCache records unsigned volatile-directory executable: {}", normalized),
                        )
                        .with_evidence("Cached Executable Path", normalized.clone())
                        .with_evidence("Digital Signature", "None (Unsigned binary)".to_string())
                        .with_evidence("Session Scope", "Bieżąca sesja systemu (od ostatniego startu PC)".to_string());

                        if let Some(ref mt) = mtime_str {
                            finding = finding.with_evidence("File Last Modified Time (ShimCache)", mt.clone());
                        }

                        report.add(finding);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_10ts_entry(path: &str, ft: u64) -> Vec<u8> {
        let path_bytes: Vec<u8> = path.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let data_size = (2 + path_bytes.len() + 8 + 4) as u32; // path_len(2) + path + ft(8) + extra_len(4)
        let mut out = Vec::new();
        out.extend_from_slice(b"10ts");
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&data_size.to_le_bytes());
        out.extend_from_slice(&(path_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&path_bytes);
        out.extend_from_slice(&ft.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out
    }

    #[test]
    fn test_extract_10ts_entries_exact_step_and_unaligned() {
        let mut buf = vec![0u8; 53]; // intentionally odd offset to test unaligned UTF-16LE safety
        buf.extend_from_slice(&build_10ts_entry(r"C:\Users\User\Downloads\vape_v4.exe", 133_500_000_000_000_000));
        buf.extend_from_slice(&build_10ts_entry(r"C:\Users\User\Desktop\kura.exe", 133_600_000_000_000_000));

        let entries = extract_shim_entries(&buf);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].path, r"C:\Users\User\Downloads\vape_v4.exe");
        assert_eq!(entries[0].filetime, 133_500_000_000_000_000);
        assert_eq!(entries[1].path, r"C:\Users\User\Desktop\kura.exe");
        assert_eq!(entries[1].filetime, 133_600_000_000_000_000);
    }
}
