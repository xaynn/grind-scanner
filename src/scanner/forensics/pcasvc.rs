use crate::report::{FindingCategory, ScanFinding, ScanReport, VerdictLevel};
use crate::scanner::forensics::{
    check_prefetch_for_executable, format_filetime, format_system_time, get_boot_unix_timestamp,
    is_fake_system_executable, is_system_time_in_current_session, is_volatile_directory,
    is_whitelisted_executable, normalize_device_path, system_root,
};
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_PCA_FILE_BYTES: u64 = 16 * 1024 * 1024; // 16 MB cap

pub fn scan_pcasvc_logs(report: &mut ScanReport) {
    let pca_dir = PathBuf::from(system_root()).join("appcompat").join("pca");
    if !pca_dir.exists() {
        return;
    }

    let target_logs = [
        pca_dir.join("PcaAppLaunchDic.txt"),
        pca_dir.join("PcaGeneralDb0.txt"),
        pca_dir.join("PcaGeneralDb1.txt"),
    ];

    let mut reported_paths = HashSet::new();
    for log_path in &target_logs {
        if log_path.exists() {
            scan_pca_file(log_path, &mut reported_paths, report);
        }
    }
}

fn decode_pca_text(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        // UTF-16LE with BOM
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    if bytes.len() >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF {
        // UTF-8 with BOM
        return String::from_utf8_lossy(&bytes[3..]).into_owned();
    }

    // Heuristic check for BOM-less UTF-16LE (common in Windows PcaGeneralDb0.txt / PcaGeneralDb1.txt)
    if bytes.len() >= 4 {
        let sample_len = bytes.len().min(256) & !1;
        let pairs = sample_len / 2;
        if pairs >= 2 {
            let mut odd_nulls = 0usize;
            let mut even_nonzero = 0usize;
            for chunk in bytes[..sample_len].chunks_exact(2) {
                if chunk[1] == 0 {
                    odd_nulls += 1;
                }
                if chunk[0] != 0 {
                    even_nonzero += 1;
                }
            }
            if odd_nulls * 10 >= pairs * 5 && even_nonzero * 10 >= pairs * 5 {
                let u16s: Vec<u16> = bytes
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                return String::from_utf16_lossy(&u16s);
            }
        }
    }

    String::from_utf8_lossy(bytes).into_owned()
}

fn expand_pca_env_vars(raw: &str) -> String {
    let user_profile = std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\Users\\Default".to_string());
    let local_appdata = std::env::var("LOCALAPPDATA")
        .unwrap_or_else(|_| format!("{}\\AppData\\Local", user_profile));
    let roaming_appdata = std::env::var("APPDATA")
        .unwrap_or_else(|_| format!("{}\\AppData\\Roaming", user_profile));
    let sys_root = system_root();
    let program_files = std::env::var("ProgramFiles").unwrap_or_else(|_| "C:\\Program Files".to_string());
    let program_files_x86 =
        std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| "C:\\Program Files (x86)".to_string());
    let program_data = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".to_string());
    let temp_dir = std::env::var("TEMP").unwrap_or_else(|_| format!("{}\\Temp", local_appdata));

    let replacements: &[(&str, &str)] = &[
        ("%userprofile%", &user_profile),
        ("%localappdata%", &local_appdata),
        ("%appdata%", &roaming_appdata),
        ("%systemroot%", &sys_root),
        ("%windir%", &sys_root),
        ("%programfiles(x86)%", &program_files_x86),
        ("%programfiles%", &program_files),
        ("%programdata%", &program_data),
        ("%temp%", &temp_dir),
        ("%tmp%", &temp_dir),
    ];

    let mut current = raw.to_string();
    for &(token, val) in replacements {
        let mut search_from = 0usize;
        while search_from < current.len() {
            let lower = current[search_from..].to_ascii_lowercase();
            let Some(rel_pos) = lower.find(token) else {
                break;
            };
            let pos = search_from + rel_pos;
            let end = pos + token.len();
            if current.is_char_boundary(pos) && current.is_char_boundary(end) {
                let mut next = String::with_capacity(current.len() + val.len());
                next.push_str(&current[..pos]);
                next.push_str(val);
                next.push_str(&current[end..]);
                current = next;
                search_from = pos + val.len();
            } else {
                break;
            }
        }
    }

    current
}

fn parse_pca_timestamp_utc(ts_str: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    let clean_ts = ts_str.split('.').next().unwrap_or(ts_str).trim();
    if let Ok(ndt) = chrono::NaiveDateTime::parse_from_str(clean_ts, "%Y-%m-%d %H:%M:%S") {
        return Some(ndt.and_utc());
    }
    if let Ok(ndt) = chrono::NaiveDateTime::parse_from_str(clean_ts, "%Y/%m/%d %H:%M:%S") {
        return Some(ndt.and_utc());
    }
    None
}

fn is_pca_timestamp_in_current_session(ts_str: &str) -> bool {
    if let Some(dt) = parse_pca_timestamp_utc(ts_str) {
        let unix_secs = dt.timestamp().max(0) as u64;
        let boot_secs = get_boot_unix_timestamp();
        let now_secs = chrono::Utc::now().timestamp().max(0) as u64;
        return unix_secs >= boot_secs.saturating_sub(60) && unix_secs <= now_secs.saturating_add(300);
    }
    false
}

/// Parses a single line from either `PcaAppLaunchDic.txt` (`<Path>|<UTC_Timestamp>`)
/// or `PcaGeneralDb0.txt`/`PcaGeneralDb1.txt` (`<UTC_Timestamp>|<EventType>|<Path_With_EnvVars>|...`).
fn parse_pca_line<'a>(trimmed: &'a str) -> Option<(&'a str, Option<&'a str>)> {
    let parts: Vec<&str> = trimmed.split('|').collect();
    if parts.len() >= 3 && parse_pca_timestamp_utc(parts[0].trim()).is_some() {
        // 8-column PcaGeneralDb*.txt schema: col 0 = UTC timestamp, col 1 = event type, col 2 = path
        return Some((parts[2].trim(), Some(parts[0].trim())));
    }
    let raw_path = parts.first()?.trim();
    let raw_ts = parts.get(1).map(|s| s.trim()).filter(|s| !s.is_empty());
    Some((raw_path, raw_ts))
}

fn scan_pca_file(log_path: &Path, reported_paths: &mut HashSet<String>, report: &mut ScanReport) {
    let file = match File::open(log_path) {
        Ok(f) => f,
        Err(_) => return,
    };

    let mut raw_bytes = Vec::new();
    if file
        .take(MAX_PCA_FILE_BYTES)
        .read_to_end(&mut raw_bytes)
        .is_err()
    {
        return;
    }

    let content = decode_pca_text(&raw_bytes);

    let known_cheat_keywords = [
        "vape", "slinky", "drip", "kura", "entropy", "doomsday", "prestige",
        "liquidbounce", "grimclient", "pulsarclient", "solarclient", "vengeance",
        "astralclient", "epstein", "calcium", "dclient", "dqrkis", "argonclient",
        "noxx", "pulseclient", "meraclient", "autoclicker", "cleaner.bat",
        "destruct.bat", "stringcleaner", "selfdestruct",
    ];

    for line in content.lines() {
        let trimmed = line.trim().trim_matches('\0');
        if trimmed.is_empty() {
            continue;
        }

        let Some((raw_path, raw_ts)) = parse_pca_line(trimmed) else {
            continue;
        };

        let expanded_path = expand_pca_env_vars(raw_path);
        let clean_path = normalize_device_path(&expanded_path);

        if clean_path.len() < 4 || !clean_path.contains(":\\") {
            continue;
        }

        let lower = clean_path.to_lowercase();

        if is_whitelisted_executable(&lower) {
            continue;
        }

        let path_obj = Path::new(&clean_path);
        let file_exists = path_obj.exists();
        let file_name = path_obj.file_name().and_then(|n| n.to_str()).unwrap_or("");

        // Check if the event occurred in the current system session (since last PC boot)
        let mut in_current_session = false;
        let mut time_evidence = None;

        if let Some(ts) = raw_ts {
            if is_pca_timestamp_in_current_session(ts) {
                in_current_session = true;
                time_evidence = Some(format!("{} UTC", ts));
            }
        }

        if !in_current_session && file_exists {
            if let Ok(meta) = path_obj.metadata() {
                // Do NOT rely on meta.accessed() (atime is touched by AV/indexing/scanners)
                for t in [meta.modified().ok(), meta.created().ok()].into_iter().flatten() {
                    if is_system_time_in_current_session(t) {
                        in_current_session = true;
                        time_evidence = Some(format_system_time(t));
                        break;
                    }
                }
            }
        }

        if !in_current_session && !file_name.is_empty() {
            if let Some((pf_ft, is_curr)) = check_prefetch_for_executable(file_name) {
                if is_curr {
                    in_current_session = true;
                    time_evidence = format_filetime(pf_ft);
                }
            }
        }

        // Ignore historical executions from before the last PC reboot
        if !in_current_session {
            continue;
        }

        // Deduplicate ONLY AFTER verifying in_current_session so older lines never poison newer ones
        if !reported_paths.insert(lower.clone()) {
            continue;
        }

        // Check for system process masquerading in PcaSvc
        if let Some(fake_name) = is_fake_system_executable(&clean_path) {
            report.add(
                ScanFinding::new(
                    "Masqueraded System Process in Current Session (PcaSvc)",
                    FindingCategory::WindowsForensics,
                    VerdictLevel::Detection,
                    format!("Dziennik usługi PcaSvc zarejestrował uruchomienie sfałszowanego procesu systemowego '{}' w bieżącej sesji: {}", fake_name, clean_path),
                )
                .with_evidence("Zarejestrowana ścieżka", clean_path.clone())
                .with_evidence("Podszywanie pod proces", fake_name.to_string())
                .with_evidence("Czas uruchomienia", time_evidence.unwrap_or_else(|| "Bieżąca sesja".to_string())),
            );
            continue;
        }

        let is_cheat = known_cheat_keywords.iter().any(|&c| super::is_cheat_keyword_match(&lower, c));

        if is_cheat {
            if !file_exists {
                let mut finding = ScanFinding::new(
                    "Deleted Cheat Executable Recorded in PcaSvc Log (Current Session)",
                    FindingCategory::TamperingAndAntiForensics,
                    VerdictLevel::Detection,
                    "W dzienniku zgodności aplikacji Windows (PcaSvc) zidentyfikowano uruchomienie pliku cheata w bieżącej sesji, który został następnie usunięty z dysku.",
                )
                .with_evidence("Ścieżka pliku", clean_path.clone())
                .with_evidence("Status pliku", "Usunięty z dysku w bieżącej sesji (Ślad anty-forensic)".to_string())
                .with_evidence("Sesja", "Bieżąca sesja systemu (od ostatniego startu PC)".to_string())
                .with_evidence("Dziennik śledczy", log_path.to_string_lossy().to_string());

                if let Some(ref te) = time_evidence {
                    finding = finding.with_evidence("Czas uruchomienia", te.clone());
                }

                report.add(finding);
            } else {
                let mut finding = ScanFinding::new(
                    "Cheat Executable Recorded in PcaSvc Log (Current Session)",
                    FindingCategory::WindowsForensics,
                    VerdictLevel::Detection,
                    "W dzienniku zgodności aplikacji Windows (PcaSvc) zarejestrowano uruchomienie programu wspomagającego w bieżącej sesji systemu.",
                )
                .with_evidence("Ścieżka pliku", clean_path.clone())
                .with_evidence("Status pliku", "Plik obecny na dysku".to_string())
                .with_evidence("Sesja", "Bieżąca sesja systemu (od ostatniego startu PC)".to_string())
                .with_evidence("Dziennik śledczy", log_path.to_string_lossy().to_string());

                if let Some(ref te) = time_evidence {
                    finding = finding.with_evidence("Czas uruchomienia", te.clone());
                }

                report.add(finding);
            }
        } else if !file_exists && is_volatile_directory(&lower) && (lower.ends_with(".exe") || lower.ends_with(".bat")) {
            let mut finding = ScanFinding::new(
                "Deleted Volatile Executable in PcaSvc Log (Current Session)",
                FindingCategory::WindowsForensics,
                VerdictLevel::Information,
                "W dzienniku PcaSvc odnotowano uruchomienie pliku z folderu tymczasowego w bieżącej sesji, który został później skasowany.",
            )
            .with_evidence("Ścieżka pliku", clean_path)
            .with_evidence("Status pliku", "Usunięty z dysku w bieżącej sesji".to_string())
            .with_evidence("Sesja", "Bieżąca sesja systemu (od ostatniego startu PC)".to_string())
            .with_evidence("Dziennik śledczy", log_path.to_string_lossy().to_string());

            if let Some(ref te) = time_evidence {
                finding = finding.with_evidence("Czas uruchomienia", te.clone());
            }

            report.add(finding);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_pca_utf16le_without_bom() {
        let sample = "2026-01-01 12:00:00.123|2|%USERPROFILE%\\Downloads\\vape.exe|Prod|Comp|1.0|id|msg\r\n";
        let bytes: Vec<u8> = sample.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let decoded = decode_pca_text(&bytes);
        assert!(decoded.contains("%USERPROFILE%\\Downloads\\vape.exe"));
    }

    #[test]
    fn test_parse_pca_general_db_and_launch_dic() {
        let general_line = "2026-01-01 12:00:00.123|2|%USERPROFILE%\\Downloads\\vape.exe|Prod|Comp|1.0|id|msg";
        let (path, ts) = parse_pca_line(general_line).unwrap();
        assert_eq!(path, "%USERPROFILE%\\Downloads\\vape.exe");
        assert_eq!(ts, Some("2026-01-01 12:00:00.123"));

        let launch_line = "C:\\Users\\User\\Downloads\\vape.exe|2026-01-01 12:00:00.000";
        let (path2, ts2) = parse_pca_line(launch_line).unwrap();
        assert_eq!(path2, "C:\\Users\\User\\Downloads\\vape.exe");
        assert_eq!(ts2, Some("2026-01-01 12:00:00.000"));
    }

    #[test]
    fn test_expand_pca_env_vars() {
        let expanded = expand_pca_env_vars("%SystemRoot%\\System32\\cmd.exe");
        assert!(expanded.to_lowercase().ends_with("\\system32\\cmd.exe"));
        assert!(!expanded.contains('%'));
    }
}
