use crate::report::{FindingCategory, ScanFinding, ScanReport, VerdictLevel};
use crate::scanner::forensics::{
    format_system_time, is_cheat_keyword_match, is_fake_system_executable,
    is_system_time_in_current_session, is_whitelisted_executable,
};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_WER_REPORT_BYTES: u64 = 256 * 1024;

#[derive(Default, Debug)]
struct ParsedWerReport {
    app_name: Option<String>,
    app_path: Option<String>,
    loaded_modules: Vec<String>,
    sig_values: Vec<(String, String)>,
}

fn parse_wer_structured_fields(content: &str) -> ParsedWerReport {
    let mut parsed = ParsedWerReport::default();

    for raw_line in content.lines() {
        let line = raw_line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() {
            continue;
        }

        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        if val.is_empty() {
            continue;
        }

        if key.eq_ignore_ascii_case("AppPath") {
            parsed.app_path = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("AppName") {
            parsed.app_name = Some(val.to_string());
        } else if key
            .get(..13)
            .map_or(false, |prefix| prefix.eq_ignore_ascii_case("LoadedModule["))
        {
            parsed.loaded_modules.push(val.to_string());
        } else if key
            .get(..4)
            .map_or(false, |prefix| prefix.eq_ignore_ascii_case("Sig["))
        {
            // Skip descriptive label keys (Sig[N].Name=...) and inspect value entries (Sig[N].Value=... or Sig[N]=...)
            if !key.to_ascii_lowercase().ends_with(".name") {
                parsed.sig_values.push((key.to_string(), val.to_string()));
            }
        }
    }

    parsed
}

fn collect_wer_candidate_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut push_dir = |d: PathBuf| {
        let key = d.to_string_lossy().to_lowercase();
        if seen.insert(key) && d.is_dir() {
            dirs.push(d);
        }
    };

    // 1. System-wide WER archive and queue using %ProgramData% (fallback C:\ProgramData)
    let program_data =
        std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
    let pd_wer = PathBuf::from(&program_data)
        .join("Microsoft")
        .join("Windows")
        .join("WER");
    push_dir(pd_wer.join("ReportArchive"));
    push_dir(pd_wer.join("ReportQueue"));

    // 2. Current user's %LOCALAPPDATA% CrashDumps, ReportArchive, and ReportQueue
    if let Ok(local_appdata) = std::env::var("LOCALAPPDATA") {
        let la = PathBuf::from(&local_appdata);
        push_dir(la.join("CrashDumps"));
        push_dir(la.join("Microsoft").join("Windows").join("WER").join("ReportArchive"));
        push_dir(la.join("Microsoft").join("Windows").join("WER").join("ReportQueue"));
    }

    // 3. All user profiles under %SystemDrive%\Users\* (handles UAC elevation to another admin account)
    let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let users_root = PathBuf::from(format!("{}\\", system_drive.trim_end_matches('\\'))).join("Users");
    if let Ok(entries) = fs::read_dir(&users_root) {
        for entry in entries.flatten() {
            let profile = entry.path();
            if !profile.is_dir() {
                continue;
            }
            let local_app = profile.join("AppData").join("Local");
            push_dir(local_app.join("CrashDumps"));
            push_dir(
                local_app
                    .join("Microsoft")
                    .join("Windows")
                    .join("WER")
                    .join("ReportArchive"),
            );
            push_dir(
                local_app
                    .join("Microsoft")
                    .join("Windows")
                    .join("WER")
                    .join("ReportQueue"),
            );
        }
    }

    dirs
}

fn find_matching_keyword<'a>(text: &str, keywords: &[&'a str]) -> Option<&'a str> {
    for &kw in keywords {
        if is_cheat_keyword_match(text, kw) {
            return Some(kw);
        }
    }
    None
}

/// Scans Windows Error Reporting (WER) crash dumps and reports
/// searching for traces of cheat loader crashes, injectors, and game crashes in current session.
pub fn scan_wer_crash_reports(report: &mut ScanReport) {
    let candidate_dirs = collect_wer_candidate_dirs();

    let cheat_keywords = [
        "vape", "slinky", "drip", "kura", "entropy", "doomsday", "prestige",
        "liquidbounce", "grimclient", "pulsarclient", "solarclient", "vengeance",
        "astralclient", "epstein", "calcium", "dclient", "dqrkis", "argonclient",
        "noxx", "pulseclient", "22qq", "meraclient", "destruct", "cleaner",
        "loader", "inject", "stringcleaner",
    ];

    let mut reported_entries: HashSet<String> = HashSet::new();

    for dir in &candidate_dirs {
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(_) => continue,
        };

        for entry in entries.flatten() {
            let path = entry.path();
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();
            let lower_name = file_name.to_lowercase();

            // Check modification time - only interested in crashes from CURRENT system session
            let mtime = match entry.metadata().and_then(|m| m.modified()) {
                Ok(t) => t,
                Err(_) => continue,
            };

            if !is_system_time_in_current_session(mtime) {
                continue;
            }

            let time_formatted = format_system_time(mtime);

            // Parse Report.wer for ANY current-session WER directory (not only javaw.exe)
            let report_wer_path = if path.is_dir() {
                let candidate = path.join("Report.wer");
                if candidate.is_file() {
                    Some(candidate)
                } else {
                    None
                }
            } else {
                None
            };

            let parsed_wer = report_wer_path
                .as_ref()
                .and_then(|p| read_wer_file(p))
                .map(|content| parse_wer_structured_fields(&content));

            // Only trust whitelisting when verified against the actual AppPath executable from Report.wer
            // (NEVER pass WER folder names like "AppCrash_EasyAntiCheat_vape.exe_<hash>" to is_whitelisted_executable)
            let app_path_whitelisted = parsed_wer
                .as_ref()
                .and_then(|w| w.app_path.as_deref())
                .map(is_whitelisted_executable)
                .unwrap_or(false);

            // 1. Check direct memory crash dumps (.dmp) or report folders by name
            if !app_path_whitelisted {
                if let Some(kw) = find_matching_keyword(&lower_name, &cheat_keywords) {
                    if reported_entries.insert(format!("entry|{}", lower_name)) {
                        report.add(
                            ScanFinding::new(
                                format!("Cheat Crash Artifact in Windows Error Reporting: {}", file_name),
                                FindingCategory::WindowsForensics,
                                VerdictLevel::Detection,
                                format!(
                                    "Dziennik Windows Error Reporting zarejestrował awarię (crash) narzędzia powiązanego z cheatem ({}) w bieżącej sesji systemu ({}). Nawet po usunięciu pliku z dysku, system Windows zachował trwały ślad jego wykonania.",
                                    kw, time_formatted
                                ),
                            )
                            .with_evidence("Ścieżka raportu WER", path.to_string_lossy().to_string())
                            .with_evidence("Nazwa pliku / katalogu", file_name.clone())
                            .with_evidence("Czas awarii w bieżącej sesji", time_formatted.clone())
                            .with_evidence("Wykryty moduł", kw.to_string()),
                        );
                    }
                }
            }

            // 2. Inspect structured fields of Report.wer (AppPath, AppName, LoadedModule[], Sig[])
            if let (Some(report_wer), Some(wer)) = (report_wer_path, parsed_wer) {
                let is_minecraft = lower_name.contains("javaw.exe")
                    || wer
                        .app_name
                        .as_deref()
                        .map_or(false, |n| n.eq_ignore_ascii_case("javaw.exe"))
                    || wer
                        .app_path
                        .as_deref()
                        .map_or(false, |p| p.to_lowercase().ends_with("\\javaw.exe"));

                // 2a. Check AppPath for masqueraded system executable or cheat keywords
                if let Some(ref app_path) = wer.app_path {
                    if !app_path_whitelisted {
                        if let Some(fake_name) = is_fake_system_executable(app_path) {
                            if reported_entries.insert(format!("wer_fake|{}", app_path.to_lowercase())) {
                                report.add(
                                    ScanFinding::new(
                                        format!("Masqueraded System Process Crashed in WER: {}", fake_name),
                                        FindingCategory::WindowsForensics,
                                        VerdictLevel::Detection,
                                        format!(
                                            "Raport awarii Report.wer z bieżącej sesji wskazuje na sfałszowany proces systemowy '{}': {}.",
                                            fake_name, app_path
                                        ),
                                    )
                                    .with_evidence("Ścieżka Report.wer", report_wer.to_string_lossy().to_string())
                                    .with_evidence("AppPath", app_path.clone())
                                    .with_evidence("Podszywanie pod proces", fake_name.to_string())
                                    .with_evidence("Czas zdarzenia", time_formatted.clone()),
                                );
                            }
                        } else if let Some(kw) = find_matching_keyword(app_path, &cheat_keywords) {
                            if reported_entries.insert(format!("wer_app|{}|{}", app_path.to_lowercase(), kw)) {
                                report.add(
                                    ScanFinding::new(
                                        format!("Cheat Executable Crash Recorded in Report.wer ({})", kw),
                                        FindingCategory::WindowsForensics,
                                        VerdictLevel::Detection,
                                        format!(
                                            "Raport awarii Windows Error Reporting (Report.wer) z bieżącej sesji dotyczy aplikacji powiązanej z cheatem ({}): {}.",
                                            kw, app_path
                                        ),
                                    )
                                    .with_evidence("Ścieżka Report.wer", report_wer.to_string_lossy().to_string())
                                    .with_evidence("AppPath", app_path.clone())
                                    .with_evidence("Czas zdarzenia", time_formatted.clone())
                                    .with_evidence("Wykryte słowo kluczowe", kw.to_string()),
                                );
                            }
                        }
                    }
                }

                // 2b. Check AppName if AppPath was not whitelisted
                if !app_path_whitelisted {
                    if let Some(ref app_name) = wer.app_name {
                        if let Some(kw) = find_matching_keyword(app_name, &cheat_keywords) {
                            if reported_entries.insert(format!("wer_appname|{}|{}", app_name.to_lowercase(), kw)) {
                                report.add(
                                    ScanFinding::new(
                                        format!("Cheat Application Crash Recorded in Report.wer ({})", kw),
                                        FindingCategory::WindowsForensics,
                                        VerdictLevel::Detection,
                                        format!(
                                            "Raport awarii Report.wer z bieżącej sesji dotyczy podejrzanej aplikacji {} ({}).",
                                            app_name, kw
                                        ),
                                    )
                                    .with_evidence("Ścieżka Report.wer", report_wer.to_string_lossy().to_string())
                                    .with_evidence("AppName", app_name.clone())
                                    .with_evidence("Czas zdarzenia", time_formatted.clone())
                                    .with_evidence("Wykryte słowo kluczowe", kw.to_string()),
                                );
                            }
                        }
                    }
                }

                // 2c. Check each LoadedModule[i] independently (prevents fabric-loader in one module from hiding loader.dll in another)
                for module_path in &wer.loaded_modules {
                    if is_whitelisted_executable(module_path) {
                        continue;
                    }

                    if let Some(fake_name) = is_fake_system_executable(module_path) {
                        if reported_entries.insert(format!("wer_mod_fake|{}", module_path.to_lowercase())) {
                            report.add(
                                ScanFinding::new(
                                    format!("Masqueraded Module in WER Crash Report: {}", fake_name),
                                    FindingCategory::WindowsForensics,
                                    VerdictLevel::Detection,
                                    format!(
                                        "W liście załadowanych modułów raportu awarii Report.wer wykryto sfałszowany plik systemowy '{}': {}.",
                                        fake_name, module_path
                                    ),
                                )
                                .with_evidence("Ścieżka Report.wer", report_wer.to_string_lossy().to_string())
                                .with_evidence("LoadedModule", module_path.clone())
                                .with_evidence("Czas zdarzenia", time_formatted.clone()),
                            );
                        }
                        continue;
                    }

                    if let Some(kw) = find_matching_keyword(module_path, &cheat_keywords) {
                        let dedup_key = format!("wer_mod|{}|{}", module_path.to_lowercase(), kw);
                        if reported_entries.insert(dedup_key) {
                            let (title, category, desc) = if is_minecraft {
                                (
                                    format!("Minecraft Crash Report Linked to Cheat Module ({})", kw),
                                    FindingCategory::MinecraftRuntime,
                                    format!(
                                        "W pliku raportu awarii Minecrafta (javaw.exe) z bieżącej sesji odnaleziono załadowany moduł cheata ({}): {}.",
                                        kw, module_path
                                    ),
                                )
                            } else {
                                (
                                    format!("WER Crash Report Linked to Cheat Module ({})", kw),
                                    FindingCategory::WindowsForensics,
                                    format!(
                                        "W raporcie awarii Report.wer z bieżącej sesji odnaleziono załadowany moduł powiązany z cheatem ({}): {}.",
                                        kw, module_path
                                    ),
                                )
                            };

                            report.add(
                                ScanFinding::new(title, category, VerdictLevel::Detection, desc)
                                    .with_evidence("Ścieżka Report.wer", report_wer.to_string_lossy().to_string())
                                    .with_evidence("Załadowany moduł (LoadedModule)", module_path.clone())
                                    .with_evidence("Czas zdarzenia", time_formatted.clone())
                                    .with_evidence("Wykryty moduł błędu", kw.to_string()),
                            );
                        }
                    }
                }

                // 2d. Check structured Sig[...] signature values individually
                for (sig_key, sig_val) in &wer.sig_values {
                    if sig_val.contains(":\\") && is_whitelisted_executable(sig_val) {
                        continue;
                    }
                    if let Some(kw) = find_matching_keyword(sig_val, &cheat_keywords) {
                        let dedup_key = format!(
                            "wer_sig|{}|{}|{}",
                            report_wer.to_string_lossy().to_lowercase(),
                            sig_val.to_lowercase(),
                            kw
                        );
                        if reported_entries.insert(dedup_key) {
                            let (title, category) = if is_minecraft {
                                (
                                    format!("Minecraft Crash Signature Linked to Cheat ({})", kw),
                                    FindingCategory::MinecraftRuntime,
                                )
                            } else {
                                (
                                    format!("WER Crash Signature Linked to Cheat ({})", kw),
                                    FindingCategory::WindowsForensics,
                                )
                            };

                            report.add(
                                ScanFinding::new(
                                    title,
                                    category,
                                    VerdictLevel::Detection,
                                    format!(
                                        "W sygnaturze awarii Report.wer ({}={}) z bieżącej sesji wykryto odwołanie do modułu cheata: {}.",
                                        sig_key, sig_val, kw
                                    ),
                                )
                                .with_evidence("Ścieżka Report.wer", report_wer.to_string_lossy().to_string())
                                .with_evidence("Pole sygnatury", format!("{}={}", sig_key, sig_val))
                                .with_evidence("Czas zdarzenia", time_formatted.clone())
                                .with_evidence("Wykryty moduł błędu", kw.to_string()),
                            );
                        }
                    }
                }
            }
        }
    }
}

/// Helper function reading Report.wer files (bounded to 256 KB) encoded in UTF-16 LE or UTF-8
fn read_wer_file(path: &Path) -> Option<String> {
    let file = File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_WER_REPORT_BYTES).read_to_end(&mut bytes).ok()?;
    Some(crate::scanner::tampering::decode_bytes_lossy_utf8_or_utf16(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wer_read_lossy() {
        assert_eq!(
            read_wer_file(&std::path::PathBuf::from("non_existent_file_test")),
            None
        );
        let sample_bytes = "EventType=APPCRASH\nAppName=vape.exe".as_bytes();
        let decoded = crate::scanner::tampering::decode_bytes_lossy_utf8_or_utf16(sample_bytes);
        assert!(decoded.contains("vape.exe"));
    }

    #[test]
    fn test_wer_structured_field_parsing_isolates_fabric_loader() {
        let report = "\
EventType=APPCRASH
AppName=javaw.exe
AppPath=C:\\Program Files\\Java\\jre\\bin\\javaw.exe
Sig[0].Name=Application Name
Sig[0].Value=javaw.exe
Sig[3].Name=Fault Module Name
Sig[3].Value=vape_inject.dll
LoadedModule[0]=C:\\Users\\player\\.minecraft\\libraries\\fabric-loader-0.16.0.jar
LoadedModule[1]=C:\\Users\\player\\AppData\\Local\\Temp\\loader.dll
";
        let parsed = parse_wer_structured_fields(report);
        assert_eq!(parsed.app_name.as_deref(), Some("javaw.exe"));
        assert_eq!(
            parsed.app_path.as_deref(),
            Some(r"C:\Program Files\Java\jre\bin\javaw.exe")
        );
        assert_eq!(parsed.loaded_modules.len(), 2);
        // fabric-loader must NOT match "loader", while isolated loader.dll MUST match "loader"
        assert!(!is_cheat_keyword_match(&parsed.loaded_modules[0], "loader"));
        assert!(is_cheat_keyword_match(&parsed.loaded_modules[1], "loader"));
        assert!(parsed.sig_values.iter().any(|(_, v)| v == "vape_inject.dll"));
    }
}
