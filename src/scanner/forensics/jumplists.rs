use crate::report::{FindingCategory, ScanFinding, ScanReport, VerdictLevel};
use crate::scanner::forensics::{
    format_system_time, is_cheat_keyword_match, is_fake_system_executable,
    is_system_time_in_current_session, is_whitelisted_executable,
};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_JUMPLIST_READ_BYTES: u64 = 8 * 1024 * 1024;

/// Collects deduplicated Jump List directories (`AutomaticDestinations` & `CustomDestinations`)
/// across `%APPDATA%` and all user profiles under `%SystemDrive%\Users\*`.
fn collect_jumplist_dirs() -> Vec<PathBuf> {
    let mut recent_roots: Vec<PathBuf> = Vec::new();
    let mut seen_roots: HashSet<String> = HashSet::new();

    let mut push_recent = |recent: PathBuf| {
        let key = recent.to_string_lossy().to_lowercase();
        if seen_roots.insert(key) {
            recent_roots.push(recent);
        }
    };

    if let Ok(appdata) = std::env::var("APPDATA") {
        push_recent(
            PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Recent"),
        );
    }

    let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let users_root = PathBuf::from(format!("{}\\", system_drive.trim_end_matches('\\'))).join("Users");
    if let Ok(profiles) = fs::read_dir(&users_root) {
        for entry in profiles.flatten() {
            let profile_path = entry.path();
            if !profile_path.is_dir() {
                continue;
            }
            let recent = profile_path
                .join("AppData")
                .join("Roaming")
                .join("Microsoft")
                .join("Windows")
                .join("Recent");
            if recent.is_dir() {
                push_recent(recent);
            }
        }
    }

    let mut target_dirs = Vec::with_capacity(recent_roots.len() * 2);
    for recent in recent_roots {
        target_dirs.push(recent.join("AutomaticDestinations"));
        target_dirs.push(recent.join("CustomDestinations"));
    }
    target_dirs
}

/// Scans Windows Shell Jump List databases (AutomaticDestinations and CustomDestinations)
/// for traces of cheat, cleaner, and loader executions.
pub fn scan_jump_lists(report: &mut ScanReport) {
    let target_dirs = collect_jumplist_dirs();

    let cheat_keywords = [
        "vape", "slinky", "drip", "kura", "entropy", "doomsday", "prestige",
        "liquidbounce", "grimclient", "pulsarclient", "solarclient", "vengeance",
        "astralclient", "epstein", "calcium", "dclient", "dqrkis", "argonclient",
        "noxx", "pulseclient", "22qq", "meraclient", "autoclicker", "destruct",
        "selfdestruct", "stringcleaner",
    ];

    let mut reported_paths = HashSet::new();

    for dir in &target_dirs {
        if !dir.exists() {
            continue;
        }

        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(_) => continue,
        };

        for entry in entries.flatten() {
            let path = entry.path();
            let is_dest = path.extension().and_then(|e| e.to_str()).map_or(false, |ext| {
                ext.eq_ignore_ascii_case("automaticDestinations-ms")
                    || ext.eq_ignore_ascii_case("customDestinations-ms")
            });

            if !is_dest {
                continue;
            }

            // Read binary OLE JumpList file contents with a strict 8 MB cap
            let file = match File::open(&path) {
                Ok(f) => f,
                Err(_) => continue,
            };

            let mut buffer = Vec::new();
            if file
                .take(MAX_JUMPLIST_READ_BYTES)
                .read_to_end(&mut buffer)
                .is_err()
                || buffer.len() < 16
            {
                continue;
            }

            let file_name = path.file_name().unwrap_or_default().to_string_lossy().to_string();
            let db_mtime_formatted = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .map(format_system_time);

            // Extract paths from UTF-16LE and ASCII/ANSI bytes
            let extracted_paths = extract_jump_list_paths(&buffer);

            for extracted in extracted_paths {
                let lower = extracted.to_lowercase();

                if is_whitelisted_executable(&lower) {
                    continue;
                }

                if let Some(fake_name) = is_fake_system_executable(&extracted) {
                    if reported_paths.insert(lower.clone()) {
                        report.add(
                            ScanFinding::new(
                                "Masqueraded System Process in Jump Lists",
                                FindingCategory::WindowsForensics,
                                VerdictLevel::Detection,
                                format!(
                                    "Baza Jump Lists zarejestrowała dostęp do sfałszowanego procesu systemowego '{}': {}",
                                    fake_name, extracted
                                ),
                            )
                            .with_evidence("Zarejestrowana ścieżka", extracted.clone())
                            .with_evidence("Podszywanie pod proces", fake_name.to_string())
                            .with_evidence("Plik bazy JumpList", file_name.clone()),
                        );
                    }
                    continue;
                }

                for kw in &cheat_keywords {
                    // Token boundary verification (prevents false-positives e.g. "weedclient" -> "dclient")
                    if is_cheat_keyword_match(&lower, kw) {
                        if !reported_paths.insert(lower.clone()) {
                            break;
                        }

                        let target_path = Path::new(&extracted);
                        let file_exists = target_path.exists();

                        if file_exists {
                            // File PHYSICALLY EXISTS on disk (rely only on modified/created timestamps, not atime)
                            let mut in_current_session = false;
                            let mut file_time_formatted = None;

                            if let Ok(meta) = fs::metadata(target_path) {
                                for t in [meta.modified().ok(), meta.created().ok()].into_iter().flatten() {
                                    if is_system_time_in_current_session(t) {
                                        in_current_session = true;
                                        file_time_formatted = Some(format_system_time(t));
                                        break;
                                    }
                                }
                            }

                            if in_current_session {
                                report.add(
                                    ScanFinding::new(
                                        format!("Active Cheat File on Disk (Jump List Trace): {}", kw),
                                        FindingCategory::WindowsForensics,
                                        VerdictLevel::Detection,
                                        format!(
                                            "Baza list szybkiego dostępu (Jump Lists) oraz system plików potwierdziły obecność i aktywność pliku cheata na dysku w bieżącej sesji: {}.",
                                            extracted
                                        ),
                                    )
                                    .with_evidence("Zarejestrowana ścieżka", extracted.clone())
                                    .with_evidence("Status pliku na dysku", "Istnieje na dysku (aktywny w bieżącej sesji)".to_string())
                                    .with_evidence("Czas aktywności pliku", file_time_formatted.unwrap_or_else(|| "Bieżąca sesja".to_string()))
                                    .with_evidence("Plik bazy JumpList", file_name.clone())
                                    .with_evidence("Wykryte słowo kluczowe", kw.to_string()),
                                );
                            } else {
                                report.add(
                                    ScanFinding::new(
                                        format!("Historical Cheat File Found on Disk (Jump List Reference): {}", kw),
                                        FindingCategory::WindowsForensics,
                                        VerdictLevel::Warning,
                                        format!(
                                            "Plik powiązany z cheatem został odnaleziony na dysku i widnieje w listach szybkiego dostępu (Jump Lists), lecz nie wykazuje aktywności w bieżącej sesji: {}.",
                                            extracted
                                        ),
                                    )
                                    .with_evidence("Zarejestrowana ścieżka", extracted.clone())
                                    .with_evidence("Status pliku na dysku", "Istnieje na dysku (brak aktywności w bieżącej sesji)".to_string())
                                    .with_evidence("Plik bazy JumpList", file_name.clone())
                                    .with_evidence("Wykryte słowo kluczowe", kw.to_string()),
                                );
                            }
                        } else {
                            // File DOES NOT EXIST ON DISK (previously deleted).
                            // Jump Lists retain MRU entries for weeks. This entry is historical and cannot be qualified as Detection in current session.
                            report.add(
                                ScanFinding::new(
                                    format!("Historical Reference to Deleted Cheat in Windows Jump Lists: {}", kw),
                                    FindingCategory::WindowsForensics,
                                    VerdictLevel::Warning,
                                    format!(
                                        "Baza list szybkiego dostępu powłoki (Windows Jump Lists) zawiera historyczne odwołanie do pliku cheata, który został wcześniej usunięty z dysku: {}.",
                                        extracted
                                    ),
                                )
                                .with_evidence("Zarejestrowana ścieżka", extracted.clone())
                                .with_evidence("Status pliku na dysku", "Usunięty (brak pliku na dysku)".to_string())
                                .with_evidence("Kwalifikacja", "Historyczny artefakt powłoki Windows (plik usunięty w przeszłości)".to_string())
                                .with_evidence("Plik bazy JumpList", file_name.clone())
                                .with_evidence(
                                    "Ostatnia modyfikacja bazy JumpList",
                                    db_mtime_formatted.clone().unwrap_or_else(|| "Nieznana".to_string()),
                                )
                                .with_evidence("Wykryte słowo kluczowe", kw.to_string()),
                            );
                        }
                        break;
                    }
                }
            }
        }
    }
}

fn has_target_executable_extension(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".exe")
        || lower.ends_with(".jar")
        || lower.ends_with(".dll")
        || lower.ends_with(".bat")
        || lower.ends_with(".ps1")
}

fn is_valid_win_path_u16(c: u16) -> bool {
    if c < 0x20 || c == 0x7F {
        return false;
    }
    if (0x80..=0x9F).contains(&c) || matches!(c, 0x3C | 0x3E | 0x22 | 0x7C | 0x3F | 0x2A) {
        return false;
    }
    if (0xD800..=0xDFFF).contains(&c) || c >= 0xFDD0 {
        return false;
    }
    char::from_u32(c as u32).map_or(false, |ch| !ch.is_control())
}

fn is_valid_win_path_ascii(b: u8) -> bool {
    (0x20..0x7F).contains(&b) && !matches!(b, b'<' | b'>' | b'"' | b'|' | b'?' | b'*')
}

/// Extracts Windows executable path strings (C:\...) encoded in UTF-16LE (any byte alignment,
/// supporting Unicode/Polish characters) and ASCII/ANSI (`LocalBasePath` in embedded `.lnk` streams).
fn extract_jump_list_paths(buf: &[u8]) -> Vec<String> {
    let mut results = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    // 1. UTF-16LE scanning at every byte offset (handles both even and odd alignments + Unicode paths)
    let mut i = 0usize;
    while i + 6 <= buf.len() {
        if buf[i].is_ascii_alphabetic()
            && buf[i + 1] == 0
            && buf[i + 2] == b':'
            && buf[i + 3] == 0
            && buf[i + 4] == b'\\'
            && buf[i + 5] == 0
        {
            let mut u16_chars = Vec::new();
            let mut j = i;
            while j + 2 <= buf.len() {
                let code_unit = u16::from_le_bytes([buf[j], buf[j + 1]]);
                if !is_valid_win_path_u16(code_unit) {
                    break;
                }
                u16_chars.push(code_unit);
                j += 2;
                if u16_chars.len() >= 320 {
                    break;
                }
            }

            if u16_chars.len() >= 6 {
                let s = String::from_utf16_lossy(&u16_chars);
                let trimmed = s.trim_end();
                if has_target_executable_extension(trimmed) && trimmed.contains('\\') {
                    if seen.insert(trimmed.to_lowercase()) {
                        results.push(trimmed.to_string());
                    }
                    i = j;
                    continue;
                }
            }
        }
        i += 1;
    }

    // 2. ASCII scanning (embedded LNK streams frequently store LocalBasePath as ANSI/ASCII)
    let mut k = 0usize;
    while k + 3 <= buf.len() {
        if buf[k].is_ascii_alphabetic()
            && buf[k + 1] == b':'
            && buf[k + 2] == b'\\'
            && (k == 0 || !buf[k - 1].is_ascii_alphabetic())
        {
            let start = k;
            let mut end = start + 3;
            while end < buf.len() && is_valid_win_path_ascii(buf[end]) && (end - start) < 320 {
                end += 1;
            }
            if end - start >= 6 {
                if let Ok(raw) = std::str::from_utf8(&buf[start..end]) {
                    let trimmed = raw.trim_end();
                    if has_target_executable_extension(trimmed) && trimmed.contains('\\') {
                        if seen.insert(trimmed.to_lowercase()) {
                            results.push(trimmed.to_string());
                        }
                        k = end;
                        continue;
                    }
                }
            }
        }
        k += 1;
    }

    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_jump_list_paths() {
        let path = "C:\\Games\\vape.exe";
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x00, 0x00, 0xFF, 0xFF]);
        for c in path.encode_utf16() {
            buf.extend_from_slice(&c.to_le_bytes());
        }
        buf.extend_from_slice(&[0x00, 0x00, 0x11, 0x22]);

        let extracted = extract_jump_list_paths(&buf);
        assert_eq!(extracted.len(), 1);
        assert_eq!(extracted[0], "C:\\Games\\vape.exe");
    }

    #[test]
    fn test_extract_jump_list_paths_odd_aligned_unicode_and_ascii() {
        let mut buf = Vec::new();
        // Odd byte prefix (3 bytes) followed by UTF-16LE path with Polish letters and uppercase .EXE
        buf.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
        let unicode_path = "C:\\Users\\Żółć\\Pulpit\\VAPE.EXE";
        for c in unicode_path.encode_utf16() {
            buf.extend_from_slice(&c.to_le_bytes());
        }
        buf.extend_from_slice(&[0x00, 0x00]);
        // ASCII LocalBasePath with uppercase .JAR
        buf.extend_from_slice(b"D:\\Mods\\dclient.JAR\0");

        let extracted = extract_jump_list_paths(&buf);
        assert!(extracted.contains(&unicode_path.to_string()));
        assert!(extracted.contains(&"D:\\Mods\\dclient.JAR".to_string()));
    }

    #[test]
    fn test_jumplist_weedclient_not_flagged_as_dclient() {
        let fake_path = "C:\\Users\\dany\\Desktop\\clients\\weedclient1.21.4.jar";
        assert!(!is_cheat_keyword_match(fake_path, "dclient"), "weedclient must NOT trigger dclient keyword!");

        let real_dclient = "C:\\Users\\dany\\Desktop\\clients\\dclient1.21.4.jar";
        assert!(is_cheat_keyword_match(real_dclient, "dclient"), "dclient1.21.4.jar MUST trigger dclient keyword!");

        let calcium_dclient = "C:\\Users\\dany\\Desktop\\calcium_dclient.jar";
        assert!(is_cheat_keyword_match(calcium_dclient, "dclient"), "calcium_dclient.jar MUST trigger dclient keyword!");

        let sakura = "C:\\Games\\sakura_mod.jar";
        assert!(!is_cheat_keyword_match(sakura, "kura"), "sakura must NOT trigger kura keyword!");

        let fabric_loader = "C:\\Minecraft\\fabric-loader-0.16.0.jar";
        assert!(!is_cheat_keyword_match(fabric_loader, "loader"), "fabric-loader must NOT trigger loader keyword!");
    }
}
