use crate::report::{FindingCategory, ScanFinding, ScanReport, VerdictLevel};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

const MAX_LNK_READ_BYTES: u64 = 1024 * 1024;
const MAX_ADS_READ_BYTES: u64 = 64 * 1024;
const ZONE_SCAN_MAX_DEPTH: usize = 2;

pub fn scan_recent_and_ads(report: &mut ScanReport) {
    scan_recent_shortcuts(report);
    scan_zone_identifiers(report);
}

fn collect_user_profile_dirs() -> Vec<PathBuf> {
    let mut profiles: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut push_profile = |p: PathBuf| {
        let key = p.to_string_lossy().to_lowercase();
        if seen.insert(key) {
            profiles.push(p);
        }
    };

    if let Ok(user_profile) = std::env::var("USERPROFILE") {
        let p = PathBuf::from(user_profile);
        if p.is_dir() {
            push_profile(p);
        }
    }

    let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let users_root = PathBuf::from(format!("{}\\", system_drive.trim_end_matches('\\'))).join("Users");
    if let Ok(entries) = fs::read_dir(&users_root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                push_profile(path);
            }
        }
    }

    profiles
}

fn collect_recent_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut push_dir = |d: PathBuf| {
        let key = d.to_string_lossy().to_lowercase();
        if seen.insert(key) && d.is_dir() {
            dirs.push(d);
        }
    };

    if let Ok(appdata) = std::env::var("APPDATA") {
        push_dir(
            PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Recent"),
        );
    }

    for profile in collect_user_profile_dirs() {
        push_dir(
            profile
                .join("AppData")
                .join("Roaming")
                .join("Microsoft")
                .join("Windows")
                .join("Recent"),
        );
    }

    dirs
}

fn matches_cheat_keyword_guarded(text: &str, keywords: &[&str]) -> bool {
    let lower = text.to_lowercase();
    keywords.iter().any(|&kw| {
        if kw == "cheat" && lower.contains("anti") {
            return false;
        }
        super::is_cheat_keyword_match(&lower, kw)
    })
}

/// Scans %APPDATA%\Microsoft\Windows\Recent (and all user profiles under %SystemDrive%\Users\*) for shortcuts to cheats
fn scan_recent_shortcuts(report: &mut ScanReport) {
    let recent_dirs = collect_recent_dirs();

    let known_cheat_keywords = [
        "vape", "slinky", "drip", "kura", "entropy", "doomsday", "prestige",
        "liquidbounce", "grimclient", "pulsarclient", "solarclient", "vengeance",
        "astralclient", "epstein", "calcium", "dclient", "dqrkis", "argonclient",
        "noxx", "pulseclient", "meraclient", "autoclicker", "destruct",
        "loader", "inject", "cleaner", "wipe", "cheat",
    ];

    let mut reported_shortcuts: HashSet<String> = HashSet::new();

    for recent_dir in &recent_dirs {
        let entries = match fs::read_dir(recent_dir) {
            Ok(e) => e,
            Err(_) => continue,
        };

        for entry in entries.flatten() {
            let path = entry.path();
            if path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("lnk"))
                != Some(true)
            {
                continue;
            }

            // Check if the shortcut was created or modified in the current system session (do not rely on atime)
            let mut in_current_session = false;
            let mut time_str = None;
            if let Ok(meta) = entry.metadata() {
                for t in [meta.modified().ok(), meta.created().ok()].into_iter().flatten() {
                    if super::is_system_time_in_current_session(t) {
                        in_current_session = true;
                        time_str = Some(super::format_system_time(t));
                        break;
                    }
                }
            }

            // Ignore historical shortcuts from before the last PC reboot
            if !in_current_session {
                continue;
            }

            let file_name = path.file_name().unwrap_or_default().to_string_lossy().to_string();
            let lower_name = file_name.to_lowercase();

            // 1. Parse binary .lnk content (bounded to 1 MB) to extract target path(s)
            let mut extracted_targets = Vec::new();
            if let Ok(file) = File::open(&path) {
                let mut buf = Vec::new();
                if file.take(MAX_LNK_READ_BYTES).read_to_end(&mut buf).is_ok() {
                    extracted_targets = extract_lnk_target_paths(&buf);
                }
            }

            let primary_target = extracted_targets.first().cloned().unwrap_or_default();

            // Whitelist check: if any resolved target executable path is a verified whitelisted executable, skip
            if !primary_target.is_empty() && super::is_whitelisted_executable(&primary_target) {
                continue;
            }

            // 2. Check if shortcut points to a spoofed system process
            let mut found_fake = None;
            for target in &extracted_targets {
                if super::is_whitelisted_executable(target) {
                    continue;
                }
                if let Some(fake_name) = super::is_fake_system_executable(target) {
                    found_fake = Some((target.clone(), fake_name));
                    break;
                }
            }

            if let Some((fake_target, fake_name)) = found_fake {
                if reported_shortcuts.insert(path.to_string_lossy().to_lowercase()) {
                    report.add(
                        ScanFinding::new(
                            "Masqueraded System Process in Recent LNK (Current Session)",
                            FindingCategory::WindowsForensics,
                            VerdictLevel::Detection,
                            format!(
                                "W folderze Recent odnaleziono skrót LNK wskazujący na sfałszowany proces systemowy '{}' pod adresem: {}",
                                fake_name, fake_target
                            ),
                        )
                        .with_evidence("Nazwa skrótu", file_name.clone())
                        .with_evidence("Ścieżka docelowa", fake_target)
                        .with_evidence("Podszywanie pod proces", fake_name.to_string())
                        .with_evidence(
                            "Data modyfikacji w bieżącej sesji",
                            time_str.clone().unwrap_or_else(|| "Bieżąca sesja".to_string()),
                        ),
                    );
                }
                continue;
            }

            // 3. Check by LNK shortcut filename itself (with "cheat" vs "anti" guard)
            let mut matched = matches_cheat_keyword_guarded(&lower_name, &known_cheat_keywords);
            let mut target_hint = primary_target;

            // 4. Check extracted target paths (with whitelist and "cheat" vs "anti" guard)
            for target in &extracted_targets {
                if super::is_whitelisted_executable(target) {
                    continue;
                }
                if matches_cheat_keyword_guarded(target, &known_cheat_keywords) {
                    matched = true;
                    target_hint = target.clone();
                    break;
                }
            }

            if matched && reported_shortcuts.insert(path.to_string_lossy().to_lowercase()) {
                let mut finding = ScanFinding::new(
                    "Cheat / Loader Shortcut in Windows Recent Artifacts (Current Session)",
                    FindingCategory::WindowsForensics,
                    VerdictLevel::Detection,
                    "W folderze niedawno otwieranych elementów (Recent) w bieżącej sesji zidentyfikowano skrót LNK wskazujący na oprogramowanie cheata lub loadera.",
                )
                .with_evidence("Nazwa skrótu", file_name)
                .with_evidence("Ścieżka skrótu", path.to_string_lossy().to_string())
                .with_evidence("Sesja", "Bieżąca sesja systemu (od ostatniego startu PC)".to_string());

                if let Some(ref ts) = time_str {
                    finding = finding.with_evidence("Czas aktywności skrótu", ts.clone());
                }

                if !target_hint.is_empty() {
                    let target_exists = Path::new(&target_hint).exists();
                    finding = finding.with_evidence("Ścieżka docelowa skrótu", target_hint);
                    if !target_exists {
                        finding = finding.with_evidence(
                            "Stan pliku docelowego",
                            "Plik usunięty z dysku po uruchomieniu (ślad po Self-Destruct / usuniętym loaderze)".to_string(),
                        );
                    }
                }

                report.add(finding);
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

/// Extracts readable disk paths (e.g. C:\...) in both UTF-16LE (Unicode/Polish paths, any alignment)
/// and ASCII from raw .lnk file bytes.
fn extract_lnk_target_paths(buf: &[u8]) -> Vec<String> {
    let mut results = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    // 1. UTF-16LE pass first (preserves Unicode/Polish characters faithfully)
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

    // 2. ASCII pass (LocalBasePath in Shell LinkInfo is ANSI/ASCII)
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
                if let Ok(path_str) = std::str::from_utf8(&buf[start..end]) {
                    let trimmed = path_str.trim_end();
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

fn collect_zone_target_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    let mut push_dir = |d: PathBuf| {
        let key = d.to_string_lossy().to_lowercase();
        if seen.insert(key) && d.is_dir() {
            dirs.push(d);
        }
    };

    for profile in collect_user_profile_dirs() {
        push_dir(profile.join("Downloads"));
        push_dir(profile.join("Desktop"));
        // Windows 11 OneDrive Known Folder Move (KFM) Desktop
        push_dir(profile.join("OneDrive").join("Desktop"));
    }

    dirs
}

/// Skanuje alternatywne strumienie danych (:Zone.Identifier) w folderach Downloads, Desktop oraz OneDrive\Desktop
/// (dla wszystkich profili użytkowników, do głębokości 2)
fn scan_zone_identifiers(report: &mut ScanReport) {
    let target_dirs = collect_zone_target_dirs();

    let cheat_download_domains = [
        "vape.gg", "drip.gg", "slinky.gg", "entropy.club", "doomsday.rip",
        "doomsday.client", "breeze.rip", "prestigeclient.vip", "liquidbounce.net",
        "lithiumclient.wtf", "kura.client", "vengeance", "pulseclient", "meraclient",
    ];

    let cheat_url_keywords = [
        "vape", "slinky", "drip", "kura", "entropy", "doomsday", "prestige",
        "liquidbounce", "grimclient", "pulsarclient", "solarclient", "vengeance",
        "astralclient", "epstein", "dclient", "dqrkis", "argonclient", "pulseclient",
        "meraclient", "autoclicker",
    ];

    let mut reported_files: HashSet<String> = HashSet::new();

    for dir in &target_dirs {
        scan_zone_dir_bounded(
            dir,
            0,
            ZONE_SCAN_MAX_DEPTH,
            &cheat_download_domains,
            &cheat_url_keywords,
            &mut reported_files,
            report,
        );
    }
}

fn scan_zone_dir_bounded(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    cheat_download_domains: &[&str],
    cheat_url_keywords: &[&str],
    reported_files: &mut HashSet<String>,
    report: &mut ScanReport,
) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if depth < max_depth {
                scan_zone_dir_bounded(
                    &path,
                    depth + 1,
                    max_depth,
                    cheat_download_domains,
                    cheat_url_keywords,
                    reported_files,
                    report,
                );
            }
            continue;
        }

        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_lowercase();
        if ext != "exe"
            && ext != "jar"
            && ext != "dll"
            && ext != "zip"
            && ext != "rar"
            && ext != "bat"
            && ext != "ps1"
            && ext != "7z"
        {
            continue;
        }

        // Check if file was downloaded or modified in current system session (since last PC boot)
        let mut in_current_session = false;
        let mut time_str = None;
        if let Ok(meta) = path.metadata() {
            for t in [meta.modified().ok(), meta.created().ok()].into_iter().flatten() {
                if super::is_system_time_in_current_session(t) {
                    in_current_session = true;
                    time_str = Some(super::format_system_time(t));
                    break;
                }
            }
        }

        // Ignore files downloaded before PC reboot
        if !in_current_session {
            continue;
        }

        let ads_path_str = format!("{}:Zone.Identifier", path.to_string_lossy());
        let ads_file = match File::open(&ads_path_str) {
            Ok(f) => f,
            Err(_) => continue,
        };

        let reader = BufReader::new(ads_file.take(MAX_ADS_READ_BYTES));
        let mut host_url = String::new();
        let mut referrer_url = String::new();

        for line_res in reader.lines() {
            let line = match line_res {
                Ok(l) => l,
                Err(_) => continue,
            };

            let trimmed = line.trim();
            if let Some(url) = trimmed.strip_prefix("HostUrl=") {
                host_url = url.trim().to_string();
            } else if let Some(ref_url) = trimmed.strip_prefix("ReferrerUrl=") {
                referrer_url = ref_url.trim().to_string();
            }
        }

        let host_lower = host_url.to_lowercase();
        let referrer_lower = referrer_url.to_lowercase();

        let matches_cheat_domain = cheat_download_domains
            .iter()
            .any(|&d| host_lower.contains(d) || referrer_lower.contains(d));
        let matches_cheat_keyword = cheat_url_keywords.iter().any(|&k| {
            super::is_cheat_keyword_match(&host_lower, k)
                || super::is_cheat_keyword_match(&referrer_lower, k)
        });

        if (matches_cheat_domain || matches_cheat_keyword)
            && reported_files.insert(path.to_string_lossy().to_lowercase())
        {
            let mut finding = ScanFinding::new(
                "Cheat Download Origin Recorded in Zone.Identifier Stream (Current Session)",
                FindingCategory::WindowsForensics,
                VerdictLevel::Detection,
                "W metadanych pobierania pliku w bieżącej sesji (strumień NTFS Zone.Identifier) wykryto pobranie cheata z zewnętrznego serwera lub sieci Discord.",
            )
            .with_evidence("Plik lokalny", path.to_string_lossy().to_string())
            .with_evidence("Sesja", "Bieżąca sesja systemu (od ostatniego startu PC)".to_string());

            if let Some(ref ts) = time_str {
                finding = finding.with_evidence("Czas pobrania / modyfikacji", ts.clone());
            }

            if !host_url.is_empty() {
                finding = finding.with_evidence("Pobrano z adresu (HostUrl)", host_url);
            }
            if !referrer_url.is_empty() {
                finding = finding.with_evidence("Strona źródłowa (ReferrerUrl)", referrer_url);
            }

            report.add(finding);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_lnk_target_paths_unicode_and_ascii() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x4C, 0x00, 0x00, 0x00, 0x01]);
        let unicode_path = "C:\\Users\\Żółć\\Desktop\\Inject.DLL";
        for c in unicode_path.encode_utf16() {
            buf.extend_from_slice(&c.to_le_bytes());
        }
        buf.extend_from_slice(&[0x00, 0x00]);
        buf.extend_from_slice(b"D:\\Tools\\clean.PS1\0");

        let paths = extract_lnk_target_paths(&buf);
        assert!(paths.contains(&unicode_path.to_string()));
        assert!(paths.contains(&"D:\\Tools\\clean.PS1".to_string()));
    }

    #[test]
    fn test_anti_cheat_lnk_not_flagged() {
        let keywords = ["vape", "cheat", "loader"];
        assert!(!matches_cheat_keyword_guarded("anti-cheat.lnk", &keywords));
        assert!(!matches_cheat_keyword_guarded("Easy Anti-Cheat.lnk", &keywords));
        assert!(matches_cheat_keyword_guarded("my_cheat.lnk", &keywords));
    }
}
