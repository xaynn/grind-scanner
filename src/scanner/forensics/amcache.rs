use crate::report::{FindingCategory, ScanFinding, ScanReport, VerdictLevel};
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;

const ERROR_SHARING_VIOLATION: i32 = 32;

/// Attempts to enable SeBackupPrivilege on the current process token before reading Amcache.hve
fn enable_backup_privilege() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, LUID};
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) == 0
        {
            return false;
        }

        let priv_name: Vec<u16> = "SeBackupPrivilege\0".encode_utf16().collect();
        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };

        let ok = if LookupPrivilegeValueW(std::ptr::null(), priv_name.as_ptr(), &mut luid) != 0 {
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            AdjustTokenPrivileges(
                token,
                0,
                &tp,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ) != 0
                && GetLastError() == 0
        } else {
            false
        };

        CloseHandle(token);
        ok
    }
}

pub fn scan_amcache(report: &mut ScanReport) {
    let sys_root = super::system_root();
    let amcache_path = format!("{}\\appcompat\\Programs\\Amcache.hve", sys_root);

    // Enable SeBackupPrivilege prior to opening the registry hive file
    let _backup_priv_enabled = enable_backup_privilege();

    // Attempt to open live Amcache.hve; if kernel-locked (ERROR_SHARING_VIOLATION), try Volume Shadow Copies
    let (mut file, source_label) = match open_amcache_file(&amcache_path) {
        Ok(f) => (f, amcache_path.clone()),
        Err(err) => {
            let raw_code = err.raw_os_error();
            if raw_code == Some(ERROR_SHARING_VIOLATION) {
                if let Some((vss_file, vss_path)) = open_amcache_from_shadow_copy(&sys_root) {
                    (vss_file, vss_path)
                } else {
                    report.add(
                        ScanFinding::new(
                            "Amcache.hve Locked by Windows Kernel (Live Registry Hive)",
                            FindingCategory::WindowsForensics,
                            VerdictLevel::Information,
                            "Plik Amcache.hve jest obecnie zablokowany na wyłączność przez jądro systemu Windows (ERROR_SHARING_VIOLATION) i nie znaleziono dostępnej kopii w tle (Volume Shadow Copy).",
                        )
                        .with_evidence("Ścieżka pliku", amcache_path)
                        .with_evidence("Win32 Error", "32 (ERROR_SHARING_VIOLATION)".to_string()),
                    );
                    return;
                }
            } else {
                report.add(
                    ScanFinding::new(
                        "Amcache.hve Forensics (Requires Administrator)",
                        FindingCategory::WindowsForensics,
                        VerdictLevel::Information,
                        format!(
                            "Odczyt bazy Amcache.hve (rejestr kompatybilności aplikacji) nie powiódł się ({}). Wymagane uprawnienia administratora.",
                            err
                        ),
                    )
                    .with_evidence("Ścieżka pliku", amcache_path),
                );
                return;
            }
        }
    };

    // Read up to 64 MB of the Amcache hive
    let mut buffer = Vec::new();
    let mut chunk = vec![0u8; 1024 * 1024]; // 1MB chunks
    let mut total_read = 0usize;
    const MAX_READ: usize = 64 * 1024 * 1024;

    while total_read < MAX_READ {
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buffer.extend_from_slice(&chunk[..n]);
                total_read += n;
            }
            Err(_) => break,
        }
    }

    if buffer.len() < 4 || &buffer[0..4] != b"regf" {
        return;
    }

    let cheat_keywords = [
        "vape", "drip", "doomsday", "slinky", "cleaner", "selfdestruct", "destruct",
        "loader", "injector", "bypass", "hitbox", "autoclicker", "reach",
        "clicker", "kura", "mera", "raven", "liquidbounce", "ghostclient",
    ];

    let mut reported_paths = HashSet::new();
    let mut findings_count = 0usize;

    // Scan extracted UTF-16LE paths from Amcache registry cells
    let extracted_paths = extract_amcache_paths(&buffer);

    for path_str in extracted_paths {
        let lower = path_str.to_lowercase();

        // Check if this is an .exe or .jar file
        let is_executable = lower.ends_with(".exe") || lower.ends_with(".jar");
        if !is_executable {
            continue;
        }

        // Skip whitelisted executables / authentic scanner / legitimate signed installations
        if super::is_whitelisted_executable(&lower) {
            continue;
        }

        let file_path = Path::new(&path_str);
        let file_name = match file_path.file_name().and_then(|n| n.to_str()) {
            Some(name) => name,
            None => continue,
        };
        let lower_file_name = file_name.to_lowercase();

        // 1. Check if the filename matches cheat keywords
        let mut matched_keyword = None;
        for kw in &cheat_keywords {
            if super::is_cheat_keyword_match(&lower_file_name, kw) {
                matched_keyword = Some(*kw);
                break;
            }
        }

        // Check if the file or its Prefetch trace was active in the CURRENT system session
        // (Do NOT rely on meta.accessed() as AV/indexing updates atime)
        let file_exists = file_path.exists();
        let mut in_current_session = false;
        let mut time_str = None;

        if file_exists {
            if let Ok(meta) = std::fs::metadata(file_path) {
                for t in [meta.modified().ok(), meta.created().ok()].into_iter().flatten() {
                    if super::is_system_time_in_current_session(t) {
                        in_current_session = true;
                        time_str = Some(super::format_system_time(t));
                        break;
                    }
                }
            }
        }

        // Correlate .exe with Windows Prefetch cache (Windows does not generate .pf files for .jar)
        if !in_current_session && lower.ends_with(".exe") {
            if let Some((pf_ft, is_curr_sess)) = super::check_prefetch_for_executable(file_name) {
                if is_curr_sess {
                    in_current_session = true;
                    time_str = super::format_filetime(pf_ft);
                }
            }
        }

        // Check for system process masquerading (e.g. Desktop\svchost.exe) in Amcache
        if let Some(fake_name) = super::is_fake_system_executable(&path_str) {
            if in_current_session && reported_paths.insert(lower.clone()) {
                report.add(
                    ScanFinding::new(
                        "Masqueraded System Process in Current Session (Amcache)",
                        FindingCategory::WindowsForensics,
                        VerdictLevel::Detection,
                        format!("Baza Amcache.hve zarejestrowała wykonanie sfałszowanego procesu systemowego '{}' w bieżącej sesji: {}", fake_name, path_str),
                    )
                    .with_evidence("Ścieżka pliku (Amcache)", path_str.clone())
                    .with_evidence("Podszywanie pod proces", fake_name.to_string())
                    .with_evidence("Czas aktywności w bieżącej sesji", time_str.clone().unwrap_or_else(|| "Bieżąca sesja".to_string()))
                    .with_evidence("Baza dowodowa", source_label.clone()),
                );
                findings_count += 1;
            }
            continue;
        }

        if let Some(kw) = matched_keyword {
            // Flag cheat-named executables/JARs when confirmed in current session OR when deleted from disk
            // (without requiring a nonexistent .pf file for deleted .jar / unprefetched .exe binaries!)
            if in_current_session {
                if reported_paths.insert(lower.clone()) {
                    let status_disk = if file_exists {
                        "Plik nadal obecny na dysku"
                    } else {
                        "Plik USUNIĘTY z dysku po wykonaniu w bieżącej sesji (Anti-Forensics / Self-Destruct)"
                    };

                    let mut finding = ScanFinding::new(
                        format!("Cheat Traced in Amcache.hve Forensics (Current Session): {}", file_name),
                        FindingCategory::WindowsForensics,
                        VerdictLevel::Detection,
                        format!(
                            "Baza kompatybilności Windows Amcache.hve zarejestrowała narzędzie/cheata w bieżącej sesji systemu: {}. {}",
                            path_str, status_disk
                        ),
                    )
                    .with_evidence("Ścieżka pliku (Amcache)", path_str.clone())
                    .with_evidence("Nazwa pliku", file_name.to_string())
                    .with_evidence("Dopasowany wzorzec", kw.to_string())
                    .with_evidence("Status na dysku", status_disk.to_string())
                    .with_evidence("Sesja", "Bieżąca sesja systemu (od ostatniego startu PC)".to_string())
                    .with_evidence("Baza dowodowa", source_label.clone());

                    if let Some(ref t) = time_str {
                        finding = finding.with_evidence("Czas aktywności", t.clone());
                    }

                    report.add(finding);
                    findings_count += 1;
                }
            } else if !file_exists && reported_paths.insert(lower.clone()) {
                let finding = ScanFinding::new(
                    format!("Deleted Cheat Executable/JAR Traced in Amcache.hve: {}", file_name),
                    FindingCategory::WindowsForensics,
                    VerdictLevel::Warning,
                    format!(
                        "Baza Amcache.hve zawiera wpis dla usuniętego pliku o nazwie cheata/loadera: {}.",
                        path_str
                    ),
                )
                .with_evidence("Ścieżka pliku (Amcache)", path_str.clone())
                .with_evidence("Nazwa pliku", file_name.to_string())
                .with_evidence("Dopasowany wzorzec", kw.to_string())
                .with_evidence("Status na dysku", "Plik usunięty z dysku (brak na dysku)".to_string())
                .with_evidence("Baza dowodowa", source_label.clone());

                report.add(finding);
                findings_count += 1;
            }
        }

        if findings_count >= 50 {
            break;
        }
    }
}

/// Attempts to open Amcache.hve from the most recent readable Volume Shadow Copy (1..=8)
fn open_amcache_from_shadow_copy(sys_root: &str) -> Option<(File, String)> {
    let rel_sys_root = if sys_root.len() >= 3 && sys_root.as_bytes()[1] == b':' {
        sys_root[2..].trim_start_matches('\\')
    } else {
        "Windows"
    };

    for idx in (1..=8).rev() {
        let vss_path = format!(
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy{}\{}\appcompat\Programs\Amcache.hve",
            idx, rel_sys_root
        );
        if let Ok(file) = open_amcache_file(&vss_path) {
            return Some((file, vss_path));
        }
    }
    None
}

/// Safely opens Amcache.hve using WinAPI CreateFileW with BACKUP_SEMANTICS flags
fn open_amcache_file(path_str: &str) -> std::io::Result<File> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_READ, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    let path_w: Vec<u16> = format!("{}\0", path_str).encode_utf16().collect();
    unsafe {
        let handle = CreateFileW(
            path_w.as_ptr(),
            FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        );

        if handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }

        Ok(File::from_raw_handle(handle as *mut std::ffi::c_void))
    }
}

fn is_valid_amcache_path_u16(ch: u16, idx: usize) -> bool {
    // Reject NUL, ASCII control chars, DEL, C1 controls, surrogates, and non-characters
    if ch < 0x20 || ch == 0x7F || (0x80..=0x9F).contains(&ch) || (0xD800..=0xDFFF).contains(&ch) || ch >= 0xFFFE {
        return false;
    }
    // Reject illegal Windows path characters (colon allowed only at index 1, e.g. "C:\")
    if matches!(ch, 0x3C | 0x3E | 0x22 | 0x7C | 0x3F | 0x2A) {
        // < > " | ? *
        return false;
    }
    if ch == b':' as u16 && idx != 1 {
        return false;
    }
    true
}

/// Extracts Windows file paths (including non-ASCII Unicode paths) from raw bytes of Amcache.hve
pub fn extract_amcache_paths(buffer: &[u8]) -> Vec<String> {
    let mut results = Vec::new();
    let mut seen = HashSet::new();

    let len = buffer.len();
    for pos in memchr::memmem::find_iter(buffer, &[b':', 0, b'\\', 0]) {
        if pos < 2 {
            continue;
        }
        let start = pos - 2;
        if !buffer[start].is_ascii_alphabetic() || buffer[start + 1] != 0 {
            continue;
        }

        let mut u16_chars = Vec::new();
        let mut j = start;
        while j + 1 < len {
            let ch = u16::from_le_bytes([buffer[j], buffer[j + 1]]);
            if !is_valid_amcache_path_u16(ch, u16_chars.len()) {
                break;
            }
            u16_chars.push(ch);
            j += 2;
            if u16_chars.len() >= 260 {
                break;
            }
        }

        if u16_chars.len() >= 6 {
            let path = String::from_utf16_lossy(&u16_chars);
            let lower = path.to_lowercase();
            if (lower.ends_with(".exe") || lower.ends_with(".jar")) && seen.insert(lower) {
                results.push(path);
            }
        }
    }

    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_amcache_paths_utf16() {
        let sample = "C:\\Users\\User\\Downloads\\vape_v4.exe\0";
        let u16_bytes: Vec<u8> = sample.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();

        let mut buf = vec![0u8; 16];
        buf.extend_from_slice(&u16_bytes);
        buf.extend_from_slice(&[0u8; 16]);

        let paths = extract_amcache_paths(&buf);
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0], "C:\\Users\\User\\Downloads\\vape_v4.exe");
    }

    #[test]
    fn test_extract_amcache_paths_unicode_polish() {
        let sample = "C:\\Users\\Łukasz\\Pobrane\\kura_loader.jar\0";
        let u16_bytes: Vec<u8> = sample.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();

        let mut buf = vec![0u8; 17]; // odd offset + Polish Unicode characters
        buf.extend_from_slice(&u16_bytes);
        buf.extend_from_slice(&[0u8; 16]);

        let paths = extract_amcache_paths(&buf);
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0], "C:\\Users\\Łukasz\\Pobrane\\kura_loader.jar");
    }
}
