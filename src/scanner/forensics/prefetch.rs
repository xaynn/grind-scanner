use crate::report::{FindingCategory, ScanFinding, ScanReport, VerdictLevel};
use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD,
};

const COMPRESSION_FORMAT_XPRESS_HUFF: u16 = 0x0004;

type RtlGetCompressionWorkSpaceSizeFn = unsafe extern "system" fn(
    compression_format_and_engine: u16,
    compress_buffer_work_space_size: *mut u32,
    compress_fragment_work_space_size: *mut u32,
) -> i32;

type RtlDecompressBufferExFn = unsafe extern "system" fn(
    compression_format: u16,
    uncompressed_buffer: *mut u8,
    uncompressed_buffer_size: u32,
    compressed_buffer: *const u8,
    compressed_buffer_size: u32,
    final_uncompressed_size: *mut u32,
    work_space: *mut c_void,
) -> i32;

struct NtDecompressApi {
    get_workspace_size: RtlGetCompressionWorkSpaceSizeFn,
    decompress_ex: RtlDecompressBufferExFn,
}

static NT_DECOMPRESS_API: OnceLock<Option<NtDecompressApi>> = OnceLock::new();

fn get_nt_decompress_api() -> Option<&'static NtDecompressApi> {
    NT_DECOMPRESS_API
        .get_or_init(|| unsafe {
            let ntdll = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
            if ntdll.is_null() {
                return None;
            }
            let p_ws = GetProcAddress(ntdll, b"RtlGetCompressionWorkSpaceSize\0".as_ptr())?;
            let p_decomp = GetProcAddress(ntdll, b"RtlDecompressBufferEx\0".as_ptr())?;
            Some(NtDecompressApi {
                get_workspace_size: std::mem::transmute(p_ws),
                decompress_ex: std::mem::transmute(p_decomp),
            })
        })
        .as_ref()
}

pub fn scan_prefetch(report: &mut ScanReport) {
    let prefetch_dir = PathBuf::from(super::system_root()).join("Prefetch");

    // 1. Check whether Prefetch directory exists
    if !prefetch_dir.exists() {
        report.add(
            ScanFinding::new(
                "Missing Windows Prefetch Directory",
                FindingCategory::TamperingAndAntiForensics,
                VerdictLevel::Detection,
                format!("{} folder does not exist. Prefetch has been deleted or purged.", prefetch_dir.display()),
            ),
        );
        return;
    }

    // 2. Inspect EnablePrefetcher registry key
    check_prefetch_registry(report);

    // 3. Read Prefetch files
    let entries = match fs::read_dir(&prefetch_dir) {
        Ok(e) => e,
        Err(err) => {
            report.add(
                ScanFinding::new(
                    "Prefetch Read Access Denied",
                    FindingCategory::WindowsForensics,
                    VerdictLevel::Information,
                    format!("Access to {} was denied ({}) - run as Admin.", prefetch_dir.display(), err),
                ),
            );
            return;
        }
    };

    let mut pf_count = 0;
    let suspicious_triggers = [
        "vape", "drip", "ravenbplus", "raven_b", "ravenclient", "slinky", "kura", "autoclicker",
        "dopeclicker", "vroomclicker", "inject", "cheat", "processhacker", "cheatengine",
        "string_cleaner", "vape_cleaner", "cheat_cleaner",
        "doomsday", "prestige", "imnotcheatingyouare", "marlow",
        "liquidbounce", "grimclient", "grim_client", "riseclient", "rise_client",
        "pulsarclient", "solarclient", "solar_client", "vengeance",
        "astralclient", "astral_client", "epstein", "calcium", "dclient", "dqrkis", "darkis", "trillium",
        "argonclient", "argon_client", "lvstrng", "noxx", "pulseclient", "pulse_client", "pulse-client",
        "22qq", "22qqclient", "22qq_client",
        "meraclient", "mera_client", "mera-client",
        "loader", "cleaner", "destruct", "wipe",
    ];

    for entry in entries.flatten() {
        let path = entry.path();
        if path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("pf"))
        {
            pf_count += 1;
            if let Some(file_name) = path.file_name().and_then(|s| s.to_str()) {
                let lower = file_name.to_lowercase();

                // Detect usage of TASKKILL tool in current session (informational/warning — commonly used by installers & scripts)
                if lower.starts_with("taskkill.exe-") {
                    if let Ok(metadata) = entry.metadata() {
                        if let Ok(mtime) = metadata.modified() {
                            if super::is_system_time_in_current_session(mtime) {
                                let modified = super::format_system_time(mtime);
                                report.add(
                                    ScanFinding::new(
                                        "Taskkill Executed in Current Session (Prefetch Process Termination Trace)",
                                        FindingCategory::TamperingAndAntiForensics,
                                        VerdictLevel::Warning,
                                        format!(
                                            "Windows Prefetch recorded execution of taskkill.exe in the current system session ({}). This may indicate a 'Clear explorer' routine or forced process termination (also used by legitimate installers).",
                                            modified
                                        ),
                                    )
                                    .with_evidence("Prefetch File", file_name.to_string())
                                    .with_evidence("Execution Timestamp", modified)
                                    .with_evidence("Context", "Forced process termination (e.g. taskkill /f /im explorer.exe)".to_string()),
                                );
                            }
                        }
                    }
                }

                // Check cmd.exe loading WS2_32.DLL as Informational only (Win11 UWP Notepad & Calc legitimately load WS2_32.DLL)
                if lower.starts_with("cmd.exe-") {
                    let (modified, in_current_session) = if let Ok(metadata) = entry.metadata() {
                        if let Ok(mtime) = metadata.modified() {
                            (super::format_system_time(mtime), super::is_system_time_in_current_session(mtime))
                        } else {
                            ("Unknown".to_string(), false)
                        }
                    } else {
                        ("Unknown".to_string(), false)
                    };

                    if in_current_session && check_prefetch_for_winsock(&path) {
                        report.add(
                            ScanFinding::new(
                                "Command Prompt Loaded Winsock (WS2_32.DLL) in Current Session (Prefetch)",
                                FindingCategory::WindowsForensics,
                                VerdictLevel::Information,
                                format!(
                                    "Windows Prefetch cache for {} recorded network module WS2_32.DLL. This may result from network scripts or PE injection.",
                                    file_name
                                ),
                            )
                            .with_evidence("Prefetch File", file_name.to_string())
                            .with_evidence("Loaded Module", "WS2_32.DLL".to_string())
                            .with_evidence("Execution Timestamp", modified),
                        );
                    }
                }

                // Detect unknown/renamed non-Java executables in current session that loaded jvm.dll / lwjgl
                if !is_known_mc_browser_or_system_prefetch(&lower) {
                    let (modified, in_current_session) = if let Ok(metadata) = entry.metadata() {
                        if let Ok(mtime) = metadata.modified() {
                            (super::format_system_time(mtime), super::is_system_time_in_current_session(mtime))
                        } else {
                            ("Unknown".to_string(), false)
                        }
                    } else {
                        ("Unknown".to_string(), false)
                    };

                    if in_current_session {
                        if let Some(pf_data) = read_prefetch_payload(&path) {
                            // Never unconditionally exempt grind_scanner.exe- — verify it references our exact running binary path
                            if is_authentic_scanner_prefetch(&lower, &pf_data) {
                                continue;
                            }
                            if contains_minecraft_internals_needle(&pf_data) {
                                report.add(
                                    ScanFinding::new(
                                        format!("Renamed Cheat / Injector Loading JVM/LWJGL Runtime: {}", file_name),
                                        FindingCategory::WindowsForensics,
                                        VerdictLevel::Detection,
                                        format!(
                                            "Windows Prefetch forensics reveals that non-Java executable '{}' (executed in current session) loaded JVM/LWJGL runtime libraries (jvm.dll / lwjgl). This is a strong indicator of a renamed cheat loader or injector.",
                                            file_name
                                        ),
                                    )
                                    .with_evidence("Prefetch File", file_name.to_string())
                                    .with_evidence("Session Scope", "Current Session (Executed after PC Boot)".to_string())
                                    .with_evidence("Accessed Targets", "jvm.dll / lwjgl runtime libraries".to_string())
                                    .with_evidence("Execution Timestamp", modified),
                                );
                            }
                        }
                    }
                }

                // Skip trusted processes and anticheat installers (e.g. EasyAntiCheat, BattlEye)
                if super::is_whitelisted_executable(&lower) {
                    continue;
                }

                for trigger in &suspicious_triggers {
                    if *trigger == "cheat" && lower.contains("anti") {
                        continue;
                    }
                    if super::is_cheat_keyword_match(&lower, trigger) {
                        let (modified, in_current_session) = if let Ok(metadata) = entry.metadata() {
                            if let Ok(mtime) = metadata.modified() {
                                (super::format_system_time(mtime), super::is_system_time_in_current_session(mtime))
                            } else {
                                ("Unknown".to_string(), false)
                            }
                        } else {
                            ("Unknown".to_string(), false)
                        };

                        // Ignore historical Prefetch files from before PC reboot
                        if !in_current_session {
                            break;
                        }

                        let title = "Active Cheat Executable in Current Session (Prefetch)";
                        let verdict = VerdictLevel::Detection;
                        let scope_desc = "Current system session (executed after PC boot)";

                        report.add(
                            ScanFinding::new(
                                title,
                                FindingCategory::WindowsForensics,
                                verdict,
                                format!("Windows Prefetch recorded execution of: {}", file_name),
                            )
                            .with_evidence("Prefetch File", file_name.to_string())
                            .with_evidence("Matched Keyword", trigger.to_string())
                            .with_evidence("Session Scope", scope_desc.to_string())
                            .with_evidence("Last Run / Modified", modified),
                        );
                        break;
                    }
                }
            }
        }
    }

    if pf_count < 10 {
        report.add(
            ScanFinding::new(
                "Prefetch Wiped or Abnormally Empty",
                FindingCategory::TamperingAndAntiForensics,
                VerdictLevel::Detection,
                format!("Only {} prefetch files found. Windows typically maintains hundreds. Likely recently cleared.", pf_count),
            )
            .with_evidence("Prefetch File Count", pf_count.to_string()),
        );
    }
}

fn is_known_mc_browser_or_system_prefetch(lower_pf_name: &str) -> bool {
    let exe_part = lower_pf_name.rsplit_once('-').map_or(lower_pf_name, |(p, _)| p);
    let stem = exe_part.strip_suffix(".exe").unwrap_or(exe_part);

    // Use exact stem matching (never wildcard `chrome_*` / `discord_*` / `java_*` prefixes)
    // so an injector renamed to `chrome_inject.exe` or `java_cheat.exe` cannot bypass Prefetch checks.
    const ALLOWED_EXACT: &[&str] = &[
        "javaw",
        "java",
        // Official JDK / JRE CLI tools that legitimately load jvm.dll
        "jar",
        "javac",
        "javadoc",
        "javap",
        "javaws",
        "jp2launcher",
        "jcmd",
        "jconsole",
        "jdb",
        "jdeps",
        "jfr",
        "jhsdb",
        "jimage",
        "jinfo",
        "jlink",
        "jmap",
        "jmod",
        "jpackage",
        "jps",
        "jrunscript",
        "jshell",
        "jstack",
        "jstat",
        "jstatd",
        "jwebserver",
        "keytool",
        "kinit",
        "klist",
        "ktab",
        "rmiregistry",
        "serialver",
        "unpack200",
        "pack200",
        // Legitimate Minecraft launchers
        "minecraft",
        "minecraftlauncher",
        "minecraft launcher",
        "prismlauncher",
        "prism launcher",
        "multimc",
        "atlauncher",
        "sklauncher",
        "gdlauncher",
        "modrinth",
        "modrinth app",
        "curseforge",
        "tlauncher",
        "feather",
        "feather launcher",
        "lunar",
        "lunar client",
        "badlion",
        "badlion client",
        "overwolf",
        // Browsers, archivers, editors, and core OS hosts
        "chrome",
        "firefox",
        "msedge",
        "brave",
        "opera",
        "discord",
        "7zfm",
        "7z",
        "winrar",
        "code",
        "notepad++",
        "explorer",
        "searchhost",
        "searchapp",
        "msmpeng",
        "svchost",
        "runtimebroker",
        "smartscreen",
        "shellexperiencehost",
    ];

    ALLOWED_EXACT.contains(&stem)
}

/// Verifies whether a Prefetch file genuinely belongs to the currently executing Grind Scanner binary
/// by checking both the executable name prefix and the current binary's path inside the Prefetch payload.
fn is_authentic_scanner_prefetch(lower_pf_name: &str, pf_payload: &[u8]) -> bool {
    let Ok(curr_exe) = std::env::current_exe() else {
        return false;
    };
    let Some(curr_fname) = curr_exe.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let expected_prefix: String = format!("{}-", curr_fname.to_lowercase().chars().take(29).collect::<String>());
    if !lower_pf_name.starts_with(&expected_prefix) {
        return false;
    }

    let curr_canon = curr_exe.canonicalize().unwrap_or(curr_exe);
    let curr_str = curr_canon.to_string_lossy();
    let stripped = curr_str.strip_prefix(r"\\?\").unwrap_or(&curr_str);
    // Strip drive letter (e.g. "C:") to match Prefetch NT device path ("\VOLUME{...}\path\to\exe")
    let rel_path = if stripped.len() >= 2 && stripped.as_bytes()[1] == b':' {
        &stripped[2..]
    } else {
        stripped
    };

    if rel_path.is_empty() {
        return false;
    }

    contains_utf16le_ascii_ci(pf_payload, rel_path.as_bytes())
        || contains_ascii_ci(pf_payload, rel_path.as_bytes())
}

fn check_prefetch_registry(report: &mut ScanReport) {
    let subkey: Vec<u16> = "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters\0"
        .encode_utf16()
        .collect();

    unsafe {
        let mut hkey = std::ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        ) == 0
        {
            let val_name: Vec<u16> = "EnablePrefetcher\0".encode_utf16().collect();
            let mut val_type = 0u32;
            let mut val_data = 0u32;
            let mut val_size = std::mem::size_of::<u32>() as u32;

            if RegQueryValueExW(
                hkey,
                val_name.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                &mut val_data as *mut _ as *mut u8,
                &mut val_size,
            ) == 0
            {
                if val_type == REG_DWORD && val_data == 0 {
                    report.add(
                        ScanFinding::new(
                            "EnablePrefetcher Disabled in Registry",
                            FindingCategory::TamperingAndAntiForensics,
                            VerdictLevel::Detection,
                            "EnablePrefetcher value is set to 0. Windows prefetching has been disabled to prevent execution tracking.",
                        )
                        .with_evidence("Registry Value", val_data.to_string()),
                    );
                }
            }
            RegCloseKey(hkey);
        }
    }
}

fn read_prefetch_payload(path: &Path) -> Option<Vec<u8>> {
    let data = fs::read(path).ok()?;
    if data.starts_with(b"MAM\x04") {
        if let Some(decompressed) = decompress_mam_prefetch(&data) {
            return Some(decompressed);
        }
    }
    Some(data)
}

fn check_prefetch_for_winsock(path: &Path) -> bool {
    let Some(payload) = read_prefetch_payload(path) else {
        return false;
    };
    contains_winsock_needle(&payload)
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    if memchr::memmem::find(haystack, needle).is_some() {
        return true;
    }
    let first_lo = needle[0].to_ascii_lowercase();
    let first_hi = needle[0].to_ascii_uppercase();
    let mut offset = 0;
    while offset + needle.len() <= haystack.len() {
        let found = if first_lo == first_hi {
            memchr::memchr(first_lo, &haystack[offset..])
        } else {
            memchr::memchr2(first_lo, first_hi, &haystack[offset..])
        };
        match found {
            Some(rel) => {
                let pos = offset + rel;
                if pos + needle.len() <= haystack.len()
                    && haystack[pos..pos + needle.len()].eq_ignore_ascii_case(needle)
                {
                    return true;
                }
                offset = pos + 1;
            }
            None => return false,
        }
    }
    false
}

fn contains_utf16le_ascii_ci(haystack: &[u8], ascii_needle: &[u8]) -> bool {
    let byte_len = ascii_needle.len() * 2;
    if ascii_needle.is_empty() || haystack.len() < byte_len {
        return false;
    }
    // Use the first alphabetic character as anchor if possible (otherwise byte 0)
    let anchor_idx = ascii_needle
        .iter()
        .position(|b| b.is_ascii_alphabetic())
        .unwrap_or(0);
    let anchor_lo = ascii_needle[anchor_idx].to_ascii_lowercase();
    let anchor_hi = ascii_needle[anchor_idx].to_ascii_uppercase();
    let anchor_byte_off = anchor_idx * 2;

    let mut search_from = anchor_byte_off;
    while search_from + 1 < haystack.len() {
        let found = if anchor_lo == anchor_hi {
            memchr::memchr(anchor_lo, &haystack[search_from..])
        } else {
            memchr::memchr2(anchor_lo, anchor_hi, &haystack[search_from..])
        };
        let Some(rel) = found else {
            return false;
        };
        let anchor_pos = search_from + rel;
        let start = anchor_pos - anchor_byte_off;
        if start + byte_len <= haystack.len() && haystack[anchor_pos + 1] == 0 {
            let mut all_match = true;
            for (i, &nb) in ascii_needle.iter().enumerate() {
                let hb_lo = haystack[start + i * 2];
                let hb_hi = haystack[start + i * 2 + 1];
                if hb_hi != 0 || !hb_lo.eq_ignore_ascii_case(&nb) {
                    all_match = false;
                    break;
                }
            }
            if all_match {
                return true;
            }
        }
        search_from = anchor_pos + 1;
    }
    false
}

fn contains_winsock_needle(data: &[u8]) -> bool {
    const UTF16_UPPER: [u8; 20] = [
        b'W', 0, b'S', 0, b'2', 0, b'_', 0, b'3', 0, b'2', 0, b'.', 0, b'D', 0, b'L', 0, b'L', 0,
    ];
    const UTF16_LOWER: [u8; 20] = [
        b'w', 0, b's', 0, b'2', 0, b'_', 0, b'3', 0, b'2', 0, b'.', 0, b'd', 0, b'l', 0, b'l', 0,
    ];

    memchr::memmem::find(data, &UTF16_UPPER).is_some()
        || memchr::memmem::find(data, &UTF16_LOWER).is_some()
        || memchr::memmem::find(data, b"WS2_32.DLL").is_some()
        || memchr::memmem::find(data, b"ws2_32.dll").is_some()
        || contains_utf16le_ascii_ci(data, b"ws2_32.dll")
        || contains_ascii_ci(data, b"ws2_32.dll")
}

fn decompress_mam_prefetch(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 8 || &data[..4] != b"MAM\x04" {
        return None;
    }
    let uncompressed_size = u32::from_le_bytes(data[4..8].try_into().ok()?);
    if uncompressed_size == 0 || uncompressed_size > 5 * 1024 * 1024 {
        return None;
    }

    let api = get_nt_decompress_api()?;

    unsafe {
        let mut compress_ws_size = 0u32;
        let mut fragment_ws_size = 0u32;
        let ws_status = (api.get_workspace_size)(
            COMPRESSION_FORMAT_XPRESS_HUFF,
            &mut compress_ws_size,
            &mut fragment_ws_size,
        );
        if ws_status != 0 {
            return None;
        }

        let ws_len = (compress_ws_size.max(fragment_ws_size).max(1)) as usize;
        if ws_len > 16 * 1024 * 1024 {
            return None;
        }

        let mut workspace = vec![0u8; ws_len];
        let mut output = vec![0u8; uncompressed_size as usize];
        let mut final_size = 0u32;

        let res = (api.decompress_ex)(
            COMPRESSION_FORMAT_XPRESS_HUFF,
            output.as_mut_ptr(),
            uncompressed_size,
            data[8..].as_ptr(),
            (data.len() - 8) as u32,
            &mut final_size,
            workspace.as_mut_ptr() as *mut c_void,
        );

        if res == 0 {
            output.truncate((final_size as usize).min(output.len()));
            Some(output)
        } else {
            None
        }
    }
}

/// Checks whether a Prefetch payload references JVM / LWJGL runtime DLLs loaded by a non-Java binary.
fn contains_minecraft_internals_needle(data: &[u8]) -> bool {
    const JVM_UTF16_UPPER: [u8; 16] = [
        b'\\', 0, b'J', 0, b'V', 0, b'M', 0, b'.', 0, b'D', 0, b'L', 0, b'L', 0,
    ];
    const JVM_UTF16_LOWER: [u8; 16] = [
        b'\\', 0, b'j', 0, b'v', 0, b'm', 0, b'.', 0, b'd', 0, b'l', 0, b'l', 0,
    ];
    const LWJGL_UTF16_UPPER: [u8; 12] = [
        b'\\', 0, b'L', 0, b'W', 0, b'J', 0, b'G', 0, b'L', 0,
    ];
    const LWJGL_UTF16_LOWER: [u8; 12] = [
        b'\\', 0, b'l', 0, b'w', 0, b'j', 0, b'g', 0, b'l', 0,
    ];

    memchr::memmem::find(data, &JVM_UTF16_UPPER).is_some()
        || memchr::memmem::find(data, &JVM_UTF16_LOWER).is_some()
        || memchr::memmem::find(data, &LWJGL_UTF16_UPPER).is_some()
        || memchr::memmem::find(data, &LWJGL_UTF16_LOWER).is_some()
        || memchr::memmem::find(data, br"\JVM.DLL").is_some()
        || memchr::memmem::find(data, br"\jvm.dll").is_some()
        || memchr::memmem::find(data, br"\LWJGL").is_some()
        || memchr::memmem::find(data, br"\lwjgl").is_some()
        || contains_utf16le_ascii_ci(data, br"\jvm.dll")
        || contains_utf16le_ascii_ci(data, br"\lwjgl")
        || contains_ascii_ci(data, br"\jvm.dll")
        || contains_ascii_ci(data, br"\lwjgl")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_contains_winsock_needle() {
        let ascii_data = b"Some loaded modules: KERNEL32.DLL, WS2_32.DLL, NTDLL.DLL";
        assert!(contains_winsock_needle(ascii_data));

        let mut utf16_data = Vec::new();
        for &b in b"\\Device\\HarddiskVolume3\\Windows\\System32\\ws2_32.dll" {
            utf16_data.push(b);
            utf16_data.push(0);
        }
        assert!(contains_winsock_needle(&utf16_data));

        let clean_data = b"\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe";
        assert!(!contains_winsock_needle(clean_data));
    }

    #[test]
    fn test_contains_minecraft_internals_needle() {
        let ascii_sample = b"Loaded files: C:\\Program Files\\SomeApp\\app.exe and C:\\Users\\User\\AppData\\Local\\Temp\\lwjgl64.dll";
        assert!(contains_minecraft_internals_needle(ascii_sample));

        let mut utf16_sample = Vec::new();
        for &b in br"\Device\HarddiskVolume3\Program Files\Java\bin\server\jvm.dll" {
            utf16_sample.push(b);
            utf16_sample.push(0);
        }
        assert!(contains_minecraft_internals_needle(&utf16_sample));

        let clean_sample = br"\Device\HarddiskVolume3\Windows\System32\notepad.exe";
        assert!(!contains_minecraft_internals_needle(clean_sample));
    }

    #[test]
    fn test_excluded_browsers_and_launchers() {
        assert!(is_known_mc_browser_or_system_prefetch("chrome.exe-12345678.pf"));
        assert!(is_known_mc_browser_or_system_prefetch("prismlauncher.exe-abcdef12.pf"));
        assert!(is_known_mc_browser_or_system_prefetch("lunar client.exe-abcdef12.pf"));
        assert!(is_known_mc_browser_or_system_prefetch("7zfm.exe-11111111.pf"));
        assert!(is_known_mc_browser_or_system_prefetch("notepad++.exe-22222222.pf"));
        assert!(is_known_mc_browser_or_system_prefetch("jar.exe-26b9e204.pf"));
        assert!(is_known_mc_browser_or_system_prefetch("javac.exe-9cb6dee4.pf"));
        assert!(is_known_mc_browser_or_system_prefetch("jcmd.exe-abcdef01.pf"));
        assert!(!is_known_mc_browser_or_system_prefetch("grind_scanner.exe-33333333.pf"));
        assert!(!is_known_mc_browser_or_system_prefetch("random_injector.exe-44444444.pf"));
        // Masqueraded injector names using browser/OS prefixes must NEVER be whitelisted
        assert!(!is_known_mc_browser_or_system_prefetch("chrome_inject.exe-55555555.pf"));
        assert!(!is_known_mc_browser_or_system_prefetch("discord_loader.exe-66666666.pf"));
        assert!(!is_known_mc_browser_or_system_prefetch("java_cheat.exe-77777777.pf"));
        assert!(!is_known_mc_browser_or_system_prefetch("svchost_bypass.exe-88888888.pf"));
    }
}
