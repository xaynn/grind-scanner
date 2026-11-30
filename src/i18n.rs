//! Internationalization and Windows display language detection (i18n)
//! Automatically detects Windows UI language (pl-PL -> Polish, others -> English)
//! and allows environment variable override via GRIND_LANG=pl/en.

use std::sync::OnceLock;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Language {
    Polish,
    English,
}

/// Pure helper to resolve language from an explicit override value (e.g. `GRIND_LANG`)
/// without mutating process-global environment variables.
pub fn detect_language(env_override: Option<&str>) -> Language {
    if let Some(val) = env_override {
        let lower = val.trim().to_ascii_lowercase();
        if lower.starts_with("pl") {
            return Language::Polish;
        } else if lower.starts_with("en") {
            return Language::English;
        }
    }

    detect_system_language()
}

fn detect_system_language() -> Language {
    static SYSTEM_LANG: OnceLock<Language> = OnceLock::new();
    *SYSTEM_LANG.get_or_init(|| {
        // Native Win32 API detection (GetUserDefaultUILanguage)
        #[cfg(windows)]
        {
            unsafe {
                let kernel32 = windows_sys::Win32::System::LibraryLoader::GetModuleHandleA(
                    b"kernel32.dll\0".as_ptr(),
                );
                if !kernel32.is_null() {
                    let p_func = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
                        kernel32,
                        b"GetUserDefaultUILanguage\0".as_ptr(),
                    );
                    if let Some(func) = p_func {
                        let get_ui_lang: unsafe extern "system" fn() -> u16 =
                            std::mem::transmute(func);
                        let lang_id = get_ui_lang();
                        // Primary language mask: 0x03FF; LANG_POLISH is 0x0015 (LCID 0x0415)
                        if (lang_id & 0x03FF) == 0x0015 {
                            return Language::Polish;
                        }
                    }
                }
            }
        }

        // Fallback for standard POSIX/Wine environment variables
        if let Ok(lang) = std::env::var("LANG") {
            if lang.to_lowercase().starts_with("pl") {
                return Language::Polish;
            }
        }
        if let Ok(lang) = std::env::var("LC_ALL") {
            if lang.to_lowercase().starts_with("pl") {
                return Language::Polish;
            }
        }

        Language::English
    })
}

impl Language {
    /// Detects Windows system language based on GetUserDefaultUILanguage()
    /// or environment variable GRIND_LANG / LANG.
    pub fn current() -> Self {
        let env_override = std::env::var("GRIND_LANG").ok();
        detect_language(env_override.as_deref())
    }

    #[inline]
    pub fn is_polish(&self) -> bool {
        matches!(self, Language::Polish)
    }

    /// Translates scanner stage names (Steps 1 - 17)
    pub fn stage_name(&self, step: usize) -> &'static str {
        match self {
            Language::Polish => match step {
                1 => "Weryfikacja integralności skanera i API (Anti-Hooking Self-Defense)",
                2 => "Inicjalizacja reguł detekcji (YARA i własne sygnatury)",
                3 => "Inspekcja JVM, sterty, modułów i DLL Hijacking (javaw.exe)",
                4 => "Ślady zapisu na dysku NTFS USN Journal",
                5 => "Pamięć podręczna wykonania programów Windows Prefetch",
                6 => "Rejestr wykonania programów użytkownika (BAM)",
                7 => "Baza kompatybilności programów Windows Amcache.hve",
                8 => "Pamięć powłoki Windows Shell MuiCache i usunięte aplikacje",
                9 => "Historia wykonania aplikacji GUI (UserAssist ROT-13)",
                10 => "Kosz systemowy Windows ($Recycle.Bin - usunięte cheaty i skrypty)",
                11 => "Kompatybilność aplikacji Windows (ShimCache / AppCompatCache)",
                12 => "Historia poleceń konsoli PowerShell (ConsoleHost)",
                13 => "Wirtualne kontenery VHD/VHDX, dyski RAM i udziały sieciowe",
                14 => "Rejestr nośników USB, dysków wymiennych i sieciowych (USBSTOR)",
                15 => "Dzienniki PcaSvc, skróty Recent, Jump Lists i awarie WER",
                16 => "Integralność jądra, sterowniki BYOVD, usługi i EventLog (1102 / 104)",
                17 => "Połączenia TCP, DNS Cache, sockety cmd/powershell i plik hosts",
                _ => "Procedura analizy śledczej w toku...",
            },
            Language::English => match step {
                1 => "Scanner Integrity & WinAPI Verification (Anti-Hooking Self-Defense)",
                2 => "Detection Rules Initialization (YARA & Custom Signatures)",
                3 => "JVM, Heap, Loaded Modules & DLL Hijacking Inspection (javaw.exe)",
                4 => "NTFS USN Journal Forensic Trace Analysis",
                5 => "Windows Prefetch Execution History Analysis",
                6 => "User Background Activity Moderator Registry (BAM)",
                7 => "Amcache.hve Compatibility & Execution Database",
                8 => "MuiCache Windows Shell Cache & Deleted Applications",
                9 => "GUI Application Execution History (UserAssist ROT-13)",
                10 => "Recycle Bin Artifacts ($Recycle.Bin - Deleted Cheats & Scripts)",
                11 => "ShimCache / AppCompatCache Compatibility DB Analysis",
                12 => "PowerShell ConsoleHost Command History & Cleaners",
                13 => "Virtual Containers (VHD/VHDX), RAM Disks & Network Shares",
                14 => "USB & Removable Storage Registry Artifacts (USBSTOR)",
                15 => "PcaSvc Logs, Recent LNK, Jump Lists & WER Crash Reports",
                16 => "Kernel Integrity, BYOVD Drivers, Services & EventLog (1102 / 104)",
                17 => "Active TCP Connections, DNS Cache History & Hosts File Integrity",
                _ => "Forensic scan procedure in progress...",
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage_names_all_steps_translated() {
        for step in 1..=17 {
            let pl = Language::Polish.stage_name(step);
            let en = Language::English.stage_name(step);
            assert!(!pl.is_empty());
            assert!(!en.is_empty());
            assert_ne!(pl, en, "Step {} should have different PL and EN names", step);
        }
    }

    #[test]
    fn test_env_override() {
        assert_eq!(detect_language(Some("pl")), Language::Polish);
        assert_eq!(detect_language(Some("pl-PL")), Language::Polish);
        assert_eq!(detect_language(Some("en")), Language::English);
        assert_eq!(detect_language(Some("EN_US")), Language::English);
    }
}
