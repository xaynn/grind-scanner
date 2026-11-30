#![windows_subsystem = "windows"]

mod gui;
pub mod i18n;
mod report;
pub mod report_export;
mod scanner;
mod security;

use report::ScanReport;
use std::env;
use std::io::{self, BufRead};

fn main() -> eframe::Result<()> {
    // Suppress system modal error dialogs (SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX)
    // Ensures Windows never halts execution with "Bad Image / 0xc0000428" popups.
    // Note: Do NOT call NtSetInformationProcess(ProcessDefaultHardErrorMode) with SEM_* flags,
    // because bit 0 has inverted polarity in ProcessDefaultHardErrorMode and re-enables hard error popups.
    unsafe {
        windows_sys::Win32::System::Diagnostics::Debug::SetErrorMode(
            windows_sys::Win32::System::Diagnostics::Debug::SEM_FAILCRITICALERRORS
                | windows_sys::Win32::System::Diagnostics::Debug::SEM_NOGPFAULTERRORBOX
                | windows_sys::Win32::System::Diagnostics::Debug::SEM_NOOPENFILEERRORBOX,
        );
        windows_sys::Win32::System::Diagnostics::Debug::SetThreadErrorMode(
            windows_sys::Win32::System::Diagnostics::Debug::SEM_FAILCRITICALERRORS
                | windows_sys::Win32::System::Diagnostics::Debug::SEM_NOGPFAULTERRORBOX
                | windows_sys::Win32::System::Diagnostics::Debug::SEM_NOOPENFILEERRORBOX,
            std::ptr::null_mut(),
        );
    }

    // Apply pre-GUI anti-tamper protections (ProcessSignaturePolicy is deferred until after GL init)
    security::hardening::apply_pre_gui_hardening();

    // Ensure the /rules/ folder and template documentation files exist on startup
    scanner::custom_rules::ensure_rules_templates_exist();

    let args: Vec<String> = env::args().collect();
    let is_headless = args.iter().any(|a| a == "--headless");
    let is_cli = is_headless || args.iter().any(|a| a == "--cli" || a == "-c");

    if is_cli {
        run_cli_mode(is_headless);
        Ok(())
    } else {
        run_gui_mode()
    }
}

fn run_gui_mode() -> eframe::Result<()> {
    security::anti_analysis::crash_if_debugged();

    // Enable SeDebugPrivilege in GUI mode as well when running elevated
    if security::anti_analysis::is_elevated() {
        let _ = security::anti_analysis::enable_debug_privilege();
    }

    let native_options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([620.0, 525.0])
            .with_min_inner_size([540.0, 430.0])
            .with_title("Grind Scanner - Forensic Anticheat")
            .with_active(true),
        ..Default::default()
    };

    eframe::run_native(
        "Grind Scanner - Minecraft Forensic Anticheat",
        native_options,
        Box::new(|cc| Ok(Box::new(gui::GrindScannerApp::new(cc)))),
    )
}

#[cfg(windows)]
fn attach_parent_console() {
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};

    type AttachConsoleFn = unsafe extern "system" fn(dw_process_id: u32) -> i32;
    type GetStdHandleFn = unsafe extern "system" fn(n_std_handle: u32) -> HANDLE;
    type GetConsoleModeFn = unsafe extern "system" fn(h_console_handle: HANDLE, lp_mode: *mut u32) -> i32;
    type SetConsoleModeFn = unsafe extern "system" fn(h_console_handle: HANDLE, dw_mode: u32) -> i32;

    unsafe {
        let kernel32 = GetModuleHandleA(b"kernel32.dll\0".as_ptr());
        if kernel32.is_null() {
            return;
        }

        let Some(f) = GetProcAddress(kernel32, b"AttachConsole\0".as_ptr()) else {
            return;
        };
        let attach_fn: AttachConsoleFn = std::mem::transmute(f);
        const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
        if attach_fn(ATTACH_PARENT_PROCESS) == 0 {
            return;
        }

        // Enable ANSI escape sequence processing (ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004)
        let p_get_std = GetProcAddress(kernel32, b"GetStdHandle\0".as_ptr());
        let p_get_mode = GetProcAddress(kernel32, b"GetConsoleMode\0".as_ptr());
        let p_set_mode = GetProcAddress(kernel32, b"SetConsoleMode\0".as_ptr());

        if let (Some(f_std), Some(f_get), Some(f_set)) = (p_get_std, p_get_mode, p_set_mode) {
            let get_std_handle: GetStdHandleFn = std::mem::transmute(f_std);
            let get_console_mode: GetConsoleModeFn = std::mem::transmute(f_get);
            let set_console_mode: SetConsoleModeFn = std::mem::transmute(f_set);

            const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
            const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;

            let h_out = get_std_handle(STD_OUTPUT_HANDLE);
            if !h_out.is_null() && h_out != INVALID_HANDLE_VALUE {
                let mut mode: u32 = 0;
                if get_console_mode(h_out, &mut mode) != 0 {
                    let _ = set_console_mode(h_out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
                }
            }
        }
    }
}

fn run_cli_mode(is_headless: bool) {
    #[cfg(windows)]
    attach_parent_console();

    // Apply post-init hardening (ProcessSignaturePolicy) immediately in CLI mode
    security::hardening::apply_post_init_hardening();

    let lang = i18n::Language::current();
    print_banner(lang);

    // 1. Anti-analysis check (crash immediately if a debugger is detected)
    security::anti_analysis::crash_if_debugged();

    // 2. Privilege verification and elevation (SeDebugPrivilege)
    let is_admin = security::anti_analysis::is_elevated();
    if is_admin {
        let debug_priv = security::anti_analysis::enable_debug_privilege();
        if lang.is_polish() {
            println!("\x1b[92m[✓] Uprawnienia Administratora aktywne.\x1b[0m");
            if debug_priv {
                println!("\x1b[92m[✓] Nadano SeDebugPrivilege (pełny dostęp do pamięci procesów).\x1b[0m\n");
            }
        } else {
            println!("\x1b[92m[✓] Administrator Privileges active.\x1b[0m");
            if debug_priv {
                println!("\x1b[92m[✓] Granted SeDebugPrivilege (full process memory access).\x1b[0m\n");
            }
        }
    } else if lang.is_polish() {
        println!("\x1b[93m[!] UWAGA: Skaner uruchomiono bez uprawnień Administratora!\x1b[0m");
        println!("\x1b[90m    (Dostęp do niskopoziomowego dysku NTFS USN Journal i pamięci niektórych usług może być ograniczony)\x1b[0m\n");
    } else {
        println!("\x1b[93m[!] WARNING: Scanner launched without Administrator Privileges!\x1b[0m");
        println!("\x1b[90m    (Access to low-level NTFS USN Journal and memory of some services may be restricted)\x1b[0m\n");
    }

    // 3. Report initialization
    let mut report = ScanReport::new(is_admin);

    if lang.is_polish() {
        println!("[*] Rozpoczynanie wielowarstwowej inspekcji śledczej Minecrafta...\n");
    } else {
        println!("[*] Starting multi-layered Minecraft forensic inspection...\n");
    }
    let start_time = std::time::Instant::now();
    scanner::run_full_scan(&mut report);
    let duration = start_time.elapsed().as_secs_f64();

    // 4. Console summary (sanitized inside print_console_summary)
    report.print_console_summary();

    // 5. Save sanitized report to JSON and standalone HTML files
    let output_file = "scan_report.json";
    if let Err(e) = report.save_to_json(output_file) {
        if lang.is_polish() {
            println!("  [-] Błąd zapisu raportu JSON: {}", e);
        } else {
            println!("  [-] Error saving JSON report: {}", e);
        }
    } else if lang.is_polish() {
        println!("  [✓] Raport JSON zapisano do: \x1b[1m{}\x1b[0m", output_file);
    } else {
        println!("  [✓] JSON report saved to: \x1b[1m{}\x1b[0m", output_file);
    }

    match report_export::save_html_report_file_with_lang(&report, duration, lang) {
        Ok(html_path) => {
            if lang.is_polish() {
                println!(
                    "  [✓] Interaktywny raport HTML zapisano do: \x1b[1m{}\x1b[0m\n",
                    html_path
                );
            } else {
                println!(
                    "  [✓] Interactive HTML report saved to: \x1b[1m{}\x1b[0m\n",
                    html_path
                );
            }
        }
        Err(e) => {
            if lang.is_polish() {
                println!("  [-] Błąd zapisu raportu HTML: {}\n", e);
            } else {
                println!("  [-] Error saving HTML report: {}\n", e);
            }
        }
    }

    if !is_headless {
        if lang.is_polish() {
            println!("Naciśnij [ENTER], aby zakończyć działanie...");
        } else {
            println!("Press [ENTER] to exit...");
        }
        let mut stdin = io::stdin().lock();
        let mut _line = String::new();
        let _ = stdin.read_line(&mut _line);
    }
}

fn print_banner(lang: i18n::Language) {
    println!("\x1b[96m");
    println!(r#"  ____ ____  ___ _   _ ____    ____   ____    _    _   _ _   _ _____ ____  "#);
    println!(r#" / ___|  _ \|_ _| \ | |  _ \  / ___| / ___|  / \  | \ | | \ | | ____|  _ \ "#);
    println!(r#"| |  _| |_) || ||  \| | | | | \___ \| |     / _ \ |  \| |  \| |  _| | |_) |"#);
    println!(r#"| |_| |  _ < | || |\  | |_| |  ___) | |___ / ___ \| |\  | |\  | |___|  _ < "#);
    println!(r#" \____|_| \_\___|_| \_|____/  |____/ \____/_/   \_\_| \_|_| \_|_____|_| \_\ "#);
    println!("\x1b[0m");
    println!(
        "       \x1b[1mMINECRAFT FORENSIC & MEMORY ANTICHEAT SCANNER v{}\x1b[0m",
        env!("CARGO_PKG_VERSION")
    );
    if lang.is_polish() {
        println!("       Architektura śledcza oparta na inspekcji JVM i NTFS Forensics");
    } else {
        println!("       Forensic architecture powered by JVM inspection and NTFS Forensics");
    }
    println!("--------------------------------------------------------------------------------\n");
}
