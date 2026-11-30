use crate::report::{FindingCategory, ScanFinding, ScanReport, VerdictLevel};
#[cfg(target_arch = "x86_64")]
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress, LoadLibraryA};

/// Checks whether critical WinAPI functions in the scanner process have been patched (Inline Hook / JMP)
/// by malware, cheat loaders, or background injectors.
pub fn check_scanner_integrity(report: &mut ScanReport) {
    // Verify that no debugger has attached
    crate::security::anti_analysis::crash_if_debugged();
    #[cfg(target_arch = "x86_64")]
    check_winapi_inline_hooks(report);
    check_timing_anomalies(report);
}

#[cfg(target_arch = "x86_64")]
struct ApiHookTarget {
    dll_name: &'static str,
    fn_name: &'static str,
    is_ntdll_syscall: bool,
    allow_forwarder_thunk: bool,
}

#[cfg(target_arch = "x86_64")]
fn is_memory_readable(addr: *const u8, len: usize) -> bool {
    use windows_sys::Win32::System::Memory::{
        VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS,
        PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY,
    };
    if addr.is_null() {
        return false;
    }
    unsafe {
        let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        let res = VirtualQuery(
            addr as *const std::ffi::c_void,
            &mut mbi,
            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        );
        if res == 0 || mbi.State != MEM_COMMIT {
            return false;
        }
        if (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0 {
            return false;
        }
        let readable_mask = PAGE_READONLY
            | PAGE_READWRITE
            | PAGE_WRITECOPY
            | PAGE_EXECUTE_READ
            | PAGE_EXECUTE_READWRITE
            | PAGE_EXECUTE_WRITECOPY;
        if (mbi.Protect & readable_mask) == 0 {
            return false;
        }
        let base = mbi.BaseAddress as usize;
        let end = base.saturating_add(mbi.RegionSize);
        let start = addr as usize;
        start >= base && start.saturating_add(len) <= end
    }
}

#[cfg(target_arch = "x86_64")]
fn check_winapi_inline_hooks(report: &mut ScanReport) {
    let lang = crate::i18n::Language::current();
    let targets = [
        // Critical NTDLL syscalls
        ApiHookTarget { dll_name: "ntdll.dll", fn_name: "NtReadVirtualMemory", is_ntdll_syscall: true, allow_forwarder_thunk: false },
        ApiHookTarget { dll_name: "ntdll.dll", fn_name: "NtQueryVirtualMemory", is_ntdll_syscall: true, allow_forwarder_thunk: false },
        ApiHookTarget { dll_name: "ntdll.dll", fn_name: "NtOpenProcess", is_ntdll_syscall: true, allow_forwarder_thunk: false },
        ApiHookTarget { dll_name: "ntdll.dll", fn_name: "NtQueryInformationProcess", is_ntdll_syscall: true, allow_forwarder_thunk: false },
        // KERNELBASE (real implementations on Windows 10/11)
        ApiHookTarget { dll_name: "kernelbase.dll", fn_name: "ReadProcessMemory", is_ntdll_syscall: false, allow_forwarder_thunk: false },
        ApiHookTarget { dll_name: "kernelbase.dll", fn_name: "VirtualQueryEx", is_ntdll_syscall: false, allow_forwarder_thunk: false },
        ApiHookTarget { dll_name: "kernelbase.dll", fn_name: "OpenProcess", is_ntdll_syscall: false, allow_forwarder_thunk: false },
        // KERNEL32 (may use legitimate 48 FF 25 API-set forwarder thunks to kernelbase.dll)
        ApiHookTarget { dll_name: "kernel32.dll", fn_name: "ReadProcessMemory", is_ntdll_syscall: false, allow_forwarder_thunk: true },
        ApiHookTarget { dll_name: "kernel32.dll", fn_name: "VirtualQueryEx", is_ntdll_syscall: false, allow_forwarder_thunk: true },
        ApiHookTarget { dll_name: "kernel32.dll", fn_name: "OpenProcess", is_ntdll_syscall: false, allow_forwarder_thunk: true },
        // ADVAPI32
        ApiHookTarget { dll_name: "advapi32.dll", fn_name: "RegOpenKeyExW", is_ntdll_syscall: false, allow_forwarder_thunk: true },
        ApiHookTarget { dll_name: "advapi32.dll", fn_name: "RegQueryValueExW", is_ntdll_syscall: false, allow_forwarder_thunk: true },
    ];

    for target in &targets {
        let dll_w = format!("{}\0", target.dll_name);
        let fn_w = format!("{}\0", target.fn_name);

        unsafe {
            let mut loaded_by_us = false;
            let mut h_mod = GetModuleHandleA(dll_w.as_ptr());
            if h_mod.is_null() {
                h_mod = LoadLibraryA(dll_w.as_ptr());
                loaded_by_us = !h_mod.is_null();
            }
            if h_mod.is_null() {
                continue;
            }

            let proc_addr = GetProcAddress(h_mod, fn_w.as_ptr());
            if let Some(proc_ptr) = proc_addr {
                let code_ptr = proc_ptr as *const u8;
                if is_memory_readable(code_ptr, 16) {
                    let mut bytes = [0u8; 16];
                    std::ptr::copy_nonoverlapping(code_ptr, bytes.as_mut_ptr(), 16);

                    let is_hooked = detect_hook_instructions_ex(
                        &bytes,
                        target.is_ntdll_syscall,
                        target.allow_forwarder_thunk,
                    );
                    if is_hooked {
                        let hex_bytes = bytes
                            .iter()
                            .map(|b| format!("{:02X}", b))
                            .collect::<Vec<_>>()
                            .join(" ");

                        let (desc, k_target, k_addr, k_bytes, k_vec, v_vec) = if lang.is_polish() {
                            (
                                format!(
                                    "Wykryto modyfikację prologu funkcji (Inline Hook) w {}!{}. Może to oznaczać próbę fałszowania odczytów przez oprogramowanie zewnętrzne (Anti-Scanner) lub obecność modułu ochronnego AV/EDR — wymaga manualnej weryfikacji.",
                                    target.dll_name, target.fn_name
                                ),
                                "Funkcja docelowa",
                                "Adres funkcji w pamięci",
                                "Pierwsze bajty instrukcji (Prolog)",
                                "Wektor zdarzenia",
                                "User-Mode API Detour Hook (Anti-Scanner lub AV/EDR)",
                            )
                        } else {
                            (
                                format!(
                                    "Detected function prologue modification (Inline Hook) in {}!{}. This may indicate external anti-scanner tampering or a legitimate AV/EDR user-mode hook and requires manual verification.",
                                    target.dll_name, target.fn_name
                                ),
                                "Target Function",
                                "Function Address",
                                "First Instruction Bytes (Prologue)",
                                "Vector",
                                "User-Mode API Detour Hook (Anti-Scanner or AV/EDR)",
                            )
                        };

                        report.add(
                            ScanFinding::new(
                                format!("Scanner Self-Defense Alert: Inline Hook Detected ({}!{})", target.dll_name, target.fn_name),
                                FindingCategory::TamperingAndAntiForensics,
                                VerdictLevel::Warning,
                                desc,
                            )
                            .with_evidence(k_target, format!("{}!{}", target.dll_name, target.fn_name))
                            .with_evidence(k_addr, format!("0x{:X}", proc_ptr as usize))
                            .with_evidence(k_bytes, hex_bytes)
                            .with_evidence(k_vec, v_vec),
                        );
                    }
                }
            }

            if loaded_by_us {
                windows_sys::Win32::Foundation::FreeLibrary(h_mod);
            }
        }
    }
}

/// Analyzes function prologue bytes (x86_64) for jump detour instructions.
/// On non-x86_64 architectures, x64 opcode analysis is skipped and returns `false`.
#[allow(dead_code)]
pub fn detect_hook_instructions(bytes: &[u8; 16], is_ntdll_syscall: bool) -> bool {
    detect_hook_instructions_ex(bytes, is_ntdll_syscall, false)
}

#[cfg(target_arch = "x86_64")]
fn detect_hook_instructions_ex(
    bytes: &[u8; 16],
    is_ntdll_syscall: bool,
    allow_forwarder_thunk: bool,
) -> bool {
    let b0 = bytes[0];
    let b1 = bytes[1];

    // 1. Direct JMP rel32 (0xE9)
    if b0 == 0xE9 {
        return true;
    }

    // 2. Short JMP rel8 (0xEB)
    if b0 == 0xEB {
        return true;
    }

    // 3. Indirect JMP QWORD PTR [rip + disp32] (0xFF 0x25) - standard MinHook / Detours x64
    if b0 == 0xFF && b1 == 0x25 {
        return true;
    }

    // 4. REX.W Indirect JMP QWORD PTR [rip + disp32] (48 FF 25)
    // Skip for kernel32/advapi32 API-set forwarder stubs that legitimately use 48 FF 25 into kernelbase.
    if !allow_forwarder_thunk && b0 == 0x48 && b1 == 0xFF && bytes[2] == 0x25 {
        return true;
    }

    // 5. MOV RAX, imm64; JMP RAX (48 B8 xx xx xx xx xx xx xx xx FF E0)
    if b0 == 0x48 && b1 == 0xB8 && bytes[10] == 0xFF && bytes[11] == 0xE0 {
        return true;
    }

    // 6. MOV R11, imm64; JMP R11 (49 BB xx xx xx xx xx xx xx xx 41 FF E3)
    if b0 == 0x49 && b1 == 0xBB && bytes[10] == 0x41 && bytes[11] == 0xFF && bytes[12] == 0xE3 {
        return true;
    }

    // 7. Breakpoint INT 3 (0xCC) in prologue
    if b0 == 0xCC {
        return true;
    }

    // 8. In x64 ntdll syscall stubs, standard code is:
    //    4C 8B D1          mov r10, rcx
    //    B8 xx xx 00 00    mov eax, <syscall_number>
    //    ... (no mid-function JMP / INT 3 / indirect JMP within first 16 bytes)
    if is_ntdll_syscall {
        let is_standard_syscall = bytes[0] == 0x4C
            && bytes[1] == 0x8B
            && bytes[2] == 0xD1
            && bytes[3] == 0xB8
            && bytes[6] == 0x00
            && bytes[7] == 0x00;
        if !is_standard_syscall {
            return true;
        }

        // Check for mid-function hooks inside bytes 8..16 of the syscall stub
        for i in 8..16 {
            let op = bytes[i];
            if op == 0xE9 || op == 0xEB || op == 0xCC {
                return true;
            }
            if i + 1 < 16 && op == 0xFF && bytes[i + 1] == 0x25 {
                return true;
            }
            if i + 2 < 16 && op == 0x48 && bytes[i + 1] == 0xFF && bytes[i + 2] == 0x25 {
                return true;
            }
        }
    }

    false
}

#[cfg(not(target_arch = "x86_64"))]
fn detect_hook_instructions_ex(
    _bytes: &[u8; 16],
    _is_ntdll_syscall: bool,
    _allow_forwarder_thunk: bool,
) -> bool {
    false
}

/// Checks for severe discrepancies between system clocks and the hardware QPC counter,
/// as well as sustained excessive elapsed time indicating thread suspension or single-stepping.
fn check_timing_anomalies(report: &mut ScanReport) {
    let lang = crate::i18n::Language::current();
    unsafe {
        let mut qpc_freq = 0i64;
        windows_sys::Win32::System::Performance::QueryPerformanceFrequency(&mut qpc_freq);
        if qpc_freq <= 0 {
            return;
        }

        let mut skew_detected: Option<(i128, i128)> = None;
        let mut excessive_qpc_samples = 0u32;
        let mut last_qpc_ms = 0i128;
        let mut last_tick_ms = 0i128;

        for _ in 0..2 {
            let tick1 = windows_sys::Win32::System::SystemInformation::GetTickCount64();
            let mut qpc1 = 0i64;
            windows_sys::Win32::System::Performance::QueryPerformanceCounter(&mut qpc1);

            // Short CPU sleep interval
            std::thread::sleep(std::time::Duration::from_millis(15));

            let tick2 = windows_sys::Win32::System::SystemInformation::GetTickCount64();
            let mut qpc2 = 0i64;
            windows_sys::Win32::System::Performance::QueryPerformanceCounter(&mut qpc2);

            let qpc_delta = (qpc2 as i128) - (qpc1 as i128);
            let qpc_elapsed_ms = (qpc_delta * 1000) / (qpc_freq as i128);
            let tick_elapsed_ms = tick2.saturating_sub(tick1) as i128;

            last_qpc_ms = qpc_elapsed_ms;
            last_tick_ms = tick_elapsed_ms;

            // If discrepancy exceeds 500 ms for a 15 ms sleep, the clock is artificially manipulated
            let diff = (qpc_elapsed_ms - tick_elapsed_ms).abs();
            if diff > 500 {
                skew_detected = Some((qpc_elapsed_ms, tick_elapsed_ms));
                break;
            }

            if qpc_elapsed_ms > 500 {
                excessive_qpc_samples += 1;
            }
        }

        if let Some((qpc_elapsed_ms, tick_elapsed_ms)) = skew_detected {
            let (desc, k_qpc, k_tick) = if lang.is_polish() {
                (
                    format!(
                        "Wykryto nienaturalną dysproporcję między licznikiem wydajności (QPC: {} ms) a zegarem systemowym (GetTickCount: {} ms). Wskazuje to na zamrażanie wątków lub manipulację czasem procesu.",
                        qpc_elapsed_ms, tick_elapsed_ms
                    ),
                    "Czas QPC",
                    "Czas GetTickCount",
                )
            } else {
                (
                    format!(
                        "Detected an unnatural discrepancy between the performance counter (QPC: {} ms) and system clock (GetTickCount: {} ms), indicating thread suspension or process clock manipulation.",
                        qpc_elapsed_ms, tick_elapsed_ms
                    ),
                    "QPC Elapsed",
                    "GetTickCount Elapsed",
                )
            };

            report.add(
                ScanFinding::new(
                    "Timing Anomaly / Clock Manipulation Detected",
                    FindingCategory::TamperingAndAntiForensics,
                    VerdictLevel::Warning,
                    desc,
                )
                .with_evidence(k_qpc, format!("{} ms", qpc_elapsed_ms))
                .with_evidence(k_tick, format!("{} ms", tick_elapsed_ms)),
            );
        } else if excessive_qpc_samples == 2 {
            let (desc, k_qpc, k_tick) = if lang.is_polish() {
                (
                    format!(
                        "Wykryto powtarzalne opóźnienie wykonania krótkiego uśpienia 15 ms (QPC: {} ms w 2 kolejnych próbkach). Może to wskazywać na zamrażanie wątków lub analizę krokową procesu.",
                        last_qpc_ms
                    ),
                    "Czas QPC (ostatnia próbka)",
                    "Czas GetTickCount (ostatnia próbka)",
                )
            } else {
                (
                    format!(
                        "Detected repeated excessive latency during a 15 ms sleep (QPC: {} ms across 2 consecutive samples), which may indicate thread suspension or single-stepping.",
                        last_qpc_ms
                    ),
                    "QPC Elapsed (Last Sample)",
                    "GetTickCount Elapsed (Last Sample)",
                )
            };

            report.add(
                ScanFinding::new(
                    "Timing Anomaly / Sustained Execution Delay",
                    FindingCategory::TamperingAndAntiForensics,
                    VerdictLevel::Warning,
                    desc,
                )
                .with_evidence(k_qpc, format!("{} ms", last_qpc_ms))
                .with_evidence(k_tick, format!("{} ms", last_tick_ms)),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_detect_hook_instructions() {
        // Standard ntdll syscall (4C 8B D1 B8 18 00 00 00)
        let normal_ntdll = [0x4C, 0x8B, 0xD1, 0xB8, 0x18, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3, 0x90, 0x90, 0x90, 0x90, 0x90];
        assert!(!detect_hook_instructions(&normal_ntdll, true));

        // Standard Windows 10/11 ntdll syscall with SharedUserData test
        let win11_ntdll = [0x4C, 0x8B, 0xD1, 0xB8, 0x3F, 0x00, 0x00, 0x00, 0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01];
        assert!(!detect_hook_instructions(&win11_ntdll, true));

        // Mid-function JMP hook at offset +8 inside ntdll syscall stub
        let mid_hook_ntdll = [0x4C, 0x8B, 0xD1, 0xB8, 0x3F, 0x00, 0x00, 0x00, 0xE9, 0x11, 0x22, 0x33, 0x44, 0x90, 0x90, 0x90];
        assert!(detect_hook_instructions(&mid_hook_ntdll, true));

        // REX.W indirect JMP (48 FF 25)
        let rex_indirect_jmp = [0x48, 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90];
        assert!(detect_hook_instructions(&rex_indirect_jmp, false));
        assert!(detect_hook_instructions(&rex_indirect_jmp, true));

        // JMP rel32 (E9 40 12 00 00)
        let jmp_hook = [0xE9, 0x40, 0x12, 0x00, 0x00, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90];
        assert!(detect_hook_instructions(&jmp_hook, false));
        assert!(detect_hook_instructions(&jmp_hook, true));

        // MinHook indirect JMP (FF 25 00 00 00 00)
        let minhook = [0xFF, 0x25, 0x00, 0x00, 0x00, 0x00, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x90, 0x90];
        assert!(detect_hook_instructions(&minhook, false));
        assert!(detect_hook_instructions(&minhook, true));

        // INT 3 Breakpoint
        let breakpoint = [0xCC, 0x8B, 0xD1, 0xB8, 0x18, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3, 0x90, 0x90, 0x90, 0x90, 0x90];
        assert!(detect_hook_instructions(&breakpoint, false));
    }
}
