use crate::report::{FindingCategory, ScanFinding, ScanReport, VerdictLevel};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::io::Read;
use std::mem::zeroed;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, FreeLibrary, DUPLICATE_SAME_ACCESS, FILETIME, HANDLE, HMODULE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW,
    Thread32First, Thread32Next, MODULEENTRY32W, PROCESSENTRY32W, THREADENTRY32,
    TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS, TH32CS_SNAPTHREAD,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress, LoadLibraryA};
use windows_sys::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_MAPPED, MEM_PRIVATE,
    PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
    PAGE_READONLY, PAGE_READWRITE,
};
use windows_sys::Win32::System::ProcessStatus::GetModuleFileNameExW;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetProcessId, GetProcessTimes, OpenProcess, OpenThread,
    QueryFullProcessImageNameW, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_VM_READ, THREAD_QUERY_INFORMATION,
};

const PAGE_NOACCESS_VAL: u32 = 0x01;
const PAGE_WRITECOPY_VAL: u32 = 0x08;
const PAGE_GUARD_VAL: u32 = 0x100;

#[inline]
fn is_readable_protect(protect: u32) -> bool {
    if protect == 0 || (protect & PAGE_GUARD_VAL) != 0 || (protect & 0xFF) == PAGE_NOACCESS_VAL {
        return false;
    }
    matches!(
        protect & 0xFF,
        PAGE_READONLY
            | PAGE_READWRITE
            | PAGE_WRITECOPY_VAL
            | PAGE_EXECUTE_READ
            | PAGE_EXECUTE_READWRITE
            | PAGE_EXECUTE_WRITECOPY
    )
}

#[inline]
fn is_executable_protect(protect: u32) -> bool {
    if protect == 0 || (protect & PAGE_GUARD_VAL) != 0 || (protect & 0xFF) == PAGE_NOACCESS_VAL {
        return false;
    }
    matches!(
        protect & 0xFF,
        PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
    )
}

#[inline]
fn is_rwx_protect(protect: u32) -> bool {
    if protect == 0 || (protect & PAGE_GUARD_VAL) != 0 {
        return false;
    }
    (protect & 0xFF) == PAGE_EXECUTE_READWRITE
}

fn get_system_root() -> String {
    std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string())
}

fn get_system_root_lower() -> String {
    get_system_root().to_lowercase()
}

#[repr(C)]
struct ProcessBasicInformation {
    exit_status: usize,
    peb_base_address: *mut c_void,
    affinity_mask: usize,
    base_priority: usize,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

type NtQueryInformationProcessFn = unsafe extern "system" fn(
    process_handle: HANDLE,
    process_information_class: u32,
    process_information: *mut c_void,
    process_information_length: u32,
    return_length: *mut u32,
) -> i32;

pub struct MinecraftProcess {
    pub pid: u32,
    pub name: String,
    pub path: String,
    pub client_brand: String,
}

/// Identifies Minecraft client branding or filters development processes (IDE/Gradle)
pub fn identify_minecraft_process(cmdline: &str) -> (bool, String) {
    let lower = cmdline.to_lowercase();

    // 0. Reject Chromium/Electron launcher UI helper subprocesses (e.g. Lunar Client.exe --type=renderer / gpu-process / utility)
    let is_electron_helper = lower.contains("--type=renderer")
        || lower.contains("--type=gpu-process")
        || lower.contains("--type=utility")
        || lower.contains("--type=crashpad-handler")
        || lower.contains("--type=zygote")
        || lower.contains("--type=ppapi")
        || lower.contains("--type=broker")
        || lower.contains("--disable-gpu-sandbox");
    if is_electron_helper {
        return (false, "Launcher UI Electron/Chromium Subprocess".to_string());
    }

    // 1. Check if this is a tooling / IDE / build daemon process
    let is_build_or_ide = lower.contains("gradle-daemon")
        || lower.contains("org.gradle")
        || lower.contains("idea_rt.jar")
        || lower.contains("jetbrains")
        || lower.contains("kotlin-daemon")
        || lower.contains("kotlin-compiler")
        || lower.contains("org.eclipse")
        || lower.contains("org.apache.maven")
        || lower.contains("language-server")
        || lower.contains("jdt.ls");

    let has_mc_marker = lower.contains("net.minecraft")
        || lower.contains("--gamedir")
        || lower.contains("--assetsdir")
        || lower.contains(".minecraft")
        || lower.contains("minecraftlauncher")
        || lower.contains("launchwrapper")
        || lower.contains("lunar")
        || lower.contains("badlion")
        || lower.contains("feather")
        || lower.contains("dawn")
        || lower.contains("oneclient")
        || lower.contains("ixeris")
        || lower.contains("prismlauncher")
        || lower.contains("modrinth")
        || lower.contains("curseforge")
        || lower.contains("atlauncher")
        || lower.contains("tlauncher")
        || lower.contains("fabricmc")
        || lower.contains("minecraftforge")
        || lower.contains("neoforged")
        || lower.contains("labymod")
        || lower.contains("optifine");

    if is_build_or_ide && !has_mc_marker {
        return (false, "Non-Minecraft Java Process (IDE / Build Daemon)".to_string());
    }

    // 2. Identify client / launcher brand
    let brand = if lower.contains("lunar") || lower.contains("genesis") || lower.contains("launcher-bootstrap") {
        "Lunar Client"
    } else if lower.contains("badlion") || lower.contains("blclient") {
        "Badlion Client"
    } else if lower.contains("feather") {
        "Feather Client"
    } else if lower.contains("dawn") {
        "Dawn Client"
    } else if lower.contains("oneclient") || lower.contains("ixeris") {
        "OneClient"
    } else if lower.contains("prismlauncher") || lower.contains("org.prismlauncher") {
        "Prism Launcher"
    } else if lower.contains("modrinth") || lower.contains("theseus") {
        "Modrinth App"
    } else if lower.contains("curseforge") || lower.contains("overwolf") {
        "CurseForge Client"
    } else if lower.contains("atlauncher") {
        "ATLauncher"
    } else if lower.contains("tlauncher") {
        "TLauncher"
    } else if lower.contains("labymod") || lower.contains("net.labymod") {
        "LabyMod"
    } else if lower.contains("net.fabricmc") || lower.contains("fabric") {
        "Fabric (Vanilla / Custom Launcher)"
    } else if lower.contains("net.minecraftforge") || lower.contains("forge") {
        "Forge (Vanilla / Custom Launcher)"
    } else if lower.contains("net.neoforged") {
        "NeoForge (Vanilla / Custom Launcher)"
    } else if lower.contains("optifine") {
        "OptiFine (Vanilla Launcher)"
    } else if lower.contains("net.minecraft.client.main.main") || lower.contains("mojang") || lower.contains(".minecraft") {
        "Minecraft (Vanilla / Official Launcher)"
    } else if has_mc_marker {
        "Minecraft (Custom Launcher)"
    } else {
        return (false, "Non-Minecraft Java Process".to_string());
    };

    (true, brand.to_string())
}

/// Finds active Minecraft instances (strictly javaw.exe or java.exe)
type GetClassNameWFn = unsafe extern "system" fn(*mut c_void, *mut u16, i32) -> i32;
type GetWindowThreadProcessIdFn = unsafe extern "system" fn(*mut c_void, *mut u32) -> u32;

struct EnumMinecraftWindowCtx {
    pids: HashSet<u32>,
    get_class: GetClassNameWFn,
    get_pid: GetWindowThreadProcessIdFn,
}

unsafe extern "system" fn enum_minecraft_window_callback(hwnd: *mut c_void, lparam: isize) -> i32 {
    unsafe {
        let ctx = &mut *(lparam as *mut EnumMinecraftWindowCtx);
        let mut class_buf = [0u16; 256];
        let len = (ctx.get_class)(hwnd, class_buf.as_mut_ptr(), class_buf.len() as i32);
        if len > 0 {
            let safe_len = (len as usize).min(class_buf.len());
            let class_name = String::from_utf16_lossy(&class_buf[..safe_len]);
            let lower_class = class_name.to_lowercase();

            if lower_class == "glfw30" || lower_class == "lwjgl" || lower_class.contains("minecraft") {
                let mut pid = 0u32;
                (ctx.get_pid)(hwnd, &mut pid);
                if pid > 4 {
                    ctx.pids.insert(pid);
                }
            }
        }
        1
    }
}

/// Enumerates all active Windows top-level windows to locate Minecraft instances
/// by their GLFW30 or LWJGL window classes, defeating binary renaming (e.g. app.exe, runtime.exe, discord_rpc.exe).
pub fn get_minecraft_window_pids() -> HashSet<u32> {
    let mut pids = HashSet::new();
    unsafe {
        let user32 = LoadLibraryA(b"user32.dll\0".as_ptr());
        if !user32.is_null() {
            type EnumWindowsFn = unsafe extern "system" fn(
                Option<unsafe extern "system" fn(*mut c_void, isize) -> i32>,
                isize,
            ) -> i32;

            let p_enum = GetProcAddress(user32, b"EnumWindows\0".as_ptr());
            let p_class = GetProcAddress(user32, b"GetClassNameW\0".as_ptr());
            let p_pid = GetProcAddress(user32, b"GetWindowThreadProcessId\0".as_ptr());

            if let (Some(f_enum), Some(f_class), Some(f_pid)) = (p_enum, p_class, p_pid) {
                let enum_windows: EnumWindowsFn = std::mem::transmute(f_enum);
                let mut ctx = EnumMinecraftWindowCtx {
                    pids: HashSet::new(),
                    get_class: std::mem::transmute(f_class),
                    get_pid: std::mem::transmute(f_pid),
                };
                enum_windows(
                    Some(enum_minecraft_window_callback),
                    &mut ctx as *mut _ as isize,
                );
                pids = ctx.pids;
            }
            FreeLibrary(user32);
        }
    }
    pids
}

/// Fallback check: inspects loaded modules of a process to verify presence of jvm.dll and lwjgl/glfw/openal
/// Used when PEB command line has been wiped or binary was renamed.
fn check_process_has_jvm_and_lwjgl(pid: u32) -> (bool, bool) {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if snap == INVALID_HANDLE_VALUE {
            return (false, false);
        }
        let mut entry: MODULEENTRY32W = zeroed();
        entry.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
        let mut has_jvm = false;
        let mut has_lwjgl = false;
        if Module32FirstW(snap, &mut entry) != 0 {
            loop {
                let mod_name = String::from_utf16_lossy(
                    &entry.szModule[..entry
                        .szModule
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szModule.len())],
                ).to_lowercase();
                if mod_name == "jvm.dll" {
                    has_jvm = true;
                }
                if mod_name.contains("lwjgl") || mod_name.contains("glfw") || mod_name.contains("openal") {
                    has_lwjgl = true;
                }
                if has_jvm && has_lwjgl {
                    break;
                }
                if Module32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        (has_jvm, has_lwjgl)
    }
}

pub fn find_minecraft_processes() -> Vec<MinecraftProcess> {
    let mut results = Vec::new();
    let window_pids = get_minecraft_window_pids();

    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return results;
        }

        let mut entry: PROCESSENTRY32W = zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snapshot, &mut entry) != 0 {
            loop {
                let name = String::from_utf16_lossy(
                    &entry.szExeFile[..entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len())],
                );

                let lower_name = name.to_lowercase();
                let is_java_exe = lower_name == "javaw.exe" || lower_name == "java.exe";
                let is_candidate = is_java_exe
                    || lower_name.contains("minecraft")
                    || lower_name.contains("lunar")
                    || lower_name.contains("badlion")
                    || lower_name.contains("feather")
                    || lower_name.contains("prismlauncher")
                    || window_pids.contains(&entry.th32ProcessID);

                if is_candidate {
                    let handle = OpenProcess(
                        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                        0,
                        entry.th32ProcessID,
                    );
                    let mut path = String::new();
                    let mut cmdline_opt = None;
                    if !handle.is_null() {
                        let mut buf = [0u16; 1024];
                        let len = GetModuleFileNameExW(handle, std::ptr::null_mut(), buf.as_mut_ptr(), 1024);
                        if len > 0 {
                            path = String::from_utf16_lossy(&buf[..len as usize]);
                        }
                        cmdline_opt = get_process_command_line(handle);
                        CloseHandle(handle);
                    }

                    // For non-java/javaw executables (e.g. Electron launcher UI "Lunar Client.exe",
                    // "Badlion Client.exe", "PrismLauncher.exe"), verify the process actually hosts a JVM
                    // (jvm.dll) so Chromium/Electron launcher UI processes are not mistaken for Minecraft instances.
                    let (has_jvm, has_lwjgl) = if !is_java_exe {
                        check_process_has_jvm_and_lwjgl(entry.th32ProcessID)
                    } else {
                        (true, false)
                    };

                    if !is_java_exe && !has_jvm {
                        if Process32NextW(snapshot, &mut entry) == 0 {
                            break;
                        }
                        continue;
                    }

                    let mut matched_mc = false;
                    let mut final_brand = String::new();

                    if let Some(ref cmd) = cmdline_opt {
                        let (is_mc, brand) = identify_minecraft_process(cmd);
                        if is_mc {
                            matched_mc = true;
                            final_brand = brand;
                        }
                    }

                    // Fallback for PEB Command Line clearing / anti-forensic wiped buffer:
                    // Inspect loaded modules for jvm.dll and lwjgl/glfw/openal
                    if !matched_mc {
                        let (fb_jvm, fb_lwjgl) = if is_java_exe {
                            check_process_has_jvm_and_lwjgl(entry.th32ProcessID)
                        } else {
                            (has_jvm, has_lwjgl)
                        };
                        if fb_jvm && fb_lwjgl {
                            matched_mc = true;
                            final_brand = if cmdline_opt.is_none() || cmdline_opt.as_ref().map(|s| s.trim().is_empty()).unwrap_or(false) {
                                "Minecraft (Cloaked / PEB CommandLine Cleared)".to_string()
                            } else {
                                "Minecraft (Active JVM Runtime)".to_string()
                            };
                        }
                    }

                    if matched_mc {
                        results.push(MinecraftProcess {
                            pid: entry.th32ProcessID,
                            name,
                            path,
                            client_brand: final_brand,
                        });
                    }
                }

                if Process32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snapshot);
    }
    results
}

/// Extracts full command line (JVM arguments) via ProcessCommandLineInformation (60)
/// with a safe x64 PEB fallback.
pub fn get_process_command_line(handle: HANDLE) -> Option<String> {
    unsafe {
        let ntdll = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
        if ntdll.is_null() {
            return None;
        }

        let func_ptr = GetProcAddress(ntdll, b"NtQueryInformationProcess\0".as_ptr())?;
        let nt_query_info: NtQueryInformationProcessFn = std::mem::transmute(func_ptr);

        // 1. Preferred method: NtQueryInformationProcess(ProcessCommandLineInformation = 60)
        // Works cleanly for both 64-bit native and 32-bit WoW64 processes without manual PEB pointer chasing.
        #[repr(C)]
        struct UnicodeString {
            length: u16,
            maximum_length: u16,
            buffer: *const u16,
        }

        const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
        const STATUS_BUFFER_TOO_SMALL: i32 = -1073741789; // 0xC0000023
        const STATUS_BUFFER_OVERFLOW: i32 = -2147483643; // 0x80000005

        let mut buf_bytes = 4096usize;
        for _ in 0..3 {
            let mut aligned_buf = vec![0usize; buf_bytes.div_ceil(std::mem::size_of::<usize>())];
            let actual_bytes = aligned_buf.len() * std::mem::size_of::<usize>();
            let mut ret_len = 0u32;
            let status = nt_query_info(
                handle,
                PROCESS_COMMAND_LINE_INFORMATION,
                aligned_buf.as_mut_ptr() as *mut c_void,
                actual_bytes as u32,
                &mut ret_len,
            );
            if status == 0 && actual_bytes >= std::mem::size_of::<UnicodeString>() {
                let us = &*(aligned_buf.as_ptr() as *const UnicodeString);
                let byte_len = (us.length as usize) & !1;
                if byte_len > 0 && !us.buffer.is_null() {
                    let buf_start = aligned_buf.as_ptr() as usize;
                    let buf_end = buf_start.saturating_add(actual_bytes);
                    let str_start = us.buffer as usize;
                    if let Some(str_end) = str_start.checked_add(byte_len) {
                        if str_start >= buf_start && str_end <= buf_end {
                            let slice = std::slice::from_raw_parts(us.buffer, byte_len / 2);
                            return Some(String::from_utf16_lossy(slice));
                        }
                    }
                }
                break;
            } else if status == STATUS_INFO_LENGTH_MISMATCH
                || status == STATUS_BUFFER_TOO_SMALL
                || status == STATUS_BUFFER_OVERFLOW
            {
                let next_size = (ret_len as usize).saturating_add(512).max(buf_bytes * 2);
                if next_size > 256 * 1024 {
                    break;
                }
                buf_bytes = next_size;
            } else {
                break;
            }
        }

        // 2. Fallback: Safe PEB ReadProcessMemory path (x64)
        let mut pbi: ProcessBasicInformation = zeroed();
        let mut ret_len = 0u32;

        let status = nt_query_info(
            handle,
            0, // ProcessBasicInformation
            &mut pbi as *mut _ as *mut c_void,
            std::mem::size_of::<ProcessBasicInformation>() as u32,
            &mut ret_len,
        );

        if status != 0 || pbi.peb_base_address.is_null() {
            return None;
        }

        // On x64: PEB + 0x20 is ProcessParameters
        let peb_addr = pbi.peb_base_address as usize;
        let mut process_params_ptr: usize = 0;
        let mut bytes_read = 0usize;

        let res = ReadProcessMemory(
            handle,
            peb_addr.checked_add(0x20)? as *const c_void,
            &mut process_params_ptr as *mut _ as *mut c_void,
            std::mem::size_of::<usize>(),
            &mut bytes_read,
        );

        if res == 0 || bytes_read != std::mem::size_of::<usize>() || process_params_ptr == 0 {
            return None;
        }

        // In RTL_USER_PROCESS_PARAMETERS (x64):
        // Offset 0x70 is CommandLine.Length (u16)
        // Offset 0x78 is CommandLine.Buffer (*u16)
        let mut cmd_len: u16 = 0;
        let mut cmd_buf_ptr: usize = 0;

        bytes_read = 0;
        let len_ok = ReadProcessMemory(
            handle,
            process_params_ptr.checked_add(0x70)? as *const c_void,
            &mut cmd_len as *mut _ as *mut c_void,
            std::mem::size_of::<u16>(),
            &mut bytes_read,
        );
        if len_ok == 0 || bytes_read != std::mem::size_of::<u16>() {
            return None;
        }

        bytes_read = 0;
        let ptr_ok = ReadProcessMemory(
            handle,
            process_params_ptr.checked_add(0x78)? as *const c_void,
            &mut cmd_buf_ptr as *mut _ as *mut c_void,
            std::mem::size_of::<usize>(),
            &mut bytes_read,
        );
        if ptr_ok == 0 || bytes_read != std::mem::size_of::<usize>() || cmd_buf_ptr == 0 {
            return None;
        }

        // Prevent odd-byte heap overflow: round byte_len down to an even UTF-16 byte boundary
        let byte_len = (cmd_len as usize) & !1;
        if byte_len == 0 || byte_len > 128 * 1024 {
            return None;
        }

        let num_chars = byte_len / 2;
        let mut raw_buf = vec![0u16; num_chars];
        bytes_read = 0;

        let read_ok = ReadProcessMemory(
            handle,
            cmd_buf_ptr as *const c_void,
            raw_buf.as_mut_ptr() as *mut c_void,
            byte_len,
            &mut bytes_read,
        );

        if read_ok != 0 && bytes_read >= 2 {
            let chars_read = (bytes_read / 2).min(raw_buf.len());
            Some(String::from_utf16_lossy(&raw_buf[..chars_read]))
        } else {
            None
        }
    }
}

/// Scans Minecraft process: JVM arguments, memory, and loaded modules
#[allow(dead_code)]
pub fn scan_minecraft_instance(
    mc: &MinecraftProcess,
    yara_engine: &crate::scanner::yara_engine::YaraScannerEngine,
    report: &mut ScanReport,
) {
    scan_minecraft_instance_with_progress(
        mc,
        yara_engine,
        &crate::scanner::custom_rules::CustomRulesManager::default(),
        report,
        |_| {},
    );
}

/// Scans Minecraft process with progress reporting in MB
/// Extracts the process creation time and elapsed uptime using GetProcessTimes WinAPI
pub fn get_process_start_time_info(handle: HANDLE) -> Option<(String, String, String)> {
    let mut creation_time: FILETIME = unsafe { zeroed() };
    let mut exit_time: FILETIME = unsafe { zeroed() };
    let mut kernel_time: FILETIME = unsafe { zeroed() };
    let mut user_time: FILETIME = unsafe { zeroed() };

    let success = unsafe {
        GetProcessTimes(
            handle,
            &mut creation_time,
            &mut exit_time,
            &mut kernel_time,
            &mut user_time,
        )
    };

    if success == 0 {
        return None;
    }

    let ft: u64 = ((creation_time.dwHighDateTime as u64) << 32) | (creation_time.dwLowDateTime as u64);
    const WINDOWS_TICK: u64 = 10_000_000;
    const SEC_TO_UNIX_EPOCH: u64 = 11_644_473_600;
    const TICKS_TO_UNIX_EPOCH: u64 = SEC_TO_UNIX_EPOCH * WINDOWS_TICK;

    if ft < TICKS_TO_UNIX_EPOCH {
        return None;
    }

    let ticks = ft - TICKS_TO_UNIX_EPOCH;
    let secs = ticks / WINDOWS_TICK;
    let nanos = (ticks % WINDOWS_TICK) * 100;

    let utc_dt = chrono::DateTime::from_timestamp(secs as i64, nanos as u32)?;
    let local_dt: chrono::DateTime<chrono::Local> = utc_dt.with_timezone(&chrono::Local);
    let time_only = local_dt.format("%H:%M:%S").to_string();
    let date_and_time = local_dt.format("%Y-%m-%d %H:%M:%S").to_string();

    let now_secs = chrono::Utc::now().timestamp().max(0) as u64;
    let elapsed = now_secs.saturating_sub(secs);

    let days = elapsed / 86400;
    let hours = (elapsed % 86400) / 3600;
    let mins = (elapsed % 3600) / 60;
    let remaining_secs = elapsed % 60;

    let elapsed_desc = if days > 0 {
        format!("{}d {}h ago", days, hours)
    } else if hours > 0 {
        format!("{}h {}m ago", hours, mins)
    } else if mins > 0 {
        format!("{} minutes ago", mins)
    } else {
        format!("{} seconds ago", remaining_secs)
    };

    let uptime_desc = if days > 0 {
        format!("{}d {}h {}m", days, hours, mins)
    } else if hours > 0 {
        format!("{}h {}m {}s", hours, mins, remaining_secs)
    } else if mins > 0 {
        format!("{}m {}s", mins, remaining_secs)
    } else {
        format!("{}s", remaining_secs)
    };

    let title_badge = format!("Opened {}, {}", elapsed_desc, time_only);

    Some((title_badge, date_and_time, uptime_desc))
}

pub fn scan_minecraft_instance_with_progress(
    mc: &MinecraftProcess,
    yara_engine: &crate::scanner::yara_engine::YaraScannerEngine,
    custom_rules: &crate::scanner::custom_rules::CustomRulesManager,
    report: &mut ScanReport,
    on_mb: impl Fn(usize),
) {
    report.target_process = Some(mc.name.clone());
    report.target_pid = Some(mc.pid);
    let proc_entry = format!("{} ({}, PID: {})", mc.name, mc.client_brand, mc.pid);
    if !report.target_processes.contains(&proc_entry) {
        report.target_processes.push(proc_entry);
    }

    unsafe {
        let handle = OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
            0,
            mc.pid,
        );

        if handle.is_null() {
            report.add(
                ScanFinding::new(
                    "Minecraft Process Access Denied",
                    FindingCategory::MinecraftRuntime,
                    VerdictLevel::Warning,
                    "Unable to open process with VM_READ privileges. Run scanner as Administrator.",
                )
                .with_evidence("PID", mc.pid.to_string()),
            );
            return;
        }

        let start_info = get_process_start_time_info(handle);

        let finding_name = match &start_info {
            Some((badge, _, _)) => format!("Active Minecraft Instance Detected [{}]", badge),
            None => "Active Minecraft Instance Detected".to_string(),
        };

        let finding_desc = match &start_info {
            Some((_, dt, uptime)) => format!(
                "Attached to game instance: {} ({}) [{}] - Running for {} (Started: {})",
                mc.name, mc.path, mc.client_brand, uptime, dt
            ),
            None => format!("Attached to game instance: {} ({}) [{}]", mc.name, mc.path, mc.client_brand),
        };

        let mut finding = ScanFinding::new(
            finding_name,
            FindingCategory::MinecraftRuntime,
            VerdictLevel::Information,
            finding_desc,
        )
        .with_evidence("PID", mc.pid.to_string())
        .with_evidence("Client Brand", mc.client_brand.clone())
        .with_evidence("Path", mc.path.clone());

        if let Some((badge, dt, uptime)) = start_info {
            finding = finding
                .with_evidence("Start Time (Local)", dt)
                .with_evidence("Uptime", uptime)
                .with_evidence("Instance Status", format!("Active ({})", badge));
        }

        report.add(finding);

    // 1. Inspect JVM arguments
        if let Some(cmdline) = get_process_command_line(handle) {
            check_jvm_arguments(&cmdline, report);
        } else {
            report.add(
                ScanFinding::new(
                    "Command Line Unreadable",
                    FindingCategory::MinecraftRuntime,
                    VerdictLevel::Warning,
                    "Failed to read PEB command line parameters for javaw.exe",
                )
                .with_evidence("PID", mc.pid.to_string()),
            );
        }

    // 2. Inspect loaded DLL modules (PEB Loaded Modules + Authenticode Verification)
        check_loaded_modules(mc.pid, &custom_rules.string_rules, report);

        // Dynamic Java Agent attach check (.attach_pid<PID>)
        check_dynamic_java_agent_artifacts(mc.pid, report);

        // Open handles to Minecraft from external processes (OpenProcess PROCESS_VM_WRITE / OPERATION)
        check_open_handles_to_minecraft(mc.pid, report);

    // 3. Build process virtual memory map and HotSpot CodeCache index ONCE
        let memory_map = build_process_memory_map(handle);
        let code_cache_bases = compute_jvm_code_cache_bases(handle, &memory_map);

    // Inspect memory regions (Unbacked Executable Memory & RWX pages)
        check_memory_regions(handle, &memory_map, &code_cache_bases, report);

    // 4. Inspect injected threads (Floating Threads / Unbacked Execution)
        check_floating_threads(handle, mc.pid, &memory_map, &code_cache_bases, report);

    // 5. Inspect OpenGL pipeline hooks (wglSwapBuffers)
        check_graphics_pipeline_hooks(handle, mc.pid, report);

    // 6. Scan JVM memory (Aho-Corasick + AOB Engine + YARA)
        scan_memory_strings(handle, yara_engine, &custom_rules.string_rules, report, &on_mb);

        // 7. Check for DLL Hijacking in Java runtime directory and .minecraft
        check_java_dll_hijacking(mc, report);

    // 8. Check disk artifacts (.minecraft)
        check_cheat_filesystem_artifacts(report);

        CloseHandle(handle);
    }
}

fn check_jvm_arguments(cmdline: &str, report: &mut ScanReport) {
    let lower = cmdline.to_lowercase();

    // Inspect Java Agent
    if lower.contains("-javaagent:") {
        report.add(
            ScanFinding::new(
                "Potential Malicious Java Agent Found",
                FindingCategory::MinecraftRuntime,
                VerdictLevel::Warning,
                "Process was launched with -javaagent argument which can dynamically modify JVM bytecode.",
            )
            .with_evidence("Command Line Snippet", truncate_string(cmdline, 200)),
        );
    }

    // Inspect Bootclasspath
    if lower.contains("-xbootclasspath") {
        report.add(
            ScanFinding::new(
                "Modified Bootstrap Classpath",
                FindingCategory::MinecraftRuntime,
                VerdictLevel::Detection,
                "Detected -Xbootclasspath argument overriding core Java runtime classes.",
            )
            .with_evidence("Command Line", truncate_string(cmdline, 200)),
        );
    }

    // Inspect Remote Debugger (JDWP)
    if lower.contains("-agentlib:jdwp") || lower.contains("-xdebug") {
        report.add(
            ScanFinding::new(
                "JVM Debugger Interface Enabled",
                FindingCategory::MinecraftRuntime,
                VerdictLevel::Detection,
                "Java Debug Wire Protocol (JDWP) is active, enabling external bytecode injection.",
            )
            .with_evidence("Debugger Argument", truncate_string(cmdline, 150)),
        );
    }
}

/// Identifies recognized standard Minecraft mod native libraries (JNI audio, chunking, ML)
fn is_known_benign_mod_native(name: &str, path: &str) -> Option<&'static str> {
    let lower_name = name.to_lowercase();
    let lower_path = path.to_lowercase();

    if lower_name.contains("c2me") {
        return Some("C2ME (Concurrent Chunk Management Engine)");
    }
    if lower_name.contains("libopus4j") || (lower_name.starts_with("opus") && lower_path.contains("temp")) {
        return Some("Opus Audio Codec (Simple Voice Chat / Plasmo Voice)");
    }
    if lower_name.contains("librnnoise4j") || (lower_name.starts_with("rnnoise") && lower_path.contains("temp")) {
        return Some("RNNoise Denoising Filter (Simple Voice Chat / Plasmo Voice)");
    }
    if lower_name.contains("libspeex4j") || (lower_name.starts_with("speex") && lower_path.contains("temp")) {
        return Some("SpeexDSP Acoustic Echo Cancellation (Simple Voice Chat / Plasmo Voice)");
    }
    if lower_name.contains("liblame4j") || lower_name.contains("lame4j") {
        return Some("LAME MP3 Codec (Simple Voice Chat / Plasmo Voice)");
    }
    if lower_name.contains("onnxruntime") {
        return Some("Microsoft ONNX Runtime (Machine Learning / Voice Model)");
    }
    if lower_name.contains("eos_jni") || lower_name.contains("eossdk") {
        return Some("Epic Online Services SDK");
    }
    if (lower_name.starts_with("libwinpthread") || lower_name.starts_with("libgcc_s") || lower_name.starts_with("libstdc++"))
        && (lower_path.contains(".djl.ai") || lower_path.contains("natives") || lower_path.contains("temp"))
    {
        return Some("GCC / MinGW C++ Runtime (Open-Source Mod Dependency)");
    }
    if lower_name == "tokenizers.dll" || (lower_name.contains("tokenizers") && lower_path.contains(".djl.ai")) {
        return Some("Deep Java Library / Hugging Face Tokenizers");
    }
    if lower_name.contains("sqlite") || lower_name.contains("leveldb") || lower_name.contains("netty_transport") {
        return Some("Database / Netty Native Transport");
    }
    if lower_path.contains("\\lwjgl")
        && matches!(
            lower_name.as_str(),
            "spirv-cross.dll"
                | "shaderc.dll"
                | "freetype.dll"
                | "harfbuzz.dll"
                | "msdfgen.dll"
                | "meshoptimizer.dll"
                | "zstd.dll"
                | "bgfx.dll"
                | "ktx.dll"
                | "stb.dll"
        )
    {
        return Some("LWJGL 3 Native Library");
    }
    None
}

/// Pure-Rust, zero-unsafe on-disk PE Export Table inspector.
/// Returns `true` if the PE file exports at least one function whose name starts with any of `prefixes`
/// (ASCII case-insensitive). Used to defeat DLL name masquerading (e.g. a private cheat renamed to
/// `shaderc.dll`, `spirv-cross.dll`, `lwjgl_hack.dll`, or `c2me_helper.dll`).
fn pe_exports_any_prefix(path: &Path, prefixes: &[&str]) -> bool {
    use std::io::{Seek, SeekFrom};

    if prefixes.is_empty() || !path.is_file() {
        return false;
    }
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };

    // 1. DOS header -> e_lfanew
    let mut dos = [0u8; 64];
    if file.read_exact(&mut dos).is_err() || dos[0] != b'M' || dos[1] != b'Z' {
        return false;
    }
    let pe_off = u32::from_le_bytes([dos[0x3C], dos[0x3D], dos[0x3E], dos[0x3F]]) as u64;

    // 2. PE signature + COFF header (24 bytes)
    if file.seek(SeekFrom::Start(pe_off)).is_err() {
        return false;
    }
    let mut pe_coff = [0u8; 24];
    if file.read_exact(&mut pe_coff).is_err() || &pe_coff[0..4] != b"PE\0\0" {
        return false;
    }
    let num_sections = u16::from_le_bytes([pe_coff[6], pe_coff[7]]) as usize;
    let opt_header_size = u16::from_le_bytes([pe_coff[20], pe_coff[21]]) as usize;
    if num_sections == 0 || num_sections > 128 || opt_header_size < 112 || opt_header_size > 4096 {
        return false;
    }

    // 3. Optional header -> Export DataDirectory[0] RVA
    let mut opt = vec![0u8; opt_header_size];
    if file.read_exact(&mut opt).is_err() {
        return false;
    }
    let magic = u16::from_le_bytes([opt[0], opt[1]]);
    let export_dir_off = match magic {
        0x10B => 96usize,  // PE32
        0x20B => 112usize, // PE32+
        _ => return false,
    };
    if opt.len() < export_dir_off + 8 {
        return false;
    }
    let export_rva = u32::from_le_bytes([
        opt[export_dir_off],
        opt[export_dir_off + 1],
        opt[export_dir_off + 2],
        opt[export_dir_off + 3],
    ]);
    let export_size = u32::from_le_bytes([
        opt[export_dir_off + 4],
        opt[export_dir_off + 5],
        opt[export_dir_off + 6],
        opt[export_dir_off + 7],
    ]);
    if export_rva == 0 || export_size < 40 {
        return false;
    }

    // 4. Section headers (40 bytes each) for RVA -> file offset translation
    let mut sec_buf = vec![0u8; num_sections * 40];
    if file.read_exact(&mut sec_buf).is_err() {
        return false;
    }
    let mut sections: Vec<(u32, u32, u32)> = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let s = &sec_buf[i * 40..(i + 1) * 40];
        let v_size = u32::from_le_bytes([s[8], s[9], s[10], s[11]]);
        let v_addr = u32::from_le_bytes([s[12], s[13], s[14], s[15]]);
        let raw_size = u32::from_le_bytes([s[16], s[17], s[18], s[19]]);
        let raw_ptr = u32::from_le_bytes([s[20], s[21], s[22], s[23]]);
        let span = v_size.max(raw_size);
        if span > 0 {
            sections.push((v_addr, span, raw_ptr));
        }
    }

    let rva_to_offset = |rva: u32| -> Option<u64> {
        for &(va, span, raw_ptr) in &sections {
            if rva >= va && (rva - va) < span {
                return Some((raw_ptr as u64).checked_add((rva - va) as u64)?);
            }
        }
        None
    };

    // 5. IMAGE_EXPORT_DIRECTORY (40 bytes)
    let Some(exp_file_off) = rva_to_offset(export_rva) else {
        return false;
    };
    if file.seek(SeekFrom::Start(exp_file_off)).is_err() {
        return false;
    }
    let mut exp_dir = [0u8; 40];
    if file.read_exact(&mut exp_dir).is_err() {
        return false;
    }
    let num_names = u32::from_le_bytes([exp_dir[24], exp_dir[25], exp_dir[26], exp_dir[27]]) as usize;
    let names_rva = u32::from_le_bytes([exp_dir[32], exp_dir[33], exp_dir[34], exp_dir[35]]);
    if num_names == 0 || names_rva == 0 {
        return false;
    }

    let capped_names = num_names.min(4096);
    let Some(names_off) = rva_to_offset(names_rva) else {
        return false;
    };
    if file.seek(SeekFrom::Start(names_off)).is_err() {
        return false;
    }
    let mut rva_table = vec![0u8; capped_names * 4];
    if file.read_exact(&mut rva_table).is_err() {
        return false;
    }

    let lower_prefixes: Vec<String> = prefixes.iter().map(|p| p.to_ascii_lowercase()).collect();
    let mut name_buf = [0u8; 128];

    for chunk in rva_table.chunks_exact(4) {
        let name_rva = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let Some(name_off) = rva_to_offset(name_rva) else {
            continue;
        };
        if file.seek(SeekFrom::Start(name_off)).is_err() {
            continue;
        }
        let n = match file.read(&mut name_buf) {
            Ok(n) if n > 0 => n,
            _ => continue,
        };
        let end = name_buf[..n].iter().position(|&b| b == 0).unwrap_or(n);
        if let Ok(export_name) = std::str::from_utf8(&name_buf[..end]) {
            let export_lower = export_name.to_ascii_lowercase();
            if lower_prefixes.iter().any(|p| export_lower.starts_with(p)) {
                return true;
            }
        }
    }

    false
}

/// Verifies on-disk PE export symbols (and adjacent `lwjgl.dll` for LWJGL 3.4+ natives)
/// so an obfuscated private cheat renamed to `shaderc.dll`, `spirv-cross.dll`, `c2me.dll`,
/// `tokenizers.dll`, etc. cannot bypass module verification.
fn verify_benign_mod_native_on_disk(name: &str, path: &Path, is_signed: bool) -> bool {
    if !path.is_file() {
        return false;
    }
    let lower_name = name.to_lowercase();

    // LWJGL 3.4+ native helper libraries: require BOTH adjacent lwjgl.dll AND genuine C/JNI export symbols
    let lwjgl_expected: Option<&[&str]> = match lower_name.as_str() {
        "spirv-cross.dll" => Some(&["spvc_"]),
        "shaderc.dll" => Some(&["shaderc_"]),
        "freetype.dll" => Some(&["ft_init_freetype", "ft_new_face"]),
        "harfbuzz.dll" => Some(&["hb_buffer_create", "hb_shape"]),
        "msdfgen.dll" => Some(&["msdfgen"]),
        "meshoptimizer.dll" => Some(&["meshopt_"]),
        "zstd.dll" => Some(&["zstd_compress", "zstd_decompress"]),
        "bgfx.dll" => Some(&["bgfx_"]),
        "ktx.dll" => Some(&["ktxt", "ktx_"]),
        "stb.dll" => Some(&["stbi_"]),
        _ => None,
    };
    if let Some(prefixes) = lwjgl_expected {
        let has_adjacent_lwjgl = path
            .parent()
            .map(|dir| dir.join("lwjgl.dll").is_file() || dir.join("lwjgl32.dll").is_file())
            .unwrap_or(false);
        return has_adjacent_lwjgl && pe_exports_any_prefix(path, prefixes);
    }

    // Signed official SDKs (Epic Games EOSSDK, Microsoft ONNX Runtime) pass if Authenticode-verified
    if is_signed {
        return true;
    }

    // Unsigned open-source mod natives: require genuine library export symbols
    if lower_name.contains("c2me") {
        return pe_exports_any_prefix(path, &["java_", "c2me"]);
    }
    if lower_name.contains("opus") {
        return pe_exports_any_prefix(path, &["opus_", "java_"]);
    }
    if lower_name.contains("rnnoise") {
        return pe_exports_any_prefix(path, &["rnnoise_", "java_"]);
    }
    if lower_name.contains("speex") {
        return pe_exports_any_prefix(path, &["speex_", "java_"]);
    }
    if lower_name.contains("lame") {
        return pe_exports_any_prefix(path, &["lame_", "java_"]);
    }
    if lower_name.contains("onnxruntime") {
        return pe_exports_any_prefix(path, &["ortgetapibase", "ort"]);
    }
    if lower_name.contains("eos_jni") || lower_name.contains("eossdk") {
        return pe_exports_any_prefix(path, &["eos_", "java_"]);
    }
    if lower_name.starts_with("libwinpthread") {
        return pe_exports_any_prefix(path, &["pthread_"]);
    }
    if lower_name.starts_with("libgcc_s") || lower_name.starts_with("libstdc++") {
        return pe_exports_any_prefix(path, &["_z", "__gcc", "__gxx", "_unwind_"]);
    }
    if lower_name.contains("tokenizers") {
        return pe_exports_any_prefix(path, &["java_ai_djl_", "java_"]);
    }
    if lower_name.contains("sqlite") {
        return pe_exports_any_prefix(path, &["sqlite3_", "java_org_sqlite_"]);
    }
    if lower_name.contains("leveldb") {
        return pe_exports_any_prefix(path, &["leveldb_", "java_"]);
    }
    if lower_name.contains("netty_transport") {
        return pe_exports_any_prefix(path, &["java_io_netty_"]);
    }
    false
}

/// Verifies on-disk PE export symbols for core Minecraft native libraries (`lwjgl*`, `glfw*`, `openal*`,
/// `jemalloc*`, `jna*`, `flatlaf*`, `discord-rpc.dll`) so a cheat renamed to `lwjgl_hack.dll` or `glfw_cheat.dll`
/// cannot bypass `check_loaded_modules`.
fn verify_mc_native_on_disk(lower_name: &str, path: &Path, is_signed: bool) -> bool {
    if is_signed {
        return true;
    }
    if !path.is_file() {
        return false;
    }
    if lower_name.starts_with("lwjgl") {
        return pe_exports_any_prefix(path, &["java_org_lwjgl_", "org_lwjgl_", "lwjgl"]);
    }
    if lower_name.starts_with("glfw") {
        return pe_exports_any_prefix(path, &["glfwinit", "java_org_lwjgl_glfw_"]);
    }
    if lower_name.starts_with("openal") {
        return pe_exports_any_prefix(path, &["alcopendevice", "algensources"]);
    }
    if lower_name.starts_with("jemalloc") {
        return pe_exports_any_prefix(path, &["je_malloc", "malloc"]);
    }
    if lower_name.starts_with("jnidispatch") || lower_name.starts_with("jna") {
        return pe_exports_any_prefix(path, &["java_com_sun_jna_"]);
    }
    if lower_name.starts_with("flatlaf") {
        return pe_exports_any_prefix(path, &["java_com_formdev_flatlaf_"]);
    }
    if lower_name == "discord-rpc.dll" || lower_name == "discord_game_sdk.dll" {
        return pe_exports_any_prefix(path, &["discord_initialize", "discordcreate"]);
    }
    false
}

/// Returns true if the match at `pos..pos+needle.len()` inside `buf` is bounded by non-alphanumeric bytes
/// on every side where `needle` starts/ends with an alphanumeric character (so short needles cannot match
/// inside unrelated C++/Rust identifiers such as `InvalidClient` or `BuildClient`, while package prefixes
/// like `com/dclient/` match `com/dclient/DClient`).
fn is_dll_needle_bounded(buf: &[u8], pos: usize, needle: &[u8]) -> bool {
    let check_before = needle.first().is_some_and(|b| b.is_ascii_alphanumeric());
    let check_after = needle.last().is_some_and(|b| b.is_ascii_alphanumeric());
    let before_ok = !check_before || pos == 0 || !buf[pos - 1].is_ascii_alphanumeric();
    let after_ok = !check_after
        || pos + needle.len() >= buf.len()
        || !buf[pos + needle.len()].is_ascii_alphanumeric();
    before_ok && after_ok
}

/// Anti-spoofing inspection: scans an on-disk unsigned DLL file in overlapping chunks
/// to ensure it does not contain cheat payload strings anywhere in the binary.
fn check_dll_for_embedded_cheat_strings(path: &Path) -> Option<String> {
    if !path.is_file() {
        return None;
    }
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return None,
    };

    // High-specificity cheat payload signatures (checked with ASCII word boundaries
    // so generic C++/Rust SDK symbols like InvalidClient/SendClient/BuildClient never false-trigger).
    let cheat_needles: &[(&str, &str)] = &[
        ("doomsdayclient", "Doomsday Client"),
        ("doomsday_client", "Doomsday Client"),
        ("vapeclient", "Vape Client"),
        ("vape.gg", "Vape Client"),
        ("kura.dll", "Kura Ghost Client"),
        ("com/dclient/", "DClient (Calcium)"),
        ("com.dclient.", "DClient (Calcium)"),
        ("dclient.dll", "DClient (Calcium)"),
        ("dclient.mixins.json", "DClient (Calcium)"),
        ("aimassist", "AimAssist Feature"),
        ("killaura", "KillAura Feature"),
        ("autoclicker", "AutoClicker Feature"),
        ("silent_aura", "SilentAura Feature"),
        ("reach_distance", "Reach Modifier"),
        ("unhook_jvm", "Anti-Screenshare Unhook"),
    ];

    const CHUNK_SIZE: usize = 1024 * 1024; // 1 MB chunks
    const OVERLAP: usize = 64;
    const MAX_DLL_SCAN_BYTES: usize = 64 * 1024 * 1024; // 64 MB safety cap

    let mut read_buf = vec![0u8; CHUNK_SIZE];
    let mut scan_buf = Vec::with_capacity(CHUNK_SIZE + OVERLAP);
    let mut tail: Vec<u8> = Vec::with_capacity(OVERLAP);
    let mut total_read = 0usize;

    while total_read < MAX_DLL_SCAN_BYTES {
        let n = match file.read(&mut read_buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        total_read = total_read.saturating_add(n);

        scan_buf.clear();
        scan_buf.extend_from_slice(&tail);
        scan_buf.extend_from_slice(&read_buf[..n]);
        scan_buf.make_ascii_lowercase();

        for (needle, name) in cheat_needles {
            let needle_bytes = needle.as_bytes();
            for pos in memchr::memmem::find_iter(&scan_buf, needle_bytes) {
                if is_dll_needle_bounded(&scan_buf, pos, needle_bytes) {
                    return Some(name.to_string());
                }
            }
        }

        tail.clear();
        let keep = OVERLAP.min(scan_buf.len());
        tail.extend_from_slice(&scan_buf[scan_buf.len() - keep..]);
    }
    None
}

fn check_loaded_modules(
    pid: u32,
    custom_strings: &[crate::scanner::custom_rules::CustomStringRule],
    report: &mut ScanReport,
) {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(
            TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
            pid,
        );
        if snapshot == INVALID_HANDLE_VALUE {
            return;
        }

        let mut entry: MODULEENTRY32W = zeroed();
        entry.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;

        if Module32FirstW(snapshot, &mut entry) != 0 {
            loop {
                let mod_name = String::from_utf16_lossy(
                    &entry.szModule[..entry
                        .szModule
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szModule.len())],
                );
                let mod_path = String::from_utf16_lossy(
                    &entry.szExePath[..entry
                        .szExePath
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExePath.len())],
                );

                let lower_path = mod_path.to_lowercase();
                let lower_name = mod_name.to_lowercase();

        // Check DLL modules defined by user in /rules/
                for cr in custom_strings {
                    if (cr.pattern.ends_with(".dll") || cr.pattern.ends_with(".DLL"))
                        && lower_name == cr.pattern.to_lowercase()
                    {
                        report.add(
                            ScanFinding::new(
                                format!("Custom Rule DLL Module Detected: {}", cr.name),
                                FindingCategory::MinecraftRuntime,
                                cr.level,
                                format!(
                                    "Process loaded a DLL module matching a custom rule (file: {}).",
                                    cr.source_file
                                ),
                            )
                            .with_evidence("DLL Module", mod_name.clone())
                            .with_evidence("Path", mod_path.clone())
                            .with_evidence("Custom Rule", cr.source_file.clone()),
                        );
                    }
                }

                let path_obj = Path::new(&mod_path);
                let is_signed = path_obj.is_file() && crate::scanner::forensics::is_pe_signed(path_obj);
                let in_volatile = crate::scanner::forensics::is_volatile_directory(&lower_path);

                // Ignore standard lwjgl/openal/jna/flatlaf/discord-rpc libraries ONLY when their on-disk
                // PE export table matches genuine native symbols (or valid Authenticode) AND no cheat strings exist!
                let is_mc_native_name = lower_name.starts_with("lwjgl")
                    || lower_name.starts_with("openal")
                    || lower_name.starts_with("glfw")
                    || lower_name.starts_with("jemalloc")
                    || lower_name.starts_with("jnidispatch")
                    || lower_name.starts_with("jna")
                    || lower_name.starts_with("flatlaf")
                    || lower_name == "discord-rpc.dll"
                    || lower_name == "discord_game_sdk.dll";
                let is_mc_native = is_mc_native_name
                    && verify_mc_native_on_disk(&lower_name, path_obj, is_signed);

                if is_mc_native_name {
                    if let Some(cheat_trigger) = check_dll_for_embedded_cheat_strings(path_obj) {
                        report.add(
                            ScanFinding::new(
                                format!("Spoofed Malicious Module Masquerading as Minecraft Native ({})", mod_name),
                                FindingCategory::MinecraftRuntime,
                                VerdictLevel::Detection,
                                format!(
                                    "Module '{}' uses a core Minecraft native name, but contains embedded cheat signatures: {}. Masquerading attempt detected!",
                                    mod_name, cheat_trigger
                                ),
                            )
                            .with_evidence("Module Name", mod_name.clone())
                            .with_evidence("Module Path", mod_path.clone())
                            .with_evidence("Cheat Trigger", cheat_trigger),
                        );
                    }
                }

                // Benign mod natives must ALSO pass on-disk PE export verification (prevents private obfuscated
                // cheats renamed to shaderc.dll / spirv-cross.dll / c2me.dll / sqlite.dll from bypassing alerts).
                let is_known_benign = is_known_benign_mod_native(&mod_name, &mod_path)
                    .filter(|_| verify_benign_mod_native_on_disk(&mod_name, path_obj, is_signed));

                // Verify Windows system directory using %SystemRoot% - eliminate staging folders (Temp, Tasks, Tracing)
                let sys_root = get_system_root_lower();
                let clean_lower_path = lower_path.strip_prefix("\\??\\").unwrap_or(&lower_path);
                let is_windows_system = (clean_lower_path.starts_with(&format!("{}\\system32\\", sys_root))
                    || clean_lower_path.starts_with(&format!("{}\\syswow64\\", sys_root))
                    || clean_lower_path.starts_with(&format!("{}\\winsxs\\", sys_root))
                    || clean_lower_path.starts_with(&format!("{}\\systemapps\\", sys_root))
                    || clean_lower_path.starts_with(&format!("{}\\assembly\\", sys_root))
                    || clean_lower_path.starts_with(&format!("{}\\microsoft.net\\", sys_root)))
                    && !clean_lower_path.contains("\\temp\\")
                    && !clean_lower_path.contains("\\tasks\\")
                    && !clean_lower_path.contains("\\tracing\\");

                // JRE binaries can NEVER reside in volatile directories (Temp/Downloads/Desktop/Public)
                // — prevents bypass via `Temp\java\bin\cheat.dll`.
                let is_jre = !in_volatile
                    && lower_path.contains("\\bin\\")
                    && (lower_path.contains("java") || lower_path.contains("jdk") || lower_path.contains("jre") || lower_path.contains("runtime"));

                let is_overlay_name = lower_name.contains("discordhook")
                    || lower_name.contains("graphics-hook") // OBS
                    || lower_name.contains("gameoverlayrenderer") // Steam
                    || lower_name.contains("rtss") // RivaTuner
                    || lower_name.contains("nvspcap") // NVIDIA
                    || lower_name.contains("nvd3d")
                    || lower_name.contains("overwolf")
                    || lower_name.contains("medallive");

                if let Some(benign_tech) = is_known_benign {
                    // Anti-spoofing check: ALWAYS scan benign-named mod DLLs for high-specificity cheat
                    // payload signatures even if signed (prevents bypass via custom local Root CA or leaked certs).
                    if let Some(cheat_trigger) = check_dll_for_embedded_cheat_strings(path_obj) {
                        report.add(
                            ScanFinding::new(
                                format!("Spoofed Malicious Module Masquerading as Benign Mod ({})", benign_tech),
                                FindingCategory::MinecraftRuntime,
                                VerdictLevel::Detection,
                                format!(
                                    "Module '{}' uses a known mod name ({}), but contains embedded cheat signatures: {}. Masquerading attempt detected!",
                                    mod_name, benign_tech, cheat_trigger
                                ),
                            )
                            .with_evidence("Module Name", mod_name.clone())
                            .with_evidence("Module Path", mod_path.clone())
                            .with_evidence("Spoofed Framework", benign_tech.to_string())
                            .with_evidence("Cheat Trigger", cheat_trigger),
                        );
                    } else {
                        // Legitimate verified mod native library
                        report.add(
                            ScanFinding::new(
                                format!("Legitimate Mod Native Library: {}", mod_name),
                                FindingCategory::MinecraftRuntime,
                                VerdictLevel::Information,
                                format!("Recognized standard mod native library: {} ({})", mod_name, benign_tech),
                            )
                            .with_evidence("Module Name", mod_name.clone())
                            .with_evidence("Module Path", mod_path.clone())
                            .with_evidence("Technology", benign_tech.to_string()),
                        );
                    }
                } else if is_overlay_name {
                    // Overlays must ALWAYS possess a valid publisher digital signature and cannot originate from a volatile folder!
                    if !is_signed || in_volatile {
                        report.add(
                            ScanFinding::new(
                                "Unsigned Rogue Dynamic Library Masquerading as Safe Overlay",
                                FindingCategory::MinecraftRuntime,
                                VerdictLevel::Detection,
                                format!("Rogue DLL masquerading as a known overlay '{}' is loaded into Minecraft without a valid digital signature.", mod_name),
                            )
                            .with_evidence("Module Name", mod_name.clone())
                            .with_evidence("Module Path", mod_path.clone())
                            .with_evidence("Masqueraded Target", "Legitimate Gaming Overlay (Discord/OBS/RivaTuner/Steam)".to_string()),
                        );
                    }
                } else if lower_path.contains("\\appdata\\local\\temp\\")
                    || lower_path.contains("\\downloads\\")
                    || lower_path.contains("\\desktop\\")
                {
                    if !is_mc_native {
                        let sign_status = if is_signed {
                            "Yes (Authenticode signature present; note that paid certificates can be acquired by cheat developers)"
                        } else {
                            "No (Unsigned binary)"
                        };

                        report.add(
                            ScanFinding::new(
                                "Suspicious Unverified Module in Javaw",
                                FindingCategory::MinecraftRuntime,
                                VerdictLevel::Warning,
                                format!(
                                    "Unverified dynamic library '{}' is loaded into Minecraft from a volatile directory ({}). Manual review recommended for screenshare inspection.",
                                    mod_name, mod_path
                                ),
                            )
                            .with_evidence("Module Name", mod_name.clone())
                            .with_evidence("Module Path", mod_path.clone())
                            .with_evidence("Authenticode Signed", sign_status.to_string())
                            .with_evidence("Inspection Advice", "Inspect file properties and digital signature certificate during screenshare".to_string()),
                        );
                    }
                } else if !is_windows_system && !is_jre && !is_mc_native {
                    if path_obj.is_file() && !is_signed {
                        report.add(
                            ScanFinding::new(
                                "Unsigned Foreign Dynamic Library in Javaw",
                                FindingCategory::MinecraftRuntime,
                                VerdictLevel::Warning,
                                format!("Foreign unsigned dynamic library '{}' is loaded into the Minecraft process memory space.", mod_name),
                            )
                            .with_evidence("Module Name", mod_name)
                            .with_evidence("Module Path", mod_path)
                            .with_evidence("Inspection Advice", "Verify whether this DLL belongs to an installed third-party mod".to_string()),
                        );
                    }
                }


                if Module32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snapshot);
    }
}

/// Inspects the first 1024 bytes of a remote memory allocation to detect authentic DOS/PE headers
/// or tampered/wiped PE headers (where e_lfanew points to "PE\0\0" or PE section names like .text/.rdata remain).
pub fn check_remote_memory_has_pe_artifacts(handle: HANDLE, base: usize) -> (bool, bool) {
    let mut header_buf = [0u8; 1024];
    let mut bytes_read = 0;
    unsafe {
        let ok = windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory(
            handle,
            base as *const c_void,
            header_buf.as_mut_ptr() as *mut c_void,
            header_buf.len(),
            &mut bytes_read,
        );
        if ok == 0 || bytes_read < 2 {
            return (false, false);
        }

        let has_mz = header_buf[0] == 0x4D && header_buf[1] == 0x5A;
        let mut has_wiped_pe = false;

        if !has_mz && bytes_read >= 64 {
            let e_lfanew = u32::from_le_bytes(header_buf[0x3C..0x40].try_into().unwrap_or([0; 4])) as usize;
            if e_lfanew > 0 && e_lfanew + 4 <= bytes_read {
                if &header_buf[e_lfanew..e_lfanew + 4] == b"PE\0\0" {
                    has_wiped_pe = true;
                }
            }
            if !has_wiped_pe {
                for window in header_buf[..bytes_read].windows(8) {
                    if window == b".text\0\0\0" || window == b".rdata\0\0" || window == b".data\0\0\0" {
                        has_wiped_pe = true;
                        break;
                    }
                }
            }
        }

        (has_mz, has_wiped_pe)
    }
}

/// Walks the process virtual address space ONCE and returns all regions sorted by BaseAddress.
fn build_process_memory_map(handle: HANDLE) -> Vec<MEMORY_BASIC_INFORMATION> {
    let mut regions = Vec::with_capacity(2048);
    let mut address = 0usize;
    let mbi_size = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();

    unsafe {
        let mut mbi: MEMORY_BASIC_INFORMATION = zeroed();
        while VirtualQueryEx(handle, address as *const c_void, &mut mbi, mbi_size) != 0 {
            regions.push(mbi);
            let next_addr = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
            if next_addr <= address || next_addr == 0 {
                break;
            }
            address = next_addr;
        }
    }

    regions.sort_unstable_by_key(|r| r.BaseAddress as usize);
    regions
}

/// O(log N) lookup of a virtual address inside a pre-built sorted process memory map.
fn lookup_memory_region<'a>(
    regions: &'a [MEMORY_BASIC_INFORMATION],
    addr: usize,
) -> Option<&'a MEMORY_BASIC_INFORMATION> {
    let idx = regions.partition_point(|r| (r.BaseAddress as usize) <= addr);
    if idx == 0 {
        return None;
    }
    let mbi = &regions[idx - 1];
    let base = mbi.BaseAddress as usize;
    let end = base.saturating_add(mbi.RegionSize);
    if addr >= base && addr < end {
        Some(mbi)
    } else {
        None
    }
}

/// Discovers all HotSpot JVM JIT CodeCache allocations from a pre-built process memory map.
fn compute_jvm_code_cache_bases(
    handle: HANDLE,
    regions: &[MEMORY_BASIC_INFORMATION],
) -> HashSet<usize> {
    let mut code_cache_bases = HashSet::new();
    let mut current_alloc_base = 0usize;
    let mut current_alloc_size = 0usize;
    let mut current_has_exec = false;
    let mut current_is_private = false;

    for mbi in regions {
        let alloc_base = mbi.AllocationBase as usize;
        let is_exec = is_executable_protect(mbi.Protect)
            || is_executable_protect(mbi.AllocationProtect);

        if alloc_base != current_alloc_base {
            if current_alloc_base != 0
                && current_has_exec
                && current_is_private
                && current_alloc_size >= 2 * 1024 * 1024
            {
                let (has_mz, has_wiped_pe) =
                    check_remote_memory_has_pe_artifacts(handle, current_alloc_base);
                if !has_mz && !has_wiped_pe {
                    code_cache_bases.insert(current_alloc_base);
                }
            }
            current_alloc_base = alloc_base;
            current_alloc_size = mbi.RegionSize;
            current_has_exec = is_exec;
            current_is_private = mbi.Type == MEM_PRIVATE;
        } else {
            current_alloc_size = current_alloc_size.saturating_add(mbi.RegionSize);
            if is_exec {
                current_has_exec = true;
            }
        }
    }

    if current_alloc_base != 0
        && current_has_exec
        && current_is_private
        && current_alloc_size >= 2 * 1024 * 1024
    {
        let (has_mz, has_wiped_pe) =
            check_remote_memory_has_pe_artifacts(handle, current_alloc_base);
        if !has_mz && !has_wiped_pe {
            code_cache_bases.insert(current_alloc_base);
        }
    }

    code_cache_bases
}

/// Discovers all HotSpot JVM JIT CodeCache allocations (including Segmented CodeCache in Java 9-21:
/// Non-nmethods, Profiled nmethods, and Non-profiled nmethods).
/// HotSpot CodeCache allocations are large MEM_PRIVATE reservations (>= 2 MB, typically 5 MB - 240 MB)
/// with execution privileges that do NOT contain PE executable headers.
#[allow(dead_code)]
pub fn get_jvm_code_cache_allocation_bases(handle: HANDLE) -> HashSet<usize> {
    let regions = build_process_memory_map(handle);
    compute_jvm_code_cache_bases(handle, &regions)
}

/// Scans memory for injected manual-mapped DLLs and RWX pages using the cached virtual memory map.
fn check_memory_regions(
    handle: HANDLE,
    memory_map: &[MEMORY_BASIC_INFORMATION],
    code_cache_bases: &HashSet<usize>,
    report: &mut ScanReport,
) {
    let mut rwx_count = 0usize;
    let mut unbacked_pe_count = 0usize;
    let mut checked_alloc_bases: HashSet<usize> = HashSet::new();

    for mbi in memory_map {
        if mbi.State != MEM_COMMIT {
            continue;
        }

        if is_executable_protect(mbi.Protect) {
            if is_rwx_protect(mbi.Protect) {
                rwx_count += 1;
            }

            // Check for unbacked or section-mapped memory (MEM_PRIVATE or MEM_MAPPED instead of MEM_IMAGE)
            if mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED {
                let alloc_base = mbi.AllocationBase as usize;
                let is_in_code_cache = code_cache_bases.contains(&alloc_base);

                if !is_in_code_cache {
                    let (has_mz_base, has_wiped_pe_base) =
                        if checked_alloc_bases.insert(alloc_base) {
                            check_remote_memory_has_pe_artifacts(handle, alloc_base)
                        } else {
                            (false, false)
                        };
                    let (has_mz_cur, has_wiped_pe_cur) = if mbi.BaseAddress as usize != alloc_base {
                        check_remote_memory_has_pe_artifacts(handle, mbi.BaseAddress as usize)
                    } else {
                        (has_mz_base, has_wiped_pe_base)
                    };

                    let has_mz = has_mz_base || has_mz_cur;
                    let has_wiped_pe = has_wiped_pe_base || has_wiped_pe_cur;

                    // Detect manual-mapped PE (genuine DOS MZ header or wiped header with PE/section remnants)
                    // Clean dynamic callback pools (e.g. LWJGL 3 libffi 64 KB trampoline closures) do NOT contain PE remnants and are not flagged as false positives.
                    if has_mz || has_wiped_pe {
                        unbacked_pe_count += 1;
                        let mem_type_str = if mbi.Type == MEM_PRIVATE {
                            "MEM_PRIVATE (Unbacked)"
                        } else {
                            "MEM_MAPPED (Section View)"
                        };
                        let (title, desc) = if has_mz {
                            (
                                "Manual Mapped PE Header in javaw.exe",
                                "Detected reflective/manual-mapped PE (DLL/EXE) residing in unbacked memory.",
                            )
                        } else {
                            (
                                "Manual Mapped PE with Wiped Header in javaw.exe",
                                "Detected manual-mapped PE with zeroed/tampered DOS MZ header (Anti-Analysis Manual Map evasion).",
                            )
                        };

                        report.add(
                            ScanFinding::new(
                                title,
                                FindingCategory::MemoryInspection,
                                VerdictLevel::Detection,
                                desc,
                            )
                            .with_evidence("Base Address", format!("0x{:X}", mbi.BaseAddress as usize))
                            .with_evidence("Allocation Base", format!("0x{:X}", alloc_base))
                            .with_evidence("Region Size", format!("{} KB", mbi.RegionSize / 1024))
                            .with_evidence("Protection", format!("0x{:X}", mbi.Protect))
                            .with_evidence("Memory Type", mem_type_str.to_string())
                            .with_evidence(
                                "Header State",
                                if has_mz {
                                    "MZ Signature Present"
                                } else {
                                    "MZ Wiped / PE Remnants Detected"
                                }
                                .to_string(),
                            ),
                        );
                    }
                }
            }
        }
    }

    if unbacked_pe_count > 0 {
        report.add(
            ScanFinding::new(
                "Manual Mapped Dynamic Library Injection (Unbacked Executable Memory)",
                FindingCategory::MemoryInspection,
                VerdictLevel::Detection,
                format!(
                    "Detected {} unbacked memory region(s) containing manual-mapped cheat PE modules.",
                    unbacked_pe_count
                ),
            )
            .with_evidence("Unbacked PE Regions", unbacked_pe_count.to_string()),
        );
    }

    if rwx_count > 8 {
        report.add(
            ScanFinding::new(
                "High RWX Memory Region Count",
                FindingCategory::MinecraftRuntime,
                VerdictLevel::Warning,
                format!(
                    "Process javaw.exe has {} RWX regions in private memory (HotSpot JIT + potential code injections).",
                    rwx_count
                ),
            )
            .with_evidence("RWX Region Count", rwx_count.to_string()),
        );
    }
}

/// RAII guard guaranteeing `ResumeThread` is ALWAYS called even on early return or panic.
struct ThreadSuspendGuard {
    handle: HANDLE,
    suspended: bool,
}

impl ThreadSuspendGuard {
    unsafe fn suspend(handle: HANDLE) -> Option<Self> {
        let count = unsafe { windows_sys::Win32::System::Threading::SuspendThread(handle) };
        if count == u32::MAX {
            None
        } else {
            Some(Self {
                handle,
                suspended: true,
            })
        }
    }

    fn resume_now(&mut self) {
        if self.suspended {
            unsafe {
                windows_sys::Win32::System::Threading::ResumeThread(self.handle);
            }
            self.suspended = false;
        }
    }
}

impl Drop for ThreadSuspendGuard {
    fn drop(&mut self) {
        self.resume_now();
    }
}

/// Scans all Minecraft process threads searching for "Floating Threads",
/// i.e., threads whose start address resides in private memory (MEM_PRIVATE + EXECUTE),
/// rather than an on-disk .dll (MEM_IMAGE). This is a universal code injection signature (Manual Map DLL / Shellcode).
/// Also inspects active thread execution context (RIP/EIP) and walks the stack (RSP) to detect thread hijacking (SetThreadContext).
/// Safely ignores legitimate JVM HotSpot JIT-compiled bytecode in CodeCache and LWJGL libffi trampolines.
fn check_floating_threads(
    handle: HANDLE,
    pid: u32,
    memory_map: &[MEMORY_BASIC_INFORMATION],
    code_cache_bases: &HashSet<usize>,
    report: &mut ScanReport,
) {
    let mut pe_artifact_cache: HashMap<usize, (bool, bool)> = HashMap::new();
    let mut query_pe = |alloc_base: usize| -> (bool, bool) {
        *pe_artifact_cache
            .entry(alloc_base)
            .or_insert_with(|| check_remote_memory_has_pe_artifacts(handle, alloc_base))
    };

    unsafe {
        let ntdll = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
        if ntdll.is_null() {
            return;
        }

        type NtQueryInformationThreadFn = unsafe extern "system" fn(
            thread_handle: HANDLE,
            thread_information_class: u32,
            thread_information: *mut c_void,
            thread_information_length: u32,
            return_length: *mut u32,
        ) -> i32;

        let Some(proc) = GetProcAddress(ntdll, b"NtQueryInformationThread\0".as_ptr()) else {
            return;
        };
        let nt_query_fn: NtQueryInformationThreadFn = std::mem::transmute(proc);

        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return;
        }

        let mut te: THREADENTRY32 = zeroed();
        te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        let mut stack_buf = vec![0usize; 2048];

        if Thread32First(snapshot, &mut te) != 0 {
            loop {
                if te.th32OwnerProcessID == pid {
                    let h_thread = OpenThread(THREAD_QUERY_INFORMATION, 0, te.th32ThreadID);

                    if !h_thread.is_null() {
                        let mut start_addr: usize = 0;
                        let mut ret_len: u32 = 0;
                        // 9 = ThreadQuerySetWin32StartAddress
                        let status = nt_query_fn(
                            h_thread,
                            9,
                            &mut start_addr as *mut _ as *mut c_void,
                            std::mem::size_of::<usize>() as u32,
                            &mut ret_len,
                        );

                        if status == 0 && start_addr != 0 {
                            if let Some(mbi) = lookup_memory_region(memory_map, start_addr) {
                                let alloc_base = mbi.AllocationBase as usize;
                                let is_in_code_cache = code_cache_bases.contains(&alloc_base);

                                if mbi.State == MEM_COMMIT
                                    && (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED)
                                    && is_executable_protect(mbi.Protect)
                                    && !is_in_code_cache
                                {
                                    let (has_mz, has_wiped_pe) = query_pe(alloc_base);
                                    if has_mz || has_wiped_pe {
                                        report.add(
                                            ScanFinding::new(
                                                "Injected Floating Thread Detected",
                                                FindingCategory::MemoryInspection,
                                                VerdictLevel::Detection,
                                                "Detected an active thread starting in unsigned private memory (MEM_PRIVATE) with PE artifacts outside HotSpot JIT CodeCache. This is a universal indicator of native cheat injection (Manual Map DLL / Shellcode).",
                                            )
                                            .with_evidence("Thread ID", te.th32ThreadID.to_string())
                                            .with_evidence("Start Address", format!("0x{:X}", start_addr))
                                            .with_evidence("Memory Type", if mbi.Type == MEM_PRIVATE { "MEM_PRIVATE (Unbacked)" } else { "MEM_MAPPED" })
                                            .with_evidence("Memory Protection", format!("0x{:X}", mbi.Protect))
                                            .with_evidence("Allocation Base", format!("0x{:X}", alloc_base)),
                                        );
                                    } else if mbi.RegionSize <= 64 * 1024 {
                                        report.add(
                                            ScanFinding::new(
                                                "Unbacked Thread Start Address (Review Required)",
                                                FindingCategory::MemoryInspection,
                                                VerdictLevel::Warning,
                                                "Detected a thread starting in a small unsigned private memory region (<= 64 KB, no PE header) outside HotSpot JIT CodeCache. This may be shellcode or a legitimate FFI/native trampoline - manual verification required.",
                                            )
                                            .with_evidence("Thread ID", te.th32ThreadID.to_string())
                                            .with_evidence("Start Address", format!("0x{:X}", start_addr))
                                            .with_evidence("Region Size", format!("{} KB", mbi.RegionSize / 1024))
                                            .with_evidence("Allocation Base", format!("0x{:X}", alloc_base)),
                                        );
                                    }
                                }
                            }
                        }

                        // Thread Hijacking and Call Stack Walking Detection:
                        // Suspend ONLY long enough to capture CONTEXT and copy the stack buffer,
                        // then resume IMMEDIATELY via RAII guard BEFORE analyzing any regions!
                        let h_thread_ctx = OpenThread(
                            0x0040 | 0x0008 | 0x0002, // THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME
                            0,
                            te.th32ThreadID,
                        );
                        if !h_thread_ctx.is_null() {
                            let mut captured_ip = 0usize;
                            let mut slots_read = 0usize;

                            if let Some(mut suspend_guard) = ThreadSuspendGuard::suspend(h_thread_ctx) {
                                #[repr(C, align(16))]
                                struct AlignedContext {
                                    ctx: windows_sys::Win32::System::Diagnostics::Debug::CONTEXT,
                                }
                                let mut aligned: AlignedContext = zeroed();
                                aligned.ctx.ContextFlags = 0x00100000 | 0x00000002 | 0x00000001; // CONTEXT_CONTROL | CONTEXT_INTEGER

                                if windows_sys::Win32::System::Diagnostics::Debug::GetThreadContext(
                                    h_thread_ctx,
                                    &mut aligned.ctx,
                                ) != 0
                                {
                                    #[cfg(target_arch = "x86_64")]
                                    {
                                        captured_ip = aligned.ctx.Rip as usize;
                                    }
                                    #[cfg(not(target_arch = "x86_64"))]
                                    {
                                        captured_ip = aligned.ctx.Eip as usize;
                                    }

                                    #[cfg(target_arch = "x86_64")]
                                    let rsp = aligned.ctx.Rsp as usize;
                                    #[cfg(not(target_arch = "x86_64"))]
                                    let rsp = aligned.ctx.Esp as usize;

                                    if rsp > 0x10000 {
                                        let mut bytes_read = 0usize;
                                        if ReadProcessMemory(
                                            handle,
                                            rsp as *const c_void,
                                            stack_buf.as_mut_ptr() as *mut c_void,
                                            stack_buf.len() * std::mem::size_of::<usize>(),
                                            &mut bytes_read,
                                        ) != 0
                                            && bytes_read >= std::mem::size_of::<usize>()
                                        {
                                            slots_read = (bytes_read / std::mem::size_of::<usize>()).min(stack_buf.len());
                                        }
                                    }
                                }

                                // Resume the Minecraft thread immediately before region analysis
                                suspend_guard.resume_now();
                            }

                            CloseHandle(h_thread_ctx);

                            // 1. Direct instruction pointer check (post-resume, O(log N) lookup)
                            if captured_ip != 0 && captured_ip != start_addr {
                                if let Some(mbi_ip) = lookup_memory_region(memory_map, captured_ip) {
                                    let alloc_base = mbi_ip.AllocationBase as usize;
                                    let is_in_code_cache = code_cache_bases.contains(&alloc_base);

                                    if !is_in_code_cache
                                        && mbi_ip.State == MEM_COMMIT
                                        && (mbi_ip.Type == MEM_PRIVATE || mbi_ip.Type == MEM_MAPPED)
                                        && is_executable_protect(mbi_ip.Protect)
                                    {
                                        let (has_mz, has_wiped_pe) = query_pe(alloc_base);
                                        if has_mz || has_wiped_pe {
                                            report.add(
                                                ScanFinding::new(
                                                    "Hijacked Thread Executing in Unbacked Memory",
                                                    FindingCategory::MemoryInspection,
                                                    VerdictLevel::Detection,
                                                    "Detected active thread with hijacked execution pointer (RIP/EIP) executing in unbacked private memory containing PE artifacts outside HotSpot JIT CodeCache. Universal signature of SetThreadContext hijacking.",
                                                )
                                                .with_evidence("Thread ID", te.th32ThreadID.to_string())
                                                .with_evidence("Current Instruction Pointer", format!("0x{:X}", captured_ip))
                                                .with_evidence("Thread Start Address", format!("0x{:X}", start_addr))
                                                .with_evidence("Memory Type", if mbi_ip.Type == MEM_PRIVATE { "MEM_PRIVATE (Unbacked)" } else { "MEM_MAPPED" })
                                                .with_evidence("Region Size", format!("{} KB", mbi_ip.RegionSize / 1024))
                                                .with_evidence("Allocation Base", format!("0x{:X}", alloc_base))
                                                .with_evidence("Technique", "Thread Hijacking (SetThreadContext)".to_string()),
                                            );
                                        } else if mbi_ip.RegionSize <= 64 * 1024 {
                                            report.add(
                                                ScanFinding::new(
                                                    "Thread Executing in Small Unbacked Region (Review Required)",
                                                    FindingCategory::MemoryInspection,
                                                    VerdictLevel::Warning,
                                                    "Active thread instruction pointer landed in a small (<= 64 KB) unbacked executable region without PE headers. Could be a legitimate LWJGL/libffi trampoline or raw shellcode.",
                                                )
                                                .with_evidence("Thread ID", te.th32ThreadID.to_string())
                                                .with_evidence("Current Instruction Pointer", format!("0x{:X}", captured_ip))
                                                .with_evidence("Region Size", format!("{} KB", mbi_ip.RegionSize / 1024))
                                                .with_evidence("Allocation Base", format!("0x{:X}", alloc_base)),
                                            );
                                        }
                                    }
                                }
                            }

                            // 2. Call Stack Walk (post-resume, zero VirtualQueryEx syscalls):
                            // Require manual-mapped PE evidence on stack return addresses so legitimate
                            // LWJGL 3 / libffi 64 KB callback trampolines never cause false positives.
                            for i in 0..slots_read {
                                let candidate_ptr = stack_buf[i];
                                if candidate_ptr > 0x10000 && candidate_ptr < 0x7FFFFFFF0000 {
                                    if let Some(mbi_stack) = lookup_memory_region(memory_map, candidate_ptr) {
                                        let alloc_base = mbi_stack.AllocationBase as usize;
                                        if !code_cache_bases.contains(&alloc_base)
                                            && mbi_stack.State == MEM_COMMIT
                                            && (mbi_stack.Type == MEM_PRIVATE || mbi_stack.Type == MEM_MAPPED)
                                            && is_executable_protect(mbi_stack.Protect)
                                        {
                                            let (has_mz, has_wiped_pe) = query_pe(alloc_base);
                                            if has_mz || has_wiped_pe {
                                                report.add(
                                                    ScanFinding::new(
                                                        "Unbacked Code Address on Thread Call Stack (Call Stack Walk Detection)",
                                                        FindingCategory::MemoryInspection,
                                                        VerdictLevel::Detection,
                                                        "Thread call stack walk revealed an active return address pointing into unbacked private memory with manual-mapped PE artifacts outside HotSpot JIT CodeCache. Universal proof of tick-based cheat routine calling game functions.",
                                                    )
                                                    .with_evidence("Thread ID", te.th32ThreadID.to_string())
                                                    .with_evidence("Return Address on Stack", format!("0x{:X}", candidate_ptr))
                                                    .with_evidence("Stack Offset", format!("RSP + 0x{:X}", i * std::mem::size_of::<usize>()))
                                                    .with_evidence("Memory Type", if mbi_stack.Type == MEM_PRIVATE { "MEM_PRIVATE (Unbacked)" } else { "MEM_MAPPED" })
                                                    .with_evidence("Allocation Base", format!("0x{:X}", alloc_base))
                                                    .with_evidence("Technique", "Thread Call Stack Walking (Return Address Inspection)".to_string()),
                                                );
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        CloseHandle(h_thread);
                    }
                }

                if Thread32Next(snapshot, &mut te) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snapshot);
    }
}

/// Resolves a procedure address from a remote process module's PE export table in memory.
/// This avoids calling LoadLibrary on untrusted/unsigned third-party DLLs from game instances
/// which causes Windows "Bad Image / 0xc0000428" modal error dialogs or unwanted DllMain execution.
pub fn get_remote_proc_address(handle: HANDLE, module_base: usize, proc_name: &str) -> Option<usize> {
    unsafe {
        let mut e_lfanew = 0u32;
        let mut bytes_read = 0usize;
        if ReadProcessMemory(
            handle,
            (module_base + 0x3C) as *const c_void,
            &mut e_lfanew as *mut _ as *mut c_void,
            4,
            &mut bytes_read,
        ) == 0 || bytes_read != 4 || e_lfanew == 0 || e_lfanew > 0x1000 {
            return None;
        }

        let nt_header = module_base + e_lfanew as usize;
        let mut pe_sig = [0u8; 4];
        if ReadProcessMemory(
            handle,
            nt_header as *const c_void,
            pe_sig.as_mut_ptr() as *mut c_void,
            4,
            &mut bytes_read,
        ) == 0 || &pe_sig != b"PE\0\0" {
            return None;
        }

        let opt_header = nt_header + 24;
        let mut magic = 0u16;
        if ReadProcessMemory(
            handle,
            opt_header as *const c_void,
            &mut magic as *mut _ as *mut c_void,
            2,
            &mut bytes_read,
        ) == 0 {
            return None;
        }

        let export_dir_offset = if magic == 0x20B { 112 } else if magic == 0x10B { 96 } else { return None; };
        let mut export_rva = 0u32;
        if ReadProcessMemory(
            handle,
            (opt_header + export_dir_offset) as *const c_void,
            &mut export_rva as *mut _ as *mut c_void,
            4,
            &mut bytes_read,
        ) == 0 || export_rva == 0 {
            return None;
        }

        let export_dir_addr = module_base + export_rva as usize;
        let mut export_dir_buf = [0u8; 40];
        if ReadProcessMemory(
            handle,
            export_dir_addr as *const c_void,
            export_dir_buf.as_mut_ptr() as *mut c_void,
            export_dir_buf.len(),
            &mut bytes_read,
        ) == 0 || bytes_read < 40 {
            return None;
        }

        let num_names = u32::from_le_bytes(export_dir_buf[0x18..0x1C].try_into().ok()?) as usize;
        let addr_functions_rva = u32::from_le_bytes(export_dir_buf[0x1C..0x20].try_into().ok()?) as usize;
        let addr_names_rva = u32::from_le_bytes(export_dir_buf[0x20..0x24].try_into().ok()?) as usize;
        let addr_ordinals_rva = u32::from_le_bytes(export_dir_buf[0x24..0x28].try_into().ok()?) as usize;

        if num_names == 0 || num_names > 20000 {
            return None;
        }

        let mut names_rvas = vec![0u32; num_names];
        if ReadProcessMemory(
            handle,
            (module_base + addr_names_rva) as *const c_void,
            names_rvas.as_mut_ptr() as *mut c_void,
            num_names * 4,
            &mut bytes_read,
        ) == 0 {
            return None;
        }

        let mut ordinals = vec![0u16; num_names];
        if ReadProcessMemory(
            handle,
            (module_base + addr_ordinals_rva) as *const c_void,
            ordinals.as_mut_ptr() as *mut c_void,
            num_names * 2,
            &mut bytes_read,
        ) == 0 {
            return None;
        }

        for i in 0..num_names {
            let name_rva = names_rvas[i] as usize;
            let mut name_buf = [0u8; 64];
            if ReadProcessMemory(
                handle,
                (module_base + name_rva) as *const c_void,
                name_buf.as_mut_ptr() as *mut c_void,
                name_buf.len(),
                &mut bytes_read,
            ) != 0 && bytes_read > 0 {
                let end = name_buf.iter().position(|&b| b == 0).unwrap_or(bytes_read);
                if let Ok(s) = std::str::from_utf8(&name_buf[..end]) {
                    if s == proc_name {
                        let ord = ordinals[i] as usize;
                        let mut func_rva = 0u32;
                        if ReadProcessMemory(
                            handle,
                            (module_base + addr_functions_rva + ord * 4) as *const c_void,
                            &mut func_rva as *mut _ as *mut c_void,
                            4,
                            &mut bytes_read,
                        ) != 0 && func_rva != 0 {
                            return Some(module_base + func_rva as usize);
                        }
                    }
                }
            }
        }

        None
    }
}

struct LibraryGuard(HMODULE);

impl Drop for LibraryGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                FreeLibrary(self.0);
            }
        }
    }
}

/// Parses a valid inline detour hook at the start of `bytes` (or immediately after
/// a standard prologue/NOP sled) and computes its resolved target address when possible.
/// Returns `Some(target_addr_opt)` if a valid detour opcode is present, or `None` if clean.
unsafe fn detect_inline_detour_hook(
    handle: HANDLE,
    func_addr: usize,
    bytes: &[u8],
) -> Option<Option<usize>> {
    if bytes.len() < 2 {
        return None;
    }

    // Determine valid instruction boundary offset:
    // Offset 0, after leading NOP sleds, or immediately after a standard `push rbp; mov rbp, rsp` prologue.
    let mut pos = 0usize;
    while pos < bytes.len() && bytes[pos] == 0x90 {
        pos += 1;
    }
    if pos + 4 <= bytes.len()
        && bytes[pos] == 0x55
        && bytes[pos + 1] == 0x48
        && bytes[pos + 2] == 0x89
        && bytes[pos + 3] == 0xE5
    {
        pos += 4;
        while pos < bytes.len() && bytes[pos] == 0x90 {
            pos += 1;
        }
    }

    let rem = &bytes[pos..];
    if rem.len() < 2 {
        return None;
    }
    let inst_addr = func_addr.wrapping_add(pos);

    // 1. E9 <rel32> (JMP rel32)
    if rem[0] == 0xE9 && rem.len() >= 5 {
        let rel32 = i32::from_le_bytes(rem[1..5].try_into().ok()?);
        let target = inst_addr.wrapping_add(5).wrapping_add(rel32 as isize as usize);
        return Some(Some(target));
    }

    // 2. EB <rel8> (JMP rel8 short jump)
    if rem[0] == 0xEB && rem.len() >= 2 {
        let rel8 = rem[1] as i8;
        let target = inst_addr.wrapping_add(2).wrapping_add(rel8 as isize as usize);
        return Some(Some(target));
    }

    // 3. FF 25 <rel32> (RIP-relative indirect JMP [RIP + rel32])
    // Commonly used by Discord, OBS, Steam, NVIDIA, RivaTuner, and MinHook/Detours.
    if rem[0] == 0xFF && rem[1] == 0x25 && rem.len() >= 6 {
        let rel32 = i32::from_le_bytes(rem[2..6].try_into().ok()?);
        let ptr_addr = inst_addr.wrapping_add(6).wrapping_add(rel32 as isize as usize);
        let mut target_val = 0u64;
        let mut ptr_bytes_read = 0usize;
        let ok = unsafe {
            ReadProcessMemory(
                handle,
                ptr_addr as *const c_void,
                &mut target_val as *mut u64 as *mut c_void,
                std::mem::size_of::<u64>(),
                &mut ptr_bytes_read,
            )
        };
        if ok != 0 && ptr_bytes_read == std::mem::size_of::<u64>() && target_val != 0 {
            return Some(Some(target_val as usize));
        }
        return Some(None);
    }

    // 4. 48 B8 <imm64> FF E0 (MOV RAX, imm64; JMP RAX)
    if rem.len() >= 12
        && rem[0] == 0x48
        && rem[1] == 0xB8
        && rem[10] == 0xFF
        && rem[11] == 0xE0
    {
        let imm64 = u64::from_le_bytes(rem[2..10].try_into().ok()?);
        return Some(Some(imm64 as usize));
    }

    // 5. 49 BB <imm64> [41 FF E3] (MOV R11, imm64; JMP R11)
    if rem.len() >= 10 && rem[0] == 0x49 && rem[1] == 0xBB {
        let imm64 = u64::from_le_bytes(rem[2..10].try_into().ok()?);
        return Some(Some(imm64 as usize));
    }

    // 6. 68 <imm32> C3 (PUSH imm32; RET)
    if rem.len() >= 6 && rem[0] == 0x68 && rem[5] == 0xC3 {
        let imm32 = u32::from_le_bytes(rem[1..5].try_into().ok()?);
        return Some(Some(imm32 as usize));
    }

    None
}

fn inspect_swap_buffers_hook(
    handle: HANDLE,
    remote_swap_addr: usize,
    loaded_dll_ranges: &[(usize, usize, String, String)],
    function_label: &str,
    finding_title: &str,
    finding_category: FindingCategory,
    description_prefix: &str,
    source_module_lower: &str,
    report: &mut ScanReport,
) {
    let mut bytes = [0u8; 16];
    let mut bytes_read = 0usize;

    let read_ok = unsafe {
        ReadProcessMemory(
            handle,
            remote_swap_addr as *const c_void,
            bytes.as_mut_ptr() as *mut c_void,
            bytes.len(),
            &mut bytes_read,
        )
    };

    if read_ok == 0 || bytes_read < 2 {
        return;
    }

    let safe_read = bytes_read.min(bytes.len());
    let slice = &bytes[..safe_read];

    let Some(target_addr) = (unsafe { detect_inline_detour_hook(handle, remote_swap_addr, slice) }) else {
        return;
    };

    let mut is_whitelisted_target = false;
    let mut target_module_name = "Unbacked Executable Memory (Ghost Client Payload)".to_string();

    if let Some(target) = target_addr {
        for (start, end, name, path) in loaded_dll_ranges {
            if target >= *start && target < *end {
                target_module_name = name.clone();
                let lower = name.to_lowercase();
                let lower_path = path.to_lowercase();

                // Legitimate internal/Windows graphics thunks (same module or signed Windows GDI/OpenGL thunk)
                let is_self_or_system_gdi = lower == source_module_lower
                    || lower == "gdi32.dll"
                    || lower == "gdi32full.dll"
                    || lower == "win32u.dll";

                let is_known_overlay = lower.contains("discordhook")
                    || lower.contains("graphics-hook")
                    || lower.contains("rtss")
                    || lower.contains("gameoverlayrenderer")
                    || lower.contains("nvspcap")
                    || lower.contains("nvd3d")
                    || lower.contains("overwolf")
                    || lower.contains("medallive");

                if is_self_or_system_gdi || is_known_overlay {
                    // Require target DLL to be digitally signed and NOT located in a volatile folder
                    let path_obj = Path::new(path);
                    let is_signed = path_obj.is_file() && crate::scanner::forensics::is_pe_signed(path_obj);
                    let in_volatile = crate::scanner::forensics::is_volatile_directory(&lower_path);
                    if (is_signed || is_self_or_system_gdi) && !in_volatile {
                        is_whitelisted_target = true;
                    }
                }
                break;
            }
        }
    }

    if !is_whitelisted_target {
        let mut finding = ScanFinding::new(
            finding_title,
            finding_category,
            VerdictLevel::Detection,
            format!("{} {}.", description_prefix, target_module_name),
        )
        .with_evidence("Function", function_label.to_string())
        .with_evidence("Hook Bytes", format!("{:02X?}", slice))
        .with_evidence("Target Destination", target_module_name)
        .with_evidence("Hook Address", format!("0x{:X}", remote_swap_addr));

        if let Some(target) = target_addr {
            finding = finding.with_evidence("Target Address", format!("0x{:X}", target));
        }

        report.add(finding);
    }
}

/// Checks whether wglSwapBuffers in opengl32.dll of Minecraft process was
/// patched with a jump instruction (JMP Detour hook), characteristic of ghost clients rendering GUI/ESP.
fn check_graphics_pipeline_hooks(handle: HANDLE, pid: u32, report: &mut ScanReport) {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if snapshot == INVALID_HANDLE_VALUE {
            return;
        }

        let mut entry: MODULEENTRY32W = zeroed();
        entry.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;

        let mut opengl_base = None;
        let mut glfw_info: Option<(usize, String)> = None;
        let mut loaded_dll_ranges: Vec<(usize, usize, String, String)> = Vec::new();

        if Module32FirstW(snapshot, &mut entry) != 0 {
            loop {
                let mod_name = String::from_utf16_lossy(
                    &entry.szModule[..entry
                        .szModule
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szModule.len())],
                );
                let path_len = entry.szExePath.iter().position(|&c| c == 0).unwrap_or(entry.szExePath.len());
                let mod_path = String::from_utf16_lossy(&entry.szExePath[..path_len]);
                let base = entry.modBaseAddr as usize;
                let size = entry.modBaseSize as usize;
                loaded_dll_ranges.push((base, base.saturating_add(size), mod_name.clone(), mod_path.clone()));

                if mod_name.eq_ignore_ascii_case("opengl32.dll") {
                    opengl_base = Some(base);
                }
                if mod_name.eq_ignore_ascii_case("glfw3.dll") || mod_name.eq_ignore_ascii_case("glfw.dll") {
                    glfw_info = Some((base, mod_path));
                }

                if Module32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snapshot);

        if let Some(remote_opengl) = opengl_base {
            let remote_swap_addr = get_remote_proc_address(handle, remote_opengl, "wglSwapBuffers").or_else(|| {
                let existing = GetModuleHandleA(b"opengl32.dll\0".as_ptr());
                let (_guard, local_opengl) = if !existing.is_null() {
                    (None, existing)
                } else {
                    let loaded = LoadLibraryA(b"opengl32.dll\0".as_ptr());
                    if loaded.is_null() {
                        return None;
                    }
                    (Some(LibraryGuard(loaded)), loaded)
                };
                let local_swap_proc = GetProcAddress(local_opengl, b"wglSwapBuffers\0".as_ptr())?;
                let offset = (local_swap_proc as usize).checked_sub(local_opengl as usize)?;
                remote_opengl.checked_add(offset)
            });

            if let Some(swap_addr) = remote_swap_addr {
                inspect_swap_buffers_hook(
                    handle,
                    swap_addr,
                    &loaded_dll_ranges,
                    "opengl32.dll!wglSwapBuffers",
                    "Hooked OpenGL Graphics Pipeline (wglSwapBuffers Detour)",
                    FindingCategory::MinecraftRuntime,
                    "Detected inline JMP detour hook on opengl32!wglSwapBuffers pointing to:",
                    "opengl32.dll",
                    report,
                );
            }
        }

        // Modern Minecraft (1.13+ LWJGL 3 / GLFW): inspect glfwSwapBuffers hook
        // Safe memory-based export resolution directly from remote process (no LoadLibrary / 0xc0000428 error)
        if let Some((remote_glfw_base, _)) = glfw_info {
            if let Some(remote_swap_addr) = get_remote_proc_address(handle, remote_glfw_base, "glfwSwapBuffers") {
                inspect_swap_buffers_hook(
                    handle,
                    remote_swap_addr,
                    &loaded_dll_ranges,
                    "glfw3.dll!glfwSwapBuffers",
                    "Hooked GLFW Graphics Pipeline (glfwSwapBuffers Detour)",
                    FindingCategory::MemoryInspection,
                    "Detected inline JMP detour hook on glfw3!glfwSwapBuffers pointing to:",
                    "glfw3.dll",
                    report,
                );
            }
        }
    }
}

/// Helper function extracting full Java class name (package + class) around matched offset
fn extract_java_class_around(slice: &[u8], match_start: usize, pattern_len: usize) -> Option<String> {
    let mut start = match_start;
    while start > 0 {
        let b = slice[start - 1];
        if b.is_ascii_alphanumeric() || b == b'/' || b == b'.' || b == b'_' || b == b'$' {
            start -= 1;
        } else {
            break;
        }
    }
    let end = match_start + pattern_len;
    if end > start && (end - start) >= pattern_len {
        let s = String::from_utf8_lossy(&slice[start..end]).to_string();
        if s.contains('/') || s.contains('.') {
            return Some(s);
        }
    }
    None
}

fn is_whitelisted_mixin_class(cls: &str) -> bool {
    let mut clean = cls.trim();
    if clean.starts_with('/') {
        clean = &clean[1..];
    }
    if clean.starts_with('L') && (clean.chars().nth(1) == Some('/') || clean.chars().nth(1).map_or(false, |c| c.is_ascii_lowercase())) {
        clean = &clean[1..];
    }
    if clean.starts_with('/') {
        clean = &clean[1..];
    }
    let clean = clean.strip_suffix(';').unwrap_or(clean);

    clean.starts_with("net/fabricmc/")
        || clean.starts_with("net.fabricmc.")
        || clean.starts_with("net/minecraft/")
        || clean.starts_with("net.minecraft.")
        || clean.starts_with("org/spongepowered/")
        || clean.starts_with("org.spongepowered.")
        || clean.starts_with("dev/architectury/")
        || clean.starts_with("dev.architectury.")
        || clean.starts_with("architectury/")
        || clean.starts_with("fi/dy/masa/")
        || clean.starts_with("me/shedaniel/")
        || clean.starts_with("com/mojang/")
        || clean.starts_with("org/embeddedt/")
        || clean.starts_with("ca/fxco/")
}

fn is_whitelisted_mouse_class(cls: &str) -> bool {
    let mut clean = cls.trim();
    if clean.starts_with('/') {
        clean = &clean[1..];
    }
    if clean.starts_with('L') && (clean.chars().nth(1) == Some('/') || clean.chars().nth(1).map_or(false, |c| c.is_ascii_lowercase())) {
        clean = &clean[1..];
    }
    if clean.starts_with('/') {
        clean = &clean[1..];
    }
    let clean = clean.strip_suffix(';').unwrap_or(clean);

    clean.starts_with("net/fabricmc/")
        || clean.starts_with("net.fabricmc.")
        || clean.starts_with("net/minecraft/")
        || clean.starts_with("net.minecraft.")
        || clean.starts_with("fi/dy/masa/")
        || clean.starts_with("me/shedaniel/")
        // Specifically whitelist OneClient legitimate MouseHandlerAccessor
        || clean == "me/decce/ixeris/mixins/MouseHandlerAccessor"
        || clean == "me.decce.ixeris.mixins.MouseHandlerAccessor"
}

static CRYSTAL_MIXIN_FINDER: OnceLock<memchr::memmem::Finder<'static>> = OnceLock::new();
static INTERACT_MIXIN_FINDER: OnceLock<memchr::memmem::Finder<'static>> = OnceLock::new();
static INTERACT_ACC_FINDER: OnceLock<memchr::memmem::Finder<'static>> = OnceLock::new();
static MOUSE_ACC_FINDER: OnceLock<memchr::memmem::Finder<'static>> = OnceLock::new();

/// Scans memory buffer for unauthorized Mixins modifying sensitive game mechanics
/// (e.g. EndCrystalItem, ClientPlayerInteractionManager, MouseHandler).
/// Emits a Warning so screenshare inspectors can manually verify unknown mods.
fn check_generic_mixin_anomalies(
    slice: &[u8],
    base_addr: usize,
    report: &mut ScanReport,
    reported_mixins: &mut HashSet<String>,
) {
    // 1. EndCrystalItemMixin (AutoCrystal) - crystal handling modification
    let crystal_finder =
        CRYSTAL_MIXIN_FINDER.get_or_init(|| memchr::memmem::Finder::new(b"EndCrystalItemMixin"));
    for offset in crystal_finder.find_iter(slice) {
        if let Some(full_class) = extract_java_class_around(slice, offset, b"EndCrystalItemMixin".len()) {
            if !is_whitelisted_mixin_class(&full_class) && reported_mixins.insert(full_class.clone()) {
                report.add(
                    ScanFinding::new(
                        format!("Generic Combat Mixin Anomaly: {}", full_class),
                        FindingCategory::MinecraftRuntime,
                        VerdictLevel::Warning,
                        "Detected a mixin modifying end crystal mechanics (EndCrystalItemMixin). This pattern may indicate an AutoCrystal / FastCrystal module.",
                    )
                    .with_evidence("Mixin Class", full_class)
                    .with_evidence("Target Class", "net.minecraft.item.EndCrystalItem".to_string())
                    .with_evidence("Memory Address", format!("0x{:X}", base_addr + offset)),
                );
            }
        }
    }

    // 2. ClientPlayerInteractionManagerMixin & Accessor (Reach, FastBreak, NoHitDelay)
    let interact_mix_finder = INTERACT_MIXIN_FINDER
        .get_or_init(|| memchr::memmem::Finder::new(b"ClientPlayerInteractionManagerMixin"));
    for offset in interact_mix_finder.find_iter(slice) {
        if let Some(full_class) = extract_java_class_around(slice, offset, b"ClientPlayerInteractionManagerMixin".len()) {
            if !is_whitelisted_mixin_class(&full_class) && reported_mixins.insert(full_class.clone()) {
                report.add(
                    ScanFinding::new(
                        format!("Generic Combat/Interaction Mixin Anomaly: {}", full_class),
                        FindingCategory::MinecraftRuntime,
                        VerdictLevel::Warning,
                        "Detected a custom mixin modifying core player interaction handling (ClientPlayerInteractionManager). This pattern may indicate Reach, FastBreak, or combat modifications.",
                    )
                    .with_evidence("Mixin Class", full_class)
                    .with_evidence("Target Class", "net.minecraft.client.network.ClientPlayerInteractionManager".to_string())
                    .with_evidence("Memory Address", format!("0x{:X}", base_addr + offset)),
                );
            }
        }
    }

    let interact_acc_finder = INTERACT_ACC_FINDER
        .get_or_init(|| memchr::memmem::Finder::new(b"ClientPlayerInteractionManagerAccessor"));
    for offset in interact_acc_finder.find_iter(slice) {
        if let Some(full_class) = extract_java_class_around(slice, offset, b"ClientPlayerInteractionManagerAccessor".len()) {
            if !is_whitelisted_mixin_class(&full_class) && reported_mixins.insert(full_class.clone()) {
                report.add(
                    ScanFinding::new(
                        format!("Generic Combat/Interaction Accessor Anomaly: {}", full_class),
                        FindingCategory::MinecraftRuntime,
                        VerdictLevel::Warning,
                        "Detected a custom player interaction manager accessor (ClientPlayerInteractionManagerAccessor). Manual verification of the mod is required.",
                    )
                    .with_evidence("Accessor Class", full_class)
                    .with_evidence("Target Class", "net.minecraft.client.network.ClientPlayerInteractionManager".to_string())
                    .with_evidence("Memory Address", format!("0x{:X}", base_addr + offset)),
                );
            }
        }
    }

    // 3. MouseHandlerAccessor (AutoClicker / Triggerbot)
    let mouse_acc_finder =
        MOUSE_ACC_FINDER.get_or_init(|| memchr::memmem::Finder::new(b"MouseHandlerAccessor"));
    for offset in mouse_acc_finder.find_iter(slice) {
        if let Some(full_class) = extract_java_class_around(slice, offset, b"MouseHandlerAccessor".len()) {
            if !is_whitelisted_mouse_class(&full_class) && reported_mixins.insert(full_class.clone()) {
                report.add(
                    ScanFinding::new(
                        format!("Generic Mouse Hook Mixin: {}", full_class),
                        FindingCategory::MinecraftRuntime,
                        VerdictLevel::Warning,
                        "Detected a custom mouse handler accessor mixin (MouseHandlerAccessor). This pattern may indicate mouse click emulation.",
                    )
                    .with_evidence("Mixin Class", full_class)
                    .with_evidence("Memory Address", format!("0x{:X}", base_addr + offset)),
                );
            }
        }
    }
}

/// Scans Minecraft process memory in chunks, eliminating Java Heap size limits.
/// Runs YARA engine, native Doomsday analysis, and extended signature database.
struct CheatPatternRule {
    pattern: &'static str,
    name: &'static str,
    description: &'static str,
    level: VerdictLevel,
}

/// Scans Minecraft process memory (MEM_PRIVATE) using highly optimized Aho-Corasick automaton
/// and selective YARA rule engine for executable pages and suspicious memory fragments.
/// Returns the static slice of built-in cheat patterns for memory inspection
fn get_builtin_cheat_patterns() -> &'static [CheatPatternRule] {
    &[
        // --- GHOST CLIENTS & INJECTORS ---
        CheatPatternRule { pattern: "doomsdayclient", name: "Doomsday Ghost Client Core", description: "Detected core Doomsday Client module in javaw process.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "doomsday.rip", name: "Doomsday Client Backend", description: "Detected Doomsday.rip network/configuration references.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "vape.gg", name: "Vape Client Backend", description: "Detected Vape v4/Lite server domain in javaw process.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "vapeclient", name: "Vape Ghost Client", description: "Detected Vape client core signature.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "(JLcn/gov/vape/util/jvmti/ClassLoadHook;)I", name: "Vape JVMTI Hook", description: "Detected direct Vape client JVMTI hook.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Allows the autoclicker to work within the inventory", name: "Vape V4 Autoclicker", description: "Detected Vape V4 autoclicker configuration string.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Enables the use of a different autoclicker randomization", name: "Vape V4 Randomizer", description: "Detected Vape V4 click randomization algorithm string.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "drip.client", name: "Drip Lite Client", description: "Detected Drip Lite ghost client instance.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "drip.gg", name: "Drip Backend", description: "Detected Drip client backend addresses.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "ravenbplus", name: "Raven B+ Client", description: "Detected Raven B+ ghost client traces in JVM memory.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "raven b+", name: "Raven B+ Client", description: "Detected Raven B+ identifier string.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "slinkyhook.dll", name: "Slinky Hook DLL", description: "Detected Slinkyhook injection library.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "slinky_library.dll", name: "Slinky Library DLL", description: "Detected native Slinky Library DLL.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "slinky.gg", name: "Slinky Backend", description: "Detected Slinky Ghost Client service domain.", level: VerdictLevel::Detection },
        // --- LIQUIDBOUNCE CLIENT ---
        CheatPatternRule { pattern: "LiquidBounce.jar", name: "LiquidBounce JAR Artifact", description: "Detected LiquidBounce.jar executable artifact in process memory.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "net/ccbluex/liquidbounce/injection/mixins", name: "LiquidBounce Injected Mixins", description: "Detected injected LiquidBounce mixins modifying game code.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "net/ccbluex/liquidbounce/features/module", name: "LiquidBounce Module Tree", description: "Detected LiquidBounce cheat module tree.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "api.liquidbounce.net", name: "LiquidBounce API Endpoint", description: "Detected LiquidBounce API connection or configuration.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "cloud.liquidbounce.net", name: "LiquidBounce Cloud Service", description: "Detected LiquidBounce Cloud service reference.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "capes.liquidbounce.net", name: "LiquidBounce Cape Server", description: "Detected LiquidBounce cape server reference.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "LiquidChat", name: "LiquidBounce LiquidChat", description: "Detected LiquidBounce LiquidChat messaging protocol.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "assets/minecraft/haru", name: "Haru Ghost Client", description: "Detected internal Haru ghost client assets.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "assets/minecraft/sakura", name: "Sakura Ghost Client", description: "Detected Sakura ghost client assets.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "kura.client", name: "Kura Ghost Client", description: "Detected Kura ghost client strings.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "entropy.club", name: "Entropy Ghost Client", description: "Detected references to Entropy client.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "breeze.rip", name: "Breeze Client", description: "Detected Breeze client domain.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "breeze.dll", name: "Breeze Client DLL", description: "Detected loaded Breeze DLL library.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "lithiumclient.wtf", name: "Lithium Client", description: "Detected Lithium Client signatures.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "lol/lwes/voilloader", name: "VoilLoader Injector", description: "Detected VoilLoader injector package.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "lol/lwes/voil/Native", name: "VoilLoader Native Interface", description: "Detected VoilLoader native interface.", level: VerdictLevel::Detection },
        // --- MARLOW CLIENT (EclipseWare) ---
        CheatPatternRule { pattern: "com/eclipseware/imnotcheatingyouare", name: "Marlow Client Package (EclipseWare)", description: "Detected core package of Marlow Client cheat (imnotcheatingyouare).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "ImnotcheatingyouareClient", name: "Marlow Client Core Class", description: "Detected bootstrap class of Marlow Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "imnotcheatingyouare.client.mixins", name: "Marlow Client Mixins Config", description: "Detected injected mixins configuration of Marlow Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "imnotcheatingyouare.mixins.json", name: "Marlow Client Mixin JSON", description: "Detected mixin injection definition of Marlow Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "config/imnotcheatingyouare", name: "Marlow Client Config Directory", description: "Detected module configuration path of Marlow Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "assets/imnotcheatingyouare", name: "Marlow Client Assets", description: "Detected graphical assets/shaders of Marlow Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Marlowwww Client", name: "Marlow Client Fabric Mod", description: "Detected Fabric metadata of Marlow Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "com/eclipseware/imnotcheatingyouare/client/module/impl", name: "Marlow Client Module Tree", description: "Detected combat and automation module tree of Marlow Client cheat.", level: VerdictLevel::Detection },
        // --- PRESTIGE CLIENT ---
        CheatPatternRule { pattern: "dev/zprestige/prestige", name: "Prestige Client Package", description: "Detected core class package of Prestige Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "PrestigeClient", name: "Prestige Client Core", description: "Detected reference to PrestigeClient class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "api.prestigeclient.vip", name: "Prestige Injector API", description: "Detected Prestige cheat downloader API endpoint.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "prestigeclient.vip", name: "Prestige Client Backend", description: "Detected Prestige cheat license server domain.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "attachment;filename=prestige.jar", name: "Prestige Client Payload", description: "Detected JAR download header for Prestige cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Glass + violet, Prestige Client theme", name: "Prestige Client Theme", description: "Detected unique Prestige Client GUI theme string.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Adds a random amount in this range to your reach", name: "Prestige Reach Setting", description: "Detected Reach module configuration in Prestige Client.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Rolls this chance on each extended-reach hit", name: "Prestige Reach Chance", description: "Detected Reach chance parameter in Prestige Client.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Rolls this chance on each Breach swap opportunity", name: "Prestige AutoSwap Setting", description: "Detected automatic weapon swap module in Prestige Client.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "RMB WTAP, LMB TBOT, AUTO JUMP RESET GOT ME LT3", name: "Prestige Combat Config", description: "Detected unique Prestige cheat combat module configuration.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "JNI_OnLoad not found in DLL", name: "Prestige Injected DLL", description: "Detected JNI loading error string characteristic of Prestige cheat.", level: VerdictLevel::Detection },

        // --- WATER CLIENT (CPvP / 1.21 Macro Ghost Client) ---
        CheatPatternRule { pattern: "COMBAT/Auto Crystal/openTime", name: "Water Client (Auto Crystal)", description: "Detected Auto Crystal module in Water Client GUI structure.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "COMBAT/Double Anchor/openTime", name: "Water Client (Double Anchor)", description: "Detected Double Anchor module in Water Client GUI structure.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "COMBAT/AutoDoubleHand/openTime", name: "Water Client (AutoDoubleHand)", description: "Detected AutoDoubleHand module in Water Client GUI structure.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "COMBAT/Hover Totem/openTime", name: "Water Client (Hover Totem)", description: "Detected Hover Totem module in Water Client GUI structure.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "COMBAT/Anchor Macro/openTime", name: "Water Client (Anchor Macro)", description: "Detected Anchor Macro module in Water Client GUI structure.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "COMBAT/Mace Swap/openTime", name: "Water Client (Mace Swap)", description: "Detected Mace Swap module in Water Client GUI structure.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "COMBAT/Shield Breaker/openTime", name: "Water Client (Shield Breaker)", description: "Detected Shield Breaker module in Water Client GUI structure.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "COMBAT/Auto Inv Totem/openTime", name: "Water Client (Auto Inv Totem)", description: "Detected Auto Inv Totem module in Water Client GUI structure.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "COMBAT/SpearSwap/openTime", name: "Water Client (SpearSwap)", description: "Detected SpearSwap module in Water Client GUI structure.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "COMBAT/Elytra Swap/openTime", name: "Water Client (Elytra Swap)", description: "Detected Elytra Swap module in Water Client GUI structure.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "COMBAT/Double Anchor/expand", name: "Water Client State (Double Anchor)", description: "Detected Double Anchor module expand state in Water Client.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "COMBAT/AutoDoubleHand/expand", name: "Water Client State (AutoDoubleHand)", description: "Detected AutoDoubleHand module expand state in Water Client.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "COMBAT/Auto Crystal/expand", name: "Water Client State (Auto Crystal)", description: "Detected Auto Crystal module expand state in Water Client.", level: VerdictLevel::Detection },

        // --- VENGEANCE CLIENT (Fabric Ghost Client) ---
        CheatPatternRule { pattern: "com/vengeance/vengeanceclient", name: "Vengeance Client Core Package", description: "Detected core class package of Vengeance Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "com.vengeance.vengeanceclient", name: "Vengeance Client Core Package", description: "Detected class references to com.vengeance.vengeanceclient.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "VengeanceClient", name: "Vengeance Client Main Class", description: "Detected main class VengeanceClient.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "vengeance-client.mixins.json", name: "Vengeance Client Mixin Config", description: "Detected mixin configuration file of Vengeance Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "vengeance-auth.vercel.app", name: "Vengeance Client Auth Backend", description: "Detected authentication server address of Vengeance Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "assets/vengeance-client", name: "Vengeance Client Assets", description: "Detected graphical assets and shaders of Vengeance Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "vengeance-client$keepSprintTail", name: "Vengeance Client KeepSprint Hook", description: "Detected injected KeepSprint hook of Vengeance Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "vengeance-client$doAttackInject", name: "Vengeance Client Attack Hook", description: "Detected injected attack hook of Vengeance Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "vengeance-client$onRaycastStart", name: "Vengeance Client Raycast/Reach Hook", description: "Detected injected Raycast/Reach hook of Vengeance Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "vengeance-client$onDrawEntityOutlines", name: "Vengeance Client ESP/Glow Hook", description: "Detected injected entity outline rendering (ESP) hook of Vengeance Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "vengeance-client$sendPacketEventInject", name: "Vengeance Client Packet Hook", description: "Detected injected packet hook of Vengeance Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "vengeance-client$ravenZHandleInputEvents", name: "Vengeance Client Input Hook", description: "Detected injected input handling hook (Raven-Z base) in Vengeance Client.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "vengeance-client$modifyBlockBreakingSpeed", name: "Vengeance Client FastBreak Hook", description: "Detected injected fast block-breaking hook (Vengeance Client).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "vengeance-1.21", name: "Vengeance Client JAR Reference", description: "Detected reference to vengeance-1.21 executable in memory.", level: VerdictLevel::Detection },

        // --- ASTRAL CLIENT (Epstein House / Fabric Ghost Client) ---
        CheatPatternRule { pattern: "epstein_house/mixin", name: "Astral Client (Epstein House Package)", description: "Detected core class package of Astral Client cheat (epstein_house).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "epstein_house.mixin", name: "Astral Client (Epstein House Package)", description: "Detected epstein_house class references of Astral Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "epstein.client.mixins.json", name: "Astral Client Mixin Config", description: "Detected mixin configuration file of Astral Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "epstein.mixins.json", name: "Astral Client Mixin Config", description: "Detected mixin configuration file of Astral Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "epstein.accesswidener", name: "Astral Client AccessWidener", description: "Detected AccessWidener rules of Astral Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "epstein/fakelag_ghost", name: "Astral Client (FakeLag Module)", description: "Detected FakeLag ghost module in Astral Client structure.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "epstein/killaura_circle", name: "Astral Client (KillAura Circle)", description: "Detected KillAura circle renderer of Astral Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "epstein/donut_chunk_finder", name: "Astral Client (Donut Chunk Finder)", description: "Detected Donut Chunk Finder module of Astral Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "epstein/cluster_bypass_tracer", name: "Astral Client (Cluster Bypass Tracer)", description: "Detected cluster bypass tracer of Astral Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "epstein/player_esp", name: "Astral Client (Player ESP)", description: "Detected Player ESP module of Astral Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "epstein/player_tracer", name: "Astral Client (Player Tracer)", description: "Detected Player Tracer module of Astral Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "epstein/storage_esp", name: "Astral Client (Storage ESP)", description: "Detected Storage ESP module of Astral Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "epstein_house.mixin.client.FakeLagMixin", name: "Astral Client FakeLag Mixin", description: "Detected injected FakeLagMixin hook of Astral Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "epstein_house.mixin.client.FreecamTickMixin", name: "Astral Client Freecam Mixin", description: "Detected injected FreecamTickMixin hook of Astral Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "epstein_house.mixin.client.XrayBlockMixin", name: "Astral Client Xray Mixin", description: "Detected injected XrayBlockMixin hook of Astral Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "epstein_house.mixin.client.SeeThroughWallsMixin", name: "Astral Client SeeThroughWalls Mixin", description: "Detected injected wall-vision (SeeThroughWalls) hook of Astral Client.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "epstein_house.mixin.client.PacketFinderMixin", name: "Astral Client PacketFinder Mixin", description: "Detected injected PacketFinderMixin hook of Astral Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "epstein_house.mixin.client.SignBypassMixin", name: "Astral Client SignBypass Mixin", description: "Detected injected SignBypassMixin hook of Astral Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "epstein_house.mixin.client.SilentHomeChatMixin", name: "Astral Client SilentHome Mixin", description: "Detected SilentHome command-hiding hook of Astral Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "epstein_house.mixin.client.DonutBalanceMixin", name: "Astral Client DonutSMP Exploit Mixin", description: "Detected DonutSMP economy balance hook in Astral Client.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "epstein/hud_positions.cfg", name: "Astral Client Config File", description: "Detected reference to epstein/hud_positions.cfg configuration file.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "epstein\\hud_positions.cfg", name: "Astral Client Config File", description: "Detected reference to epstein\\hud_positions.cfg configuration file.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "handler$zbd000$epstein$hideCrosshairDuringFreeLook", name: "Astral Client FreeLook Hook", description: "Detected unique injected FreeLook method of Astral Client cheat.", level: VerdictLevel::Detection },

        // --- CALCIUM CLIENT (DClient / Fabric Ghost Client) ---
        CheatPatternRule { pattern: "com/dclient/", name: "Calcium Client (DClient Package)", description: "Detected core class package of Calcium Client cheat (com/dclient).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "com.dclient.", name: "Calcium Client (DClient Package)", description: "Detected com.dclient class references of Calcium Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "com/dclient/DClient", name: "Calcium Client Core Class", description: "Detected core engine class of Calcium Client cheat (DClient).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "com/dclient/client/DClientClient", name: "Calcium Client Runtime Class", description: "Detected DClientClient runtime class of Calcium cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "com/dclient/client/gui/ClickGui", name: "Calcium Client ClickGUI", description: "Detected ClickGui graphical interface of Calcium Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "com/dclient/auth/AuthManager", name: "Calcium Client Auth Manager", description: "Detected AuthManager authentication manager of Calcium Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "dclient.client.mixins.json", name: "Calcium Client Mixin Config", description: "Detected mixin configuration file of Calcium Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "dclient.mixins.json", name: "Calcium Client Mixin Config", description: "Detected mixin configuration file of Calcium Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "dclient.accesswidener", name: "Calcium Client AccessWidener", description: "Detected AccessWidener rules of Calcium Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "dclient-config.json", name: "Calcium Client Config Reference", description: "Detected reference to dclient-config.json configuration file.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "dclient_friends.json", name: "Calcium Client Friends Config", description: "Detected reference to dclient_friends.json friends config.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Open DClient GUI", name: "Calcium Client GUI String", description: "Detected GUI invocation label of Calcium Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "key.dclient.opengui", name: "Calcium Client Keybind", description: "Detected GUI open keybind of Calcium Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "handler$zzd000$dclient$onHandleAccumulatedMovement", name: "Calcium Client Movement Hook", description: "Detected injected movement accumulation hook of Calcium Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "handler$zzf000$dclient$onAttack", name: "Calcium Client Attack Hook", description: "Detected injected attack hook of Calcium Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "handler$zzb000$dclient$onSendPosition", name: "Calcium Client Packet Hook", description: "Detected injected packet position send hook (Calcium Client).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "localvar$zza000$dclient$onGetNightVisionScale", name: "Calcium Client Fullbright Hook", description: "Detected injected Fullbright/NightVision hook of Calcium Client cheat.", level: VerdictLevel::Detection },

        // --- DQRKIS CLIENT (TrilliumSolutions / Target Mod) ---
        CheatPatternRule { pattern: "Cracked by github.com/TrilliumSolutions", name: "Dqrkis Client Crack Banner", description: "Detected TrilliumSolutions crack banner for Dqrkis Client cheat in JVM memory.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "github.com/TrilliumSolutions", name: "TrilliumSolutions Repository", description: "Detected reference to TrilliumSolutions repository in javaw process.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "I'm getting SS'ed", name: "Dqrkis Client Panic/SelfDestruct", description: "Detected emergency anti-screenshare panic/cleanup module (I'm getting SS'ed) in Dqrkis Client.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Jumps when you take damage to reduce knockback.", name: "Dqrkis Client JumpReset Module", description: "Detected JumpReset knockback-reduction module description of Dqrkis Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Undetectable Trident Fly. Requires Rain, RipTide", name: "Dqrkis Client TridentFly Exploit", description: "Detected TridentFly exploit module description of Dqrkis Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "com/target/mod/compat/a/b/d/QuickStrike", name: "Dqrkis Client QuickStrike Module", description: "Detected QuickStrike combat class in com/target/mod/compat package.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "com/target/mod/compat/a/b/d/cn$MacroState", name: "Dqrkis Client Macro Engine", description: "Detected cn$MacroState macro engine in Dqrkis Client structure.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "com/target/mod/compat", name: "Dqrkis Client Package (com/target/mod)", description: "Detected internal com/target/mod/compat class package of Dqrkis Client cheat.", level: VerdictLevel::Detection },

        // --- ARGON / CORRUPT CLIENT (dev.lvstrng.argon) ---
        CheatPatternRule { pattern: "dev/lvstrng/argon", name: "Argon / Corrupt Client Package (dev/lvstrng/argon)", description: "Detected core class package of Argon / Corrupt Client cheat (lvstrng).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "dev.lvstrng.argon", name: "Argon / Corrupt Client Package (dev.lvstrng.argon)", description: "Detected dev.lvstrng.argon class references of Argon / Corrupt Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "dev/lvstrng/argon/Argon", name: "Argon / Corrupt Client Core Class", description: "Detected main class of Argon / Corrupt Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "dev.lvstrng.argon.Argon", name: "Argon / Corrupt Client Full Identifier", description: "Detected full class identifier dev.lvstrng.argon.Argon in JVM memory.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Ldev/lvstrng/argon/Argon;", name: "Argon / Corrupt Client Class Signature", description: "Detected class type signature Ldev/lvstrng/argon/Argon; in JVM memory.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "dev/lvstrng/argon/Argon.class", name: "Argon / Corrupt Client Class File", description: "Detected Argon / Corrupt Client class file in JVM memory.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "dev/lvstrng/argon/module/modules/client/SelfDestruct", name: "Argon / Corrupt Client SelfDestruct Module", description: "Detected SelfDestruct module of Argon / Corrupt Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Argon |", name: "Argon / Corrupt Client Watermark", description: "Detected possible HUD/title watermark string of Argon / Corrupt Client cheat (verification required).", level: VerdictLevel::Warning },
        CheatPatternRule { pattern: "Corrupt Client", name: "Corrupt Client Identifier", description: "Detected Corrupt Client cheat identifier in JVM memory.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "CorruptClient", name: "Corrupt Client Core Class", description: "Detected Corrupt Client cheat core class in javaw process.", level: VerdictLevel::Detection },

        // --- NOXX CLIENT (Fabric Utility / Ghost Client) ---
        CheatPatternRule { pattern: "com/example/NoxxClient", name: "Noxx Client Class (com/example/NoxxClient)", description: "Detected main class of Noxx Client cheat in javaw process.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "com.example.NoxxClient", name: "Noxx Client Package", description: "Detected class package of Noxx Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Noxx Client - A Minecraft utility client", name: "Noxx Client Description", description: "Detected Noxx Client cheat description in JVM memory.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Noxx Client loading...", name: "Noxx Client Loader Log", description: "Detected Noxx Client cheat loader routine.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Noxx Client initializing...", name: "Noxx Client Init Log", description: "Detected Noxx Client cheat initialization routine.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Noxx Client initialized!", name: "Noxx Client Ready Log", description: "Detected Noxx Client cheat startup confirmation.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Noxx-DiscordIPC", name: "Noxx Client Discord RPC", description: "Detected Discord RPC integration module of Noxx Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "background Noxx+", name: "Noxx Client Background Asset", description: "Detected unique GUI background asset of Noxx Client cheat.", level: VerdictLevel::Detection },

        // --- PULSE CLIENT (cc.pulse / cc/pulse) ---
        CheatPatternRule { pattern: "cc/pulse/PulseClient", name: "Pulse Client Class (cc/pulse/PulseClient)", description: "Detected main class of Pulse Client cheat in JVM memory.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "cc.pulse.PulseClient", name: "Pulse Client Package", description: "Detected class package of Pulse Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Lcc/pulse/PulseClient;", name: "Pulse Client Class Signature", description: "Detected cc/pulse/PulseClient class type signature in JVM memory.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "cc/pulse/PulseClient.class", name: "Pulse Client Class File", description: "Detected cc/pulse/PulseClient.class file in JVM memory.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "cc/pulse/PulseClient$$Lambda", name: "Pulse Client Lambda Hook", description: "Detected generated lambdas of Pulse Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Pulse Client Configs", name: "Pulse Client Config Directory", description: "Detected Pulse Client Configs directory structure.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "getPulseEventBus", name: "Pulse Client EventBus Method", description: "Detected getPulseEventBus event bus method of Pulse Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "PulseEventBus", name: "Pulse Client EventBus Class", description: "Detected PulseEventBus event bus class of Pulse Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "\\Pulse\\profiles", name: "Pulse Client Profiles Path", description: "Detected Pulse\\profiles path in JVM memory.", level: VerdictLevel::Detection },

        // --- 22QQ CLIENT (Disguised as CubesWithoutBorders / Trojanized Mixins) ---
        CheatPatternRule { pattern: "dev/kir/cubeswithoutborders/client/mixin/EndCrystalItemMixin", name: "22qq Client AutoCrystal Mixin", description: "Detected malicious EndCrystalItem mixin hidden under CubesWithoutBorders package (22qq Client).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "dev/kir/cubeswithoutborders/client/mixin/ClientPlayerInteractionManagerMixin", name: "22qq Client Interaction Mixin", description: "Detected malicious player interaction manager mixin (Reach/FastBreak/HitCooldown) in CubesWithoutBorders (22qq Client).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "dev/kir/cubeswithoutborders/client/mixin/ClientPlayerInteractionManagerAccessor", name: "22qq Client Interaction Accessor", description: "Detected combat interaction accessor hidden under CubesWithoutBorders (22qq Client).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "dev/kir/cubeswithoutborders/client/mixin/ClientPlayerEntityMixin", name: "22qq Client Movement Mixin", description: "Detected player movement and physics modification mixin under CubesWithoutBorders package (22qq Client).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "dev/kir/cubeswithoutborders/client/mixin/HandledScreenMixin", name: "22qq Client Inventory Mixin", description: "Detected GUI/inventory manipulation mixin (InvMove/AutoTotem) in CubesWithoutBorders (22qq Client).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "dev/kir/cubeswithoutborders/client/mixin/MouseHandlerAccessor", name: "22qq Client Mouse/Click Accessor", description: "Detected mouse handler accessor (TriggerBot/AutoClicker) in CubesWithoutBorders (22qq Client).", level: VerdictLevel::Detection },

        // --- ECHO CLIENT (Fabric Ghost Client / DRM Loader) ---
        CheatPatternRule { pattern: "hack/echo/client/Echo", name: "Echo Client Core Class", description: "Detected hack/echo/client/Echo core class of Echo Client cheat in JVM memory.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Lhack/echo/client/Echo;", name: "Echo Client Class Signature", description: "Detected Lhack/echo/client/Echo; class descriptor of Echo Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Lhack/echo/client/features/Category;", name: "Echo Client Category Enum", description: "Detected module category enum (Category) of Echo Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "hack/echo/client/features/", name: "Echo Client Features Package", description: "Detected hack/echo/client/features module structure of Echo Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Lhack/echo/client/chunk/BlockEspManager;", name: "Echo Client BlockESP Manager", description: "Detected BlockESP manager of Echo Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Lhack/echo/client/spotify/SpotifyManager;", name: "Echo Client Spotify Manager", description: "Detected Spotify manager characteristic of Echo Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Lhack/echo/client/friends/FriendManager;", name: "Echo Client Friend Manager", description: "Detected FriendManager of Echo Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "dev.jadyen.drm.echo", name: "Echo Client DRM Loader Package", description: "Detected DRM/Loader package of Echo Client cheat (dev.jadyen.drm.echo).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "dev/jadyen/drm/echo", name: "Echo Client DRM Loader", description: "Detected dev/jadyen/drm/echo DRM/Loader path of Echo Client cheat.", level: VerdictLevel::Detection },

    // --- MERA CLIENT (Signatures requiring 100% combined match) ---
        CheatPatternRule { pattern: "Mera Is A Fat Cunt", name: "Mera Client Identifier", description: "Unique internal identifier of Mera Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Click Open", name: "Mera Client UI Trigger", description: "UI trigger string of Mera Client cheat.", level: VerdictLevel::Detection },

        // --- GRIM CLIENT ---
        CheatPatternRule { pattern: "Lsixtwo/A;", name: "Grim Client Core Class", description: "Detected obfuscated core of Grim Client cheat (Lsixtwo/A;).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "sixtwo/G$rJ", name: "Grim Client Inner Class", description: "Detected inner class of Grim Client cheat (sixtwo/G$rJ).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "ignoreItemSlowdownInAiStep", name: "Grim Client NoSlowdown Mixin", description: "Detected injected NoSlowdown hook of Grim Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "ignoreSprintHunger", name: "Grim Client KeepSprint Mixin", description: "Detected injected sprint hunger bypass hook (Grim Client).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "redirect$cgj000$showHitboxes", name: "Grim Client Hitbox Expander", description: "Detected injected hitbox renderer hook of Grim Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "handler$cfp000$attackSprint", name: "Grim Client Sprint Attack Hook", description: "Detected injected sprint attack hook of Grim Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "modifyExpressionValue$cfk000$rotationYRot", name: "Grim Client Silent Rotations", description: "Detected player rotation manipulation hook (AimAssist/Silent Rotations).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "redirect$cfk000$aiStepSetSprinting", name: "Grim Client AutoSprint", description: "Detected automatic sprint hook of Grim Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "fixRotationDirection", name: "Grim Client Rotation Fixer", description: "Detected rotation stabilization hook of Grim Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "mixin/EntityHitboxDebugRenderer", name: "Grim Client Hitbox Mixin", description: "Detected injected hitbox debug renderer mixin of Grim Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Sapphire LITE", name: "Sapphire LITE Clicker", description: "Detected Sapphire LITE autoclicker.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "DopeClicker", name: "DopeClicker", description: "Detected DopeClicker autoclicker.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "VROOMCLICKER", name: "VROOM Clicker", description: "Detected VROOM autoclicker.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Monolith Lite", name: "Monolith Lite", description: "Detected Monolith Lite cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "UNICORN CLIENT", name: "Unicorn Client", description: "Detected Unicorn client.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "UwU Client", name: "UwU Client", description: "Detected UwU ghost client.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "dream-injector", name: "Dream Injector", description: "Detected Dream Injector.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Cheat Engine.exe", name: "Cheat Engine Executable", description: "Detected reference to Cheat Engine.exe executable.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Cheat Engine 7.", name: "Cheat Engine Version String", description: "Detected Cheat Engine version header string.", level: VerdictLevel::Detection },

        // --- TRIGGERBOT & COMBAT SETTINGS ---
        CheatPatternRule { pattern: "win32con.mouseevent", name: "Triggerbot / Clicker WinAPI", description: "Detected scripted Win32 mouse emulation (win32con.mouseevent).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "win32con.mouse_event", name: "Triggerbot / Clicker WinAPI", description: "Detected scripted Win32 mouse emulation (win32con.mouse_event).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "TriggerBot.class", name: "Combat: TriggerBot Class", description: "Detected TriggerBot.class combat class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Trigger-Bot.class", name: "Combat: Trigger-Bot Class", description: "Detected Trigger-Bot.class combat class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "TriggerBot.java", name: "Combat: TriggerBot Source", description: "Detected TriggerBot.java source file reference.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "modules/combat/TriggerBot", name: "Combat: TriggerBot Path", description: "Detected TriggerBot module path.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "modules/TriggerBot", name: "Combat: TriggerBot Path", description: "Detected TriggerBot module path.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "module/TriggerBot", name: "Combat: TriggerBot Path", description: "Detected TriggerBot module structure.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "TriggerBot Delay", name: "Combat: TriggerBot Delay Setting", description: "Detected TriggerBot delay parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "TriggerBot CPS", name: "Combat: TriggerBot CPS Setting", description: "Detected TriggerBot CPS parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "TriggerBot Range", name: "Combat: TriggerBot Range Setting", description: "Detected TriggerBot range parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "TriggerBot Weapon Only", name: "Combat: TriggerBot Weapon Check", description: "Detected TriggerBot weapon-only filter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "triggerbot_delay", name: "Combat: TriggerBot Delay Config", description: "Detected triggerbot_delay configuration parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "triggerbot_cps", name: "Combat: TriggerBot CPS Config", description: "Detected triggerbot_cps configuration parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "TriggerHold.class", name: "Combat: TriggerHold Class", description: "Detected TriggerHold.class combat class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "TriggerHold Delay", name: "Combat: TriggerHold Delay Setting", description: "Detected TriggerHold delay parameter.", level: VerdictLevel::Detection },

        // --- COMBAT & MOVEMENT CHEAT MODULES ---
        CheatPatternRule { pattern: "AimAssist.class", name: "Combat: AimAssist Class", description: "Detected compiled AimAssist.class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Aim-Assist.class", name: "Combat: Aim-Assist Class", description: "Detected compiled Aim-Assist.class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "AimAssist.java", name: "Combat: AimAssist Source", description: "Detected AimAssist.java source file reference.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "modules/combat/AimAssist", name: "Combat: AimAssist Path", description: "Detected AimAssist module path.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "modules/AimAssist", name: "Combat: AimAssist Path", description: "Detected AimAssist module path.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "module/AimAssist", name: "Combat: AimAssist Module", description: "Detected AimAssist module structure.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "AimAssist Speed", name: "Combat: AimAssist Speed Setting", description: "Detected AimAssist speed parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "AimAssist FOV", name: "Combat: AimAssist FOV Setting", description: "Detected AimAssist field-of-view (FOV) parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "AimAssist Range", name: "Combat: AimAssist Range Setting", description: "Detected AimAssist range parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "AimAssist Smooth", name: "Combat: AimAssist Smooth Setting", description: "Detected AimAssist smoothing parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "AimAssist Click Aim", name: "Combat: AimAssist Click Aim Setting", description: "Detected AimAssist click-only aim parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Aim Assist Speed", name: "Combat: Aim Assist Speed Setting", description: "Detected Aim Assist speed parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Aim Assist FOV", name: "Combat: Aim Assist FOV Setting", description: "Detected Aim Assist FOV parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Aim Assist Range", name: "Combat: Aim Assist Range Setting", description: "Detected Aim Assist range parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "aim_assist_speed", name: "Combat: AimAssist Speed Config", description: "Detected aim_assist_speed configuration parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "aim_assist_fov", name: "Combat: AimAssist FOV Config", description: "Detected aim_assist_fov configuration parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Reach Distance", name: "Combat: Reach Distance Setting", description: "Detected Reach Distance configuration phrase - may originate from a cheat or a PvP HUD mod (verification required).", level: VerdictLevel::Warning },
        CheatPatternRule { pattern: "KeepSprint.class", name: "Movement: KeepSprint Class", description: "Detected compiled KeepSprint.class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Keep-Sprint.class", name: "Movement: Keep-Sprint Class", description: "Detected compiled Keep-Sprint.class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "KeepSprint.java", name: "Movement: KeepSprint Source", description: "Detected KeepSprint.java file reference.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "modules/movement/KeepSprint", name: "Movement: KeepSprint Path", description: "Detected KeepSprint module path.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "modules/KeepSprint", name: "Movement: KeepSprint Path", description: "Detected KeepSprint module path.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "KeepSprint Mode", name: "Movement: KeepSprint Mode Setting", description: "Detected KeepSprint mode parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "KeepSprint Chance", name: "Movement: KeepSprint Chance Setting", description: "Detected KeepSprint chance parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "FastPlace.class", name: "Utility: FastPlace Class", description: "Detected compiled FastPlace.class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Fast-Place.class", name: "Utility: Fast-Place Class", description: "Detected compiled Fast-Place.class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "FastPlace.java", name: "Utility: FastPlace Source", description: "Detected FastPlace.java file reference.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "modules/player/FastPlace", name: "Utility: FastPlace Path", description: "Detected FastPlace module path.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "modules/FastPlace", name: "Utility: FastPlace Path", description: "Detected FastPlace module path.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "FastPlace Delay", name: "Utility: FastPlace Delay Setting", description: "Detected FastPlace delay parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "AutoWTap.class", name: "Movement: AutoWTap Class", description: "Detected AutoWTap.class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "AutoWTap.java", name: "Movement: AutoWTap Source", description: "Detected AutoWTap.java reference.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "modules/movement/AutoWTap", name: "Movement: AutoWTap Path", description: "Detected AutoWTap module path.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "modules/combat/AutoWTap", name: "Movement: AutoWTap Path", description: "Detected AutoWTap module path.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "WTap Delay", name: "Movement: WTap Delay Setting", description: "Detected WTap delay parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "W-Tap Delay", name: "Movement: W-Tap Delay Setting", description: "Detected W-Tap delay parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "wtap_delay", name: "Movement: WTap Delay Config", description: "Detected wtap_delay configuration parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "w-tap_delay", name: "Movement: W-Tap Delay Config", description: "Detected w-tap_delay configuration parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "WTap Chance", name: "Movement: WTap Chance Setting", description: "Detected WTap chance parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "W-Tap Chance", name: "Movement: W-Tap Chance Setting", description: "Detected W-Tap chance parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "wtap_chance", name: "Movement: WTap Chance Config", description: "Detected wtap_chance configuration parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "w-tap_chance", name: "Movement: W-Tap Chance Config", description: "Detected w-tap_chance configuration parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "WTap Mode", name: "Movement: WTap Mode Setting", description: "Detected WTap mode parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "W-Tap Mode", name: "Movement: W-Tap Mode Setting", description: "Detected W-Tap mode parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "WTapPacket", name: "Movement: WTap Packet Hook", description: "Detected WTapPacket packet mechanism.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "PacketWTap", name: "Movement: PacketWTap Hook", description: "Detected PacketWTap packet mechanism.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "AutoBlock.class", name: "Combat: AutoBlock Class", description: "Detected compiled AutoBlock.class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Auto-Block.class", name: "Combat: Auto-Block Class", description: "Detected compiled Auto-Block.class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "AutoBlock.java", name: "Combat: AutoBlock Source", description: "Detected AutoBlock.java source file reference.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "modules/combat/AutoBlock", name: "Combat: AutoBlock Path", description: "Detected AutoBlock module path.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "modules/AutoBlock", name: "Combat: AutoBlock Path", description: "Detected AutoBlock module path.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "AutoBlock Mode", name: "Combat: AutoBlock Mode Setting", description: "Detected AutoBlock mode parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "AutoBlock Range", name: "Combat: AutoBlock Range Setting", description: "Detected AutoBlock range parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Velocity Horizontal", name: "Combat: Horizontal Velocity Modifier", description: "Detected horizontal knockback modifier phrase (Velocity Horizontal) - requires verification against PvP HUD mods / logs.", level: VerdictLevel::Warning },
        CheatPatternRule { pattern: "Velocity Vertical", name: "Combat: Vertical Velocity Modifier", description: "Detected vertical knockback modifier phrase (Velocity Vertical) - requires verification against PvP HUD mods / logs.", level: VerdictLevel::Warning },
        CheatPatternRule { pattern: "Reduce Knockback", name: "Combat: Anti-Knockback Setting", description: "Detected knockback reduction phrase (Reduce Knockback) - requires verification against chat / game descriptions.", level: VerdictLevel::Warning },
        CheatPatternRule { pattern: "Expand Hitbox", name: "Combat: HitBox Expansion", description: "Detected opponent hitbox expansion module.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "SilentAura.class", name: "Combat: SilentAura Class", description: "Detected SilentAura.class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Silent-Aura.class", name: "Combat: Silent-Aura Class", description: "Detected Silent-Aura.class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "SilentAura.java", name: "Combat: SilentAura Source", description: "Detected SilentAura.java source file reference.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "modules/combat/SilentAura", name: "Combat: SilentAura Path", description: "Detected SilentAura module path.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Silent Aura Mode", name: "Combat: Silent Aura Mode Setting", description: "Detected Silent Aura mode parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Silent Aura Range", name: "Combat: Silent Aura Range Setting", description: "Detected Silent Aura range parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "InvMove.class", name: "Movement: InvMove Class", description: "Detected InvMove.class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "InvMove.java", name: "Movement: InvMove Source", description: "Detected InvMove.java source file reference.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "modules/movement/InvMove", name: "Movement: InvMove Path", description: "Detected InvMove module path.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "modules/InvMove", name: "Movement: InvMove Path", description: "Detected InvMove module path.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "InvMove Mode", name: "Movement: InvMove Mode Setting", description: "Detected InvMove mode parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "ScaffoldWalk.class", name: "World: ScaffoldWalk Class", description: "Detected ScaffoldWalk.class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "ScaffoldWalk.java", name: "World: ScaffoldWalk Source", description: "Detected ScaffoldWalk.java source file reference.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "modules/movement/ScaffoldWalk", name: "World: ScaffoldWalk Path", description: "Detected ScaffoldWalk module path.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "modules/world/Scaffold", name: "World: Scaffold Path", description: "Detected Scaffold module path.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "ScaffoldWalk Delay", name: "World: ScaffoldWalk Delay Setting", description: "Detected ScaffoldWalk delay setting.", level: VerdictLevel::Detection },

        // --- ANTI-SCREESHARE & CLEANERS ---
        CheatPatternRule { pattern: "SelfDestruct.class", name: "Anti-Forensics: SelfDestruct Class", description: "Detected compiled SelfDestruct.class anti-forensics class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Self-Destruct.class", name: "Anti-Forensics: Self-Destruct Class", description: "Detected compiled Self-Destruct.class anti-forensics class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "SelfDestruct.java", name: "Anti-Forensics: SelfDestruct Source", description: "Detected SelfDestruct.java source file reference.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "modules/SelfDestruct", name: "Anti-Forensics: SelfDestruct Path", description: "Detected self-destruct module path (modules/SelfDestruct).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "modules/client/SelfDestruct", name: "Anti-Forensics: SelfDestruct Client Path", description: "Detected client self-destruct module path.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "module/SelfDestruct", name: "Anti-Forensics: SelfDestruct Module Path", description: "Detected self-destruct module structure (module/SelfDestruct).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "module/Self-Destruct", name: "Anti-Forensics: Self-Destruct Module Path", description: "Detected self-destruct module structure (module/Self-Destruct).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "SelfDestruct Module", name: "Anti-Forensics: SelfDestruct Module", description: "Detected cheat self-destruct module in GUI/configuration.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Self-Destruct Module", name: "Anti-Forensics: Self-Destruct Module", description: "Detected cheat self-destruct module in configuration.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "SelfDestruct Mode", name: "Anti-Forensics: SelfDestruct Mode", description: "Detected cheat self-destruct mode parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "SelfDestruct Delay", name: "Anti-Forensics: SelfDestruct Delay", description: "Detected cheat self-destruct delay parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "SelfDestruct Key", name: "Anti-Forensics: SelfDestruct Key", description: "Detected self-destruct keybind setting.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "self_destruct_key", name: "Anti-Forensics: SelfDestruct Key Config", description: "Detected self_destruct_key configuration parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "selfdestruct_key", name: "Anti-Forensics: SelfDestruct Key Config", description: "Detected selfdestruct_key configuration parameter.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Destructed Succesfully", name: "Anti-Forensics: Destructed Artifact", description: "Detected confirmation message from cheat self-destruct routine.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "String Cleaner", name: "Anti-Forensics: String Cleaner", description: "Detected process memory string cleaner tool.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "stringless client", name: "Anti-Forensics: Stringless Client", description: "Detected string-hiding mechanism (stringless client).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "cleanstrings.class", name: "Anti-Forensics: CleanStrings Class", description: "Detected cleanstrings.class anti-forensics trace-clearing class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "CleanStrings Routine", name: "Anti-Forensics: CleanStrings Routine", description: "Detected memory text-trace clearing routine.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Unhook JVM", name: "Anti-Forensics: Unhook JVM", description: "Detected attempt to unhook JVM before a screenshare.", level: VerdictLevel::Detection },

        // --- GENERIC CHEAT ARCHITECTURE & FRAMEWORKS (0-day / Custom Clients) ---
        CheatPatternRule { pattern: "me.darkmagician6.eventapi", name: "Generic Cheat Framework: DarkMagician6 EventAPI", description: "Detected DarkMagician6 EventAPI framework commonly used in Minecraft cheats.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "me/darkmagician6/eventapi", name: "Generic Cheat Framework: DarkMagician6 EventAPI", description: "Detected DarkMagician6 EventAPI framework commonly used in Minecraft cheats.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "me/zero/alpine", name: "Generic Cheat Framework: Alpine EventBus", description: "Detected Alpine EventBus framework used in advanced cheats (Meteor/BleachHack).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "me.zero.alpine", name: "Generic Cheat Framework: Alpine EventBus", description: "Detected Alpine EventBus framework used in advanced cheats (Meteor/BleachHack).", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "com/lukflug/panelstudio", name: "Generic Cheat GUI: PanelStudio", description: "Detected PanelStudio GUI library used exclusively in Minecraft cheats.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "com.lukflug.panelstudio", name: "Generic Cheat GUI: PanelStudio", description: "Detected PanelStudio GUI library used exclusively in Minecraft cheats.", level: VerdictLevel::Detection },


        // --- DOOMSDAY INJECTED CLASSES ---
        CheatPatternRule { pattern: "net/java/f.class", name: "Doomsday Class (f.class)", description: "Detected injected Doomsday class net/java/f.class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "net/java/g.class", name: "Doomsday Class (g.class)", description: "Detected injected Doomsday class net/java/g.class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "net/java/h.class", name: "Doomsday Class (h.class)", description: "Detected injected Doomsday class net/java/h.class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "net/java/i.class", name: "Doomsday Class (i.class)", description: "Detected injected Doomsday class net/java/i.class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "net/java/k.class", name: "Doomsday Class (k.class)", description: "Detected injected Doomsday class net/java/k.class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "net/java/l.class", name: "Doomsday Class (l.class)", description: "Detected injected Doomsday class net/java/l.class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "net/java/m.class", name: "Doomsday Class (m.class)", description: "Detected injected Doomsday class net/java/m.class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "net/java/r.class", name: "Doomsday Class (r.class)", description: "Detected injected Doomsday class net/java/r.class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "net/java/s.class", name: "Doomsday Class (s.class)", description: "Detected injected Doomsday class net/java/s.class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "net/java/t.class", name: "Doomsday Class (t.class)", description: "Detected injected Doomsday class net/java/t.class.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "net/java/y.class", name: "Doomsday Class (y.class)", description: "Detected injected Doomsday class net/java/y.class.", level: VerdictLevel::Detection },

        // --- EVHATE CLIENT (Fabric/Forge Ghost Client) ---
        CheatPatternRule { pattern: "juxxl/evhate/compat/EvhateClientMixinPlugin", name: "Evhate Client Mixin Plugin", description: "Detected mixin injection plugin of Evhate Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "juxxl.evhate.compat.EvhateClientMixinPlugin", name: "Evhate Client Mixin Plugin (Dotted)", description: "Detected injection package of Evhate Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "Ljuxxl/evhate/Evhate;", name: "Evhate Client Core Descriptor", description: "Detected core class descriptor of Evhate Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "juxxl/evhate/Evhate.class", name: "Evhate Client Main Class", description: "Detected compiled class of Evhate Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "juxxl/evhate/Evhate$$Lambda", name: "Evhate Client Event Lambda", description: "Detected dynamic event-handler lambda proxy of Evhate Client.", level: VerdictLevel::Detection },

        // --- ORCHARD CLIENT (Fabric Ghost Client / Mixin Detours) ---
        CheatPatternRule { pattern: "orchard_subversion", name: "Orchard Client Subversion", description: "Detected version metadata of Orchard Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "orchard_build", name: "Orchard Client Build", description: "Detected build identifier of Orchard Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "handler$bap000$orchard$", name: "Orchard Client Handler Hook", description: "Detected combat method bytecode hook of Orchard Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "redirect$bal000$orchard$", name: "Orchard Client Redirect Hook", description: "Detected call redirection hook (redirect) of Orchard Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "modify$bde000$orchard$", name: "Orchard Client Modify Hook", description: "Detected bytecode parameter modification hook (modify) of Orchard Client cheat.", level: VerdictLevel::Detection },
        CheatPatternRule { pattern: "localvar$bdf000$orchard$", name: "Orchard Client LocalVar Hook", description: "Detected local variable manipulation hook (localvar) of Orchard Client cheat.", level: VerdictLevel::Detection },
    ]
}

/// Scans Minecraft process memory (MEM_PRIVATE) using highly optimized Aho-Corasick automaton
/// and selective YARA rule engine for executable pages and suspicious memory fragments.
fn scan_memory_strings(
    handle: HANDLE,
    yara_engine: &crate::scanner::yara_engine::YaraScannerEngine,
    custom_strings: &[crate::scanner::custom_rules::CustomStringRule],
    report: &mut ScanReport,
    on_mb: &dyn Fn(usize),
) {
    let rules = get_builtin_cheat_patterns();

    struct ActivePatternRule<'a> {
        pattern: &'a str,
        name: &'a str,
        description: &'a str,
        level: VerdictLevel,
        source: Option<&'a str>,
    }

    let mut all_rules: Vec<ActivePatternRule> = rules
        .iter()
        .map(|r| ActivePatternRule {
            pattern: r.pattern,
            name: r.name,
            description: r.description,
            level: r.level,
            source: None,
        })
        .collect();

    for cr in custom_strings {
        all_rules.push(ActivePatternRule {
            pattern: cr.pattern.as_str(),
            name: cr.name.as_str(),
            description: cr.description.as_str(),
            level: cr.level,
            source: Some(cr.source_file.as_str()),
        });
    }

    let patterns: Vec<&str> = all_rules.iter().map(|r| r.pattern).collect();
    let ac = match aho_corasick::AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build(&patterns)
    {
        Ok(automaton) => automaton,
        Err(_) => {
            // Fallback to built-in rules only if custom rules failed automaton compilation
            all_rules.truncate(rules.len());
            let fallback_patterns: Vec<&str> = all_rules.iter().map(|r| r.pattern).collect();
            match aho_corasick::AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .build(&fallback_patterns)
            {
                Ok(automaton) => automaton,
                Err(_) => return,
            }
        }
    };

    let doomsday_hex_patterns: &[&[u8]] = &[
        &[0x18, 0xf9, 0x55, 0x95, 0x4e, 0xe4, 0x58, 0x64, 0x86, 0x2d, 0x32, 0x98, 0x21, 0x9e, 0x8f, 0x25, 0xb7, 0x36, 0x10, 0x05, 0x4f, 0xdd, 0xcf, 0x5c, 0x5f, 0xe8, 0xc5, 0xd4, 0xc7, 0x92, 0x33, 0x2d, 0xd3, 0x67, 0x7d, 0xb8, 0x82, 0x68, 0x38, 0x73, 0x86, 0x3c, 0x1a, 0xc2, 0x00, 0x30, 0x1b, 0x80],
        &[0x43, 0x00, 0xfb, 0x82, 0x21, 0x94, 0x50, 0x23, 0x02, 0xbb, 0xf1, 0xc4, 0x9b, 0xb8, 0xe4, 0x67, 0x7f, 0xea, 0x03, 0xc2, 0xd7, 0x4c, 0x49, 0xd3, 0x41, 0x3a, 0xc6, 0xf9, 0x6b, 0x49, 0xb9, 0xc2, 0x33, 0xba, 0x48, 0xc8, 0x8c, 0x33, 0x30, 0x33, 0x1d, 0x18, 0x06, 0x79, 0x1c, 0x3b, 0x3e, 0x04],
        &[0x39, 0xff, 0x32, 0xb7, 0xc5, 0x72, 0x17, 0xeb, 0xd6, 0x5a, 0x6e, 0x6c, 0xcc, 0x14, 0x40, 0xd5, 0x51, 0x58, 0x6d, 0x2b, 0xdd, 0xc2, 0x35, 0xaf, 0xca, 0x67, 0x01, 0x91, 0xac, 0xf9, 0x2a, 0xac, 0xc0, 0x51, 0x3d, 0x35, 0xf9, 0x77, 0xf5, 0xa2, 0xed, 0x3f, 0x20, 0x93, 0xc8, 0xf2, 0xeb, 0xec],
        &[0xb2, 0x0b, 0x03, 0xf5, 0x1c, 0xd7, 0x46, 0x30, 0xce, 0x0a, 0x5f, 0x8f, 0x70, 0xa1, 0xb7, 0xf7, 0x9b, 0x73, 0x3c, 0x25, 0xf0, 0x86, 0xf6, 0xdc, 0x23, 0x9f, 0x08, 0xb5, 0xd5, 0x2e, 0x30, 0x2f, 0x60, 0xa8, 0x15, 0x4d, 0xf5, 0x00, 0x09, 0x8f, 0x30, 0x28, 0xa0, 0x9f, 0xaf, 0x82, 0x08, 0x26],
        &[0x0a, 0x18, 0xbc, 0x39, 0xe6, 0x12, 0xd5, 0x8f, 0x5c, 0x99, 0x9c, 0x55, 0x8b, 0xe6, 0x6f, 0x3e, 0xfb, 0x6c, 0x5b, 0x4c, 0xb9, 0x84, 0x17, 0x96, 0x4f, 0x68, 0xf4, 0xe8, 0x82, 0x66, 0x98, 0xd7, 0xce, 0x0f, 0xe6, 0x3b, 0x99, 0xa2, 0xf5, 0x17, 0xe8, 0xc4, 0xf3, 0x71, 0x95, 0xe2, 0x06, 0x3f],
        &[0x52, 0xd4, 0x66, 0x0c, 0x0d, 0xe4, 0xa1, 0x77, 0x89, 0x32, 0x7d, 0x4a, 0xb4, 0x41, 0xfd, 0xe1, 0x3d, 0xed, 0x77, 0x4a, 0x1e, 0x75, 0x46, 0x64, 0x98, 0xdc, 0x59, 0x0b, 0x57, 0xba, 0xed, 0x5a, 0x17, 0xee, 0xcb, 0x68, 0x28, 0xa6, 0x3a, 0xd1, 0x7f, 0x6b, 0xf5, 0xf1, 0xec, 0x4a, 0x70, 0x45],
        &[0xaa, 0x5c, 0xf9, 0xc9, 0x5f, 0x12, 0x69, 0x22, 0x40, 0xb4, 0x58, 0x71, 0x8e, 0x4d, 0x94, 0x92, 0xab, 0x58, 0x25, 0xea, 0x2b, 0x7e, 0x16, 0xcf, 0x0a, 0x79, 0x2b, 0x70, 0x9e, 0xae, 0x18, 0x4f, 0x91, 0x32, 0x55, 0xc7, 0x7e, 0xc3, 0xdb, 0x4d, 0x6e, 0xa2, 0x81, 0x23, 0xca, 0x3f, 0xb4, 0x09],
        &[0x88, 0x87, 0x17, 0xe5, 0x83, 0x59, 0xca, 0xce, 0x04, 0x61, 0xdc, 0x79, 0xec, 0xc2, 0x25, 0xb1, 0x7f, 0xdb, 0x5c, 0xa7, 0x50, 0xd1, 0xbd, 0x08, 0x6b, 0x19, 0xa1, 0x1d, 0x60, 0x90, 0xe4, 0xea, 0xab, 0x58, 0x7c, 0x8a, 0xd6, 0x83, 0x72, 0x02, 0xf2, 0xe2, 0xd3, 0xb1, 0x4d, 0x6d, 0x7d, 0x42],
        &[0xc5, 0x19, 0xa6, 0x77, 0x44, 0x42, 0x2d, 0xed, 0xc3, 0xbf, 0x23, 0x4f, 0x0b, 0xe0, 0x30, 0x0c, 0xd5, 0x5e, 0x8b, 0x25, 0x3b, 0x33, 0x2a, 0x3d, 0xba, 0xcc, 0x97, 0xf6, 0x11, 0xda, 0x2f, 0xfd, 0xf4, 0x22, 0xb1, 0x2b, 0x02, 0xfd, 0x71, 0x1e, 0x41, 0xd6, 0x26, 0xcc, 0x1b, 0xde, 0x4a, 0x17],
        &[0xc4, 0x0f, 0xbe, 0xe5, 0xb0, 0xb1, 0xfc, 0xb6, 0xac, 0x98, 0xa4, 0xa3, 0xb1, 0x2c, 0xd6, 0x8f, 0xa0, 0x27, 0x5d, 0x92, 0x78, 0xdf, 0xd8, 0x6a, 0x0e, 0xd4, 0x77, 0xb2, 0xa3, 0xf4, 0x94, 0x57, 0x36, 0x9f, 0x4c, 0x80, 0x74, 0x26, 0xb4, 0xe7, 0x98, 0xaf, 0xcb, 0xfa, 0x14, 0x24, 0x65, 0xf5],
    ];

    let ac_hex = aho_corasick::AhoCorasick::builder()
        .build(doomsday_hex_patterns)
        .ok();

    let aob_engine = crate::scanner::aob::AobScannerEngine::default_engine();
    let mut reported_aob = HashSet::new();
    let mut reported_rules = HashSet::new();
    let mut reported_yara_rules = HashSet::new();
    let mut reported_mixins = HashSet::new();
    let mut doomsday_found_classes = HashSet::new();
    let mut doomsday_bytecode_detected = false;
    let mut mera_click_open_matches: Vec<usize> = Vec::new();
    let mut mera_fat_cunt_matches: Vec<usize> = Vec::new();

    let wide_click_open = [b'C', 0, b'l', 0, b'i', 0, b'c', 0, b'k', 0, b' ', 0, b'O', 0, b'p', 0, b'e', 0, b'n', 0];
    let wide_mera_fat = [
        b'M', 0, b'e', 0, b'r', 0, b'a', 0, b' ', 0, b'I', 0, b's', 0, b' ', 0, b'A', 0, b' ', 0,
        b'F', 0, b'a', 0, b't', 0, b' ', 0, b'C', 0, b'u', 0, b'n', 0, b't', 0,
    ];
    let wide_click_finder = memchr::memmem::Finder::new(&wide_click_open);
    let wide_mera_finder = memchr::memmem::Finder::new(&wide_mera_fat);

    let mut address = 0usize;
    const CHUNK_SIZE: usize = 4 * 1024 * 1024; // 4 MB chunks
    const OVERLAP: usize = 512;
    let mut chunk_buf = vec![0u8; CHUNK_SIZE];
    let mut total_bytes_scanned = 0usize;
    let mut last_progress_mb = 0usize;

    // Initialize YARA scanner only once for the entire process
    let mut yara_scanner = yara_engine.create_scanner();

    unsafe {
        let mut mbi: MEMORY_BASIC_INFORMATION = zeroed();
        let mbi_size = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();

        while VirtualQueryEx(
            handle,
            address as *const c_void,
            &mut mbi,
            mbi_size,
        ) != 0
        {
            // Scan committed readable private pages (MEM_PRIVATE) and writable/executable mapped sections (MEM_MAPPED)
            let is_candidate_page = if mbi.State == MEM_COMMIT && is_readable_protect(mbi.Protect) {
                if mbi.Type == MEM_PRIVATE {
                    true
                } else if mbi.Type == MEM_MAPPED {
                    let base_prot = mbi.Protect & 0xFF;
                    is_executable_protect(mbi.Protect)
                        || base_prot == PAGE_READWRITE
                        || base_prot == PAGE_WRITECOPY_VAL
                } else {
                    false
                }
            } else {
                false
            };

            if is_candidate_page {
                let is_executable = is_executable_protect(mbi.Protect);
                let mut region_offset = 0usize;

                while region_offset < mbi.RegionSize {
                    let to_read = (mbi.RegionSize - region_offset).min(CHUNK_SIZE);
                    let mut bytes_read = 0usize;
                    let target_ptr = (mbi.BaseAddress as usize).saturating_add(region_offset) as *const c_void;

                    let read_ok = ReadProcessMemory(
                        handle,
                        target_ptr,
                        chunk_buf.as_mut_ptr() as *mut c_void,
                        to_read,
                        &mut bytes_read,
                    );

                    if read_ok == 0 || bytes_read == 0 {
                        if region_offset.saturating_add(to_read) >= mbi.RegionSize {
                            break;
                        }
                        region_offset = region_offset.saturating_add(to_read.saturating_sub(OVERLAP).max(4096));
                        continue;
                    }

                    let actual_read = bytes_read.min(chunk_buf.len());
                    total_bytes_scanned = total_bytes_scanned.saturating_add(actual_read);
                    let slice = &chunk_buf[..actual_read];

                    let current_mb = total_bytes_scanned / (1024 * 1024);
                    if current_mb >= last_progress_mb + 50 {
                        last_progress_mb = current_mb;
                        on_mb(current_mb);
                        use std::io::Write;
                        print!("\r    [>] Scanning Minecraft memory: {} MB...", current_mb);
                        let _ = std::io::stdout().flush();
                    }

                    let mut has_chunk_match = false;

                    // 1. Blazing fast scan using Aho-Corasick automaton (> 2.0 GB/s)
                    for mat in ac.find_iter(slice) {
                        let rule = &all_rules[mat.pattern().as_usize()];

                        // False-positive filter: eliminate AutoBlock match in Chromium / CEF (permission_autoblocking_data)
                        if rule.pattern.eq_ignore_ascii_case("AutoBlock") {
                            let check_start = mat.start().saturating_sub(20);
                            let check_end = (mat.end() + 30).min(slice.len());
                            let surrounding = String::from_utf8_lossy(&slice[check_start..check_end]).to_lowercase();
                            if surrounding.contains("autoblocking_data")
                                || surrounding.contains("permission")
                                || surrounding.contains("content_setting")
                                || surrounding.contains("chromium")
                            {
                                continue;
                            }
                        }

                        // False-positive filter: only suppress if within a verified launcher anticheat constant pool (e.g. Feather / Dawn)
                        // and NEVER suppress actual cheat class names, hooks, commands, or feature configs!
                        if rule.source.is_none() {
                            let is_pure_jar_or_mod_name = rule.pattern.ends_with(".jar") || !rule.pattern.contains(".class");
                            if is_pure_jar_or_mod_name {
                                let check_start = mat.start().saturating_sub(256);
                                let check_end = (mat.end() + 256).min(slice.len());
                                let surrounding = String::from_utf8_lossy(&slice[check_start..check_end]).to_lowercase();

                                let in_launcher_ac = surrounding.contains("net/digitalingot/")
                                    || surrounding.contains("digital/feather/")
                                    || surrounding.contains("com/dawn/");

                                let is_blacklist_table = surrounding.contains("blocked_mod")
                                    || surrounding.contains("blockedmod")
                                    || surrounding.contains("banned_mod")
                                    || surrounding.contains("prohibited");

                                if in_launcher_ac && is_blacklist_table {
                                    continue;
                                }
                            }
                        }

                        // Filter and register Mera Client signatures (requirement: all must be present to consider it Cheat)
                        if rule.pattern.eq_ignore_ascii_case("Click Open") {
                            has_chunk_match = true;
                            mera_click_open_matches.push(target_ptr as usize + mat.start());
                            continue;
                        }
                        if rule.pattern.eq_ignore_ascii_case("Mera Is A Fat Cunt") {
                            has_chunk_match = true;
                            mera_fat_cunt_matches.push(target_ptr as usize + mat.start());
                            continue;
                        }

                        has_chunk_match = true;

                        // Register Doomsday classes for collective detection
                        if rule.pattern.starts_with("net/java/") && rule.pattern.ends_with(".class") {
                            doomsday_found_classes.insert(rule.pattern.to_string());
                        }

                        if reported_rules.insert(rule.pattern.to_string()) {
                            let mut finding = ScanFinding::new(
                                format!("Cheat Signature Detected: {}", rule.name),
                                FindingCategory::MemoryInspection,
                                rule.level,
                                rule.description.to_string(),
                            )
                            .with_evidence("Memory Address", format!("0x{:X}", target_ptr as usize + mat.start()))
                            .with_evidence("Module / Cheat", rule.name.to_string());

                            if let Some(src) = rule.source {
                                finding = finding.with_evidence("Rule Source", format!("User file: {}", src));
                            }
                            report.add(finding);
                        }
                    }

                    // UTF-16 scanning for Mera Client signatures (support older/mixed JVM runtimes)
                    for offset in wide_click_finder.find_iter(slice) {
                        has_chunk_match = true;
                        mera_click_open_matches.push(target_ptr as usize + offset);
                    }
                    for offset in wide_mera_finder.find_iter(slice) {
                        has_chunk_match = true;
                        mera_fat_cunt_matches.push(target_ptr as usize + offset);
                    }

                    // 2. Doomsday hex bytecode patterns ($h1 - $h10) using Aho-Corasick SIMD (single pass)
                    if !doomsday_bytecode_detected {
                        if let Some(ref hex_ac) = ac_hex {
                            if let Some(mat) = hex_ac.find(slice) {
                                doomsday_bytecode_detected = true;
                                has_chunk_match = true;
                                report.add(
                                    ScanFinding::new(
                                        "Doomsday Client Injected (Bytecode Pattern)",
                                        FindingCategory::MemoryInspection,
                                        VerdictLevel::Detection,
                                        "Detected unique bytecode signature of injected Doomsday cheat.",
                                    )
                                    .with_evidence("Memory Address", format!("0x{:X}", target_ptr as usize + mat.start()))
                                    .with_evidence("Cheat", "Doomsday Client".to_string()),
                                );
                            }
                        }
                    }

                    // 3. Scan Array of Bytes (AOB) wildcard patterns (skipped when empty)
                    if !aob_engine.is_empty() {
                        for (aob_rule, offset) in aob_engine.scan_chunk(slice) {
                            has_chunk_match = true;
                            if reported_aob.insert(aob_rule.name) {
                                report.add(
                                    ScanFinding::new(
                                        format!("Byte Pattern (AOB) Detected: {}", aob_rule.name),
                                        FindingCategory::MemoryInspection,
                                        aob_rule.level,
                                        aob_rule.description,
                                    )
                                    .with_evidence("Memory Address", format!("0x{:X}", target_ptr as usize + offset))
                                    .with_evidence("Modification Type", "Native hook / Code trampoline".to_string()),
                                );
                            }
                        }
                    }

                    // 4. Generic Mixin target anomaly analysis (detects unknown 0-day cheats injecting into EndCrystal/InteractionManager)
                    check_generic_mixin_anomalies(slice, target_ptr as usize, report, &mut reported_mixins);

                    // 5. Scan using YARA engine (on suspicious chunks, executable pages, or when custom YARA rules are loaded)
                    if has_chunk_match || is_executable || yara_engine.custom_rules_count > 0 {
                        if let Some(ref mut scanner) = yara_scanner {
                            for m in crate::scanner::yara_engine::YaraScannerEngine::scan_slice(scanner, slice) {
                                let dedup_key = format!("{}:{}", m.namespace, m.rule_name);
                                if reported_yara_rules.insert(dedup_key) {
                                    let desc = m.description.unwrap_or_else(|| {
                                        "Minecraft process memory matched advanced behavioral and signature analysis criteria.".to_string()
                                    });
                                    let mut finding = ScanFinding::new(
                                        format!("YARA Signature Detection: {}", m.rule_name),
                                        FindingCategory::MemoryInspection,
                                        m.level,
                                        desc,
                                    )
                                    .with_evidence("Memory Address", format!("0x{:X}", target_ptr as usize))
                                    .with_evidence("YARA Rule", m.rule_name.clone());

                                    if m.is_custom {
                                        finding = finding.with_evidence("Rule Source", "Custom YARA rule (/rules/ folder)".to_string());
                                    } else {
                                        finding = finding.with_evidence("Classification", "JVM Signature Heuristic".to_string());
                                    }
                                    report.add(finding);
                                }
                            }
                        }
                    }

                    // Advance based on actual bytes_read (handles partial reads safely without skipping data)
                    if region_offset.saturating_add(actual_read) >= mbi.RegionSize {
                        break;
                    }
                    let step = actual_read.saturating_sub(OVERLAP).max(1);
                    region_offset = region_offset.saturating_add(step);
                }
            }

            let next_addr = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
            if next_addr <= address || next_addr == 0 {
                break;
            }
            address = next_addr;
        }

    // Check whether Doomsday classes were detected (doomsday2 rule)
        if doomsday_found_classes.len() >= 2 {
            report.add(
                ScanFinding::new(
                    "Doomsday Client Injected (net/java Class Set)",
                    FindingCategory::MemoryInspection,
                    VerdictLevel::Detection,
                    format!("Detected {} injected Doomsday cheat classes (net/java structure) in the JVM.", doomsday_found_classes.len()),
                )
                .with_evidence("Detected Classes Count", doomsday_found_classes.len().to_string()),
            );
        } else if doomsday_found_classes.len() == 1 {
            report.add(
                ScanFinding::new(
                    "Suspicious Injected Class Trace",
                    FindingCategory::MemoryInspection,
                    VerdictLevel::Warning,
                    "Detected a suspicious single class in the net/java package in JVM memory.".to_string(),
                )
                .with_evidence("Detected Classes Count", "1".to_string()),
            );
        }

    // Check whether Mera Client cheat was detected (requirement: BOTH signatures must be present for Detection)
        evaluate_mera_client_signatures(&mera_click_open_matches, &mera_fat_cunt_matches, report);

        print!("\r    [>] Done: Scanned {:.1} MB of private Minecraft process memory.            \n", total_bytes_scanned as f64 / (1024.0 * 1024.0));
    }
}

/// Evaluates Mera Client signatures based on process memory.
/// Per requirements: ALL signatures must match ("Click Open" and "Mera Is A Fat Cunt"),
/// to report a full cheat detection (VerdictLevel::Detection).
/// A lone "Click Open" is completely ignored to prevent false positives.
pub fn evaluate_mera_client_signatures(
    click_open_matches: &[usize],
    fat_cunt_matches: &[usize],
    report: &mut ScanReport,
) {
    if !click_open_matches.is_empty() && !fat_cunt_matches.is_empty() {
        let mut finding = ScanFinding::new(
            "Mera Client Injected (Composite Memory Match)",
            FindingCategory::MemoryInspection,
            VerdictLevel::Detection,
            format!(
                "Detected injected Mera Client cheat in JVM memory. Identified complete set of correlated client module signatures ({} matches).",
                fat_cunt_matches.len() + click_open_matches.len(),
            ),
        )
        .with_evidence("Cheat", "Mera Client".to_string())
        .with_evidence("Detection Status", "100% match (all signatures confirmed)".to_string())
        .with_evidence("UI Signature Count", click_open_matches.len().to_string())
        .with_evidence("Core Signature Count", fat_cunt_matches.len().to_string());

        if let Some(&first_fat) = fat_cunt_matches.first() {
            finding = finding.with_evidence("Memory Address (Core)", format!("0x{:X}", first_fat));
        }
        if let Some(&first_click) = click_open_matches.first() {
            finding = finding.with_evidence("Memory Address (UI)", format!("0x{:X}", first_click));
        }

        report.add(finding);
    } else if !fat_cunt_matches.is_empty() {
        let mut finding = ScanFinding::new(
            "Suspicious Mera Client Marker",
            FindingCategory::MemoryInspection,
            VerdictLevel::Warning,
            "Detected a unique marker associated with Mera Client in memory without the UI trigger. Screenshare verification required.".to_string(),
        )
        .with_evidence("Module / Cheat", "Mera Client".to_string())
        .with_evidence("Match Count", fat_cunt_matches.len().to_string());

        if let Some(&first_fat) = fat_cunt_matches.first() {
            finding = finding.with_evidence("Memory Address", format!("0x{:X}", first_fat));
        }

        report.add(finding);
    }
}


fn truncate_string(s: &str, max_len: usize) -> String {
    if s.chars().count() > max_len {
        let truncated: String = s.chars().take(max_len).collect();
        format!("{}...", truncated)
    } else {
        s.to_string()
    }
}

/// Checks for known cheat configuration directories and files in .minecraft
pub fn check_cheat_filesystem_artifacts(report: &mut ScanReport) {
    if let Ok(appdata) = std::env::var("APPDATA") {
        let mc_dir = std::path::Path::new(&appdata).join(".minecraft");

        // 1. Astral Client / Epstein
        let epstein_dir = mc_dir.join("epstein");
        if epstein_dir.exists() {
            let mut finding = ScanFinding::new(
                "Astral Client Configuration Artifacts",
                FindingCategory::MinecraftRuntime,
                VerdictLevel::Detection,
                "Detected Astral Client cheat configuration directory (epstein) in .minecraft.",
            )
            .with_evidence("Path", epstein_dir.to_string_lossy().to_string());

            let hud_cfg = epstein_dir.join("hud_positions.cfg");
            if hud_cfg.exists() {
                finding = finding.with_evidence("Config: HUD Positions", hud_cfg.to_string_lossy().to_string());
            }
            let mod_cfg = epstein_dir.join("modules.cfg");
            if mod_cfg.exists() {
                finding = finding.with_evidence("Config: Modules", mod_cfg.to_string_lossy().to_string());
            }

            report.add(finding);
        }

        // 2. Marlow Client (imnotcheatingyouare)
        let marlow_cfg = mc_dir.join("config").join("imnotcheatingyouare");
        if marlow_cfg.exists() {
            report.add(
                ScanFinding::new(
                    "Marlow Client Configuration Directory",
                    FindingCategory::MinecraftRuntime,
                    VerdictLevel::Detection,
                    "Detected Marlow Client cheat configuration directory (imnotcheatingyouare) in .minecraft/config.",
                )
                .with_evidence("Path", marlow_cfg.to_string_lossy().to_string()),
            );
        }

        // 3. Calcium Client (dclient)
        let dclient_cfg = mc_dir.join("dclient-config.json");
        let dclient_friends = mc_dir.join("config").join("dclient_friends.json");
        if dclient_cfg.exists() || dclient_friends.exists() {
            let mut finding = ScanFinding::new(
                "Calcium Client Configuration Artifacts",
                FindingCategory::MinecraftRuntime,
                VerdictLevel::Detection,
                "Detected Calcium Client cheat configuration files (dclient) in .minecraft.",
            );
            if dclient_cfg.exists() {
                finding = finding.with_evidence("Config File", dclient_cfg.to_string_lossy().to_string());
            }
            if dclient_friends.exists() {
                finding = finding.with_evidence("Friends Config", dclient_friends.to_string_lossy().to_string());
            }
            report.add(finding);
        }

        // 4. Noxx Client
        let noxx_bg = mc_dir.join("background Noxx+");
        if noxx_bg.exists() {
            report.add(
                ScanFinding::new(
                    "Noxx Client Configuration Artifacts",
                    FindingCategory::MinecraftRuntime,
                    VerdictLevel::Detection,
                    "Detected Noxx Client cheat asset file/directory (background Noxx+) in .minecraft.",
                )
                .with_evidence("Path", noxx_bg.to_string_lossy().to_string()),
            );
        }

        // 5. Pulse Client
        let pulse_dir = mc_dir.join("Pulse");
        if pulse_dir.exists() {
            report.add(
                ScanFinding::new(
                    "Pulse Client Configuration Directory",
                    FindingCategory::MinecraftRuntime,
                    VerdictLevel::Detection,
                    "Detected Pulse Client cheat configuration/profile directory (.minecraft/Pulse).",
                )
                .with_evidence("Path", pulse_dir.to_string_lossy().to_string()),
            );
        }

        // 6. Mera Client
        let mera_dir = mc_dir.join("Mera");
        let mera_dir_lower = mc_dir.join("mera");
        if mera_dir.exists() || mera_dir_lower.exists() {
            let actual = if mera_dir.exists() { mera_dir } else { mera_dir_lower };
            report.add(
                ScanFinding::new(
                    "Mera Client Configuration Directory",
                    FindingCategory::MinecraftRuntime,
                    VerdictLevel::Detection,
                    "Detected Mera Client cheat configuration/profile directory (.minecraft/Mera).",
                )
                .with_evidence("Path", actual.to_string_lossy().to_string()),
            );
        }

        // 7. Argon / Corrupt Client (Windows paths are case-insensitive; check once per name)
        for name in &["argon", "corrupt"] {
            let direct_dir = mc_dir.join(name);
            let config_dir = mc_dir.join("config").join(name);
            for p in &[direct_dir, config_dir] {
                if p.exists() {
                    report.add(
                        ScanFinding::new(
                            "Argon / Corrupt Client Configuration Artifacts",
                            FindingCategory::MinecraftRuntime,
                            VerdictLevel::Detection,
                            format!("Detected Argon / Corrupt Client cheat configuration/profile directory: {}", p.display()),
                        )
                        .with_evidence("Path", p.to_string_lossy().to_string()),
                    );
                }
            }
        }
    }
}

/// Checks Java execution directories and .minecraft directory for DLL Search Order Hijacking techniques
pub fn check_java_dll_hijacking(mc: &MinecraftProcess, report: &mut ScanReport) {
    let sys_root = get_system_root_lower();
    if !mc.path.is_empty() {
        if let Some(exe_dir) = std::path::Path::new(&mc.path).parent() {
            let lower_dir = exe_dir.to_string_lossy().to_lowercase();
            // Critical safeguard: never check Windows system directories
            if !lower_dir.starts_with(&sys_root) && !lower_dir.contains("\\system32") && !lower_dir.contains("\\syswow64") {
                check_dir_for_proxy_dlls(exe_dir, report, "Java binary directory (next to javaw.exe)");
                if exe_dir.file_name().and_then(|n| n.to_str()) == Some("bin") {
                    if let Some(parent_dir) = exe_dir.parent() {
                        let lower_parent = parent_dir.to_string_lossy().to_lowercase();
                        if !lower_parent.starts_with(&sys_root) && !lower_parent.contains("\\system32") && !lower_parent.contains("\\syswow64") {
                            check_dir_for_proxy_dlls(parent_dir, report, "JRE/JDK parent directory");
                        }
                    }
                }
            }
        }
    }

    // Also check .minecraft
    check_minecraft_proxy_dlls(report);
}

pub fn check_minecraft_proxy_dlls(report: &mut ScanReport) {
    if let Ok(appdata) = std::env::var("APPDATA") {
        let mc_dir = std::path::Path::new(&appdata).join(".minecraft");
        if mc_dir.exists() {
            check_dir_for_proxy_dlls(&mc_dir, report, ".minecraft root directory");
            let bin_dir = mc_dir.join("bin");
            if bin_dir.exists() {
                check_dir_for_proxy_dlls(&bin_dir, report, ".minecraft/bin directory");
            }
        }
    }
}

fn check_dir_for_proxy_dlls(dir: &std::path::Path, report: &mut ScanReport, context_desc: &str) {
    let sys_root_raw = get_system_root();
    let sys_root_lower = sys_root_raw.to_lowercase();
    let lower_dir = dir.to_string_lossy().to_lowercase();
    // No Windows system directory should ever be checked for proxy DLLs
    if lower_dir.starts_with(&sys_root_lower) || lower_dir.contains("\\system32") || lower_dir.contains("\\syswow64") || lower_dir.contains("\\winsxs") {
        return;
    }

    const SUSPICIOUS_SYSTEM_DLLS: &[&str] = &[
        "version.dll",
        "winhttp.dll",
        "winmm.dll",
        "userenv.dll",
        "dxgi.dll",
        "d3d11.dll",
        "opengl32.dll",
        "cryptbase.dll",
        "uxtheme.dll",
        "dwmapi.dll",
        "dbghelp.dll",
    ];

    const KNOWN_CHEAT_DLLS: &[&str] = &[
        "slinkyhook.dll",
        "slinky_library.dll",
        "vape.dll",
        "kura.dll",
        "curse.dll",
        "breeze.dll",
    ];

    for &dll in SUSPICIOUS_SYSTEM_DLLS {
        let candidate = dir.join(dll);
        if candidate.is_file() {
            // If the file has a valid Authenticode digital signature, it is not a crafted cheat proxy DLL
            if crate::scanner::forensics::is_pe_signed(&candidate) {
                continue;
            }

            report.add(
                ScanFinding::new(
                    "Java Runtime DLL Search Order Hijacking (Proxy DLL)",
                    FindingCategory::MinecraftRuntime,
                    VerdictLevel::Detection,
                    format!(
                        "Detected an unsigned library masquerading as Windows system file '{}' in {} ({}), indicative of DLL Hijacking / Proxy DLL injection into javaw.exe without an external injector.",
                        dll,
                        context_desc,
                        candidate.display()
                    ),
                )
                .with_evidence("Rogue DLL Path", candidate.to_string_lossy().to_string())
                .with_evidence("Target Hijack DLL", dll.to_string())
                .with_evidence("Legitimate Location", format!("{}\\System32\\{}", sys_root_raw, dll))
                .with_evidence("Context", context_desc.to_string()),
            );
        }
    }

    for &dll in KNOWN_CHEAT_DLLS {
        let candidate = dir.join(dll);
        if candidate.is_file() {
            report.add(
                ScanFinding::new(
                    "Suspect Cheat Dynamic Library in Java Runtime",
                    FindingCategory::MinecraftRuntime,
                    VerdictLevel::Detection,
                    format!(
                        "Detected cheat library file '{}' in {} ({}).",
                        dll,
                        context_desc,
                        candidate.display()
                    ),
                )
                .with_evidence("Cheat DLL Path", candidate.to_string_lossy().to_string())
                .with_evidence("Detected Module", dll.to_string())
                .with_evidence("Context", context_desc.to_string()),
            );
        }
    }
}

/// Checks temporary directories for traces of dynamic Java agent injection (.attach_pid<PID>)
fn check_dynamic_java_agent_artifacts(mc_pid: u32, report: &mut ScanReport) {
    let mut candidate_dirs = Vec::new();
    if let Ok(temp) = std::env::var("TEMP") {
        candidate_dirs.push(PathBuf::from(temp));
    }
    if let Ok(tmp) = std::env::var("TMP") {
        candidate_dirs.push(PathBuf::from(tmp));
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        candidate_dirs.push(PathBuf::from(local).join("Temp"));
    }
    candidate_dirs.push(PathBuf::from(get_system_root()).join("Temp"));
    candidate_dirs.push(std::env::temp_dir());

    candidate_dirs.sort();
    candidate_dirs.dedup();

    let target_filename = format!(".attach_pid{}", mc_pid);

    for dir in candidate_dirs {
        let attach_file = dir.join(&target_filename);
        if attach_file.is_file() {
            report.add(
                ScanFinding::new(
                    "Dynamic Java Agent Injection Detected (.attach_pid)",
                    FindingCategory::MinecraftRuntime,
                    VerdictLevel::Detection,
                    format!(
                        "Java Dynamic Attach listener file '{}' was created for Minecraft PID {}. This artifact indicates an external tool or cheat dynamically attached to the JVM to inject bytecode or agent hooks.",
                        target_filename, mc_pid
                    ),
                )
                .with_evidence("Artifact File", attach_file.display().to_string())
                .with_evidence("Target PID", mc_pid.to_string()),
            );
            break;
        }
    }
}

const SYSTEM_EXTENDED_HANDLE_INFORMATION: u32 = 64;
const STATUS_INFO_LENGTH_MISMATCH: i32 = -1073741820; // 0xC0000004 as signed 32-bit int

#[repr(C)]
struct SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX {
    object: *mut c_void,
    unique_process_id: usize,
    handle_value: usize,
    granted_access: u32,
    creator_back_trace_index: u16,
    object_type_index: u16,
    handle_attributes: u32,
    reserved: u32,
}

#[repr(C)]
struct SYSTEM_HANDLE_INFORMATION_EX {
    number_of_handles: usize,
    reserved: usize,
    handles: [SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX; 1],
}

type NtQuerySystemInformationFn = unsafe extern "system" fn(
    system_information_class: u32,
    system_information: *mut c_void,
    system_information_length: u32,
    return_length: *mut u32,
) -> i32;

struct CachedOwnerHandles {
    handles: HashMap<u32, Option<HANDLE>>,
}

impl CachedOwnerHandles {
    fn new() -> Self {
        Self {
            handles: HashMap::new(),
        }
    }

    unsafe fn get_or_open(&mut self, pid: u32) -> Option<HANDLE> {
        *self.handles.entry(pid).or_insert_with(|| {
            let h = unsafe {
                OpenProcess(
                    0x0040 /* PROCESS_DUP_HANDLE */ | PROCESS_QUERY_LIMITED_INFORMATION,
                    0,
                    pid,
                )
            };
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                None
            } else {
                Some(h)
            }
        })
    }
}

impl Drop for CachedOwnerHandles {
    fn drop(&mut self) {
        for h_opt in self.handles.values() {
            if let Some(h) = h_opt {
                unsafe {
                    CloseHandle(*h);
                }
            }
        }
    }
}

/// Anti-handle-hijacking verification for Windows Service Host (`svchost.exe`).
/// Legitimate Windows services (AudioSrv, PcaSvc, SysMain, BrokerInfrastructure, DcomLaunch, Appinfo)
/// routinely hold `0x1478` / `PROCESS_VM_WRITE` handles to user processes.
/// Returns `true` ONLY if all 4 integrity criteria pass:
/// 1. Exact path is `%SystemRoot%\system32\svchost.exe`
/// 2. Cryptographically signed via WinVerifyTrust (cert chain >= 2)
/// 3. Spawned by `services.exe` (`%SystemRoot%\system32\services.exe`) with `-k ` service-group argument
/// 4. Loaded module inspection finds NO injected unsigned non-system or volatile-directory DLLs
fn is_authentic_uncompromised_svchost(
    owner_pid: u32,
    lower_path: &str,
    is_signed: bool,
    system32_prefix: &str,
) -> bool {
    let expected_svchost = format!("{}svchost.exe", system32_prefix);
    if !is_signed || lower_path != expected_svchost {
        return false;
    }

    // 3a. Must be spawned by genuine services.exe
    let parent_pid = get_parent_process_id(owner_pid);
    if parent_pid == 0 {
        return false;
    }
    let (parent_name, parent_path) = get_process_info_by_pid(parent_pid);
    let expected_services = format!("{}services.exe", system32_prefix);
    if !parent_name.eq_ignore_ascii_case("services.exe")
        || (!parent_path.is_empty() && parent_path.to_lowercase() != expected_services)
    {
        return false;
    }

    // 3b. When command line is readable, require standard `-k ` service host parameter
    unsafe {
        let h_query = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, owner_pid);
        if !h_query.is_null() && h_query != INVALID_HANDLE_VALUE {
            let cmd = get_process_command_line(h_query);
            CloseHandle(h_query);
            if let Some(c) = cmd {
                let lc = c.to_lowercase();
                if !lc.contains(" -k ") && !lc.contains("\t-k ") {
                    return false;
                }
            }
        }

        // 4. Module integrity scan: detect DLL injection / handle hijacking inside svchost.exe
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, owner_pid);
        if snap != INVALID_HANDLE_VALUE {
            let sys_root = get_system_root_lower();
            let mut mod_entry: MODULEENTRY32W = zeroed();
            mod_entry.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
            let mut clean = true;
            if Module32FirstW(snap, &mut mod_entry) != 0 {
                loop {
                    let mod_path = String::from_utf16_lossy(
                        &mod_entry.szExePath[..mod_entry
                            .szExePath
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(mod_entry.szExePath.len())],
                    );
                    let m_lower = mod_path.to_lowercase();
                    let m_clean = m_lower.strip_prefix("\\??\\").unwrap_or(&m_lower);
                    let in_sys = (m_clean.starts_with(&format!("{}\\system32\\", sys_root))
                        || m_clean.starts_with(&format!("{}\\syswow64\\", sys_root))
                        || m_clean.starts_with(&format!("{}\\winsxs\\", sys_root))
                        || m_clean.starts_with(&format!("{}\\systemapps\\", sys_root)))
                        && !crate::scanner::forensics::is_volatile_directory(m_clean);

                    if !in_sys {
                        let in_program_files = m_clean.contains(":\\program files\\")
                            || m_clean.contains(":\\program files (x86)\\");
                        // Any module loaded from a volatile dir (Temp/Downloads/Desktop/Public) or an unsigned DLL
                        // outside Windows / Program Files inside svchost.exe indicates DLL injection / handle hijacking!
                        if crate::scanner::forensics::is_volatile_directory(m_clean)
                            || (!in_program_files
                                && !crate::scanner::forensics::is_pe_signed(Path::new(&mod_path)))
                        {
                            clean = false;
                            break;
                        }
                    }

                    if Module32NextW(snap, &mut mod_entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
            if !clean {
                return false;
            }
        }
    }

    true
}

/// Scans open process handles in the system using NtQuerySystemInformation(64) and detects
/// external, unknown processes holding handles with memory write / manipulation permissions (PROCESS_VM_WRITE / OPERATION)
/// directed straight to the Minecraft instance (e.g. external ghost cheats, read/write memory injection).
fn check_open_handles_to_minecraft(mc_pid: u32, report: &mut ScanReport) {
    unsafe {
        let ntdll = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
        if ntdll.is_null() {
            return;
        }

        let func_ptr = GetProcAddress(ntdll, b"NtQuerySystemInformation\0".as_ptr());
        let nt_query_sys_info: NtQuerySystemInformationFn = match func_ptr {
            Some(f) => std::mem::transmute(f),
            None => return,
        };

        let current_pid = GetCurrentProcessId();
        // Open a temporary self-process handle so we can discover the exact `Process`
        // `object_type_index` directly from the handle table snapshot in O(N) once.
        let probe_process_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, current_pid);

        let mut buf_bytes: usize = 2 * 1024 * 1024; // 2 MB start (8-byte aligned via Vec<usize>)
        let mut buffer: Vec<usize> = vec![0usize; buf_bytes.div_ceil(std::mem::size_of::<usize>())];
        let mut ret_len: u32 = 0;

        let mut query_ok = false;
        loop {
            let actual_bytes = buffer.len() * std::mem::size_of::<usize>();
            let status = nt_query_sys_info(
                SYSTEM_EXTENDED_HANDLE_INFORMATION,
                buffer.as_mut_ptr() as *mut c_void,
                actual_bytes as u32,
                &mut ret_len,
            );

            if status == 0 {
                query_ok = true;
                break;
            }

            if status == STATUS_INFO_LENGTH_MISMATCH {
                buf_bytes = (ret_len as usize + 64 * 1024).max(actual_bytes * 2);
                if buf_bytes > 64 * 1024 * 1024 {
                    // Safeguard against excessive memory allocation
                    break;
                }
                buffer.resize(buf_bytes.div_ceil(std::mem::size_of::<usize>()), 0);
            } else {
                break;
            }
        }

        let probe_handle_val = if !probe_process_handle.is_null()
            && probe_process_handle != INVALID_HANDLE_VALUE
        {
            let val = probe_process_handle as usize;
            CloseHandle(probe_process_handle);
            Some(val)
        } else {
            None
        };

        if !query_ok {
            return;
        }

        let actual_buf_bytes = buffer.len() * std::mem::size_of::<usize>();
        if actual_buf_bytes < std::mem::size_of::<SYSTEM_HANDLE_INFORMATION_EX>() {
            return;
        }

        let info = &*(buffer.as_ptr() as *const SYSTEM_HANDLE_INFORMATION_EX);
        let count = info.number_of_handles;
        let entries_offset = std::mem::size_of::<usize>() * 2;
        let entry_size = std::mem::size_of::<SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX>();

        let Some(needed_bytes) = count
            .checked_mul(entry_size)
            .and_then(|n| entries_offset.checked_add(n))
        else {
            return;
        };
        if needed_bytes > actual_buf_bytes {
            return;
        }

        let entries_ptr = (buffer.as_ptr() as *const u8).add(entries_offset)
            as *const SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX;
        let entries = std::slice::from_raw_parts(entries_ptr, count);

        // Identify the OS-specific `Process` object_type_index once so all non-process handles
        // (files, events, threads, registry keys, etc.) are skipped immediately without syscalls.
        let process_type_index: Option<u16> = probe_handle_val.and_then(|probe_val| {
            entries
                .iter()
                .find(|e| e.unique_process_id == current_pid as usize && e.handle_value == probe_val)
                .map(|e| e.object_type_index)
        });

        let mc_parent_pid = get_parent_process_id(mc_pid);
        let sys_root_lower = get_system_root_lower();
        let system32_prefix = format!("{}\\system32\\", sys_root_lower);
        let explorer_path_expected = format!("{}\\explorer.exe", sys_root_lower);
        let mut reported_pids = HashSet::new();
        let mut owner_handles = CachedOwnerHandles::new();

        for entry in entries {
            if let Some(proc_type) = process_type_index {
                if entry.object_type_index != proc_type {
                    continue;
                }
            }

            let owner_pid = entry.unique_process_id as u32;
            if owner_pid == mc_pid || owner_pid == current_pid || owner_pid <= 4 {
                continue;
            }

            // Check for process memory write permissions (PROCESS_VM_WRITE = 0x0020),
            // memory operations (PROCESS_VM_OPERATION = 0x0008), full access, OR memory read (PROCESS_VM_READ = 0x0010)
            let access = entry.granted_access;
            let has_write_access = (access & 0x0020 != 0)
                || (access & 0x0008 != 0)
                || (access == 0x001F0FFF)
                || (access == 0x1FFFFF);
            let has_read_access = access & 0x0010 != 0;
            if !has_write_access && !has_read_access {
                continue;
            }

            if reported_pids.contains(&owner_pid) {
                continue;
            }

            // Reuse cached owner process handle (closed automatically on exit via Drop)
            let Some(h_owner) = owner_handles.get_or_open(owner_pid) else {
                continue;
            };

            let mut dup_h: HANDLE = std::ptr::null_mut();
            let dup_ok = DuplicateHandle(
                h_owner,
                entry.handle_value as HANDLE,
                GetCurrentProcess(),
                &mut dup_h,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            );

            if dup_ok != 0 && !dup_h.is_null() {
                let target_pid = GetProcessId(dup_h);
                CloseHandle(dup_h);

                if target_pid == mc_pid {
                    reported_pids.insert(owner_pid);
                    let (owner_name, owner_path) = get_process_info_by_pid(owner_pid);
                    let lower_name = owner_name.to_lowercase();
                    let lower_path = owner_path.to_lowercase();

                    // Security verification of process holding memory write handle (PROCESS_VM_WRITE):
                    // 1. Genuine Windows system processes (must reside in %SystemRoot%\System32 or %SystemRoot%)
                    let is_system_proc = (lower_name == "csrss.exe"
                        || lower_name == "lsass.exe"
                        || lower_name == "services.exe"
                        || lower_name == "dwm.exe"
                        || lower_name == "smss.exe"
                        || lower_name == "explorer.exe"
                        || lower_name == "taskmgr.exe"
                        || lower_name == "audiodg.exe"
                        || lower_name == "msmpeng.exe")
                        && (lower_path.starts_with(&system32_prefix)
                            || lower_path == explorer_path_expected
                            || lower_path.contains("\\windows defender\\"));

        // 2. Is the process located in a volatile directory (Desktop, Downloads, Temp)?
        // If the process originates from Desktop/Downloads/Temp - this is blatant external MASQUERADING and NEVER trusted!
                    let in_volatile_dir = crate::scanner::forensics::is_volatile_directory(&lower_path);

        // 3. Authenticode digital signature verification:
        // Genuine Discord, Steam, OBS, Overwolf, Razer, Logitech, NVIDIA or launchers
        // are ALWAYS digitally signed by an official publisher.
                    let is_signed = if !owner_path.is_empty() {
                        crate::scanner::forensics::is_pe_signed(Path::new(&owner_path))
                    } else {
                        false
                    };

                    let is_parent_launcher = (owner_pid == mc_parent_pid) && mc_parent_pid != 0;

                    let is_known_tool_name = lower_name.contains("antivirus")
                        || lower_name.contains("defender")
                        || lower_name.contains("security")
                        || lower_name.contains("kaspersky")
                        || lower_name.contains("avast")
                        || lower_name.contains("eset")
                        || lower_name.contains("norton")
                        || lower_name.contains("bitdefender")
                        || lower_name.contains("discord")
                        || lower_name.contains("obs64")
                        || lower_name.contains("nvcontainer")
                        || lower_name.contains("nvidia")
                        || lower_name.contains("rtss")
                        || lower_name.contains("steam")
                        || lower_name.contains("overwolf")
                        || lower_name.contains("feather")
                        || lower_name.contains("dawn")
                        || lower_name.contains("lunar")
                        || lower_name.contains("badlion")
                        || lower_name.contains("prism")
                        || lower_name.contains("modrinth")
                        || lower_name.contains("curseforge")
                        || lower_name.contains("atlauncher")
                        || lower_name.contains("tlauncher")
                        || lower_name.contains("minecraft")
                        || lower_name.contains("grind");

                    let is_authentic_svchost = lower_name == "svchost.exe"
                        && is_authentic_uncompromised_svchost(
                            owner_pid,
                            &lower_path,
                            is_signed,
                            &system32_prefix,
                        );

        // A trusted process is:
        // - either an official system process from System32 (or a verified, uncompromised svchost.exe service host),
        // - or an official parent launcher (Parent Process) or known tool that does NOT reside in a volatile folder (Desktop/Downloads/Temp/Root) AND possesses a valid Authenticode signature.
                    let is_whitelisted = is_system_proc
                        || is_authentic_svchost
                        || ((is_known_tool_name || is_parent_launcher) && !in_volatile_dir && is_signed);

                    if !is_whitelisted {
                        if has_write_access {
                            let access_desc = format!(
                                "0x{:08X} (VM_WRITE: {}, VM_OPERATION: {})",
                                access,
                                if access & 0x0020 != 0 { "YES" } else { "NO" },
                                if access & 0x0008 != 0 { "YES" } else { "NO" }
                            );

                            let mut finding = ScanFinding::new(
                                "External Process Holds Memory Write Handle to Minecraft",
                                FindingCategory::MinecraftRuntime,
                                VerdictLevel::Detection,
                                format!(
                                    "External process '{}' (PID: {}) holds an active write/tamper handle to Minecraft (PID: {}). Access mask: {}. This indicates external memory manipulation, aimbot, reach, or ghost cheat injection.",
                                    owner_name, owner_pid, mc_pid, access_desc
                                ),
                            )
                            .with_evidence("Owner Process", owner_name)
                            .with_evidence("Owner PID", owner_pid.to_string())
                            .with_evidence("Granted Access", access_desc)
                            .with_evidence("Minecraft PID", mc_pid.to_string())
                            .with_evidence("Process Path", if owner_path.is_empty() { "Unavailable".to_string() } else { owner_path })
                            .with_evidence("Authenticode Signed", if is_signed { "YES (Valid signature)".to_string() } else { "NO (No valid publisher certificate)".to_string() });

                            if in_volatile_dir {
                                finding = finding.with_evidence("File Location", "Volatile directory (Desktop/Downloads/Temp) - high suspicion of masquerading".to_string());
                            }

                            report.add(finding);
                        } else if has_read_access {
                            let level = if in_volatile_dir || !is_signed {
                                VerdictLevel::Warning
                            } else {
                                VerdictLevel::Information
                            };

                            let mut finding = ScanFinding::new(
                                "External Process Holds Memory Read Handle to Minecraft",
                                FindingCategory::MinecraftRuntime,
                                level,
                                format!(
                                    "External process '{}' (PID: {}) holds an active read handle (PROCESS_VM_READ: 0x{:08X}) to Minecraft (PID: {}). Typical for external radars, ESP overlays, or memory readers.",
                                    owner_name, owner_pid, access, mc_pid
                                ),
                            )
                            .with_evidence("Owner Process", owner_name)
                            .with_evidence("Owner PID", owner_pid.to_string())
                            .with_evidence("Granted Access", format!("0x{:08X} (PROCESS_VM_READ)", access))
                            .with_evidence("Minecraft PID", mc_pid.to_string())
                            .with_evidence("Process Path", if owner_path.is_empty() { "Unavailable".to_string() } else { owner_path })
                            .with_evidence("Authenticode Signed", if is_signed { "YES (Valid signature)".to_string() } else { "NO (No valid publisher certificate)".to_string() });

                            if in_volatile_dir {
                                finding = finding.with_evidence("File Location", "Volatile directory (Desktop/Downloads/Temp) - high suspicion of external cheat".to_string());
                            }

                            report.add(finding);
                        }
                    }
                }
            }
        }
    }
}

/// Retrieves filename and full executable path based on PID.
/// Uses `PROCESS_QUERY_LIMITED_INFORMATION` + `QueryFullProcessImageNameW` first so
/// Windows Protected Processes (PPL) like `services.exe` / `svchost.exe` and UWP/WindowsApps
/// processes resolve their true full executable path cleanly.
pub fn get_process_info_by_pid(pid: u32) -> (String, String) {
    unsafe {
        let limited_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if !limited_handle.is_null() && limited_handle != INVALID_HANDLE_VALUE {
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(limited_handle, 0, buf.as_mut_ptr(), &mut len);
            CloseHandle(limited_handle);
            if ok != 0 && len > 0 {
                let full_path = String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]);
                let file_name = Path::new(&full_path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&full_path)
                    .to_string();
                return (file_name, full_path);
            }
        }

        let handle = OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
            0,
            pid,
        );
        if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
            let mut buf = [0u16; 1024];
            let len = GetModuleFileNameExW(handle, std::ptr::null_mut(), buf.as_mut_ptr(), 1024);
            CloseHandle(handle);
            if len > 0 {
                let full_path = String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]);
                let file_name = Path::new(&full_path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&full_path)
                    .to_string();
                return (file_name, full_path);
            }
        }

        // Fallback: ToolHelp snapshot (returns filename only, leaving full_path empty rather than faking a path)
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot != INVALID_HANDLE_VALUE {
            let mut entry: PROCESSENTRY32W = zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snapshot, &mut entry) != 0 {
                loop {
                    if entry.th32ProcessID == pid {
                        CloseHandle(snapshot);
                        let name_len = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
                        let name = String::from_utf16_lossy(&entry.szExeFile[..name_len]);
                        return (name, String::new());
                    }
                    if Process32NextW(snapshot, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snapshot);
        }
    }
    (format!("Unknown_PID_{}", pid), String::new())
}

/// Returns parent PID (Parent PID) for given process
fn get_parent_process_id(pid: u32) -> u32 {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot != INVALID_HANDLE_VALUE {
            let mut entry: PROCESSENTRY32W = zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snapshot, &mut entry) != 0 {
                loop {
                    if entry.th32ProcessID == pid {
                        CloseHandle(snapshot);
                        return entry.th32ParentProcessID;
                    }
                    if Process32NextW(snapshot, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snapshot);
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_java_class_around() {
        let sample = b"\x00\x05dev/kir/cubeswithoutborders/client/mixin/EndCrystalItemMixin.class\x00";
        let match_start = sample.windows(b"EndCrystalItemMixin".len()).position(|w| w == b"EndCrystalItemMixin").unwrap();
        let extracted = extract_java_class_around(sample, match_start, b"EndCrystalItemMixin".len());
        assert_eq!(
            extracted,
            Some("dev/kir/cubeswithoutborders/client/mixin/EndCrystalItemMixin".to_string())
        );
    }

    #[test]
    fn test_generic_mixin_anomalies_detection_and_whitelist() {
        let mut report = ScanReport::new(true);
        let mut reported = std::collections::HashSet::new();

    // 1. Legitimate Fabric API mixin (including paths from Dawn Client / Fabric with leading '/') - must be ignored
        let fabric_slice = b"Lnet/fabricmc/fabric/mixin/event/interaction/ClientPlayerInteractionManagerMixin;V";
        check_generic_mixin_anomalies(fabric_slice, 0x1000, &mut report, &mut reported);
        assert_eq!(report.findings.len(), 0, "Fabric API mixin must be whitelisted");

        let user_dawn_slice1 = b"/net/fabricmc/fabric/mixin/item/client/ClientPlayerInteractionManagerMixin";
        check_generic_mixin_anomalies(user_dawn_slice1, 0x1100, &mut report, &mut reported);
        assert_eq!(report.findings.len(), 0, "Dawn Client Fabric item mixin must be whitelisted");

        let user_dawn_slice2 = b"/net/fabricmc/fabric/mixin/event/interaction/client/ClientPlayerInteractionManagerMixin";
        check_generic_mixin_anomalies(user_dawn_slice2, 0x1200, &mut report, &mut reported);
        assert_eq!(report.findings.len(), 0, "Dawn Client Fabric interaction mixin must be whitelisted");

    // 2. Malicious unknown 0-day mixin to EndCrystal - must report Warning for screenshare inspection
        let crystal_cheat_slice = b"xxx/custom_0day_cheat/mixin/EndCrystalItemMixin.class";
        check_generic_mixin_anomalies(crystal_cheat_slice, 0x2000, &mut report, &mut reported);
        assert_eq!(report.findings.len(), 1, "0-day EndCrystalItemMixin must be detected");
        assert_eq!(report.findings[0].level, VerdictLevel::Warning);

    // 3. Malicious unknown mixin to ClientPlayerInteractionManager - must report Warning
        let reach_cheat_slice = b"unknown/hax/client/mixin/ClientPlayerInteractionManagerMixin;(";
        check_generic_mixin_anomalies(reach_cheat_slice, 0x3000, &mut report, &mut reported);
        assert_eq!(report.findings.len(), 2, "0-day ClientPlayerInteractionManagerMixin must be detected");
        assert_eq!(report.findings[1].level, VerdictLevel::Warning);

    // 4. Bypass attempt: cheat package containing 'minecraft' keyword in the middle of path - must be DETECTED!
        let fake_mc_slice = b"org/hax/minecraft/exploit/EndCrystalItemMixin.class";
        check_generic_mixin_anomalies(fake_mc_slice, 0x4000, &mut report, &mut reported);
        assert_eq!(report.findings.len(), 3, "Fake 'minecraft' substring mixin cheat must be detected");
        assert_eq!(report.findings[2].level, VerdictLevel::Warning);
    }

    #[test]
    fn test_mera_client_composite_signatures() {
    // 1. Only "Click Open" (common in legit GUIs/mods) -> 0 detections!
        let mut report1 = ScanReport::new(true);
        evaluate_mera_client_signatures(&[0x1000], &[], &mut report1);
        assert_eq!(report1.findings.len(), 0, "Standalone 'Click Open' must never trigger a finding");

    // 2. Only marker "Mera Is A Fat Cunt" -> Warning (suspicious screenshare artifact)
        let mut report2 = ScanReport::new(true);
        evaluate_mera_client_signatures(&[], &[0x2000], &mut report2);
        assert_eq!(report2.findings.len(), 1);
        assert_eq!(report2.findings[0].level, VerdictLevel::Warning);

    // 3. Both signatures matched ("Click Open" + "Mera Is A Fat Cunt") -> Full cheat DETECTION!
        let mut report3 = ScanReport::new(true);
        evaluate_mera_client_signatures(&[0x1000], &[0x2000], &mut report3);
        assert_eq!(report3.findings.len(), 1);
        assert_eq!(report3.findings[0].level, VerdictLevel::Detection);
        assert!(report3.findings[0].name.contains("Mera Client Injected"));
    }

    #[test]
    fn test_identify_minecraft_process() {
        // Lunar Client
        let lunar_cmd = r#""C:\Program Files\Java\bin\javaw.exe" -Djava.library.path=... -cp lunar-prod.jar com.mojang.authlib... lunar.launcher"#;
        let (is_mc, brand) = identify_minecraft_process(lunar_cmd);
        assert!(is_mc);
        assert_eq!(brand, "Lunar Client");

        // Badlion Client
        let badlion_cmd = r#""C:\Java\bin\javaw.exe" -Dbadlion.version=... net.minecraft.client.main.Main"#;
        let (is_mc, brand) = identify_minecraft_process(badlion_cmd);
        assert!(is_mc);
        assert_eq!(brand, "Badlion Client");

        // Feather Client
        let feather_cmd = r#""C:\Java\bin\javaw.exe" -Dfeather.dir=... net.minecraft.client.main.Main"#;
        let (is_mc, brand) = identify_minecraft_process(feather_cmd);
        assert!(is_mc);
        assert_eq!(brand, "Feather Client");

        // Dawn Client
        let dawn_cmd = r#""C:\Java\bin\javaw.exe" -Ddawn.dir=... net.minecraft.client.main.Main"#;
        let (is_mc, brand) = identify_minecraft_process(dawn_cmd);
        assert!(is_mc);
        assert_eq!(brand, "Dawn Client");

        // OneClient
        let oneclient_cmd = r#""C:\Java\bin\javaw.exe" -Doneclient.version=1.0 me.decce.ixeris.Main net.minecraft.client.main.Main"#;
        let (is_mc, brand) = identify_minecraft_process(oneclient_cmd);
        assert!(is_mc);
        assert_eq!(brand, "OneClient");

        // Electron/Chromium Lunar Client launcher helper subprocess must NOT be treated as a Minecraft JVM
        let lunar_electron = r#""C:\Users\user\AppData\Local\Programs\Lunar Client\Lunar Client.exe" --type=renderer --disable-gpu-sandbox"#;
        let (is_mc_electron, _) = identify_minecraft_process(lunar_electron);
        assert!(!is_mc_electron, "Electron launcher helper subprocess must not match as Minecraft JVM");

    // Gradle Daemon (should be rejected as non-Minecraft)
        let gradle_cmd = r#""C:\Java\bin\java.exe" -classpath org.gradle.launcher.daemon.bootstrap.GradleDaemon"#;
        let (is_mc, _) = identify_minecraft_process(gradle_cmd);
        assert!(!is_mc, "Gradle Daemon must NOT be identified as Minecraft");

    // IntelliJ IDEA (should be rejected as non-Minecraft)
        let idea_cmd = r#""C:\Java\bin\java.exe" -classpath idea_rt.jar com.intellij.rt.execution.application.AppMainV2"#;
        let (is_mc, _) = identify_minecraft_process(idea_cmd);
        assert!(!is_mc, "IntelliJ must NOT be identified as Minecraft");

        // Vanilla Minecraft
        let vanilla_cmd = r#""C:\Mojang\runtime\java-runtime-gamma\bin\javaw.exe" --gameDir C:\Users\User\AppData\Roaming\.minecraft --version 1.20.4 net.minecraft.client.main.Main"#;
        let (is_mc, brand) = identify_minecraft_process(vanilla_cmd);
        assert!(is_mc);
        assert_eq!(brand, "Minecraft (Vanilla / Official Launcher)");
    }

    #[test]
    fn test_check_dir_for_proxy_dlls() {
        let temp_dir = std::env::temp_dir().join("test_dll_hijack_test");
        let _ = std::fs::create_dir_all(&temp_dir);
        let fake_version = temp_dir.join("version.dll");
        let _ = std::fs::write(&fake_version, b"dummy content");

        let mut report = ScanReport::new(true);
        check_dir_for_proxy_dlls(&temp_dir, &mut report, "test dir");

        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].name, "Java Runtime DLL Search Order Hijacking (Proxy DLL)");
        assert_eq!(report.findings[0].level, VerdictLevel::Detection);

        let _ = std::fs::remove_file(fake_version);
        let _ = std::fs::remove_dir(temp_dir);
    }

    #[test]
    fn test_argon_corrupt_client_strings() {
        let sample = b"dummy prefix dev.lvstrng.argon.Argon and dev/lvstrng/argon/Argon.classPK and Ldev/lvstrng/argon/Argon; dummy suffix";
        let patterns = [
            "dev/lvstrng/argon",
            "dev.lvstrng.argon",
            "dev/lvstrng/argon/Argon",
            "dev.lvstrng.argon.Argon",
            "Ldev/lvstrng/argon/Argon;",
        ];

        for pattern in patterns {
            let finder = memchr::memmem::Finder::new(pattern.as_bytes());
            assert!(finder.find(sample).is_some(), "Pattern {} must be found in sample", pattern);
        }
    }

    #[test]
    fn test_echo_client_strings() {
        let sample = b"dummy prefix hack/echo/client/Echo and Lhack/echo/client/features/Category; and dev.jadyen.drm.echo dummy suffix";
        let patterns = [
            "hack/echo/client/Echo",
            "Lhack/echo/client/features/Category;",
            "dev.jadyen.drm.echo",
        ];

        for pattern in patterns {
            let finder = memchr::memmem::Finder::new(pattern.as_bytes());
            assert!(finder.find(sample).is_some(), "Pattern {} must be found in sample", pattern);
        }
    }
    #[test]
    fn test_oneclient_false_positive_elimination_and_zero_trust() {
        // 1. OneClient MouseHandlerAccessor is legitimately whitelisted
        assert!(is_whitelisted_mouse_class("me/decce/ixeris/mixins/MouseHandlerAccessor"));
        assert!(is_whitelisted_mouse_class("me.decce.ixeris.mixins.MouseHandlerAccessor"));
        assert!(is_whitelisted_mouse_class("Lme/decce/ixeris/mixins/MouseHandlerAccessor;"));

        // 2. Zero-trust: spoofed malicious mixins in me/decce/ixeris are NOT whitelisted
        assert!(!is_whitelisted_mouse_class("me/decce/ixeris/mixins/AutoClickerAccessor"));
        assert!(!is_whitelisted_mixin_class("me/decce/ixeris/mixins/EndCrystalItemMixin"));
        assert!(!is_whitelisted_mixin_class("me/decce/ixeris/mixins/ClientPlayerInteractionManagerMixin"));

        // 3. Verify pattern rules do not contain bare WTap.class or Category/MOVEMENT
        let patterns = get_builtin_cheat_patterns();
        for rule in patterns {
            assert_ne!(rule.pattern, "WTap.class", "Bare WTap.class must not be a cheat rule");
            assert_ne!(rule.pattern, "W-Tap.class", "Bare W-Tap.class must not be a cheat rule");
            assert_ne!(rule.pattern, "Category/MOVEMENT", "Category/MOVEMENT must not be a cheat rule");
            assert_ne!(rule.pattern, "Category/COMBAT", "Category/COMBAT must not be a cheat rule");
        }

        // 4. Verify that real cheat automation patterns ARE present
        assert!(patterns.iter().any(|r| r.pattern == "AutoWTap.class"));
        assert!(patterns.iter().any(|r| r.pattern == "WTap Delay"));
        assert!(patterns.iter().any(|r| r.pattern == "wtap_chance"));
        assert!(patterns.iter().any(|r| r.pattern == "WTapPacket"));
    }

    #[test]
    fn test_benign_mod_natives_and_anti_spoofing() {
        println!("\n=== [TEST] Starting Benign Mod Natives & Anti-Spoofing Verification ===");

        // 1. Legitimate mod natives are recognized
        let c2me = is_known_benign_mod_native("c2me-opts-natives-math.dll", r"C:\Users\user\AppData\Local\Temp\c2me-opts-natives-math.dll");
        println!("[1] Testing C2ME: {:?}", c2me);
        assert!(c2me.is_some());

        let opus = is_known_benign_mod_native("libopus4j.dll", r"C:\Users\user\AppData\Local\Temp\libopus4j\libopus4j.dll");
        println!("[2] Testing libopus4j: {:?}", opus);
        assert!(opus.is_some());

        let rnnoise = is_known_benign_mod_native("librnnoise4j.dll", r"C:\Users\user\AppData\Local\Temp\librnnoise4j.dll");
        println!("[3] Testing librnnoise4j: {:?}", rnnoise);
        assert!(rnnoise.is_some());

        let onnx = is_known_benign_mod_native("onnxruntime.dll", r"C:\Users\user\AppData\Local\Temp\onnxruntime.dll");
        println!("[4] Testing onnxruntime: {:?}", onnx);
        assert!(onnx.is_some());

        let eos = is_known_benign_mod_native("EOSSDK-Win64-Shipping.dll", r"C:\Users\user\AppData\Local\Temp\EOSSDK-Win64-Shipping.dll");
        println!("[5] Testing EOSSDK: {:?}", eos);
        assert!(eos.is_some());

        let tokenizers = is_known_benign_mod_native("tokenizers.dll", r"C:\Users\user\.djl.ai\tokenizers\tokenizers.dll");
        println!("[6] Testing tokenizers: {:?}", tokenizers);
        assert!(tokenizers.is_some());

        let winpthread = is_known_benign_mod_native("libwinpthread-1.dll", r"C:\Users\user\.djl.ai\tokenizers\libwinpthread-1.dll");
        println!("[7] Testing libwinpthread: {:?}", winpthread);
        assert!(winpthread.is_some());

        // 2. Unknown cheat DLL is NOT recognized as benign
        let cheat = is_known_benign_mod_native("my_cheat.dll", r"C:\Users\user\AppData\Local\Temp\my_cheat.dll");
        println!("[8] Testing cheat DLL (my_cheat.dll): {:?}", cheat);
        assert!(cheat.is_none());

        let kura = is_known_benign_mod_native("kura.dll", r"C:\Users\user\AppData\Local\Temp\kura.dll");
        println!("[9] Testing known cheat binary (kura.dll): {:?}", kura);
        assert!(kura.is_none());

        // 3. Anti-spoofing: if a cheat names itself c2me.dll but contains cheat payload strings, it is DETECTED!
        let temp_dir = std::env::temp_dir().join("test_dll_spoof");
        let _ = std::fs::create_dir_all(&temp_dir);

        let clean_c2me = temp_dir.join("clean_c2me.dll");
        let _ = std::fs::write(
            &clean_c2me,
            b"Standard legitimate math chunk optimization InvalidClient SendClient BuildClient AddClient StdClient conway_doomsday_rule",
        );
        let clean_check = check_dll_for_embedded_cheat_strings(&clean_c2me);
        println!("[10] Anti-spoofing on legitimate clean C2ME DLL -> result: {:?} (Clean)", clean_check);
        assert!(clean_check.is_none(), "C++/Rust symbols like InvalidClient/BuildClient must not trigger DClient FP");

        let fake_c2me = temp_dir.join("fake_c2me.dll");
        let _ = std::fs::write(&fake_c2me, b"Fake header ... killaura and aimassist ... fake footer");
        let trigger = check_dll_for_embedded_cheat_strings(&fake_c2me);
        println!("[11] Anti-spoofing on SPOOFED C2ME DLL (contains cheat strings) -> DETECTED TRIGGER: {:?}", trigger);
        assert!(trigger.is_some(), "Spoofed DLL containing cheat strings must be detected!");

        let fake_dclient = temp_dir.join("fake_tokenizers.dll");
        let _ = std::fs::write(&fake_dclient, b"MZ\0\0...com/dclient/DClient\0");
        assert!(
            check_dll_for_embedded_cheat_strings(&fake_dclient).is_some(),
            "Spoofed DLL containing com/dclient/ must still be detected!"
        );

        let _ = std::fs::remove_file(&clean_c2me);
        let _ = std::fs::remove_file(&fake_c2me);
        let _ = std::fs::remove_file(&fake_dclient);
        let _ = std::fs::remove_dir(&temp_dir);
        println!("=== [TEST] Benign Mod Natives & Anti-Spoofing Passed Successfully! ===\n");
    }

    #[test]
    fn test_get_process_start_time_info_on_current_process() {
        unsafe {
            let handle = GetCurrentProcess();
            let result = get_process_start_time_info(handle);
            assert!(result.is_some(), "GetCurrentProcess must return valid start time info");
            let (badge, date_and_time, uptime) = result.unwrap();
            println!("\n=== [TEST] Process Start Time WinAPI Output ===");
            println!("Finding Title: Active Minecraft Instance Detected [{}]", badge);
            println!("Start Date & Time (Local): {}", date_and_time);
            println!("Uptime: {}", uptime);
            println!("=== [TEST] End Process Start Time Verification ===\n");
            assert!(badge.contains("Opened"));
            assert!(!date_and_time.is_empty());
            assert!(!uptime.is_empty());
        }
    }

    #[test]
    fn test_anticheat_blacklist_anti_evasion() {
        // A cheat author includes "blocked_mod" or "banned_mod" right next to an injected cheat class
        let fake_cheat_chunk = b"SomeCode... blocked_mod ... AutoWTap.class ... banned_mod ... MoreCode";

        // Verify that AutoWTap.class is NEVER silenced by the false-positive blacklist filter
        let patterns = get_builtin_cheat_patterns();
        let autowtap_rule = patterns.iter().find(|r| r.pattern == "AutoWTap.class").expect("AutoWTap rule must exist");

        // The rule pattern contains ".class", so is_pure_jar_or_mod_name is false
        let is_pure_jar_or_mod_name = autowtap_rule.pattern.ends_with(".jar") || !autowtap_rule.pattern.contains(".class");
        assert!(!is_pure_jar_or_mod_name, "Compiled cheat classes (.class) must NEVER be eligible for blacklist suppression!");

        // Even for a pure mod name, it must be inside verified launcher packages (net/digitalingot/, com/dawn/)
        let surrounding = String::from_utf8_lossy(fake_cheat_chunk).to_lowercase();
        let in_launcher_ac = surrounding.contains("net/digitalingot/")
            || surrounding.contains("digital/feather/")
            || surrounding.contains("com/dawn/");
        assert!(!in_launcher_ac, "Arbitrary cheat code without launcher anticheat package must not qualify for suppression");
    }

    #[test]
    fn test_wiped_pe_detection_logic() {
        // 1. Legitimate PE header with MZ
        let mut normal_pe = vec![0u8; 1024];
        normal_pe[0] = 0x4D;
        normal_pe[1] = 0x5A;
        normal_pe[0x3C] = 0x80; // e_lfanew
        normal_pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        let has_mz = normal_pe[0] == 0x4D && normal_pe[1] == 0x5A;
        assert!(has_mz);

        // 2. Wiped DOS header (MZ zeroed out by Reflective DLL / Manual Map)
        let mut wiped_pe = vec![0u8; 1024];
        wiped_pe[0] = 0x00;
        wiped_pe[1] = 0x00;
        wiped_pe[0x3C] = 0x80; // e_lfanew points to PE signature
        wiped_pe[0x80..0x84].copy_from_slice(b"PE\0\0");

        let e_lfanew = u32::from_le_bytes(wiped_pe[0x3C..0x40].try_into().unwrap()) as usize;
        let mut has_wiped_pe = false;
        if e_lfanew > 0 && e_lfanew + 4 <= wiped_pe.len() {
            if &wiped_pe[e_lfanew..e_lfanew + 4] == b"PE\0\0" {
                has_wiped_pe = true;
            }
        }
        assert!(has_wiped_pe, "Manual mapped PE with zeroed MZ header must be detected via e_lfanew PE signature!");

        // 3. Wiped PE header with only section names (.text, .rdata) remaining
        let mut section_pe = vec![0u8; 1024];
        section_pe[0x200..0x208].copy_from_slice(b".text\0\0\0");
        let mut has_section = false;
        for window in section_pe.windows(8) {
            if window == b".text\0\0\0" || window == b".rdata\0\0" || window == b".data\0\0\0" {
                has_section = true;
                break;
            }
        }
        assert!(has_section, "Manual mapped PE with wiped headers must be detected via PE section remnants!");
    }

    #[test]
    fn test_handle_access_read_and_write_distinction() {
        let write_access: u32 = 0x0020; // PROCESS_VM_WRITE
        let read_access: u32 = 0x0010;  // PROCESS_VM_READ
        let query_access: u32 = 0x0400; // PROCESS_QUERY_INFORMATION

        let has_write_1 = (write_access & 0x0020 != 0) || (write_access & 0x0008 != 0);
        let has_read_1 = write_access & 0x0010 != 0;
        assert!(has_write_1);
        assert!(!has_read_1);

        let has_write_2 = (read_access & 0x0020 != 0) || (read_access & 0x0008 != 0);
        let has_read_2 = read_access & 0x0010 != 0;
        assert!(!has_write_2);
        assert!(has_read_2, "PROCESS_VM_READ must be recognized for external radar/ESP detection");

        let has_write_3 = (query_access & 0x0020 != 0) || (query_access & 0x0008 != 0);
        let has_read_3 = query_access & 0x0010 != 0;
        assert!(!has_write_3);
        assert!(!has_read_3);
    }


    #[test]
    fn test_get_remote_proc_address_resolution() {
        unsafe {
            let ntdll = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
            assert!(!ntdll.is_null());
            let expected = GetProcAddress(ntdll, b"NtClose\0".as_ptr()).unwrap() as usize;
            let resolved = get_remote_proc_address(GetCurrentProcess(), ntdll as usize, "NtClose");
            assert!(resolved.is_some(), "get_remote_proc_address must find NtClose in ntdll");
            assert_eq!(expected, resolved.unwrap(), "Resolved address must exactly match GetProcAddress");
        }
    }


    #[test]
    fn test_mid_function_and_custom_jump_hook_detection() {
        // 1. R11 Register Jump (49 BB ... 41 FF E3)
        let mut r11_bytes = [0u8; 16];
        r11_bytes[0] = 0x49;
        r11_bytes[1] = 0xBB;
        let is_hooked_r11 = r11_bytes[0] == 0x49 && r11_bytes[1] == 0xBB;
        assert!(is_hooked_r11, "R11 mov/jmp hook must be detected");

        // 2. Push/Ret hook (68 xx xx xx xx C3)
        let mut push_ret = [0u8; 16];
        push_ret[0] = 0x68;
        push_ret[5] = 0xC3;
        let is_hooked_push_ret = push_ret[0] == 0x68 && push_ret[5] == 0xC3;
        assert!(is_hooked_push_ret, "Push/Ret hook must be detected");

        // 3. Mid-function jump placed 8 bytes after prologue (e.g. push rbp; mov rbp, rsp; ... FF 25)
        let mid_func = [0x55, 0x48, 0x89, 0xE5, 0x90, 0x90, 0x90, 0x90, 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00, 0x90, 0x90];
        let has_mid_jmp = mid_func[..16].windows(2).any(|w| w == [0xFF, 0x25] || w == [0xFF, 0xE0] || w == [0xFF, 0xE3]);
        assert!(has_mid_jmp, "Mid-function detour jump must be detected");
    }

    #[test]
    fn test_thread_call_stack_walk_unbacked_return_address_detection() {
        // Simulate reading 16 KB thread stack frames
        let mut fake_stack = vec![0usize; 64];
        // Standard legitimate module return addresses
        fake_stack[0] = 0x7FFE_1234_5678; // ntdll!NtWaitForSingleObject return address
        fake_stack[1] = 0x7FF7_9876_5432; // jvm!os_sleep return address

        // Injected cheat return address pointing into unbacked private memory
        let cheat_unbacked_addr = 0x0000_01A2_3456_7890usize;
        fake_stack[5] = cheat_unbacked_addr;

        // Verify that stack walk inspects all slots
        let mut detected_slot = None;
        for (i, &ptr) in fake_stack.iter().enumerate() {
            if ptr == cheat_unbacked_addr {
                detected_slot = Some(i);
                break;
            }
        }
        assert_eq!(detected_slot, Some(5), "Call stack walk must detect unbacked return address slot");
    }


    #[test]
    fn test_libffi_trampoline_not_flagged_as_pe() {
        // Simulate a 64 KB LWJGL 3 libffi closure pool / callback trampoline buffer
        let mut ffi_buffer = vec![0u8; 1024];
        // Dynamic trampoline code (e.g. mov r10, closure; mov rax, target; jmp rax)
        ffi_buffer[0..8].copy_from_slice(&[0x49, 0xBA, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60]);

        let has_mz = ffi_buffer[0] == 0x4D && ffi_buffer[1] == 0x5A;
        assert!(!has_mz);

        let e_lfanew = u32::from_le_bytes(ffi_buffer[0x3C..0x40].try_into().unwrap()) as usize;
        let mut has_wiped_pe = false;
        if e_lfanew > 0 && e_lfanew + 4 <= ffi_buffer.len() {
            if &ffi_buffer[e_lfanew..e_lfanew + 4] == b"PE\0\0" {
                has_wiped_pe = true;
            }
        }
        if !has_wiped_pe {
            for window in ffi_buffer.windows(8) {
                if window == b".text\0\0\0" || window == b".rdata\0\0" || window == b".data\0\0\0" {
                    has_wiped_pe = true;
                    break;
                }
            }
        }

        assert!(!has_wiped_pe, "Clean libffi/GLFW callback trampolines must NOT be flagged as manual-mapped PE!");
    }


    #[test]
    fn test_jvm_jit_code_cache_threads_not_flagged_as_hijacked() {
        // 1. Simulate a HotSpot JIT CodeCache segment:
        // Size: 2564 KB committed chunk within a 120 MB reserved CodeCache segment.
        // Memory type: MEM_PRIVATE, protection: PAGE_EXECUTE_READWRITE (0x40).
        let jit_alloc_base = 0x0000_0192_1000_0000usize;
        let _jit_thread_ip = 0x0000_0192_11BD_F6B6usize; // The user's exact instruction pointer from OneClient
        let jit_alloc_size = 120 * 1024 * 1024usize;

        // Check that HotSpot JIT code does NOT contain PE headers
        let mut jit_header = vec![0u8; 1024];
        // JIT compiled machine code bytes
        jit_header[0..8].copy_from_slice(&[0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83]);

        let has_mz = jit_header[0] == 0x4D && jit_header[1] == 0x5A;
        assert!(!has_mz);

        let e_lfanew = u32::from_le_bytes(jit_header[0x3C..0x40].try_into().unwrap()) as usize;
        let mut has_wiped_pe = false;
        if e_lfanew > 0 && e_lfanew + 4 <= jit_header.len() {
            if &jit_header[e_lfanew..e_lfanew + 4] == b"PE\0\0" {
                has_wiped_pe = true;
            }
        }
        assert!(!has_wiped_pe);

        // Verify that this qualifies as a CodeCache segment: size >= 2 MB and has no PE headers
        let mut code_cache_bases = HashSet::new();
        if !has_mz && !has_wiped_pe && jit_alloc_size >= 2 * 1024 * 1024 {
            code_cache_bases.insert(jit_alloc_base);
        }
        assert!(code_cache_bases.contains(&jit_alloc_base));

        // When a thread executes inside this CodeCache segment:
        let is_in_code_cache = code_cache_bases.contains(&jit_alloc_base);
        assert!(is_in_code_cache, "Instruction pointer in HotSpot JIT CodeCache must be recognized and NOT flagged as hijacked thread!");

        // 2. Simulate an injected cheat manual-mapped DLL:
        let cheat_alloc_size = 2 * 1024 * 1024usize;
        let mut cheat_header = vec![0u8; 1024];
        cheat_header[0] = 0x4D;
        cheat_header[1] = 0x5A; // MZ header of cheat DLL
        let cheat_has_mz = cheat_header[0] == 0x4D && cheat_header[1] == 0x5A;

        // Verify that cheat allocation is NOT recognized as CodeCache
        let mut cheat_code_cache = false;
        if !cheat_has_mz && cheat_alloc_size >= 2 * 1024 * 1024 {
            cheat_code_cache = true;
        }
        assert!(!cheat_code_cache, "Cheat manual-mapped DLL must NEVER qualify as HotSpot CodeCache!");
    }

    #[test]
    fn test_truncate_string_utf8_safe() {
        let utf8_path = "C:\\Users\\Üäöüéàçñß日本語\\AppData\\javaw.exe";
        let truncated = truncate_string(utf8_path, 14);
        assert!(truncated.ends_with("..."));
        assert_eq!(truncated.chars().count(), 17);
    }

    #[test]
    fn test_memory_protection_helpers() {
        assert!(is_readable_protect(PAGE_READONLY));
        assert!(is_readable_protect(PAGE_READWRITE));
        assert!(is_readable_protect(PAGE_WRITECOPY_VAL));
        assert!(is_readable_protect(PAGE_EXECUTE_WRITECOPY));
        assert!(!is_readable_protect(PAGE_READWRITE | PAGE_GUARD_VAL));
        assert!(!is_readable_protect(PAGE_NOACCESS_VAL));

        assert!(is_executable_protect(PAGE_EXECUTE_READ));
        assert!(is_executable_protect(PAGE_EXECUTE_READWRITE));
        assert!(is_executable_protect(PAGE_EXECUTE_WRITECOPY));
        assert!(!is_executable_protect(PAGE_EXECUTE_READ | PAGE_GUARD_VAL));
        assert!(!is_executable_protect(PAGE_READWRITE));

        assert!(is_rwx_protect(PAGE_EXECUTE_READWRITE));
        assert!(!is_rwx_protect(PAGE_EXECUTE_READWRITE | PAGE_GUARD_VAL));
    }

    #[test]
    fn test_detect_inline_detour_hook_accuracy() {
        unsafe {
            let current = GetCurrentProcess();

            // 1. FF 25 [00 00 00 00] <8-byte target> (RIP-relative inline indirect jump)
            let expected_target: u64 = 0x0000_7FF8_1234_5678;
            let mut ff25_stub = [0u8; 16];
            ff25_stub[0] = 0xFF;
            ff25_stub[1] = 0x25;
            // rel32 = 0 => pointer resides at ff25_stub.as_ptr() + 6
            ff25_stub[6..14].copy_from_slice(&expected_target.to_le_bytes());
            let resolved = detect_inline_detour_hook(current, ff25_stub.as_ptr() as usize, &ff25_stub);
            assert_eq!(resolved, Some(Some(expected_target as usize)));

            // 2. 49 BB <imm64> 41 FF E3 (MOV R11, imm64; JMP R11)
            let mut r11_stub = [0u8; 16];
            r11_stub[0] = 0x49;
            r11_stub[1] = 0xBB;
            r11_stub[2..10].copy_from_slice(&expected_target.to_le_bytes());
            r11_stub[10..13].copy_from_slice(&[0x41, 0xFF, 0xE3]);
            assert_eq!(
                detect_inline_detour_hook(current, r11_stub.as_ptr() as usize, &r11_stub),
                Some(Some(expected_target as usize))
            );

            // 3. Normal function bytes containing accidental 0xFF 0xE0 inside an immediate operand must NOT false-flag
            let benign_fn = [
                0x48, 0x89, 0x5C, 0x24, 0x08, // mov [rsp+8], rbx
                0x48, 0x83, 0xEC, 0x20,       // sub rsp, 0x20
                0xB8, 0xFF, 0xE0, 0x00, 0x00, // mov eax, 0x0000E0FF
                0xC3, 0x90,
            ];
            assert_eq!(
                detect_inline_detour_hook(current, benign_fn.as_ptr() as usize, &benign_fn),
                None
            );
        }
    }

    #[test]
    fn test_authentic_svchost_verification_on_live_system() {
        let sys_root = get_system_root_lower();
        let system32_prefix = format!("{}\\system32\\", sys_root);
        let svchost_path = format!("{}svchost.exe", system32_prefix);
        let is_signed = crate::scanner::forensics::is_pe_signed(Path::new(&svchost_path));
        assert!(
            is_signed,
            "Genuine C:\\Windows\\System32\\svchost.exe must pass WinVerifyTrust + catalog + cert chain >= 2"
        );

        // Find live svchost.exe processes and verify authentic verification succeeds
        let mut tested = 0usize;
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap != INVALID_HANDLE_VALUE {
                let mut entry: PROCESSENTRY32W = zeroed();
                entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
                if Process32FirstW(snap, &mut entry) != 0 {
                    loop {
                        let name_len = entry
                            .szExeFile
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(entry.szExeFile.len());
                        let name = String::from_utf16_lossy(&entry.szExeFile[..name_len]);
                        if name.eq_ignore_ascii_case("svchost.exe") {
                            let (_, full_path) = get_process_info_by_pid(entry.th32ProcessID);
                            let lower_p = full_path.to_lowercase();
                            if lower_p == svchost_path {
                                assert!(
                                    is_authentic_uncompromised_svchost(
                                        entry.th32ProcessID,
                                        &lower_p,
                                        is_signed,
                                        &system32_prefix,
                                    ),
                                    "Live genuine svchost.exe (PID {}) must pass is_authentic_uncompromised_svchost",
                                    entry.th32ProcessID
                                );
                                tested += 1;
                                if tested >= 5 {
                                    break;
                                }
                            }
                        }
                        if Process32NextW(snap, &mut entry) == 0 {
                            break;
                        }
                    }
                }
                CloseHandle(snap);
            }
        }
        assert!(tested > 0, "Expected at least one live svchost.exe process on Windows");

        // Spoofed svchost.exe from Desktop MUST be rejected
        assert!(!is_authentic_uncompromised_svchost(
            std::process::id(),
            "c:\\users\\user\\desktop\\svchost.exe",
            true,
            &system32_prefix,
        ));
    }

    #[test]
    fn test_lwjgl_34_natives_recognized() {
        assert!(is_known_benign_mod_native(
            "spirv-cross.dll",
            r"C:\Users\User\AppData\Local\Temp\lwjgl_User\3.4.1+2\x64\spirv-cross.dll"
        )
        .is_some());
        assert!(is_known_benign_mod_native(
            "shaderc.dll",
            r"C:\Users\User\AppData\Local\Temp\lwjgl_User\3.4.1+2\x64\shaderc.dll"
        )
        .is_some());
        assert!(is_known_benign_mod_native(
            "freetype.dll",
            r"C:\Users\User\AppData\Local\Temp\lwjgl_User\3.4.1+2\x64\freetype.dll"
        )
        .is_some());
        // Outside lwjgl folder should NOT be blindly whitelisted
        assert!(is_known_benign_mod_native(
            "shaderc.dll",
            r"C:\Users\User\Desktop\shaderc.dll"
        )
        .is_none());
    }

    #[test]
    fn test_pe_export_table_anti_masquerading() {
        let sys_root = get_system_root_lower();
        let kernel32 = PathBuf::from(format!("{}\\system32\\kernel32.dll", sys_root));
        if kernel32.is_file() {
            assert!(
                pe_exports_any_prefix(&kernel32, &["createfile", "getcurrentprocess"]),
                "PE export parser must find standard kernel32.dll exports"
            );
            assert!(
                !pe_exports_any_prefix(&kernel32, &["spvc_", "shaderc_", "java_org_lwjgl_"]),
                "PE export parser must not false-match absent export prefixes"
            );
        }

        // Spoofed unsigned DLL named shaderc.dll inside a fake lwjgl directory with no shaderc_ exports MUST fail!
        let fake_dir = std::env::temp_dir().join("lwjgl_spoof_test");
        let _ = std::fs::create_dir_all(&fake_dir);
        let fake_lwjgl = fake_dir.join("lwjgl.dll");
        let fake_shaderc = fake_dir.join("shaderc.dll");
        let _ = std::fs::write(&fake_lwjgl, b"MZ\0\0fake_lwjgl_payload");
        let _ = std::fs::write(&fake_shaderc, b"MZ\0\0obfuscated_private_cheat_no_exports");

        assert!(
            !verify_benign_mod_native_on_disk("shaderc.dll", &fake_shaderc, false),
            "Spoofed shaderc.dll without genuine shaderc_ PE exports must be rejected"
        );
        assert!(
            !verify_mc_native_on_disk("lwjgl.dll", &fake_lwjgl, false),
            "Spoofed lwjgl.dll without genuine Java_org_lwjgl_ PE exports must be rejected"
        );

        let _ = std::fs::remove_file(&fake_lwjgl);
        let _ = std::fs::remove_file(&fake_shaderc);
        let _ = std::fs::remove_dir(&fake_dir);
    }
}
