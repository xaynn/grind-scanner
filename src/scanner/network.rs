use crate::report::{FindingCategory, ScanFinding, ScanReport, VerdictLevel};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[repr(C)]
struct DnsCacheEntry {
    next: *mut DnsCacheEntry,
    name: *mut u16,
    type_id: u16,
    data_length: u16,
    flags: u32,
}

type DnsGetCacheDataTableFn = unsafe extern "system" fn(entry: *mut *mut DnsCacheEntry) -> i32;
type DnsFreeFn = unsafe extern "system" fn(p_data: *mut std::ffi::c_void, free_type: u32);

const DNS_FREE_FLAT: u32 = 0;

fn domain_matches_cheat_list(domain: &str, cheat_domain: &str) -> bool {
    let trimmed = domain.trim_end_matches('.');
    if cheat_domain.contains('.') {
        trimmed == cheat_domain
            || (trimmed.len() > cheat_domain.len()
                && trimmed.ends_with(cheat_domain)
                && trimmed.as_bytes()[trimmed.len() - cheat_domain.len() - 1] == b'.')
    } else {
        trimmed.split('.').any(|label| label == cheat_domain)
    }
}

pub fn scan_dns_cache(report: &mut ScanReport) {
    let known_cheat_domains = [
        "vape.gg",
        "drip.gg",
        "slinky.gg",
        "entropy.club",
        "ravenbplus",
        "doomsday.client",
        "doomsday.rip",
        "kura.client",
        "liquidbounce.net",
        "prestigeclient.vip",
        "breeze.rip",
        "lithiumclient.wtf",
        "vengeance-auth.vercel.app",
    ];

    unsafe {
        let dnsapi = windows_sys::Win32::System::LibraryLoader::LoadLibraryA(
            b"dnsapi.dll\0".as_ptr(),
        );
        if dnsapi.is_null() {
            return;
        }

        let func_ptr = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
            dnsapi,
            b"DnsGetCacheDataTable\0".as_ptr(),
        );
        let free_ptr = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
            dnsapi,
            b"DnsFree\0".as_ptr(),
        );

        if let Some(func) = func_ptr {
            let get_cache_data_table: DnsGetCacheDataTableFn = std::mem::transmute(func);
            let dns_free: Option<DnsFreeFn> = free_ptr.map(|f| std::mem::transmute(f));
            let mut cache_entry: *mut DnsCacheEntry = std::ptr::null_mut();

            if get_cache_data_table(&mut cache_entry) != 0 && !cache_entry.is_null() {
                let mut current = cache_entry;
                let mut hits = 0usize;
                let mut reported_domains: HashSet<String> = HashSet::new();

                // Walk the ENTIRE linked list so every allocated node and name string is freed,
                // even after the reporting cap is reached.
                while !current.is_null() {
                    let next = (*current).next;
                    let name_ptr = (*current).name;

                    if hits < 5 && !name_ptr.is_null() {
                        let mut len = 0usize;
                        while len < 256 && *name_ptr.add(len) != 0 {
                            len += 1;
                        }

                        if len > 0 {
                            let slice = std::slice::from_raw_parts(name_ptr, len);
                            let domain = String::from_utf16_lossy(slice).trim().to_lowercase();

                            if !domain.is_empty() {
                                for cheat_domain in &known_cheat_domains {
                                    if domain_matches_cheat_list(&domain, cheat_domain) {
                                        if reported_domains.insert(domain.clone()) {
                                            hits += 1;
                                            report.add(
                                                ScanFinding::new(
                                                    "Cheat Domain Found In DNS Cache",
                                                    FindingCategory::NetworkAndDns,
                                                    VerdictLevel::Warning,
                                                    format!(
                                                        "DNS Client Cache maintains resolution trace for: {}",
                                                        domain
                                                    ),
                                                )
                                                .with_evidence("Resolved Domain", domain.clone()),
                                            );
                                        }
                                        break;
                                    }
                                }
                            }
                        }
                    }

                    if let Some(free_fn) = dns_free {
                        if !name_ptr.is_null() {
                            free_fn(name_ptr as *mut std::ffi::c_void, DNS_FREE_FLAT);
                        }
                        free_fn(current as *mut std::ffi::c_void, DNS_FREE_FLAT);
                    }

                    current = next;
                }
            }
        }

        windows_sys::Win32::Foundation::FreeLibrary(dnsapi);
    }
}

type GetExtendedTcpTableFn = unsafe extern "system" fn(
    p_tcp_table: *mut std::ffi::c_void,
    pdw_size: *mut u32,
    b_order: i32,
    ul_af: u32,
    table_class: u32,
    reserved: u32,
) -> u32;

#[repr(C)]
#[derive(Clone, Copy)]
struct MibTcpRowOwnerPid {
    dw_state: u32,
    dw_local_addr: u32,
    dw_local_port: u32,
    dw_remote_addr: u32,
    dw_remote_port: u32,
    dw_owning_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibTcp6RowOwnerPid {
    uc_local_addr: [u8; 16],
    dw_local_scope_id: u32,
    dw_local_port: u32,
    uc_remote_addr: [u8; 16],
    dw_remote_scope_id: u32,
    dw_remote_port: u32,
    dw_state: u32,
    dw_owning_pid: u32,
}

struct TcpConnectionRow {
    state: u32,
    local_ip: IpAddr,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
    owning_pid: u32,
}

unsafe fn query_tcp_table_aligned(
    get_extended_tcp_table: GetExtendedTcpTableFn,
    af: u32,
) -> Option<Vec<u32>> {
    const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    let mut size = 0u32;
    let init_res = unsafe {
        get_extended_tcp_table(
            std::ptr::null_mut(),
            &mut size,
            1,
            af,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if init_res != ERROR_INSUFFICIENT_BUFFER && init_res != 0 {
        return None;
    }

    let mut alloc_bytes = (size as usize).saturating_add(4096).max(4096);
    let mut buf: Vec<u32> = vec![0u32; alloc_bytes.div_ceil(4)];

    for _ in 0..3 {
        let mut call_size = (buf.len() * std::mem::size_of::<u32>()) as u32;
        let res = unsafe {
            get_extended_tcp_table(
                buf.as_mut_ptr() as *mut std::ffi::c_void,
                &mut call_size,
                1,
                af,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if res == 0 {
            return Some(buf);
        }
        if res == ERROR_INSUFFICIENT_BUFFER {
            alloc_bytes = (call_size as usize)
                .max(buf.len() * std::mem::size_of::<u32>())
                .saturating_add(4096);
            buf.resize(alloc_bytes.div_ceil(4), 0u32);
        } else {
            return None;
        }
    }

    None
}

unsafe fn collect_tcp_connections(get_extended_tcp_table: GetExtendedTcpTableFn) -> Vec<TcpConnectionRow> {
    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;

    let mut connections = Vec::new();

    // 1. IPv4 TCP table
    if let Some(buf) = unsafe { query_tcp_table_aligned(get_extended_tcp_table, AF_INET) } {
        let buf_bytes = buf.len() * std::mem::size_of::<u32>();
        if buf_bytes >= 4 {
            let num_entries = buf[0] as usize;
            let needed = num_entries
                .checked_mul(std::mem::size_of::<MibTcpRowOwnerPid>())
                .and_then(|n| 4usize.checked_add(n));
            if let Some(total_bytes) = needed {
                if total_bytes <= buf_bytes {
                    let table_ptr =
                        unsafe { (buf.as_ptr() as *const u8).add(4) as *const MibTcpRowOwnerPid };
                    let rows = unsafe { std::slice::from_raw_parts(table_ptr, num_entries) };
                    for row in rows {
                        connections.push(TcpConnectionRow {
                            state: row.dw_state,
                            local_ip: IpAddr::V4(Ipv4Addr::from(row.dw_local_addr.to_ne_bytes())),
                            local_port: u16::from_be((row.dw_local_port & 0xFFFF) as u16),
                            remote_ip: IpAddr::V4(Ipv4Addr::from(row.dw_remote_addr.to_ne_bytes())),
                            remote_port: u16::from_be((row.dw_remote_port & 0xFFFF) as u16),
                            owning_pid: row.dw_owning_pid,
                        });
                    }
                }
            }
        }
    }

    // 2. IPv6 TCP table
    if let Some(buf) = unsafe { query_tcp_table_aligned(get_extended_tcp_table, AF_INET6) } {
        let buf_bytes = buf.len() * std::mem::size_of::<u32>();
        if buf_bytes >= 4 {
            let num_entries = buf[0] as usize;
            let needed = num_entries
                .checked_mul(std::mem::size_of::<MibTcp6RowOwnerPid>())
                .and_then(|n| 4usize.checked_add(n));
            if let Some(total_bytes) = needed {
                if total_bytes <= buf_bytes {
                    let table_ptr =
                        unsafe { (buf.as_ptr() as *const u8).add(4) as *const MibTcp6RowOwnerPid };
                    let rows = unsafe { std::slice::from_raw_parts(table_ptr, num_entries) };
                    for row in rows {
                        connections.push(TcpConnectionRow {
                            state: row.dw_state,
                            local_ip: IpAddr::V6(Ipv6Addr::from(row.uc_local_addr)),
                            local_port: u16::from_be((row.dw_local_port & 0xFFFF) as u16),
                            remote_ip: IpAddr::V6(Ipv6Addr::from(row.uc_remote_addr)),
                            remote_port: u16::from_be((row.dw_remote_port & 0xFFFF) as u16),
                            owning_pid: row.dw_owning_pid,
                        });
                    }
                }
            }
        }
    }

    connections
}

pub fn scan_active_connections(report: &mut ScanReport) {
    let mc_procs = crate::scanner::jvm::find_minecraft_processes();
    let mc_proc_map: HashMap<u32, String> = mc_procs
        .into_iter()
        .map(|p| (p.pid, p.client_brand))
        .collect();

    let proc_map = get_system_process_map();

    unsafe {
        let iphlpapi = windows_sys::Win32::System::LibraryLoader::LoadLibraryA(
            b"iphlpapi.dll\0".as_ptr(),
        );
        if iphlpapi.is_null() {
            return;
        }

        let p_get_table = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
            iphlpapi,
            b"GetExtendedTcpTable\0".as_ptr(),
        );

        if let Some(func) = p_get_table {
            let get_extended_tcp_table: GetExtendedTcpTableFn = std::mem::transmute(func);
            let rows = collect_tcp_connections(get_extended_tcp_table);

            const MIB_TCP_STATE_CLOSED: u32 = 1;
            const MIB_TCP_STATE_LISTEN: u32 = 2;
            const MIB_TCP_STATE_TIME_WAIT: u32 = 11;

            for row in rows {
                if row.state == MIB_TCP_STATE_CLOSED || row.state == MIB_TCP_STATE_TIME_WAIT {
                    continue;
                }

                let local_port = row.local_port;
                let remote_port = row.remote_port;
                let local_ip = row.local_ip;
                let remote_ip = row.remote_ip;
                let proc_name = proc_map
                    .get(&row.owning_pid)
                    .map(|s| s.to_lowercase())
                    .unwrap_or_default();

                // 1. Audit Minecraft process for connections to Discord RPC or local cheat daemon
                if let Some(brand) = mc_proc_map.get(&row.owning_pid) {
                    if remote_ip.is_loopback() && (6463..=6472).contains(&remote_port) {
                        report.add(
                            ScanFinding::new(
                                "Minecraft Process Connected to Discord RPC",
                                FindingCategory::NetworkAndDns,
                                VerdictLevel::Information,
                                format!(
                                    "Minecraft process (PID: {}) maintains an active IPC connection to Discord RPC (port: {}).",
                                    row.owning_pid, remote_port
                                ),
                            )
                            .with_evidence("Process PID", row.owning_pid.to_string())
                            .with_evidence("Local Port", local_port.to_string())
                            .with_evidence("Remote RPC Port", remote_port.to_string()),
                        );
                    } else if remote_ip.is_loopback() && remote_port != 25565 && remote_port != 0 {
                        let is_launcher_ipc = brand.contains("Feather")
                            || brand.contains("Dawn")
                            || brand.contains("Lunar")
                            || brand.contains("Badlion")
                            || brand.contains("Prism")
                            || brand.contains("Modrinth")
                            || brand.contains("CurseForge")
                            || brand.contains("LabyMod");

                        if is_launcher_ipc {
                            report.add(
                                ScanFinding::new(
                                    "Minecraft Client Launcher Localhost IPC",
                                    FindingCategory::NetworkAndDns,
                                    VerdictLevel::Information,
                                    format!(
                                        "{} process (PID: {}) maintains a local IPC connection (localhost:{}:{}). This is standard launcher communication (e.g. chat, cosmetics, status).",
                                        brand, row.owning_pid, remote_ip, remote_port
                                    ),
                                )
                                .with_evidence("Process PID", row.owning_pid.to_string())
                                .with_evidence("Client", brand.clone())
                                .with_evidence("Local Address", format!("{}:{}", local_ip, local_port))
                                .with_evidence("Remote Address", format!("{}:{}", remote_ip, remote_port)),
                            );
                        } else {
                            report.add(
                                ScanFinding::new(
                                    "Minecraft Process Localhost IPC Connection",
                                    FindingCategory::NetworkAndDns,
                                    VerdictLevel::Warning,
                                    format!(
                                        "Minecraft process (PID: {}) is communicating with a local service (localhost:{}:{}). This may indicate an injector communicating over WebSockets/HTTP.",
                                        row.owning_pid, remote_ip, remote_port
                                    ),
                                )
                                .with_evidence("Process PID", row.owning_pid.to_string())
                                .with_evidence("Local Address", format!("{}:{}", local_ip, local_port))
                                .with_evidence("Remote Address", format!("{}:{}", remote_ip, remote_port)),
                            );
                        }
                    }
                }

                // 2. Detect suspicious network usage by cmd.exe (PE Injection / Process Hollowing)
                if proc_name == "cmd.exe" {
                    let (_, actual_path) = crate::scanner::jvm::get_process_info_by_pid(row.owning_pid);
                    let app_evidence = if actual_path.is_empty() {
                        "cmd.exe".to_string()
                    } else {
                        actual_path
                    };
                    report.add(
                        ScanFinding::new(
                            "App Has Suspicious Data Usage (Possible PE Injection/Bypass Related): cmd.exe",
                            FindingCategory::NetworkAndDns,
                            VerdictLevel::Detection,
                            format!(
                                "Command prompt process cmd.exe (PID: {}) has an active TCP network socket ({}:{} -> {}:{}). Standard cmd.exe does not initiate network connections — this indicates code injection (PE Injection / Process Hollowing) or a hidden cheat loader.",
                                row.owning_pid, local_ip, local_port, remote_ip, remote_port
                            ),
                        )
                        .with_evidence("Application", app_evidence)
                        .with_evidence("Process PID", row.owning_pid.to_string())
                        .with_evidence("Local Address", format!("{}:{}", local_ip, local_port))
                        .with_evidence("Remote Address", format!("{}:{}", remote_ip, remote_port))
                        .with_evidence("TCP Socket State", format!("{}", row.state)),
                    );
                }

                // 3. Detect suspicious network activity from powershell.exe
                if proc_name == "powershell.exe" {
                    let cheat_ports = [1337, 31337, 20888, 4444];
                    if cheat_ports.contains(&remote_port) || (remote_ip.is_loopback() && remote_port != 0) {
                        let (_, actual_path) = crate::scanner::jvm::get_process_info_by_pid(row.owning_pid);
                        let app_evidence = if actual_path.is_empty() {
                            "powershell.exe".to_string()
                        } else {
                            actual_path
                        };
                        report.add(
                            ScanFinding::new(
                                "App Has Suspicious Data Usage (Possible PE Injection/Bypass Related): powershell.exe",
                                FindingCategory::NetworkAndDns,
                                VerdictLevel::Warning,
                                format!(
                                    "PowerShell process (PID: {}) is communicating over the network with {}:{}. Verify for potential downloading or control of an external cheat tool.",
                                    row.owning_pid, remote_ip, remote_port
                                ),
                            )
                            .with_evidence("Application", app_evidence)
                            .with_evidence("Process PID", row.owning_pid.to_string())
                            .with_evidence("Remote Address", format!("{}:{}", remote_ip, remote_port)),
                        );
                    }
                }

                // 4. Check if any process is listening on common cheat ports (e.g. 1337, 31337)
                if row.state == MIB_TCP_STATE_LISTEN {
                    let cheat_ports = [1337, 31337, 20888];
                    if cheat_ports.contains(&local_port) {
                        report.add(
                            ScanFinding::new(
                                "Suspicious Cheat Port Listener Detected",
                                FindingCategory::NetworkAndDns,
                                VerdictLevel::Warning,
                                format!(
                                    "Detected a process (PID: {}) listening on a suspicious cheat control port: {}.",
                                    row.owning_pid, local_port
                                ),
                            )
                            .with_evidence("Process PID", row.owning_pid.to_string())
                            .with_evidence("Listening Port", local_port.to_string()),
                        );
                    }
                }
            }
        }

        windows_sys::Win32::Foundation::FreeLibrary(iphlpapi);
    }

    check_cmd_module_injection(report, &proc_map);
}

fn get_system_process_map() -> HashMap<u32, String> {
    let mut map = HashMap::new();
    unsafe {
        let snapshot = windows_sys::Win32::System::Diagnostics::ToolHelp::CreateToolhelp32Snapshot(
            windows_sys::Win32::System::Diagnostics::ToolHelp::TH32CS_SNAPPROCESS,
            0,
        );
        if snapshot != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            let mut entry: windows_sys::Win32::System::Diagnostics::ToolHelp::PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<windows_sys::Win32::System::Diagnostics::ToolHelp::PROCESSENTRY32W>() as u32;

            if windows_sys::Win32::System::Diagnostics::ToolHelp::Process32FirstW(snapshot, &mut entry) != 0 {
                loop {
                    let len = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
                    let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                    map.insert(entry.th32ProcessID, name);

                    if windows_sys::Win32::System::Diagnostics::ToolHelp::Process32NextW(snapshot, &mut entry) == 0 {
                        break;
                    }
                }
            }
            windows_sys::Win32::Foundation::CloseHandle(snapshot);
        }
    }
    map
}

fn check_cmd_module_injection(
    report: &mut ScanReport,
    proc_map: &HashMap<u32, String>,
) {
    let sys_root = std::env::var("SystemRoot")
        .unwrap_or_else(|_| "C:\\Windows".to_string())
        .to_lowercase();
    let system32_prefix = format!("{}\\system32\\", sys_root);
    let syswow64_prefix = format!("{}\\syswow64\\", sys_root);

    for (pid, name) in proc_map {
        // Modern Windows 11 Store/WinUI CalculatorApp.exe legitimately loads network DLLs.
        if name.eq_ignore_ascii_case("calculatorapp.exe") {
            continue;
        }

        let is_non_network_host = name.eq_ignore_ascii_case("cmd.exe")
            || name.eq_ignore_ascii_case("notepad.exe")
            || name.eq_ignore_ascii_case("calc.exe");

        if is_non_network_host {
            // Skip modern Windows 11 Store / WinUI Notepad residing under WindowsApps
            let (_, proc_path) = crate::scanner::jvm::get_process_info_by_pid(*pid);
            let proc_path_lower = proc_path.to_lowercase();
            if proc_path_lower.contains("\\windowsapps\\") {
                continue;
            }

            unsafe {
                let snapshot = windows_sys::Win32::System::Diagnostics::ToolHelp::CreateToolhelp32Snapshot(
                    windows_sys::Win32::System::Diagnostics::ToolHelp::TH32CS_SNAPMODULE
                        | windows_sys::Win32::System::Diagnostics::ToolHelp::TH32CS_SNAPMODULE32,
                    *pid,
                );

                if snapshot != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
                    let mut entry: windows_sys::Win32::System::Diagnostics::ToolHelp::MODULEENTRY32W = std::mem::zeroed();
                    entry.dwSize = std::mem::size_of::<windows_sys::Win32::System::Diagnostics::ToolHelp::MODULEENTRY32W>() as u32;

                    if windows_sys::Win32::System::Diagnostics::ToolHelp::Module32FirstW(snapshot, &mut entry) != 0 {
                        loop {
                            let len = entry.szModule.iter().position(|&c| c == 0).unwrap_or(entry.szModule.len());
                            let mod_name = String::from_utf16_lossy(&entry.szModule[..len]).to_lowercase();

                            if mod_name == "ws2_32.dll" || mod_name == "wininet.dll" || mod_name == "winhttp.dll" {
                                let path_len = entry.szExePath.iter().position(|&c| c == 0).unwrap_or(entry.szExePath.len());
                                let mod_path = String::from_utf16_lossy(&entry.szExePath[..path_len]);
                                let mod_path_lower = mod_path.to_lowercase();
                                let from_system_dir = mod_path_lower.starts_with(&system32_prefix)
                                    || mod_path_lower.starts_with(&syswow64_prefix);

                                // Stock Windows 11 Notepad/Calculator legitimately load System32 wininet/ws2_32;
                                // only warn on cmd.exe or DLLs loaded from outside Windows system directories.
                                if from_system_dir && !name.eq_ignore_ascii_case("cmd.exe") {
                                    break;
                                }

                                let note = if from_system_dir {
                                    "The library originates from the Windows system directory (possibly a legitimate shell/Win11 component — requires verification)."
                                } else {
                                    "The library originates OUTSIDE the Windows system directory — high suspicion of DLL hijacking / PE Injection."
                                };

                                report.add(
                                    ScanFinding::new(
                                        format!("Network Module Loaded in {} (Review for Possible Injection)", name),
                                        FindingCategory::TamperingAndAntiForensics,
                                        VerdictLevel::Warning,
                                        format!(
                                            "Detected loaded network module {} in process {} (PID: {}). {}",
                                            mod_name, name, pid, note
                                        ),
                                    )
                                    .with_evidence("Target Process", name.clone())
                                    .with_evidence("PID", pid.to_string())
                                    .with_evidence("Loaded Network DLL", mod_name)
                                    .with_evidence("Module Path", mod_path),
                                );
                                break;
                            }

                            if windows_sys::Win32::System::Diagnostics::ToolHelp::Module32NextW(snapshot, &mut entry) == 0 {
                                break;
                            }
                        }
                    }
                    windows_sys::Win32::Foundation::CloseHandle(snapshot);
                }
            }
        }
    }
}

pub fn check_hosts_file_integrity(report: &mut ScanReport) {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    let hosts_path = std::path::PathBuf::from(&sys_root)
        .join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts");
    if !hosts_path.exists() {
        return;
    }

    let mtime = std::fs::metadata(&hosts_path)
        .and_then(|m| m.modified())
        .ok();
    let (mod_time_str, in_current_session) = if let Some(st) = mtime {
        (
            crate::scanner::forensics::format_system_time(st),
            crate::scanner::forensics::is_system_time_in_current_session(st),
        )
    } else {
        ("Unknown".to_string(), false)
    };

    let content = match std::fs::read_to_string(&hosts_path) {
        Ok(c) => c,
        Err(_) => return,
    };

    let hosts_path_str = hosts_path.to_string_lossy().to_string();
    scan_hosts_text_with_path(&content, &hosts_path_str, &mod_time_str, in_current_session, report);
}

#[allow(dead_code)]
fn scan_hosts_text(
    content: &str,
    mod_time_str: &str,
    in_current_session: bool,
    report: &mut ScanReport,
) {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    let default_path = format!("{}\\System32\\drivers\\etc\\hosts", sys_root);
    scan_hosts_text_with_path(content, &default_path, mod_time_str, in_current_session, report);
}

fn scan_hosts_text_with_path(
    content: &str,
    hosts_path_str: &str,
    mod_time_str: &str,
    in_current_session: bool,
    report: &mut ScanReport,
) {
    let anticheat_domains = [
        "detect.ac",
        "api.detect.ac",
        "echo.ac",
        "paladin.ac",
        "badlion.net",
        "lunarclient.com",
        "authserver.mojang.com",
        "sessionserver.mojang.com",
        "api.mojang.com",
        "minecraft.net",
    ];

    let cheat_auth_domains = [
        "vape.gg",
        "drip.gg",
        "slinky.gg",
        "entropy.club",
        "doomsday.client",
        "doomsday.rip",
        "kura.client",
        "prestigeclient.vip",
        "breeze.rip",
    ];

    let mut custom_entries_count = 0usize;

    for raw_line in content.lines() {
        // Strip inline `#` comments BEFORE parsing IP and hostnames
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }

        // Split line into IP and hostname parts
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }

        let ip = parts[0];
        let is_loopback_or_sinkhole = ip == "127.0.0.1"
            || ip == "0.0.0.0"
            || ip == "::1"
            || ip == "::"
            || ip.parse::<IpAddr>().map(|a| a.is_loopback() || a.is_unspecified()).unwrap_or(false);

        for &domain in &parts[1..] {
            let domain_lower = domain.to_lowercase();

            // Skip standard localhost entries
            if domain_lower == "localhost"
                || domain_lower == "localhost.localdomain"
                || domain_lower == "broadcasthost"
                || domain_lower.ends_with(".local")
                || domain_lower == "host.docker.internal"
            {
                continue;
            }

            custom_entries_count += 1;

            // 1. Check for redirection / blocking of anticheat domains or Minecraft authentication
            for ac in &anticheat_domains {
                if domain_lower == *ac || domain_lower.ends_with(&format!(".{}", ac)) {
                    let (verdict, scope_desc) = if in_current_session {
                        (
                            VerdictLevel::Detection,
                            "Hosts file modified during the CURRENT system session (after PC boot)",
                        )
                    } else {
                        (
                            VerdictLevel::Detection,
                            "Persistent hosts file modification",
                        )
                    };

                    let title = if is_loopback_or_sinkhole {
                        "Anti-Cheat / Mojang Auth Domain Blocked in Hosts File"
                    } else {
                        "DNS Spoofing / Mock Authentication Server in Hosts File"
                    };

                    report.add(
                        ScanFinding::new(
                            title,
                            FindingCategory::NetworkAndDns,
                            verdict,
                            format!(
                                "Detected blocking or redirection of an anti-cheat or Minecraft authentication domain in the hosts file: {} -> {}. This may be used to hide cheats or bypass account verification.",
                                domain_lower, ip
                            ),
                        )
                        .with_evidence("Redirected Domain", domain_lower.clone())
                        .with_evidence("Target IP Address", ip.to_string())
                        .with_evidence("Hosts File Path", hosts_path_str.to_string())
                        .with_evidence("File Modified Time", mod_time_str.to_string())
                        .with_evidence("Session State", scope_desc.to_string()),
                    );
                    break;
                }
            }

            // 2. Check for cheat license emulator / cracked auth redirection
            for ch in &cheat_auth_domains {
                if domain_lower == *ch || domain_lower.ends_with(&format!(".{}", ch)) {
                    report.add(
                        ScanFinding::new(
                            "Cheat Authentication Server Spoofing in Hosts File",
                            FindingCategory::NetworkAndDns,
                            VerdictLevel::Detection,
                            format!(
                                "Detected redirection of cheat authentication domain {} to {} in the hosts file (local license emulator / cracked cheat).",
                                domain_lower, ip
                            ),
                        )
                        .with_evidence("Cheat Domain", domain_lower.clone())
                        .with_evidence("Target IP Address", ip.to_string())
                        .with_evidence("Hosts File Path", hosts_path_str.to_string())
                        .with_evidence("File Modified Time", mod_time_str.to_string()),
                    );
                    break;
                }
            }
        }
    }

    if custom_entries_count > 0 && report.findings.iter().all(|f| f.name != "Custom Hosts File Entries Present") {
        report.add(
            ScanFinding::new(
                "Custom Hosts File Entries Present",
                FindingCategory::NetworkAndDns,
                VerdictLevel::Information,
                format!(
                    "The hosts file contains {} custom domain-to-IP mapping entries. Last modified: {}.",
                    custom_entries_count, mod_time_str
                ),
            )
            .with_evidence("Custom Entry Count", custom_entries_count.to_string())
            .with_evidence("File Modified Time", mod_time_str.to_string()),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scan_hosts_text_detection() {
        let hosts_content = r#"
# Copyright (c) 1993-2009 Microsoft Corp.
127.0.0.1       localhost
::1             localhost
127.0.0.1       detect.ac
0.0.0.0         api.detect.ac
127.0.0.1       authserver.mojang.com
127.0.0.1       vape.gg
"#;
        let mut report = ScanReport::new(true);
        scan_hosts_text(hosts_content, "2026-10-04 12:00:00", true, &mut report);

        let titles: Vec<&str> = report.findings.iter().map(|f| f.name.as_str()).collect();
        assert!(titles.contains(&"Anti-Cheat / Mojang Auth Domain Blocked in Hosts File"));
        assert!(titles.contains(&"Cheat Authentication Server Spoofing in Hosts File"));
    }

    #[test]
    fn test_hosts_inline_comments_and_ipv6_loopback() {
        let hosts_content = r#"
127.0.0.1 localhost # do not block vape.gg or detect.ac in comment
::1       detect.ac # ipv6 loopback block
"#;
        let mut report = ScanReport::new(true);
        scan_hosts_text(hosts_content, "2026-10-04 12:00:00", true, &mut report);

        assert!(
            report.findings.iter().all(|f| f.name != "Cheat Authentication Server Spoofing in Hosts File"),
            "Inline comment mentioning vape.gg must not trigger detection"
        );
        assert!(
            report.findings.iter().any(|f| f.name == "Anti-Cheat / Mojang Auth Domain Blocked in Hosts File"),
            "::1 must be treated as loopback blocking"
        );
    }

    #[test]
    fn test_dns_domain_matching_avoids_substrings() {
        assert!(domain_matches_cheat_list("vape.gg", "vape.gg"));
        assert!(domain_matches_cheat_list("api.vape.gg", "vape.gg"));
        assert!(!domain_matches_cheat_list("antivape.gg", "vape.gg"));
        assert!(!domain_matches_cheat_list("vape.gg.example.com", "vape.gg"));
        assert!(domain_matches_cheat_list("ravenbplus.com", "ravenbplus"));
        assert!(!domain_matches_cheat_list("notravenbplus.com", "ravenbplus"));
    }
}
