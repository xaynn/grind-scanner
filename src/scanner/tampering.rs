use crate::report::{FindingCategory, ScanFinding, ScanReport, VerdictLevel};
use std::io::Read;
use std::mem::zeroed;
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QueryServiceStatus,
    QUERY_SERVICE_CONFIGW, SC_MANAGER_CONNECT, SERVICE_DISABLED, SERVICE_QUERY_CONFIG,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
};

#[derive(Clone, Debug)]
pub struct SystemBootInfo {
    pub boot_time: chrono::DateTime<chrono::Local>,
    #[allow(dead_code)]
    pub uptime_secs: u64,
    pub uptime_formatted: String,
    pub is_recent_reboot: bool,
}

pub fn get_system_boot_info() -> SystemBootInfo {
    let uptime_ms = unsafe {
        windows_sys::Win32::System::SystemInformation::GetTickCount64()
    };
    let uptime_secs = uptime_ms / 1000;
    let now = chrono::Local::now();
    let boot_time = now - chrono::Duration::milliseconds(uptime_ms as i64);

    let days = uptime_secs / 86400;
    let hours = (uptime_secs % 86400) / 3600;
    let mins = (uptime_secs % 3600) / 60;
    let secs = uptime_secs % 60;

    let uptime_formatted = if days > 0 {
        format!("{}d {}h {}m", days, hours, mins)
    } else if hours > 0 {
        format!("{}h {}m", hours, mins)
    } else {
        format!("{}m {}s", mins, secs)
    };

    // If system was booted/rebooted less than 25 minutes ago
    let is_recent_reboot = uptime_secs < 25 * 60;

    SystemBootInfo {
        boot_time,
        uptime_secs,
        uptime_formatted,
        is_recent_reboot,
    }
}

pub fn check_system_tampering(report: &mut ScanReport) {
    check_system_boot_and_uptime(report);
    check_forensic_services(report);
    check_event_log_clearing(report);
    check_windows_boot_log(report);
    check_event_id_7045_drivers(report);
    check_system_time_manipulation(report);
    check_loaded_kernel_drivers(report);
    check_system_code_integrity(report);
    check_custom_root_ca_certificates(report);
    check_clear_explorer_tampering(report);
}

fn check_system_boot_and_uptime(report: &mut ScanReport) {
    let info = get_system_boot_info();
    let boot_str = info.boot_time.format("%Y-%m-%d %H:%M:%S").to_string();

    if info.is_recent_reboot {
        report.add(
            ScanFinding::new(
                "Recent Windows System Reboot",
                FindingCategory::TamperingAndAntiForensics,
                VerdictLevel::Warning,
                format!(
                    "The system was rebooted/started only {} ago (boot time: {}). Rebooting right before a screenshare is commonly used to clear RAM and remove injector processes.",
                    info.uptime_formatted, boot_str
                ),
            )
            .with_evidence("Boot Time", boot_str)
            .with_evidence("System Uptime", info.uptime_formatted),
        );
    } else {
        report.add(
            ScanFinding::new(
                "Windows System Boot Time",
                FindingCategory::WindowsForensics,
                VerdictLevel::Information,
                format!(
                    "Windows started at {} (continuous uptime: {}).",
                    boot_str, info.uptime_formatted
                ),
            )
            .with_evidence("Boot Time", boot_str)
            .with_evidence("System Uptime", info.uptime_formatted),
        );
    }
}

fn is_service_disabled(service: windows_sys::Win32::System::Services::SC_HANDLE) -> Option<bool> {
    unsafe {
        let mut bytes_needed = 0u32;
        let _ = QueryServiceConfigW(service, std::ptr::null_mut(), 0, &mut bytes_needed);
        if bytes_needed == 0 || bytes_needed > 64 * 1024 {
            return None;
        }
        let usize_len = (bytes_needed as usize).div_ceil(std::mem::size_of::<usize>());
        let mut buf = vec![0usize; usize_len];
        let cfg_ptr = buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW;
        if QueryServiceConfigW(
            service,
            cfg_ptr,
            (buf.len() * std::mem::size_of::<usize>()) as u32,
            &mut bytes_needed,
        ) != 0
        {
            return Some((*cfg_ptr).dwStartType == SERVICE_DISABLED);
        }
    }
    None
}

fn check_forensic_services(report: &mut ScanReport) {
    const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;

    let services = [
        ("SysMain", "SysMain (Prefetch/SuperFetch Service)", VerdictLevel::Warning),
        ("PcaSvc", "Program Compatibility Assistant (PcaSvc)", VerdictLevel::Information),
        ("DPS", "Diagnostic Policy Service (DPS / SRUM Engine)", VerdictLevel::Warning),
        ("EventLog", "Windows Event Log (EventLog)", VerdictLevel::Detection),
        ("Dnscache", "DNS Client Cache Service (Dnscache)", VerdictLevel::Warning),
        ("W32Time", "Windows Time Synchronization Service (W32Time)", VerdictLevel::Warning),
    ];

    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return;
        }

        for (svc_name, display_name, severity) in &services {
            let svc_w: Vec<u16> = format!("{}\0", svc_name).encode_utf16().collect();
            let mut has_config_access = true;
            let mut service = OpenServiceW(
                scm,
                svc_w.as_ptr(),
                SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
            );

            if service.is_null() {
                has_config_access = false;
                service = OpenServiceW(scm, svc_w.as_ptr(), SERVICE_QUERY_STATUS);
            }

            if service.is_null() {
                let err = GetLastError();
                // Only report a missing service when SCM explicitly confirms it does not exist (1060).
                // ERROR_ACCESS_DENIED (5) occurs normally for protected services under non-elevated tokens.
                if err == ERROR_SERVICE_DOES_NOT_EXIST {
                    report.add(
                        ScanFinding::new(
                            format!("Critical Service Missing: {}", svc_name),
                            FindingCategory::TamperingAndAntiForensics,
                            *severity,
                            format!("Service {} does not exist or has been uninstalled.", display_name),
                        )
                        .with_evidence("Service", svc_name.to_string())
                        .with_evidence("Win32 Error", err.to_string()),
                    );
                }
                continue;
            }

            // W32Time defaults to Manual Trigger Start on Windows and is normally stopped between syncs.
            // Only flag W32Time if its start type is explicitly SERVICE_DISABLED.
            if *svc_name == "W32Time" {
                if has_config_access && is_service_disabled(service) == Some(true) {
                    report.add(
                        ScanFinding::new(
                            "Forensic Service Disabled: W32Time",
                            FindingCategory::TamperingAndAntiForensics,
                            VerdictLevel::Warning,
                            format!(
                                "{} is explicitly disabled (SERVICE_DISABLED). Attackers sometimes disable W32Time before rolling back the system clock.",
                                display_name
                            ),
                        )
                        .with_evidence("Service", "W32Time".to_string())
                        .with_evidence("StartType", "SERVICE_DISABLED (4)".to_string()),
                    );
                }
                CloseServiceHandle(service);
                continue;
            }

            let mut status: SERVICE_STATUS = zeroed();
            if QueryServiceStatus(service, &mut status) != 0 {
                if status.dwCurrentState != SERVICE_RUNNING {
                    report.add(
                        ScanFinding::new(
                            format!("Forensic Service Not Running: {}", svc_name),
                            FindingCategory::TamperingAndAntiForensics,
                            *severity,
                            format!("{} is stopped or disabled (State: {}). Often done by bypassers to stop artifacts.", display_name, status.dwCurrentState),
                        )
                        .with_evidence("Service", svc_name.to_string())
                        .with_evidence("State Code", status.dwCurrentState.to_string()),
                    );
                }
            }

            CloseServiceHandle(service);
        }

        CloseServiceHandle(scm);
    }
}

type EvtHandle = *mut std::ffi::c_void;

type EvtQueryFn = unsafe extern "system" fn(
    session: EvtHandle,
    path: *const u16,
    query: *const u16,
    flags: u32,
) -> EvtHandle;

type EvtNextFn = unsafe extern "system" fn(
    result_set: EvtHandle,
    event_array_size: u32,
    event_array: *mut EvtHandle,
    timeout: u32,
    flags: u32,
    returned: *mut u32,
) -> i32;

type EvtCloseFn = unsafe extern "system" fn(handle: EvtHandle) -> i32;

type EvtRenderFn = unsafe extern "system" fn(
    context: EvtHandle,
    fragment: EvtHandle,
    flags: u32,
    buffer_size: u32,
    buffer: *mut std::ffi::c_void,
    buffer_used: *mut u32,
    property_count: *mut u32,
) -> i32;

struct EvtHandleGuard {
    handle: EvtHandle,
    close_fn: EvtCloseFn,
}

impl EvtHandleGuard {
    fn new(handle: EvtHandle, close_fn: EvtCloseFn) -> Option<Self> {
        if handle.is_null() {
            None
        } else {
            Some(Self { handle, close_fn })
        }
    }

    fn raw(&self) -> EvtHandle {
        self.handle
    }
}

impl Drop for EvtHandleGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                (self.close_fn)(self.handle);
            }
        }
    }
}

struct WevtApi {
    evt_query: EvtQueryFn,
    evt_next: EvtNextFn,
    evt_close: EvtCloseFn,
    evt_render: EvtRenderFn,
}

static WEVT_API: OnceLock<Option<WevtApi>> = OnceLock::new();

fn get_wevt_api() -> Option<&'static WevtApi> {
    WEVT_API
        .get_or_init(|| unsafe {
            let wevtapi = windows_sys::Win32::System::LibraryLoader::LoadLibraryA(
                b"wevtapi.dll\0".as_ptr(),
            );
            if wevtapi.is_null() {
                return None;
            }
            let p_query = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
                wevtapi,
                b"EvtQuery\0".as_ptr(),
            );
            let p_next = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
                wevtapi,
                b"EvtNext\0".as_ptr(),
            );
            let p_close = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
                wevtapi,
                b"EvtClose\0".as_ptr(),
            );
            let p_render = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
                wevtapi,
                b"EvtRender\0".as_ptr(),
            );

            match (p_query, p_next, p_close, p_render) {
                (Some(f_query), Some(f_next), Some(f_close), Some(f_render)) => Some(WevtApi {
                    evt_query: std::mem::transmute(f_query),
                    evt_next: std::mem::transmute(f_next),
                    evt_close: std::mem::transmute(f_close),
                    evt_render: std::mem::transmute(f_render),
                }),
                _ => {
                    windows_sys::Win32::Foundation::FreeLibrary(wevtapi);
                    None
                }
            }
        })
        .as_ref()
}

impl WevtApi {
    fn query(&self, channel: &str, xpath: &str) -> Option<EvtHandleGuard> {
        const EVT_QUERY_CHANNEL_PATH: u32 = 0x1;
        const EVT_QUERY_REVERSE_DIRECTION: u32 = 0x200;

        let chan_w: Vec<u16> = format!("{}\0", channel).encode_utf16().collect();
        let query_w: Vec<u16> = format!("{}\0", xpath).encode_utf16().collect();

        let raw = unsafe {
            (self.evt_query)(
                std::ptr::null_mut(),
                chan_w.as_ptr(),
                query_w.as_ptr(),
                EVT_QUERY_CHANNEL_PATH | EVT_QUERY_REVERSE_DIRECTION,
            )
        };
        EvtHandleGuard::new(raw, self.evt_close)
    }

    fn next_batch(&self, query: &EvtHandleGuard, batch_size: usize) -> Vec<EvtHandleGuard> {
        let mut raw_events = vec![std::ptr::null_mut(); batch_size];
        let mut returned = 0u32;
        let ok = unsafe {
            (self.evt_next)(
                query.raw(),
                batch_size as u32,
                raw_events.as_mut_ptr(),
                500,
                0,
                &mut returned,
            )
        };
        if ok == 0 || returned == 0 {
            return Vec::new();
        }
        let count = (returned as usize).min(batch_size);
        raw_events[..count]
            .iter()
            .filter_map(|&h| EvtHandleGuard::new(h, self.evt_close))
            .collect()
    }

    fn render_xml(&self, event: &EvtHandleGuard) -> Option<String> {
        const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
        const EVT_RENDER_EVENT_XML: u32 = 1;
        const MAX_XML_BYTES: usize = 512 * 1024;

        let mut buf = vec![0u16; 4096];
        let mut used = 0u32;
        let mut prop_count = 0u32;

        let ok = unsafe {
            (self.evt_render)(
                std::ptr::null_mut(),
                event.raw(),
                EVT_RENDER_EVENT_XML,
                (buf.len() * 2) as u32,
                buf.as_mut_ptr() as *mut std::ffi::c_void,
                &mut used,
                &mut prop_count,
            )
        };

        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_INSUFFICIENT_BUFFER || used == 0 || (used as usize) > MAX_XML_BYTES {
                return None;
            }
            buf.resize((used as usize).div_ceil(2), 0u16);
            used = 0;
            let retry_ok = unsafe {
                (self.evt_render)(
                    std::ptr::null_mut(),
                    event.raw(),
                    EVT_RENDER_EVENT_XML,
                    (buf.len() * 2) as u32,
                    buf.as_mut_ptr() as *mut std::ffi::c_void,
                    &mut used,
                    &mut prop_count,
                )
            };
            if retry_ok == 0 || used == 0 {
                return None;
            }
        }

        if used == 0 {
            return None;
        }
        let xml_len = ((used as usize) / 2).saturating_sub(1).min(buf.len());
        Some(String::from_utf16_lossy(&buf[..xml_len]))
    }
}

fn check_event_log_clearing(report: &mut ScanReport) {
    let Some(api) = get_wevt_api() else {
        return;
    };

    let checks = [
        ("Security", "*[System[(EventID=1102)]]", 1102, "The audit log was cleared"),
        ("System", "*[System[(EventID=104)]]", 104, "The log file was cleared"),
    ];

    let boot_secs = crate::scanner::forensics::get_boot_unix_timestamp();
    let now_secs = chrono::Utc::now().timestamp().max(0) as u64;
    const RECENT_WINDOW_SECS: u64 = 24 * 3600;
    const MAX_EVENTS_PER_CHANNEL: usize = 64;

    for (channel, query, event_id, desc) in checks {
        let Some(h_query) = api.query(channel, query) else {
            continue;
        };

        let mut inspected = 0usize;
        let mut reported_channel = false;

        while inspected < MAX_EVENTS_PER_CHANNEL && !reported_channel {
            let batch = api.next_batch(&h_query, 16);
            if batch.is_empty() {
                break;
            }

            for h_event in batch {
                inspected += 1;
                let Some(xml_text) = api.render_xml(&h_event) else {
                    continue;
                };

                let time_opt = extract_xml_system_time(&xml_text);
                let mut is_current_or_recent = false;
                let mut is_older_than_30_days = false;
                let mut time_display = time_opt
                    .clone()
                    .unwrap_or_else(|| "Recorded in Event Log".to_string());

                if let Some(ref t_str) = time_opt {
                    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(t_str) {
                        let unix_secs = dt.timestamp().max(0) as u64;
                        let in_session = unix_secs >= boot_secs.saturating_sub(60);
                        let in_24h = now_secs.saturating_sub(unix_secs) <= RECENT_WINDOW_SECS;
                        is_current_or_recent = in_session || in_24h;
                        is_older_than_30_days = now_secs.saturating_sub(unix_secs) > 30 * 86400;
                        let local_dt: chrono::DateTime<chrono::Local> =
                            dt.with_timezone(&chrono::Local);
                        time_display = local_dt.format("%Y-%m-%d %H:%M:%S").to_string();
                    }
                }

                if is_current_or_recent {
                    report.add(
                        ScanFinding::new(
                            format!("Windows Event Log Cleared (Event ID {})", event_id),
                            FindingCategory::TamperingAndAntiForensics,
                            VerdictLevel::Detection,
                            format!(
                                "Recent clearing of the '{}' event log ({}) was detected in the current session or within the last 24 hours. This is a critical indicator of a cleaner tool or the 'wevtutil cl' command.",
                                channel, desc
                            ),
                        )
                        .with_evidence("Event Log", channel.to_string())
                        .with_evidence("Event ID", format!("{} ({})", event_id, desc))
                        .with_evidence("Event Time (SystemTime)", time_display)
                        .with_evidence("Time Window", "Current session / last 24h".to_string()),
                    );
                    reported_channel = true;
                    break;
                } else if !is_older_than_30_days {
                    // Older than current session and 24h: log as Information only (never a ban)
                    report.add(
                        ScanFinding::new(
                            format!("Historical Windows Event Log Clear (Event ID {})", event_id),
                            FindingCategory::WindowsForensics,
                            VerdictLevel::Information,
                            format!(
                                "The '{}' event log contains a historical log-clear record ({}) from outside the current session (at: {}).",
                                channel, desc, time_display
                            ),
                        )
                        .with_evidence("Event Log", channel.to_string())
                        .with_evidence("Event ID", format!("{} ({})", event_id, desc))
                        .with_evidence("Event Time (SystemTime)", time_display)
                        .with_evidence("Time Window", "Historical (outside current session)".to_string()),
                    );
                    reported_channel = true;
                    break;
                } else {
                    // Reverse chronological order: all remaining events are even older
                    reported_channel = true;
                    break;
                }
            }
        }
    }
}

fn extract_xml_system_time(xml: &str) -> Option<String> {
    if let Some(pos) = xml.find("SystemTime='") {
        if let Some(end) = xml[pos + 12..].find('\'') {
            return Some(xml[pos + 12..pos + 12 + end].to_string());
        }
    } else if let Some(pos) = xml.find("SystemTime=\"") {
        if let Some(end) = xml[pos + 12..].find('"') {
            return Some(xml[pos + 12..pos + 12 + end].to_string());
        }
    }
    None
}

pub fn check_event_id_7045_drivers(report: &mut ScanReport) {
    let Some(api) = get_wevt_api() else {
        return;
    };

    let Some(h_query) = api.query("System", "*[System[(EventID=7045)]]") else {
        return;
    };

    let boot_secs = crate::scanner::forensics::get_boot_unix_timestamp();
    let mut reported_services = std::collections::HashSet::new();
    let mut inspected = 0usize;
    let mut reached_prior_session = false;
    const MAX_7045_EVENTS: usize = 256;

    while inspected < MAX_7045_EVENTS && !reached_prior_session {
        let batch = api.next_batch(&h_query, 64);
        if batch.is_empty() {
            break;
        }

        for h_event in batch {
            inspected += 1;
            let Some(xml_text) = api.render_xml(&h_event) else {
                continue;
            };

            let service_name = extract_xml_data_val(&xml_text, "ServiceName").unwrap_or_default();
            let raw_image_path = extract_xml_data_val(&xml_text, "ImagePath").unwrap_or_default();
            let service_type = extract_xml_data_val(&xml_text, "ServiceType").unwrap_or_default();
            let time_created_str = extract_xml_system_time(&xml_text);

            let clean_path = crate::scanner::forensics::normalize_device_path(&raw_image_path);
            let lower_path = clean_path.to_lowercase();
            let lower_svc = service_name.to_lowercase();
            let lower_type = service_type.to_lowercase();

            // Determine if event occurred in the current session
            let mut is_current_session = false;
            let mut time_display = time_created_str
                .clone()
                .unwrap_or_else(|| "Unknown".to_string());

            if let Some(ref t_str) = time_created_str {
                if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(t_str) {
                    let unix_secs = dt.timestamp().max(0) as u64;
                    is_current_session = unix_secs >= boot_secs.saturating_sub(60);
                    let local_dt: chrono::DateTime<chrono::Local> =
                        dt.with_timezone(&chrono::Local);
                    time_display = local_dt.format("%Y-%m-%d %H:%M:%S").to_string();

                    if unix_secs + 300 < boot_secs {
                        // Reverse-chronological query has passed well before current boot
                        reached_prior_session = true;
                        break;
                    }
                }
            }

            if !is_current_session {
                continue;
            }

            // 1. Check for match against known vulnerable BYOVD drivers
            let mut matched_vuln = None;
            for info in KNOWN_VULNERABLE_DRIVERS {
                let driver_base = info.driver_name.strip_suffix(".sys").unwrap_or(info.driver_name);
                if lower_path.ends_with(&format!("\\{}", info.driver_name))
                    || lower_path == info.driver_name
                    || lower_svc == info.driver_name
                    || lower_svc == driver_base
                {
                    matched_vuln = Some(*info);
                    break;
                }
            }

            if let Some(vuln) = matched_vuln {
                if reported_services.insert(format!("vuln_{}", vuln.driver_name)) {
                    let title = format!(
                        "Vulnerable Kernel Driver Service Installed (Event ID 7045): {}",
                        vuln.driver_name
                    );
                    let session_desc = "during the CURRENT active session";

                    report.add(
                        ScanFinding::new(
                            title,
                            FindingCategory::TamperingAndAntiForensics,
                            vuln.verdict,
                            format!(
                                "Detected registration of a vulnerable kernel driver (BYOVD) in the System Event Log {} (at: {}): {}. Although the driver may have been unloaded before the screenshare (sc stop / sc delete), the event log retained a persistent record of its installation. {}",
                                session_desc, time_display, vuln.driver_name, vuln.threat_description
                            ),
                        )
                        .with_evidence("Service Name", service_name)
                        .with_evidence("Driver Image Path", clean_path)
                        .with_evidence("Install Time (TimeCreated)", time_display)
                        .with_evidence("Session Status", "Active System Session".to_string())
                        .with_evidence("Attack Vector / CVE", vuln.cve_or_vector.to_string())
                        .with_evidence("Vulnerability Description", vuln.threat_description.to_string()),
                    );
                }
            } else if lower_type.contains("driver") || lower_path.ends_with(".sys") {
                // 2. Kernel driver installed in current session from a suspicious volatile path (Temp, Downloads, Desktop, Public, PerfLogs)
                let is_in_volatile = crate::scanner::forensics::is_volatile_directory(&lower_path);
                let is_in_appdata = lower_path.contains("\\appdata\\");

                if is_in_volatile && reported_services.insert(format!("temp_driver_{}", lower_svc)) {
                    report.add(
                        ScanFinding::new(
                            format!("Suspicious Kernel Driver Installed from Temp/User Directory (Event ID 7045): {}", service_name),
                            FindingCategory::TamperingAndAntiForensics,
                            VerdictLevel::Detection,
                            format!(
                                "Detected kernel driver service registration directly from a temporary/user directory during the current session ({}). This is a high-confidence indicator of kdmapper or a Ring0 manual mapper attempting to evade detection.",
                                clean_path
                            ),
                        )
                        .with_evidence("Service Name", service_name)
                        .with_evidence("Driver Image Path", clean_path)
                        .with_evidence("Service Type", service_type)
                        .with_evidence("Install Time (TimeCreated)", time_display)
                        .with_evidence("Classification", "BYOVD / Kdmapper Staging in User Directory".to_string()),
                    );
                } else if is_in_appdata && reported_services.insert(format!("appdata_driver_{}", lower_svc)) {
                    report.add(
                        ScanFinding::new(
                            format!("Kernel Driver Installed from AppData (Event ID 7045): {}", service_name),
                            FindingCategory::TamperingAndAntiForensics,
                            VerdictLevel::Warning,
                            format!(
                                "Detected kernel driver installation from an AppData directory during the current session: {}.",
                                clean_path
                            ),
                        )
                        .with_evidence("Service Name", service_name)
                        .with_evidence("Driver Path", clean_path)
                        .with_evidence("Install Time", time_display),
                    );
                }
            }
        }
    }
}

fn check_system_time_manipulation(report: &mut ScanReport) {
    let Some(api) = get_wevt_api() else {
        return;
    };

    let Some(h_query) = api.query(
        "System",
        "*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and (EventID=1)]]",
    ) else {
        return;
    };

    let boot_secs = crate::scanner::forensics::get_boot_unix_timestamp();
    let now_secs = chrono::Utc::now().timestamp().max(0) as u64;
    const RECENT_WINDOW_SECS: u64 = 24 * 3600;
    const MAX_TIME_EVENTS: usize = 256;

    let mut inspected = 0usize;
    let mut stop_scan = false;

    while inspected < MAX_TIME_EVENTS && !stop_scan {
        let batch = api.next_batch(&h_query, 32);
        if batch.is_empty() {
            break;
        }

        for h_event in batch {
            inspected += 1;
            let Some(xml_text) = api.render_xml(&h_event) else {
                continue;
            };

            let old_time = extract_xml_data_val(&xml_text, "OldTime");
            let new_time = extract_xml_data_val(&xml_text, "NewTime");

            let (Some(ref old_str), Some(ref new_str)) = (old_time, new_time) else {
                continue;
            };

            let (Ok(old_dt), Ok(new_dt)) = (
                chrono::DateTime::parse_from_rfc3339(old_str),
                chrono::DateTime::parse_from_rfc3339(new_str),
            ) else {
                continue;
            };

            let event_secs = old_dt.timestamp().max(new_dt.timestamp()).max(0) as u64;
            let in_session = event_secs >= boot_secs.saturating_sub(60);
            let in_24h = now_secs.saturating_sub(event_secs) <= RECENT_WINDOW_SECS;

            // Stop scanning once events are older than both current session and 7 days
            if !in_session && now_secs.saturating_sub(event_secs) > 7 * 86400 {
                stop_scan = true;
                break;
            }

            // Check if time was rolled backwards (NewTime < OldTime)
            if new_dt < old_dt {
                let diff = (old_dt - new_dt).num_seconds();
                // Filter out minor NTP synchronization jitter (e.g. under 15 seconds)
                if diff > 15 {
                    let days = diff / 86400;
                    let hours = (diff % 86400) / 3600;
                    let mins = (diff % 3600) / 60;
                    let secs = diff % 60;
                    let diff_fmt = if days > 0 {
                        format!("{}d {}h {}m ({}s backwards)", days, hours, mins, diff)
                    } else if hours > 0 {
                        format!("{}h {}m {}s ({}s backwards)", hours, mins, secs, diff)
                    } else {
                        format!("{}m {}s ({}s backwards)", mins, secs, diff)
                    };

                    if in_session || in_24h {
                        report.add(
                            ScanFinding::new(
                                "System Time Rollback Detected (Event ID 1)",
                                FindingCategory::TamperingAndAntiForensics,
                                VerdictLevel::Detection,
                                format!(
                                    "Detected deliberate Windows system clock rollback by {} (current session / last 24h). This technique is used to forge timestamps in Prefetch, USN Journal, and BAM prior to a screenshare.",
                                    diff_fmt
                                ),
                            )
                            .with_evidence("New Time (NewTime)", new_str.clone())
                            .with_evidence("Previous Time (OldTime)", old_str.clone())
                            .with_evidence("Clock Rollback Offset", diff_fmt)
                            .with_evidence("Event Source", "System (Microsoft-Windows-Kernel-General)".to_string()),
                        );
                    } else {
                        report.add(
                            ScanFinding::new(
                                "Historical System Time Change (Event ID 1)",
                                FindingCategory::WindowsForensics,
                                VerdictLevel::Information,
                                format!(
                                    "Recorded a historical system clock rollback of {} from outside the current session (possibly due to a time zone change, dual-boot, or BIOS clock adjustment).",
                                    diff_fmt
                                ),
                            )
                            .with_evidence("New Time (NewTime)", new_str.clone())
                            .with_evidence("Previous Time (OldTime)", old_str.clone())
                            .with_evidence("Clock Change Offset", diff_fmt)
                            .with_evidence("Event Source", "System (Microsoft-Windows-Kernel-General)".to_string()),
                        );
                    }
                    stop_scan = true;
                    break;
                }
            }
        }
    }
}

fn extract_xml_data_val(xml: &str, data_name: &str) -> Option<String> {
    let patterns = [
        format!("Name='{}'>", data_name),
        format!("Name=\"{}\">", data_name),
    ];
    for p in &patterns {
        if let Some(pos) = xml.find(p) {
            let start = pos + p.len();
            if let Some(end) = xml[start..].find("</Data>") {
                return Some(xml[start..start + end].trim().to_string());
            }
        }
    }
    None
}

#[derive(Clone, Copy)]
pub struct VulnerableDriverInfo {
    pub driver_name: &'static str,
    pub threat_description: &'static str,
    pub cve_or_vector: &'static str,
    pub verdict: VerdictLevel,
}

pub const KNOWN_VULNERABLE_DRIVERS: &[VulnerableDriverInfo] = &[
    // --- HIGH-CONFIDENCE CHEAT / BYOVD EXPLOIT DRIVERS (Detection) ---
    VulnerableDriverInfo {
        driver_name: "mhyprot2.sys",
        threat_description: "Vulnerable Genshin Impact driver abused to bypass DSE, manipulate game process memory, and disable security callbacks.",
        cve_or_vector: "CVE-2020-28432 (Arbitrary Kernel RW)",
        verdict: VerdictLevel::Detection,
    },
    VulnerableDriverInfo {
        driver_name: "mhyprot3.sys",
        threat_description: "Vulnerable kernel driver from the mhyprot family abused in exploits and cheat loaders.",
        cve_or_vector: "Kernel Ring0 Arbitrary RW",
        verdict: VerdictLevel::Detection,
    },
    VulnerableDriverInfo {
        driver_name: "kprocesshacker.sys",
        threat_description: "Process Hacker / System Informer kernel driver abused by cheats to obtain PROCESS_ALL_ACCESS handles and strip hooks.",
        cve_or_vector: "Kernel Process Handle Duplication & RW",
        verdict: VerdictLevel::Detection,
    },
    VulnerableDriverInfo {
        driver_name: "kprocesshacker-2.sys",
        threat_description: "Process Hacker v2 kernel driver abused to manipulate game processes from Ring0.",
        cve_or_vector: "Kernel Process Handle Duplication & RW",
        verdict: VerdictLevel::Detection,
    },
    VulnerableDriverInfo {
        driver_name: "iqvw64e.sys",
        threat_description: "Intel Network Adapter diagnostic driver commonly exploited by kdmapper to manually map unsigned modules into the Windows kernel.",
        cve_or_vector: "kdmapper / Ring0 Memory Mapper",
        verdict: VerdictLevel::Detection,
    },
    VulnerableDriverInfo {
        driver_name: "capcom.sys",
        threat_description: "Vulnerable Capcom driver that disables SMEP and allows executing user-mode code in Ring0.",
        cve_or_vector: "Capcom SMEP Disable Exploit",
        verdict: VerdictLevel::Detection,
    },
    VulnerableDriverInfo {
        driver_name: "enctool.sys",
        threat_description: "Vulnerable Enctool driver allowing unauthorized physical memory modification.",
        cve_or_vector: "Physical Memory RW",
        verdict: VerdictLevel::Detection,
    },
    VulnerableDriverInfo {
        driver_name: "blackbone.sys",
        threat_description: "BlackBone kernel driver used for code injection and manual mapping into target processes.",
        cve_or_vector: "BlackBone Kernel Injection Engine",
        verdict: VerdictLevel::Detection,
    },
    VulnerableDriverInfo {
        driver_name: "atsiv.sys",
        threat_description: "Signed Atsiv utility driver used to load unsigned kernel drivers into Ring0.",
        cve_or_vector: "Unsigned Driver Ring0 Loader",
        verdict: VerdictLevel::Detection,
    },
    // --- COMMON LEGITIMATE HARDWARE / GAMING / RGB DRIVERS WITH KNOWN BYOVD SURFACE (Warning / Information) ---
    VulnerableDriverInfo {
        driver_name: "gdrv.sys",
        threat_description: "Gigabyte driver (App Center / RGB Fusion) with CVE-2018-19320. Legitimately present on Gigabyte motherboards, but also abused by BYOVD mappers — verify origin.",
        cve_or_vector: "CVE-2018-19320 (Gigabyte / Potential BYOVD)",
        verdict: VerdictLevel::Warning,
    },
    VulnerableDriverInfo {
        driver_name: "rtcore64.sys",
        threat_description: "MSI Afterburner driver (CVE-2019-16098). Installed legitimately by MSI Afterburner / RivaTuner, but also abused in BYOVD techniques.",
        cve_or_vector: "CVE-2019-16098 (MSI Afterburner / Potential BYOVD)",
        verdict: VerdictLevel::Warning,
    },
    VulnerableDriverInfo {
        driver_name: "rtcore32.sys",
        threat_description: "32-bit MSI Afterburner driver (CVE-2019-16098). Installed legitimately with MSI Afterburner, but carries a known BYOVD attack surface.",
        cve_or_vector: "CVE-2019-16098 (MSI Afterburner / Potential BYOVD)",
        verdict: VerdictLevel::Warning,
    },
    VulnerableDriverInfo {
        driver_name: "dbutil_2_3.sys",
        threat_description: "Dell BIOS Utility driver (CVE-2021-21551). Commonly preinstalled on Dell systems, but also exploited in BYOVD attacks.",
        cve_or_vector: "CVE-2021-21551 (Dell BIOS Utility / Potential BYOVD)",
        verdict: VerdictLevel::Warning,
    },
    VulnerableDriverInfo {
        driver_name: "dbutil.sys",
        threat_description: "Dell BIOS Update driver. Legitimately present in Dell software, but requires verification if BYOVD abuse is suspected.",
        cve_or_vector: "Dell BIOS Update / Potential BYOVD",
        verdict: VerdictLevel::Warning,
    },
    VulnerableDriverInfo {
        driver_name: "echo.sys",
        threat_description: "Kernel driver associated with Echo / screenshare tools or cheat loaders.",
        cve_or_vector: "Kernel Driver Trace",
        verdict: VerdictLevel::Warning,
    },
    VulnerableDriverInfo {
        driver_name: "echodriver.sys",
        threat_description: "Kernel driver associated with screenshare / Echo tooling.",
        cve_or_vector: "Kernel Driver Trace",
        verdict: VerdictLevel::Warning,
    },
    VulnerableDriverInfo {
        driver_name: "asiodrv.sys",
        threat_description: "ASUS driver (Armoury Crate / AI Suite, CVE-2018-18537). Legitimately present on ASUS hardware, but carries a known BYOVD vulnerability.",
        cve_or_vector: "CVE-2018-18537 (ASUS Utility / Potential BYOVD)",
        verdict: VerdictLevel::Warning,
    },
    VulnerableDriverInfo {
        driver_name: "asusio.sys",
        threat_description: "ASUS IO driver (Armoury Crate / AI Suite). Legitimately included in ASUS utilities, but requires verification for BYOVD abuse.",
        cve_or_vector: "ASUS IO Utility / Potential BYOVD",
        verdict: VerdictLevel::Warning,
    },
    VulnerableDriverInfo {
        driver_name: "winring0.sys",
        threat_description: "WinRing0 driver (OpenRGB / FanControl / hardware monitoring tools). Widely used by legitimate RGB/OC utilities, but exposes raw I/O and MSR access.",
        cve_or_vector: "WinRing0 (OpenRGB / FanControl / Potential BYOVD)",
        verdict: VerdictLevel::Warning,
    },
    VulnerableDriverInfo {
        driver_name: "winring0x64.sys",
        threat_description: "WinRing0 x64 driver (OpenRGB / FanControl / hardware monitoring). Common in legitimate gaming/RGB software, but presents a BYOVD attack surface.",
        cve_or_vector: "WinRing0 x64 (OpenRGB / FanControl / Potential BYOVD)",
        verdict: VerdictLevel::Warning,
    },
    VulnerableDriverInfo {
        driver_name: "speedfan.sys",
        threat_description: "SpeedFan driver (CVE-2007-5633). Fan control utility with a known arbitrary physical memory access vulnerability.",
        cve_or_vector: "CVE-2007-5633 (SpeedFan / Potential BYOVD)",
        verdict: VerdictLevel::Warning,
    },
    VulnerableDriverInfo {
        driver_name: "ene.sys",
        threat_description: "ENE Technology driver (motherboard / RAM RGB lighting controller). Common in RGB software (OpenRGB / ASUS / Gigabyte), but known for BYOVD vulnerabilities.",
        cve_or_vector: "ENE RGB Controller / Potential BYOVD",
        verdict: VerdictLevel::Warning,
    },
    VulnerableDriverInfo {
        driver_name: "eneio.sys",
        threat_description: "ENE IO driver (RGB lighting control). Legitimately included in RGB suites; verify origin if loaded from a non-standard location.",
        cve_or_vector: "ENE IO RGB Controller / Potential BYOVD",
        verdict: VerdictLevel::Warning,
    },
    VulnerableDriverInfo {
        driver_name: "atillk64.sys",
        threat_description: "AMD/ATI diagnostic driver (legitimate component of AMD/monitoring suites, known for BYOVD surface).",
        cve_or_vector: "AMD Diagnostic Driver / Potential BYOVD",
        verdict: VerdictLevel::Information,
    },
    VulnerableDriverInfo {
        driver_name: "amdryzenmasterdriver.sys",
        threat_description: "AMD Ryzen Master driver (legitimate AMD overclocking/monitoring software exposing privileged IOCTLs).",
        cve_or_vector: "AMD Ryzen Master Driver",
        verdict: VerdictLevel::Information,
    },
    VulnerableDriverInfo {
        driver_name: "inpoutx64.sys",
        threat_description: "InpOutx64 driver (OpenRGB / hardware port control). Common in RGB and monitoring tools, provides direct hardware I/O access.",
        cve_or_vector: "InpOutx64 Hardware I/O Driver",
        verdict: VerdictLevel::Warning,
    },
];

type EnumDeviceDriversFn = unsafe extern "system" fn(
    lp_image_base: *mut *mut std::ffi::c_void,
    cb: u32,
    lpcb_needed: *mut u32,
) -> i32;

type GetDeviceDriverBaseNameWFn = unsafe extern "system" fn(
    image_base: *mut std::ffi::c_void,
    lp_filename: *mut u16,
    n_size: u32,
) -> u32;

type GetDeviceDriverFileNameWFn = unsafe extern "system" fn(
    image_base: *mut std::ffi::c_void,
    lp_filename: *mut u16,
    n_size: u32,
) -> u32;

pub fn check_loaded_kernel_drivers(report: &mut ScanReport) {
    unsafe {
        let psapi = windows_sys::Win32::System::LibraryLoader::LoadLibraryA(b"psapi.dll\0".as_ptr());
        let (mut p_enum, mut p_base, mut p_file) = if !psapi.is_null() {
            (
                windows_sys::Win32::System::LibraryLoader::GetProcAddress(psapi, b"EnumDeviceDrivers\0".as_ptr()),
                windows_sys::Win32::System::LibraryLoader::GetProcAddress(psapi, b"GetDeviceDriverBaseNameW\0".as_ptr()),
                windows_sys::Win32::System::LibraryLoader::GetProcAddress(psapi, b"GetDeviceDriverFileNameW\0".as_ptr()),
            )
        } else {
            (None, None, None)
        };

        let mut kernel32 = std::ptr::null_mut();
        if p_enum.is_none() || p_base.is_none() {
            kernel32 = windows_sys::Win32::System::LibraryLoader::LoadLibraryA(b"kernel32.dll\0".as_ptr());
            if !kernel32.is_null() {
                p_enum = windows_sys::Win32::System::LibraryLoader::GetProcAddress(kernel32, b"K32EnumDeviceDrivers\0".as_ptr());
                p_base = windows_sys::Win32::System::LibraryLoader::GetProcAddress(kernel32, b"K32GetDeviceDriverBaseNameW\0".as_ptr());
                p_file = windows_sys::Win32::System::LibraryLoader::GetProcAddress(kernel32, b"K32GetDeviceDriverFileNameW\0".as_ptr());
            }
        }

        if let (Some(enum_raw), Some(base_raw)) = (p_enum, p_base) {
            let enum_drivers: EnumDeviceDriversFn = std::mem::transmute(enum_raw);
            let get_base_name: GetDeviceDriverBaseNameWFn = std::mem::transmute(base_raw);
            let get_file_name: Option<GetDeviceDriverFileNameWFn> = p_file.map(|f| std::mem::transmute(f));

            let ptr_size = std::mem::size_of::<*mut std::ffi::c_void>();
            let mut drivers: Vec<*mut std::ffi::c_void> = vec![std::ptr::null_mut(); 1024];
            let mut cb_needed: u32 = 0;

            let mut enum_ok = false;
            for _ in 0..3 {
                let cb = (drivers.len() * ptr_size) as u32;
                if enum_drivers(drivers.as_mut_ptr(), cb, &mut cb_needed) == 0 {
                    break;
                }
                if (cb_needed as usize) <= drivers.len() * ptr_size {
                    enum_ok = true;
                    break;
                }
                let needed_count = (cb_needed as usize / ptr_size).saturating_add(128).min(65536);
                drivers.resize(needed_count, std::ptr::null_mut());
            }

            if enum_ok {
                let count = (cb_needed as usize / ptr_size).min(drivers.len());

                for &driver_base in &drivers[..count] {
                    if driver_base.is_null() {
                        continue;
                    }

                    let mut base_name_buf = [0u16; 260];
                    let name_len = get_base_name(driver_base, base_name_buf.as_mut_ptr(), base_name_buf.len() as u32);
                    if name_len > 0 {
                        let safe_len = (name_len as usize).min(base_name_buf.len());
                        let base_name = String::from_utf16_lossy(&base_name_buf[..safe_len]).to_lowercase();

                        for info in KNOWN_VULNERABLE_DRIVERS {
                            if base_name == info.driver_name {
                                let mut full_path = String::new();
                                if let Some(file_fn) = get_file_name {
                                    let mut path_buf = [0u16; 512];
                                    let path_len = file_fn(driver_base, path_buf.as_mut_ptr(), path_buf.len() as u32);
                                    if path_len > 0 {
                                        let safe_path_len = (path_len as usize).min(path_buf.len());
                                        full_path = String::from_utf16_lossy(&path_buf[..safe_path_len]);
                                    }
                                }

                                let mut finding = ScanFinding::new(
                                    format!("Vulnerable Kernel Driver Loaded: {}", info.driver_name),
                                    FindingCategory::TamperingAndAntiForensics,
                                    info.verdict,
                                    format!(
                                        "Detected a loaded vulnerable or suspicious Windows kernel driver (BYOVD): {}. {}",
                                        info.driver_name, info.threat_description
                                    ),
                                )
                                .with_evidence("Driver Name", info.driver_name.to_string())
                                .with_evidence("Threat Vector", info.cve_or_vector.to_string())
                                .with_evidence("Ring0 Base Address", format!("0x{:X}", driver_base as usize));

                                if !full_path.is_empty() {
                                    finding = finding.with_evidence("System Path", full_path);
                                }

                                report.add(finding);
                                break;
                            }
                        }
                    }
                }
            }
        }

        if !psapi.is_null() {
            windows_sys::Win32::Foundation::FreeLibrary(psapi);
        }
        if !kernel32.is_null() {
            windows_sys::Win32::Foundation::FreeLibrary(kernel32);
        }
    }
}

pub fn check_system_code_integrity(report: &mut ScanReport) {
    unsafe {
        let ntdll = windows_sys::Win32::System::LibraryLoader::LoadLibraryA(b"ntdll.dll\0".as_ptr());
        if ntdll.is_null() {
            return;
        }

        let p_query = windows_sys::Win32::System::LibraryLoader::GetProcAddress(
            ntdll,
            b"NtQuerySystemInformation\0".as_ptr(),
        );

        if let Some(p_query) = p_query {
            #[repr(C)]
            struct SystemCodeIntegrityInformation {
                length: u32,
                code_integrity_options: u32,
            }

            type NtQuerySystemInformationFn = unsafe extern "system" fn(
                system_information_class: u32,
                system_information: *mut std::ffi::c_void,
                system_information_length: u32,
                return_length: *mut u32,
            ) -> i32;

            let query_fn: NtQuerySystemInformationFn = std::mem::transmute(p_query);
            let mut sci = SystemCodeIntegrityInformation {
                length: std::mem::size_of::<SystemCodeIntegrityInformation>() as u32,
                code_integrity_options: 0,
            };
            let mut ret_len = 0u32;

            // SystemCodeIntegrityInformation = 103 (0x67)
            if query_fn(103, &mut sci as *mut _ as *mut std::ffi::c_void, sci.length, &mut ret_len) == 0 {
                // CODEINTEGRITY_OPTION_TESTSIGN = 0x02
                if sci.code_integrity_options & 0x02 != 0 {
                    report.add(
                        ScanFinding::new(
                            "Windows Kernel Test-Signing Mode Active (TESTSIGNING ON)",
                            FindingCategory::TamperingAndAntiForensics,
                            VerdictLevel::Detection,
                            "Windows is running in Test-Signing mode, which allows loading arbitrary unsigned cheat drivers into kernel memory.",
                        )
                        .with_evidence("CodeIntegrity Options", format!("0x{:08X}", sci.code_integrity_options))
                        .with_evidence("Code Integrity Status", "Driver Signature Enforcement is disabled or in test-signing mode".to_string()),
                    );
                }

                // CODEINTEGRITY_OPTION_DEBUGMODE_ENABLED = 0x80
                if sci.code_integrity_options & 0x80 != 0 {
                    report.add(
                        ScanFinding::new(
                            "Windows Kernel Debugging Enabled",
                            FindingCategory::TamperingAndAntiForensics,
                            VerdictLevel::Warning,
                            "Windows Kernel Debugging mode is enabled. This mode can be used to manipulate kernel memory and bypass anti-cheat protections.",
                        )
                        .with_evidence("CodeIntegrity Options", format!("0x{:08X}", sci.code_integrity_options)),
                    );
                }
            }
        }

        windows_sys::Win32::Foundation::FreeLibrary(ntdll);
    }
}

/// Checks CurrentUser Trusted Root Certification Authorities store for custom Root CAs installed
/// during the current boot session. Windows OS never writes standard roots to HKCU\Root;
/// installing a custom Root CA here can be used to self-sign cheat DLLs/EXEs to spoof Authenticode.
fn check_custom_root_ca_certificates(report: &mut ScanReport) {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
    };

    let subkey: Vec<u16> = "SOFTWARE\\Microsoft\\SystemCertificates\\Root\\Certificates\0"
        .encode_utf16()
        .collect();

    unsafe {
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return;
        }

        let mut index = 0u32;
        let mut recent_thumbprints: Vec<(String, String)> = Vec::new();
        let mut name_buf = vec![0u16; 256];

        loop {
            let mut name_len = name_buf.len() as u32;
            let mut last_write = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };

            let ret = RegEnumKeyExW(
                hkey,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut last_write,
            );
            if ret == 259 {
                // ERROR_NO_MORE_ITEMS
                break;
            }
            if ret == 234 {
                // ERROR_MORE_DATA
                name_buf.resize(name_buf.len().saturating_mul(2), 0);
                continue;
            }
            if ret != 0 {
                break;
            }

            let thumbprint = String::from_utf16_lossy(&name_buf[..(name_len as usize).min(name_buf.len())]);
            let ft = ((last_write.dwHighDateTime as u64) << 32) | (last_write.dwLowDateTime as u64);
            if crate::scanner::forensics::was_executed_in_current_session(ft) {
                let ts = crate::scanner::forensics::format_filetime(ft)
                    .unwrap_or_else(|| "Unknown".to_string());
                recent_thumbprints.push((thumbprint, ts));
            }

            index += 1;
            if index > 512 {
                break;
            }
        }

        RegCloseKey(hkey);

        if !recent_thumbprints.is_empty() {
            let sample_list = recent_thumbprints
                .iter()
                .take(5)
                .map(|(tp, ts)| format!("{} ({})", tp, ts))
                .collect::<Vec<_>>()
                .join(", ");

            report.add(
                ScanFinding::new(
                    "Custom Trusted Root CA Installed in Current Session",
                    FindingCategory::TamperingAndAntiForensics,
                    VerdictLevel::Warning,
                    format!(
                        "Detected {} custom Root CA certificate(s) installed during the current session in the user store (HKCU\\...\\Root). Installing a custom Root CA enables self-signing unauthorized DLL/EXE files to spoof Authenticode verification.",
                        recent_thumbprints.len()
                    ),
                )
                .with_evidence("Store", "HKCU\\SOFTWARE\\Microsoft\\SystemCertificates\\Root\\Certificates".to_string())
                .with_evidence("Installed Certificates", sample_list),
            );
        }
    }
}

pub fn check_clear_explorer_tampering(report: &mut ScanReport) {
    check_explorer_process_restart(report);
    check_explorer_mru_and_recent_clearing(report);
    check_explorer_thumbcache_tampering(report);
}

fn check_explorer_process_restart(report: &mut ScanReport) {
    unsafe {
        let snapshot = windows_sys::Win32::System::Diagnostics::ToolHelp::CreateToolhelp32Snapshot(
            windows_sys::Win32::System::Diagnostics::ToolHelp::TH32CS_SNAPPROCESS,
            0,
        );
        if snapshot == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return;
        }

        let mut entry: windows_sys::Win32::System::Diagnostics::ToolHelp::PROCESSENTRY32W = zeroed();
        entry.dwSize = std::mem::size_of::<windows_sys::Win32::System::Diagnostics::ToolHelp::PROCESSENTRY32W>() as u32;

        if windows_sys::Win32::System::Diagnostics::ToolHelp::Process32FirstW(snapshot, &mut entry) != 0 {
            loop {
                let name_len = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
                let proc_name = String::from_utf16_lossy(&entry.szExeFile[..name_len]).to_lowercase();

                if proc_name == "explorer.exe" {
                    let h_proc = windows_sys::Win32::System::Threading::OpenProcess(
                        windows_sys::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION,
                        0,
                        entry.th32ProcessID,
                    );

                    if !h_proc.is_null() && h_proc != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
                        let mut creation_time: windows_sys::Win32::Foundation::FILETIME = zeroed();
                        let mut exit_time: windows_sys::Win32::Foundation::FILETIME = zeroed();
                        let mut kernel_time: windows_sys::Win32::Foundation::FILETIME = zeroed();
                        let mut user_time: windows_sys::Win32::Foundation::FILETIME = zeroed();

                        if windows_sys::Win32::System::Threading::GetProcessTimes(
                            h_proc,
                            &mut creation_time,
                            &mut exit_time,
                            &mut kernel_time,
                            &mut user_time,
                        ) != 0 {
                            let ft = ((creation_time.dwHighDateTime as u64) << 32)
                                | (creation_time.dwLowDateTime as u64);

                            if let Some(explorer_unix_secs) = crate::scanner::forensics::filetime_to_unix_secs(ft) {
                                let boot_unix_secs = crate::scanner::forensics::get_boot_unix_timestamp();
                                let now_unix_secs = chrono::Utc::now().timestamp().max(0) as u64;

                                let explorer_uptime_secs = now_unix_secs.saturating_sub(explorer_unix_secs);
                                let system_uptime_secs = now_unix_secs.saturating_sub(boot_unix_secs);

                                // If system uptime > 24h, Windows Fast Startup / hibernation commonly keeps
                                // GetTickCount64 running across shutdowns while explorer.exe starts fresh at login.
                                if system_uptime_secs > 86400 {
                                    // Skip tampering warning on Fast Startup systems
                                } else if system_uptime_secs > 180 && explorer_unix_secs > boot_unix_secs + 90 {
                                    let restart_time_str = crate::scanner::forensics::format_filetime(ft)
                                        .unwrap_or_else(|| "Unknown".to_string());
                                    let time_since_restart_fmt = if explorer_uptime_secs < 60 {
                                        format!("{} seconds ago", explorer_uptime_secs)
                                    } else if explorer_uptime_secs < 3600 {
                                        format!("{} minutes ago", explorer_uptime_secs / 60)
                                    } else {
                                        format!("{}h {}m ago", explorer_uptime_secs / 3600, (explorer_uptime_secs % 3600) / 60)
                                    };

                                    report.add(
                                        ScanFinding::new(
                                            "Explorer.exe Started After System Boot (Possible Restart or Delayed Login)",
                                            FindingCategory::TamperingAndAntiForensics,
                                            VerdictLevel::Warning,
                                            format!(
                                                "Windows Explorer (explorer.exe, PID: {}) started {} (at: {}), whereas Windows has been running for {}. This may be caused by a delayed login, shell/GPU driver crash, or a 'Clear explorer' action — manual verification recommended.",
                                                entry.th32ProcessID,
                                                time_since_restart_fmt,
                                                restart_time_str,
                                                get_system_boot_info().uptime_formatted
                                            ),
                                        )
                                        .with_evidence("explorer.exe PID", entry.th32ProcessID.to_string())
                                        .with_evidence("explorer.exe Start Time", restart_time_str)
                                        .with_evidence("explorer.exe Uptime", format!("{}s ({})", explorer_uptime_secs, time_since_restart_fmt))
                                        .with_evidence("System Uptime", get_system_boot_info().uptime_formatted)
                                        .with_evidence("Note", "May be caused by delayed login, GPU driver reset, or manual Explorer restart".to_string()),
                                    );
                                }
                            }
                        }

                        windows_sys::Win32::Foundation::CloseHandle(h_proc);
                    }
                }

                if windows_sys::Win32::System::Diagnostics::ToolHelp::Process32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }

        windows_sys::Win32::Foundation::CloseHandle(snapshot);
    }
}

fn get_reg_dword_hkcu(sub_key: &str, val_name: &str) -> Option<u32> {
    let key_w: Vec<u16> = format!("{}\0", sub_key).encode_utf16().collect();
    let val_w: Vec<u16> = format!("{}\0", val_name).encode_utf16().collect();

    unsafe {
        let mut h_key = std::ptr::null_mut();
        if windows_sys::Win32::System::Registry::RegOpenKeyExW(
            windows_sys::Win32::System::Registry::HKEY_CURRENT_USER,
            key_w.as_ptr(),
            0,
            windows_sys::Win32::System::Registry::KEY_READ,
            &mut h_key,
        ) == 0 {
            let mut val_type = 0u32;
            let mut data = 0u32;
            let mut data_size = std::mem::size_of::<u32>() as u32;

            let res = windows_sys::Win32::System::Registry::RegQueryValueExW(
                h_key,
                val_w.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                &mut data as *mut _ as *mut u8,
                &mut data_size,
            );
            windows_sys::Win32::System::Registry::RegCloseKey(h_key);

            if res == 0 && data_size == 4 && (val_type == 4 || val_type == 3) {
                return Some(data);
            }
        }
    }
    None
}

pub fn is_run_mru_tracking_disabled() -> bool {
    // 1. Check HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced\Start_TrackProgs
    if let Some(val) = get_reg_dword_hkcu(
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
        "Start_TrackProgs",
    ) {
        if val == 0 {
            return true;
        }
    }

    // 2. Check HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\NoInstrumentation
    if let Some(val) = get_reg_dword_hkcu(
        "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer",
        "NoInstrumentation",
    ) {
        if val == 1 {
            return true;
        }
    }

    // 3. Check HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\NoRun
    if let Some(val) = get_reg_dword_hkcu(
        "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer",
        "NoRun",
    ) {
        if val == 1 {
            return true;
        }
    }

    false
}

pub fn is_recent_docs_tracking_disabled() -> bool {
    // 1. Check HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced\Start_TrackDocs
    if let Some(val) = get_reg_dword_hkcu(
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
        "Start_TrackDocs",
    ) {
        if val == 0 {
            return true;
        }
    }

    // 2. Check HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\NoRecentDocsHistory
    if let Some(val) = get_reg_dword_hkcu(
        "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer",
        "NoRecentDocsHistory",
    ) {
        if val == 1 {
            return true;
        }
    }

    // 3. Check HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\ClearRecentDocsOnExit
    if let Some(val) = get_reg_dword_hkcu(
        "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer",
        "ClearRecentDocsOnExit",
    ) {
        if val == 1 {
            return true;
        }
    }

    false
}

fn check_explorer_mru_and_recent_clearing(report: &mut ScanReport) {
    let boot_info = get_system_boot_info();
    let boot_unix_secs = crate::scanner::forensics::get_boot_unix_timestamp();

    // 1. Check HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs
    let is_recent_disabled = is_recent_docs_tracking_disabled();
    if is_recent_disabled {
        report.add(
            ScanFinding::new(
                "Windows Recent Documents Tracking Disabled (Privacy Settings / Policies)",
                FindingCategory::WindowsForensics,
                VerdictLevel::Information,
                "Windows recently opened documents tracking is disabled via privacy settings or system policies (Start_TrackDocs = 0, NoRecentDocsHistory, or ClearRecentDocsOnExit). The RecentDocs registry key and Recent folder intentionally do not record entries.",
            )
            .with_evidence("Configuration Status", "Disabled by user privacy settings".to_string()),
        );
    } else {
        let recent_docs_w: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs\0"
            .encode_utf16()
            .collect();

        unsafe {
            let mut h_key = std::ptr::null_mut();
            if windows_sys::Win32::System::Registry::RegOpenKeyExW(
                windows_sys::Win32::System::Registry::HKEY_CURRENT_USER,
                recent_docs_w.as_ptr(),
                0,
                windows_sys::Win32::System::Registry::KEY_READ,
                &mut h_key,
            ) == 0
            {
                let mut num_subkeys = 0u32;
                let mut num_values = 0u32;
                let mut last_write = zeroed();

                if windows_sys::Win32::System::Registry::RegQueryInfoKeyW(
                    h_key,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    &mut num_subkeys,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut num_values,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut last_write,
                ) == 0
                {
                    let ft = ((last_write.dwHighDateTime as u64) << 32) | (last_write.dwLowDateTime as u64);
                    let was_written_current_session = crate::scanner::forensics::was_executed_in_current_session(ft);
                    let write_unix_secs = crate::scanner::forensics::filetime_to_unix_secs(ft).unwrap_or(0);
                    let last_write_str = crate::scanner::forensics::format_filetime(ft).unwrap_or_else(|| "Unknown".to_string());

                    // Ignore Windows login startup window (first 3 minutes from boot) and uptime under 10 minutes
                    let is_mid_session_wipe = boot_info.uptime_secs > 600
                        && write_unix_secs > boot_unix_secs + 180
                        && was_written_current_session;

                    if is_mid_session_wipe && (num_values <= 2 || num_subkeys <= 1) {
                        report.add(
                            ScanFinding::new(
                                "Explorer RecentDocs Low Entry Count Mid-Session",
                                FindingCategory::TamperingAndAntiForensics,
                                VerdictLevel::Warning,
                                format!(
                                    "Windows Explorer file history (RecentDocs) was modified mid-session ({}) and contains only {} value(s) and {} subkey(s). This may indicate history clearing or minimal file activity.",
                                    last_write_str, num_values, num_subkeys
                                ),
                            )
                            .with_evidence("Key Modified Time", last_write_str)
                            .with_evidence("RecentDocs Entry Count", num_values.to_string())
                            .with_evidence("Extension Subkey Count", num_subkeys.to_string())
                            .with_evidence("System Uptime", boot_info.uptime_formatted.clone())
                            .with_evidence("Registry Path", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs".to_string()),
                        );
                    }
                }

                windows_sys::Win32::System::Registry::RegCloseKey(h_key);
            }
        }
    }

    // 2. Check HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU privacy state
    // Note: 0-1 entries in RunMRU is completely normal on clean systems whose users rarely open Win+R,
    // so we do not emit a false-positive tampering alert for low RunMRU counts.
    let is_run_mru_disabled = is_run_mru_tracking_disabled();
    if is_run_mru_disabled {
        report.add(
            ScanFinding::new(
                "Windows RunMRU App Tracking Disabled (Privacy Settings)",
                FindingCategory::WindowsForensics,
                VerdictLevel::Information,
                "Tracking of launched programs in the Run dialog (Win+R) is disabled in Windows privacy settings (Start_TrackProgs = 0 or NoInstrumentation policy). RunMRU history is not recorded by the system.",
            )
            .with_evidence("Tracking Status", "Disabled (Start_TrackProgs = 0 / NoInstrumentation)".to_string()),
        );
    }

    // 3. Check %APPDATA%\Microsoft\Windows\Recent shortcut directory (only when tracking is enabled)
    if !is_recent_disabled {
        if let Ok(appdata) = std::env::var("APPDATA") {
            let recent_dir = std::path::Path::new(&appdata).join("Microsoft\\Windows\\Recent");
            if recent_dir.is_dir() {
                if let Ok(entries) = std::fs::read_dir(&recent_dir) {
                    let lnk_count = entries
                        .flatten()
                        .filter(|e| e.path().extension().map_or(false, |ext| ext.eq_ignore_ascii_case("lnk")))
                        .count();

                    if boot_info.uptime_secs > 900 && lnk_count <= 1 {
                        report.add(
                            ScanFinding::new(
                                "Windows Recent Shortcuts Directory Nearly Empty",
                                FindingCategory::TamperingAndAntiForensics,
                                VerdictLevel::Warning,
                                format!(
                                    "The Recent shortcuts directory contains only {} .lnk file(s) despite a system uptime of {}. This may result from history clearing or privacy settings.",
                                    lnk_count, boot_info.uptime_formatted
                                ),
                            )
                            .with_evidence("Directory Path", recent_dir.to_string_lossy().to_string())
                            .with_evidence(".lnk File Count", lnk_count.to_string())
                            .with_evidence("System Uptime", boot_info.uptime_formatted.clone()),
                        );
                    }
                }
            }

            // 4. Check JumpLists (AutomaticDestinations)
            let auto_dest = std::path::Path::new(&appdata).join("Microsoft\\Windows\\Recent\\AutomaticDestinations");
            if auto_dest.is_dir() {
                if let Ok(entries) = std::fs::read_dir(&auto_dest) {
                    let ms_count = entries
                        .flatten()
                        .filter(|e| e.path().extension().map_or(false, |ext| ext.eq_ignore_ascii_case("automaticDestinations-ms")))
                        .count();

                    if boot_info.uptime_secs > 900 && ms_count == 0 {
                        report.add(
                            ScanFinding::new(
                                "Windows JumpLists (AutomaticDestinations) Empty",
                                FindingCategory::TamperingAndAntiForensics,
                                VerdictLevel::Warning,
                                "The JumpLists directory (AutomaticDestinations) is empty (0 files). Requires verification for manual history clearing or privacy settings.".to_string(),
                            )
                            .with_evidence("Directory Path", auto_dest.to_string_lossy().to_string())
                            .with_evidence("System Uptime", boot_info.uptime_formatted.clone()),
                        );
                    }
                }
            }
        }
    }
}

fn check_explorer_thumbcache_tampering(report: &mut ScanReport) {
    let boot_info = get_system_boot_info();
    if let Ok(local_appdata) = std::env::var("LOCALAPPDATA") {
        let explorer_dir = std::path::Path::new(&local_appdata).join("Microsoft\\Windows\\Explorer");
        if explorer_dir.is_dir() {
            if let Ok(entries) = std::fs::read_dir(&explorer_dir) {
                let mut thumb_count = 0usize;
                let mut icon_count = 0usize;
                let mut oldest_thumb_created: Option<std::time::SystemTime> = None;
                let mut idx_file_size: Option<u64> = None;

                for entry in entries.flatten() {
                    let file_name = entry.file_name().to_string_lossy().to_lowercase();
                    if file_name.starts_with("thumbcache_") && file_name.ends_with(".db") {
                        thumb_count += 1;
                        if file_name == "thumbcache_idx.db" {
                            if let Ok(meta) = entry.metadata() {
                                idx_file_size = Some(meta.len());
                            }
                        }
                        if let Ok(meta) = entry.metadata() {
                            if let Ok(created) = meta.created() {
                                oldest_thumb_created = match oldest_thumb_created {
                                    Some(t) => Some(t.min(created)),
                                    None => Some(created),
                                };
                            }
                        }
                    } else if file_name.starts_with("iconcache_") && file_name.ends_with(".db") {
                        icon_count += 1;
                    }
                }

                // 1. If uptime exceeds 15 minutes and thumbcache database is empty (0 files)
                if boot_info.uptime_secs > 900 && thumb_count == 0 {
                    report.add(
                        ScanFinding::new(
                            "Windows Explorer Thumbcache Empty / Missing",
                            FindingCategory::TamperingAndAntiForensics,
                            VerdictLevel::Warning,
                            format!(
                                "The Windows Explorer thumbnail cache directory (thumbcache_*.db) is empty (0 files) with a system uptime of {}. This may indicate thumbnail cache clearing (Disk Cleanup / Clear Explorer) or disabled thumbnails.",
                                boot_info.uptime_formatted
                            ),
                        )
                        .with_evidence("Directory Path", explorer_dir.to_string_lossy().to_string())
                        .with_evidence("thumbcache_*.db File Count", thumb_count.to_string())
                        .with_evidence("iconcache_*.db File Count", icon_count.to_string())
                        .with_evidence("System Uptime", boot_info.uptime_formatted),
                    );
                } else if boot_info.uptime_secs > 1800 && thumb_count > 0 {
                    // 2. Check the OLDEST thumbcache creation time: only warn if ALL thumbcache files
                    // were wiped and recreated within the last 10 minutes (not when Windows adds a new resolution bucket).
                    if let Some(oldest_created) = oldest_thumb_created {
                        if let Ok(elapsed) = std::time::SystemTime::now().duration_since(oldest_created) {
                            let file_age_secs = elapsed.as_secs();
                            if file_age_secs < 600 {
                                let created_ft_str = crate::scanner::forensics::format_system_time(oldest_created);
                                report.add(
                                    ScanFinding::new(
                                        "Windows Explorer Thumbcache Database Recreated Mid-Session",
                                        FindingCategory::TamperingAndAntiForensics,
                                        VerdictLevel::Warning,
                                        format!(
                                            "All Windows Explorer thumbnail cache files were created recently during the current session (oldest file created {}s ago: {}), while Windows has been running for {}. This may indicate Disk Cleanup or a 'Clear explorer' action.",
                                            file_age_secs, created_ft_str, boot_info.uptime_formatted
                                        ),
                                    )
                                    .with_evidence("Oldest Thumbcache Created Time", created_ft_str)
                                    .with_evidence("Thumbcache Age", format!("{} seconds ago", file_age_secs))
                                    .with_evidence("Index File Size (thumbcache_idx.db)", idx_file_size.map(|s| format!("{} bytes", s)).unwrap_or_else(|| "N/A".to_string()))
                                    .with_evidence("System Uptime", boot_info.uptime_formatted),
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

pub fn decode_bytes_lossy_utf8_or_utf16(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }

    // Check UTF-16 LE with BOM: 0xFF, 0xFE
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let u16_slice: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .collect();
        return String::from_utf16_lossy(&u16_slice);
    }

    // Check UTF-16 BE with BOM: 0xFE, 0xFF
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let u16_slice: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|chunk| u16::from_be_bytes([chunk[0], chunk[1]]))
            .collect();
        return String::from_utf16_lossy(&u16_slice);
    }

    // Check heuristic UTF-16 LE without BOM: if alternate bytes are 0x00 for ASCII characters
    if bytes.len() >= 4 && bytes[1] == 0x00 && bytes[3] == 0x00 {
        let u16_slice: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .collect();
        return String::from_utf16_lossy(&u16_slice);
    }

    // Fallback: UTF-8 lossy
    String::from_utf8_lossy(bytes).to_string()
}

pub fn read_file_lossy_utf8_or_utf16(path: &std::path::Path) -> Option<String> {
    const MAX_BOOT_LOG_BYTES: u64 = 4 * 1024 * 1024; // 4 MB cap
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_BOOT_LOG_BYTES).read_to_end(&mut bytes).ok()?;
    Some(decode_bytes_lossy_utf8_or_utf16(&bytes))
}

fn line_matches_driver_boundary(line_lower: &str, driver_name_lower: &str) -> bool {
    let mut search_start = 0usize;
    while let Some(rel) = line_lower[search_start..].find(driver_name_lower) {
        let pos = search_start + rel;
        let end = pos + driver_name_lower.len();

        let prev_ok = pos == 0
            || matches!(
                line_lower.as_bytes()[pos - 1],
                b'\\' | b'/' | b' ' | b'\t' | b'"' | b'\''
            );
        let next_ok = end == line_lower.len()
            || matches!(
                line_lower.as_bytes()[end],
                b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\''
            );

        if prev_ok && next_ok {
            return true;
        }
        search_start = pos + 1;
    }
    false
}

pub fn scan_boot_log_content(content: &str, log_path: &std::path::Path) -> Vec<ScanFinding> {
    let mut findings = Vec::new();
    let mut reported_drivers = std::collections::HashSet::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let lower = trimmed.to_lowercase();
        for vuln in KNOWN_VULNERABLE_DRIVERS {
            let driver_name_lower = vuln.driver_name.to_lowercase();
            if line_matches_driver_boundary(&lower, &driver_name_lower) {
                if reported_drivers.insert(vuln.driver_name) {
                    findings.push(
                        ScanFinding::new(
                            format!("Vulnerable Kernel Driver in Windows Boot Log: {}", vuln.driver_name),
                            FindingCategory::TamperingAndAntiForensics,
                            vuln.verdict,
                            format!(
                                "The Windows boot log (ntbtlog.txt) contains an entry for a vulnerable kernel driver (BYOVD): {}. This indicates an attempt to load a Ring0 exploit driver during system startup. {}",
                                vuln.driver_name, vuln.threat_description
                            ),
                        )
                        .with_evidence("Boot Log Path", log_path.to_string_lossy().to_string())
                        .with_evidence("Detected Kernel Driver", vuln.driver_name.to_string())
                        .with_evidence("ntbtlog.txt Entry", trimmed.to_string())
                        .with_evidence("Attack Vector / CVE", vuln.cve_or_vector.to_string())
                        .with_evidence("Threat Description", vuln.threat_description.to_string()),
                    );
                }
            }
        }
    }

    findings
}

pub fn check_windows_boot_log(report: &mut ScanReport) {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let boot_log_path = std::path::Path::new(&sys_root).join("ntbtlog.txt");

    if !boot_log_path.exists() {
        return;
    }

    if let Some(content) = read_file_lossy_utf8_or_utf16(&boot_log_path) {
        let findings = scan_boot_log_content(&content, &boot_log_path);
        for finding in findings {
            report.add(finding);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_xml_data_val() {
        let sample_xml = r#"<Event><EventData><Data Name="NewTime">2026-10-04T10:00:00.000000000Z</Data><Data Name='OldTime'>2026-10-04T12:00:00.000000000Z</Data></EventData></Event>"#;
        assert_eq!(
            extract_xml_data_val(sample_xml, "NewTime"),
            Some("2026-10-04T10:00:00.000000000Z".to_string())
        );
        assert_eq!(
            extract_xml_data_val(sample_xml, "OldTime"),
            Some("2026-10-04T12:00:00.000000000Z".to_string())
        );
        assert_eq!(extract_xml_data_val(sample_xml, "NonExistent"), None);
    }

    #[test]
    fn test_extract_xml_system_time() {
        let sample_xml = r#"<Event><System><TimeCreated SystemTime="2026-10-04T12:00:00.000000000Z"/></System></Event>"#;
        assert_eq!(
            extract_xml_system_time(sample_xml),
            Some("2026-10-04T12:00:00.000000000Z".to_string())
        );
        let sample_xml_single = r#"<Event><System><TimeCreated SystemTime='2026-10-04T15:30:00.000000000Z'/></System></Event>"#;
        assert_eq!(
            extract_xml_system_time(sample_xml_single),
            Some("2026-10-04T15:30:00.000000000Z".to_string())
        );
    }

    #[test]
    fn test_known_vulnerable_drivers_list() {
        let names: Vec<&str> = KNOWN_VULNERABLE_DRIVERS.iter().map(|d| d.driver_name).collect();
        assert!(names.contains(&"gdrv.sys"));
        assert!(names.contains(&"mhyprot2.sys"));
        assert!(names.contains(&"iqvw64e.sys"));
        assert!(names.contains(&"rtcore64.sys"));
    }

    #[test]
    fn test_privacy_settings_functions() {
        // Query registry and return bool without panicking
        let _ = is_run_mru_tracking_disabled();
        let _ = is_recent_docs_tracking_disabled();
    }

    #[test]
    fn test_decode_bytes_lossy_utf8_or_utf16() {
        // UTF-8
        let utf8_text = "Hello world";
        assert_eq!(decode_bytes_lossy_utf8_or_utf16(utf8_text.as_bytes()), "Hello world");

        // UTF-16 LE with BOM (0xFF, 0xFE)
        let mut utf16_le_bom = vec![0xFF, 0xFE];
        for b in "Test Driver".encode_utf16() {
            utf16_le_bom.extend_from_slice(&b.to_le_bytes());
        }
        assert_eq!(decode_bytes_lossy_utf8_or_utf16(&utf16_le_bom), "Test Driver");

        // UTF-16 LE without BOM
        let mut utf16_le = Vec::new();
        for b in "Kernel Log".encode_utf16() {
            utf16_le.extend_from_slice(&b.to_le_bytes());
        }
        assert_eq!(decode_bytes_lossy_utf8_or_utf16(&utf16_le), "Kernel Log");
    }

    #[test]
    fn test_scan_boot_log_content() {
        let dummy_path = std::path::Path::new(r"C:\Windows\ntbtlog.txt");
        let fake_log = "\
Loaded driver \\SystemRoot\\system32\\drivers\\disk.sys\r\n\
Loaded driver \\SystemRoot\\System32\\Drivers\\scene.sys\r\n\
Loaded driver \\SystemRoot\\System32\\Drivers\\gdrv.sys\r\n\
Loaded driver \\SystemRoot\\System32\\Drivers\\gdrv.sys\r\n\
Did not load driver \\SystemRoot\\System32\\Drivers\\mhyprot2.sys\r\n\
Loaded driver \\SystemRoot\\System32\\Drivers\\safe.sys\r\n";

        let findings = scan_boot_log_content(fake_log, dummy_path);
        assert_eq!(findings.len(), 2);
        let titles: Vec<String> = findings.iter().map(|f| f.name.clone()).collect();
        assert!(titles.iter().any(|t| t.contains("gdrv.sys")));
        assert!(titles.iter().any(|t| t.contains("mhyprot2.sys")));
        assert!(!titles.iter().any(|t| t.contains("ene.sys")), "scene.sys must NOT match ene.sys");
    }
}
