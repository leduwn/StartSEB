use std::collections::HashSet;
use std::env;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use windows::core::PCWSTR;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW,
    QueryServiceConfigW, QueryServiceStatusEx, StartServiceW, ENUM_SERVICE_STATUS_PROCESSW,
    QUERY_SERVICE_CONFIGW, SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_ENUMERATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_CONTROL_STOP,
    SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START,
    SERVICE_START_PENDING, SERVICE_STATE_ALL, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP,
    SERVICE_STOPPED, SERVICE_WIN32,
};
use windows::Win32::System::Threading::{
    OpenProcess, TerminateProcess, CREATE_NO_WINDOW, PROCESS_TERMINATE,
};
use winreg::enums::*;
use winreg::RegKey;

use crate::config::seb_parser::{normalize_exe_name, SebPolicy};
use crate::launcher::user_token::spawn_as_desktop_user;
use crate::sanitizer::whitelist::is_never_hard_kill_hypervisor_process;
use crate::win32_util::{from_wide_slice, read_pe_metadata, to_wide};

/// Known background Windows Service names of remote-control, virtualization, and VPN software
/// that prevent Safe Exam Browser from starting cleanly.
const KNOWN_CONFLICT_SERVICE_NAMES: &[&str] = &[
    "ultraviewservice",
    "ultraviewer_service",
    "anydesk",
    "teamviewer",
    "rustdesk",
    "chromoting",
    "rpcservice",
    "pcmonitorsrv",
    "srserver",
    "splashtopremoteservice",
    "zoho assist-remote support",
    "rserver3",
    "rvcontrolsvc",
    "tvnserver",
    "uvnc_service",
    "vmcompute",
    "com.docker.service",
    "vboxsds",
    "vmauthdservice",
    "vmusbarbservice",
    "vmwarehostd",
    "vpnagent",
    "openvpnservice",
    "openvpnserviceinteractive",
    "remotely_service",
    "deskin_service",
];

/// Services that normally run as `AUTO_START (2)` and MUST be repaired if a previous tool left them on `DEMAND_START (3)`.
const KNOWN_AUTOSTART_REMOTE_SERVICES: &[&str] = &[
    "UltraViewService",
    "RustDesk",
    "AnyDesk",
    "TeamViewer",
    "RvControlSvc",
    "chromoting",
];

/// Demand-started OS virtualization services that Windows starts automatically whenever WSL/Hyper-V is used,
/// so they do NOT need to be force-started after the exam ends.
const DEMAND_ONLY_VIRTUALIZATION_SERVICES: &[&str] = &[
    "vmcompute",
    "wslservice",
    "lxssmanager",
];

/// Core Windows OS services that must NEVER be touched by the service stopper.
const PROTECTED_WINDOWS_SERVICES: &[&str] = &[
    "sebwindowsservice",
    "safeexambrowser.service",
    "sebwindowsservicewcf",
    "rpcss",
    "dcomlaunch",
    "rpcendpointmapper",
    "lsm",
    "samss",
    "eventlog",
    "plugplay",
    "power",
    "profsvc",
    "wlansvc",
    "dhcp",
    "dnscache",
    "nsi",
    "netman",
    "nlasvc",
    "audiosrv",
    "audioendpointbuilder",
    "windefend",
    "wdnissrv",
    "securityhealthservice",
    "mpssvc",
    "bfe",
    "cryptsvc",
    "schedule",
    "winmgmt",
    "themes",
    "uxsms",
];

#[derive(Debug, Clone)]
pub struct ConflictServiceInfo {
    pub service_name: String,
    pub display_name: String,
    pub binary_exe: String,
    pub pid: u32,
}

fn stopped_services_state_file() -> PathBuf {
    env::temp_dir().join("StartSEB_StoppedServices.txt")
}

/// Scans all active Windows Services (`RUNNING` or `START_PENDING`) and returns those that conflict with `.seb`.
pub fn scan_conflicting_services(policy: &SebPolicy) -> Vec<ConflictServiceInfo> {
    let mut results = Vec::new();

    unsafe {
        let Ok(scm) = OpenSCManagerW(
            PCWSTR::null(),
            PCWSTR::null(),
            SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
        ) else {
            return results;
        };

        let mut bytes_needed = 0u32;
        let mut count = 0u32;
        let mut resume = 0u32;
        let _ = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            None,
            &mut bytes_needed,
            &mut count,
            Some(&mut resume),
            PCWSTR::null(),
        );

        if bytes_needed == 0 {
            let _ = CloseServiceHandle(scm);
            return results;
        }

        let mut buffer = vec![0u8; (bytes_needed + 8192) as usize];
        resume = 0;
        if EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            Some(&mut buffer),
            &mut bytes_needed,
            &mut count,
            Some(&mut resume),
            PCWSTR::null(),
        )
        .is_err()
        {
            let _ = CloseServiceHandle(scm);
            return results;
        }

        let entries = std::slice::from_raw_parts(
            buffer.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
            count as usize,
        );

        for entry in entries {
            let state = entry.ServiceStatusProcess.dwCurrentState;
            if state != SERVICE_RUNNING && state != SERVICE_START_PENDING {
                continue;
            }

            let svc_name = entry.lpServiceName.to_string().unwrap_or_default();
            let svc_lower = svc_name.to_ascii_lowercase();
            if PROTECTED_WINDOWS_SERVICES.contains(&svc_lower.as_str()) {
                continue;
            }

            let disp_name = entry.lpDisplayName.to_string().unwrap_or_default();
            let raw_cmd = query_service_cmd(scm, &svc_name).unwrap_or_default();
            let bin_path_str = extract_service_exe_path(&raw_cmd);
            let bin_exe_lower = normalize_exe_name(&bin_path_str);

            if bin_exe_lower == "svchost.exe" && !svc_lower.starts_with("wireguardtunnel$") {
                continue;
            }

            let mut matched = KNOWN_CONFLICT_SERVICE_NAMES.contains(&svc_lower.as_str())
                || svc_lower.starts_with("wireguardtunnel$")
                || (!bin_exe_lower.is_empty() && policy.prohibited_lookup.contains(&bin_exe_lower));

            if !matched && !bin_path_str.is_empty() {
                let meta = read_pe_metadata(Path::new(&bin_path_str));
                if let Some(orig) = meta.original_filename {
                    let orig_norm = normalize_exe_name(&orig);
                    if policy.prohibited_lookup.contains(&orig_norm) {
                        matched = true;
                    }
                }
            }

            if matched {
                results.push(ConflictServiceInfo {
                    service_name: svc_name,
                    display_name: disp_name,
                    binary_exe: bin_exe_lower,
                    pid: entry.ServiceStatusProcess.dwProcessId,
                });
            }
        }

        let _ = CloseServiceHandle(scm);
    }

    results
}

/// Stops all conflicting Windows Services safely:
/// 1. NEVER alters `StartType` (`AUTO_START`) or `ServiceType` (`0x110` Interactive on `UltraViewService`) via `ChangeServiceConfigW`!
///    (Stopping cleanly via `ControlService(SERVICE_CONTROL_STOP)` does NOT trigger SCM `FAILURE_ACTIONS` AND keeps `UltraViewService` healthy!)
/// 2. Records all stopped services into `%TEMP%\StartSEB_StoppedServices.txt` so `StartSEB` automatically restarts them as soon as SEB exits!
/// 3. For `vmcompute` (`Hyper-V Host Compute Service`): shuts down Docker + `WSLService` + `wsl --shutdown` cleanly first,
///    waits for `vmmemWSL` to unmount, and sends ONLY `ControlService(SERVICE_CONTROL_STOP)` — NEVER calling `TerminateProcess`
///    on `vmcompute.exe` (preventing Windows Kernel `vid.sys` BugCheck / sudden PC reboot!).
pub fn stop_conflicting_services<F>(policy: &SebPolicy, mut on_log: F) -> usize
where
    F: FnMut(&str),
{
    let conflicts = scan_conflicting_services(policy);
    if conflicts.is_empty() {
        return 0;
    }

    // Persist non-hypervisor running services so they are automatically restarted after the exam!
    let restorable: Vec<String> = conflicts
        .iter()
        .filter(|c| {
            let low = c.service_name.to_ascii_lowercase();
            !DEMAND_ONLY_VIRTUALIZATION_SERVICES.contains(&low.as_str())
        })
        .map(|c| c.service_name.clone())
        .collect();
    record_stopped_services(&restorable);

    let has_vmcompute = conflicts
        .iter()
        .any(|c| c.service_name.eq_ignore_ascii_case("vmcompute"));

    let mut stopped_count = 0usize;

    unsafe {
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) else {
            return 0;
        };

        // Pass 1: Stop non-vmcompute conflict services first (including `com.docker.service`, `UltraViewService`, `RustDesk`, etc.)
        for item in conflicts
            .iter()
            .filter(|c| !c.service_name.eq_ignore_ascii_case("vmcompute"))
        {
            on_log(&format!(
                "Đang tạm dừng dịch vụ nền để vào thi: {} ({})...",
                item.service_name, item.binary_exe
            ));

            if stop_single_service_cleanly(scm, &item.service_name, Duration::from_secs(10)) {
                stopped_count += 1;
            } else if item.pid != 0 && !is_never_hard_kill_hypervisor_process(&item.binary_exe) {
                // Fallback ONLY for non-hypervisor, non-OS processes that completely ignore SCM stop after 10s
                if let Ok(hproc) = OpenProcess(PROCESS_TERMINATE, false, item.pid) {
                    if TerminateProcess(hproc, 1).is_ok() {
                        stopped_count += 1;
                    }
                    let _ = CloseHandle(hproc);
                }
            }
        }

        // Pass 2: Safe, Crash-Free Graceful Shutdown of `vmcompute` (WSL2 / Hyper-V Host Compute Service)
        if has_vmcompute {
            if shutdown_vmcompute_safely(scm, &mut on_log) {
                stopped_count += 1;
            }
        }

        let _ = CloseServiceHandle(scm);
    }

    stopped_count
}

/// Safely shuts down WSL2 and requests `vmcompute` to stop cleanly via SCM without EVER force-killing `vmcompute.exe`.
unsafe fn shutdown_vmcompute_safely<F>(scm: SC_HANDLE, on_log: &mut F) -> bool
where
    F: FnMut(&str),
{
    on_log("Phát hiện dịch vụ ảo hóa nền vmcompute — Đang đóng WSL2/Docker an toàn...");

    // 1. Run `wsl.exe --shutdown` with strict 8-second timeout (both Desktop User & current token)
    let wsl_sys32 = Path::new(r"C:\Windows\System32\wsl.exe");
    if wsl_sys32.is_file() {
        let _ = spawn_as_desktop_user(wsl_sys32, &["--shutdown"]);
        run_command_with_timeout(wsl_sys32, &["--shutdown"], Duration::from_secs(8));
    }

    // 2. Cleanly stop `WSLService` / `LxssManager` via SCM so all user WSL2 sessions unmount cleanly
    for wsl_svc in ["WSLService", "LxssManager"] {
        let _ = stop_single_service_cleanly(scm, wsl_svc, Duration::from_secs(10));
    }

    // 3. Wait up to 8 seconds for `vmmemWSL` to finish flushing VHDX and exit cleanly
    let wait_vmmem = Instant::now();
    while wait_vmmem.elapsed() < Duration::from_secs(8) {
        if !is_any_process_running(&["vmmemwsl", "vmmemwsl.exe", "wslhost.exe"]) {
            break;
        }
        thread::sleep(Duration::from_millis(300));
    }

    // 4. Send polite `SERVICE_CONTROL_STOP` to `vmcompute` via SCM and wait up to 20s.
    //    CRITICAL: NEVER call `TerminateProcess` on `vmcompute.exe`!
    on_log("Đang yêu cầu Windows dừng an toàn dịch vụ Hyper-V Host Compute (vmcompute)...");
    let stopped = stop_single_service_cleanly(scm, "vmcompute", Duration::from_secs(20));
    if stopped {
        on_log("Đã dừng an toàn dịch vụ vmcompute.");
    } else {
        on_log(
            "Lưu ý: vmcompute đang được giữ bởi một tiến trình ảo hóa hệ thống (không cưỡng chế tắt để bảo vệ an toàn Windows).",
        );
    }
    stopped
}

unsafe fn stop_single_service_cleanly(
    scm: SC_HANDLE,
    service_name: &str,
    timeout: Duration,
) -> bool {
    let name_w = to_wide(service_name);
    let Ok(svc) = OpenServiceW(
        scm,
        PCWSTR(name_w.as_ptr()),
        SERVICE_QUERY_STATUS | SERVICE_STOP,
    ) else {
        return false;
    };

    let mut ssp: SERVICE_STATUS_PROCESS = std::mem::zeroed();
    let mut needed = 0u32;
    if QueryServiceStatusEx(
        svc,
        SC_STATUS_PROCESS_INFO,
        Some(std::slice::from_raw_parts_mut(
            &mut ssp as *mut _ as *mut u8,
            std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
        )),
        &mut needed,
    )
    .is_ok()
        && ssp.dwCurrentState == SERVICE_STOPPED
    {
        let _ = CloseServiceHandle(svc);
        return true;
    }

    let mut st: SERVICE_STATUS = std::mem::zeroed();
    let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut st);

    let start = Instant::now();
    let mut stopped = false;
    while start.elapsed() < timeout {
        thread::sleep(Duration::from_millis(250));
        if QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            Some(std::slice::from_raw_parts_mut(
                &mut ssp as *mut _ as *mut u8,
                std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
            )),
            &mut needed,
        )
        .is_ok()
            && ssp.dwCurrentState == SERVICE_STOPPED
        {
            stopped = true;
            break;
        }
    }

    let _ = CloseServiceHandle(svc);
    stopped
}

fn run_command_with_timeout(exe: &Path, args: &[&str], timeout: Duration) {
    let Ok(mut child) = Command::new(exe)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW.0)
        .spawn()
    else {
        return;
    };

    let start = Instant::now();
    while start.elapsed() < timeout {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        thread::sleep(Duration::from_millis(200));
    }
    let _ = child.kill();
}

pub fn is_any_process_running(names_lower: &[&str]) -> bool {
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return false;
        };
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        let mut found = false;
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let exe = from_wide_slice(&entry.szExeFile).to_ascii_lowercase();
                if names_lower.iter().any(|&n| n == exe) {
                    found = true;
                    break;
                }
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
        found
    }
}

fn record_stopped_services(new_names: &[String]) {
    if new_names.is_empty() {
        return;
    }
    let path = stopped_services_state_file();
    let mut set: HashSet<String> = fs::read_to_string(&path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();

    for name in new_names {
        set.insert(name.clone());
    }

    let mut sorted: Vec<String> = set.into_iter().collect();
    sorted.sort();
    let _ = fs::write(&path, sorted.join("\n"));
}

/// Repairs `Start = 2 (AUTO_START)` in Registry if a previous version left `UltraViewService` (or `RustDesk`/`AnyDesk`/`TeamViewer`)
/// stuck on `DEMAND_START (3)` without touching `Type = 0x110`, and restarts all services stopped before the exam!
pub fn restore_stopped_services() -> Vec<String> {
    let mut restored: Vec<String> = Vec::new();
    let state_file = stopped_services_state_file();

    let mut candidates: HashSet<String> = fs::read_to_string(&state_file)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();

    // Also auto-heal known auto-start remote services (especially `UltraViewService`) if installed on PC and stuck on Manual(3)/Stopped!
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    for &svc_name in KNOWN_AUTOSTART_REMOTE_SERVICES {
        let reg_path = format!(r"SYSTEM\CurrentControlSet\Services\{}", svc_name);
        if let Ok(svc_key_ro) = hklm.open_subkey_with_flags(&reg_path, KEY_READ) {
            let start_val: u32 = svc_key_ro.get_value("Start").unwrap_or(2);
            // If previously demoted from AUTO_START (2) to DEMAND_START (3), repair `Start = 2` directly in Registry
            // (preserving `Type = 0x110` WIN32_OWN_PROCESS | INTERACTIVE intact!)
            if start_val == 3 {
                if let Ok(svc_key_rw) = hklm.open_subkey_with_flags(&reg_path, KEY_WRITE) {
                    let _ = svc_key_rw.set_value("Start", &2u32);
                }
                candidates.insert(svc_name.to_string());
            } else if start_val == 2 && svc_name.eq_ignore_ascii_case("UltraViewService") {
                candidates.insert(svc_name.to_string());
            }
        }
    }

    if candidates.is_empty() {
        let _ = fs::remove_file(&state_file);
        return restored;
    }

    unsafe {
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) else {
            return restored;
        };

        for svc_name in &candidates {
            if start_single_service_cleanly(scm, svc_name, Duration::from_secs(8)) {
                restored.push(svc_name.clone());
            }
        }

        let _ = CloseServiceHandle(scm);
    }

    let _ = fs::remove_file(&state_file);
    restored.sort();
    restored
}

unsafe fn start_single_service_cleanly(
    scm: SC_HANDLE,
    service_name: &str,
    timeout: Duration,
) -> bool {
    let name_w = to_wide(service_name);
    let Ok(svc) = OpenServiceW(
        scm,
        PCWSTR(name_w.as_ptr()),
        SERVICE_QUERY_STATUS | SERVICE_START,
    ) else {
        return false;
    };

    let mut ssp: SERVICE_STATUS_PROCESS = std::mem::zeroed();
    let mut needed = 0u32;
    if QueryServiceStatusEx(
        svc,
        SC_STATUS_PROCESS_INFO,
        Some(std::slice::from_raw_parts_mut(
            &mut ssp as *mut _ as *mut u8,
            std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
        )),
        &mut needed,
    )
    .is_ok()
        && ssp.dwCurrentState == SERVICE_RUNNING
    {
        let _ = CloseServiceHandle(svc);
        return true;
    }

    if ssp.dwCurrentState != SERVICE_START_PENDING {
        let _ = StartServiceW(svc, None);
    }

    let start = Instant::now();
    let mut running = false;
    while start.elapsed() < timeout {
        thread::sleep(Duration::from_millis(250));
        if QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            Some(std::slice::from_raw_parts_mut(
                &mut ssp as *mut _ as *mut u8,
                std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
            )),
            &mut needed,
        )
        .is_ok()
            && ssp.dwCurrentState == SERVICE_RUNNING
        {
            running = true;
            break;
        }
    }

    let _ = CloseServiceHandle(svc);
    running
}

/// Runs silently with ZERO windows after SEB enters the exam session:
/// waits until the student exits Safe Exam Browser (`SafeExamBrowser.exe` & `SafeExamBrowser.Client.exe` closed),
/// then immediately restarts `UltraViewService` and all other stopped background services!
pub fn wait_for_seb_exit_and_restore_services() {
    // Wait up to 8 hours (max possible exam duration) polling lightly every 2 seconds
    let max_exam_duration = Duration::from_secs(8 * 3600);
    let start = Instant::now();

    while start.elapsed() < max_exam_duration {
        let seb_active = is_any_process_running(&[
            "safeexambrowser.exe",
            "safeexambrowser.client.exe",
        ]);
        if !seb_active {
            // Confirm for 1.5s that SEB has truly exited (not just restarting between configs)
            thread::sleep(Duration::from_millis(1500));
            if !is_any_process_running(&[
                "safeexambrowser.exe",
                "safeexambrowser.client.exe",
            ]) {
                break;
            }
        }
        thread::sleep(Duration::from_secs(2));
    }

    let _ = restore_stopped_services();
}

unsafe fn query_service_cmd(scm: SC_HANDLE, svc_name: &str) -> Option<String> {
    let name_w = to_wide(svc_name);
    let svc = OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_QUERY_CONFIG).ok()?;
    let mut needed = 0u32;
    let _ = QueryServiceConfigW(svc, None, 0, &mut needed);
    if needed == 0 || needed > 65536 {
        let _ = CloseServiceHandle(svc);
        return None;
    }
    let mut buf = vec![0u8; needed as usize];
    let ok = QueryServiceConfigW(
        svc,
        Some(buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW),
        needed,
        &mut needed,
    )
    .is_ok();
    let out = if ok {
        let cfg = &*(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW);
        cfg.lpBinaryPathName.to_string().ok()
    } else {
        None
    };
    let _ = CloseServiceHandle(svc);
    out
}

fn extract_service_exe_path(raw_cmd: &str) -> String {
    let trimmed = raw_cmd.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end_q) = rest.find('"') {
            return rest[..end_q].to_string();
        }
    }
    if let Some(idx) = trimmed.to_ascii_lowercase().find(".exe") {
        return trimmed[..idx + 4].to_string();
    }
    trimmed
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string()
}
