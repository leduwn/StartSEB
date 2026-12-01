use std::collections::HashSet;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use windows::Win32::Foundation::{BOOL, CloseHandle, HWND, LPARAM, WPARAM};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowThreadProcessId, IsWindowVisible, SendMessageTimeoutW, SMTO_ABORTIFHUNG,
    WM_CLOSE,
};

use crate::config::seb_parser::SebPolicy;
use crate::sanitizer::services::stop_conflicting_services;
use crate::sanitizer::whitelist::{
    classify_process, is_never_hard_kill_hypervisor_process, ProcessZone,
};
use crate::win32_util::{
    enable_essential_privileges, from_wide_slice, get_process_image_path, read_pe_metadata,
};

#[derive(Debug, Clone)]
pub struct RunningProcessSnapshot {
    pub pid: u32,
    pub session_id: u32,
    pub exe_name: String,
    pub full_path: Option<PathBuf>,
    pub original_filename: Option<String>,
    pub zone: ProcessZone,
}

#[derive(Debug, Clone)]
pub struct SanitizeSummary {
    pub services_stopped: usize,
    pub prohibited_killed: Vec<String>,
    pub third_party_closed: Vec<String>,
    pub stubborn_prohibited_remaining: Vec<String>,
}

/// Inspects all currently running processes and classifies them into the 4 safety zones.
pub fn snapshot_classified_processes(policy: &SebPolicy) -> Vec<RunningProcessSnapshot> {
    let current_pid = std::process::id();
    let mut list = Vec::new();

    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return list;
        };
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let pid = entry.th32ProcessID;
                let exe_name = from_wide_slice(&entry.szExeFile);
                let mut session_id = 0u32;
                let _ = ProcessIdToSessionId(pid, &mut session_id);

                let full_path = get_process_image_path(pid);
                let original_filename = full_path.as_deref().and_then(|p| {
                    let p_low = p.to_string_lossy().to_ascii_lowercase();
                    if p_low.ends_with(r"\svchost.exe") {
                        None
                    } else {
                        read_pe_metadata(p).original_filename
                    }
                });

                let zone = classify_process(
                    pid,
                    current_pid,
                    session_id,
                    &exe_name,
                    full_path.as_deref(),
                    original_filename.as_deref(),
                    policy,
                );

                list.push(RunningProcessSnapshot {
                    pid,
                    session_id,
                    exe_name,
                    full_path,
                    original_filename,
                    zone,
                });

                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }

    list
}

/// Executes the safe 3-Layer Sanitization in crash-free order:
/// 1. Closes interactive User-Session client apps FIRST (`UltraViewer_Desktop.exe`, `Docker Desktop.exe`, browsers, Zalo...)
///    so they release IPC pipes and do not respawn WSL/Services while services are stopping.
/// 2. Cleanly stops conflicting Windows Services via SCM (`UltraViewService` without altering `AUTO_START`,
///    and `vmcompute` via `wsl --shutdown` + `SERVICE_CONTROL_STOP` WITHOUT force-killing `vmcompute.exe`!).
/// 3. Terminates any remaining user-space prohibited processes (strictly guarding `is_never_hard_kill_hypervisor_process`).
pub fn sanitize_system_for_exam<F>(policy: &SebPolicy, mut on_log: F) -> SanitizeSummary
where
    F: FnMut(&str),
{
    enable_essential_privileges();

    let mut prohibited_killed_set: HashSet<String> = HashSet::new();
    let mut third_party_closed_set: HashSet<String> = HashSet::new();

    // Step 1: Gracefully close & terminate interactive User-Session (`session_id > 0`) apps FIRST!
    // (Closes `UltraViewer_Desktop.exe`, `uv_x64.exe`, `Docker Desktop.exe`, `Zalo.exe`, browsers, etc.)
    let initial = snapshot_classified_processes(policy);
    let user_session_pids: HashSet<u32> = initial
        .iter()
        .filter(|p| {
            p.session_id > 0
                && !is_never_hard_kill_hypervisor_process(&p.exe_name)
                && matches!(
                    p.zone,
                    ProcessZone::SebProhibited | ProcessZone::ThirdPartyUserApp
                )
        })
        .map(|p| p.pid)
        .collect();

    if !user_session_pids.is_empty() {
        on_log(&format!(
            "Đang đóng {} ứng dụng người dùng và trình duyệt đang mở...",
            user_session_pids.len()
        ));
        send_graceful_close_to_pids(&user_session_pids);
        thread::sleep(Duration::from_millis(850));

        let mid = snapshot_classified_processes(policy);
        for proc_info in &mid {
            if proc_info.session_id == 0
                || is_never_hard_kill_hypervisor_process(&proc_info.exe_name)
            {
                continue;
            }
            match proc_info.zone {
                ProcessZone::SebProhibited => {
                    if terminate_pid_safe(proc_info.pid, &proc_info.exe_name) {
                        prohibited_killed_set.insert(proc_info.exe_name.clone());
                    }
                }
                ProcessZone::ThirdPartyUserApp => {
                    if terminate_pid_safe(proc_info.pid, &proc_info.exe_name) {
                        third_party_closed_set.insert(proc_info.exe_name.clone());
                    }
                }
                ProcessZone::ProtectedSystem | ProcessZone::ExamCore => {}
            }
        }
    }

    // Step 2: Stop conflicting Windows Services cleanly via SCM (after client UIs have closed!)
    let services_stopped = stop_conflicting_services(policy, &mut on_log);

    // Step 3: Final sweep of any remaining non-hypervisor prohibited processes or respawned user apps
    thread::sleep(Duration::from_millis(400));
    let remaining = snapshot_classified_processes(policy);
    for proc_info in &remaining {
        if is_never_hard_kill_hypervisor_process(&proc_info.exe_name) {
            continue;
        }
        match proc_info.zone {
            ProcessZone::SebProhibited => {
                if terminate_pid_safe(proc_info.pid, &proc_info.exe_name) {
                    prohibited_killed_set.insert(proc_info.exe_name.clone());
                }
            }
            ProcessZone::ThirdPartyUserApp => {
                if proc_info.session_id > 0
                    && terminate_pid_safe(proc_info.pid, &proc_info.exe_name)
                {
                    third_party_closed_set.insert(proc_info.exe_name.clone());
                }
            }
            ProcessZone::ProtectedSystem | ProcessZone::ExamCore => {}
        }
    }

    // Final Verification Pass: check if any prohibited process still survives
    let after = snapshot_classified_processes(policy);
    let mut stubborn: Vec<String> = after
        .into_iter()
        .filter(|p| p.zone == ProcessZone::SebProhibited)
        .map(|p| {
            if p.exe_name.eq_ignore_ascii_case("vmcompute.exe") {
                "vmcompute.exe (Dịch vụ ảo hóa Hyper-V/Windows Sandbox vẫn đang giữ phiên — vui lòng tắt máy ảo/Sandbox hoặc tắt Virtual Machine Platform trong Windows Features)".to_string()
            } else {
                format!("{} (PID {})", p.exe_name, p.pid)
            }
        })
        .collect();
    stubborn.sort();
    stubborn.dedup();

    let mut prohibited_killed: Vec<String> = prohibited_killed_set.into_iter().collect();
    prohibited_killed.sort();

    let mut third_party_closed: Vec<String> = third_party_closed_set.into_iter().collect();
    third_party_closed.sort();

    SanitizeSummary {
        services_stopped,
        prohibited_killed,
        third_party_closed,
        stubborn_prohibited_remaining: stubborn,
    }
}

/// Final millisecond sweep right before spawning `SafeExamBrowser.exe` to ensure
/// zero stray `cmd.exe`, `powershell.exe`, `pwsh.exe`, or `wt.exe` processes exist,
/// while NEVER force-killing `vmcompute.exe` or hypervisor processes!
pub fn final_shell_and_prohibited_sweep(policy: &SebPolicy) {
    let current = snapshot_classified_processes(policy);
    for p in current {
        if p.zone == ProcessZone::SebProhibited
            && !is_never_hard_kill_hypervisor_process(&p.exe_name)
        {
            let _ = terminate_pid_safe(p.pid, &p.exe_name);
        }
    }
}

fn terminate_pid_safe(pid: u32, exe_name: &str) -> bool {
    if is_never_hard_kill_hypervisor_process(exe_name) {
        return false;
    }
    unsafe {
        let Ok(hproc) = OpenProcess(PROCESS_TERMINATE, false, pid) else {
            return false;
        };
        let ok = TerminateProcess(hproc, 1).is_ok();
        let _ = CloseHandle(hproc);
        ok
    }
}

fn send_graceful_close_to_pids(pids: &HashSet<u32>) {
    unsafe extern "system" fn enum_wnd_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let target_set = &*(lparam.0 as *const HashSet<u32>);
        if IsWindowVisible(hwnd).as_bool() {
            let mut wnd_pid = 0u32;
            GetWindowThreadProcessId(hwnd, Some(&mut wnd_pid));
            if target_set.contains(&wnd_pid) {
                let mut _res = 0usize;
                let _ = SendMessageTimeoutW(
                    hwnd,
                    WM_CLOSE,
                    WPARAM(0),
                    LPARAM(0),
                    SMTO_ABORTIFHUNG,
                    250,
                    Some(&mut _res),
                );
            }
        }
        BOOL(1)
    }

    unsafe {
        let _ = EnumWindows(
            Some(enum_wnd_proc),
            LPARAM(pids as *const HashSet<u32> as isize),
        );
    }
}
