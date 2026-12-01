use std::env;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, DeleteService, OpenSCManagerW, OpenServiceW,
    QueryServiceStatusEx, SC_MANAGER_ALL_ACCESS, SC_STATUS_PROCESS_INFO, SERVICE_ALL_ACCESS,
    SERVICE_CONTROL_STOP, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOPPED,
};
use windows::Win32::System::Threading::{
    OpenMutexW, OpenProcess, TerminateProcess, WaitForSingleObject, CREATE_NO_WINDOW,
    PROCESS_TERMINATE, SYNCHRONIZATION_SYNCHRONIZE,
};
use winreg::enums::*;
use winreg::RegKey;

use crate::seb_manager::detector::{
    find_seb_windows_service, scan_seb_uninstall_entries, InstalledSebEntry,
};
use crate::win32_util::{from_wide_slice, get_desktop_user_profile_dir, to_wide};

/// Completely removes any existing or broken Safe Exam Browser installations, services,
/// registry ghosts, Program Files folders, and corrupted AppData session caches.
pub fn clean_deep_uninstall_seb<F>(mut on_log: F) -> Result<(), String>
where
    F: FnMut(&str),
{
    on_log("Đang đóng các tiến trình và dịch vụ Safe Exam Browser cũ...");
    kill_all_seb_processes();
    stop_and_optionally_delete_seb_service(false);

    wait_for_msi_mutex(&mut on_log, Duration::from_secs(25));

    let entries = scan_seb_uninstall_entries();

    // Pass 1: Run WiX Burn Bundle quiet uninstallers first (cleanest removal of both Bundle + MSI)
    for entry in entries.iter().filter(|e| e.is_burn_bundle) {
        on_log(&format!(
            "Đang gỡ gói cài đặt SEB cũ ({} - bản {})...",
            entry.display_name, entry.display_version
        ));
        run_burn_uninstall(entry, &mut on_log);
        wait_for_msi_mutex(&mut on_log, Duration::from_secs(20));
    }

    // Pass 2: Re-scan Registry and remove any remaining MSI installations (`msiexec /x {GUID} /qn /norestart`)
    let remaining = scan_seb_uninstall_entries();
    for entry in remaining.iter().filter(|e| e.is_msi) {
        if let Some(guid) = extract_msi_guid(entry) {
            on_log(&format!(
                "Đang gỡ MSI Safe Exam Browser cũ ({} - {})...",
                entry.display_version, guid
            ));
            let status = Command::new("msiexec.exe")
                .args([
                    "/x",
                    &guid,
                    "/qn",
                    "/norestart",
                    "REBOOT=ReallySuppress",
                ])
                .creation_flags(CREATE_NO_WINDOW.0)
                .status();
            if let Err(e) = status {
                on_log(&format!("Lưu ý khi chạy msiexec /x {}: {}", guid, e));
            }
            wait_for_msi_mutex(&mut on_log, Duration::from_secs(15));
        }
    }

    // Pass 3: Clean up Ghost Registry Entries & Orphaned SEB Service (e.g., if Package Cache was deleted)
    kill_all_seb_processes();
    stop_and_optionally_delete_seb_service(true);
    cleanup_ghost_seb_uninstall_keys(&mut on_log);

    // Pass 4: Deep Scrub Program Files & AppData Residual Folders (Fixes Lỗi 2A & Lỗi 3 in PDF!)
    on_log("Đang dọn sạch dữ liệu tàn dư trong Program Files và AppData...");
    scrub_seb_residual_directories(&mut on_log);

    on_log("Đã gỡ cài đặt sạch hoàn toàn phiên bản SEB cũ.");
    Ok(())
}

pub fn kill_all_seb_processes() {
    let seb_exes = [
        "safeexambrowser.exe",
        "safeexambrowser.client.exe",
        "safeexambrowser.service.exe",
        "safeexambrowser.configtool.exe",
        "safeexambrowser.resetutility.exe",
        "sebregistryresetter.exe",
    ];

    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return;
        };
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let name = from_wide_slice(&entry.szExeFile).to_ascii_lowercase();
                if seb_exes.iter().any(|&target| name == target) {
                    if let Ok(hproc) = OpenProcess(PROCESS_TERMINATE, false, entry.th32ProcessID) {
                        let _ = TerminateProcess(hproc, 1);
                        let _ = CloseHandle(hproc);
                    }
                }
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
}

fn stop_and_optionally_delete_seb_service(delete_after_stop: bool) {
    let (Some(svc_name), _) = find_seb_windows_service() else {
        return;
    };

    unsafe {
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS) else {
            return;
        };
        let name_w = to_wide(&svc_name);
        let Ok(svc) = OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_ALL_ACCESS) else {
            let _ = CloseServiceHandle(scm);
            return;
        };

        let mut status: SERVICE_STATUS = std::mem::zeroed();
        let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);

        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(6) {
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
                break;
            }
            thread::sleep(Duration::from_millis(250));
        }

        if delete_after_stop {
            let _ = DeleteService(svc);
        }

        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }
}

/// Waits if Windows Installer (`Global\_MSIExecute`) is currently busy running another MSI in the background.
pub fn wait_for_msi_mutex<F>(on_log: &mut F, max_wait: Duration)
where
    F: FnMut(&str),
{
    let mutex_name = to_wide("Global\\_MSIExecute");
    let start = Instant::now();
    let mut logged = false;

    while start.elapsed() < max_wait {
        unsafe {
            let Ok(hmutex) = OpenMutexW(
                SYNCHRONIZATION_SYNCHRONIZE,
                false,
                PCWSTR(mutex_name.as_ptr()),
            ) else {
                // Mutex does not exist => no MSI installation is active!
                return;
            };

            let wait_res = WaitForSingleObject(hmutex, 200);
            if wait_res == WAIT_OBJECT_0 {
                // Note: we only opened with SYNCHRONIZE; if signaled, it's free!
                let _ = CloseHandle(hmutex);
                return;
            } else if wait_res == WAIT_TIMEOUT && !logged {
                on_log("Đang chờ tiến trình Windows Installer (msiexec) khác hoàn tất...");
                logged = true;
            }
            let _ = CloseHandle(hmutex);
        }
        thread::sleep(Duration::from_millis(500));
    }
}

fn run_burn_uninstall<F>(entry: &InstalledSebEntry, on_log: &mut F)
where
    F: FnMut(&str),
{
    // Prefer BundleCachePath directly if it exists on disk
    if let Some(ref cache_exe) = entry.bundle_cache_path {
        let p = Path::new(cache_exe.trim_matches('"'));
        if p.is_file() {
            let res = Command::new(p)
                .args(["/uninstall", "/quiet", "/norestart"])
                .creation_flags(CREATE_NO_WINDOW.0)
                .status();
            if let Ok(st) = res {
                on_log(&format!(
                    "Bộ gỡ Bundle trả về mã thoát: {:?}",
                    st.code().unwrap_or(0)
                ));
                return;
            }
        }
    }

    // Fallback: parse QuietUninstallString or UninstallString
    let cmd_line = entry
        .quiet_uninstall_string
        .as_deref()
        .or(entry.uninstall_string.as_deref())
        .unwrap_or("");
    if let Some((exe_path, _args)) = split_exe_and_args(cmd_line) {
        if Path::new(&exe_path).is_file() {
            let _ = Command::new(&exe_path)
                .args(["/uninstall", "/quiet", "/norestart"])
                .creation_flags(CREATE_NO_WINDOW.0)
                .status();
        }
    }
}

fn split_exe_and_args(cmd_line: &str) -> Option<(String, String)> {
    let trimmed = cmd_line.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let end_quote = rest.find('"')?;
        let exe = rest[..end_quote].to_string();
        let args = rest[end_quote + 1..].trim().to_string();
        Some((exe, args))
    } else {
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let exe = parts.next()?.to_string();
        let args = parts.next().unwrap_or("").trim().to_string();
        Some((exe, args))
    }
}

fn extract_msi_guid(entry: &InstalledSebEntry) -> Option<String> {
    if entry.subkey_name.starts_with('{') && entry.subkey_name.ends_with('}') {
        return Some(entry.subkey_name.clone());
    }
    if let Some(ref u) = entry.uninstall_string {
        if let Some(start) = u.find('{') {
            if let Some(end) = u[start..].find('}') {
                return Some(u[start..=start + end].to_string());
            }
        }
    }
    None
}

/// Removes orphaned Safe Exam Browser Uninstall keys ONLY if uninstallation left a dead ghost entry
/// (where BundleCachePath / SafeExamBrowser.exe no longer exists on disk).
fn cleanup_ghost_seb_uninstall_keys<F>(on_log: &mut F)
where
    F: FnMut(&str),
{
    let leftovers = scan_seb_uninstall_entries();
    let uninstall_subpath = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    for entry in leftovers {
        // Strict safety guard: only clean keys explicitly named Safe Exam Browser
        if !entry
            .display_name
            .to_ascii_lowercase()
            .contains("safe exam browser")
        {
            continue;
        }
        let cache_missing = entry
            .bundle_cache_path
            .as_deref()
            .map(|p| !Path::new(p.trim_matches('"')).exists())
            .unwrap_or(true);

        if cache_missing {
            let root = if entry.hive_label == "HKCU" {
                RegKey::predef(HKEY_CURRENT_USER)
            } else {
                RegKey::predef(HKEY_LOCAL_MACHINE)
            };
            let flags = if entry.hive_label == "HKCU" {
                KEY_WRITE
            } else if entry.is_64bit_view {
                KEY_WRITE | KEY_WOW64_64KEY
            } else {
                KEY_WRITE | KEY_WOW64_32KEY
            };
            if let Ok(uninst) = root.open_subkey_with_flags(uninstall_subpath, flags) {
                if uninst.delete_subkey_all(&entry.subkey_name).is_ok() {
                    on_log(&format!(
                        "Đã dọn khóa Registry mồ côi của SEB cũ: {}\\{}",
                        entry.hive_label, entry.subkey_name
                    ));
                }
            }
        }
    }
}

fn scrub_seb_residual_directories<F>(on_log: &mut F)
where
    F: FnMut(&str),
{
    let mut dirs_to_remove: Vec<PathBuf> = vec![
        PathBuf::from(r"C:\Program Files\SafeExamBrowser"),
        PathBuf::from(r"C:\Program Files (x86)\SafeExamBrowser"),
        PathBuf::from(r"C:\ProgramData\SafeExamBrowser"),
    ];

    if let Ok(local_app) = env::var("LOCALAPPDATA") {
        let p = PathBuf::from(local_app).join("SafeExamBrowser");
        backup_recent_seb_logs(&p.join("Logs"));
        dirs_to_remove.push(p);
    }
    if let Ok(roaming_app) = env::var("APPDATA") {
        dirs_to_remove.push(PathBuf::from(roaming_app).join("SafeExamBrowser"));
    }

    // Also scrub the interactive Desktop User's AppData in case UAC elevated under a separate Admin user!
    if let Some(desktop_profile) = get_desktop_user_profile_dir() {
        let desk_local = desktop_profile.join(r"AppData\Local\SafeExamBrowser");
        backup_recent_seb_logs(&desk_local.join("Logs"));
        let desk_roaming = desktop_profile.join(r"AppData\Roaming\SafeExamBrowser");
        if !dirs_to_remove.contains(&desk_local) {
            dirs_to_remove.push(desk_local);
        }
        if !dirs_to_remove.contains(&desk_roaming) {
            dirs_to_remove.push(desk_roaming);
        }
    }

    for dir in dirs_to_remove {
        if dir.exists() {
            // Clear read-only attributes recursively if needed, then remove directory
            clear_readonly_recursive(&dir);
            match fs::remove_dir_all(&dir) {
                Ok(_) => on_log(&format!("Đã xóa sạch thư mục cũ: {}", dir.display())),
                Err(e) => on_log(&format!(
                    "Lưu ý khi xóa thư mục {}: {} (thử lại sau 500ms)",
                    dir.display(),
                    e
                )),
            }
            if dir.exists() {
                thread::sleep(Duration::from_millis(500));
                let _ = fs::remove_dir_all(&dir);
            }
        }
    }
}

fn backup_recent_seb_logs(logs_dir: &Path) {
    if !logs_dir.is_dir() {
        return;
    }
    let backup_dir = env::temp_dir().join("StartSEB_BackupLogs");
    let _ = fs::create_dir_all(&backup_dir);
    let Ok(entries) = fs::read_dir(logs_dir) else {
        return;
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    files.sort();
    for p in files.iter().rev().take(6) {
        if let Some(name) = p.file_name() {
            let _ = fs::copy(p, backup_dir.join(name));
        }
    }
}

fn clear_readonly_recursive(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
        if meta.is_dir() {
            if let Ok(entries) = fs::read_dir(path) {
                for entry in entries.flatten() {
                    clear_readonly_recursive(&entry.path());
                }
            }
        }
    }
}
