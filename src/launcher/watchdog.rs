use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};

use crate::win32_util::{from_wide_slice, get_desktop_user_profile_dir};

#[derive(Debug, Clone)]
pub enum WatchdogVerdict {
    /// SEB Runtime + Client entered exam session stably without fatal errors.
    EnteredExamSuccessfully,
    /// SEB exited early or logged a fatal startup error in `*_Runtime.log` / `*_Client.log`.
    FailedEarly {
        reason: String,
        suggest_clean_reinstall: bool,
    },
}

/// Watches `SafeExamBrowser.exe` and `SafeExamBrowser.Client.exe` for the critical first 12 seconds
/// after launch, inspecting `%LOCALAPPDATA%\SafeExamBrowser\Logs\*_Runtime.log` to verify that
/// SEB cleanly enters the exam session (or self-diagnoses why it aborted!).
pub fn monitor_seb_startup<F>(launch_time: SystemTime, mut on_log: F) -> WatchdogVerdict
where
    F: FnMut(&str),
{
    let start = Instant::now();
    let mut client_seen_since: Option<Instant> = None;

    on_log("Đang theo dõi quá trình khởi tạo phiên thi của Safe Exam Browser...");

    while start.elapsed() < Duration::from_secs(13) {
        thread::sleep(Duration::from_millis(500));

        let (runtime_alive, client_alive) = check_seb_runtime_and_client_alive();

        if client_alive {
            let since = *client_seen_since.get_or_insert_with(Instant::now);
            // Once SafeExamBrowser.Client.exe has run stably for >= 4.5s without Runtime error, session handover is complete!
            if since.elapsed() >= Duration::from_millis(4500) {
                if let Some((err_msg, reinstall)) = scan_recent_seb_logs_for_fatal_error(launch_time)
                {
                    return WatchdogVerdict::FailedEarly {
                        reason: err_msg,
                        suggest_clean_reinstall: reinstall,
                    };
                }
                return WatchdogVerdict::EnteredExamSuccessfully;
            }
        } else {
            client_seen_since = None;
        }

        // If SafeExamBrowser.exe exited prematurely within the first 12 seconds
        if !runtime_alive && !client_alive && start.elapsed() >= Duration::from_millis(2000) {
            // Wait 400ms for SEB to flush its final log lines
            thread::sleep(Duration::from_millis(400));
            if let Some((err_msg, reinstall)) = scan_recent_seb_logs_for_fatal_error(launch_time) {
                return WatchdogVerdict::FailedEarly {
                    reason: err_msg,
                    suggest_clean_reinstall: reinstall,
                };
            }
            return WatchdogVerdict::FailedEarly {
                reason: "Safe Exam Browser đã tự đóng ngay sau khi mở (nghi ngờ lỗi phiên cũ hoặc dịch vụ nền SEB).".to_string(),
                suggest_clean_reinstall: true,
            };
        }
    }

    // After 13s, if SEB Runtime is still running and no fatal log error occurred, consider handover successful
    if let Some((err_msg, reinstall)) = scan_recent_seb_logs_for_fatal_error(launch_time) {
        return WatchdogVerdict::FailedEarly {
            reason: err_msg,
            suggest_clean_reinstall: reinstall,
        };
    }

    WatchdogVerdict::EnteredExamSuccessfully
}

fn check_seb_runtime_and_client_alive() -> (bool, bool) {
    let mut runtime = false;
    let mut client = false;

    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return (false, false);
        };
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let exe = from_wide_slice(&entry.szExeFile).to_ascii_lowercase();
                if exe == "safeexambrowser.exe" {
                    runtime = true;
                } else if exe == "safeexambrowser.client.exe" {
                    client = true;
                }
                if (runtime && client) || Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }

    (runtime, client)
}

fn scan_recent_seb_logs_for_fatal_error(since: SystemTime) -> Option<(String, bool)> {
    let mut log_dirs: Vec<PathBuf> = Vec::new();
    if let Some(desk_prof) = get_desktop_user_profile_dir() {
        log_dirs.push(desk_prof.join(r"AppData\Local\SafeExamBrowser\Logs"));
    }
    if let Ok(local) = env::var("LOCALAPPDATA") {
        let p = PathBuf::from(local).join(r"SafeExamBrowser\Logs");
        if !log_dirs.contains(&p) {
            log_dirs.push(p);
        }
    }

    let cutoff = since
        .checked_sub(Duration::from_secs(3))
        .unwrap_or(since);

    for dir in log_dirs {
        if !dir.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut recent_logs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.ends_with("_Runtime.log") || n.ends_with("_Client.log"))
                        .unwrap_or(false)
                    && fs::metadata(p)
                        .and_then(|m| m.modified())
                        .map(|t| t >= cutoff)
                        .unwrap_or(false)
            })
            .collect();

        recent_logs.sort();
        recent_logs.reverse();

        for log_file in recent_logs.into_iter().take(2) {
            if let Some(verdict) = parse_seb_log_failure(&log_file) {
                return Some(verdict);
            }
        }
    }

    None
}

fn parse_seb_log_failure(log_path: &Path) -> Option<(String, bool)> {
    let content = fs::read_to_string(log_path).ok()?;
    let lower = content.to_ascii_lowercase();

    if lower.contains("sequence contains no elements") && lower.contains("initializemacaddress") {
        return Some((
            "SEB báo lỗi mạng 'Sequence contains no elements' khi đọc địa chỉ MAC (Lỗi 8A). Vui lòng kiểm tra kết nối Wi-Fi/LAN và tắt VPN.".to_string(),
            false,
        ));
    }

    if lower.contains("active display configuration is not permitted")
        || lower.contains("prohibited display configuration")
    {
        return Some((
            "SEB từ chối cấu hình màn hình (Lỗi 6: Prohibited Display Configuration). Vui lòng chỉ sử dụng 1 màn hình tích hợp của Laptop và rút cáp màn hình rời.".to_string(),
            false,
        ));
    }

    if lower.contains("virtual machine") && lower.contains("not allowed") {
        return Some((
            "SEB phát hiện máy đang chạy trong môi trường Máy ảo (Lỗi 5: Virtual Machine Not Allowed).".to_string(),
            false,
        ));
    }

    if lower.contains("automatic termination failed")
        || lower.contains("could not be terminated")
    {
        return Some((
            "Vẫn còn tiến trình xung đột tự khởi động lại khi SEB mở.".to_string(),
            false,
        ));
    }

    if lower.contains("failed to start a new session")
        || lower.contains("session start error")
        || lower.contains("failed to communicate with service")
    {
        return Some((
            "SEB gặp lỗi 'Session Start Error' (lỗi phiên/dịch vụ SEB). Hệ thống sẽ tự động gỡ sạch và cài đặt lại bản mới.".to_string(),
            true,
        ));
    }

    None
}
