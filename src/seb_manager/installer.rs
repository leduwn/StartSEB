use std::env;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
use windows::Win32::System::Threading::CREATE_NO_WINDOW;
use winreg::enums::*;
use winreg::RegKey;

use crate::seb_manager::detector::{inspect_seb_health, SebHealthReport};
use crate::seb_manager::uninstaller::wait_for_msi_mutex;
use crate::win32_util::to_wide;

#[derive(Debug, Clone)]
pub enum InstallOutcome {
    ReadyNow(SebHealthReport),
    RebootRequired {
        exit_code: i32,
        run_once_registered: bool,
    },
}

/// Runs `SEB_3.10.1.864_SetupBundle.exe /install /quiet /norestart /log ...` silently,
/// streaming real-time progress from WiX Burn logs, retrying if MSI is busy (code 1618),
/// and verifying all 5 health layers upon completion.
pub fn silent_install_seb_bundle<F>(
    installer_path: &Path,
    require_seb_service: bool,
    mut on_log: F,
) -> Result<InstallOutcome, String>
where
    F: FnMut(&str),
{
    if !installer_path.is_file() {
        return Err(format!(
            "Không tìm thấy tệp bộ cài chuẩn tại: {}",
            installer_path.display()
        ));
    }

    ensure_sufficient_disk_space(&mut on_log)?;
    wait_for_msi_mutex(&mut on_log, Duration::from_secs(30));

    let log_file = env::temp_dir().join("StartSEB_BundleInstall.log");
    let _ = fs::remove_file(&log_file);

    let max_attempts = 3;
    let mut last_exit_code: i32 = -1;

    for attempt in 1..=max_attempts {
        on_log(&format!(
            "Đang cài đặt tự động bộ chuẩn {} (Lần {}/{})...",
            installer_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("SEB SetupBundle"),
            attempt,
            max_attempts
        ));

        let mut child = Command::new(installer_path)
            .args(["/install", "/quiet", "/norestart", "/log"])
            .arg(&log_file)
            .creation_flags(CREATE_NO_WINDOW.0)
            .spawn()
            .map_err(|e| format!("Không thể khởi chạy bộ cài SEB: {}", e))?;

        let start = Instant::now();
        let mut last_reported_pkg = String::new();

        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    last_exit_code = status.code().unwrap_or(-1);
                    break;
                }
                Ok(None) => {
                    if let Some(pkg_step) = parse_latest_wix_burn_step(&log_file) {
                        if pkg_step != last_reported_pkg {
                            on_log(&pkg_step);
                            last_reported_pkg = pkg_step;
                        }
                    }
                    if start.elapsed() > Duration::from_secs(600) {
                        let _ = child.kill();
                        return Err(
                            "Quá thời gian chờ cài đặt bộ cài SEB (10 phút). Vui lòng kiểm tra dung lượng ổ C và thử lại."
                                .to_string(),
                        );
                    }
                    thread::sleep(Duration::from_millis(450));
                }
                Err(e) => {
                    return Err(format!("Lỗi khi theo dõi tiến trình cài đặt SEB: {}", e));
                }
            }
        }

        // 1618 (0x80070652) = Another MSI installation is already in progress
        if (last_exit_code == 1618 || last_exit_code as u32 == 0x80070652) && attempt < max_attempts
        {
            on_log(
                "Windows đang bận chạy một trình cài đặt khác (mã 1618). Đang chờ 6 giây để tự động thử lại...",
            );
            thread::sleep(Duration::from_secs(6));
            wait_for_msi_mutex(&mut on_log, Duration::from_secs(30));
            continue;
        }
        break;
    }

    on_log(&format!(
        "Bộ cài đặt SEB kết thúc với mã trạng thái: {} (0x{:08X})",
        last_exit_code, last_exit_code as u32
    ));

    // Re-inspect SEB health (this also enables & starts SebWindowsService and fixes .seb file association!)
    let post_report = inspect_seb_health(Some(installer_path), require_seb_service, true);
    if post_report.is_healthy_and_exact_match {
        on_log(&format!(
            "Xác nhận cài đặt thành công Safe Exam Browser {} và dịch vụ nền đã hoạt động!",
            post_report.target_version
        ));
        return Ok(InstallOutcome::ReadyNow(post_report));
    }

    // Handle 3010 / 1641 (ERROR_SUCCESS_REBOOT_REQUIRED) when .NET / VC++ requires OS restart before service can start
    if last_exit_code == 3010
        || last_exit_code == 1641
        || last_exit_code as u32 == 0x80070BC2
    {
        let registered = register_run_once_after_reboot();
        return Ok(InstallOutcome::RebootRequired {
            exit_code: last_exit_code,
            run_once_registered: registered,
        });
    }

    // Attempt `/repair /quiet /norestart` once if exit code was non-zero
    on_log("Phát hiện thành phần chưa hoàn tất, đang chạy chế độ tự sửa lỗi (/repair)...");
    let _ = Command::new(installer_path)
        .args(["/repair", "/quiet", "/norestart"])
        .creation_flags(CREATE_NO_WINDOW.0)
        .status();

    let retry_report = inspect_seb_health(Some(installer_path), require_seb_service, true);
    if retry_report.is_healthy_and_exact_match {
        return Ok(InstallOutcome::ReadyNow(retry_report));
    }

    let detail = extract_wix_burn_error_summary(&log_file);
    Err(format!(
        "Cài đặt SEB chưa hoàn tất (mã 0x{:08X}). Chi tiết: {} | {}",
        last_exit_code as u32,
        retry_report.mismatch_reasons.join("; "),
        detail
    ))
}

fn ensure_sufficient_disk_space<F>(on_log: &mut F) -> Result<(), String>
where
    F: FnMut(&str),
{
    let free_bytes = query_c_drive_free_bytes().unwrap_or(u64::MAX);
    let min_recommended = 3_500_000_000u64; // 3.5 GB
    let min_critical = 900_000_000u64; // 900 MB

    if free_bytes < min_recommended {
        on_log(&format!(
            "Ổ đĩa C: chỉ còn trống {:.2} GB. Đang tự động dọn tệp rác trong %TEMP%...",
            (free_bytes as f64) / 1_073_741_824.0
        ));
        sweep_safe_temp_files();
    }

    let after_free = query_c_drive_free_bytes().unwrap_or(u64::MAX);
    if after_free < min_critical {
        return Err(format!(
            "Ổ đĩa C: quá đầy (chỉ còn {:.0} MB trống, cần tối thiểu 1.5 GB - 4.5 GB để cài SEB và thư viện Microsoft). Vui lòng xóa bớt tệp trong Downloads/Recycle Bin rồi thử lại.",
            (after_free as f64) / 1_048_576.0
        ));
    }
    Ok(())
}

fn query_c_drive_free_bytes() -> Option<u64> {
    let root_w = to_wide("C:\\");
    let mut free_avail = 0u64;
    let mut total = 0u64;
    let mut total_free = 0u64;
    unsafe {
        if GetDiskFreeSpaceExW(
            PCWSTR(root_w.as_ptr()),
            Some(&mut free_avail),
            Some(&mut total),
            Some(&mut total_free),
        )
        .is_ok()
        {
            Some(free_avail)
        } else {
            None
        }
    }
}

fn sweep_safe_temp_files() {
    let temp = env::temp_dir();
    let Ok(entries) = fs::read_dir(&temp) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if name.starts_with("startseb") {
            continue;
        }
        // Only remove files/dirs unmodified for > 2 hours so active processes aren't disturbed
        let is_old = fs::metadata(&p)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .map(|age| age > Duration::from_secs(7200))
            .unwrap_or(false);
        if is_old {
            if p.is_dir() {
                let _ = fs::remove_dir_all(&p);
            } else {
                let _ = fs::remove_file(&p);
            }
        }
    }
}

fn parse_latest_wix_burn_step(log_path: &Path) -> Option<String> {
    let content = fs::read_to_string(log_path).ok()?;
    for line in content.lines().rev().take(40) {
        if let Some(idx) = line.find("Applying execute package:") {
            let rest = &line[idx + "Applying execute package:".len()..];
            let pkg = rest.split(',').next().unwrap_or("").trim();
            let lower = pkg.to_ascii_lowercase();
            if lower.contains("webview") {
                return Some("Đang cài đặt thành phần Microsoft Edge WebView2 Runtime...".to_string());
            } else if lower.contains("vc") || lower.contains("redist") {
                return Some("Đang cài đặt thành phần Visual C++ Redistributable...".to_string());
            } else if lower.contains("netfx") || lower.contains("dotnet") {
                return Some("Đang cài đặt thành phần Microsoft .NET Framework...".to_string());
            } else if lower.contains("seb") || lower.contains("safeexambrowser") {
                return Some("Đang cài đặt gói chính Safe Exam Browser 3.10.1.864...".to_string());
            } else if !pkg.is_empty() {
                return Some(format!("Đang cài đặt gói phụ trợ: {}...", pkg));
            }
        }
    }
    None
}

fn extract_wix_burn_error_summary(log_path: &Path) -> String {
    let Ok(content) = fs::read_to_string(log_path) else {
        return "Không đọc được tệp log cài đặt.".to_string();
    };
    let mut errors: Vec<String> = Vec::new();
    for line in content.lines().rev() {
        if line.contains(": Error ") || line.contains("Error 0x") {
            errors.push(line.trim().to_string());
            if errors.len() >= 2 {
                break;
            }
        }
    }
    if errors.is_empty() {
        format!("Xem chi tiết tại {}", log_path.display())
    } else {
        errors.join(" | ")
    }
}

/// Registers StartSEB.exe in `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`
/// so if a reboot is mandatory (code 3010), Windows automatically launches StartSEB right after login!
pub fn register_run_once_after_reboot() -> bool {
    let Ok(exe) = env::current_exe() else {
        return false;
    };
    let cmd = format!("\"{}\" --resumed-reboot", exe.display());
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok((key, _)) =
        hkcu.create_subkey(r"Software\Microsoft\Windows\CurrentVersion\RunOnce")
    {
        return key.set_value("CMCU_StartSEB_Resume", &cmd).is_ok();
    }
    false
}

#[allow(dead_code)]
pub fn log_file_path() -> PathBuf {
    env::temp_dir().join("StartSEB_BundleInstall.log")
}
