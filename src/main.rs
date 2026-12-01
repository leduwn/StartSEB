#![cfg_attr(not(test), windows_subsystem = "windows")]

pub mod config;
pub mod diagnostics;
pub mod launcher;
pub mod pipeline;
pub mod sanitizer;
pub mod seb_manager;
pub mod ui;
pub mod win32_util;

use std::fs;
use std::sync::{Arc, Mutex};

use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::WindowsAndMessaging::{
    IDRETRY, MB_ICONINFORMATION, MB_ICONWARNING, MB_OK, MB_RETRYCANCEL, MessageBoxW,
};

use crate::config::locator::CliOverrides;
use crate::pipeline::{
    run_cli_diagnose_report, spawn_autopilot_worker, AppSharedState, PipelineUiPhase,
};
use crate::sanitizer::services::{
    is_any_process_running, restore_stopped_services, wait_for_seb_exit_and_restore_services,
};
use crate::win32_util::{
    enable_essential_privileges, is_process_elevated, relaunch_as_administrator, to_wide,
};

fn main() {
    let overrides = CliOverrides::from_env();

    // Safe diagnostic dry-run mode (`StartSEB.exe --diagnose`): writes diagnostic report to StartSEB_Diagnose.txt
    if overrides.diagnose_only {
        let report = run_cli_diagnose_report(&overrides);
        let out_path = std::env::current_dir()
            .unwrap_or_default()
            .join("StartSEB_Diagnose.txt");
        let _ = fs::write(&out_path, &report);
        println!("{}", report);
        return;
    }

    // Step 0: Automatically elevate to Administrator via UAC (`ShellExecuteExW("runas")`)
    // so Windows Services (`UltraViewer_Service.exe`, `vmcompute.exe`) and SEB SetupBundle can run seamlessly!
    if !overrides.no_elevate && !is_process_elevated() {
        loop {
            match relaunch_as_administrator() {
                Ok(()) => return,
                Err(_) => {
                    let title = to_wide("Cần cấp quyền Quản trị (Administrator)");
                    let msg = to_wide(
                        "StartSEB cần quyền Quản trị viên (Yes ở hộp thoại UAC) để:\n\
                         1. Gỡ sạch bản SEB cũ và cài đặt bản chuẩn 3.10.1.864\n\
                         2. Dừng dịch vụ chạy ngầm bị chặn (như UltraViewer_Service)\n\n\
                         Nhấn 'Retry' (Thử lại) và chọn 'Yes' để vào thi.",
                    );
                    let choice = unsafe {
                        MessageBoxW(
                            None,
                            PCWSTR(msg.as_ptr()),
                            PCWSTR(title.as_ptr()),
                            MB_RETRYCANCEL | MB_ICONWARNING,
                        )
                    };
                    if choice != IDRETRY {
                        return;
                    }
                }
            }
        }
    }

    // Prevent multiple concurrent instances of StartSEB.exe
    let mutex_name = to_wide("Local\\CMCU_StartSEB_SingleInstance_Mutex");
    let instance_mutex = unsafe { CreateMutexW(None, true, PCWSTR(mutex_name.as_ptr())) };
    if let Ok(hm) = instance_mutex {
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe {
                let _ = CloseHandle(hm);
            }
            return;
        }
    }

    enable_essential_privileges();

    // Direct service repair & restore mode (`StartSEB.exe --restore-services`)
    if overrides.restore_services_only {
        let restored = restore_stopped_services();
        let title = to_wide("StartSEB — Khôi phục Dịch vụ");
        let msg = if restored.is_empty() {
            to_wide("Các dịch vụ nền (UltraViewService, RustDesk...) đều đang hoạt động bình thường.")
        } else {
            to_wide(&format!(
                "Đã sửa cấu hình tự khởi động và bật lại thành công dịch vụ:\n- {}",
                restored.join("\n- ")
            ))
        };
        unsafe {
            let _ = MessageBoxW(
                None,
                PCWSTR(msg.as_ptr()),
                PCWSTR(title.as_ptr()),
                MB_OK | MB_ICONINFORMATION,
            );
        }
        return;
    }

    let elevated = is_process_elevated();
    let shared_state = Arc::new(Mutex::new(AppSharedState::new(elevated)));

    // Start background Auto-Pilot verification, remediation, SEB install & launch worker
    spawn_autopilot_worker(Arc::clone(&shared_state), overrides);

    // Run modern DPI-aware Win32 Card UI until SEB enters the exam session cleanly (or user closes window)
    ui::app::run_gui(Arc::clone(&shared_state));

    // Post-GUI Lifecycle:
    // 1. Release the single-instance mutex so if needed, user can still re-open StartSEB later
    if let Ok(hm) = instance_mutex {
        unsafe {
            let _ = CloseHandle(hm);
        }
    }

    // 2. If SEB entered the exam session (or is currently active), wait silently with ZERO windows
    //    until the student finishes the exam and exits SEB, then automatically restart UltraViewService!
    //    If the user closed StartSEB before SEB opened, restore any stopped services immediately!
    let entered_exam = matches!(
        shared_state.lock().unwrap().phase,
        PipelineUiPhase::CompletedAndExiting
    );
    let seb_running = is_any_process_running(&[
        "safeexambrowser.exe",
        "safeexambrowser.client.exe",
    ]);

    if entered_exam || seb_running {
        wait_for_seb_exit_and_restore_services();
    } else {
        let _ = restore_stopped_services();
    }
}
