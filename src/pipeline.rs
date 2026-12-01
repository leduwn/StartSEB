use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime};

use crate::config::locator::{locate_assets, CliOverrides, ResolvedAssets};
use crate::config::seb_parser::{parse_seb_file, SebPolicy};
use crate::diagnostics::display::check_and_fix_display_topology;
use crate::diagnostics::hardware_vm::check_hardware_and_privacy;
use crate::diagnostics::input_method::check_and_prepare_input_methods;
use crate::diagnostics::network_time::check_network_mac_and_sync_clock;
use crate::launcher::user_token::{launch_seb_with_config, spawn_as_desktop_user};
use crate::launcher::watchdog::{monitor_seb_startup, WatchdogVerdict};
use crate::sanitizer::processes::{
    final_shell_and_prohibited_sweep, sanitize_system_for_exam, snapshot_classified_processes,
};
use crate::sanitizer::services::scan_conflicting_services;
use crate::sanitizer::whitelist::ProcessZone;
use crate::seb_manager::detector::inspect_seb_health;
use crate::seb_manager::installer::{silent_install_seb_bundle, InstallOutcome};
use crate::seb_manager::uninstaller::clean_deep_uninstall_seb;
use crate::win32_util::is_process_elevated;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepStatus {
    Pending,
    Running,
    Fixing,
    Done,
    Warning,
    Error,
}

#[derive(Debug, Clone)]
pub struct StepItem {
    pub title: String,
    pub detail: String,
    pub status: StepStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipelineUiPhase {
    RunningAuto,
    /// Brief 4-second grace countdown right before closing user applications so students see notice
    CountdownBeforeSanitize { seconds_left: u8 },
    PausedByUser,
    WaitingForUserFix { reason: String },
    RebootRequired,
    CompletedAndExiting,
    Failed { error: String },
}

#[derive(Debug, Clone)]
pub struct AppSharedState {
    pub headline: String,
    pub subheadline: String,
    pub progress_percent: u8,
    pub is_elevated: bool,
    pub steps: [StepItem; 5],
    pub logs: Vec<String>,
    pub phase: PipelineUiPhase,
    pub auto_start_unikey: bool,
    pub skip_countdown_requested: bool,
    pub pause_requested: bool,
    pub retry_requested: bool,
    pub force_continue_display: bool,
    pub sogou_installer_path: Option<PathBuf>,
    pub diagnostic_report_text: String,
}

impl AppSharedState {
    pub fn new(is_elevated: bool) -> Self {
        Self {
            headline: "Đang khởi tạo trình kiểm tra kỳ thi Safe Exam Browser...".to_string(),
            subheadline: "Hệ thống tự động kiểm tra phiên bản, xử lý dịch vụ chặn và mở bài thi."
                .to_string(),
            progress_percent: 4,
            is_elevated,
            steps: [
                StepItem {
                    title: "1. Kiểm tra tệp cấu hình CMCU_VER4.2.seb & Bộ cài gốc".to_string(),
                    detail: "Đang định vị tệp đề thi và bộ cài đặt chuẩn...".to_string(),
                    status: StepStatus::Pending,
                },
                StepItem {
                    title: "2. Kiểm tra phiên bản Safe Exam Browser (Chuẩn 3.10.1.864)".to_string(),
                    detail: "Chờ kiểm tra phiên bản, dịch vụ nền và thư viện...".to_string(),
                    status: StepStatus::Pending,
                },
                StepItem {
                    title: "3. Kiểm tra Màn hình, Mạng, Giờ hệ thống & Quyền Camera/Mic"
                        .to_string(),
                    detail: "Chờ kiểm tra cấu hình phần cứng và kết nối máy chủ thi...".to_string(),
                    status: StepStatus::Pending,
                },
                StepItem {
                    title: "4. Dừng Dịch vụ ngầm (UltraViewer, WSL...) & Đóng ứng dụng ngoài"
                        .to_string(),
                    detail: "Chờ làm sạch các tiến trình bị chặn trước khi mở SEB...".to_string(),
                    status: StepStatus::Pending,
                },
                StepItem {
                    title: "5. Khởi chạy Safe Exam Browser & Mở bài thi CMCU_VER4.2.seb"
                        .to_string(),
                    detail: "Chờ bàn giao vào giao diện làm bài thi...".to_string(),
                    status: StepStatus::Pending,
                },
            ],
            logs: Vec::with_capacity(64),
            phase: PipelineUiPhase::RunningAuto,
            auto_start_unikey: true,
            skip_countdown_requested: false,
            pause_requested: false,
            retry_requested: false,
            force_continue_display: false,
            sogou_installer_path: None,
            diagnostic_report_text: String::new(),
        }
    }

    pub fn push_log(&mut self, msg: &str) {
        let now_secs = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        // Local time +07:00 (Vietnam ICT)
        let ict = now_secs + 7 * 3600;
        let h = (ict % 86400) / 3600;
        let m = (ict % 3600) / 60;
        let s = ict % 60;
        let line = format!("[{:02}:{:02}:{:02}] {}", h, m, s, msg);
        self.logs.push(line);
        if self.logs.len() > 150 {
            self.logs.remove(0);
        }
    }
}

/// Spawns the background Auto-Pilot remediation & launch state machine thread.
pub fn spawn_autopilot_worker(state: Arc<Mutex<AppSharedState>>, overrides: CliOverrides) {
    thread::spawn(move || {
        let mut self_heal_reinstall_done = false;
        loop {
            let outcome = run_pipeline_once(&state, &overrides, &mut self_heal_reinstall_done);
            match outcome {
                WorkerLoopAction::HandoverToPostExamRestoreWatcher => {
                    // Do NOT call std::process::exit(0) here!
                    // Breaking lets `ui::app::run_gui` destroy the GUI window cleanly so `main()`
                    // can wait silently with 0 windows until SEB closes, then restart `UltraViewService`!
                    break;
                }
                WorkerLoopAction::RestartPipelineImmediately => {
                    continue;
                }
                WorkerLoopAction::WaitForUserRetry => {
                    // Wait until user clicks "Kiểm tra lại & Tiếp tục" (or auto-detects display unplug!)
                    loop {
                        thread::sleep(Duration::from_millis(350));
                        let mut st = state.lock().unwrap();
                        if st.retry_requested {
                            st.retry_requested = false;
                            st.pause_requested = false;
                            st.phase = PipelineUiPhase::RunningAuto;
                            break;
                        }
                    }
                }
            }
        }
    });
}

enum WorkerLoopAction {
    HandoverToPostExamRestoreWatcher,
    RestartPipelineImmediately,
    WaitForUserRetry,
}

fn run_pipeline_once(
    state: &Arc<Mutex<AppSharedState>>,
    overrides: &CliOverrides,
    self_heal_reinstall_done: &mut bool,
) -> WorkerLoopAction {
    // =========================================================================
    // STEP 1: Locate & Parse `CMCU_VER4.2.seb` + `SEB_3.10.1.864_SetupBundle.exe`
    // =========================================================================
    {
        let mut st = state.lock().unwrap();
        st.headline = "Bước 1/5: Đang kiểm tra tệp đề thi và bộ cài đặt...".to_string();
        st.progress_percent = 10;
        st.steps[0].status = StepStatus::Running;
        st.push_log("Bắt đầu quét tệp cấu hình .seb và bộ cài SEB_3.10.1.864_SetupBundle.exe.");
    }

    let assets: ResolvedAssets = locate_assets(overrides);
    {
        let mut st = state.lock().unwrap();
        st.sogou_installer_path = assets.sogou_installer_path.clone();
    }

    if assets.is_running_inside_temp_archive
        && (assets.seb_config_path.is_none() || assets.installer_path.is_none())
    {
        return fail_step(
            state,
            0,
            "Bạn đang mở trực tiếp từ bên trong tệp nén .ZIP/.RAR chưa giải nén! Vui lòng nhấn chuột phải vào tệp .ZIP -> chọn 'Extract All' (Giải nén tất cả) ra thư mục riêng rồi chạy lại StartSEB.exe.",
        );
    }

    let Some(seb_config_path) = assets.seb_config_path.clone() else {
        return fail_step(
            state,
            0,
            "Không tìm thấy tệp cấu hình CMCU_VER4.2.seb! Vui lòng đặt StartSEB.exe cùng thư mục với SEB_VER4.2\\CMCU_VER4.2.seb.",
        );
    };

    let policy: SebPolicy = match parse_seb_file(&seb_config_path) {
        Ok(p) => p,
        Err(e) => {
            return fail_step(state, 0, &e.to_string());
        }
    };

    {
        let mut st = state.lock().unwrap();
        st.steps[0].status = StepStatus::Done;
        st.steps[0].detail = format!(
            "Hợp lệ: {} ({} tiến trình cấm, cổng thi {})",
            seb_config_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("CMCU_VER4.2.seb"),
            policy.prohibited_processes.len(),
            policy.start_url
        );
        st.push_log(&format!(
            "Đã nạp cấu hình: {} (SHA256: {}..., {} quy tắc tiến trình cấm).",
            seb_config_path.display(),
            &policy.sha256_hex[..12],
            policy.prohibited_processes.len()
        ));
    }

    // =========================================================================
    // STEP 2: Check SEB Version First -> Clean Deep-Uninstall Old & Install 3.10.1.864
    // =========================================================================
    {
        let mut st = state.lock().unwrap();
        st.headline = "Bước 2/5: Đang kiểm tra phiên bản Safe Exam Browser trên máy...".to_string();
        st.progress_percent = 25;
        st.steps[1].status = StepStatus::Running;
    }

    let require_service = !policy.seb_service_ignore;
    let mut seb_health = inspect_seb_health(
        assets.installer_path.as_deref(),
        require_service,
        true,
    );

    if !seb_health.is_healthy_and_exact_match {
        let Some(installer_path) = assets.installer_path.clone() else {
            let reasons = seb_health.mismatch_reasons.join(" | ");
            return fail_step(
                state,
                1,
                &format!(
                    "SEB trên máy chưa đạt chuẩn ({}) nhưng không tìm thấy bộ cài SEB_3.10.1.864_SetupBundle.exe để tự cài lại!",
                    reasons
                ),
            );
        };

        if !is_process_elevated() {
            return fail_step(
                state,
                1,
                "Cần quyền Quản trị viên (Administrator) để gỡ bản SEB cũ và cài đặt tự động bản 3.10.1.864. Vui lòng đóng và mở lại StartSEB với quyền Admin.",
            );
        }

        {
            let mut st = state.lock().unwrap();
            st.headline = format!(
                "Phát hiện SEB chưa khớp bản {} — Đang gỡ sạch bản cũ & cài mới tự động...",
                seb_health.target_version
            );
            st.steps[1].status = StepStatus::Fixing;
            st.steps[1].detail = format!(
                "Lý do cài lại: {}",
                seb_health
                    .mismatch_reasons
                    .first()
                    .cloned()
                    .unwrap_or_default()
            );
            for r in &seb_health.mismatch_reasons {
                st.push_log(&format!("Kiểm tra SEB: {}", r));
            }
        }

        // 2A. Clean Deep-Uninstall Old Version + Residual Folders
        if let Err(e) = clean_deep_uninstall_seb(|msg| {
            let mut st = state.lock().unwrap();
            st.steps[1].detail = msg.to_string();
            st.push_log(msg);
        }) {
            return fail_step(state, 1, &format!("Lỗi khi gỡ bản SEB cũ: {}", e));
        }

        {
            let mut st = state.lock().unwrap();
            st.progress_percent = 42;
        }

        // 2B. Silent Auto-Install SEB_3.10.1.864_SetupBundle.exe
        match silent_install_seb_bundle(&installer_path, require_service, |msg| {
            let mut st = state.lock().unwrap();
            st.steps[1].detail = msg.to_string();
            st.push_log(msg);
        }) {
            Ok(InstallOutcome::ReadyNow(fresh_report)) => {
                seb_health = fresh_report;
                *self_heal_reinstall_done = true;
            }
            Ok(InstallOutcome::RebootRequired {
                exit_code,
                run_once_registered,
            }) => {
                let mut st = state.lock().unwrap();
                st.steps[1].status = StepStatus::Warning;
                st.steps[1].detail = format!(
                    "Đã cài xong SEB 3.10.1.864 (mã {}), Windows yêu cầu Khởi động lại máy để kích hoạt .NET/Service.",
                    exit_code
                );
                st.headline =
                    "Cần khởi động lại Windows một lần để hoàn tất thư viện hệ thống".to_string();
                if run_once_registered {
                    st.subheadline =
                        "Đã đăng ký tự động mở lại StartSEB ngay khi máy bật lên!".to_string();
                }
                st.phase = PipelineUiPhase::RebootRequired;
                return WorkerLoopAction::WaitForUserRetry;
            }
            Err(err_msg) => {
                return fail_step(state, 1, &err_msg);
            }
        }
    }

    let Some(seb_exe_path) = seb_health.exe_path.clone() else {
        return fail_step(
            state,
            1,
            "Không xác định được đường dẫn SafeExamBrowser.exe sau khi kiểm tra.",
        );
    };

    {
        let mut st = state.lock().unwrap();
        st.progress_percent = 55;
        st.steps[1].status = StepStatus::Done;
        st.steps[1].detail = format!(
            "Đạt chuẩn: Safe Exam Browser {} (Service nền & WebView2/.NET sẵn sàng)",
            seb_health.target_version
        );
        st.push_log(&format!(
            "SEB phiên bản {} tại '{}' hoạt động hoàn hảo.",
            seb_health.target_version,
            seb_exe_path.display()
        ));
    }

    // =========================================================================
    // STEP 3: Environment Auto-Doctor (Hardware/VM, Display, Network/MAC/Clock, Input)
    // =========================================================================
    {
        let mut st = state.lock().unwrap();
        st.headline =
            "Bước 3/5: Đang kiểm tra cấu hình màn hình, kết nối mạng và đồng hồ...".to_string();
        st.progress_percent = 68;
        st.steps[2].status = StepStatus::Running;
    }

    let hw_res = check_hardware_and_privacy(policy.allow_virtual_machine, true);
    if !hw_res.compliant {
        return fail_step(state, 2, &hw_res.message);
    }

    let disp_res = check_and_fix_display_topology(&policy, true);
    let force_disp = state.lock().unwrap().force_continue_display;
    if !disp_res.compliant && !force_disp {
        {
            let mut st = state.lock().unwrap();
            st.steps[2].status = StepStatus::Warning;
            st.steps[2].detail = disp_res.message.clone();
            st.headline = "Vui lòng rút màn hình phụ / mở nắp Laptop để tiếp tục".to_string();
            st.phase = PipelineUiPhase::WaitingForUserFix {
                reason: disp_res.message.clone(),
            };
            st.push_log(&disp_res.message);
        }
        // Poll automatically every 1s so the instant the student unplugs HDMI, it proceeds hands-free!
        loop {
            thread::sleep(Duration::from_millis(900));
            let recheck = check_and_fix_display_topology(&policy, true);
            let mut st = state.lock().unwrap();
            if recheck.compliant || st.force_continue_display || st.retry_requested {
                st.retry_requested = false;
                st.phase = PipelineUiPhase::RunningAuto;
                st.push_log("Cấu hình màn hình đã hợp lệ, tiếp tục quy trình vào thi!");
                break;
            }
        }
    }

    let net_res = check_network_mac_and_sync_clock(&policy.start_url, true);
    if !net_res.has_valid_physical_mac_adapter {
        {
            let mut st = state.lock().unwrap();
            st.steps[2].status = StepStatus::Warning;
            st.steps[2].detail = net_res.message.clone();
            st.headline = "Chưa có kết nối Wi-Fi / LAN — Đang chờ kết nối mạng...".to_string();
            st.phase = PipelineUiPhase::WaitingForUserFix {
                reason: net_res.message.clone(),
            };
            st.push_log(&net_res.message);
        }
        loop {
            thread::sleep(Duration::from_millis(1200));
            let recheck = check_network_mac_and_sync_clock(&policy.start_url, true);
            let mut st = state.lock().unwrap();
            if recheck.has_valid_physical_mac_adapter || st.retry_requested {
                st.retry_requested = false;
                st.phase = PipelineUiPhase::RunningAuto;
                break;
            }
        }
    }

    let ime_res = check_and_prepare_input_methods(&policy, true);
    {
        let mut st = state.lock().unwrap();
        st.steps[2].status = StepStatus::Done;
        st.steps[2].detail = format!("{} | NumLock: BẬT", net_res.message);
        st.push_log(&hw_res.message);
        st.push_log(&disp_res.message);
        st.push_log(&net_res.message);
    }

    // =========================================================================
    // STEP 4: Brief 3-Second Save Reminder + 3-Layer Service & Process Sanitizer
    // =========================================================================
    for sec in (1..=3u8).rev() {
        {
            let mut st = state.lock().unwrap();
            if st.skip_countdown_requested {
                st.skip_countdown_requested = false;
                break;
            }
            if st.pause_requested {
                st.headline =
                    "Đã tạm dừng để bạn lưu tài liệu — Nhấn 'Tiếp tục Vào Thi' khi sẵn sàng"
                        .to_string();
                st.phase = PipelineUiPhase::PausedByUser;
                return WorkerLoopAction::WaitForUserRetry;
            }
            st.phase = PipelineUiPhase::CountdownBeforeSanitize { seconds_left: sec };
            st.headline = format!(
                "Chuẩn bị đóng các ứng dụng ngoài và vào phòng thi sau {} giây...",
                sec
            );
            st.steps[3].status = StepStatus::Running;
            st.steps[3].detail =
                "Sắp dừng dịch vụ ngầm (UltraViewer, WSL...) và đóng toàn bộ trình duyệt/ứng dụng ngoài."
                    .to_string();
        }
        thread::sleep(Duration::from_secs(1));
    }

    {
        let mut st = state.lock().unwrap();
        if st.pause_requested {
            st.phase = PipelineUiPhase::PausedByUser;
            return WorkerLoopAction::WaitForUserRetry;
        }
        st.phase = PipelineUiPhase::RunningAuto;
        st.headline =
            "Bước 4/5: Đang dừng dịch vụ bị chặn và dọn sạch các tiến trình ngoài...".to_string();
        st.progress_percent = 82;
        st.steps[3].status = StepStatus::Fixing;
    }

    let summary = sanitize_system_for_exam(&policy, |msg| {
        let mut st = state.lock().unwrap();
        st.steps[3].detail = msg.to_string();
        st.push_log(msg);
    });

    if !summary.stubborn_prohibited_remaining.is_empty() {
        let list_str = summary.stubborn_prohibited_remaining.join(", ");
        return fail_step(
            state,
            3,
            &format!(
                "Không thể đóng tiến trình bị bảo vệ cứng: {}. Vui lòng thoát hoặc gỡ ứng dụng này rồi nhấn Thử lại.",
                list_str
            ),
        );
    }

    // Auto-launch UniKey under Desktop User token if enabled, installed on PC, not already running, and not prohibited
    let want_unikey = state.lock().unwrap().auto_start_unikey;
    if want_unikey
        && ime_res.running_ime.is_none()
        && !policy.prohibited_lookup.contains("unikeynt.exe")
    {
        if let Some(ref uk_path) = ime_res.unikey_binary_on_disk {
            if spawn_as_desktop_user(uk_path, &[]).is_ok() {
                state
                    .lock()
                    .unwrap()
                    .push_log("Đã tự động bật sẵn bộ gõ Tiếng Việt (UniKey/EVKey) cho phiên thi.");
                thread::sleep(Duration::from_millis(350));
            }
        }
    }

    {
        let mut st = state.lock().unwrap();
        st.progress_percent = 92;
        st.steps[3].status = StepStatus::Done;
        st.steps[3].detail = format!(
            "Đã dừng {} dịch vụ ngầm, diệt {} tiến trình cấm & đóng {} ứng dụng ngoài.",
            summary.services_stopped,
            summary.prohibited_killed.len(),
            summary.third_party_closed.len()
        );
        st.push_log(&format!(
            "Hoàn tất làm sạch: {} service dừng, {} app cấm đóng ({}), {} app ngoài đóng.",
            summary.services_stopped,
            summary.prohibited_killed.len(),
            if summary.prohibited_killed.is_empty() {
                "không có".to_string()
            } else {
                summary.prohibited_killed.join(", ")
            },
            summary.third_party_closed.len()
        ));
    }

    // =========================================================================
    // STEP 5: Final Shell Sweep -> Direct Launch SEB with CMCU_VER4.2.seb -> Watchdog
    // =========================================================================
    {
        let mut st = state.lock().unwrap();
        st.headline =
            "Bước 5/5: Đang mở bài thi CMCU_VER4.2.seb bằng Safe Exam Browser...".to_string();
        st.progress_percent = 96;
        st.steps[4].status = StepStatus::Running;
        st.steps[4].detail = format!(
            "Đang gọi SafeExamBrowser.exe mở tệp {}...",
            seb_config_path.display()
        );
    }

    // Final millisecond sweep of cmd.exe / powershell.exe / wt.exe right before SEB starts!
    final_shell_and_prohibited_sweep(&policy);
    thread::sleep(Duration::from_millis(120));

    let launch_timestamp = SystemTime::now();
    let seb_pid = match launch_seb_with_config(&seb_exe_path, &seb_config_path) {
        Ok(pid) => pid,
        Err(e) => {
            return fail_step(state, 4, &e);
        }
    };

    {
        let mut st = state.lock().unwrap();
        st.push_log(&format!(
            "Đã khởi chạy SafeExamBrowser.exe (PID {}) với tệp cấu hình '{}'.",
            seb_pid,
            seb_config_path.display()
        ));
    }

    match monitor_seb_startup(launch_timestamp, |msg| {
        let mut st = state.lock().unwrap();
        st.steps[4].detail = msg.to_string();
        st.push_log(msg);
    }) {
        WatchdogVerdict::EnteredExamSuccessfully => {
            let mut st = state.lock().unwrap();
            st.progress_percent = 100;
            st.steps[4].status = StepStatus::Done;
            st.steps[4].detail =
                "Safe Exam Browser đã vào phòng thi ổn định! Tự động khôi phục UltraViewer sau khi thi xong."
                    .to_string();
            st.headline = "Đã mở bài thi thành công! Chúc bạn làm bài thi tốt!".to_string();
            st.phase = PipelineUiPhase::CompletedAndExiting;
            st.push_log("SEB đã vào phiên thi an toàn. Ẩn giao diện và chờ bật lại dịch vụ sau khi thoát SEB.");
            WorkerLoopAction::HandoverToPostExamRestoreWatcher
        }
        WatchdogVerdict::FailedEarly {
            reason,
            suggest_clean_reinstall,
        } => {
            // Self-healing loop: if SEB threw Session Start Error and we haven't clean-reinstalled yet, do it automatically!
            if suggest_clean_reinstall
                && !*self_heal_reinstall_done
                && assets.installer_path.is_some()
                && is_process_elevated()
            {
                *self_heal_reinstall_done = true;
                {
                    let mut st = state.lock().unwrap();
                    st.push_log(&format!(
                        "Tự phục hồi: {} -> Đang gỡ sạch hoàn toàn SEB và cài mới lại từ đầu!",
                        reason
                    ));
                    st.headline =
                        "Phát hiện lỗi phiên SEB cũ — Đang tự động gỡ sạch & cài mới lại..."
                            .to_string();
                }
                if let Some(ref inst) = assets.installer_path {
                    let _ = clean_deep_uninstall_seb(|m| {
                        state.lock().unwrap().push_log(m);
                    });
                    if silent_install_seb_bundle(inst, require_service, |m| {
                        state.lock().unwrap().push_log(m);
                    })
                    .is_ok()
                    {
                        return WorkerLoopAction::RestartPipelineImmediately;
                    }
                }
            }

            fail_step(state, 4, &reason)
        }
    }
}

fn fail_step(
    state: &Arc<Mutex<AppSharedState>>,
    step_idx: usize,
    err_msg: &str,
) -> WorkerLoopAction {
    let mut st = state.lock().unwrap();
    st.steps[step_idx].status = StepStatus::Error;
    st.steps[step_idx].detail = err_msg.to_string();
    st.headline = "Cần kiểm tra — Nhấn 'Thử lại' sau khi xử lý".to_string();
    st.subheadline = err_msg.to_string();
    st.push_log(&format!("LỖI: {}", err_msg));
    st.diagnostic_report_text = format!(
        "=== BÁO CÁO CHẨN ĐOÁN KỸ THUẬT STARTSEB (CMCU) ===\nQuyền Admin: {}\nLỗi hiện tại: {}\n\nNhật ký chi tiết:\n{}",
        st.is_elevated,
        err_msg,
        st.logs.join("\n")
    );
    st.phase = PipelineUiPhase::Failed {
        error: err_msg.to_string(),
    };
    WorkerLoopAction::WaitForUserRetry
}

/// Non-destructive CLI dry-run report (`StartSEB.exe --diagnose`) for verifying every module safely without killing apps.
pub fn run_cli_diagnose_report(overrides: &CliOverrides) -> String {
    let mut out = String::new();
    let elevated = is_process_elevated();
    out.push_str("=== STARTSEB DIAGNOSTIC DRY-RUN ===\n");
    out.push_str(&format!("Elevated (Admin): {}\n", elevated));

    let assets = locate_assets(overrides);
    out.push_str(&format!("Config Path    : {:?}\n", assets.seb_config_path));
    out.push_str(&format!("Installer Path : {:?}\n", assets.installer_path));
    out.push_str(&format!(
        "Sogou Path     : {:?}\n",
        assets.sogou_installer_path
    ));

    let Some(cfg_path) = assets.seb_config_path else {
        out.push_str("ERROR: Missing .seb config file!\n");
        return out;
    };

    match parse_seb_file(&cfg_path) {
        Ok(policy) => {
            out.push_str(&format!("Start URL      : {}\n", policy.start_url));
            out.push_str(&format!("Config SHA256  : {}\n", policy.sha256_hex));
            out.push_str(&format!(
                "Prohibited Cnt : {} rules ({} normalized lookup tokens)\n",
                policy.prohibited_processes.len(),
                policy.prohibited_lookup.len()
            ));

            let seb_health = inspect_seb_health(
                assets.installer_path.as_deref(),
                !policy.seb_service_ignore,
                false,
            );
            out.push_str(&format!("Target SEB Ver : {}\n", seb_health.target_version));
            out.push_str(&format!(
                "SEB Healthy    : {} (Reasons: {:?})\n",
                seb_health.is_healthy_and_exact_match, seb_health.mismatch_reasons
            ));
            out.push_str(&format!(
                "Prereqs        : .NET={} | VC++={} | WebView2={}\n",
                seb_health.dotnet_ok, seb_health.vc_redist_ok, seb_health.webview2_ok
            ));

            let hw = check_hardware_and_privacy(policy.allow_virtual_machine, false);
            out.push_str(&format!("Hardware Check : {}\n", hw.message));

            let disp = check_and_fix_display_topology(&policy, false);
            out.push_str(&format!("Display Check  : {}\n", disp.message));

            let net = check_network_mac_and_sync_clock(&policy.start_url, false);
            out.push_str(&format!("Network Check  : {}\n", net.message));

            let svc_conflicts = scan_conflicting_services(&policy);
            out.push_str(&format!(
                "Conflict Svcs  : {} active ({:?})\n",
                svc_conflicts.len(),
                svc_conflicts
                    .iter()
                    .map(|s| format!("{}[{}]", s.service_name, s.binary_exe))
                    .collect::<Vec<_>>()
            ));

            let procs = snapshot_classified_processes(&policy);
            let proh: Vec<String> = procs
                .iter()
                .filter(|p| p.zone == ProcessZone::SebProhibited)
                .map(|p| format!("{}({})", p.exe_name, p.pid))
                .collect();
            let user_apps: Vec<String> = procs
                .iter()
                .filter(|p| p.zone == ProcessZone::ThirdPartyUserApp)
                .map(|p| p.exe_name.clone())
                .collect();
            let protected_cnt = procs
                .iter()
                .filter(|p| p.zone == ProcessZone::ProtectedSystem)
                .count();

            out.push_str(&format!("Protected Sys  : {} processes kept safe\n", protected_cnt));
            out.push_str(&format!(
                "Would Kill Proh: {} processes -> {:?}\n",
                proh.len(),
                proh
            ));
            out.push_str(&format!(
                "Would Close App: {} user processes\n",
                user_apps.len()
            ));
        }
        Err(e) => {
            out.push_str(&format!("PARSE ERROR: {}\n", e));
        }
    }

    out
}
