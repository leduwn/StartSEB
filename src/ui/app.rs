use std::mem::{size_of, zeroed};
use std::process::Command;
use std::sync::{Arc, Mutex};

use windows::core::PCWSTR;
use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateFontIndirectW,
    CreatePen, CreateSolidBrush, DeleteDC, DeleteObject, DrawTextW, EndPaint, FillRect,
    InvalidateRect, RoundRect, SelectObject, SetBkMode, SetTextColor, UpdateWindow,
    CLEARTYPE_QUALITY, DEFAULT_CHARSET, DT_CENTER, DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX,
    DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, HBRUSH, HDC, HFONT, HGDIOBJ, HPEN, LOGFONTW,
    PAINTSTRUCT, PS_SOLID, SRCCOPY, TRANSPARENT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::{
    GetDpiForWindow, SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetMessageW,
    GetSystemMetrics, GetWindowLongPtrW, KillTimer, LoadCursorW, MessageBoxW, PostQuitMessage,
    RegisterClassExW, SetTimer, SetWindowLongPtrW, ShowWindow, TranslateMessage, GWLP_USERDATA,
    IDC_ARROW, MB_ICONINFORMATION, MB_OK, MSG, SM_CXSCREEN, SM_CYSCREEN, SW_SHOW, WINDOW_EX_STYLE,
    WM_CREATE, WM_DESTROY, WM_ERASEBKGND, WM_LBUTTONDOWN, WM_MOUSEMOVE, WM_PAINT, WM_TIMER,
    WNDCLASSEXW, WS_CAPTION, WS_CLIPCHILDREN, WS_MINIMIZEBOX, WS_OVERLAPPED, WS_SYSMENU,
};

use crate::pipeline::{AppSharedState, PipelineUiPhase, StepStatus};
use crate::sanitizer::services::restore_stopped_services;
use crate::win32_util::{copy_text_to_clipboard, to_wide};

const TIMER_REFRESH_ID: usize = 1001;

const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    COLORREF((r as u32) | ((g as u32) << 8) | ((b as u32) << 16))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ButtonAction {
    StartNow,
    PauseToSave,
    RetryContinue,
    CopyDiagnostics,
    ForceContinueDisplay,
    RebootNow,
    ToggleUnikey,
    InstallSogou,
    RestoreServices,
}

struct HitBox {
    rect: RECT,
    action: ButtonAction,
}

struct WindowContext {
    shared: Arc<Mutex<AppSharedState>>,
    hit_boxes: Vec<HitBox>,
    mouse_pos: POINT,
    anim_tick: u32,
    completed_ticks: u32,
}

/// Runs the native, zero-dependency, DPI-aware Double-Buffered Win32 Card GUI.
pub fn run_gui(shared: Arc<Mutex<AppSharedState>>) {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

        let hinstance = GetModuleHandleW(PCWSTR::null()).unwrap_or_default();
        let class_name = to_wide("CMCU_StartSEB_MainWnd");

        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinstance.into(),
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            lpszClassName: PCWSTR(class_name.as_ptr()),
            ..zeroed()
        };
        let _ = RegisterClassExW(&wc);

        let screen_w = GetSystemMetrics(SM_CXSCREEN);
        let screen_h = GetSystemMetrics(SM_CYSCREEN);
        let win_w = 860.min((screen_w - 40).max(680));
        let win_h = 660.min((screen_h - 60).max(560));
        let pos_x = ((screen_w - win_w) / 2).max(0);
        let pos_y = ((screen_h - win_h) / 2).max(0);

        let title = to_wide("StartSEB — Hệ thống Chuẩn bị & Khởi chạy Kỳ thi Safe Exam Browser (CMCU)");
        let ctx = Box::new(WindowContext {
            shared,
            hit_boxes: Vec::with_capacity(10),
            mouse_pos: POINT { x: -1, y: -1 },
            anim_tick: 0,
            completed_ticks: 0,
        });
        let ctx_ptr = Box::into_raw(ctx);

        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
        let Ok(hwnd) = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            PCWSTR(class_name.as_ptr()),
            PCWSTR(title.as_ptr()),
            style,
            pos_x,
            pos_y,
            win_w,
            win_h,
            None,
            None,
            hinstance,
            Some(ctx_ptr as *const _),
        ) else {
            let _ = Box::from_raw(ctx_ptr);
            return;
        };

        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = UpdateWindow(hwnd);
        let _ = SetTimer(hwnd, TIMER_REFRESH_ID, 100, None);

        let mut msg: MSG = zeroed();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CREATE => {
            let createstruct =
                lparam.0 as *const windows::Win32::UI::WindowsAndMessaging::CREATESTRUCTW;
            if !createstruct.is_null() {
                let ctx_ptr = (*createstruct).lpCreateParams as isize;
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, ctx_ptr);
            }
            LRESULT(0)
        }
        WM_ERASEBKGND => {
            // Prevent flicker (we double-buffer 100% of client area in WM_PAINT)
            LRESULT(1)
        }
        WM_TIMER => {
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut WindowContext;
            if !ptr.is_null() {
                let ctx = &mut *ptr;
                ctx.anim_tick = ctx.anim_tick.wrapping_add(1);
                let is_completed = matches!(
                    ctx.shared.lock().unwrap().phase,
                    PipelineUiPhase::CompletedAndExiting
                );
                if is_completed {
                    ctx.completed_ticks += 1;
                    // After ~0.6s showing completion, destroy the GUI window cleanly so `main()`
                    // can wait silently in background (0 windows) to restore UltraViewService after SEB closes!
                    if ctx.completed_ticks >= 6 {
                        let _ = DestroyWindow(hwnd);
                        return LRESULT(0);
                    }
                }
            }
            let _ = InvalidateRect(hwnd, None, false);
            LRESULT(0)
        }
        WM_MOUSEMOVE => {
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut WindowContext;
            if !ptr.is_null() {
                let x = (lparam.0 & 0xFFFF) as i16 as i32;
                let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                (*ptr).mouse_pos = POINT { x, y };
                let _ = InvalidateRect(hwnd, None, false);
            }
            LRESULT(0)
        }
        WM_LBUTTONDOWN => {
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut WindowContext;
            if !ptr.is_null() {
                let ctx = &mut *ptr;
                let x = (lparam.0 & 0xFFFF) as i16 as i32;
                let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                let clicked = ctx
                    .hit_boxes
                    .iter()
                    .find(|hb| {
                        x >= hb.rect.left
                            && x <= hb.rect.right
                            && y >= hb.rect.top
                            && y <= hb.rect.bottom
                    })
                    .map(|hb| hb.action);

                if let Some(act) = clicked {
                    handle_button_click(hwnd, &ctx.shared, act);
                    let _ = InvalidateRect(hwnd, None, false);
                }
            }
            LRESULT(0)
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut WindowContext;
            if !ptr.is_null() {
                paint_double_buffered(hwnd, hdc, &mut *ptr);
            }
            let _ = EndPaint(hwnd, &ps);
            LRESULT(0)
        }
        WM_DESTROY => {
            let _ = KillTimer(hwnd, TIMER_REFRESH_ID);
            let ptr = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) as *mut WindowContext;
            if !ptr.is_null() {
                let _ = Box::from_raw(ptr);
            }
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn handle_button_click(hwnd: HWND, shared: &Arc<Mutex<AppSharedState>>, action: ButtonAction) {
    match action {
        ButtonAction::StartNow => {
            let mut st = shared.lock().unwrap();
            st.skip_countdown_requested = true;
            st.pause_requested = false;
        }
        ButtonAction::PauseToSave => {
            let mut st = shared.lock().unwrap();
            st.pause_requested = true;
        }
        ButtonAction::RetryContinue => {
            let mut st = shared.lock().unwrap();
            st.retry_requested = true;
            st.pause_requested = false;
        }
        ButtonAction::ForceContinueDisplay => {
            let mut st = shared.lock().unwrap();
            st.force_continue_display = true;
            st.retry_requested = true;
        }
        ButtonAction::ToggleUnikey => {
            let mut st = shared.lock().unwrap();
            st.auto_start_unikey = !st.auto_start_unikey;
        }
        ButtonAction::InstallSogou => {
            let sogou_opt = shared.lock().unwrap().sogou_installer_path.clone();
            if let Some(p) = sogou_opt {
                let _ = Command::new(&p).spawn();
                shared
                    .lock()
                    .unwrap()
                    .push_log("Đã mở trình cài đặt bộ gõ Sogou Pinyin.");
            }
        }
        ButtonAction::CopyDiagnostics => {
            let report = {
                let st = shared.lock().unwrap();
                if st.diagnostic_report_text.is_empty() {
                    st.logs.join("\n")
                } else {
                    st.diagnostic_report_text.clone()
                }
            };
            if copy_text_to_clipboard(hwnd, &report) {
                let title = to_wide("Đã sao chép");
                let body = to_wide(
                    "Đã sao chép toàn bộ nhật ký chẩn đoán kỹ thuật vào Clipboard.\nBạn có thể nhấn Ctrl + V để gửi cho bộ phận hỗ trợ kỹ thuật.",
                );
                unsafe {
                    let _ = MessageBoxW(
                        hwnd,
                        PCWSTR(body.as_ptr()),
                        PCWSTR(title.as_ptr()),
                        MB_OK | MB_ICONINFORMATION,
                    );
                }
            }
        }
        ButtonAction::RebootNow => {
            let _ = Command::new("shutdown.exe")
                .args([
                    "/r",
                    "/t",
                    "3",
                    "/c",
                    "Khởi động lại máy để hoàn tất cài đặt Safe Exam Browser (CMCU)...",
                ])
                .spawn();
        }
        ButtonAction::RestoreServices => {
            let restored = restore_stopped_services();
            let detail = if restored.is_empty() {
                "Đã kiểm tra các dịch vụ nền (UltraViewService / RustDesk...): tất cả đã ở trạng thái sẵn sàng."
                    .to_string()
            } else {
                format!(
                    "Đã sửa cấu hình Auto-Start và khởi động lại thành công dịch vụ: {}!",
                    restored.join(", ")
                )
            };
            shared.lock().unwrap().push_log(&detail);
            let title = to_wide("Khôi phục Dịch vụ (UltraViewer)");
            let body = to_wide(&detail);
            unsafe {
                let _ = MessageBoxW(
                    hwnd,
                    PCWSTR(body.as_ptr()),
                    PCWSTR(title.as_ptr()),
                    MB_OK | MB_ICONINFORMATION,
                );
            }
        }
    }
}

unsafe fn paint_double_buffered(hwnd: HWND, screen_dc: HDC, ctx: &mut WindowContext) {
    let mut client: RECT = zeroed();
    let _ = GetClientRect(hwnd, &mut client);
    let width = (client.right - client.left).max(1);
    let height = (client.bottom - client.top).max(1);

    let mem_dc = CreateCompatibleDC(screen_dc);
    let mem_bmp = CreateCompatibleBitmap(screen_dc, width, height);
    let old_bmp = SelectObject(mem_dc, HGDIOBJ(mem_bmp.0));

    let dpi = GetDpiForWindow(hwnd).max(96) as f32;
    let scale = dpi / 96.0;
    let sc = |px: i32| -> i32 { ((px as f32) * scale).round() as i32 };

    let snap = ctx.shared.lock().unwrap().clone();
    ctx.hit_boxes.clear();

    // Background Slate `#F1F5F9`
    fill_solid_rect(mem_dc, &client, rgb(241, 245, 249));
    SetBkMode(mem_dc, TRANSPARENT);

    // Fonts (Segoe UI ClearType)
    let font_header = make_segoe_font(sc(18), 700);
    let font_sub = make_segoe_font(sc(12), 400);
    let font_headline = make_segoe_font(sc(15), 700);
    let font_step_title = make_segoe_font(sc(13), 600);
    let font_step_desc = make_segoe_font(sc(12), 400);
    let font_badge = make_segoe_font(sc(11), 700);
    let font_log = make_consolas_font(sc(11));

    // 1. Top Navy Banner (`#0F294A`)
    let banner_h = sc(72);
    let banner_rc = RECT {
        left: 0,
        top: 0,
        right: width,
        bottom: banner_h,
    };
    fill_solid_rect(mem_dc, &banner_rc, rgb(15, 41, 74));
    let accent_rc = RECT {
        left: 0,
        top: banner_h - sc(3),
        right: width,
        bottom: banner_h,
    };
    fill_solid_rect(mem_dc, &accent_rc, rgb(37, 99, 235));

    draw_text(
        mem_dc,
        font_header,
        rgb(255, 255, 255),
        RECT {
            left: sc(22),
            top: sc(13),
            right: width - sc(180),
            bottom: sc(40),
        },
        "TRƯỜNG ĐẠI HỌC CMC — KHỞI CHẠY KỲ THI SEB",
        DT_LEFT | DT_SINGLELINE | DT_VCENTER,
    );
    draw_text(
        mem_dc,
        font_sub,
        rgb(191, 219, 254),
        RECT {
            left: sc(22),
            top: sc(40),
            right: width - sc(180),
            bottom: sc(64),
        },
        "Tự động chuẩn hóa SEB 3.10.1.864 • Dừng tiến trình chặn • Mở CMCU_VER4.2.seb",
        DT_LEFT | DT_SINGLELINE | DT_VCENTER,
    );

    // Elevation Badge on top-right
    let pill_rc = RECT {
        left: width - sc(168),
        top: sc(22),
        right: width - sc(20),
        bottom: sc(48),
    };
    let (pill_bg, pill_fg, pill_txt) = if snap.is_elevated {
        (rgb(22, 101, 52), rgb(220, 252, 231), "QUYỀN ADMIN: BẬT ✓")
    } else {
        (rgb(146, 64, 14), rgb(254, 243, 199), "CHẾ ĐỘ THƯỜNG")
    };
    draw_rounded_box(mem_dc, pill_rc, sc(12), pill_bg, pill_bg);
    draw_text(
        mem_dc,
        font_badge,
        pill_fg,
        pill_rc,
        pill_txt,
        DT_CENTER | DT_SINGLELINE | DT_VCENTER,
    );

    let pad_x = sc(20);
    let mut cur_y = banner_h + sc(14);

    // 2. Headline + Progress Card
    let status_card_h = sc(68);
    let status_card_rc = RECT {
        left: pad_x,
        top: cur_y,
        right: width - pad_x,
        bottom: cur_y + status_card_h,
    };
    draw_rounded_box(
        mem_dc,
        status_card_rc,
        sc(10),
        rgb(255, 255, 255),
        rgb(203, 213, 225),
    );

    let headline_color = match snap.phase {
        PipelineUiPhase::Failed { .. } => rgb(185, 28, 28),
        PipelineUiPhase::WaitingForUserFix { .. } | PipelineUiPhase::RebootRequired => {
            rgb(180, 83, 9)
        }
        PipelineUiPhase::CompletedAndExiting => rgb(21, 128, 61),
        _ => rgb(15, 23, 42),
    };
    draw_text(
        mem_dc,
        font_headline,
        headline_color,
        RECT {
            left: status_card_rc.left + sc(16),
            top: status_card_rc.top + sc(10),
            right: status_card_rc.right - sc(64),
            bottom: status_card_rc.top + sc(36),
        },
        &snap.headline,
        DT_LEFT | DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
    );
    draw_text(
        mem_dc,
        font_badge,
        rgb(37, 99, 235),
        RECT {
            left: status_card_rc.right - sc(60),
            top: status_card_rc.top + sc(10),
            right: status_card_rc.right - sc(16),
            bottom: status_card_rc.top + sc(36),
        },
        &format!("{}%", snap.progress_percent),
        DT_RIGHT_ALIGN() | DT_SINGLELINE | DT_VCENTER,
    );

    // Progress Track & Bar
    let track_rc = RECT {
        left: status_card_rc.left + sc(16),
        top: status_card_rc.top + sc(43),
        right: status_card_rc.right - sc(16),
        bottom: status_card_rc.top + sc(54),
    };
    draw_rounded_box(
        mem_dc,
        track_rc,
        sc(6),
        rgb(226, 232, 240),
        rgb(226, 232, 240),
    );
    let track_w = (track_rc.right - track_rc.left).max(1);
    let fill_w = ((track_w as u32 * snap.progress_percent.min(100) as u32) / 100) as i32;
    if fill_w > sc(6) {
        let bar_color = match snap.phase {
            PipelineUiPhase::Failed { .. } => rgb(220, 38, 38),
            PipelineUiPhase::CompletedAndExiting => rgb(22, 163, 74),
            _ => rgb(37, 99, 235),
        };
        draw_rounded_box(
            mem_dc,
            RECT {
                left: track_rc.left,
                top: track_rc.top,
                right: track_rc.left + fill_w,
                bottom: track_rc.bottom,
            },
            sc(6),
            bar_color,
            bar_color,
        );
    }

    cur_y += status_card_h + sc(10);

    // 3. Five Pipeline Step Cards
    let step_h = sc(54);
    let step_gap = sc(7);
    for step in &snap.steps {
        let rc = RECT {
            left: pad_x,
            top: cur_y,
            right: width - pad_x,
            bottom: cur_y + step_h,
        };
        let (border_c, strip_c, badge_bg, badge_fg, badge_txt) = match step.status {
            StepStatus::Pending => (
                rgb(226, 232, 240),
                rgb(148, 163, 184),
                rgb(241, 245, 249),
                rgb(100, 116, 139),
                "ĐANG CHỜ",
            ),
            StepStatus::Running => (
                rgb(147, 197, 253),
                rgb(37, 99, 235),
                rgb(219, 234, 254),
                rgb(29, 78, 216),
                "ĐANG KIỂM TRA...",
            ),
            StepStatus::Fixing => (
                rgb(253, 186, 116),
                rgb(234, 88, 12),
                rgb(255, 237, 213),
                rgb(194, 65, 12),
                "ĐANG TỰ XỬ LÝ",
            ),
            StepStatus::Done => (
                rgb(187, 247, 208),
                rgb(22, 163, 74),
                rgb(220, 252, 231),
                rgb(21, 128, 61),
                "HOÀN TẤT ✓",
            ),
            StepStatus::Warning => (
                rgb(253, 224, 71),
                rgb(202, 138, 4),
                rgb(254, 249, 195),
                rgb(161, 98, 7),
                "CẦN LƯU Ý !",
            ),
            StepStatus::Error => (
                rgb(252, 165, 165),
                rgb(220, 38, 38),
                rgb(254, 226, 226),
                rgb(185, 28, 28),
                "GẶP LỖI ✕",
            ),
        };

        draw_rounded_box(mem_dc, rc, sc(8), rgb(255, 255, 255), border_c);
        fill_solid_rect(
            mem_dc,
            &RECT {
                left: rc.left + sc(1),
                top: rc.top + sc(6),
                right: rc.left + sc(6),
                bottom: rc.bottom - sc(6),
            },
            strip_c,
        );

        let b_rc = RECT {
            left: rc.right - sc(132),
            top: rc.top + sc(14),
            right: rc.right - sc(12),
            bottom: rc.bottom - sc(14),
        };
        draw_rounded_box(mem_dc, b_rc, sc(10), badge_bg, badge_bg);
        draw_text(
            mem_dc,
            font_badge,
            badge_fg,
            b_rc,
            badge_txt,
            DT_CENTER | DT_SINGLELINE | DT_VCENTER,
        );

        draw_text(
            mem_dc,
            font_step_title,
            rgb(15, 23, 42),
            RECT {
                left: rc.left + sc(16),
                top: rc.top + sc(6),
                right: b_rc.left - sc(10),
                bottom: rc.top + sc(27),
            },
            &step.title,
            DT_LEFT | DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
        );

        draw_text(
            mem_dc,
            font_step_desc,
            rgb(71, 85, 105),
            RECT {
                left: rc.left + sc(16),
                top: rc.top + sc(28),
                right: b_rc.left - sc(10),
                bottom: rc.bottom - sc(5),
            },
            &step.detail,
            DT_LEFT | DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
        );

        cur_y += step_h + step_gap;
    }

    // 4. Live Console Log Panel
    let bottom_bar_h = sc(52);
    let log_bottom = (height - bottom_bar_h - sc(8)).max(cur_y + sc(60));
    let log_rc = RECT {
        left: pad_x,
        top: cur_y + sc(3),
        right: width - pad_x,
        bottom: log_bottom,
    };
    draw_rounded_box(mem_dc, log_rc, sc(8), rgb(15, 23, 42), rgb(51, 65, 85));

    let line_h = sc(16).max(14);
    let max_lines = (((log_rc.bottom - log_rc.top) - sc(14)) / line_h).max(2) as usize;
    let start_idx = snap.logs.len().saturating_sub(max_lines);
    let visible_logs = snap.logs[start_idx..].join("\n");

    draw_text(
        mem_dc,
        font_log,
        rgb(226, 232, 240),
        RECT {
            left: log_rc.left + sc(12),
            top: log_rc.top + sc(8),
            right: log_rc.right - sc(12),
            bottom: log_rc.bottom - sc(6),
        },
        &visible_logs,
        DT_LEFT | DT_WORDBREAK,
    );

    // 5. Bottom Interactive Controls Bar
    let btn_y_top = height - bottom_bar_h + sc(6);
    let btn_y_bot = height - sc(10);

    // Left: UniKey Auto-Start Toggle
    let uk_label = if snap.auto_start_unikey {
        "[✓] Giữ & Bật sẵn UniKey"
    } else {
        "[  ] Giữ & Bật sẵn UniKey"
    };
    let uk_rc = RECT {
        left: pad_x,
        top: btn_y_top,
        right: pad_x + sc(185),
        bottom: btn_y_bot,
    };
    draw_button(
        mem_dc,
        font_step_desc,
        uk_rc,
        sc(7),
        uk_label,
        false,
        ctx.mouse_pos,
    );
    ctx.hit_boxes.push(HitBox {
        rect: uk_rc,
        action: ButtonAction::ToggleUnikey,
    });

    let mut left_btn_end = uk_rc.right;
    if snap.sogou_installer_path.is_some() {
        let sg_rc = RECT {
            left: left_btn_end + sc(8),
            top: btn_y_top,
            right: left_btn_end + sc(136),
            bottom: btn_y_bot,
        };
        draw_button(
            mem_dc,
            font_step_desc,
            sg_rc,
            sc(7),
            "Cài Sogou Pinyin",
            false,
            ctx.mouse_pos,
        );
        ctx.hit_boxes.push(HitBox {
            rect: sg_rc,
            action: ButtonAction::InstallSogou,
        });
        left_btn_end = sg_rc.right;
    }

    let restore_rc = RECT {
        left: left_btn_end + sc(8),
        top: btn_y_top,
        right: left_btn_end + sc(162),
        bottom: btn_y_bot,
    };
    draw_button(
        mem_dc,
        font_step_desc,
        restore_rc,
        sc(7),
        "Bật lại UltraViewer",
        false,
        ctx.mouse_pos,
    );
    ctx.hit_boxes.push(HitBox {
        rect: restore_rc,
        action: ButtonAction::RestoreServices,
    });

    // Right: Context-Aware Action Buttons
    let mut right_cursor = width - pad_x;
    match &snap.phase {
        PipelineUiPhase::CountdownBeforeSanitize { .. } => {
            let start_rc = RECT {
                left: right_cursor - sc(150),
                top: btn_y_top,
                right: right_cursor,
                bottom: btn_y_bot,
            };
            draw_button(
                mem_dc,
                font_step_title,
                start_rc,
                sc(7),
                "Vào thi ngay →",
                true,
                ctx.mouse_pos,
            );
            ctx.hit_boxes.push(HitBox {
                rect: start_rc,
                action: ButtonAction::StartNow,
            });
            right_cursor = start_rc.left - sc(10);

            let pause_rc = RECT {
                left: right_cursor - sc(170),
                top: btn_y_top,
                right: right_cursor,
                bottom: btn_y_bot,
            };
            draw_button(
                mem_dc,
                font_step_desc,
                pause_rc,
                sc(7),
                "Tạm dừng để lưu bài",
                false,
                ctx.mouse_pos,
            );
            ctx.hit_boxes.push(HitBox {
                rect: pause_rc,
                action: ButtonAction::PauseToSave,
            });
        }
        PipelineUiPhase::PausedByUser => {
            let cont_rc = RECT {
                left: right_cursor - sc(185),
                top: btn_y_top,
                right: right_cursor,
                bottom: btn_y_bot,
            };
            draw_button(
                mem_dc,
                font_step_title,
                cont_rc,
                sc(7),
                "Tiếp tục Vào Thi →",
                true,
                ctx.mouse_pos,
            );
            ctx.hit_boxes.push(HitBox {
                rect: cont_rc,
                action: ButtonAction::RetryContinue,
            });
        }
        PipelineUiPhase::RebootRequired => {
            let rb_rc = RECT {
                left: right_cursor - sc(230),
                top: btn_y_top,
                right: right_cursor,
                bottom: btn_y_bot,
            };
            draw_button(
                mem_dc,
                font_step_title,
                rb_rc,
                sc(7),
                "Khởi động lại máy ngay",
                true,
                ctx.mouse_pos,
            );
            ctx.hit_boxes.push(HitBox {
                rect: rb_rc,
                action: ButtonAction::RebootNow,
            });
        }
        PipelineUiPhase::WaitingForUserFix { .. } => {
            let retry_rc = RECT {
                left: right_cursor - sc(155),
                top: btn_y_top,
                right: right_cursor,
                bottom: btn_y_bot,
            };
            draw_button(
                mem_dc,
                font_step_title,
                retry_rc,
                sc(7),
                "Kiểm tra lại",
                true,
                ctx.mouse_pos,
            );
            ctx.hit_boxes.push(HitBox {
                rect: retry_rc,
                action: ButtonAction::RetryContinue,
            });
            right_cursor = retry_rc.left - sc(8);

            let force_rc = RECT {
                left: right_cursor - sc(155),
                top: btn_y_top,
                right: right_cursor,
                bottom: btn_y_bot,
            };
            draw_button(
                mem_dc,
                font_step_desc,
                force_rc,
                sc(7),
                "Vẫn thử mở SEB",
                false,
                ctx.mouse_pos,
            );
            ctx.hit_boxes.push(HitBox {
                rect: force_rc,
                action: ButtonAction::ForceContinueDisplay,
            });
        }
        PipelineUiPhase::Failed { .. } => {
            let retry_rc = RECT {
                left: right_cursor - sc(135),
                top: btn_y_top,
                right: right_cursor,
                bottom: btn_y_bot,
            };
            draw_button(
                mem_dc,
                font_step_title,
                retry_rc,
                sc(7),
                "Thử lại ngay",
                true,
                ctx.mouse_pos,
            );
            ctx.hit_boxes.push(HitBox {
                rect: retry_rc,
                action: ButtonAction::RetryContinue,
            });
            right_cursor = retry_rc.left - sc(8);

            let copy_rc = RECT {
                left: right_cursor - sc(190),
                top: btn_y_top,
                right: right_cursor,
                bottom: btn_y_bot,
            };
            draw_button(
                mem_dc,
                font_step_desc,
                copy_rc,
                sc(7),
                "Sao chép báo cáo kỹ thuật",
                false,
                ctx.mouse_pos,
            );
            ctx.hit_boxes.push(HitBox {
                rect: copy_rc,
                action: ButtonAction::CopyDiagnostics,
            });
        }
        PipelineUiPhase::RunningAuto | PipelineUiPhase::CompletedAndExiting => {
            let copy_rc = RECT {
                left: right_cursor - sc(165),
                top: btn_y_top,
                right: right_cursor,
                bottom: btn_y_bot,
            };
            draw_button(
                mem_dc,
                font_step_desc,
                copy_rc,
                sc(7),
                "Sao chép nhật ký",
                false,
                ctx.mouse_pos,
            );
            ctx.hit_boxes.push(HitBox {
                rect: copy_rc,
                action: ButtonAction::CopyDiagnostics,
            });
        }
    }

    // Blit backbuffer to screen cleanly
    let _ = BitBlt(screen_dc, 0, 0, width, height, mem_dc, 0, 0, SRCCOPY);

    // Cleanup GDI objects
    for f in [
        font_header,
        font_sub,
        font_headline,
        font_step_title,
        font_step_desc,
        font_badge,
        font_log,
    ] {
        let _ = DeleteObject(HGDIOBJ(f.0));
    }
    let _ = SelectObject(mem_dc, old_bmp);
    let _ = DeleteObject(HGDIOBJ(mem_bmp.0));
    let _ = DeleteDC(mem_dc);
}

#[allow(non_snake_case)]
const fn DT_RIGHT_ALIGN() -> windows::Win32::Graphics::Gdi::DRAW_TEXT_FORMAT {
    windows::Win32::Graphics::Gdi::DRAW_TEXT_FORMAT(2)
}

unsafe fn make_segoe_font(height_px: i32, weight: i32) -> HFONT {
    make_named_font("Segoe UI", height_px, weight)
}

unsafe fn make_consolas_font(height_px: i32) -> HFONT {
    make_named_font("Consolas", height_px, 400)
}

unsafe fn make_named_font(face: &str, height_px: i32, weight: i32) -> HFONT {
    let mut lf: LOGFONTW = zeroed();
    lf.lfHeight = -height_px;
    lf.lfWeight = weight;
    lf.lfCharSet = DEFAULT_CHARSET;
    lf.lfQuality = CLEARTYPE_QUALITY;
    let wide = to_wide(face);
    for (i, &ch) in wide.iter().take(lf.lfFaceName.len() - 1).enumerate() {
        lf.lfFaceName[i] = ch;
    }
    CreateFontIndirectW(&lf)
}

unsafe fn fill_solid_rect(hdc: HDC, rc: &RECT, color: COLORREF) {
    let brush: HBRUSH = CreateSolidBrush(color);
    let _ = FillRect(hdc, rc, brush);
    let _ = DeleteObject(HGDIOBJ(brush.0));
}

unsafe fn draw_rounded_box(
    hdc: HDC,
    rc: RECT,
    radius: i32,
    fill_color: COLORREF,
    border_color: COLORREF,
) {
    let brush: HBRUSH = CreateSolidBrush(fill_color);
    let pen: HPEN = CreatePen(PS_SOLID, 1, border_color);
    let old_b = SelectObject(hdc, HGDIOBJ(brush.0));
    let old_p = SelectObject(hdc, HGDIOBJ(pen.0));
    let _ = RoundRect(
        hdc,
        rc.left,
        rc.top,
        rc.right,
        rc.bottom,
        radius,
        radius,
    );
    let _ = SelectObject(hdc, old_b);
    let _ = SelectObject(hdc, old_p);
    let _ = DeleteObject(HGDIOBJ(brush.0));
    let _ = DeleteObject(HGDIOBJ(pen.0));
}

unsafe fn draw_button(
    hdc: HDC,
    font: HFONT,
    rc: RECT,
    radius: i32,
    label: &str,
    primary: bool,
    mouse: POINT,
) {
    let hovered = mouse.x >= rc.left
        && mouse.x <= rc.right
        && mouse.y >= rc.top
        && mouse.y <= rc.bottom;

    let (bg, border, fg) = match (primary, hovered) {
        (true, false) => (rgb(37, 99, 235), rgb(29, 78, 216), rgb(255, 255, 255)),
        (true, true) => (rgb(29, 78, 216), rgb(30, 64, 175), rgb(255, 255, 255)),
        (false, false) => (rgb(255, 255, 255), rgb(203, 213, 225), rgb(30, 41, 59)),
        (false, true) => (rgb(226, 232, 240), rgb(148, 163, 184), rgb(15, 23, 42)),
    };

    draw_rounded_box(hdc, rc, radius, bg, border);
    draw_text(
        hdc,
        font,
        fg,
        rc,
        label,
        DT_CENTER | DT_SINGLELINE | DT_VCENTER,
    );
}

unsafe fn draw_text(
    hdc: HDC,
    font: HFONT,
    color: COLORREF,
    mut rc: RECT,
    text: &str,
    flags: windows::Win32::Graphics::Gdi::DRAW_TEXT_FORMAT,
) {
    let old_font = SelectObject(hdc, HGDIOBJ(font.0));
    let _ = SetTextColor(hdc, color);
    let mut wide = to_wide(text);
    if !wide.is_empty() {
        wide.pop(); // exclude trailing null for exact length slice
    }
    let _ = DrawTextW(hdc, &mut wide, &mut rc, flags | DT_NOPREFIX);
    let _ = SelectObject(hdc, old_font);
}
