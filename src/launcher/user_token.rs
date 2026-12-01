use std::mem::{size_of, zeroed};
use std::path::Path;
use std::process::Command;
use std::ptr::null_mut;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::Threading::{
    CreateProcessWithTokenW, CREATE_UNICODE_ENVIRONMENT, LOGON_WITH_PROFILE, PROCESS_INFORMATION,
    STARTUPINFOW,
};

use crate::win32_util::{
    duplicate_desktop_shell_token, enable_privilege, path_to_wide, to_wide,
};

/// Launches an executable under the interactive Desktop User's non-elevated token (cloned from `explorer.exe`),
/// falling back to standard `Command::spawn` if running without elevation or without an active Explorer shell.
///
/// WHY THIS MATTERS FOR SEB + UNIKEY:
/// `StartSEB.exe` runs elevated as Administrator to stop Windows Services (`UltraViewService`, `vmcompute`)
/// and install SEB. However, if `SafeExamBrowser.exe` were launched directly with the elevated Admin token,
/// Windows UIPI (User Interface Privilege Isolation) would block non-elevated `UniKeyNT.exe` from sending
/// Vietnamese keystrokes into SEB! Launching via the Desktop Explorer token matches double-clicking `.seb` in Explorer.
pub fn spawn_as_desktop_user(exe_path: &Path, args: &[&str]) -> Result<u32, String> {
    if !exe_path.is_file() {
        return Err(format!(
            "Không tìm thấy tệp thực thi: {}",
            exe_path.display()
        ));
    }

    let quoted_args: Vec<String> = std::iter::once(format!("\"{}\"", exe_path.display()))
        .chain(args.iter().map(|a| format!("\"{}\"", a)))
        .collect();
    let full_cmd_line = quoted_args.join(" ");

    let work_dir = exe_path
        .parent()
        .unwrap_or_else(|| Path::new(r"C:\Program Files\SafeExamBrowser\Application"));

    // Attempt 1: Launch via duplicated Desktop Shell (`explorer.exe`) primary token
    if let Some((desktop_token, _shell_pid)) = duplicate_desktop_shell_token() {
        let _ = enable_privilege("SeImpersonatePrivilege");
        let _ = enable_privilege("SeIncreaseQuotaPrivilege");

        let app_w = path_to_wide(exe_path);
        let mut cmd_w = to_wide(&full_cmd_line);
        let dir_w = path_to_wide(work_dir);

        unsafe {
            let mut env_block: *mut std::ffi::c_void = null_mut();
            let has_env = CreateEnvironmentBlock(&mut env_block, desktop_token, false).is_ok();

            let mut si: STARTUPINFOW = zeroed();
            si.cb = size_of::<STARTUPINFOW>() as u32;
            let mut pi: PROCESS_INFORMATION = zeroed();

            let create_res = CreateProcessWithTokenW(
                desktop_token,
                LOGON_WITH_PROFILE,
                PCWSTR(app_w.as_ptr()),
                PWSTR(cmd_w.as_mut_ptr()),
                CREATE_UNICODE_ENVIRONMENT,
                has_env.then_some(env_block as *const _),
                PCWSTR(dir_w.as_ptr()),
                &si,
                &mut pi,
            );

            if has_env && !env_block.is_null() {
                let _ = DestroyEnvironmentBlock(env_block);
            }
            let _ = CloseHandle(desktop_token);

            if create_res.is_ok() {
                let spawned_pid = pi.dwProcessId;
                if !pi.hThread.is_invalid() {
                    let _ = CloseHandle(pi.hThread);
                }
                if !pi.hProcess.is_invalid() {
                    let _ = CloseHandle(pi.hProcess);
                }
                return Ok(spawned_pid);
            }
        }
    }

    // Attempt 2: Direct standard process spawn fallback
    let child = Command::new(exe_path)
        .args(args)
        .current_dir(work_dir)
        .spawn()
        .map_err(|e| format!("Không thể khởi chạy {}: {}", exe_path.display(), e))?;

    Ok(child.id())
}

/// Launches SafeExamBrowser.exe directly passing the target `.seb` configuration file.
pub fn launch_seb_with_config(seb_exe: &Path, seb_config: &Path) -> Result<u32, String> {
    let cfg_str = seb_config.to_string_lossy();
    spawn_as_desktop_user(seb_exe, &[cfg_str.as_ref()])
}
