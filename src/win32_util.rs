use std::ffi::OsStr;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND, LUID};
use windows::Win32::Security::{
    AdjustTokenPrivileges, DuplicateTokenEx, GetTokenInformation, LookupPrivilegeValueW,
    SecurityImpersonation, TokenElevation, TokenPrimary, LUID_AND_ATTRIBUTES,
    SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
    TOKEN_ELEVATION, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW, VS_FIXEDFILEINFO,
};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    PROCESS_NAME_WIN32, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{
    FOLDERID_Profile, SHGetKnownFolderPath, ShellExecuteExW, KNOWN_FOLDER_FLAG,
    SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId, SW_SHOW};

pub fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

pub fn path_to_wide(p: &Path) -> Vec<u16> {
    p.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub fn from_wide_slice(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end])
}

/// Checks whether the current process is running with elevated Administrator privileges.
pub fn is_process_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation: TOKEN_ELEVATION = zeroed();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

/// Triggers Windows UAC prompt (`runas`) to relaunch StartSEB.exe with Administrator rights.
/// Returns `Ok(())` if the elevated instance was successfully spawned.
pub fn relaunch_as_administrator() -> Result<(), String> {
    let exe_path = std::env::current_exe().map_err(|e| e.to_string())?;
    let args: Vec<String> = std::env::args()
        .skip(1)
        .map(|a| {
            if a.contains(' ') || a.contains('"') {
                format!("\"{}\"", a.replace('"', "\\\""))
            } else {
                a
            }
        })
        .collect();
    let params = args.join(" ");

    let verb_w = to_wide("runas");
    let file_w = path_to_wide(&exe_path);
    let params_w = to_wide(&params);
    let dir_w = exe_path
        .parent()
        .map(path_to_wide)
        .unwrap_or_else(|| to_wide("."));

    unsafe {
        let mut sei: SHELLEXECUTEINFOW = zeroed();
        sei.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = PCWSTR(verb_w.as_ptr());
        sei.lpFile = PCWSTR(file_w.as_ptr());
        sei.lpParameters = PCWSTR(params_w.as_ptr());
        sei.lpDirectory = PCWSTR(dir_w.as_ptr());
        sei.nShow = SW_SHOW.0;

        ShellExecuteExW(&mut sei).map_err(|e| {
            format!(
                "Người dùng đã từ chối cấp quyền Quản trị (Admin) hoặc UAC bị chặn ({})",
                e
            )
        })?;

        if !sei.hProcess.is_invalid() {
            let _ = CloseHandle(sei.hProcess);
        }
    }
    Ok(())
}

/// Enables `SeDebugPrivilege` and `SeSystemtimePrivilege` on the current process token.
pub fn enable_essential_privileges() {
    let _ = enable_privilege("SeDebugPrivilege");
    let _ = enable_privilege("SeSystemtimePrivilege");
}

pub fn enable_privilege(priv_name: &str) -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
        .is_err()
        {
            return false;
        }

        let name_w = to_wide(priv_name);
        let mut luid = LUID::default();
        if LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(name_w.as_ptr()), &mut luid).is_err() {
            let _ = CloseHandle(token);
            return false;
        }

        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };

        let res = AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None).is_ok();
        let _ = CloseHandle(token);
        res
    }
}

#[derive(Debug, Clone, Default)]
pub struct PeFileMetadata {
    pub file_version: Option<String>,
    pub product_version: Option<String>,
    pub original_filename: Option<String>,
    pub internal_name: Option<String>,
    pub company_name: Option<String>,
    pub product_name: Option<String>,
}

/// Reads exact PE FileVersion (`major.minor.build.private`) and string table entries
/// (`OriginalFilename`, `CompanyName`, `ProductName`) using Win32 Version Info APIs.
pub fn read_pe_metadata(path: &Path) -> PeFileMetadata {
    let mut meta = PeFileMetadata::default();
    if !path.is_file() {
        return meta;
    }

    let wide = path_to_wide(path);
    unsafe {
        let mut handle = 0u32;
        let size = GetFileVersionInfoSizeW(PCWSTR(wide.as_ptr()), Some(&mut handle));
        if size == 0 {
            return meta;
        }

        let mut buffer = vec![0u8; size as usize];
        if GetFileVersionInfoW(
            PCWSTR(wide.as_ptr()),
            handle,
            size,
            buffer.as_mut_ptr() as *mut _,
        )
        .is_err()
        {
            return meta;
        }

        // 1. Read numeric VS_FIXEDFILEINFO ("\")
        let root_w = to_wide("\\");
        let mut ffi_ptr: *mut std::ffi::c_void = null_mut();
        let mut ffi_len = 0u32;
        if VerQueryValueW(
            buffer.as_ptr() as *const _,
            PCWSTR(root_w.as_ptr()),
            &mut ffi_ptr,
            &mut ffi_len,
        )
        .as_bool()
            && !ffi_ptr.is_null()
            && (ffi_len as usize) >= size_of::<VS_FIXEDFILEINFO>()
        {
            let ffi = &*(ffi_ptr as *const VS_FIXEDFILEINFO);
            let fv_major = (ffi.dwFileVersionMS >> 16) & 0xFFFF;
            let fv_minor = ffi.dwFileVersionMS & 0xFFFF;
            let fv_build = (ffi.dwFileVersionLS >> 16) & 0xFFFF;
            let fv_priv = ffi.dwFileVersionLS & 0xFFFF;
            meta.file_version = Some(format!("{}.{}.{}.{}", fv_major, fv_minor, fv_build, fv_priv));

            let pv_major = (ffi.dwProductVersionMS >> 16) & 0xFFFF;
            let pv_minor = ffi.dwProductVersionMS & 0xFFFF;
            let pv_build = (ffi.dwProductVersionLS >> 16) & 0xFFFF;
            let pv_priv = ffi.dwProductVersionLS & 0xFFFF;
            meta.product_version =
                Some(format!("{}.{}.{}.{}", pv_major, pv_minor, pv_build, pv_priv));
        }

        // 2. Read VarFileInfo\Translation to query StringFileInfo
        let trans_query = to_wide("\\VarFileInfo\\Translation");
        let mut trans_ptr: *mut std::ffi::c_void = null_mut();
        let mut trans_len = 0u32;
        let mut lang_codepages: Vec<(u16, u16)> = Vec::new();
        if VerQueryValueW(
            buffer.as_ptr() as *const _,
            PCWSTR(trans_query.as_ptr()),
            &mut trans_ptr,
            &mut trans_len,
        )
        .as_bool()
            && !trans_ptr.is_null()
            && trans_len >= 4
        {
            let count = (trans_len as usize) / 4;
            let pairs = std::slice::from_raw_parts(trans_ptr as *const [u16; 2], count);
            for p in pairs {
                lang_codepages.push((p[0], p[1]));
            }
        }
        // Standard fallbacks (English US Unicode / Neutral)
        lang_codepages.push((0x0409, 0x04B0));
        lang_codepages.push((0x0409, 0x04E4));
        lang_codepages.push((0x0000, 0x04B0));

        meta.original_filename =
            query_version_string(&buffer, &lang_codepages, "OriginalFilename");
        meta.internal_name = query_version_string(&buffer, &lang_codepages, "InternalName");
        meta.company_name = query_version_string(&buffer, &lang_codepages, "CompanyName");
        meta.product_name = query_version_string(&buffer, &lang_codepages, "ProductName");
    }

    meta
}

unsafe fn query_version_string(
    buffer: &[u8],
    lang_codepages: &[(u16, u16)],
    key: &str,
) -> Option<String> {
    for &(lang, cp) in lang_codepages {
        let sub_block = format!("\\StringFileInfo\\{:04x}{:04x}\\{}", lang, cp, key);
        let sub_w = to_wide(&sub_block);
        let mut val_ptr: *mut std::ffi::c_void = null_mut();
        let mut val_len = 0u32;
        if VerQueryValueW(
            buffer.as_ptr() as *const _,
            PCWSTR(sub_w.as_ptr()),
            &mut val_ptr,
            &mut val_len,
        )
        .as_bool()
            && !val_ptr.is_null()
            && val_len > 0
        {
            let slice = std::slice::from_raw_parts(val_ptr as *const u16, val_len as usize);
            let s = from_wide_slice(slice).trim().to_string();
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    None
}

/// Queries the full filesystem path of a running process by PID.
pub fn get_process_image_path(pid: u32) -> Option<PathBuf> {
    if pid == 0 || pid == 4 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = vec![0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut size,
        )
        .is_ok();
        let _ = CloseHandle(handle);
        if ok && size > 0 {
            Some(PathBuf::from(String::from_utf16_lossy(&buf[..size as usize])))
        } else {
            None
        }
    }
}

/// Checks via `ntdll!NtQueryInformationProcess(ProcessBreakOnTermination = 29)` if a process is OS-critical.
pub fn is_os_critical_process(pid: u32) -> bool {
    if pid == 0 || pid == 4 {
        return true;
    }
    type NtQueryInformationProcessFn = unsafe extern "system" fn(
        process_handle: HANDLE,
        process_information_class: u32,
        process_information: *mut std::ffi::c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;

    unsafe {
        let ntdll_w = to_wide("ntdll.dll");
        let Ok(hmod) = GetModuleHandleW(PCWSTR(ntdll_w.as_ptr())) else {
            return false;
        };
        let Some(proc_addr) = GetProcAddress(
            hmod,
            windows::core::s!("NtQueryInformationProcess"),
        ) else {
            return false;
        };
        let nt_query: NtQueryInformationProcessFn = std::mem::transmute(proc_addr);

        let Ok(hproc) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return false;
        };
        let mut break_on_term: u32 = 0;
        let mut ret_len: u32 = 0;
        // 29 == ProcessBreakOnTermination
        let status = nt_query(
            hproc,
            29,
            &mut break_on_term as *mut _ as *mut _,
            size_of::<u32>() as u32,
            &mut ret_len,
        );
        let _ = CloseHandle(hproc);
        status == 0 && break_on_term != 0
    }
}

/// Opens and duplicates the primary token of the interactive Desktop Shell (`explorer.exe`).
/// Crucial when `StartSEB.exe` runs elevated (Admin) so that:
/// 1. We can locate the real student Desktop User's `AppData\Local\SafeExamBrowser` folder even under split-account UAC.
/// 2. We can launch `SafeExamBrowser.exe` as the normal interactive Desktop user so Windows UIPI does NOT block UniKey keystrokes!
pub fn duplicate_desktop_shell_token() -> Option<(HANDLE, u32)> {
    unsafe {
        let shell_hwnd = GetShellWindow();
        if shell_hwnd.0.is_null() {
            return None;
        }
        let mut shell_pid = 0u32;
        GetWindowThreadProcessId(shell_hwnd, Some(&mut shell_pid));
        if shell_pid == 0 {
            return None;
        }

        let proc_handle = OpenProcess(PROCESS_QUERY_INFORMATION, false, shell_pid)
            .or_else(|_| OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, shell_pid))
            .ok()?;

        let mut proc_token = HANDLE::default();
        let opened = OpenProcessToken(
            proc_handle,
            TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY,
            &mut proc_token,
        )
        .is_ok();
        let _ = CloseHandle(proc_handle);
        if !opened {
            return None;
        }

        let mut dup_token = HANDLE::default();
        let duplicated = DuplicateTokenEx(
            proc_token,
            TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut dup_token,
        )
        .is_ok();
        let _ = CloseHandle(proc_token);

        if duplicated {
            Some((dup_token, shell_pid))
        } else {
            None
        }
    }
}

/// Returns the interactive Desktop User's profile directory (e.g. `C:\Users\Student`) if different from current user.
pub fn get_desktop_user_profile_dir() -> Option<PathBuf> {
    let (token, _) = duplicate_desktop_shell_token()?;
    unsafe {
        let res = SHGetKnownFolderPath(&FOLDERID_Profile, KNOWN_FOLDER_FLAG(0), token);
        let _ = CloseHandle(token);
        if let Ok(pwstr) = res {
            let s = pwstr.to_string().ok();
            CoTaskMemFree(Some(pwstr.0 as *const _));
            if let Some(dir) = s {
                if !dir.is_empty() {
                    return Some(PathBuf::from(dir));
                }
            }
        }
    }
    None
}

/// Copies Unicode text into the Windows Clipboard.
pub fn copy_text_to_clipboard(hwnd: HWND, text: &str) -> bool {
    let wide = to_wide(text);
    let byte_len = wide.len() * size_of::<u16>();
    unsafe {
        if OpenClipboard(hwnd).is_err() {
            return false;
        }
        let _ = EmptyClipboard();
        let Ok(hmem) = GlobalAlloc(GMEM_MOVEABLE, byte_len) else {
            let _ = CloseClipboard();
            return false;
        };
        let ptr = GlobalLock(hmem);
        if !ptr.is_null() {
            std::ptr::copy_nonoverlapping(wide.as_ptr() as *const u8, ptr as *mut u8, byte_len);
            let _ = GlobalUnlock(hmem);
            // CF_UNICODETEXT == 13
            let _ = SetClipboardData(13u32, HANDLE(hmem.0));
        }
        let _ = CloseClipboard();
        !ptr.is_null()
    }
}

#[allow(dead_code)]
pub fn unused_null_check() -> *const u8 {
    null()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_setup_bundle_pe_version() {
        let installer = Path::new(r"D:\Projects\StartSEB\SEB_VER4.2\SEB_3.10.1.864_SetupBundle.exe");
        if !installer.exists() {
            return;
        }
        let meta = read_pe_metadata(installer);
        assert_eq!(meta.file_version.as_deref(), Some("3.10.1.864"));
        assert_eq!(meta.company_name.as_deref(), Some("ETH Zürich"));
    }
}
