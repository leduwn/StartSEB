use std::path::{Path, PathBuf};
use std::ptr::null;
use std::thread;
use std::time::{Duration, Instant};

use windows::core::PCWSTR;
use windows::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW,
    QueryServiceConfigW, QueryServiceStatusEx, StartServiceW, ENUM_SERVICE_STATUS_PROCESSW,
    ENUM_SERVICE_TYPE, QUERY_SERVICE_CONFIGW, SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_ENUMERATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_AUTO_START,
    SERVICE_CHANGE_CONFIG, SERVICE_DISABLED, SERVICE_ERROR, SERVICE_NO_CHANGE,
    SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START,
    SERVICE_START_PENDING, SERVICE_STATE_ALL, SERVICE_STATUS_PROCESS, SERVICE_WIN32,
};
use windows::Win32::UI::Shell::{SHChangeNotify, SHCNE_ASSOCCHANGED, SHCNF_IDLIST};
use winreg::enums::*;
use winreg::RegKey;

use crate::win32_util::{from_wide_slice, is_process_elevated, read_pe_metadata, to_wide};

pub const FALLBACK_TARGET_SEB_VERSION: &str = "3.10.1.864";

#[derive(Debug, Clone)]
pub struct InstalledSebEntry {
    pub hive_label: String,
    pub is_64bit_view: bool,
    pub subkey_name: String,
    pub display_name: String,
    pub display_version: String,
    pub publisher: String,
    pub install_location: Option<String>,
    pub uninstall_string: Option<String>,
    pub quiet_uninstall_string: Option<String>,
    pub bundle_cache_path: Option<String>,
    pub is_msi: bool,
    pub is_burn_bundle: bool,
}

#[derive(Debug, Clone)]
pub struct SebHealthReport {
    pub target_version: String,
    pub installed_entries: Vec<InstalledSebEntry>,
    pub exe_path: Option<PathBuf>,
    pub exe_version: Option<String>,
    pub client_ok: bool,
    pub service_exe_ok: bool,
    pub service_name: Option<String>,
    pub service_running: bool,
    pub dotnet_ok: bool,
    pub vc_redist_ok: bool,
    pub webview2_ok: bool,
    pub has_stale_dual_arch_folder: bool,
    pub is_healthy_and_exact_match: bool,
    pub mismatch_reasons: Vec<String>,
}

/// Reads the target SEB version dynamically from `SEB_*_SetupBundle.exe` PE header,
/// falling back to `3.10.1.864`.
pub fn resolve_target_seb_version(installer_path: Option<&Path>) -> String {
    if let Some(p) = installer_path {
        let meta = read_pe_metadata(p);
        if let Some(ver) = meta.file_version.or(meta.product_version) {
            if !ver.trim().is_empty() && ver != "0.0.0.0" {
                return ver;
            }
        }
    }
    FALLBACK_TARGET_SEB_VERSION.to_string()
}

/// Performs a 5-layer health and version check on the currently installed Safe Exam Browser.
/// If `auto_heal_service_and_assoc` is true and the process is elevated, it will also
/// auto-start a stopped `SebWindowsService` and repair `.seb` file associations.
pub fn inspect_seb_health(
    installer_path: Option<&Path>,
    require_seb_service: bool,
    auto_heal_service_and_assoc: bool,
) -> SebHealthReport {
    let target_version = resolve_target_seb_version(installer_path);
    let installed_entries = scan_seb_uninstall_entries();
    let mut mismatch_reasons: Vec<String> = Vec::new();

    // Layer 1: Registry Uninstall Entries Check
    if installed_entries.is_empty() {
        mismatch_reasons.push("Máy chưa cài đặt Safe Exam Browser trong Registry.".to_string());
    } else {
        for entry in &installed_entries {
            if !versions_compatible(&entry.display_version, &target_version) {
                mismatch_reasons.push(format!(
                    "Phát hiện bản cài SEB lệch phiên bản trong Registry ({}: '{}' != chuẩn '{}').",
                    entry.hive_label, entry.display_version, target_version
                ));
            }
        }
    }

    // Layer 2: Core Executables & Dual-Folder Residual Check
    let pf64_dir = PathBuf::from(r"C:\Program Files\SafeExamBrowser");
    let pf86_dir = PathBuf::from(r"C:\Program Files (x86)\SafeExamBrowser");

    let pf64_exe = pf64_dir.join(r"Application\SafeExamBrowser.exe");
    let pf86_exe = pf86_dir.join(r"Application\SafeExamBrowser.exe");

    let has_stale_dual_arch_folder = pf64_exe.is_file() && pf86_exe.is_file();
    if has_stale_dual_arch_folder {
        mismatch_reasons.push(
            "Tồn tại đồng thời 2 thư mục cài đặt SEB (64-bit và 32-bit) gây xung đột.".to_string(),
        );
    }

    let base_dir = if pf64_exe.is_file() {
        Some(pf64_dir)
    } else if pf86_exe.is_file() {
        Some(pf86_dir)
    } else {
        None
    };

    let mut exe_path = None;
    let mut exe_version = None;
    let mut client_ok = false;
    let mut service_exe_ok = false;

    if let Some(ref dir) = base_dir {
        let app_exe = dir.join(r"Application\SafeExamBrowser.exe");
        let client_exe = dir.join(r"Application\SafeExamBrowser.Client.exe");
        let svc_exe = dir.join(r"Service\SafeExamBrowser.Service.exe");

        let app_ver = read_pe_metadata(&app_exe).file_version;
        let client_ver = read_pe_metadata(&client_exe).file_version;
        let svc_ver = read_pe_metadata(&svc_exe).file_version;

        exe_path = Some(app_exe);
        exe_version = app_ver.clone();

        if app_ver.as_deref() != Some(target_version.as_str()) {
            mismatch_reasons.push(format!(
                "SafeExamBrowser.exe có phiên bản '{:?}', không khớp bản chuẩn '{}'.",
                app_ver, target_version
            ));
        }

        client_ok = client_exe.is_file() && client_ver.as_deref() == Some(target_version.as_str());
        if !client_ok {
            mismatch_reasons.push(
                "Thiếu hoặc sai phiên bản tệp SafeExamBrowser.Client.exe.".to_string(),
            );
        }

        service_exe_ok = svc_exe.is_file() && svc_ver.as_deref() == Some(target_version.as_str());
        if !service_exe_ok {
            mismatch_reasons.push(
                "Thiếu hoặc sai phiên bản tệp SafeExamBrowser.Service.exe.".to_string(),
            );
        }
    } else {
        mismatch_reasons.push(
            "Không tìm thấy tệp thực thi SafeExamBrowser.exe trong Program Files.".to_string(),
        );
    }

    // Layer 3: SEB Windows Service Check (`SebWindowsService` / `SafeExamBrowser.Service.exe`)
    let (service_name, mut service_running) = find_seb_windows_service();
    if require_seb_service {
        match service_name.as_deref() {
            Some(svc_name) => {
                if !service_running && auto_heal_service_and_assoc && is_process_elevated() {
                    service_running = ensure_seb_service_started(svc_name);
                }
                if !service_running && is_process_elevated() {
                    mismatch_reasons.push(format!(
                        "Dịch vụ nền '{}' của SEB bị lỗi không thể khởi động (nguyên nhân gây Session Start Error).",
                        svc_name
                    ));
                }
            }
            None => {
                mismatch_reasons.push(
                    "Dịch vụ nền Safe Exam Browser Service chưa được đăng ký trong Windows Services."
                        .to_string(),
                );
            }
        }
    }

    // Layer 4: Runtime Prerequisites (.NET >= 4.7.2, VC++ x64, WebView2 Evergreen)
    let dotnet_ok = check_dotnet_472_or_newer();
    if !dotnet_ok {
        mismatch_reasons.push("Thiếu .NET Framework 4.7.2/4.8 Runtime.".to_string());
    }

    let vc_redist_ok = check_vc_redist_x64();
    if !vc_redist_ok {
        mismatch_reasons.push("Thiếu Microsoft Visual C++ 2015-2022 Redistributable.".to_string());
    }

    let webview2_ok = check_webview2_runtime();
    if !webview2_ok {
        mismatch_reasons.push("Thiếu Microsoft Edge WebView2 Runtime.".to_string());
    }

    // Layer 5: Auto-repair .seb file association when healthy & elevated
    let is_healthy_and_exact_match = mismatch_reasons.is_empty();
    if is_healthy_and_exact_match && auto_heal_service_and_assoc {
        if let Some(ref valid_exe) = exe_path {
            let _ = repair_seb_file_association(valid_exe);
        }
    }

    SebHealthReport {
        target_version,
        installed_entries,
        exe_path,
        exe_version,
        client_ok,
        service_exe_ok,
        service_name,
        service_running,
        dotnet_ok,
        vc_redist_ok,
        webview2_ok,
        has_stale_dual_arch_folder,
        is_healthy_and_exact_match,
        mismatch_reasons,
    }
}

/// Scans all 3 Uninstall registry views (HKLM 64-bit, HKLM 32-bit WOW6432Node, HKCU) for Safe Exam Browser.
pub fn scan_seb_uninstall_entries() -> Vec<InstalledSebEntry> {
    let mut results = Vec::new();
    let uninstall_subpath = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    let views: &[(&str, winreg::HKEY, u32, bool)] = &[
        (
            "HKLM-64",
            HKEY_LOCAL_MACHINE,
            KEY_READ | KEY_WOW64_64KEY,
            true,
        ),
        (
            "HKLM-32",
            HKEY_LOCAL_MACHINE,
            KEY_READ | KEY_WOW64_32KEY,
            false,
        ),
        ("HKCU", HKEY_CURRENT_USER, KEY_READ, true),
    ];

    for &(label, root_hkey, flags, is_64) in views {
        let root = RegKey::predef(root_hkey);
        let Ok(uninst_key) = root.open_subkey_with_flags(uninstall_subpath, flags) else {
            continue;
        };

        for sub_name_res in uninst_key.enum_keys() {
            let Ok(sub_name) = sub_name_res else {
                continue;
            };
            let Ok(sub_key) = uninst_key.open_subkey_with_flags(&sub_name, flags) else {
                continue;
            };

            let display_name: String = sub_key.get_value("DisplayName").unwrap_or_default();
            if display_name.is_empty() {
                continue;
            }
            let lower_name = display_name.to_ascii_lowercase();
            if !lower_name.contains("safe exam browser") {
                continue;
            }

            let display_version: String = sub_key.get_value("DisplayVersion").unwrap_or_default();
            let publisher: String = sub_key.get_value("Publisher").unwrap_or_default();
            let install_location: Option<String> = sub_key.get_value("InstallLocation").ok();
            let uninstall_string: Option<String> = sub_key.get_value("UninstallString").ok();
            let quiet_uninstall_string: Option<String> =
                sub_key.get_value("QuietUninstallString").ok();
            let bundle_cache_path: Option<String> = sub_key.get_value("BundleCachePath").ok();
            let win_installer: u32 = sub_key.get_value("WindowsInstaller").unwrap_or(0);

            let is_burn_bundle = bundle_cache_path.is_some()
                || quiet_uninstall_string
                    .as_deref()
                    .map(|s| s.to_ascii_lowercase().contains("/uninstall"))
                    .unwrap_or(false);
            let is_msi = !is_burn_bundle
                && (win_installer == 1
                    || uninstall_string
                        .as_deref()
                        .map(|s| s.to_ascii_lowercase().contains("msiexec"))
                        .unwrap_or(false)
                    || (sub_name.starts_with('{') && sub_name.ends_with('}')));

            results.push(InstalledSebEntry {
                hive_label: label.to_string(),
                is_64bit_view: is_64,
                subkey_name: sub_name,
                display_name,
                display_version,
                publisher,
                install_location,
                uninstall_string,
                quiet_uninstall_string,
                bundle_cache_path,
                is_msi,
                is_burn_bundle,
            });
        }
    }

    results
}

/// Checks if a registry DisplayVersion matches target FileVersion `3.10.1.864`.
/// Note: WiX MSI packages sometimes store 3-part `3.10.1` while the WiX Burn Bundle stores `3.10.1.864`.
fn versions_compatible(reg_ver: &str, target_ver: &str) -> bool {
    let rv = reg_ver.trim();
    let tv = target_ver.trim();
    if rv.is_empty() {
        return false;
    }
    if rv == tv {
        return true;
    }
    // Allow exact 3-part prefix match ONLY when the MSI entry omits the 4th build component (e.g. "3.10.1" vs "3.10.1.864"),
    // because Layer 2 strictly verifies the 4-part PE FileVersion ("3.10.1.864") on SafeExamBrowser.exe!
    let r_parts: Vec<&str> = rv.split('.').collect();
    let t_parts: Vec<&str> = tv.split('.').collect();
    if r_parts.len() == 3 && t_parts.len() == 4 && r_parts[..] == t_parts[..3] {
        return true;
    }
    false
}

/// Finds the SEB Windows Service (`SebWindowsService` / `SafeExamBrowser.Service.exe`) in SCM.
pub fn find_seb_windows_service() -> (Option<String>, bool) {
    unsafe {
        let Ok(scm) = OpenSCManagerW(
            PCWSTR::null(),
            PCWSTR::null(),
            SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
        ) else {
            return (None, false);
        };

        let mut bytes_needed = 0u32;
        let mut services_returned = 0u32;
        let mut resume_handle = 0u32;

        let _ = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            None,
            &mut bytes_needed,
            &mut services_returned,
            Some(&mut resume_handle),
            PCWSTR::null(),
        );

        if bytes_needed == 0 {
            let _ = CloseServiceHandle(scm);
            return (None, false);
        }

        let mut buffer = vec![0u8; (bytes_needed + 4096) as usize];
        resume_handle = 0;
        let ok = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            Some(&mut buffer),
            &mut bytes_needed,
            &mut services_returned,
            Some(&mut resume_handle),
            PCWSTR::null(),
        )
        .is_ok();

        if !ok || services_returned == 0 {
            let _ = CloseServiceHandle(scm);
            return (None, false);
        }

        let entries = std::slice::from_raw_parts(
            buffer.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
            services_returned as usize,
        );

        let mut matched: Option<(String, bool)> = None;
        for entry in entries {
            let svc_name = entry.lpServiceName.to_string().unwrap_or_default();
            let lower_svc = svc_name.to_ascii_lowercase();
            let is_running = entry.ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING;

            if lower_svc == "sebwindowsservice"
                || lower_svc == "safeexambrowser.service"
                || lower_svc == "sebwindowsservicewcf"
            {
                matched = Some((svc_name, is_running));
                break;
            }

            // Also inspect binary path in case service name changed
            if let Some(bin_path) = query_service_binary_path(scm, &svc_name) {
                let lower_bin = bin_path.to_ascii_lowercase();
                if lower_bin.contains("safeexambrowser.service.exe")
                    || lower_bin.contains("sebwindowsservice")
                {
                    matched = Some((svc_name, is_running));
                    break;
                }
            }
        }

        let _ = CloseServiceHandle(scm);
        matched.map_or((None, false), |(n, r)| (Some(n), r))
    }
}

unsafe fn query_service_binary_path(scm: SC_HANDLE, svc_name: &str) -> Option<String> {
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
    let res = if ok {
        let cfg = &*(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW);
        cfg.lpBinaryPathName.to_string().ok()
    } else {
        None
    };
    let _ = CloseServiceHandle(svc);
    res
}

/// Enables (if disabled) and starts the SEB Windows Service, waiting up to 8 seconds for `SERVICE_RUNNING`.
pub fn ensure_seb_service_started(svc_name: &str) -> bool {
    unsafe {
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) else {
            return false;
        };
        let name_w = to_wide(svc_name);
        let Ok(svc) = OpenServiceW(
            scm,
            PCWSTR(name_w.as_ptr()),
            SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG | SERVICE_QUERY_STATUS | SERVICE_START,
        ) else {
            let _ = CloseServiceHandle(scm);
            return false;
        };

        // Ensure not Disabled
        let mut needed = 0u32;
        let _ = QueryServiceConfigW(svc, None, 0, &mut needed);
        if needed > 0 && needed < 65536 {
            let mut cfg_buf = vec![0u8; needed as usize];
            if QueryServiceConfigW(
                svc,
                Some(cfg_buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW),
                needed,
                &mut needed,
            )
            .is_ok()
            {
                let cfg = &*(cfg_buf.as_ptr() as *const QUERY_SERVICE_CONFIGW);
                if cfg.dwStartType == SERVICE_DISABLED {
                    let _ = ChangeServiceConfigW(
                        svc,
                        ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
                        SERVICE_AUTO_START,
                        SERVICE_ERROR(SERVICE_NO_CHANGE),
                        PCWSTR::null(),
                        PCWSTR::null(),
                        None,
                        PCWSTR::null(),
                        PCWSTR::null(),
                        PCWSTR::null(),
                        PCWSTR::null(),
                    );
                }
            }
        }

        // Check current status
        let mut ssp: SERVICE_STATUS_PROCESS = std::mem::zeroed();
        let mut bytes_needed = 0u32;
        if QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            Some(std::slice::from_raw_parts_mut(
                &mut ssp as *mut _ as *mut u8,
                std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
            )),
            &mut bytes_needed,
        )
        .is_ok()
            && ssp.dwCurrentState == SERVICE_RUNNING
        {
            let _ = CloseServiceHandle(svc);
            let _ = CloseServiceHandle(scm);
            return true;
        }

        if ssp.dwCurrentState != SERVICE_START_PENDING {
            let _ = StartServiceW(svc, None);
        }

        let start = Instant::now();
        let mut running = false;
        while start.elapsed() < Duration::from_secs(8) {
            thread::sleep(Duration::from_millis(300));
            if QueryServiceStatusEx(
                svc,
                SC_STATUS_PROCESS_INFO,
                Some(std::slice::from_raw_parts_mut(
                    &mut ssp as *mut _ as *mut u8,
                    std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
                )),
                &mut bytes_needed,
            )
            .is_ok()
                && ssp.dwCurrentState == SERVICE_RUNNING
            {
                running = true;
                break;
            }
        }

        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        running
    }
}

fn check_dotnet_472_or_newer() -> bool {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(ndp) = hklm.open_subkey_with_flags(
        r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full",
        KEY_READ | KEY_WOW64_64KEY,
    ) {
        let release: u32 = ndp.get_value("Release").unwrap_or(0);
        // 461808 = .NET Framework 4.7.2
        return release >= 461808;
    }
    false
}

fn check_vc_redist_x64() -> bool {
    Path::new(r"C:\Windows\System32\vcruntime140.dll").is_file()
        && Path::new(r"C:\Windows\System32\msvcp140.dll").is_file()
}

fn check_webview2_runtime() -> bool {
    let wv2_guid = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);

    let candidates = [
        (
            &hklm,
            format!(
                r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{}",
                wv2_guid
            ),
            KEY_READ,
        ),
        (
            &hklm,
            format!(r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{}", wv2_guid),
            KEY_READ | KEY_WOW64_64KEY,
        ),
        (
            &hkcu,
            format!(r"Software\Microsoft\EdgeUpdate\Clients\{}", wv2_guid),
            KEY_READ,
        ),
    ];

    for (root, path, flags) in candidates {
        if let Ok(key) = root.open_subkey_with_flags(&path, flags) {
            let pv: String = key.get_value("pv").unwrap_or_default();
            if !pv.trim().is_empty() && pv.trim() != "0.0.0.0" {
                return true;
            }
        }
    }

    // Fallback filesystem check for Evergreen WebView2 folder
    let fs_paths = [
        r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application",
        r"C:\Program Files\Microsoft\EdgeWebView\Application",
    ];
    for p in fs_paths {
        if let Ok(entries) = std::fs::read_dir(p) {
            for e in entries.flatten() {
                if e.path().join("msedgewebview2.exe").is_file() {
                    return true;
                }
            }
        }
    }

    false
}

/// Repairs `.seb` file association in Windows Registry so double-clicking `.seb` also opens SEB instead of Chrome/Edge (Lỗi 1 PDF).
pub fn repair_seb_file_association(seb_exe_path: &Path) -> Result<(), String> {
    let exe_str = seb_exe_path.to_string_lossy();
    let open_cmd = format!("\"{}\" \"%1\"", exe_str);
    let icon_cmd = format!("\"{}\",0", exe_str);

    // Update HKCU\Software\Classes (works with or without Admin) and HKLM\SOFTWARE\Classes (when Admin)
    let roots = [
        RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(r"Software\Classes", KEY_WRITE),
        RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(r"SOFTWARE\Classes", KEY_WRITE),
    ];

    for root_res in roots {
        let Ok(classes) = root_res else {
            continue;
        };
        if let Ok((ext_key, _)) = classes.create_subkey(".seb") {
            let _ = ext_key.set_value("", &"SafeExamBrowser.seb");
            let _ = ext_key.set_value("Content Type", &"application/seb");
        }
        if let Ok((prog_key, _)) = classes.create_subkey("SafeExamBrowser.seb") {
            let _ = prog_key.set_value("", &"Safe Exam Browser Configuration");
            if let Ok((icon_key, _)) = prog_key.create_subkey("DefaultIcon") {
                let _ = icon_key.set_value("", &icon_cmd);
            }
            if let Ok((cmd_key, _)) = prog_key.create_subkey(r"shell\open\command") {
                let _ = cmd_key.set_value("", &open_cmd);
            }
        }
    }

    unsafe {
        SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, Some(null()), Some(null()));
    }

    // Silence unused helper warning
    let _ = from_wide_slice(&[0]);
    Ok(())
}
