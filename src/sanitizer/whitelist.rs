use std::path::Path;

use crate::config::seb_parser::{normalize_exe_name, SebPolicy};
use crate::win32_util::is_os_critical_process;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessZone {
    /// Core Windows OS, Kernel, Session 0 system services, Antivirus/EDR, and WHQL hardware drivers.
    ProtectedSystem,
    /// Safe Exam Browser, StartSEB itself, permittedProcesses, and allowed Input Method Editors (UniKey/EVKey/Sogou).
    ExamCore,
    /// Explicitly prohibited by `.seb` `prohibitedProcesses` or known screen-capture/remote/overlay blockers.
    SebProhibited,
    /// Non-Windows third-party user applications running in interactive user session (closed in Clean-Room mode).
    ThirdPartyUserApp,
}

/// Core OS kernel & desktop shell processes that must NEVER be terminated under any circumstance.
const IMMUTABLE_WINDOWS_CORE: &[&str] = &[
    "system",
    "registry",
    "memcompression",
    "secure system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "lsm.exe",
    "winlogon.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "sihost.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "audiodg.exe",
    "wlanext.exe",
    "conhost.exe",
    "dashost.exe",
    "spoolsv.exe",
    "wmiprvse.exe",
    "dllhost.exe",
    "runtimebroker.exe",
    "applicationframehost.exe",
    "SystemSettingsBroker.exe",
    "vmmem",
    "vmmemwsl",
    "vmmemcmzygote",
    "vmmemwindowssandbox",
    "wslservice.exe",
    "vmms.exe",
    "vmwp.exe",
];

/// Hypervisor & Host Compute System processes that hold kernel `vid.sys` partition handles.
/// Force-killing (`TerminateProcess`) any of these causes an immediate Windows Kernel BugCheck / Reboot!
/// They MUST ONLY be stopped gracefully via Windows Service Control Manager (`SERVICE_CONTROL_STOP`).
pub fn is_never_hard_kill_hypervisor_process(exe_name: &str) -> bool {
    let norm = normalize_exe_name(exe_name);
    matches!(
        norm.as_str(),
        "vmcompute.exe"
            | "vmms.exe"
            | "vmwp.exe"
            | "vmmem"
            | "vmmem.exe"
            | "vmmemwsl"
            | "vmmemwsl.exe"
            | "vmmemcmzygote"
            | "vmmemcmzygote.exe"
            | "vmmemwindowssandbox"
            | "vmmemwindowssandbox.exe"
            | "wslservice.exe"
    )
}

/// Windows 11 essential shell experience processes inside `WindowsApps` / `SystemApps`
/// (kept alive so keyboard language switcher, taskbar, and IME keep working cleanly).
const ESSENTIAL_WIN_SHELL_UX: &[&str] = &[
    "textinputhost.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "searchhost.exe",
    "searchapp.exe",
    "lockapp.exe",
    "windowsinternal.composableshell.experiences.textinput.inputapp.exe",
    "securityhealthsystray.exe",
    "securityhealthhost.exe",
    "smartscreen.exe",
    "chsime.exe",
    "chtbrkr.exe",
];

/// Screen-recording / gaming overlays that frequently cause SEB screen-sharing or focus violations.
const EXTRA_OVERLAY_BLOCKERS: &[&str] = &[
    "gamebar.exe",
    "gamebarftserver.exe",
    "gamebarpresencewriter.exe",
    "nvidia share.exe",
    "nvidia overlay.exe",
    "amddvr.exe",
    "owclient.exe",
    "overwolf.exe",
    "rtss.exe",
    "bdcam.exe",
    "fraps.exe",
    "psr.exe",
];

/// Antivirus / Endpoint Protection processes (Protected Processes - skipped per CMCU PDF Page 5 guidelines).
const PROTECTED_ANTIVIRUS_EXES: &[&str] = &[
    "msmpeng.exe",
    "mpdefendercoreservice.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "avp.exe",
    "avpui.exe",
    "bdagent.exe",
    "bdservicehost.exe",
    "ekrn.exe",
    "egui.exe",
    "ccsvchst.exe",
    "mcshield.exe",
];

/// Interactive user-session utilities living under `C:\Windows\` that are NOT required by OS and should close in Clean-Room mode.
const CLOSABLE_WINDOWS_ACCESSORIES: &[&str] = &[
    "notepad.exe",
    "calc.exe",
    "calculatorapp.exe",
    "mspaint.exe",
    "wordpad.exe",
    "write.exe",
    "widgets.exe",
    "widgetservice.exe",
    "magnify.exe",
];

/// Allowed Input Method Editors (Vietnamese UniKey / EVKey & Chinese Sogou Pinyin)
/// kept alive ONLY when NOT explicitly listed in `.seb`'s `prohibitedProcesses`.
const ALLOWED_IME_EXES: &[&str] = &[
    "unikeynt.exe",
    "unikey.exe",
    "evkey64.exe",
    "evkey32.exe",
    "evkey.exe",
    "sogoucloud.exe",
    "sgtool.exe",
];

/// Classifies any running Windows process into one of the 4 safety zones.
pub fn classify_process(
    pid: u32,
    current_pid: u32,
    session_id: u32,
    exe_name: &str,
    full_path: Option<&Path>,
    original_filename: Option<&str>,
    policy: &SebPolicy,
) -> ProcessZone {
    if pid == 0 || pid == 4 || pid == current_pid {
        return ProcessZone::ProtectedSystem;
    }

    let exe_lower = normalize_exe_name(exe_name);
    let orig_lower = original_filename
        .map(normalize_exe_name)
        .filter(|s| !s.is_empty());

    // 1. Immutable Windows Kernel & Critical Processes
    if IMMUTABLE_WINDOWS_CORE
        .iter()
        .any(|&c| c.eq_ignore_ascii_case(&exe_lower))
    {
        return ProcessZone::ProtectedSystem;
    }
    if exe_lower == "explorer.exe" && !policy.kill_explorer_shell {
        return ProcessZone::ProtectedSystem;
    }
    if is_os_critical_process(pid) {
        return ProcessZone::ProtectedSystem;
    }

    // 2. Safe Exam Browser & StartSEB itself
    if exe_lower.starts_with("safeexambrowser.")
        || exe_lower == "safeexambrowser.exe"
        || exe_lower.starts_with("sebwindowsservice")
        || exe_lower == "startseb.exe"
    {
        return ProcessZone::ExamCore;
    }

    // 3. Antivirus / Windows Defender PPL protection
    if PROTECTED_ANTIVIRUS_EXES.contains(&exe_lower.as_str()) {
        return ProcessZone::ProtectedSystem;
    }

    // 4. Explicit `.seb` Prohibited Processes + Screen Capture Overlays (Highest priority!)
    let matched_seb_blacklist = policy.prohibited_lookup.contains(&exe_lower)
        || orig_lower
            .as_deref()
            .map(|o| policy.prohibited_lookup.contains(o))
            .unwrap_or(false)
        || EXTRA_OVERLAY_BLOCKERS.contains(&exe_lower.as_str());

    if matched_seb_blacklist {
        return ProcessZone::SebProhibited;
    }

    // 5. Session 0 Background Services (not in `.seb` prohibited list -> OS / Wi-Fi / Audio / Driver services!)
    if session_id == 0 {
        return ProcessZone::ProtectedSystem;
    }

    // 6. Permitted Processes & Allowed Vietnamese/Chinese IMEs
    if policy.permitted_lookup.contains(&exe_lower)
        || orig_lower
            .as_deref()
            .map(|o| policy.permitted_lookup.contains(o))
            .unwrap_or(false)
    {
        return ProcessZone::ExamCore;
    }

    if ALLOWED_IME_EXES.contains(&exe_lower.as_str()) {
        return ProcessZone::ExamCore;
    }

    // 7. Interactive Windows System & Hardware Driver Helpers
    if ESSENTIAL_WIN_SHELL_UX.contains(&exe_lower.as_str()) {
        return ProcessZone::ProtectedSystem;
    }

    if let Some(path) = full_path {
        let p_lower = path.to_string_lossy().to_ascii_lowercase();

        // WHQL Hardware Drivers in System32\DriverStore (Audio, GPU core, Wi-Fi, Touchpad)
        if p_lower.contains(r"c:\windows\system32\driverstore\") {
            return ProcessZone::ProtectedSystem;
        }

        // Binaries inside C:\Windows\ (System32, SysWOW64, SystemApps, ImmersiveControlPanel)
        if p_lower.starts_with(r"c:\windows\") {
            if CLOSABLE_WINDOWS_ACCESSORIES.contains(&exe_lower.as_str()) {
                return ProcessZone::ThirdPartyUserApp;
            }
            return ProcessZone::ProtectedSystem;
        }

        // Essential OEM Audio/Display/Touchpad driver helpers in Program Files
        let is_core_hw_driver_helper = [
            "nvdisplay.container.exe",
            "igfxem.exe",
            "igfxext.exe",
            "igfxtray.exe",
            "rtkauduservice64.exe",
            "ravbg64.exe",
            "syntpenh.exe",
            "syntphelper.exe",
            "etdctrl.exe",
            "etdctrlhelper.exe",
        ]
        .contains(&exe_lower.as_str());
        if is_core_hw_driver_helper {
            return ProcessZone::ProtectedSystem;
        }
    }

    // 8. Everything else in Interactive User Session (Browsers, Office, Chat, Games, Overlays, Cloud Sync, etc.)
    ProcessZone::ThirdPartyUserApp
}
