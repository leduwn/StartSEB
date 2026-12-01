use std::path::PathBuf;

use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, keybd_event, KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, VK_NUMLOCK,
};

use crate::config::seb_parser::SebPolicy;
use crate::win32_util::from_wide_slice;

#[derive(Debug, Clone)]
pub struct InputMethodReport {
    pub numlock_enabled_now: bool,
    pub running_ime: Option<String>,
    pub unikey_binary_on_disk: Option<PathBuf>,
}

/// Ensures `NumLock` is turned ON (solving Lỗi 7 numeric keypad issue in PDF)
/// and inspects active Vietnamese / Chinese input methods (`UniKey`, `EVKey`, `Sogou Pinyin`).
pub fn check_and_prepare_input_methods(
    policy: &SebPolicy,
    allow_remediate: bool,
) -> InputMethodReport {
    let mut numlock_on = is_numlock_on();
    if allow_remediate && !numlock_on {
        enable_numlock();
        numlock_on = is_numlock_on();
    }

    let running_ime = detect_running_allowed_ime(policy);
    let unikey_binary_on_disk = find_installed_unikey_or_evkey();

    InputMethodReport {
        numlock_enabled_now: numlock_on,
        running_ime,
        unikey_binary_on_disk,
    }
}

fn is_numlock_on() -> bool {
    unsafe { (GetKeyState(VK_NUMLOCK.0 as i32) & 0x0001) != 0 }
}

fn enable_numlock() {
    unsafe {
        if (GetKeyState(VK_NUMLOCK.0 as i32) & 0x0001) == 0 {
            keybd_event(VK_NUMLOCK.0 as u8, 0x45, KEYEVENTF_EXTENDEDKEY, 0);
            keybd_event(
                VK_NUMLOCK.0 as u8,
                0x45,
                KEYEVENTF_EXTENDEDKEY | KEYEVENTF_KEYUP,
                0,
            );
        }
    }
}

fn detect_running_allowed_ime(policy: &SebPolicy) -> Option<String> {
    let imes = [
        ("unikeynt.exe", "UniKey"),
        ("unikey.exe", "UniKey"),
        ("evkey64.exe", "EVKey (64-bit)"),
        ("evkey32.exe", "EVKey (32-bit)"),
        ("sogoucloud.exe", "Sogou Pinyin"),
    ];

    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return None;
        };
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        let mut found = None;
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let exe = from_wide_slice(&entry.szExeFile).to_ascii_lowercase();
                for &(proc_name, label) in &imes {
                    if exe == proc_name && !policy.prohibited_lookup.contains(proc_name) {
                        found = Some(label.to_string());
                        break;
                    }
                }
                if found.is_some() || Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
        found
    }
}

fn find_installed_unikey_or_evkey() -> Option<PathBuf> {
    let mut candidates = vec![
        PathBuf::from(r"C:\Program Files\UniKey\UniKeyNT.exe"),
        PathBuf::from(r"C:\Program Files (x86)\UniKey\UniKeyNT.exe"),
        PathBuf::from(r"C:\UniKey\UniKeyNT.exe"),
        PathBuf::from(r"C:\Program Files\EVKey\EVKey64.exe"),
    ];
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        candidates.push(PathBuf::from(&local).join(r"Programs\EVKey\EVKey64.exe"));
        candidates.push(PathBuf::from(&local).join(r"UniKey\UniKeyNT.exe"));
    }
    candidates.into_iter().find(|p| p.is_file())
}
