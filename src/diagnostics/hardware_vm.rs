use winreg::enums::*;
use winreg::RegKey;

use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_REMOTESESSION};

#[derive(Debug, Clone)]
pub struct HardwareCheckResult {
    pub is_remote_desktop_session: bool,
    pub is_guest_virtual_machine: bool,
    pub vm_vendor_detail: Option<String>,
    pub camera_mic_privacy_fixed: bool,
    pub compliant: bool,
    pub message: String,
}

/// Inspects hardware BIOS/Disk signatures to distinguish a genuine Guest Virtual Machine
/// (prohibited when `allowVirtualMachine = false`) from a physical Windows 10/11 PC that merely has WSL2/Hyper-V installed.
/// Also checks RDP session state and auto-enables Windows Camera/Microphone privacy permissions.
pub fn check_hardware_and_privacy(
    allow_virtual_machine: bool,
    allow_remediate: bool,
) -> HardwareCheckResult {
    let is_remote_desktop_session = unsafe { GetSystemMetrics(SM_REMOTESESSION) != 0 };
    let vm_vendor_detail = detect_guest_virtual_machine();
    let is_guest_virtual_machine = vm_vendor_detail.is_some();

    let camera_mic_privacy_fixed = if allow_remediate {
        ensure_camera_and_mic_privacy_allowed()
    } else {
        false
    };

    let compliant = !is_remote_desktop_session && (allow_virtual_machine || !is_guest_virtual_machine);

    let message = if is_remote_desktop_session {
        "Đang truy cập qua phiên Remote Desktop (RDP). Quy chế thi yêu cầu ngồi trực tiếp trên máy tính vật lý."
            .to_string()
    } else if !allow_virtual_machine && is_guest_virtual_machine {
        format!(
            "Phát hiện máy đang chạy bên trong Máy ảo ({}). Cấu hình đề thi không cho phép thi trên máy ảo.",
            vm_vendor_detail.as_deref().unwrap_or("Virtual Machine")
        )
    } else if camera_mic_privacy_fixed {
        "Máy tính vật lý hợp lệ. Đã tự động cấp quyền truy cập Camera & Microphone trong Windows."
            .to_string()
    } else {
        "Máy tính vật lý hợp lệ, quyền Camera & Microphone sẵn sàng.".to_string()
    };

    HardwareCheckResult {
        is_remote_desktop_session,
        is_guest_virtual_machine,
        vm_vendor_detail,
        camera_mic_privacy_fixed,
        compliant,
        message,
    }
}

fn detect_guest_virtual_machine() -> Option<String> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(bios) = hklm.open_subkey_with_flags(r"HARDWARE\DESCRIPTION\System\BIOS", KEY_READ) {
        let mfg: String = bios.get_value("SystemManufacturer").unwrap_or_default();
        let prod: String = bios.get_value("SystemProductName").unwrap_or_default();
        let board: String = bios.get_value("BaseBoardManufacturer").unwrap_or_default();

        let combined = format!("{} {} {}", mfg, prod, board).to_ascii_lowercase();

        let guest_markers = [
            ("vmware", "VMware Guest"),
            ("virtualbox", "Oracle VirtualBox"),
            ("vbox", "Oracle VirtualBox"),
            ("qemu", "QEMU/KVM"),
            ("kvm", "KVM Virtual Machine"),
            ("parallels", "Parallels Desktop"),
            ("xen", "Xen HVM"),
            ("bochs", "Bochs Emulator"),
        ];

        for (needle, label) in guest_markers {
            if combined.contains(needle) {
                return Some(label.to_string());
            }
        }

        // Hyper-V Guest VM specifically reports SystemManufacturer="Microsoft Corporation" AND SystemProductName="Virtual Machine"
        // (Physical Microsoft Surface laptops report "Surface Pro" / "Surface Laptop", NOT "Virtual Machine"!)
        if mfg.trim().eq_ignore_ascii_case("Microsoft Corporation")
            && prod.trim().eq_ignore_ascii_case("Virtual Machine")
        {
            return Some("Microsoft Hyper-V Guest VM".to_string());
        }
    }
    None
}

fn ensure_camera_and_mic_privacy_allowed() -> bool {
    let mut changed = false;
    let subpaths = [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam\NonPackaged",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone\NonPackaged",
    ];

    for root_id in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        let root = RegKey::predef(root_id);
        for sp in subpaths {
            if let Ok(key_ro) = root.open_subkey_with_flags(sp, KEY_READ) {
                let current: String = key_ro.get_value("Value").unwrap_or_default();
                if current.eq_ignore_ascii_case("Deny") {
                    if let Ok(key_rw) = root.open_subkey_with_flags(sp, KEY_WRITE) {
                        if key_rw.set_value("Value", &"Allow").is_ok() {
                            changed = true;
                        }
                    }
                }
            }
        }
    }
    changed
}
