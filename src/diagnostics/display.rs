use std::collections::HashSet;
use std::thread;
use std::time::Duration;

use windows::Win32::Devices::Display::{
    GetDisplayConfigBufferSizes, QueryDisplayConfig, SetDisplayConfig, DISPLAYCONFIG_MODE_INFO,
    DISPLAYCONFIG_OUTPUT_TECHNOLOGY_DISPLAYPORT_EMBEDDED, DISPLAYCONFIG_OUTPUT_TECHNOLOGY_INTERNAL,
    DISPLAYCONFIG_OUTPUT_TECHNOLOGY_LVDS, DISPLAYCONFIG_OUTPUT_TECHNOLOGY_UDI_EMBEDDED,
    DISPLAYCONFIG_PATH_INFO, QDC_ONLY_ACTIVE_PATHS, SDC_APPLY, SDC_TOPOLOGY_INTERNAL,
};

use crate::config::seb_parser::SebPolicy;

#[derive(Debug, Clone)]
pub struct DisplayCheckResult {
    pub internal_count: usize,
    pub external_count: usize,
    pub is_mirroring: bool,
    pub auto_switched_to_internal: bool,
    pub compliant: bool,
    pub message: String,
}

/// Checks active displays using the exact Win32 `QueryDisplayConfig` topology API that SEB 3.10.1 uses,
/// and automatically switches multi-monitor laptops to `PC Screen Only` (`SDC_TOPOLOGY_INTERNAL`) when prohibited!
pub fn check_and_fix_display_topology(
    policy: &SebPolicy,
    allow_remediate: bool,
) -> DisplayCheckResult {
    let (mut internal_count, mut external_count, mut is_mirroring) = query_active_display_counts();
    let mut auto_switched = false;

    let violates_policy = |int_c: usize, ext_c: usize, mirror: bool| -> bool {
        let total = int_c + ext_c;
        if total > policy.allowed_displays_max {
            return true;
        }
        if !policy.allow_display_mirroring && mirror {
            return true;
        }
        if policy.allowed_display_builtin_enforce && ext_c > 0 {
            return true;
        }
        false
    };

    if allow_remediate && violates_policy(internal_count, external_count, is_mirroring) {
        // Attempt Win+P -> "PC screen only" automatically!
        unsafe {
            let rc = SetDisplayConfig(None, None, SDC_TOPOLOGY_INTERNAL | SDC_APPLY);
            if rc == 0 {
                auto_switched = true;
                thread::sleep(Duration::from_millis(1200));
                let (i2, e2, m2) = query_active_display_counts();
                internal_count = i2;
                external_count = e2;
                is_mirroring = m2;
            }
        }
    }

    let compliant = !violates_policy(internal_count, external_count, is_mirroring);
    let message = if compliant {
        if auto_switched {
            format!(
                "Đã tự động ngắt xuất hình phụ (chuyển về 1 màn hình tích hợp duy nhất: {} nội bộ, {} ngoài).",
                internal_count, external_count
            )
        } else {
            format!(
                "Cấu hình màn hình hợp lệ ({} màn hình tích hợp, {} màn hình rời).",
                internal_count, external_count
            )
        }
    } else if policy.allowed_display_builtin_enforce && internal_count == 0 && external_count >= 1 {
        format!(
            "Phát hiện {} màn hình tích hợp và {} màn hình rời (Lỗi 6: Prohibited Display Configuration). Nếu dùng Laptop gập nắp cắm màn rời, vui lòng mở nắp Laptop và rút cáp HDMI/Type-C màn hình phụ.",
            internal_count, external_count
        )
    } else {
        format!(
            "Đang kết nối nhiều màn hình ({} nội bộ + {} màn rời). Vui lòng rút cáp màn hình phụ / máy chiếu trước khi vào thi.",
            internal_count, external_count
        )
    };

    DisplayCheckResult {
        internal_count,
        external_count,
        is_mirroring,
        auto_switched_to_internal: auto_switched,
        compliant,
        message,
    }
}

fn query_active_display_counts() -> (usize, usize, bool) {
    unsafe {
        let mut num_paths = 0u32;
        let mut num_modes = 0u32;
        if GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &mut num_paths, &mut num_modes)
            .is_err()
            || num_paths == 0
        {
            return (1, 0, false);
        }

        let mut paths = vec![DISPLAYCONFIG_PATH_INFO::default(); num_paths as usize];
        let mut modes = vec![DISPLAYCONFIG_MODE_INFO::default(); num_modes as usize];

        if QueryDisplayConfig(
            QDC_ONLY_ACTIVE_PATHS,
            &mut num_paths,
            paths.as_mut_ptr(),
            &mut num_modes,
            modes.as_mut_ptr(),
            None,
        )
        .is_err()
        {
            return (1, 0, false);
        }

        paths.truncate(num_paths as usize);

        let mut unique_targets: HashSet<(u32, i32, u32)> = HashSet::new();
        let mut unique_sources: HashSet<(u32, i32, u32)> = HashSet::new();
        let mut internal_count = 0usize;
        let mut external_count = 0usize;

        for p in &paths {
            let tgt_key = (
                p.targetInfo.adapterId.LowPart,
                p.targetInfo.adapterId.HighPart,
                p.targetInfo.id,
            );
            let src_key = (
                p.sourceInfo.adapterId.LowPart,
                p.sourceInfo.adapterId.HighPart,
                p.sourceInfo.id,
            );
            unique_sources.insert(src_key);

            if unique_targets.insert(tgt_key) {
                let tech = p.targetInfo.outputTechnology;
                let is_internal = tech == DISPLAYCONFIG_OUTPUT_TECHNOLOGY_INTERNAL
                    || tech == DISPLAYCONFIG_OUTPUT_TECHNOLOGY_DISPLAYPORT_EMBEDDED
                    || tech == DISPLAYCONFIG_OUTPUT_TECHNOLOGY_LVDS
                    || tech == DISPLAYCONFIG_OUTPUT_TECHNOLOGY_UDI_EMBEDDED;
                if is_internal {
                    internal_count += 1;
                } else {
                    external_count += 1;
                }
            }
        }

        let is_mirroring =
            unique_targets.len() > 1 && unique_sources.len() < unique_targets.len();
        (internal_count, external_count, is_mirroring)
    }
}
