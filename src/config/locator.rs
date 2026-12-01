use std::env;
use std::fs;
use std::path::{Path, PathBuf};

/// Default fallback paths specified for CMCU exam deployment.
pub const DEFAULT_SEB_CONFIG_PATH: &str = r"D:\Projects\StartSEB\SEB_VER4.2\CMCU_VER4.2.seb";
pub const DEFAULT_INSTALLER_PATH: &str =
    r"D:\Projects\StartSEB\SEB_VER4.2\SEB_3.10.1.864_SetupBundle.exe";
pub const PREFERRED_CONFIG_FILENAME: &str = "CMCU_VER4.2.seb";
pub const PREFERRED_INSTALLER_FILENAME: &str = "SEB_3.10.1.864_SetupBundle.exe";

#[derive(Debug, Clone)]
pub struct ResolvedAssets {
    pub seb_config_path: Option<PathBuf>,
    pub installer_path: Option<PathBuf>,
    pub sogou_installer_path: Option<PathBuf>,
    pub is_running_inside_temp_archive: bool,
    pub exe_dir: PathBuf,
}

#[derive(Debug, Clone, Default)]
pub struct CliOverrides {
    pub config_path: Option<PathBuf>,
    pub installer_path: Option<PathBuf>,
    pub diagnose_only: bool,
    pub restore_services_only: bool,
    pub no_elevate: bool,
    pub resumed_from_reboot: bool,
}

impl CliOverrides {
    pub fn from_env() -> Self {
        let mut out = CliOverrides::default();
        let args: Vec<String> = env::args().skip(1).collect();
        let mut idx = 0;
        while idx < args.len() {
            match args[idx].as_str() {
                "--config" | "-c" => {
                    if let Some(val) = args.get(idx + 1) {
                        out.config_path = Some(PathBuf::from(val));
                        idx += 1;
                    }
                }
                "--installer" | "-i" => {
                    if let Some(val) = args.get(idx + 1) {
                        out.installer_path = Some(PathBuf::from(val));
                        idx += 1;
                    }
                }
                "--diagnose" | "--check-only" => {
                    out.diagnose_only = true;
                }
                "--restore-services" => {
                    out.restore_services_only = true;
                }
                "--no-elevate" => {
                    out.no_elevate = true;
                }
                "--resumed-reboot" => {
                    out.resumed_from_reboot = true;
                }
                other => {
                    // Support dragging and dropping a .seb file directly onto StartSEB.exe
                    if other.to_ascii_lowercase().ends_with(".seb") && out.config_path.is_none() {
                        out.config_path = Some(PathBuf::from(other));
                    }
                }
            }
            idx += 1;
        }
        out
    }
}

pub fn locate_assets(overrides: &CliOverrides) -> ResolvedAssets {
    let exe_path = env::current_exe().unwrap_or_else(|_| PathBuf::from("."));
    let exe_dir = exe_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));

    let is_running_inside_temp_archive = detect_temp_archive_execution(&exe_dir);

    let mut search_dirs: Vec<PathBuf> = Vec::new();
    push_candidate_dirs(&mut search_dirs, &exe_dir);

    if let Ok(cwd) = env::current_dir() {
        push_candidate_dirs(&mut search_dirs, &cwd);
    }

    // Walk up 2 parent levels (handles target\release\StartSEB.exe or nested subfolders)
    let mut ancestor = exe_dir.parent();
    for _ in 0..2 {
        if let Some(parent) = ancestor {
            push_candidate_dirs(&mut search_dirs, parent);
            ancestor = parent.parent();
        }
    }

    // Explicit fallback directory on D:\Projects\StartSEB\SEB_VER4.2
    let explicit_dir = PathBuf::from(r"D:\Projects\StartSEB\SEB_VER4.2");
    if !search_dirs.contains(&explicit_dir) {
        search_dirs.push(explicit_dir);
    }

    let seb_config_path = overrides
        .config_path
        .clone()
        .filter(|p| p.is_file())
        .or_else(|| find_seb_config(&search_dirs))
        .or_else(|| {
            let p = PathBuf::from(DEFAULT_SEB_CONFIG_PATH);
            p.is_file().then_some(p)
        });

    let installer_path = overrides
        .installer_path
        .clone()
        .filter(|p| p.is_file())
        .or_else(|| find_seb_installer(&search_dirs))
        .or_else(|| {
            let p = PathBuf::from(DEFAULT_INSTALLER_PATH);
            p.is_file().then_some(p)
        });

    let sogou_installer_path = find_sogou_installer(&search_dirs);

    ResolvedAssets {
        seb_config_path,
        installer_path,
        sogou_installer_path,
        is_running_inside_temp_archive,
        exe_dir,
    }
}

fn push_candidate_dirs(list: &mut Vec<PathBuf>, base: &Path) {
    if !base.exists() {
        return;
    }
    let canonical_or_raw = base.to_path_buf();
    if !list.contains(&canonical_or_raw) {
        list.push(canonical_or_raw);
    }

    let preferred_sub = base.join("SEB_VER4.2");
    if preferred_sub.is_dir() && !list.contains(&preferred_sub) {
        list.push(preferred_sub);
    }

    // Also discover any SEB* subdirectories (future-proof for SEB_VER4.3, SEB_VER5.0, etc.)
    if let Ok(entries) = fs::read_dir(base) {
        let mut seb_subdirs: Vec<PathBuf> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.is_dir()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|s| s.to_ascii_uppercase().starts_with("SEB"))
                        .unwrap_or(false)
            })
            .collect();
        // Sort descending so higher version folders come first
        seb_subdirs.sort_by(|a, b| b.cmp(a));
        for sub in seb_subdirs {
            if !list.contains(&sub) {
                list.push(sub);
            }
        }
    }
}

fn find_seb_config(dirs: &[PathBuf]) -> Option<PathBuf> {
    // Pass 1: exact match for CMCU_VER4.2.seb
    for dir in dirs {
        let exact = dir.join(PREFERRED_CONFIG_FILENAME);
        if exact.is_file() {
            return Some(exact);
        }
    }

    // Pass 2: any *.seb file (preferring CMCU*.seb, newest modified first)
    let mut candidates: Vec<PathBuf> = Vec::new();
    for dir in dirs {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file()
                    && path
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.eq_ignore_ascii_case("seb"))
                        .unwrap_or(false)
                {
                    candidates.push(path);
                }
            }
        }
    }

    candidates.sort_by(|a, b| {
        let a_cmcu = a
            .file_name()
            .and_then(|n| n.to_str())
            .map(|s| s.to_ascii_uppercase().starts_with("CMCU"))
            .unwrap_or(false);
        let b_cmcu = b
            .file_name()
            .and_then(|n| n.to_str())
            .map(|s| s.to_ascii_uppercase().starts_with("CMCU"))
            .unwrap_or(false);
        b_cmcu.cmp(&a_cmcu).then_with(|| {
            let ma = fs::metadata(a).and_then(|m| m.modified()).ok();
            let mb = fs::metadata(b).and_then(|m| m.modified()).ok();
            mb.cmp(&ma)
        })
    });

    candidates.into_iter().next()
}

fn find_seb_installer(dirs: &[PathBuf]) -> Option<PathBuf> {
    // Pass 1: exact match for SEB_3.10.1.864_SetupBundle.exe
    for dir in dirs {
        let exact = dir.join(PREFERRED_INSTALLER_FILENAME);
        if exact.is_file() {
            return Some(exact);
        }
    }

    // Pass 2: any *SetupBundle*.exe or SEB*Setup*.exe
    let mut candidates: Vec<PathBuf> = Vec::new();
    for dir in dirs {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let lower = name.to_ascii_lowercase();
                if lower.ends_with(".exe")
                    && (lower.contains("setupbundle")
                        || (lower.starts_with("seb_") && lower.contains("setup")))
                {
                    candidates.push(path);
                }
            }
        }
    }

    candidates.sort_by(|a, b| {
        let ma = fs::metadata(a).and_then(|m| m.modified()).ok();
        let mb = fs::metadata(b).and_then(|m| m.modified()).ok();
        mb.cmp(&ma)
    });

    candidates.into_iter().next()
}

fn find_sogou_installer(dirs: &[PathBuf]) -> Option<PathBuf> {
    for dir in dirs {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    let lower = name.to_ascii_lowercase();
                    if lower.starts_with("sogou_pinyin") && lower.ends_with(".exe") {
                        return Some(path);
                    }
                }
            }
        }
    }
    None
}

fn detect_temp_archive_execution(exe_dir: &Path) -> bool {
    let path_lower = exe_dir.to_string_lossy().to_ascii_lowercase();
    if !path_lower.contains(r"\temp\") && !path_lower.contains(r"\appdata\local\temp") {
        return false;
    }
    // Common archive temporary folder markers created by Explorer ZIP, WinRAR, 7-Zip, WinZip
    let markers = [
        r"\temp1_",
        r"\temp2_",
        r"\temp3_",
        r"\rar$ex",
        r"\7zo",
        r"\7z",
        r"\wz",
        ".zip",
        ".rar",
    ];
    markers.iter().any(|m| path_lower.contains(m))
}
