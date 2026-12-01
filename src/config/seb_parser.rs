use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{Cursor, Read};
use std::path::Path;

use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub struct ProhibitedProcessRule {
    pub executable: String,
    pub original_name: Option<String>,
    pub strong_kill: bool,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct SebPolicy {
    pub sha256_hex: String,
    pub file_size_bytes: u64,
    pub is_encrypted: bool,
    pub start_url: String,
    pub originator_version: String,
    pub prohibited_processes: Vec<ProhibitedProcessRule>,
    /// Normalized lowercase process names (both with and without `.exe` normalized to `.exe` + raw)
    pub prohibited_lookup: HashSet<String>,
    /// Normalized lowercase permitted process names
    pub permitted_lookup: HashSet<String>,
    pub allow_virtual_machine: bool,
    pub allow_screen_sharing: bool,
    pub allowed_displays_max: usize,
    pub allowed_display_builtin_enforce: bool,
    pub allow_display_mirroring: bool,
    pub seb_service_ignore: bool,
    pub kill_explorer_shell: bool,
    pub create_new_desktop: bool,
}

#[derive(Debug)]
pub enum SebParseError {
    IoError(String),
    EmptyOrTooSmall(usize),
    HtmlMasqueradingAsSeb,
    CorruptGzip(String),
    InvalidPlist(String),
}

impl fmt::Display for SebParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SebParseError::IoError(msg) => write!(f, "Không thể đọc tệp cấu hình .seb: {}", msg),
            SebParseError::EmptyOrTooSmall(sz) => write!(
                f,
                "Tệp .seb bị hỏng hoặc rỗng (dung lượng chỉ {} byte). Vui lòng tải lại bộ đề thi từ Trường.",
                sz
            ),
            SebParseError::HtmlMasqueradingAsSeb => write!(
                f,
                "Tệp .seb thực chất là trang web HTML bị tải lỗi hoặc tự đổi đuôi (Lỗi 1). Vui lòng tải lại đúng tệp gốc từ https://seb.cmcu.edu.vn."
            ),
            SebParseError::CorruptGzip(msg) => {
                write!(f, "Dữ liệu nén trong tệp .seb bị lỗi: {}", msg)
            }
            SebParseError::InvalidPlist(msg) => {
                write!(f, "Cấu trúc XML/Plist của tệp .seb không hợp lệ: {}", msg)
            }
        }
    }
}

/// Baseline prohibited executables extracted from CMCU_VER4.2.seb + SEB standard Windows rules.
/// Used both as a fallback if a future .seb file is password-encrypted (`pswd`/`pkhs`) and
/// merged with whatever dynamic rules are read from the .seb file.
const BASELINE_CMCU_PROHIBITED: &[&str] = &[
    "ultraviewer_service.exe",
    "ultraviewer_desktop.exe",
    "ultraview.exe",
    "anydesk.exe",
    "teamviewer.exe",
    "teamviewer_service.exe",
    "tv_w32.exe",
    "tv_x64.exe",
    "rustdesk.exe",
    "zalo.exe",
    "zalocall.exe",
    "telegram.exe",
    "discord.exe",
    "discordcanary.exe",
    "discordptb.exe",
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "coccoc.exe",
    "browser.exe",
    "opera.exe",
    "brave.exe",
    "vivaldi.exe",
    "chromium.exe",
    "ucbrowser.exe",
    "slimjet.exe",
    "obs64.exe",
    "obs32.exe",
    "camtasia.exe",
    "camrecorder.exe",
    "snippingtool.exe",
    "screenclippinghost.exe",
    "snipaste.exe",
    "vmcompute.exe",
    "vmware.exe",
    "vmplayer.exe",
    "virtualbox.exe",
    "vboxservice.exe",
    "vboxsvc.exe",
    "vboxtray.exe",
    "docker.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wt.exe",
    "copilot.exe",
    "copilotchat.exe",
    "copilotbar.exe",
    "teams.exe",
    "ms-teams.exe",
    "zoom.exe",
    "skype.exe",
    "skypeapp.exe",
    "skypehost.exe",
    "slack.exe",
    "messenger.exe",
    "whatsapp.exe",
    "viber.exe",
    "wechat.exe",
    "line.exe",
    "remoting_host.exe",
    "chromoting.exe",
    "rpcservice.exe",
    "rpcsuite.exe",
    "remotepcdesktop.exe",
    "pcmontask.exe",
    "pcmonitorsrv.exe",
    "srserver.exe",
    "strwinclt.exe",
    "aeroadmin.exe",
    "aa_v3.exe",
    "radmin.exe",
    "vncserver.exe",
    "vncviewer.exe",
    "vncserverui.exe",
    "splashtop.exe",
    "zohoassist.exe",
    "deskin.exe",
    "remotely.exe",
    "remotely.agent.exe",
    "remotely.desktop.exe",
    "msra.exe",
    "sethc.exe",
    "vpnui.exe",
    "vpnagent.exe",
    "wireguard.exe",
    "psiphon.exe",
    "outline.exe",
    "vpnclient_x64.exe",
];

pub fn parse_seb_file(path: &Path) -> Result<SebPolicy, SebParseError> {
    // Strictly READ-ONLY: never touch or mutate the .seb file on disk so Browser Exam Key stays intact!
    let raw_bytes = fs::read(path).map_err(|e| SebParseError::IoError(e.to_string()))?;
    parse_seb_bytes(&raw_bytes)
}

pub fn parse_seb_bytes(raw_bytes: &[u8]) -> Result<SebPolicy, SebParseError> {
    if raw_bytes.len() < 32 {
        return Err(SebParseError::EmptyOrTooSmall(raw_bytes.len()));
    }

    let mut hasher = Sha256::new();
    hasher.update(raw_bytes);
    let sha256_hex = format!("{:x}", hasher.finalize());

    // Strip UTF-8 BOM if present when checking text headers
    let trimmed = if raw_bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        &raw_bytes[3..]
    } else {
        raw_bytes
    };

    // Detect Lỗi 1: HTML web page accidentally downloaded / renamed to .seb
    let head_ascii = String::from_utf8_lossy(&trimmed[..trimmed.len().min(512)]).to_ascii_lowercase();
    if head_ascii.trim_start().starts_with("<!doctype html")
        || head_ascii.trim_start().starts_with("<html")
        || head_ascii.contains("<head>") && head_ascii.contains("<body")
    {
        return Err(SebParseError::HtmlMasqueradingAsSeb);
    }

    // Case 1: GZip-compressed .seb container (`0x1F 0x8B`)
    if raw_bytes.starts_with(&[0x1F, 0x8B]) {
        let outer = gunzip_bytes(raw_bytes)?;
        if outer.len() < 4 {
            return Err(SebParseError::CorruptGzip(
                "Gói giải nén .seb nhỏ hơn 4 byte".to_string(),
            ));
        }
        let prefix = &outer[..4];
        match prefix {
            b"plnd" => {
                let payload = &outer[4..];
                let plist_bytes = if payload.starts_with(&[0x1F, 0x8B]) {
                    gunzip_bytes(payload)?
                } else {
                    payload.to_vec()
                };
                return parse_plist_payload(&plist_bytes, sha256_hex, raw_bytes.len() as u64);
            }
            b"pswd" | b"pkhs" | b"pksc" | b"pwcc" | b"phsk" => {
                // Encrypted .seb container: return safe fallback policy with baseline CMCU prohibited list
                return Ok(build_encrypted_fallback_policy(
                    sha256_hex,
                    raw_bytes.len() as u64,
                ));
            }
            _ => {
                // Raw gzipped XML or binary plist without 4-char SEB prefix
                return parse_plist_payload(&outer, sha256_hex, raw_bytes.len() as u64);
            }
        }
    }

    // Case 2: Uncompressed SEB prefix `plnd`
    if trimmed.starts_with(b"plnd") && trimmed.len() > 4 {
        let payload = &trimmed[4..];
        let plist_bytes = if payload.starts_with(&[0x1F, 0x8B]) {
            gunzip_bytes(payload)?
        } else {
            payload.to_vec()
        };
        return parse_plist_payload(&plist_bytes, sha256_hex, raw_bytes.len() as u64);
    }

    // Case 3: Encrypted raw prefix (`pswd` / `pkhs`)
    if trimmed.starts_with(b"pswd")
        || trimmed.starts_with(b"pkhs")
        || trimmed.starts_with(b"pwcc")
    {
        return Ok(build_encrypted_fallback_policy(
            sha256_hex,
            raw_bytes.len() as u64,
        ));
    }

    // Case 4: Plain XML Plist (`<?xml ...><plist>`) or Apple Binary Plist (`bplist00`)
    parse_plist_payload(raw_bytes, sha256_hex, raw_bytes.len() as u64)
}

fn gunzip_bytes(input: &[u8]) -> Result<Vec<u8>, SebParseError> {
    let mut decoder = GzDecoder::new(Cursor::new(input));
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|e| SebParseError::CorruptGzip(e.to_string()))?;
    Ok(out)
}

fn parse_plist_payload(
    plist_bytes: &[u8],
    sha256_hex: String,
    file_size_bytes: u64,
) -> Result<SebPolicy, SebParseError> {
    let value = plist::Value::from_reader(Cursor::new(plist_bytes))
        .map_err(|e| SebParseError::InvalidPlist(e.to_string()))?;

    let dict = value.as_dictionary().ok_or_else(|| {
        SebParseError::InvalidPlist("Gốc của tệp .seb không phải kiểu Dictionary".to_string())
    })?;

    let start_url = dict
        .get("startURL")
        .and_then(|v| v.as_string())
        .unwrap_or("https://itest.cmcu.edu.vn/")
        .trim()
        .to_string();

    let originator_version = dict
        .get("originatorVersion")
        .and_then(|v| v.as_string())
        .unwrap_or("")
        .to_string();

    let allow_virtual_machine = dict
        .get("allowVirtualMachine")
        .and_then(|v| v.as_boolean())
        .unwrap_or(false);

    let allow_screen_sharing = dict
        .get("allowScreenSharing")
        .and_then(|v| v.as_boolean())
        .unwrap_or(false);

    let allowed_displays_max = dict
        .get("allowedDisplaysMaxNumber")
        .and_then(|v| v.as_signed_integer())
        .map(|n| n.max(1) as usize)
        .unwrap_or(1);

    let allowed_display_builtin_enforce = dict
        .get("allowedDisplayBuiltinEnforce")
        .and_then(|v| v.as_boolean())
        .unwrap_or(false);

    let allow_display_mirroring = dict
        .get("allowDisplayMirroring")
        .and_then(|v| v.as_boolean())
        .unwrap_or(false);

    let seb_service_ignore = dict
        .get("sebServiceIgnore")
        .and_then(|v| v.as_boolean())
        .unwrap_or(false);

    let kill_explorer_shell = dict
        .get("killExplorerShell")
        .and_then(|v| v.as_boolean())
        .unwrap_or(false);

    let create_new_desktop = dict
        .get("createNewDesktop")
        .and_then(|v| v.as_boolean())
        .unwrap_or(true);

    // Parse permittedProcesses
    let mut permitted_lookup = HashSet::new();
    if let Some(arr) = dict.get("permittedProcesses").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(d) = item.as_dictionary() {
                let active = d.get("active").and_then(|v| v.as_boolean()).unwrap_or(true);
                let os = d.get("os").and_then(|v| v.as_signed_integer()).unwrap_or(1);
                if !active || os != 1 {
                    continue;
                }
                if let Some(exec) = d.get("executable").and_then(|v| v.as_string()) {
                    insert_normalized_names(&mut permitted_lookup, exec);
                }
                if let Some(orig) = d.get("originalName").and_then(|v| v.as_string()) {
                    insert_normalized_names(&mut permitted_lookup, orig);
                }
            }
        }
    }

    // Parse prohibitedProcesses dynamically from .seb
    let mut rules_by_key: HashMap<String, ProhibitedProcessRule> = HashMap::new();
    let mut prohibited_lookup: HashSet<String> = HashSet::new();

    if let Some(arr) = dict.get("prohibitedProcesses").and_then(|v| v.as_array()) {
        for item in arr {
            let Some(d) = item.as_dictionary() else {
                continue;
            };
            let active = d.get("active").and_then(|v| v.as_boolean()).unwrap_or(true);
            // In SEB config, os == 1 means Windows (0 == macOS)
            let os = d.get("os").and_then(|v| v.as_signed_integer()).unwrap_or(1);
            if !active || os != 1 {
                continue;
            }

            let exec = d
                .get("executable")
                .and_then(|v| v.as_string())
                .unwrap_or("")
                .trim();
            let orig = d
                .get("originalName")
                .and_then(|v| v.as_string())
                .unwrap_or("")
                .trim();
            let strong_kill = d
                .get("strongKill")
                .and_then(|v| v.as_boolean())
                .unwrap_or(false);
            let description = d
                .get("description")
                .and_then(|v| v.as_string())
                .unwrap_or("")
                .trim()
                .to_string();

            if exec.is_empty() && orig.is_empty() {
                continue;
            }

            insert_normalized_names(&mut prohibited_lookup, exec);
            insert_normalized_names(&mut prohibited_lookup, orig);

            let primary = if !exec.is_empty() { exec } else { orig };
            let key = normalize_exe_name(primary);
            let entry = rules_by_key
                .entry(key)
                .or_insert_with(|| ProhibitedProcessRule {
                    executable: primary.to_string(),
                    original_name: (!orig.is_empty()).then(|| orig.to_string()),
                    strong_kill,
                    description,
                });
            if strong_kill {
                entry.strong_kill = true;
            }
            if entry.original_name.is_none() && !orig.is_empty() {
                entry.original_name = Some(orig.to_string());
            }
        }
    }

    // Also include essential service siblings (e.g. if TeamViewer.exe is prohibited, TeamViewer_Service.exe must also stop)
    expand_companion_prohibited_names(&mut prohibited_lookup);

    let mut prohibited_processes: Vec<ProhibitedProcessRule> = rules_by_key.into_values().collect();
    prohibited_processes.sort_by(|a, b| {
        a.executable
            .to_ascii_lowercase()
            .cmp(&b.executable.to_ascii_lowercase())
    });

    Ok(SebPolicy {
        sha256_hex,
        file_size_bytes,
        is_encrypted: false,
        start_url,
        originator_version,
        prohibited_processes,
        prohibited_lookup,
        permitted_lookup,
        allow_virtual_machine,
        allow_screen_sharing,
        allowed_displays_max,
        allowed_display_builtin_enforce,
        allow_display_mirroring,
        seb_service_ignore,
        kill_explorer_shell,
        create_new_desktop,
    })
}

fn build_encrypted_fallback_policy(sha256_hex: String, file_size_bytes: u64) -> SebPolicy {
    let mut prohibited_lookup = HashSet::new();
    let mut prohibited_processes = Vec::new();

    for &name in BASELINE_CMCU_PROHIBITED {
        insert_normalized_names(&mut prohibited_lookup, name);
        prohibited_processes.push(ProhibitedProcessRule {
            executable: name.to_string(),
            original_name: Some(name.to_string()),
            strong_kill: true,
            description: "CMCU/SEB Baseline".to_string(),
        });
    }
    expand_companion_prohibited_names(&mut prohibited_lookup);

    SebPolicy {
        sha256_hex,
        file_size_bytes,
        is_encrypted: true,
        start_url: "https://itest.cmcu.edu.vn/".to_string(),
        originator_version: "Encrypted_SEB".to_string(),
        prohibited_processes,
        prohibited_lookup,
        permitted_lookup: HashSet::new(),
        allow_virtual_machine: false,
        allow_screen_sharing: false,
        allowed_displays_max: 1,
        allowed_display_builtin_enforce: true,
        allow_display_mirroring: false,
        seb_service_ignore: false,
        kill_explorer_shell: false,
        create_new_desktop: true,
    }
}

pub fn normalize_exe_name(raw: &str) -> String {
    let s = raw
        .trim()
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(raw.trim())
        .to_ascii_lowercase();
    if s.is_empty() || s.starts_with('.') {
        return s;
    }
    if s.ends_with(".exe") {
        s
    } else {
        format!("{}.exe", s)
    }
}

fn insert_normalized_names(set: &mut HashSet<String>, raw: &str) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('.') {
        return;
    }
    let base = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    if base.is_empty() {
        return;
    }
    set.insert(base.clone());
    if !base.ends_with(".exe") {
        set.insert(format!("{}.exe", base));
    } else if let Some(stem) = base.strip_suffix(".exe") {
        if !stem.is_empty() {
            set.insert(stem.to_string());
        }
    }
}

/// Ensures companion background services/helpers of prohibited apps are also caught.
/// For instance, UltraViewer spawns both `UltraViewer_Desktop.exe` and `UltraViewer_Service.exe`;
/// TeamViewer spawns `TeamViewer_Service.exe`, `tv_w32.exe`, `tv_x64.exe`;
/// PowerShell Core spawns `pwsh.exe` alongside `powershell.exe`.
fn expand_companion_prohibited_names(set: &mut HashSet<String>) {
    let companions: &[(&str, &[&str])] = &[
        (
            "ultraviewer_service.exe",
            &["ultraviewer_desktop.exe", "ultraview.exe", "uv_x64.exe"],
        ),
        (
            "ultraview.exe",
            &[
                "ultraviewer_service.exe",
                "ultraviewer_desktop.exe",
                "uv_x64.exe",
            ],
        ),
        (
            "teamviewer.exe",
            &["teamviewer_service.exe", "tv_w32.exe", "tv_x64.exe"],
        ),
        ("powershell.exe", &["pwsh.exe"]),
        ("snippingtool.exe", &["screenclippinghost.exe"]),
        ("zalo.exe", &["zalocall.exe", "zalocap.exe"]),
        (
            "docker.exe",
            &[
                "docker desktop.exe",
                "com.docker.backend.exe",
                "com.docker.build.exe",
                "com.docker.service",
            ],
        ),
    ];

    let snapshot = set.clone();
    for (trigger, extras) in companions {
        if snapshot.contains(*trigger) {
            for extra in *extras {
                insert_normalized_names(set, extra);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn parses_real_cmcu_ver4_2_seb_config() {
        let seb_path = PathBuf::from(r"D:\Projects\StartSEB\SEB_VER4.2\CMCU_VER4.2.seb");
        if !seb_path.exists() {
            return;
        }
        let policy = parse_seb_file(&seb_path).expect("CMCU_VER4.2.seb must parse cleanly");
        assert!(!policy.is_encrypted);
        assert_eq!(policy.start_url, "https://itest.cmcu.edu.vn/");
        assert!(!policy.allow_virtual_machine);
        assert!(!policy.allow_screen_sharing);
        assert_eq!(policy.allowed_displays_max, 1);
        assert!(policy.allowed_display_builtin_enforce);
        assert!(!policy.allow_display_mirroring);
        assert!(policy.prohibited_processes.len() >= 150);

        // Verify critical prohibited entries from CMCU_VER4.2.seb
        for expected in [
            "ultraviewer_service.exe",
            "ultraviewer_desktop.exe",
            "vmcompute.exe",
            "zalo.exe",
            "cmd.exe",
            "powershell.exe",
            "pwsh.exe",
            "wt.exe",
            "chrome.exe",
            "msedge.exe",
            "coccoc.exe",
            "anydesk.exe",
            "teamviewer.exe",
            "teamviewer_service.exe",
            "copilot.exe",
            "snippingtool.exe",
        ] {
            assert!(
                policy.prohibited_lookup.contains(expected),
                "Expected '{}' to be in prohibited_lookup",
                expected
            );
        }
    }

    #[test]
    fn rejects_html_masquerading_as_seb() {
        let fake_html = b"<!DOCTYPE html><html><head><title>Error</title></head><body>404 Not Found</body></html>";
        let err = parse_seb_bytes(fake_html).unwrap_err();
        assert!(matches!(err, SebParseError::HtmlMasqueradingAsSeb));
    }
}
