use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use windows::core::PCWSTR;
use windows::Win32::Foundation::SYSTEMTIME;
use windows::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_INCLUDE_PREFIX, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
    WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
    WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER,
    WINHTTP_QUERY_STATUS_CODE,
};
use windows::Win32::Networking::WinSock::AF_UNSPEC;
use windows::Win32::System::SystemInformation::SetSystemTime;

use crate::win32_util::{enable_privilege, is_process_elevated, to_wide};

#[derive(Debug, Clone)]
pub struct NetworkTimeReport {
    pub has_valid_physical_mac_adapter: bool,
    pub active_adapter_summary: String,
    pub clock_was_skewed_and_fixed: bool,
    pub exam_portal_reachable: bool,
    pub http_status_code: Option<u32>,
    pub message: String,
}

/// 1. Verifies at least one non-loopback, non-tunnel adapter is `Up` with a valid MAC address
///    (preventing SEB 3.10.1's `Fatal Error: Sequence contains no elements` in `InitializeMacAddress()` - Lỗi 8A PDF).
/// 2. Checks system UTC clock against HTTP `Date` headers and auto-corrects clock drift > 2 minutes via `SetSystemTime`
///    (preventing `NET::ERR_CERT_DATE_INVALID` - Lỗi 8 PDF).
/// 3. Verifies Windows native TLS/HTTPS connectivity to `start_url` (`https://itest.cmcu.edu.vn/`).
pub fn check_network_mac_and_sync_clock(
    start_url: &str,
    allow_remediate: bool,
) -> NetworkTimeReport {
    let (has_mac, adapter_summary) = check_active_mac_adapters();
    if !has_mac {
        return NetworkTimeReport {
            has_valid_physical_mac_adapter: false,
            active_adapter_summary: adapter_summary,
            clock_was_skewed_and_fixed: false,
            exam_portal_reachable: false,
            http_status_code: None,
            message: "Chưa phát hiện kết nối mạng Wi-Fi hoặc dây LAN đang hoạt động (sẽ gây lỗi Sequence contains no elements khi mở SEB). Vui lòng kết nối Wi-Fi/Ethernet ổn định.".to_string(),
        };
    }

    let host = extract_host_from_url(start_url).unwrap_or("itest.cmcu.edu.vn");

    // Step 1: Test HTTPS to exam portal directly via Windows WinHTTP
    let mut status_opt = probe_https_portal(host);
    let mut clock_fixed = false;

    // Step 2: Check UTC clock via plain HTTP Date header (works even if CMOS battery died and year is 2010!)
    if let Some(server_epoch_secs) = fetch_plain_http_utc_epoch() {
        let local_epoch_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let diff = server_epoch_secs.abs_diff(local_epoch_secs);

        if diff > 120 && allow_remediate && is_process_elevated() {
            let st = epoch_secs_to_systemtime(server_epoch_secs);
            let _ = enable_privilege("SeSystemtimePrivilege");
            unsafe {
                if SetSystemTime(&st).is_ok() {
                    clock_fixed = true;
                    // Re-test HTTPS portal now that system clock matches real UTC time!
                    if status_opt.is_none() {
                        status_opt = probe_https_portal(host);
                    }
                }
            }
        }
    }

    let exam_portal_reachable = status_opt.is_some();
    let message = match (exam_portal_reachable, clock_fixed) {
        (true, true) => format!(
            "Mạng ổn định ({}), đã tự động đồng bộ lại đồng hồ hệ thống và kết nối thành công tới {} (HTTP {}).",
            adapter_summary,
            host,
            status_opt.unwrap_or(200)
        ),
        (true, false) => format!(
            "Kết nối mạng ({}) và máy chủ thi {} hoạt động tốt (HTTP {}).",
            adapter_summary,
            host,
            status_opt.unwrap_or(200)
        ),
        (false, _) => format!(
            "Card mạng ({}) đã bật nhưng chưa phản hồi từ {}. Vui lòng kiểm tra Internet hoặc tắt VPN trước khi đăng nhập.",
            adapter_summary, host
        ),
    };

    NetworkTimeReport {
        has_valid_physical_mac_adapter: true,
        active_adapter_summary: adapter_summary,
        clock_was_skewed_and_fixed: clock_fixed,
        exam_portal_reachable,
        http_status_code: status_opt,
        message,
    }
}

/// Replicates SEB 3.10.1's `NetworkInterface.GetAllNetworkInterfaces()` check so we catch `Sequence contains no elements` early.
fn check_active_mac_adapters() -> (bool, String) {
    unsafe {
        let mut buf_len = 16384u32;
        let mut buffer = vec![0u8; buf_len as usize];

        let mut ret = GetAdaptersAddresses(
            AF_UNSPEC.0 as u32,
            GAA_FLAG_INCLUDE_PREFIX,
            None,
            Some(buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
            &mut buf_len,
        );

        if ret == 111 {
            // ERROR_BUFFER_OVERFLOW
            buffer.resize(buf_len as usize, 0);
            ret = GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                GAA_FLAG_INCLUDE_PREFIX,
                None,
                Some(buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut buf_len,
            );
        }

        if ret != 0 {
            return (false, "Không đọc được danh sách card mạng".to_string());
        }

        let mut curr = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        let mut valid_names: Vec<String> = Vec::new();

        while !curr.is_null() {
            let adapter = &*curr;
            let is_up = adapter.OperStatus == IfOperStatusUp;
            let not_loopback_or_tunnel = adapter.IfType != IF_TYPE_SOFTWARE_LOOPBACK
                && adapter.IfType != IF_TYPE_TUNNEL;
            let has_mac = adapter.PhysicalAddressLength >= 6;

            if is_up && not_loopback_or_tunnel && has_mac {
                let friendly = adapter
                    .FriendlyName
                    .to_string()
                    .unwrap_or_else(|_| "Network".to_string());
                let mac_bytes =
                    &adapter.PhysicalAddress[..adapter.PhysicalAddressLength as usize];
                let mac_str: Vec<String> = mac_bytes.iter().map(|b| format!("{:02X}", b)).collect();
                valid_names.push(format!("{} [{}]", friendly, mac_str.join("-")));
            }
            curr = adapter.Next;
        }

        if valid_names.is_empty() {
            (false, "Không có card mạng vật lý ở trạng thái Up".to_string())
        } else {
            (true, valid_names.join(", "))
        }
    }
}

fn extract_host_from_url(url: &str) -> Option<&str> {
    let without_scheme = url
        .trim()
        .strip_prefix("https://")
        .or_else(|| url.trim().strip_prefix("http://"))
        .unwrap_or(url.trim());
    let host_port = without_scheme.split('/').next()?;
    let host = host_port.split(':').next()?;
    (!host.is_empty()).then_some(host)
}

fn probe_https_portal(host: &str) -> Option<u32> {
    unsafe {
        let agent_w = to_wide("StartSEB/1.0");
        let h_session = WinHttpOpen(
            PCWSTR(agent_w.as_ptr()),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        );
        if h_session.is_null() {
            return None;
        }

        let _ = WinHttpSetTimeouts(h_session, 3000, 3500, 4000, 4000);

        let host_w = to_wide(host);
        let h_connect = WinHttpConnect(h_session, PCWSTR(host_w.as_ptr()), 443, 0);
        if h_connect.is_null() {
            let _ = WinHttpCloseHandle(h_session);
            return None;
        }

        let verb_w = to_wide("HEAD");
        let path_w = to_wide("/");
        let h_req = WinHttpOpenRequest(
            h_connect,
            PCWSTR(verb_w.as_ptr()),
            PCWSTR(path_w.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        );
        if h_req.is_null() {
            let _ = WinHttpCloseHandle(h_connect);
            let _ = WinHttpCloseHandle(h_session);
            return None;
        }

        let mut status_code: u32 = 0;
        let mut status_len = std::mem::size_of::<u32>() as u32;
        let ok = WinHttpSendRequest(h_req, None, None, 0, 0, 0).is_ok()
            && WinHttpReceiveResponse(h_req, std::ptr::null_mut()).is_ok()
            && WinHttpQueryHeaders(
                h_req,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                PCWSTR::null(),
                Some(&mut status_code as *mut _ as *mut _),
                &mut status_len,
                std::ptr::null_mut(),
            )
            .is_ok();

        let _ = WinHttpCloseHandle(h_req);
        let _ = WinHttpCloseHandle(h_connect);
        let _ = WinHttpCloseHandle(h_session);

        if ok && status_code > 0 {
            Some(status_code)
        } else {
            None
        }
    }
}

/// Fetches current UTC epoch seconds over plain HTTP port 80 so clock sync succeeds even when TLS fails due to wrong year.
fn fetch_plain_http_utc_epoch() -> Option<u64> {
    let endpoints = [
        ("www.msftconnecttest.com:80", "www.msftconnecttest.com"),
        ("cloudflare.com:80", "cloudflare.com"),
    ];

    for (addr_str, host_hdr) in endpoints {
        let Ok(mut addrs) = addr_str.to_socket_addrs() else {
            continue;
        };
        let Some(sock_addr) = addrs.next() else {
            continue;
        };
        let Ok(mut stream) = TcpStream::connect_timeout(&sock_addr, Duration::from_millis(2500))
        else {
            continue;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_millis(2500)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(2500)));

        let req = format!(
            "HEAD / HTTP/1.1\r\nHost: {}\r\nUser-Agent: StartSEB/1.0\r\nConnection: close\r\n\r\n",
            host_hdr
        );
        if stream.write_all(req.as_bytes()).is_err() {
            continue;
        }
        let mut buf = [0u8; 1024];
        let Ok(n) = stream.read(&mut buf) else {
            continue;
        };
        let resp = String::from_utf8_lossy(&buf[..n]);
        for line in resp.lines() {
            if let Some(rest) = line
                .strip_prefix("Date:")
                .or_else(|| line.strip_prefix("date:"))
            {
                if let Some(ts) = parse_http_date_to_epoch(rest.trim()) {
                    return Some(ts);
                }
            }
        }
    }
    None
}

/// Parses standard RFC-7231 HTTP Date `Thu, 26 Nov 2026 04:10:25 GMT` into Unix epoch seconds.
fn parse_http_date_to_epoch(date_str: &str) -> Option<u64> {
    // Example: "Thu, 26 Nov 2026 04:10:25 GMT"
    let after_comma = date_str.split(',').nth(1)?.trim();
    let parts: Vec<&str> = after_comma.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }
    let day: u64 = parts[0].parse().ok()?;
    let month: u64 = match parts[1] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[2].parse().ok()?;
    let hms: Vec<&str> = parts[3].split(':').collect();
    if hms.len() != 3 {
        return None;
    }
    let hour: u64 = hms[0].parse().ok()?;
    let min: u64 = hms[1].parse().ok()?;
    let sec: u64 = hms[2].parse().ok()?;

    // Howard Hinnant civil-to-days algorithm
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + (doe as i64) - 719468;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86400 + hour * 3600 + min * 60 + sec)
}

fn epoch_secs_to_systemtime(epoch: u64) -> SYSTEMTIME {
    let days = (epoch / 86400) as i64;
    let rem = epoch % 86400;
    let hour = (rem / 3600) as u16;
    let min = ((rem % 3600) / 60) as u16;
    let sec = (rem % 60) as u16;

    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u16;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u16;
    let year = (y + if m <= 2 { 1 } else { 0 }) as u16;

    SYSTEMTIME {
        wYear: year,
        wMonth: m,
        wDayOfWeek: 0,
        wDay: d,
        wHour: hour,
        wMinute: min,
        wSecond: sec,
        wMilliseconds: 0,
    }
}
