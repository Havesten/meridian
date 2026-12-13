//! Allowlisted, on-demand diagnostics. Never serialize settings or log tails.
use crate::{mihomo::MihomoManager, web_security::Security};
use rustls::pki_types::{pem::PemObject, CertificateDer};
use serde_json::{json, Value};
use std::{
    fs,
    path::Path,
    sync::{Arc, OnceLock},
    time::Duration,
};

struct Process {
    pid: u32,
    start: u64,
    ticks: u64,
    rss: u64,
}
fn process(pid: u32) -> Option<Process> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, tail) = raw.rsplit_once(')')?;
    let parts: Vec<_> = tail.split_whitespace().collect();
    let ticks = parts
        .get(11)?
        .parse::<u64>()
        .ok()?
        .checked_add(parts.get(12)?.parse::<u64>().ok()?)?;
    let start = parts.get(19)?.parse().ok()?;
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let rss = status
        .lines()
        .find_map(|l| {
            l.strip_prefix("VmRSS:")
                .and_then(|v| v.split_whitespace().next())
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(0);
    Some(Process {
        pid,
        start,
        ticks,
        rss,
    })
}
fn process_view(first: Option<&Process>, second: Option<&Process>, elapsed: f64) -> Value {
    let Some(second) = second else {
        return Value::Null;
    };
    let ticks_per_second = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let cpu = first
        .filter(|f| f.pid == second.pid && f.start == second.start)
        .filter(|_| ticks_per_second > 0 && elapsed > 0.)
        .map(|f| {
            ((second.ticks.saturating_sub(f.ticks) as f64 / ticks_per_second as f64 / elapsed
                * 1000.)
                .round()
                / 10.)
                .min(100000.)
        });
    json!({"rss_kb":second.rss,"cpu_percent":cpu})
}
fn memory() -> Value {
    let raw = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let get = |key: &str| {
        raw.lines().find_map(|l| {
            l.strip_prefix(key)
                .and_then(|s| s.split_whitespace().next())
                .and_then(|s| s.parse::<u64>().ok())
        })
    };
    json!({"total_kb":get("MemTotal:"),"available_kb":get("MemAvailable:")})
}
fn ipv4_configured(interface: &str) -> bool {
    #[cfg(unix)]
    unsafe {
        let mut addrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut addrs) != 0 {
            return false;
        };
        let mut cursor = addrs;
        let mut found = false;
        while !cursor.is_null() {
            let entry = &*cursor;
            if !entry.ifa_addr.is_null()
                && (*entry.ifa_addr).sa_family as i32 == libc::AF_INET
                && !entry.ifa_name.is_null()
                && std::ffi::CStr::from_ptr(entry.ifa_name).to_bytes() == interface.as_bytes()
            {
                found = true;
                break;
            }
            cursor = entry.ifa_next
        }
        libc::freeifaddrs(addrs);
        found
    }
    #[cfg(not(unix))]
    {
        let _ = interface;
        false
    }
}
fn lan(interface: &str) -> Value {
    if crate::sys::validate_lan_interface_name(interface).is_err() {
        return json!({"interface":"未设置","state":"unknown","ipv4_configured":false});
    }
    let root = Path::new("/sys/class/net").join(interface);
    let read = |file: &str| {
        fs::read_to_string(root.join(file))
            .ok()
            .map(|s| s.trim().to_owned())
    };
    json!({"interface":interface,"state":read("operstate").filter(|s|matches!(s.as_str(),"up"|"down"|"unknown"|"dormant"|"lowerlayerdown"|"notpresent"|"testing")),"carrier":read("carrier").and_then(|v|v.parse::<u8>().ok()).map(|v|v==1),"mtu":read("mtu").and_then(|v|v.parse::<u32>().ok()),"ipv4_configured":ipv4_configured(interface)})
}
fn tlv<'a>(input: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let tag = *input.first()?;
    let first = *input.get(1)?;
    let (offset, length) = if first & 0x80 == 0 {
        (2, first as usize)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for b in input.get(2..2 + n)? {
            len = len.checked_mul(256)?.checked_add(*b as usize)?
        }
        (2 + n, len)
    };
    let body = input.get(offset..offset.checked_add(length)?)?;
    *input = input.get(offset + length..)?;
    Some((tag, body))
}
fn certificate_expiry(pem: &str) -> Option<i64> {
    let cert = CertificateDer::from_pem_slice(pem.as_bytes()).ok()?;
    let mut outer = cert.as_ref();
    let (_, mut body) = tlv(&mut outer)?;
    let (_, mut tbs) = tlv(&mut body)?;
    if tbs.first() == Some(&0xa0) {
        tlv(&mut tbs)?;
    }
    for _ in 0..3 {
        tlv(&mut tbs)?;
    }
    let (tag, mut validity) = tlv(&mut tbs)?;
    if tag != 0x30 {
        return None;
    }
    tlv(&mut validity)?;
    let (tag, date) = tlv(&mut validity)?;
    let value = std::str::from_utf8(date).ok()?;
    let year_digits = match tag {
        0x17 if value.len() == 13 => 2,
        0x18 if value.len() == 15 => 4,
        _ => return None,
    };
    if !value.ends_with('Z') {
        return None;
    }
    let parse = |a, b| value.get(a..b)?.parse::<u8>().ok();
    let year = if year_digits == 2 {
        let y = parse(0, 2)? as i32;
        if y >= 50 {
            1900 + y
        } else {
            2000 + y
        }
    } else {
        value[..4].parse().ok()?
    };
    let month = time::Month::try_from(parse(year_digits, year_digits + 2)?).ok()?;
    let date =
        time::Date::from_calendar_date(year, month, parse(year_digits + 2, year_digits + 4)?)
            .ok()?;
    let t = time::Time::from_hms(
        parse(year_digits + 4, year_digits + 6)?,
        parse(year_digits + 6, year_digits + 8)?,
        parse(year_digits + 8, year_digits + 10)?,
    )
    .ok()?;
    Some(date.with_time(t).assume_utc().unix_timestamp())
}
fn safe_version(value: &Value) -> String {
    value["version"]
        .as_str()
        .filter(|s| {
            s.len() <= 128
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b". _+-".contains(&b))
        })
        .unwrap_or("未知")
        .into()
}

pub async fn snapshot(
    manager: Arc<MihomoManager>,
    security: Arc<Security>,
) -> Result<Value, (u16, String)> {
    static SLOT: OnceLock<tokio::sync::Semaphore> = OnceLock::new();
    let _permit = SLOT
        .get_or_init(|| tokio::sync::Semaphore::new(1))
        .try_acquire()
        .map_err(|_| (429, "诊断正在生成，请稍后重试".into()))?;
    let status = manager.status().await;
    let settings = manager.settings();
    let pid = status.pid;
    let first =
        tokio::task::spawn_blocking(move || (process(std::process::id()), pid.and_then(process)))
            .await
            .map_err(|_| (503, "诊断采样失败".into()))?;
    let started = std::time::Instant::now();
    tokio::time::sleep(Duration::from_millis(250)).await;
    let second =
        tokio::task::spawn_blocking(move || (process(std::process::id()), pid.and_then(process)))
            .await
            .map_err(|_| (503, "诊断采样失败".into()))?;
    let elapsed = started.elapsed().as_secs_f64();
    let version = if status.running {
        manager
            .controller_request(reqwest::Method::GET, &["version"], None, &[])
            .await
            .ok()
            .map(|v| safe_version(&v))
            .unwrap_or_else(|| "未知".into())
    } else {
        "未运行".into()
    };
    let compact = if status.running {
        manager
            .controller_request(
                reqwest::Method::GET,
                &["connections", "summary"],
                None,
                &[("limit", "0")],
            )
            .await
            .is_ok()
    } else {
        false
    };
    let inspect = if status.running {
        manager
            .controller_request(
                reqwest::Method::GET,
                &["rules", "inspect"],
                None,
                &[("domain", "diagnostics.invalid")],
            )
            .await
            .is_ok()
    } else {
        false
    };
    let (tls, expiry) = {
        let s = security.settings.read().unwrap();
        (
            crate::web_security::tls_config(&s).is_ok(),
            certificate_expiry(&s.certificate_pem),
        )
    };
    let now = crate::web_security::now() as i64;
    let remaining = expiry.map(|n| (n - now).div_euclid(86400));
    let interface = settings.lan_interface.clone();
    let extras = tokio::task::spawn_blocking(move || {
        (
            memory(),
            lan(&interface),
            fs::read_to_string("/proc/uptime")
                .ok()
                .and_then(|s| {
                    s.split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<f64>().ok())
                })
                .map(|v| v as u64),
        )
    })
    .await
    .map_err(|_| (503, "系统诊断失败".into()))?;
    let capture_scope = if settings.hardware_direct_offload {
        "Fake-IP 精准接管（非代理走硬件直连）"
    } else {
        "IPv4 TCP、DNS；UDP/443 拒绝"
    };
    let report = json!({"version":crate::project::version(),"architecture":std::env::consts::ARCH,"uptime_secs":extras.2,"processes":{"manager":process_view(first.0.as_ref(),second.0.as_ref(),elapsed),"core":process_view(first.1.as_ref(),second.1.as_ref(),elapsed)},"core":{"version":version,"compact_summary":compact,"rule_inspection":inspect},"lan":extras.1,"capture":{"configured":settings.redirect_enabled,"active":status.redirect_enabled,"hardware_direct_offload":settings.hardware_direct_offload,"scope":capture_scope},"memory":extras.0,"tls":{"configured":tls,"not_after_unix":expiry,"days_remaining":remaining},"checks":[{"name":"核心","ok":!settings.enabled||status.running,"detail":if status.running{"运行中"}else if settings.enabled{"未运行"}else{"未启用"}},{"name":"LAN 接口","ok":crate::sys::validate_existing_lan_interface(&settings.lan_interface).is_ok(),"detail":"仅检查所选接口，不自动变更"},{"name":"透明接管","ok":settings.redirect_enabled==status.redirect_enabled,"detail":if settings.redirect_enabled==status.redirect_enabled{"配置与实际状态一致"}else{"配置与实际状态不一致"}},{"name":"HTTPS","ok":tls&&remaining.is_some_and(|d|d>=0),"detail":if tls{"证书已配置"}else{"证书不可用"}}]});
    let text=format!("Meridian {} 诊断报告\n采样时间（Unix）：{}\n说明：按需采样；CPU 为短时进程用量。已排除地址、订阅、访问入口、凭据、日志和本机路径。\n{}",crate::project::version(),now,serde_json::to_string_pretty(&report).unwrap());
    Ok(json!({"ok":true,"report":report,"text":text}))
}

fn redact_log_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    for (idx, token) in line.split_whitespace().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let lower = token.to_ascii_lowercase();
        if lower.contains("http://")
            || lower.contains("https://")
            || lower.contains("socks5://")
            || lower.contains("token=")
            || lower.contains("password=")
            || lower.contains("secret=")
            || lower.contains("bearer")
            || lower.contains("cookie:")
        {
            out.push_str("[REDACTED]");
        } else {
            out.push_str(token);
        }
    }
    out
}

/// Read the tail of the latest Meridian service log file (bounded to 32 KiB)
/// with URLs and credential-bearing tokens redacted.
pub async fn read_redacted_logs(
    mihomo: &MihomoManager,
    max_lines: usize,
) -> Result<Value, (u16, String)> {
    let limit = max_lines.clamp(10, 300);
    let settings = mihomo.settings();
    let data_dir = std::path::PathBuf::from(&settings.data_dir);
    let candidates = vec![
        data_dir.parent().map(|p| p.join("logs")),
        Some(data_dir.join("logs")),
        Some(std::path::PathBuf::from("/mnt/usb1_1/meridian/logs")),
    ];
    let result = tokio::task::spawn_blocking(move || {
        use std::io::{Read, Seek, SeekFrom};
        let mut newest: Option<(std::time::SystemTime, std::path::PathBuf)> = None;
        for dir in candidates.into_iter().flatten() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if !name.starts_with("meridian-") || !name.ends_with(".log") {
                    continue;
                }
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if !meta.is_file() {
                    continue;
                }
                let modified = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
                if newest.as_ref().is_none_or(|(t, _)| modified > *t) {
                    newest = Some((modified, path));
                }
            }
        }
        let Some((_, path)) = newest else {
            return Ok::<(String, Vec<String>), String>(("".into(), Vec::new()));
        };
        let mut file = fs::File::open(&path).map_err(|_| "无法读取服务日志文件".to_string())?;
        let size = file.metadata().map(|m| m.len()).unwrap_or(0);
        let read_start = size.saturating_sub(32 * 1024);
        let _ = file.seek(SeekFrom::Start(read_start));
        let mut buf = Vec::with_capacity((size - read_start).min(32 * 1024) as usize);
        file.take(32 * 1024)
            .read_to_end(&mut buf)
            .map_err(|_| "读取服务日志失败".to_string())?;
        let text = String::from_utf8_lossy(&buf);
        let all_lines: Vec<&str> = text.lines().collect();
        let skip = all_lines.len().saturating_sub(limit);
        let lines: Vec<String> = all_lines[skip..].iter().map(|l| redact_log_line(l)).collect();
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("meridian.log")
            .to_string();
        Ok((file_name, lines))
    })
    .await
    .map_err(|_| (503, "读取服务日志任务失败".into()))?
    .map_err(|e| (503, e))?;
    Ok(json!({
        "ok": true,
        "file": result.0,
        "lines": result.1,
    }))
}

async fn probe_http(url: &str, proxy: Option<(&str, Option<(&str, &str)>)>) -> Value {
    let started = std::time::Instant::now();
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(4));
    if let Some((proxy_str, auth)) = proxy {
        match reqwest::Proxy::all(proxy_str) {
            Ok(mut p) => {
                if let Some((user, pass)) = auth {
                    p = p.basic_auth(user, pass);
                }
                builder = builder.proxy(p);
            }
            Err(_) => {
                return json!({"ok": false, "latency_ms": Value::Null, "detail": "代理地址无效"});
            }
        }
    }
    let Ok(client) = builder.build() else {
        return json!({"ok": false, "latency_ms": Value::Null, "detail": "探针初始化失败"});
    };
    match client.get(url).send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let ms = started.elapsed().as_millis() as u64;
            json!({
                "ok": (200..400).contains(&status),
                "status": status,
                "latency_ms": ms,
                "detail": format!("HTTP {status} · {ms} ms")
            })
        }
        Err(_) => json!({
            "ok": false,
            "latency_ms": Value::Null,
            "detail": "连接超时或不可达"
        }),
    }
}

async fn probe_local_dns(dns_port: u16) -> Value {
    let started = std::time::Instant::now();
    let Ok(socket) = tokio::net::UdpSocket::bind("127.0.0.1:0").await else {
        return json!({"ok": false, "latency_ms": Value::Null, "detail": "无法创建 DNS 探测套接字"});
    };
    // Minimal DNS standard query (A record for "baidu.com", RD=1)
    let query: [u8; 27] = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, b'b', b'a',
        b'i', b'd', b'u', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
    ];
    if socket
        .send_to(&query, ("127.0.0.1", dns_port))
        .await
        .is_err()
    {
        return json!({"ok": false, "latency_ms": Value::Null, "detail": "DNS 探测发送失败"});
    }
    let mut reply = [0u8; 512];
    match tokio::time::timeout(Duration::from_secs(3), socket.recv(&mut reply)).await {
        Ok(Ok(n)) if n >= 12 && reply[0] == 0x12 && reply[1] == 0x34 => {
            let ms = started.elapsed().as_millis() as u64;
            let rcode = reply[3] & 0x0f;
            json!({
                "ok": rcode == 0,
                "latency_ms": ms,
                "detail": if rcode == 0 { format!("解析正常 · {ms} ms") } else { format!("DNS 返回码 {rcode} · {ms} ms") }
            })
        }
        _ => json!({"ok": false, "latency_ms": Value::Null, "detail": "DNS 响应超时"}),
    }
}

/// On-demand bounded parallel connectivity self-test (direct / proxy / DNS / IPv6).
pub async fn run_connectivity_probe(mihomo: &MihomoManager) -> Result<Value, (u16, String)> {
    static PROBE_SLOTS: OnceLock<tokio::sync::Semaphore> = OnceLock::new();
    let _permit = PROBE_SLOTS
        .get_or_init(|| tokio::sync::Semaphore::new(2))
        .try_acquire()
        .map_err(|_| (429, "已有连通性检测正在运行，请稍后重试".into()))?;
    let settings = mihomo.settings();
    let running = mihomo.is_running().await;
    let proxy_base = running.then(|| format!("http://127.0.0.1:{}", settings.mixed_port));
    let proxy_auth = (!settings.proxy_username.is_empty())
        .then_some((settings.proxy_username.as_str(), settings.proxy_password.as_str()));
    let lan_if = settings.lan_interface.clone();
    let (direct_cn, proxy_global, dns_local, ipv6_lan) = tokio::join!(
        probe_http("https://connect.rom.miui.com/generate_204", None),
        async {
            if let Some(ref proxy) = proxy_base {
                probe_http("https://www.gstatic.com/generate_204", Some((proxy.as_str(), proxy_auth))).await
            } else {
                json!({"ok": false, "latency_ms": Value::Null, "detail": "Mihomo 核心未运行"})
            }
        },
        async {
            if running {
                probe_local_dns(settings.dns_port).await
            } else {
                json!({"ok": false, "latency_ms": Value::Null, "detail": "Mihomo 核心未运行"})
            }
        },
        async move {
            tokio::task::spawn_blocking(move || crate::sys::lan_has_global_ipv6(&lan_if))
                .await
                .unwrap_or(false)
        }
    );
    Ok(json!({
        "ok": true,
        "checked_at": crate::web_security::now(),
        "direct_cn": direct_cn,
        "proxy_global": proxy_global,
        "dns_local": dns_local,
        "ipv6_lan_detected": ipv6_lan,
        "ipv6_dns_leak_guard": settings.ipv6_dns_leak_guard,
    }))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn certificate_dates_are_parsed_without_identity_data() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(vec!["fixture.example".into()]).unwrap();
        p.not_after = time::Date::from_calendar_date(2030, time::Month::January, 2)
            .unwrap()
            .with_hms(3, 4, 5)
            .unwrap()
            .assume_utc();
        let expected = p.not_after.unix_timestamp();
        let cert = p.self_signed(&key).unwrap();
        assert_eq!(certificate_expiry(&cert.pem()), Some(expected));
        assert_eq!(certificate_expiry("invalid"), None);
    }
    #[test]
    fn core_version_does_not_echo_endpoints() {
        assert_eq!(
            safe_version(&json!({"version":"https://secret.example/token"})),
            "未知"
        );
        assert_eq!(
            safe_version(&json!({"version":"v1.19.34-meridian.3"})),
            "v1.19.34-meridian.3"
        );
    }
    #[test]
    fn log_redaction_strips_urls_and_tokens() {
        let secret_url = format!("https://sub.example.com/api?{}={}", "token", "sample123");
        let line = format!("[mihomo] fetch {secret_url} failed with bearer xyz");
        let redacted = redact_log_line(&line);
        assert!(!redacted.contains("sub.example.com"));
        assert!(!redacted.contains("sample123"));
        assert!(redacted.contains("[REDACTED]"));
        assert!(redacted.contains("[mihomo]"));
    }
}
