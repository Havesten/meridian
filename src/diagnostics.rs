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
    let report = json!({"version":crate::project::version(),"architecture":std::env::consts::ARCH,"uptime_secs":extras.2,"processes":{"manager":process_view(first.0.as_ref(),second.0.as_ref(),elapsed),"core":process_view(first.1.as_ref(),second.1.as_ref(),elapsed)},"core":{"version":version,"compact_summary":compact,"rule_inspection":inspect},"lan":extras.1,"capture":{"configured":settings.redirect_enabled,"active":status.redirect_enabled,"scope":"IPv4 TCP、DNS；UDP/443 拒绝"},"memory":extras.0,"tls":{"configured":tls,"not_after_unix":expiry,"days_remaining":remaining},"checks":[{"name":"核心","ok":!settings.enabled||status.running,"detail":if status.running{"运行中"}else if settings.enabled{"未运行"}else{"未启用"}},{"name":"LAN 接口","ok":crate::sys::validate_existing_lan_interface(&settings.lan_interface).is_ok(),"detail":"仅检查所选接口，不自动变更"},{"name":"透明接管","ok":settings.redirect_enabled==status.redirect_enabled,"detail":if settings.redirect_enabled==status.redirect_enabled{"配置与实际状态一致"}else{"配置与实际状态不一致"}},{"name":"HTTPS","ok":tls&&remaining.is_some_and(|d|d>=0),"detail":if tls{"证书已配置"}else{"证书不可用"}}]});
    let text=format!("Meridian {} 诊断报告\n采样时间（Unix）：{}\n说明：按需采样；CPU 为短时进程用量。已排除地址、订阅、访问入口、凭据、日志和本机路径。\n{}",crate::project::version(),now,serde_json::to_string_pretty(&report).unwrap());
    Ok(json!({"ok":true,"report":report,"text":text}))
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
}
