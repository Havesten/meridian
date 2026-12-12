//! Validated local domain blocking for Mihomo. No network or filesystem I/O.
//!
//! Prepend compiled rules before imported rules, providers and MATCH; merge hosts
//! into top-level hosts, enable dns.use-hosts, and extend fake-ip-filter. DNS zero
//! also emits REJECT to cover cached DNS/fake-IP traffic. This only handles DNS
//! and traffic visible to Mihomo, not encrypted URL paths or opaque tunnels.
//!
//! Verified against MetaCubeX/mihomo v1.19.34 official sources:
//! https://wiki.metacubex.one/config/rules/
//! https://wiki.metacubex.one/config/dns/hosts/
//! dns/middleware.go: hosts wraps fake-IP, selecting A/AAAA by address family.
//! component/trie/domain.go: leading-dot hosts matches recursive subdomains
//! without the apex; star-dot hosts matches only one subdomain label.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

pub const MAX_ENTRIES: usize = 512;
pub const MAX_DOMAIN_BYTES: usize = 253;
pub const MAX_ID_BYTES: usize = 64;
pub const MAX_LABEL_CHARS: usize = 120;
pub const URL_UNSUPPORTED: &str = "不支持按完整 URL 拦截：Mihomo 普通分流规则无法匹配 HTTPS 的路径或参数。请改用精确域名或泛域名；不会自动把 URL 扩大为整站拦截。";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BlockSettings {
    pub enabled: bool,
    pub entries: Vec<BlockEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockEntry {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default = "entry_enabled")]
    pub enabled: bool,
    pub match_type: MatchType,
    pub target: String,
    pub method: BlockMethod,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchType {
    /// Only this hostname, excluding all its subdomains.
    ExactDomain,
    /// Star-dot syntax: one or more subdomain labels, excluding the apex.
    WildcardDomain,
    /// Reserved for an explicit unsupported API response, never compiled.
    Url,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockMethod {
    Reject,
    RejectDrop,
    /// A -> 0.0.0.0, AAAA -> ::, with a matching traffic REJECT fallback.
    DnsZero,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CompiledBlocking {
    pub rules: Vec<String>,
    pub hosts: BTreeMap<String, Vec<String>>,
    pub fake_ip_filter: Vec<String>,
}

fn entry_enabled() -> bool {
    true
}

/// Validate every entry, including disabled ones, and normalize DNS case and
/// one optional root dot. An error never partially mutates the caller's data.
pub fn validate(settings: &mut BlockSettings) -> Result<(), String> {
    let mut candidate = settings.clone();
    validate_inner(&mut candidate)?;
    *settings = candidate;
    Ok(())
}

fn validate_inner(settings: &mut BlockSettings) -> Result<(), String> {
    if settings.entries.len() > MAX_ENTRIES {
        return Err(format!("手动拦截规则不能超过 {MAX_ENTRIES} 条"));
    }
    let mut ids = BTreeSet::new();
    let mut targets = BTreeSet::new();
    for (index, entry) in settings.entries.iter_mut().enumerate() {
        let line = index + 1;
        if entry.id.is_empty()
            || entry.id.len() > MAX_ID_BYTES
            || !entry
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(format!(
                "第 {line} 条规则 ID 应为 1–64 位英文字母、数字、下划线或连字符"
            ));
        }
        if !ids.insert(entry.id.clone()) {
            return Err(format!("第 {line} 条规则 ID 重复"));
        }
        if let Some(label) = entry.label.as_mut() {
            if label.chars().count() > MAX_LABEL_CHARS || label.chars().any(|c| c.is_control()) {
                return Err(format!(
                    "第 {line} 条规则备注应不超过 {MAX_LABEL_CHARS} 个字符，且不能包含控制字符"
                ));
            }
            *label = label.trim().to_owned();
            if label.is_empty() {
                entry.label = None;
            }
        }
        if entry.match_type == MatchType::Url {
            return Err(URL_UNSUPPORTED.into());
        }
        let wildcard = entry.match_type == MatchType::WildcardDomain;
        let domain = if wildcard {
            entry.target.strip_prefix("*.").ok_or_else(|| format!("第 {line} 条泛域名应填写 *.example.com；匹配任意层级子域，不含 example.com 本身"))?
        } else {
            entry.target.as_str()
        };
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        validate_domain(domain).map_err(|message| format!("第 {line} 条规则：{message}"))?;
        let domain = domain.to_ascii_lowercase();
        entry.target = if wildcard {
            format!("*.{domain}")
        } else {
            domain
        };
        // Avoid conflicting methods for one target. Apex and descendants are
        // independent and can be represented as two separate entries.
        if !targets.insert(entry.target.clone()) {
            return Err(format!("第 {line} 条规则与已有规则的匹配目标重复"));
        }
    }
    Ok(())
}

fn validate_domain(domain: &str) -> Result<(), &'static str> {
    if domain.is_empty() || domain.len() > MAX_DOMAIN_BYTES {
        return Err("域名长度应为 1–253 字节");
    }
    if !domain.is_ascii() {
        return Err("国际化域名请先使用 ASCII/Punycode 格式（例如 xn-- 开头的域名）");
    }
    if domain.parse::<IpAddr>().is_ok() {
        return Err("请填写域名，不能使用 IP 地址");
    }
    let mut count = 0;
    for label in domain.split('.') {
        count += 1;
        if label.is_empty()
            || label.len() > 63
            || !label.as_bytes()[0].is_ascii_alphanumeric()
            || !label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("域名格式无效；不能包含协议、端口、路径、空白、额外通配符或规则符号");
        }
    }
    if count < 2 {
        return Err("请填写完整域名，例如 example.com");
    }
    Ok(())
}

/// Compile canonical rules without mutating saved settings. Local rules must
/// precede every remote rule and catch-all policy in the final configuration.
pub fn compile(settings: &BlockSettings) -> Result<CompiledBlocking, String> {
    let mut canonical = settings.clone();
    validate(&mut canonical)?;
    let mut output = CompiledBlocking::default();
    if !canonical.enabled {
        return Ok(output);
    }
    for entry in canonical.entries.iter().filter(|entry| entry.enabled) {
        let rule_type = match entry.match_type {
            MatchType::ExactDomain => "DOMAIN",
            MatchType::WildcardDomain => "DOMAIN-WILDCARD",
            MatchType::Url => return Err(URL_UNSUPPORTED.into()),
        };
        let policy = match entry.method {
            BlockMethod::Reject | BlockMethod::DnsZero => "REJECT",
            BlockMethod::RejectDrop => "REJECT-DROP",
        };
        output
            .rules
            .push(format!("{rule_type},{},{policy}", entry.target));
        if entry.method == BlockMethod::DnsZero {
            let host = match entry.match_type {
                MatchType::ExactDomain => entry.target.clone(),
                MatchType::WildcardDomain => format!(".{}", &entry.target[2..]),
                MatchType::Url => return Err(URL_UNSUPPORTED.into()),
            };
            output
                .hosts
                .insert(host.clone(), vec!["0.0.0.0".into(), "::".into()]);
            output.fake_ip_filter.push(host);
        }
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn entry(id: &str, match_type: MatchType, target: &str, method: BlockMethod) -> BlockEntry {
        BlockEntry {
            id: id.into(),
            label: None,
            enabled: true,
            match_type,
            target: target.into(),
            method,
        }
    }
    fn settings(entries: Vec<BlockEntry>) -> BlockSettings {
        BlockSettings {
            enabled: true,
            entries,
        }
    }

    #[test]
    fn blocking_disabled_entries_compile_to_nothing() {
        assert_eq!(
            compile(&BlockSettings::default()).unwrap(),
            CompiledBlocking::default()
        );
        let mut s = settings(vec![entry(
            "one",
            MatchType::ExactDomain,
            "a.example",
            BlockMethod::Reject,
        )]);
        s.entries[0].enabled = false;
        assert!(compile(&s).unwrap().rules.is_empty());
        s.entries[0].enabled = true;
        s.enabled = false;
        assert_eq!(compile(&s).unwrap(), CompiledBlocking::default());
    }
    #[test]
    fn blocking_keeps_exact_wildcard_and_drop_distinct() {
        let mut s = settings(vec![
            entry(
                "exact",
                MatchType::ExactDomain,
                "ExAmPlE.CoM.",
                BlockMethod::Reject,
            ),
            entry(
                "children",
                MatchType::WildcardDomain,
                "*.EXAMPLE.COM.",
                BlockMethod::RejectDrop,
            ),
        ]);
        validate(&mut s).unwrap();
        assert_eq!(s.entries[0].target, "example.com");
        assert_eq!(s.entries[1].target, "*.example.com");
        let c = compile(&s).unwrap();
        assert_eq!(
            c.rules,
            [
                "DOMAIN,example.com,REJECT",
                "DOMAIN-WILDCARD,*.example.com,REJECT-DROP"
            ]
        );
        assert!(c.hosts.is_empty());
        assert!(c.fake_ip_filter.is_empty());
    }
    #[test]
    fn blocking_dns_zero_handles_both_families_recursive_hosts_and_cached_dns() {
        let c = compile(&settings(vec![
            entry(
                "exact",
                MatchType::ExactDomain,
                "example.com",
                BlockMethod::DnsZero,
            ),
            entry(
                "children",
                MatchType::WildcardDomain,
                "*.example.com",
                BlockMethod::DnsZero,
            ),
        ]))
        .unwrap();
        assert_eq!(c.hosts.get("example.com").unwrap(), &["0.0.0.0", "::"]);
        assert_eq!(c.hosts.get(".example.com").unwrap(), &["0.0.0.0", "::"]);
        assert!(!c.hosts.contains_key("*.example.com"));
        assert_eq!(c.fake_ip_filter, ["example.com", ".example.com"]);
        assert_eq!(
            c.rules,
            [
                "DOMAIN,example.com,REJECT",
                "DOMAIN-WILDCARD,*.example.com,REJECT"
            ]
        );
    }
    #[test]
    fn blocking_never_silently_widens_urls_to_domains() {
        for enabled in [false, true] {
            let mut s = settings(vec![entry(
                "url",
                MatchType::Url,
                "https://example.com/private?a=b",
                BlockMethod::Reject,
            )]);
            s.enabled = enabled;
            s.entries[0].enabled = enabled;
            let original = s.clone();
            assert_eq!(validate(&mut s).unwrap_err(), URL_UNSUPPORTED);
            assert_eq!(s, original);
            assert_eq!(compile(&s).unwrap_err(), URL_UNSUPPORTED);
        }
    }
    #[test]
    fn blocking_rejects_injection_paths_ports_ip_and_invalid_wildcards() {
        for target in [
            "example.com,PROXY",
            "example.com\nMATCH,DIRECT",
            " example.com",
            "example.com ",
            "https://example.com",
            "example.com:443",
            "example.com/path",
            "example.com?x=1",
            "example.com#fragment",
            "a@example.com",
            "example..com",
            "-a.example",
            "a-.example",
            "*.example.com",
            "+.example.com",
            "example.*",
            "127.0.0.1",
            "192.168.5.1",
            "::1",
            "localhost",
            "例子.中国",
            "a_example.com",
            "example.com..",
            "example.com\0",
        ] {
            assert!(
                validate(&mut settings(vec![entry(
                    "one",
                    MatchType::ExactDomain,
                    target,
                    BlockMethod::Reject
                )]))
                .is_err(),
                "accepted {target:?}"
            );
        }
        for target in [
            "example.com",
            "*example.com",
            "**.example.com",
            "*.*.example.com",
            "*.com",
            "*.127.0.0.1",
        ] {
            assert!(
                validate(&mut settings(vec![entry(
                    "one",
                    MatchType::WildcardDomain,
                    target,
                    BlockMethod::Reject
                )]))
                .is_err(),
                "accepted {target:?}"
            );
        }
    }
    #[test]
    fn blocking_bounds_ids_labels_domains_and_counts() {
        for id in [
            "",
            "../id",
            "a b",
            "a,b",
            "\n",
            &"a".repeat(MAX_ID_BYTES + 1),
        ] {
            assert!(validate(&mut settings(vec![entry(
                id,
                MatchType::ExactDomain,
                "a.example",
                BlockMethod::Reject
            )]))
            .is_err());
        }
        let mut s = settings(vec![entry(
            &"a".repeat(MAX_ID_BYTES),
            MatchType::ExactDomain,
            &format!(
                "{}.{}.{}.{}",
                "a".repeat(63),
                "b".repeat(63),
                "c".repeat(63),
                "d".repeat(61)
            ),
            BlockMethod::Reject,
        )]);
        assert_eq!(s.entries[0].target.len(), MAX_DOMAIN_BYTES);
        s.entries[0].label = Some("中".repeat(MAX_LABEL_CHARS));
        validate(&mut s).unwrap();
        s.entries[0].label = Some("中".repeat(MAX_LABEL_CHARS + 1));
        assert!(validate(&mut s).is_err());
        s.entries[0].label = Some("bad\nlabel".into());
        assert!(validate(&mut s).is_err());
        s.entries[0].label = None;
        s.entries[0].target.push('e');
        assert!(validate(&mut s).is_err());
        s.entries[0].target = format!("{}.example", "a".repeat(64));
        assert!(validate(&mut s).is_err());
        let mut s = settings(
            (0..MAX_ENTRIES)
                .map(|i| {
                    entry(
                        &format!("id{i}"),
                        MatchType::ExactDomain,
                        &format!("d{i}.example"),
                        BlockMethod::Reject,
                    )
                })
                .collect(),
        );
        validate(&mut s).unwrap();
        s.entries.push(entry(
            "extra",
            MatchType::ExactDomain,
            "extra.example",
            BlockMethod::Reject,
        ));
        assert!(validate(&mut s).is_err());
    }
    #[test]
    fn blocking_duplicate_ids_and_targets_fail_transactionally() {
        let first = entry(
            "same",
            MatchType::ExactDomain,
            "Example.COM.",
            BlockMethod::Reject,
        );
        let mut s = settings(vec![
            first.clone(),
            entry(
                "same",
                MatchType::ExactDomain,
                "other.example",
                BlockMethod::Reject,
            ),
        ]);
        let before = s.clone();
        assert!(validate(&mut s).is_err());
        assert_eq!(s, before);
        let mut s = settings(vec![
            first,
            entry(
                "different",
                MatchType::ExactDomain,
                "example.com",
                BlockMethod::DnsZero,
            ),
        ]);
        assert!(validate(&mut s).is_err());
        s.entries[1].enabled = false;
        assert!(validate(&mut s).is_err());
    }
    #[test]
    fn blocking_schema_rejects_unknown_enums_fields_and_wrong_types() {
        let valid = r#"{"enabled":true,"entries":[{"id":"uuid-1","match_type":"exact_domain","target":"xn--fsqu00a.xn--fiqs8s","method":"reject"}]}"#;
        let mut s: BlockSettings = serde_json::from_str(valid).unwrap();
        validate(&mut s).unwrap();
        assert!(s.entries[0].enabled);
        for input in [
            valid.replace("exact_domain", "domain_suffix"),
            valid.replace("\"reject\"", "\"DIRECT\""),
            valid.replace("\"enabled\":true", "\"enabled\":true,\"exec\":\"id\""),
            valid.replace("\"target\":", "\"typo\":"),
            valid.replace("\"enabled\":true", "\"enabled\":\"true\""),
        ] {
            assert!(serde_json::from_str::<BlockSettings>(&input).is_err());
        }
        let before = s.clone();
        assert!(!compile(&s).unwrap().rules.is_empty());
        assert_eq!(s, before);
    }

    #[test]
    #[ignore = "requires MIHOMO_TEST_BIN; launches an isolated local core without external requests"]
    fn blocking_real_core_dns_families_fake_ip_and_domain_semantics() {
        use serde_json::{json, Value};
        use std::fs;
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream, UdpSocket};
        use std::process::{Child, Command, Stdio};
        use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

        struct Fixture {
            child: Child,
            home: std::path::PathBuf,
        }
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = self.child.kill();
                let _ = self.child.wait();
                let _ = fs::remove_dir_all(&self.home);
            }
        }
        fn dns(port: u16, host: &str, kind: u16) -> Vec<Vec<u8>> {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut query = vec![0x21, 0x42, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            for label in host.split('.') {
                query.push(label.len() as u8);
                query.extend_from_slice(label.as_bytes());
            }
            query.push(0);
            query.extend_from_slice(&kind.to_be_bytes());
            query.extend_from_slice(&1u16.to_be_bytes());
            socket.send_to(&query, ("127.0.0.1", port)).unwrap();
            let mut buffer = [0u8; 2048];
            let size = socket.recv(&mut buffer).unwrap();
            let response = &buffer[..size];
            assert_eq!(&response[..2], &query[..2]);
            assert_eq!(response[3] & 15, 0, "DNS returned a failure");
            let count = u16::from_be_bytes([response[6], response[7]]);
            let mut offset = query.len();
            let mut values = Vec::new();
            for _ in 0..count {
                if response[offset] & 0xc0 == 0xc0 {
                    offset += 2;
                } else {
                    loop {
                        let n = response[offset] as usize;
                        offset += n + 1;
                        if n == 0 {
                            break;
                        }
                    }
                }
                let answer_type = u16::from_be_bytes([response[offset], response[offset + 1]]);
                let length =
                    u16::from_be_bytes([response[offset + 8], response[offset + 9]]) as usize;
                offset += 10;
                if answer_type == kind {
                    values.push(response[offset..offset + length].to_vec());
                }
                offset += length;
            }
            values
        }
        fn socks(port: u16, host: &str, destination: u16) -> bool {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_millis(700)))
                .unwrap();
            stream.write_all(&[5, 1, 0]).unwrap();
            let mut auth = [0; 2];
            stream.read_exact(&mut auth).unwrap();
            assert_eq!(auth, [5, 0]);
            let mut request = vec![5, 1, 0, 3, host.len() as u8];
            request.extend_from_slice(host.as_bytes());
            request.extend_from_slice(&destination.to_be_bytes());
            stream.write_all(&request).unwrap();
            let mut response = [0; 4];
            if stream.read_exact(&mut response).is_err() || response[1] != 0 {
                return false;
            }
            let remaining = match response[3] {
                1 => 6,
                4 => 18,
                _ => panic!("unexpected local SOCKS reply address type"),
            };
            if stream.read_exact(&mut vec![0; remaining]).is_err() {
                return false;
            }
            // Mihomo acknowledges SOCKS before routing. Verify delivered data, not its reply code.
            let marker = b"blocking-local-echo";
            if stream.write_all(marker).is_err() {
                return false;
            }
            let mut echoed = vec![0; marker.len()];
            stream.read_exact(&mut echoed).is_ok() && echoed == marker
        }

        let binary = std::env::var("MIHOMO_TEST_BIN")
            .expect("set MIHOMO_TEST_BIN to the verified local Mihomo core");
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let home =
            std::env::temp_dir().join(format!("meridian-blocking-{}-{nonce}", std::process::id()));
        fs::create_dir(&home).unwrap();
        let mixed_reservation = TcpListener::bind("127.0.0.1:0").unwrap();
        let mixed = mixed_reservation.local_addr().unwrap().port();
        let dns_reservation = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dns_port = dns_reservation.local_addr().unwrap().port();
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        echo.set_nonblocking(true).unwrap();
        let echo_stopped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        struct EchoGuard(
            std::sync::Arc<std::sync::atomic::AtomicBool>,
            Option<std::thread::JoinHandle<()>>,
        );
        impl Drop for EchoGuard {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::Relaxed);
                if let Some(thread) = self.1.take() {
                    let _ = thread.join();
                }
            }
        }
        let thread_stop = echo_stopped.clone();
        let _echo_guard = EchoGuard(
            echo_stopped,
            Some(std::thread::spawn(move || {
                while !thread_stop.load(std::sync::atomic::Ordering::Relaxed) {
                    match echo.accept() {
                        Ok((mut stream, _)) => {
                            stream
                                .set_read_timeout(Some(Duration::from_secs(1)))
                                .unwrap();
                            let mut data = [0u8; 128];
                            if let Ok(n) = stream.read(&mut data) {
                                let _ = stream.write_all(&data[..n]);
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5))
                        }
                        Err(e) => panic!("local echo failed: {e}"),
                    }
                }
            })),
        );
        let c = compile(&settings(vec![
            entry(
                "exact",
                MatchType::ExactDomain,
                "exact.block.test",
                BlockMethod::DnsZero,
            ),
            entry(
                "wild",
                MatchType::WildcardDomain,
                "*.wild.block.test",
                BlockMethod::DnsZero,
            ),
            entry(
                "reject",
                MatchType::ExactDomain,
                "reject.block.test",
                BlockMethod::Reject,
            ),
            entry(
                "drop",
                MatchType::WildcardDomain,
                "*.drop.block.test",
                BlockMethod::RejectDrop,
            ),
        ]))
        .unwrap();
        let mut hosts = serde_json::to_value(&c.hosts).unwrap();
        hosts["wild.block.test"] = json!(["192.0.2.9", "2001:db8::9"]);
        hosts["sibling.exact.block.test"] = json!(["192.0.2.10", "2001:db8::a"]);
        hosts["drop.block.test"] = json!("127.0.0.1");
        hosts["sub.reject.block.test"] = json!("127.0.0.1");
        let mut rules = c.rules;
        rules.push("MATCH,DIRECT".into());
        let mut config: Value = json!({
            "mixed-port":mixed, "bind-address":"127.0.0.1", "allow-lan":false, "mode":"rule",
            "log-level":"silent", "ipv6":true, "hosts":hosts, "proxies":[], "proxy-groups":[],
            "dns":{"enable":true,"listen":format!("127.0.0.1:{dns_port}"),"ipv6":true,
                "use-hosts":true,"use-system-hosts":false,"enhanced-mode":"fake-ip",
                "fake-ip-filter":c.fake_ip_filter,"fake-ip-range":"198.18.0.1/16",
                "default-nameserver":["127.0.0.1:9"],"nameserver":["127.0.0.1:9"]},
            "rules":rules
        });
        fs::write(
            home.join("config.json"),
            serde_json::to_vec_pretty(&config).unwrap(),
        )
        .unwrap();
        drop(mixed_reservation);
        drop(dns_reservation);
        let child = Command::new(&binary)
            .arg("-d")
            .arg(&home)
            .arg("-f")
            .arg(home.join("config.json"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut fixture = Fixture { child, home };
        let start = Instant::now();
        loop {
            if TcpStream::connect(("127.0.0.1", mixed)).is_ok() {
                break;
            }
            assert!(
                fixture.child.try_wait().unwrap().is_none(),
                "core rejected generated configuration"
            );
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "local core startup timed out"
            );
            std::thread::sleep(Duration::from_millis(30));
        }
        // A listening socket precedes Mihomo's Running state during startup.
        // Require an allowed real payload before assessing rejection semantics.
        let start = Instant::now();
        while !socks(mixed, "sub.reject.block.test", echo_port) {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "local routing never became ready"
            );
            std::thread::sleep(Duration::from_millis(30));
        }
        for host in [
            "exact.block.test",
            "a.wild.block.test",
            "deep.a.wild.block.test",
        ] {
            assert_eq!(dns(dns_port, host, 1), vec![vec![0, 0, 0, 0]], "A: {host}");
            assert_eq!(dns(dns_port, host, 28), vec![vec![0; 16]], "AAAA: {host}");
        }
        assert_eq!(
            dns(dns_port, "wild.block.test", 1),
            vec![vec![192, 0, 2, 9]]
        );
        assert_eq!(
            dns(dns_port, "sibling.exact.block.test", 1),
            vec![vec![192, 0, 2, 10]]
        );
        assert!(!socks(mixed, "exact.block.test", echo_port));
        assert!(!socks(mixed, "deep.a.wild.block.test", echo_port));
        assert!(!socks(mixed, "reject.block.test", echo_port));
        assert!(!socks(mixed, "deep.a.drop.block.test", echo_port));
        assert!(
            socks(mixed, "drop.block.test", echo_port),
            "wildcard must exclude apex"
        );
        assert!(
            socks(mixed, "sub.reject.block.test", echo_port),
            "exact must exclude descendants"
        );
        fixture.child.kill().unwrap();
        fixture.child.wait().unwrap();
        config["ipv6"] = json!(false);
        config["dns"]["ipv6"] = json!(false);
        fs::write(
            fixture.home.join("config.json"),
            serde_json::to_vec_pretty(&config).unwrap(),
        )
        .unwrap();
        fixture.child = Command::new(&binary)
            .arg("-d")
            .arg(&fixture.home)
            .arg("-f")
            .arg(fixture.home.join("config.json"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while TcpStream::connect(("127.0.0.1", mixed)).is_err() {
            assert!(fixture.child.try_wait().unwrap().is_none());
            assert!(start.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(30));
        }
        assert_eq!(dns(dns_port, "exact.block.test", 1), vec![vec![0, 0, 0, 0]]);
        assert_eq!(
            dns(dns_port, "exact.block.test", 28),
            vec![vec![0; 16]],
            "hosts overrides IPv6 DNS disable and must still return the zero AAAA address"
        );
    }
}
