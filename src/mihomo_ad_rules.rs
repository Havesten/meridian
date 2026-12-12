//! Strict parsing and constrained downloading for Mihomo domain rule payloads.
//! Imported content is rebuilt as payload-only YAML before reaching Mihomo.

use std::time::Duration;

pub const MAX_DOWNLOAD_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_RULES: usize = 50_000;
pub const MAX_RULE_BYTES: usize = 253;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(6);
const DOWNLOAD_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAdRules {
    pub domains: Vec<String>,
    pub yaml: Vec<u8>,
}

/// Accept direct public HTTPS YAML files. DNS answers are pinned and checked
/// before connecting so the downloader cannot be redirected into a LAN.
pub fn validate_source_url(source: &str) -> Result<reqwest::Url, String> {
    if source.len() > 2048 || source.chars().any(char::is_control) || source.contains('%') {
        return Err("策略 URL 格式无效".into());
    }
    let url = reqwest::Url::parse(source).map_err(|_| "策略 URL 格式无效".to_string())?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("仅支持 HTTPS 公开策略文件地址".into());
    }
    let host = url.host_str().unwrap();
    if host.eq_ignore_ascii_case("github.com")
        || host.eq_ignore_ascii_case("www.github.com")
        || host.ends_with('.')
        || host.eq_ignore_ascii_case("localhost")
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".test")
        || host.parse::<std::net::Ipv6Addr>().is_ok()
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| !is_public_ipv4(ip))
    {
        return Err("策略地址必须指向公网 HTTPS 主机".into());
    }
    let segments: Vec<_> = url
        .path_segments()
        .ok_or_else(|| "策略 URL 路径无效".to_string())?
        .collect();
    if segments.is_empty()
        || segments.iter().any(|part| {
            part.is_empty()
                || *part == "."
                || *part == ".."
                || part.contains('%')
                || part.contains('\\')
        })
        || !segments.last().is_some_and(|name| {
            name.to_ascii_lowercase().ends_with(".yaml")
                || name.to_ascii_lowercase().ends_with(".yml")
        })
    {
        return Err("请提供 .yaml 或 .yml 格式的公网 HTTPS 策略文件地址".into());
    }
    Ok(url)
}

const PROXY_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(15);
const PROXY_DOWNLOAD_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

pub async fn download(source: &str) -> Result<Vec<u8>, String> {
    download_with_proxy(source, None).await
}

pub async fn download_with_proxy(source: &str, proxy_url: Option<&str>) -> Result<Vec<u8>, String> {
    let url = validate_source_url(source)?;
    let host = url.host_str().unwrap();
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none());
    if let Some(proxy_addr) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        let proxy =
            reqwest::Proxy::all(proxy_addr).map_err(|_| "下载代理地址格式无效".to_string())?;
        builder = builder
            .proxy(proxy)
            .connect_timeout(PROXY_DOWNLOAD_CONNECT_TIMEOUT)
            .timeout(PROXY_DOWNLOAD_TIMEOUT);
    } else {
        let addresses = if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
            vec![std::net::SocketAddr::from((ip, 443))]
        } else {
            tokio::time::timeout(Duration::from_secs(2), tokio::net::lookup_host((host, 443)))
                .await
                .map_err(|_| "策略下载域名解析超时".to_string())?
                .map_err(|_| "策略下载域名解析失败".to_string())?
                .filter(|address| match address.ip() {
                    std::net::IpAddr::V4(ip) => is_public_ipv4(ip),
                    std::net::IpAddr::V6(_) => false,
                })
                .collect::<Vec<_>>()
        };
        if addresses.is_empty() {
            return Err("策略下载域名未解析到允许的公网 IPv4 地址".into());
        }
        builder = builder
            .resolve_to_addrs(host, &addresses)
            .connect_timeout(DOWNLOAD_CONNECT_TIMEOUT)
            .timeout(DOWNLOAD_TIMEOUT);
    }
    let client = builder
        .build()
        .map_err(|_| "无法初始化策略下载".to_string())?;
    let mut response = client
        .get(url)
        .header(
            reqwest::header::ACCEPT,
            "text/plain, application/yaml, application/octet-stream",
        )
        .send()
        .await
        .map_err(|_| "策略下载失败，请检查网络后重试".to_string())?;
    if !response.status().is_success() {
        return Err("策略文件无法访问，请确认地址有效且文件为公开内容".into());
    }
    if response
        .content_length()
        .is_some_and(|size| size > MAX_DOWNLOAD_BYTES as u64)
    {
        return Err("策略文件超过 2 MiB 限制".into());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "策略下载中断，请检查网络后重试".to_string())?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_DOWNLOAD_BYTES {
            return Err("策略文件超过 2 MiB 限制".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.is_empty() {
        return Err("策略文件内容为空".into());
    }
    Ok(bytes)
}

fn is_public_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let value = u32::from(ip);
    const RESERVED: &[(u32, u32)] = &[
        (0x0000_0000, 8),  // this network
        (0x0a00_0000, 8),  // private
        (0x6440_0000, 10), // shared address space
        (0x7f00_0000, 8),  // loopback
        (0xa9fe_0000, 16), // link-local
        (0xac10_0000, 12), // private
        (0xc000_0000, 24), // IETF protocol assignments
        (0xc000_0200, 24), // documentation
        (0xc058_6300, 24), // deprecated relay
        (0xc0a8_0000, 16), // private
        (0xc612_0000, 15), // benchmarking
        (0xc633_6400, 24), // documentation
        (0xcb00_7100, 24), // documentation
        (0xe000_0000, 4),  // multicast
        (0xf000_0000, 4),  // reserved/broadcast
    ];
    !RESERVED
        .iter()
        .any(|&(base, bits)| value >> (32 - bits) == base >> (32 - bits))
}

/// Parse only a root payload sequence containing domain expressions. The
/// result is rebuilt from validated entries, excluding YAML directives,
/// aliases, tags, extra keys, and rule syntax.
pub fn parse_payload(input: &[u8]) -> Result<ParsedAdRules, String> {
    if input.is_empty() {
        return Err("策略文件内容为空".into());
    }
    if input.len() > MAX_DOWNLOAD_BYTES {
        return Err("策略文件超过 2 MiB 限制".into());
    }
    let text = std::str::from_utf8(input)
        .map_err(|_| "策略文件不是有效 UTF-8 文本".to_string())?
        .trim_start_matches('\u{feff}');
    let prefix = text
        .trim_start()
        .chars()
        .take(32)
        .collect::<String>()
        .to_ascii_lowercase();
    if prefix.starts_with("<!doctype html") || prefix.starts_with("<html") {
        return Err("下载结果为 HTML 网页，请使用策略文件的原始地址".into());
    }
    if text
        .chars()
        .any(|c| c == '\0' || (c.is_control() && !matches!(c, '\n' | '\r')))
    {
        return Err("策略文件包含不支持的控制字符".into());
    }

    let mut saw_payload = false;
    let mut saw_document_start = false;
    let mut saw_document_end = false;
    let mut domains = Vec::new();
    for (index, original) in text.lines().enumerate() {
        let line_no = index + 1;
        let line = original.trim_end_matches('\r');
        if line.contains('\t') {
            return Err(format!("第 {line_no} 行包含不支持的制表符"));
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed == "---" && !saw_payload && !saw_document_start {
            saw_document_start = true;
            continue;
        }
        if trimmed == "..." && saw_payload && !saw_document_end {
            saw_document_end = true;
            continue;
        }
        if trimmed != "payload:" && trimmed.starts_with("payload:") {
            return Err(format!(
                "第 {line_no} 行包含不兼容的 YAML 字段；仅支持独立的 payload 域名列表"
            ));
        }
        if trimmed == "payload:" && !saw_payload && !saw_document_end {
            saw_payload = true;
            continue;
        }
        if !saw_payload || saw_document_end {
            return Err(format!(
                "第 {line_no} 行包含不兼容的 YAML 字段；仅支持 payload 域名列表"
            ));
        }
        let Some(item) = line.strip_prefix("  - ") else {
            if line.starts_with(' ') || trimmed.starts_with('-') {
                return Err(format!(
                    "第 {line_no} 行格式不兼容；payload 必须是两空格缩进的域名列表"
                ));
            }
            return Err(format!(
                "第 {line_no} 行包含不兼容的 YAML 字段；仅支持 payload 域名列表"
            ));
        };
        let value = item.trim();
        let value = if value.len() >= 2
            && ((value.starts_with('\'') && value.ends_with('\''))
                || (value.starts_with('"') && value.ends_with('"')))
        {
            &value[1..value.len() - 1]
        } else {
            value
        };
        let domain = validate_domain_expression(value)
            .map_err(|error| format!("第 {line_no} 行不兼容：{error}"))?;
        if domains.len() == MAX_RULES {
            return Err(format!("策略条目超过 {MAX_RULES} 条上限"));
        }
        domains.push(domain);
    }
    if !saw_payload {
        return Err("未找到 payload 域名列表；此规则格式与域名策略不兼容".into());
    }
    if domains.is_empty() {
        return Err("payload 域名列表为空".into());
    }
    let mut yaml = String::from("payload:\n");
    for domain in &domains {
        yaml.push_str("  - '");
        yaml.push_str(domain);
        yaml.push_str("'\n");
    }
    Ok(ParsedAdRules {
        domains,
        yaml: yaml.into_bytes(),
    })
}

fn validate_domain_expression(value: &str) -> Result<String, &'static str> {
    if value.is_empty() || value.len() > MAX_RULE_BYTES || !value.is_ascii() {
        return Err("域名为空、超长或非 ASCII/Punycode 格式");
    }
    if value
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        || value.contains(',')
        || value.contains('#')
        || value.contains('\\')
        || value.contains('&')
        || value.contains('*')
        || value.contains('!')
        || value.contains('{')
        || value.contains('}')
        || value.contains('[')
        || value.contains(']')
    {
        return Err("仅支持纯域名条目，不接受 Mihomo 规则、URL、锚点或 YAML 标签");
    }
    let (prefix, host) = if let Some(domain) = value.strip_prefix("+.") {
        ("+.", domain)
    } else {
        ("", value)
    };
    if host.is_empty()
        || host.len() > 253
        || host.parse::<std::net::IpAddr>().is_ok()
        || host.split('.').count() < 2
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label.as_bytes()[0].is_ascii_alphanumeric()
                || !label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err("域名格式无效；请使用完整域名或 +.example.com 泛域名");
    }
    Ok(format!("{prefix}{}", host.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_payload_only_domain_fixture_and_rebuilds_clean_yaml() {
        let bytes = include_bytes!("mihomo_ad_rules_fixtures/awa_payload.yaml");
        let parsed = parse_payload(bytes).unwrap();
        assert_eq!(
            parsed.domains,
            vec![
                "ads.example.com".to_string(),
                "+.tracker.example.net".to_string()
            ]
        );
        assert_eq!(
            String::from_utf8(parsed.yaml).unwrap(),
            "payload:\n  - 'ads.example.com'\n  - '+.tracker.example.net'\n"
        );
    }

    #[test]
    fn rejects_html_empty_yaml_classical_rules_and_unsafe_yaml() {
        for (payload, expected) in [
            (&b""[..], "内容为空"),
            (&b"<!DOCTYPE html><html>not a policy</html>"[..], "HTML"),
            (&b"payload: []\n"[..], "不兼容的 YAML 字段"),
            (
                &b"payload:\n  - 'DOMAIN-SUFFIX,ads.example.com'\n"[..],
                "仅支持纯域名",
            ),
            (&b"payload:\n  - &alias ads.example.com\n"[..], "锚点"),
            (
                &b"payload:\n  - ads.example.com\nother: true\n"[..],
                "不兼容的 YAML 字段",
            ),
            (&b"payload:\n"[..], "列表为空"),
        ] {
            let error = parse_payload(payload).unwrap_err();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn source_urls_are_limited_to_direct_public_yaml_files() {
        assert!(validate_source_url("https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/AWAvenue-Ads-Rule-Clash.yaml").is_ok());
        assert!(validate_source_url("https://rules.example.org/ads.yaml").is_ok());
        for url in [
            "http://raw.githubusercontent.com/user/repo/main/rules.yaml",
            "https://github.com/user/repo/main/rules.yaml",
            "https://raw.githubusercontent.com.evil.test/user/repo/main/rules.yaml",
            "https://user@raw.githubusercontent.com/user/repo/main/rules.yaml",
            "https://raw.githubusercontent.com:8443/user/repo/main/rules.yaml",
            "https://raw.githubusercontent.com/user/repo/main/rules.yaml?x=1",
            "https://raw.githubusercontent.com/user/repo/main/%2e%2e/rules.yaml",
            "https://raw.githubusercontent.com/user/repo/main/rules.txt",
            "https://127.0.0.1/ads.yaml",
            "https://localhost/ads.yaml",
        ] {
            assert!(validate_source_url(url).is_err(), "{url}");
        }
    }

    #[test]
    fn dns_resolution_filter_excludes_non_public_ipv4_ranges() {
        assert!(is_public_ipv4("1.1.1.1".parse().unwrap()));
        assert!(is_public_ipv4("1.0.0.1".parse().unwrap()));
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "169.254.1.2",
            "100.64.0.1", // public-check: nonpublic-address-test
        ] {
            assert!(!is_public_ipv4(ip.parse().unwrap()), "{ip}");
        }
    }
}
