#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteFilter {
    pub url: String,
    pub tag: String,
    pub force_policy: Option<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyGroup {
    pub name: String,
    pub group_type: String,
    pub filter: String,
    pub members: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConvertedRule {
    pub rule: String,
    pub policy: String,
}

impl ConvertedRule {
    pub fn render(&self) -> String {
        if let Some(rule) = self.rule.strip_suffix(",no-resolve") {
            format!("{},{},no-resolve", rule, self.policy)
        } else {
            format!("{},{}", self.rule, self.policy)
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedConfig {
    pub remote_filters: Vec<RemoteFilter>,
    pub local_rules: Vec<String>,
    pub policy_groups: Vec<PolicyGroup>,
    pub final_policy: Option<String>,
}

pub fn parse_config(input: &str) -> Result<ParsedConfig, String> {
    let mut parsed = ParsedConfig::default();
    let mut section = String::new();

    for (line_number, raw) in input.lines().enumerate() {
        let line = raw.trim().trim_start_matches('\u{feff}').trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || line.starts_with("//")
        {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }

        match section.as_str() {
            "policy" => {
                if let Some(group) = parse_policy_group(line) {
                    if parsed
                        .policy_groups
                        .iter()
                        .all(|existing| existing.name != group.name)
                    {
                        parsed.policy_groups.push(group);
                    }
                }
            }
            "filter_local" => {
                if line
                    .split(',')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .eq_ignore_ascii_case("final")
                {
                    parsed.final_policy = line
                        .split(',')
                        .nth(1)
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                        .map(str::to_string);
                } else {
                    parsed.local_rules.push(line.to_string());
                }
            }
            "filter_remote" => {
                if let Some(filter) = parse_remote_filter(line)
                    .map_err(|e| format!("[filter_remote] 第 {} 行：{}", line_number + 1, e))?
                {
                    if filter.enabled {
                        if parsed.remote_filters.len() >= 64 {
                            return Err("[filter_remote] 订阅数量超过 64 个".into());
                        }
                        parsed.remote_filters.push(filter);
                    }
                }
            }
            _ => {}
        }
    }

    if parsed.remote_filters.is_empty() && parsed.local_rules.is_empty() {
        return Err("配置中没有可导入的 [filter_remote] 或 [filter_local] 分流规则".into());
    }
    Ok(parsed)
}

pub fn parse_remote_filter(line: &str) -> Result<Option<RemoteFilter>, String> {
    let mut fields = line.split(',').map(str::trim);
    let url = fields.next().unwrap_or_default();
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Ok(None);
    }
    let mut tag = String::new();
    let mut force_policy = None;
    let mut enabled = true;
    for field in fields {
        let Some((key, value)) = field.split_once('=') else {
            continue;
        };
        match key.trim().to_ascii_lowercase().as_str() {
            "tag" => tag = value.trim().to_string(),
            "force-policy" => force_policy = Some(value.trim().to_string()),
            "enabled" => enabled = value.trim().eq_ignore_ascii_case("true"),
            _ => {}
        }
    }
    Ok(Some(RemoteFilter {
        url: normalize_github_url(url),
        tag,
        force_policy,
        enabled,
    }))
}

fn parse_policy_group(line: &str) -> Option<PolicyGroup> {
    let mut fields = line.split(',').map(str::trim);
    let (method, name) = fields.next()?.split_once('=')?;
    let name = name.trim();
    if name.is_empty() || is_builtin_policy(name) {
        return None;
    }
    let group_type = match method.trim().to_ascii_lowercase().as_str() {
        "static" => "select",
        "url-latency-benchmark" => "url-test",
        "available" => "fallback",
        "round-robin" => "load-balance",
        _ => return None,
    };
    let filter = fields
        .clone()
        .filter_map(|field| field.split_once('='))
        .find(|(key, _)| key.trim().eq_ignore_ascii_case("server-tag-regex"))
        .map(|(_, value)| value.trim().to_string())
        .unwrap_or_default();
    let members = fields
        .filter(|field| !field.contains('=') && !field.is_empty())
        .map(normalize_policy)
        .collect();
    Some(PolicyGroup {
        name: name.to_string(),
        group_type: group_type.to_string(),
        filter,
        members,
    })
}

pub fn convert_rule_line(line: &str, force_policy: Option<&str>) -> Option<ConvertedRule> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with(';') || line.starts_with("//") {
        return None;
    }
    let fields: Vec<&str> = line.split(',').map(str::trim).collect();
    if fields.len() < 2 || fields.len() > 4 {
        return None;
    }
    let kind = fields[0].to_ascii_lowercase();
    let value = fields[1].trim_matches(|c| c == '"' || c == '\'');
    if value.is_empty() {
        return None;
    }
    let source_policy = force_policy
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            fields
                .get(2)
                .copied()
                .filter(|value| !value.eq_ignore_ascii_case("no-resolve"))
        })?;
    if fields
        .get(3)
        .map(|v| !v.eq_ignore_ascii_case("no-resolve"))
        .unwrap_or(false)
    {
        return None;
    }
    let policy = normalize_policy(source_policy);
    let mut rule = match kind.as_str() {
        "host" | "domain" => format!("DOMAIN,{}", value),
        "host-suffix" | "domain-suffix" => {
            format!("DOMAIN-SUFFIX,{}", value.trim_start_matches("*."))
        }
        "host-keyword" | "domain-keyword" => format!("DOMAIN-KEYWORD,{}", value),
        "host-regex" | "domain-regex" => format!("DOMAIN-REGEX,{}", value),
        "host-wildcard" => format!("DOMAIN-REGEX,{}", wildcard_to_regex(value)),
        "ip-cidr" | "ipcidr" => format!("IP-CIDR,{}", value),
        "ip6-cidr" | "ip-cidr6" | "ipcidr6" => format!("IP-CIDR6,{}", value),
        "geoip" => format!("GEOIP,{}", value.to_ascii_uppercase()),
        "ip-asn" => format!("IP-ASN,{}", value.parse::<u32>().ok()?),
        "url-regex" | "user-agent" | "process-name" => return None,
        _ => return None,
    };
    if fields[2..]
        .iter()
        .any(|field| field.eq_ignore_ascii_case("no-resolve"))
        && matches!(
            kind.as_str(),
            "ip-cidr" | "ipcidr" | "ip6-cidr" | "ip-cidr6" | "ipcidr6" | "geoip" | "ip-asn"
        )
    {
        rule.push_str(",no-resolve");
    }
    Some(ConvertedRule { rule, policy })
}

pub fn normalize_policy(policy: &str) -> String {
    match policy.trim().to_ascii_lowercase().as_str() {
        "direct" => "DIRECT".into(),
        "proxy" => "PROXY".into(),
        "reject" | "reject-tiny" => "REJECT".into(),
        "reject-drop" => "REJECT-DROP".into(),
        "pass" => "PASS".into(),
        _ => policy.trim().to_string(),
    }
}

pub fn is_builtin_policy(policy: &str) -> bool {
    matches!(
        normalize_policy(policy).as_str(),
        "DIRECT" | "PROXY" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE"
    )
}

fn wildcard_to_regex(value: &str) -> String {
    let mut regex = String::from("^");
    for ch in value.chars() {
        match ch {
            '*' => regex.push_str(".*"),
            '.' | '+' | '?' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\' => {
                regex.push('\\');
                regex.push(ch);
            }
            _ => regex.push(ch),
        }
    }
    regex.push('$');
    regex
}

pub fn normalize_github_url(url: &str) -> String {
    if let Some(path) = url.strip_prefix("https://github.com/") {
        if let Some((repository, rest)) = path.split_once("/raw/") {
            return format!("https://raw.githubusercontent.com/{}/{}", repository, rest);
        }
        if let Some((repository, rest)) = path.split_once("/blob/") {
            return format!("https://raw.githubusercontent.com/{}/{}", repository, rest);
        }
    }
    url.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quanx_policy_groups_and_filter_subscriptions() {
        let config = r#"
[policy]
static=兜底策略, proxy, direct
url-latency-benchmark=香港节点, server-tag-regex=港|HK|Hong, check-interval=600
[filter_local]
host-suffix, local, direct
final, 兜底策略
[filter_remote]
https://github.com/example/rules/raw/main/proxy.list, tag=proxy rules, force-policy=兜底策略, enabled=true
https://example.com/disabled.list, enabled=false
[rewrite_remote]
https://example.com/rewrite
"#;
        let parsed = parse_config(config).unwrap();
        assert_eq!(parsed.policy_groups.len(), 2);
        assert_eq!(parsed.policy_groups[1].filter, "港|HK|Hong");
        assert_eq!(parsed.policy_groups[0].members, vec!["PROXY", "DIRECT"]);
        assert_eq!(parsed.final_policy.as_deref(), Some("兜底策略"));
        assert_eq!(parsed.local_rules.len(), 1);
        assert_eq!(parsed.remote_filters.len(), 1);
        assert_eq!(
            parsed.remote_filters[0].url,
            "https://raw.githubusercontent.com/example/rules/main/proxy.list"
        );
        assert_eq!(
            parsed.remote_filters[0].force_policy.as_deref(),
            Some("兜底策略")
        );
    }

    #[test]
    fn converts_supported_rules_and_skips_non_routing_rules() {
        assert_eq!(
            convert_rule_line("host-suffix, *.example.com, proxy", None),
            Some(ConvertedRule {
                rule: "DOMAIN-SUFFIX,example.com".into(),
                policy: "PROXY".into(),
            })
        );
        assert_eq!(
            convert_rule_line("ip-cidr, 192.0.2.0/24, direct", None)
                .unwrap()
                .rule,
            "IP-CIDR,192.0.2.0/24"
        );
        assert_eq!(
            convert_rule_line("ip-cidr,192.0.2.0/24,direct,no-resolve", None)
                .unwrap()
                .render(),
            "IP-CIDR,192.0.2.0/24,DIRECT,no-resolve"
        );
        assert_eq!(
            convert_rule_line("host, example.com, direct", Some("拒绝广告"))
                .unwrap()
                .policy,
            "拒绝广告"
        );
        assert_eq!(
            convert_rule_line("host-wildcard, *.example.com, proxy", None)
                .unwrap()
                .rule,
            "DOMAIN-REGEX,^.*\\.example\\.com$"
        );
        assert!(convert_rule_line("url-regex, /ads/.*, reject", None).is_none());
    }
}
