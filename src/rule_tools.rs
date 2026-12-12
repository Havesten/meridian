//! On-demand rule provider health and explicitly limited domain evaluation.
use crate::mihomo::MihomoManager;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

fn refresh_errors() -> &'static Mutex<BTreeMap<String, String>> {
    static ERRORS: OnceLock<Mutex<BTreeMap<String, String>>> = OnceLock::new();
    ERRORS.get_or_init(|| Mutex::new(BTreeMap::new()))
}
pub async fn providers(manager: &MihomoManager) -> Value {
    let settings = manager.settings();
    let status = manager.status().await;
    let (core, error) = if status.running {
        match manager
            .controller_request(reqwest::Method::GET, &["providers", "rules"], None, &[])
            .await
        {
            Ok(v) => (v, String::new()),
            Err(_) => (json!({}), "暂时无法读取核心规则源状态".into()),
        }
    } else {
        (json!({}), "核心未运行".into())
    };
    let errors = refresh_errors().lock().unwrap();
    let mut items = Vec::new();
    for provider in &settings.rule_providers {
        let v = &core["providers"][&provider.name];
        items.push(json!({"name":provider.name,"enabled":provider.enabled,"rule_count":v["ruleCount"].as_u64(),"updated_at":v["updatedAt"].as_str().filter(|s|s.len()<=40),"kind":"extra","refreshable":provider.enabled && status.running,"error":errors.get(&provider.name).cloned().unwrap_or_default()}));
    }
    let ad = manager.ad_rules_status();
    if ad.installed {
        let v = &core["providers"]["__meridian_ads"];
        items.push(json!({"name":"广告策略","enabled":ad.enabled,"rule_count":v["ruleCount"].as_u64().or(Some(ad.rule_count as u64)),"updated_at":v["updatedAt"].as_str().filter(|s|s.len()<=40),"kind":"ad","refreshable":false,"error":""}));
    }
    json!({"ok":true,"providers":items,"error":error})
}
pub async fn refresh(manager: &MihomoManager, name: &str) -> Result<Value, String> {
    let settings = manager.settings();
    let provider = settings
        .rule_providers
        .iter()
        .find(|p| p.name == name)
        .ok_or("规则源不存在")?;
    if !provider.enabled {
        return Err("请先开启此规则源".into());
    }
    if !manager.status().await.running {
        return Err("核心未运行".into());
    }
    let result = manager
        .controller_request(
            reqwest::Method::PUT,
            &["providers", "rules", name],
            None,
            &[],
        )
        .await;
    {
        let mut errors = refresh_errors().lock().unwrap();
        errors.retain(|name, _| settings.rule_providers.iter().any(|p| p.name == *name));
        if result.is_ok() {
            errors.remove(name);
        } else if errors.len() < 64 {
            errors.insert(name.into(), "最近一次手动刷新失败；保留原规则".into());
        }
    }
    if result.is_err() {
        return Err("规则源刷新失败，已保留原规则".into());
    }
    Ok(providers(manager).await)
}
pub fn domain(input: &str) -> Result<String, String> {
    let input = input.trim().trim_end_matches('.').to_ascii_lowercase();
    if input.is_empty()
        || input.len() > 253
        || input.parse::<std::net::IpAddr>().is_ok()
        || input.split('.').any(|p| {
            p.is_empty()
                || p.len() > 63
                || p.starts_with('-')
                || p.ends_with('-')
                || !p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err("请输入有效域名，不包含协议、路径或端口".into());
    }
    Ok(input)
}
pub async fn inspect(manager: &MihomoManager, input: &str) -> Result<Value, String> {
    let domain = domain(input)?;
    if !manager.status().await.running {
        return Err("请先启动核心".into());
    }
    if let Ok(value) = manager
        .controller_request(
            reqwest::Method::GET,
            &["rules", "inspect"],
            None,
            &[("domain", domain.as_str())],
        )
        .await
    {
        if value["mode"] == "configuration" && value["matches"].is_array() {
            return Ok(value);
        }
    }
    let value = manager
        .controller_request(reqwest::Method::GET, &["rules"], None, &[])
        .await
        .map_err(|_| "无法读取核心分流规则")?;
    Ok(inspect_basic(&domain, &value))
}
fn inspect_basic(domain: &str, value: &Value) -> Value {
    let mut matches = Vec::new();
    let mut skipped = 0;
    let mut truncated = false;
    if let Some(rules) = value["rules"].as_array() {
        for (index, rule) in rules.iter().enumerate() {
            if rule["extra"]["disabled"] == true {
                continue;
            }
            let payload = rule["payload"].as_str().unwrap_or("").to_ascii_lowercase();
            let kind = rule["type"].as_str().unwrap_or("");
            let matched = match kind {
                "Domain" => domain == payload,
                "DomainSuffix" => {
                    domain == payload
                        || domain
                            .strip_suffix(&payload)
                            .is_some_and(|prefix| prefix.ends_with('.'))
                }
                "DomainKeyword" => !payload.is_empty() && domain.contains(&payload),
                "Match" => true,
                _ => {
                    skipped += 1;
                    continue;
                }
            };
            if matched {
                matches.push(json!({"index":index,"rule":format!("{kind},{payload}"),"policy":rule["proxy"].as_str().unwrap_or(""),"source":"运行配置","unresolved_before":skipped}));
                if matches.len() == 32 {
                    truncated = index + 1 < rules.len();
                    break;
                }
            }
        }
    }
    let note = if truncated {
        "域名配置推演。结果达到 32 项上限，后续规则未继续推演。当前核心仅提供基础规则信息；规则集、GeoSite、IP、端口与进程规则未参与，不代表真实连接的最终命中。"
    } else {
        "域名配置推演。当前核心仅提供基础规则信息；规则集、GeoSite、IP、端口与进程规则未参与，不代表真实连接的最终命中。"
    };
    json!({"ok":true,"domain":domain,"mode":"configuration","matches":matches,"skipped_count":skipped,"truncated":truncated,"complete":skipped==0&&!truncated,"note":note})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_urls_paths_ip_and_control_characters() {
        for input in [
            "https://example.com",
            "example.com:443",
            "../x",
            "127.0.0.1",
            "a\nb.example",
            "-a.example",
            "a..example",
        ] {
            assert!(domain(input).is_err(), "{input}")
        }
        assert_eq!(domain("Example.COM.").unwrap(), "example.com");
    }
    #[test]
    fn suffix_has_label_boundary_and_unknown_rules_are_explicit() {
        let rules = json!({"rules":[{"type":"RuleSet","payload":"fixture-provider","proxy":"REJECT"},{"type":"DomainSuffix","payload":"example.com","proxy":"DIRECT"},{"type":"Match","proxy":"PROXY"}]});
        let good = inspect_basic("sub.example.com", &rules);
        assert_eq!(good["matches"].as_array().unwrap().len(), 2);
        assert_eq!(good["matches"][0]["unresolved_before"], 1);
        assert_eq!(good["complete"], false);
        assert_eq!(
            inspect_basic("badexample.com", &rules)["matches"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
    #[test]
    fn matching_limit_marks_unvisited_rules_incomplete() {
        let mut rules = vec![json!({"type":"Match","proxy":"DIRECT"}); 32];
        let exact = inspect_basic("example.com", &json!({"rules":rules}));
        assert_eq!(exact["matches"].as_array().unwrap().len(), 32);
        assert_eq!(exact["truncated"], false);
        assert_eq!(exact["complete"], true);
        rules.push(json!({"type":"RuleSet","payload":"later-provider","proxy":"REJECT"}));
        let truncated = inspect_basic("example.com", &json!({"rules":rules}));
        assert_eq!(truncated["matches"].as_array().unwrap().len(), 32);
        assert_eq!(truncated["skipped_count"], 0);
        assert_eq!(truncated["truncated"], true);
        assert_eq!(truncated["complete"], false);
        assert!(truncated["note"].as_str().unwrap().contains("32 项上限"));
    }
}
