use super::*;
use crate::fakeip::{DomainRules, FakeIpPool};
use std::net::Ipv4Addr;

struct Fixture {
    state: Arc<AppState>,
    mihomo: Arc<MihomoManager>,
    security: Arc<Security>,
    dir: std::path::PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let mut random = [0; 8];
        getrandom::getrandom(&mut random).unwrap();
        let dir =
            std::env::temp_dir().join(format!("mihomo-ad-http-{}", web_security::hex(&random)));
        std::fs::create_dir(&dir).unwrap();
        let state = Arc::new(AppState::new(
            vec![],
            vec![],
            None,
            String::new(),
            Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 4096)),
            Arc::new(DomainRules::new(vec![])),
            "br0".into(),
            15353,
            12345,
            Some(dir.join("state.json").to_string_lossy().into_owned()),
        ));
        state
            .initialize_admin_password("Strong-fixture-pass123!")
            .unwrap();
        let security = Security::load(state.state_path.as_deref()).unwrap();
        let mihomo = Arc::new(MihomoManager::new(dir.join("mihomo"), "br0".into()));
        Self {
            state,
            mihomo,
            security,
            dir,
        }
    }

    fn path(&self, path: &str) -> String {
        format!(
            "/{}{}",
            self.security.settings.read().unwrap().entry_path,
            path
        )
    }

    async fn request(&self, method: &str, path: &str, body: &str, headers: &str) -> String {
        let (mut client, server) = tokio::io::duplex(1024 * 1024);
        let (state, mihomo, security) = (
            self.state.clone(),
            self.mihomo.clone(),
            self.security.clone(),
        );
        let task = tokio::spawn(async move {
            handle_http(
                server,
                state,
                mihomo,
                security,
                "192.0.2.17:10000".parse().unwrap(),
                true,
                9090,
            )
            .await
            .unwrap();
        });
        client.write_all(
            format!(
                "{method} {path} HTTP/1.1\r\nHost: home.example.com:9443\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{headers}\r\n{body}",
                body.len()
            )
            .as_bytes(),
        ).await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        task.await.unwrap();
        response
    }

    async fn management_headers(&self) -> String {
        let login = self
            .request(
                "POST",
                &self.path("/api/auth/login"),
                r#"{"password":"Strong-fixture-pass123!"}"#,
                "",
            )
            .await;
        assert!(login.starts_with("HTTP/1.1 200"), "{login}");
        let cookie = header_values(&login, "set-cookie")[0]
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let sid = cookie.split_once('=').unwrap().1;
        let csrf = self.security.management_csrf(sid);
        format!("Cookie: {cookie}\r\nOrigin: https://home.example.com:9443\r\nX-Management-Token: {csrf}\r\n")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn response_json(response: &str) -> serde_json::Value {
    serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
}

#[tokio::test]
async fn cancelled_http_settings_request_finishes_authenticated_transaction() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    let fixture = Fixture::new();
    let binary = fixture.dir.join("slow-validator");
    let marker = fixture.dir.join("validation-started");
    std::fs::write(
        &binary,
        format!(
            "#!/bin/sh\nprintf x > '{}'\nsleep 0.25\nexit 0\n",
            marker.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
    let data_dir = fixture.dir.join("core-data");
    let body = serde_json::json!({
        "binary_path": binary.to_string_lossy(),
        "data_dir": data_dir.to_string_lossy(),
        "enabled": false,
        "route_cn_direct": false
    })
    .to_string();
    let path = fixture.path("/api/mihomo/settings/patch");
    let anonymous = fixture.request("POST", &path, &body, "").await;
    assert!(anonymous.starts_with("HTTP/1.1 401"), "{anonymous}");
    let headers = fixture.management_headers().await;
    let missing_token = headers.replace("X-Management-Token", "X-Missing-Token");
    let rejected = fixture.request("POST", &path, &body, &missing_token).await;
    assert!(rejected.starts_with("HTTP/1.1 403"), "{rejected}");
    assert!(
        !marker.exists(),
        "rejected requests must not start a transaction"
    );

    let (mut client, server) = tokio::io::duplex(1024 * 1024);
    let (state, mihomo, security) = (
        Arc::clone(&fixture.state),
        Arc::clone(&fixture.mihomo),
        Arc::clone(&fixture.security),
    );
    let task = tokio::spawn(async move {
        handle_http(
            server,
            state,
            mihomo,
            security,
            "192.0.2.17:10000".parse().unwrap(),
            true,
            9090,
        )
        .await
    });
    client
        .write_all(
            format!(
                "POST {path} HTTP/1.1\r\nHost: home.example.com:9443\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{headers}\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    // The suite runs many authenticated operations concurrently; allow the
    // shared operation slot and two-thread runtime to schedule this validator.
    tokio::time::timeout(Duration::from_secs(12), async {
        while !marker.exists() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("authenticated HTTP handler must start the slow validator");
    assert!(!task.is_finished(), "validator should still be running");
    assert_ne!(
        fixture.mihomo.settings().binary_path,
        binary.to_string_lossy()
    );
    // This is the same cancellation boundary used by the HTTP server's
    // request timeout: drop handle_http while the settings operation awaits.
    task.abort();
    drop(client);
    assert!(task.await.unwrap_err().is_cancelled());

    tokio::time::timeout(Duration::from_secs(3), async {
        while fixture.mihomo.settings().binary_path != binary.to_string_lossy() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("cancelled HTTP response must not cancel the settings transaction");
    let persisted = MihomoManager::new(fixture.dir.join("mihomo"), "br0".into());
    let settings = persisted.settings();
    assert_eq!(settings.binary_path, binary.to_string_lossy());
    assert_eq!(settings.data_dir, data_dir.to_string_lossy());
    assert!(!settings.enabled);
    assert!(!settings.route_cn_direct);
    assert!(fixture.dir.join("mihomo/config.yaml").is_file());
    let view = fixture
        .request("GET", &fixture.path("/api/mihomo"), "", &headers)
        .await;
    assert!(view.starts_with("HTTP/1.1 200"), "{view}");
    let anonymous = fixture
        .request("GET", &fixture.path("/api/mihomo"), "", "")
        .await;
    assert!(anonymous.starts_with("HTTP/1.1 401"), "{anonymous}");
}

#[tokio::test]
async fn ad_rule_routes_require_session_origin_and_management_token() {
    let fixture = Fixture::new();
    let path = fixture.path("/api/mihomo/ad-rules/validate");
    let request = r#"{"url":"http://127.0.0.1/internal.yaml"}"#;
    assert!(fixture
        .request("POST", &path, request, "")
        .await
        .starts_with("HTTP/1.1 401"));

    let headers = fixture.management_headers().await;
    assert!(fixture
        .request(
            "POST",
            &path,
            request,
            &headers.replace(
                "Origin: https://home.example.com:9443",
                "Origin: https://evil.example"
            )
        )
        .await
        .starts_with("HTTP/1.1 403"));
    let response = fixture.request("POST", &path, request, &headers).await;
    assert!(response.starts_with("HTTP/1.1 400"), "{response}");
    assert!(response.contains("HTTPS"));
    assert!(!response.contains("127.0.0.1"));

    let view = fixture
        .request("GET", &fixture.path("/api/mihomo"), "", &headers)
        .await;
    assert!(view.starts_with("HTTP/1.1 200"));
    let ad_rules = &response_json(&view)["ad_rules"];
    assert_eq!(ad_rules["installed"], false);
    assert_eq!(ad_rules["enabled"], false);
    assert_eq!(ad_rules["rule_count"], 0);
}

#[tokio::test]
async fn ad_rule_toggle_requires_session_origin_token_and_boolean() {
    let fixture = Fixture::new();
    let path = fixture.path("/api/mihomo/ad-rules/toggle");
    let body = r#"{"enabled":false}"#;
    let response = fixture.request("POST", &path, body, "").await;
    assert!(response.starts_with("HTTP/1.1 401"), "{response}");

    let headers = fixture.management_headers().await;
    for untrusted in [
        headers.replace(
            "Origin: https://home.example.com:9443",
            "Origin: https://evil.example",
        ),
        headers.replace("X-Management-Token", "X-Missing-Token"),
    ] {
        let response = fixture.request("POST", &path, body, &untrusted).await;
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    }
    for invalid in [r#"{}"#, r#"{"enabled":"false"}"#, r#"{"enabled":null}"#] {
        let response = fixture.request("POST", &path, invalid, &headers).await;
        assert!(response.starts_with("HTTP/1.1 400"), "{response}");
        assert!(fixture.mihomo.settings().ad_rules_enabled);
    }
}

#[tokio::test]
async fn ad_rule_toggle_rejects_enabling_missing_policy_and_can_persist_disabled() {
    let fixture = Fixture::new();
    let path = fixture.path("/api/mihomo/ad-rules/toggle");
    let headers = fixture.management_headers().await;
    let response = fixture
        .request("POST", &path, r#"{"enabled":true}"#, &headers)
        .await;
    assert!(response.starts_with("HTTP/1.1 400"), "{response}");

    let response = fixture
        .request("POST", &path, r#"{"enabled":false}"#, &headers)
        .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let view = response_json(&response);
    assert_eq!(view["ad_rules"]["installed"], false);
    assert_eq!(view["ad_rules"]["enabled"], false);
    assert!(!fixture.mihomo.settings().ad_rules_enabled);
    let reloaded = MihomoManager::new(fixture.dir.join("mihomo"), "br0".into());
    assert!(!reloaded.settings().ad_rules_enabled);
}

#[tokio::test]
async fn ad_rule_toggle_removes_runtime_policy_and_restores_it_without_deleting_data() {
    let fixture = Fixture::new();
    let path = fixture.path("/api/mihomo/ad-rules/toggle");
    let headers = fixture.management_headers().await;
    let policy_path = std::path::Path::new(&fixture.mihomo.settings().data_dir)
        .join("rule_providers/zxproxy_ads.yaml");
    std::fs::create_dir_all(policy_path.parent().unwrap()).unwrap();
    let policy = include_bytes!("mihomo_ad_rules_fixtures/awa_payload.yaml");
    std::fs::write(&policy_path, policy).unwrap();
    let db = crate::storage::application_db_path(&fixture.dir);
    crate::storage::append_ad_block_records(
        &db,
        &[crate::storage::AdBlockRecord {
            timestamp: 1_800_000_000,
            host: "ads.example.com".into(),
        }],
    )
    .unwrap();

    for enabled in [false, true, false] {
        let response = fixture
            .request(
                "POST",
                &path,
                &serde_json::json!({"enabled": enabled}).to_string(),
                &headers,
            )
            .await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let state = response_json(&response);
        assert_eq!(state["ad_rules"]["installed"], true);
        assert_eq!(state["ad_rules"]["enabled"], enabled);
        assert_eq!(state["ad_rules"]["rule_count"], 2);

        let runtime: serde_json::Value =
            serde_json::from_slice(&std::fs::read(fixture.dir.join("mihomo/config.yaml")).unwrap())
                .unwrap();
        assert_eq!(
            runtime["rule-providers"].get("__zxproxy_ads").is_some(),
            enabled
        );
        assert_eq!(
            runtime["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|rule| { rule.as_str() == Some("RULE-SET,__zxproxy_ads,REJECT,no-resolve") }),
            enabled
        );
        assert_eq!(std::fs::read(&policy_path).unwrap(), policy);
        let records = crate::storage::load_ad_block_records(&db, 200).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].host, "ads.example.com");

        let view = fixture
            .request("GET", &fixture.path("/api/mihomo"), "", &headers)
            .await;
        assert_eq!(response_json(&view)["ad_rules"]["enabled"], enabled);
    }
    let reloaded = MihomoManager::new(fixture.dir.join("mihomo"), "br0".into());
    assert!(!reloaded.settings().ad_rules_enabled);
    assert!(reloaded.ad_rules_status().installed);
    assert!(!reloaded.ad_rules_status().enabled);
}

#[tokio::test]
async fn ad_rule_routes_reject_oversized_requests_before_parsing() {
    let fixture = Fixture::new();
    let headers = fixture.management_headers().await;
    let body = format!("{{\"url\":\"{}\"}}", "a".repeat(5000));
    let response = fixture
        .request(
            "POST",
            &fixture.path("/api/mihomo/ad-rules/import"),
            &body,
            &headers,
        )
        .await;
    assert!(response.starts_with("HTTP/1.1 413"), "{response}");
}

#[tokio::test]
async fn extra_rule_sources_can_be_disabled_independently_and_reenabled_after_reload() {
    let mut fixture = Fixture::new();
    let path = fixture.path("/api/mihomo/settings/patch");
    let headers = fixture.management_headers().await;
    let original = fixture.mihomo.settings();
    for enabled in [false, true] {
        let providers = serde_json::json!([
            {
                "name": "optional_ads",
                "enabled": enabled,
                "url": "https://example.com/ads.yaml",
                "behavior": "domain",
                "format": "yaml",
                "policy": "REJECT",
                "update_interval_hours": 24
            },
            {
                "name": "always_direct",
                "enabled": true,
                "url": "https://example.com/direct.yaml",
                "behavior": "domain",
                "format": "yaml",
                "policy": "DIRECT",
                "update_interval_hours": 12
            }
        ]);
        let response = fixture
            .request(
                "POST",
                &path,
                &serde_json::json!({"rule_providers": providers}).to_string(),
                &headers,
            )
            .await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        let state = response_json(&response);
        assert_eq!(state["settings"]["rule_providers"], providers);
        assert_eq!(state["settings"]["mixed_port"], original.mixed_port);
        assert_eq!(
            state["settings"]["ad_rules_enabled"],
            original.ad_rules_enabled
        );
        let runtime: serde_json::Value =
            serde_json::from_slice(&std::fs::read(fixture.dir.join("mihomo/config.yaml")).unwrap())
                .unwrap();
        assert_eq!(
            runtime["rule-providers"].get("optional_ads").is_some(),
            enabled
        );
        assert!(runtime["rule-providers"].get("always_direct").is_some());
        let rules = runtime["rules"].as_array().unwrap();
        assert_eq!(
            rules
                .iter()
                .any(|rule| { rule.as_str() == Some("RULE-SET,optional_ads,REJECT,no-resolve") }),
            enabled
        );
        assert!(rules
            .iter()
            .any(|rule| { rule.as_str() == Some("RULE-SET,always_direct,DIRECT,no-resolve") }));

        let view = fixture
            .request("GET", &fixture.path("/api/mihomo"), "", &headers)
            .await;
        assert_eq!(
            response_json(&view)["settings"]["rule_providers"],
            providers
        );
        let reloaded = MihomoManager::new(fixture.dir.join("mihomo"), "br0".into());
        assert_eq!(reloaded.settings().rule_providers.len(), 2);
        assert_eq!(reloaded.settings().rule_providers[0].enabled, enabled);
        assert!(reloaded.settings().rule_providers[1].enabled);
        fixture.mihomo = Arc::new(reloaded);
    }
}

#[tokio::test]
async fn ad_block_records_are_authenticated_persisted_and_clearable() {
    let fixture = Fixture::new();
    let db = crate::storage::application_db_path(&fixture.dir);
    crate::storage::append_ad_block_records(
        &db,
        &[crate::storage::AdBlockRecord {
            timestamp: 1_800_000_000,
            host: "ads.example.com".into(),
        }],
    )
    .unwrap();

    let path = fixture.path("/api/mihomo/ad-block-records");
    assert!(fixture
        .request("GET", &path, "", "")
        .await
        .starts_with("HTTP/1.1 401"));

    let headers = fixture.management_headers().await;
    let response = fixture.request("GET", &path, "", &headers).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("ads.example.com"));
    assert!(response.contains("1800000000"));
    assert!(!response.contains("192.168."));

    let no_token = headers.replace("X-Management-Token", "X-Missing-Token");
    assert!(fixture
        .request(
            "POST",
            &fixture.path("/api/mihomo/ad-block-records/clear"),
            "{}",
            &no_token
        )
        .await
        .starts_with("HTTP/1.1 403"));
    assert!(fixture
        .request(
            "POST",
            &fixture.path("/api/mihomo/ad-block-records/clear"),
            "{}",
            &headers
        )
        .await
        .starts_with("HTTP/1.1 200"));
    let empty = fixture.request("GET", &path, "", &headers).await;
    assert!(empty.contains(r#""records":[]"#), "{empty}");
}
