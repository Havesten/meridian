//! HTTP access-policy boundary tests. Never starts the firewall helper.
use super::*;
use crate::fakeip::{DomainRules, FakeIpPool};
use std::{net::Ipv4Addr, path::PathBuf};
const ORIGIN: &str = "https://home.example.com:9443";
const WRONG: &str = r#"{"ssh_wan_enabled":false,"proxy_wan_enabled":false,"password":"incorrect"}"#;
struct Fixture {
    state: Arc<AppState>,
    mihomo: Arc<MihomoManager>,
    security: Arc<Security>,
    dir: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let mut random = [0; 12];
        getrandom::getrandom(&mut random).unwrap();
        let dir = std::env::temp_dir().join(format!("access-http-{}", web_security::hex(&random)));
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
    fn path(&self, p: &str) -> String {
        format!(
            "/{}{}",
            self.security.settings.read().unwrap().entry_path,
            p
        )
    }
    async fn sid(&self) -> String {
        self.security
            .login(
                "192.0.2.88".parse().unwrap(),
                true,
                "Strong-fixture-pass123!".into(),
                None,
                self.state.clone(),
            )
            .await
            .unwrap()
    }
    fn headers(&self, sid: &str) -> String {
        format!(
            "Cookie: {}={sid}\r\nOrigin: {ORIGIN}\r\nX-Management-Token: {}\r\n",
            cookie_name(true),
            self.security.management_csrf(sid)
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
                "192.0.2.88:10000".parse().unwrap(),
                true,
                9090,
            )
            .await
            .unwrap()
        });
        client.write_all(format!("{method} {path} HTTP/1.1\r\nHost: home.example.com:9443\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{headers}\r\n{body}",body.len()).as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = String::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_string(&mut response))
            .await
            .unwrap()
            .unwrap();
        task.await.unwrap();
        response
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
fn status(response: &str, code: u16) {
    assert!(
        response.starts_with(&format!("HTTP/1.1 {code} ")),
        "expected {code}: {}",
        response.lines().next().unwrap_or("")
    );
}

#[tokio::test]
async fn access_is_hidden_authenticated_and_session_scoped() {
    let f = Fixture::new();
    status(&f.request("GET", "/api/access", "", "").await, 404);
    status(&f.request("GET", &f.path("/api/access"), "", "").await, 401);
    let sid = f.sid().await;
    let response = f
        .request("GET", &f.path("/api/session"), "", &f.headers(&sid))
        .await;
    status(&response, 200);
    let value: serde_json::Value =
        serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(value["csrf"], f.security.management_csrf(&sid));
    f.security.revoke(Some(&sid));
    status(
        &f.request("POST", &f.path("/api/access"), WRONG, &f.headers(&sid))
            .await,
        401,
    );
}
#[tokio::test]
async fn access_posts_require_single_origin_and_management_token() {
    let f = Fixture::new();
    let sid = f.sid().await;
    let cookie = format!("Cookie: {}={sid}\r\n", cookie_name(true));
    let token = f.security.management_csrf(&sid);
    for headers in [cookie.clone(),format!("{cookie}Origin: {ORIGIN}\r\n"),
        format!("{cookie}Origin: https://attacker.example\r\nX-Management-Token: {token}\r\n"),
        format!("{cookie}Origin: {ORIGIN}\r\nOrigin: {ORIGIN}\r\nX-Management-Token: {token}\r\n"),
        format!("{cookie}Origin: {ORIGIN}\r\nX-Management-Token: {token}\r\nX-Management-Token: {token}\r\n"),
        format!("{cookie}Origin: {ORIGIN}\r\nX-Management-Token: {}\r\n","0".repeat(64)),
        format!("{cookie}Origin: {ORIGIN}\r\nX-Terminal-Token: {}\r\n",f.security.terminal_csrf(&sid))] {
        status(&f.request("POST",&f.path("/api/access"),WRONG,&headers).await,403);
    }
    assert!(!f.dir.join("access.conf").exists());
}
#[tokio::test]
async fn access_requires_password_again_and_enabled_captcha() {
    let f = Fixture::new();
    let sid = f.sid().await;
    status(
        &f.request("POST", &f.path("/api/access"), WRONG, &f.headers(&sid))
            .await,
        401,
    );
    assert!(!f.dir.join("access.conf").exists());
    let f = Fixture::new();
    let sid = f.sid().await;
    f.security.settings.write().unwrap().captcha_enabled = true;
    let body = r#"{"ssh_wan_enabled":false,"proxy_wan_enabled":false,"password":"Strong-fixture-pass123!"}"#;
    status(
        &f.request("POST", &f.path("/api/access"), body, &f.headers(&sid))
            .await,
        401,
    );
    assert!(!f.dir.join("access.conf").exists());
}
#[tokio::test]
async fn access_rejects_unknown_targets_and_oversized_bodies() {
    let f = Fixture::new();
    let sid = f.sid().await;
    let body = r#"{"ssh_wan_enabled":false,"proxy_wan_enabled":false,"password":"Strong-fixture-pass123!","command":"id"}"#;
    status(
        &f.request("POST", &f.path("/api/access"), body, &f.headers(&sid))
            .await,
        400,
    );
    status(
        &f.request(
            "POST",
            &f.path("/api/access"),
            &" ".repeat(24 * 1024 + 1),
            &f.headers(&sid),
        )
        .await,
        413,
    );
    assert!(!f.dir.join("access.conf").exists());
}

#[tokio::test]
async fn access_dashboard_assets_are_hidden_until_authenticated() {
    let f = Fixture::new();
    for asset in [
        "/brand-icon.svg",
        "/dashboard.css",
        "/dashboard.js",
        "/mihomo-ui.js",
        "/security-ui.js",
    ] {
        status(&f.request("GET", asset, "", "").await, 404);
        status(&f.request("GET", &f.path(asset), "", "").await, 401);
    }
    let sid = f.sid().await;
    for asset in [
        "/brand-icon.svg",
        "/dashboard.css",
        "/dashboard.js",
        "/mihomo-ui.js",
        "/security-ui.js",
    ] {
        status(
            &f.request("GET", &f.path(asset), "", &f.headers(&sid)).await,
            200,
        );
    }
}

#[tokio::test]
async fn access_native_engine_endpoints_remain_absent_after_login() {
    let f = Fixture::new();
    let sid = f.sid().await;
    let headers = f.headers(&sid);
    for path in ["/api/outbound-groups", "/api/groups"] {
        status(&f.request("GET", &f.path(path), "", &headers).await, 404);
    }
    for path in [
        "/api/node",
        "/api/node/detail",
        "/api/node/update",
        "/api/node/delete",
        "/api/nodes/import",
        "/api/test",
        "/api/outbound-groups",
        "/api/outbound-groups/test",
        "/api/groups",
        "/api/check-domain",
        "/api/tproxy",
    ] {
        status(&f.request("POST", &f.path(path), "{}", &headers).await, 404);
    }
}

#[tokio::test]
async fn access_all_ordinary_mutations_reject_missing_wrong_and_other_session_tokens() {
    let f = Fixture::new();
    let sid = f.sid().await;
    let second_sid = f.sid().await;
    let base = format!(
        "Cookie: {}={sid}\r\nOrigin: {ORIGIN}\r\n",
        cookie_name(true)
    );
    let wrong = format!("{base}X-Management-Token: {}\r\n", "0".repeat(64));
    let other = format!(
        "{base}X-Management-Token: {}\r\n",
        f.security.management_csrf(&second_sid)
    );
    for path in [
        "/api/access",
        "/api/security/settings",
        "/api/auth/password",
        "/api/auth/logout",
        "/api/mihomo/select",
        "/api/mihomo/provider/update",
        "/api/mihomo/delay",
        "/api/mihomo/quanx/update",
        "/api/mihomo/settings/patch",
        "/api/mihomo/settings",
        "/api/mihomo/action",
    ] {
        for headers in [&base, &wrong, &other] {
            status(&f.request("POST", &f.path(path), "{}", headers).await, 403);
        }
    }
    assert!(
        f.security.session_valid(&sid, true),
        "Rejected logout must retain its session"
    );
    assert!(f.mihomo.settings().proxy_password.is_empty());
    assert!(!f.dir.join("access.conf").exists());
}

fn assert_proxy_secret_hidden(response: &str, expected_secret: &str) {
    status(response, 200);
    assert!(
        !response.contains(expected_secret),
        "A settings response disclosed the proxy password"
    );
    let value: serde_json::Value =
        serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert!(value["settings"].get("proxy_password").is_none());
    assert_eq!(value["settings"]["proxy_password_configured"], true);
    assert_eq!(value["settings"]["proxy_username"], "regression-user");
}

#[tokio::test]
async fn access_mihomo_get_and_patch_responses_never_return_the_saved_proxy_password() {
    let f = Fixture::new();
    let sid = f.sid().await;
    let secret = "Fixture-Secret-12345";
    let initial =
        serde_json::json!({"proxy_username":"regression-user","proxy_password":secret}).to_string();
    let response = f
        .request(
            "POST",
            &f.path("/api/mihomo/settings/patch"),
            &initial,
            &f.headers(&sid),
        )
        .await;
    assert_proxy_secret_hidden(&response, secret);
    assert_eq!(f.mihomo.settings().proxy_password, secret);
    let response = f
        .request("GET", &f.path("/api/mihomo"), "", &f.headers(&sid))
        .await;
    assert_proxy_secret_hidden(&response, secret);
    let response = f
        .request(
            "POST",
            &f.path("/api/mihomo/settings/patch"),
            r#"{"proxy_password":"","geo_auto_update":false}"#,
            &f.headers(&sid),
        )
        .await;
    assert_proxy_secret_hidden(&response, secret);
    assert_eq!(
        f.mihomo.settings().proxy_password,
        secret,
        "An empty UI password field must retain the saved credential"
    );
}
