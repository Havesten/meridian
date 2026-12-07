//! HTTP boundary checks for the authenticated terminal; no real SSH is opened.
use super::*;
use crate::fakeip::{DomainRules, FakeIpPool};
use std::{net::Ipv4Addr, path::PathBuf};

const ORIGIN: &str = "https://home.example.com:9443";
const OPEN: &str = r#"{"password":"wrong-password","cols":80,"rows":24}"#;

struct Fixture {
    state: Arc<AppState>,
    mihomo: Arc<MihomoManager>,
    security: Arc<Security>,
    dir: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let mut random = [0; 16];
        getrandom::getrandom(&mut random).unwrap();
        let dir =
            std::env::temp_dir().join(format!("home-terminal-http-{}", web_security::hex(&random)));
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

    async fn login(&self) -> String {
        self.security
            .login(
                "192.0.2.17".parse().unwrap(),
                true,
                "Strong-fixture-pass123!".into(),
                None,
                self.state.clone(),
            )
            .await
            .unwrap()
    }

    fn auth_headers(&self, sid: &str) -> String {
        format!(
            "Cookie: {}={sid}\r\nOrigin: {ORIGIN}\r\nX-Terminal-Token: {}\r\n",
            cookie_name(true),
            self.security.terminal_csrf(sid)
        )
    }

    async fn request(&self, method: &str, path: &str, body: &str, extra: &str) -> String {
        self.request_transport(method, path, body, extra, true)
            .await
    }

    async fn request_transport(
        &self,
        method: &str,
        path: &str,
        body: &str,
        extra: &str,
        secure: bool,
    ) -> String {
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
                secure,
                9090,
            )
            .await
            .unwrap();
        });
        client.write_all(format!(
            "{method} {path} HTTP/1.1\r\nHost: home.example.com:9443\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra}\r\n{body}",
            body.len()
        ).as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = String::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_string(&mut response))
            .await
            .expect("HTTP fixture timed out")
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

fn assert_status(response: &str, status: u16) {
    assert!(
        response.starts_with(&format!("HTTP/1.1 {status} ")),
        "expected HTTP {status}, got {}",
        response.lines().next().unwrap_or("empty response")
    );
}

fn json_body(response: &str) -> serde_json::Value {
    serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
}

#[tokio::test]
async fn terminal_assets_are_hidden_and_require_authentication() {
    let f = Fixture::new();
    for path in [
        "/terminal",
        "/terminal-ui.js",
        "/terminal.css",
        "/vendor/xterm.js",
        "/vendor/xterm.css",
        "/api/terminal/config",
    ] {
        assert_status(&f.request("GET", path, "", "").await, 404);
        assert_status(&f.request("GET", &f.path(path), "", "").await, 401);
        let wrong_entry = format!("/wrong-hidden-path{path}");
        assert_status(&f.request("GET", &wrong_entry, "", "").await, 404);
    }
}

#[tokio::test]
async fn terminal_page_has_csp_and_assets_and_api_stay_in_hidden_scope() {
    let f = Fixture::new();
    let sid = f.login().await;
    let cookie = format!("Cookie: {}={sid}\r\n", cookie_name(true));
    let dashboard = f.request("GET", &f.path("/"), "", &cookie).await;
    assert_status(&dashboard, 200);
    let dashboard_csp = header_values(&dashboard, "content-security-policy");
    assert_eq!(dashboard_csp.len(), 1);
    assert!(dashboard_csp[0].contains("frame-src 'self'"));
    assert!(dashboard_csp[0].contains("frame-ancestors 'none'"));
    assert!(dashboard.contains("X-Frame-Options: DENY"));
    assert!(dashboard.contains(&format!("data-src=\"{}\"", f.path("/terminal"))));
    assert!(dashboard.contains("id=\"mh-binary-repository\""));
    assert!(dashboard.contains("https://github.com/MetaCubeX/mihomo/releases"));

    let page = f.request("GET", &f.path("/terminal"), "", &cookie).await;
    assert_status(&page, 200);
    let policies = header_values(&page, "content-security-policy");
    assert_eq!(policies.len(), 1);
    for directive in [
        "default-src 'none'",
        "script-src 'self'",
        "connect-src 'self'",
        "base-uri 'none'",
        "object-src 'none'",
        "frame-ancestors 'self'",
    ] {
        assert!(policies[0].contains(directive), "missing CSP {directive}");
    }
    assert!(!policies[0].contains("'unsafe-eval'"));
    assert!(page.contains("X-Frame-Options: SAMEORIGIN"));
    assert!(page.contains("Cache-Control: no-store"));
    assert!(page.contains(&format!("src=\"{}\"", f.path("/vendor/xterm.js"))));
    assert!(page.contains(&format!("src=\"{}\"", f.path("/terminal-ui.js"))));
    assert!(!page.contains("返回工作台"));
    assert!(page.contains("再次验证管理密码"));
    assert!(!page.contains("src=\"/vendor/"));
    assert!(!page.contains("src=\"/terminal-ui.js"));
    for path in [
        "/terminal-ui.js",
        "/terminal.css",
        "/vendor/xterm.js",
        "/vendor/xterm.css",
    ] {
        let response = f.request("GET", &f.path(path), "", &cookie).await;
        assert_status(&response, 200);
        if path == "/terminal-ui.js" {
            assert!(response.contains(&f.path("/api/terminal/config")));
            assert!(response.contains("meridian-terminal-close"));
            assert!(!response.contains("back-link"));
            assert!(!response.contains("'/api/"));
            assert!(!response.contains("__ENTRY_PATH__"));
        }
    }
}

#[tokio::test]
async fn terminal_config_csrf_is_bound_to_its_login_and_revoke_blocks_access() {
    let f = Fixture::new();
    let sid = f.login().await;
    let second_sid = f.login().await;
    let cookie = format!("Cookie: {}={sid}\r\n", cookie_name(true));
    let config = f
        .request("GET", &f.path("/api/terminal/config"), "", &cookie)
        .await;
    assert_status(&config, 200);
    let config = json_body(&config);
    let csrf = config["csrf"].as_str().unwrap();
    assert_eq!(csrf.len(), 64);
    assert_ne!(csrf, sid);
    assert!(f.security.terminal_csrf_valid(&sid, csrf));
    assert!(!f.security.terminal_csrf_valid(&second_sid, csrf));
    assert_eq!(config["transport"], "ssh");
    assert_eq!(config["max_sessions"], crate::terminal::MAX_SESSIONS);
    assert_eq!(config["idle_seconds"], crate::terminal::IDLE_SECONDS);
    assert_eq!(config["max_age_seconds"], crate::terminal::MAX_AGE_SECONDS);
    assert!(config["available"].is_boolean());
    f.security.revoke(Some(&sid));
    assert_status(
        &f.request("GET", &f.path("/api/terminal/config"), "", &cookie)
            .await,
        401,
    );
}

#[tokio::test]
async fn terminal_posts_require_one_matching_origin_and_one_session_csrf_token() {
    let f = Fixture::new();
    let sid = f.login().await;
    let cookie = format!("Cookie: {}={sid}\r\n", cookie_name(true));
    let token = format!("X-Terminal-Token: {}\r\n", f.security.terminal_csrf(&sid));
    let good_origin = format!("Origin: {ORIGIN}\r\n");
    let cases = [
        cookie.clone(),
        format!("{cookie}{token}"),
        format!("{cookie}{good_origin}"),
        format!("{cookie}Origin: https://evil.example\r\n{token}"),
        format!("{cookie}Origin: http://home.example.com:9443\r\n{token}"),
        format!("{cookie}{good_origin}{good_origin}{token}"),
        format!(
            "{cookie}{good_origin}X-Terminal-Token: {}\r\n",
            "0".repeat(64)
        ),
        format!("{cookie}{good_origin}{token}{token}"),
        format!("{cookie}{good_origin}{token}Sec-Fetch-Site: cross-site\r\n"),
    ];
    for headers in cases {
        assert_status(
            &f.request("POST", &f.path("/api/terminal/open"), OPEN, &headers)
                .await,
            403,
        );
    }
    let other_sid = f.login().await;
    let headers = format!(
        "{cookie}{good_origin}X-Terminal-Token: {}\r\n",
        f.security.terminal_csrf(&other_sid)
    );
    assert_status(
        &f.request("POST", &f.path("/api/terminal/open"), OPEN, &headers)
            .await,
        403,
    );
}

#[tokio::test]
async fn terminal_open_reauthenticates_password_and_captcha_before_starting_ssh() {
    let f = Fixture::new();
    let sid = f.login().await;
    let response = f
        .request(
            "POST",
            &f.path("/api/terminal/open"),
            OPEN,
            &f.auth_headers(&sid),
        )
        .await;
    assert_status(&response, 401);
    assert!(json_body(&response)["error"].is_string());

    // A new fixture avoids the intentional one-attempt-per-second IP limiter.
    let f = Fixture::new();
    let sid = f.login().await;
    {
        let mut settings = f.security.settings.write().unwrap();
        settings.captcha_enabled = true;
        settings.captcha_id = "test-id".into();
        settings.captcha_key = "test-secret".into();
    }
    let response = f
        .request(
            "POST",
            &f.path("/api/terminal/open"),
            r#"{"password":"Strong-fixture-pass123!","cols":80,"rows":24}"#,
            &f.auth_headers(&sid),
        )
        .await;
    assert_status(&response, 401);
    assert!(json_body(&response)["error"]
        .as_str()
        .unwrap()
        .contains("人机验证"));
}

#[tokio::test]
async fn terminal_unknown_owner_session_size_and_method_boundaries() {
    let f = Fixture::new();
    let sid = f.login().await;
    let headers = f.auth_headers(&sid);
    let unknown_id = "0".repeat(64);
    let io = serde_json::json!({"id":unknown_id,"cursor":0,"input":""}).to_string();
    assert_status(
        &f.request("POST", &f.path("/api/terminal/io"), &io, &headers)
            .await,
        404,
    );
    let close = serde_json::json!({"id":unknown_id}).to_string();
    assert_status(
        &f.request("POST", &f.path("/api/terminal/close"), &close, &headers)
            .await,
        404,
    );
    let large = " ".repeat(24 * 1024 + 1);
    assert_status(
        &f.request("POST", &f.path("/api/terminal/io"), &large, &headers)
            .await,
        413,
    );
    assert_status(
        &f.request("GET", &f.path("/api/terminal/open"), "", &headers)
            .await,
        404,
    );
    assert_status(
        &f.request("POST", &f.path("/api/terminal/unknown"), "{}", &headers)
            .await,
        404,
    );
    assert_status(
        &f.request_transport("POST", &f.path("/api/terminal/open"), OPEN, &headers, false)
            .await,
        426,
    );
}
