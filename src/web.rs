use crate::mihomo::{MihomoManager, MihomoStatus};
use crate::proxy::AppState;
use crate::sys::is_lan_ipv4;
use crate::web_security::{self, CaptchaProof, Security, SettingsPatch};
use serde::{Deserialize, Serialize};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

// Pre-compressed static Web UI assets generated at compile time by `build.rs`.
const UI_HTML_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ui.html.gz"));
const LOGIN_HTML_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/login.html.gz"));
const TERMINAL_HTML_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/terminal.html.gz"));
const BRAND_ICON_SVG_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/brand-icon.svg.gz"));
const DASHBOARD_CSS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/dashboard.css.gz"));
const TERMINAL_CSS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/terminal.css.gz"));
const LOGIN_CSS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/login.css.gz"));
const DASHBOARD_JS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/dashboard.js.gz"));
const MIHOMO_UI_JS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/mihomo-ui.js.gz"));
const SECURITY_UI_JS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/security-ui.js.gz"));
const COMPONENTS_UI_JS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/components-ui.js.gz"));
const TERMINAL_UI_JS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/terminal-ui.js.gz"));
const LOGIN_UI_JS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/login-ui.js.gz"));
const XTERM_JS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/xterm.js.gz"));
const XTERM_CSS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/xterm.css.gz"));

fn embedded_utf8(gz: &'static [u8]) -> String {
    let bytes = crate::gzip::decompress(gz).expect("embedded asset gzip is verified at build time");
    String::from_utf8(bytes).expect("embedded asset is valid utf-8")
}
#[cfg(test)]
#[path = "access_http_tests.rs"]
mod access_http_tests;
#[path = "management_operations.rs"]
mod management_operations;

pub(crate) async fn shutdown_management_operations() {
    management_operations::operations().close_and_drain().await;
}
#[cfg(test)]
#[path = "terminal_http_tests.rs"]
mod terminal_http_tests;
fn cookie_name(secure: bool) -> &'static str {
    if secure {
        "__Host-home_sid"
    } else {
        "home_sid"
    }
}

#[cfg(test)]
mod security_tests {
    include!("maintenance_http_tests.rs");
    include!("components_http_tests.rs");
    use super::*;
    use std::path::PathBuf;
    struct Fixture {
        state: Arc<AppState>,
        mihomo: Arc<MihomoManager>,
        security: Arc<Security>,
        dir: PathBuf,
    }
    impl Fixture {
        fn new() -> Self {
            Self::with_initialized_password(true)
        }
        fn uninitialized() -> Self {
            Self::with_initialized_password(false)
        }
        fn with_initialized_password(initialize: bool) -> Self {
            let mut random = [0; 8];
            getrandom::getrandom(&mut random).unwrap();
            let dir =
                std::env::temp_dir().join(format!("home-http-{}", web_security::hex(&random)));
            std::fs::create_dir(&dir).unwrap();
            let state = Arc::new(AppState::new(
                String::new(),
                Some(dir.join("state.json").to_string_lossy().into_owned()),
            ));
            if initialize {
                state
                    .initialize_admin_password("Strong-fixture-pass123!")
                    .unwrap();
            }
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
        async fn request(
            &self,
            method: &str,
            path: &str,
            body: &str,
            extra: &str,
            secure: bool,
        ) -> String {
            let (mut client, server) = tokio::io::duplex(1024 * 1024);
            let (st, mh, sec) = (
                self.state.clone(),
                self.mihomo.clone(),
                self.security.clone(),
            );
            let task = tokio::spawn(async move {
                handle_http(
                    server,
                    st,
                    mh,
                    sec,
                    "192.0.2.17:10000".parse().unwrap(),
                    secure,
                    9090,
                )
                .await
                .unwrap();
            });
            client.write_all(format!("{method} {path} HTTP/1.1\r\nHost: home.example.com:9443\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra}\r\n{body}",body.len()).as_bytes()).await.unwrap();
            client.shutdown().await.unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            task.await.unwrap();
            response
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
    #[tokio::test]
    async fn http_body_limit_excludes_request_headers() {
        let f = Fixture::new();
        let body = " ".repeat(524_288);
        for padding in [0, 15_000] {
            let response = f
                .request(
                    "POST",
                    "/unknown-entry",
                    &body,
                    &format!("X-Padding: {}\r\n", "x".repeat(padding)),
                    true,
                )
                .await;
            assert!(
                response.starts_with("HTTP/1.1 404 "),
                "maximum body with {padding} header bytes did not reach routing: {response:?}"
            );
        }
        let response = f
            .request("POST", "/unknown-entry", &(body + " "), "", true)
            .await;
        assert!(response.starts_with("HTTP/1.1 413 "), "{response:?}");
    }
    #[tokio::test]
    async fn hidden_entry_and_anonymous_assets_disclose_no_dashboard() {
        let f = Fixture::new();
        for path in [
            "/",
            "/api/auth/config",
            "/api/status",
            "/api/traffic",
            "/mihomo-ui.js",
            "/wrong-entry/",
        ] {
            assert!(f
                .request("GET", path, "", "", true)
                .await
                .starts_with("HTTP/1.1 404"));
        }
        let page = f.request("GET", &f.path("/"), "", "", true).await;
        assert!(page.contains("智能家居"));
        for term in ["meridian", "mihomo", "vpn", "admin", "代理"] {
            assert!(!page.to_lowercase().contains(term), "{term}");
        }
        for path in [
            "/mihomo-ui.js",
            "/security-ui.js",
            "/api/security/settings",
            "/api/mihomo",
            "/api/mihomo/overview",
            "/api/mihomo/connections",
            "/api/project/version",
            "/api/project/releases/latest",
            "/api/mihomo/operations?id=00000000000000000000000000000000",
            "/api/traffic",
        ] {
            assert!(f
                .request("GET", &f.path(path), "", "", true)
                .await
                .starts_with("HTTP/1.1 401"));
        }
        let config = f
            .request("GET", &f.path("/api/auth/config"), "", "", true)
            .await;
        assert!(!config.contains("captcha_key"));
    }
    #[tokio::test]
    async fn first_run_password_setup_is_single_use_and_persisted() {
        let f = Fixture::uninitialized();
        let config = f
            .request("GET", &f.path("/api/auth/config"), "", "", true)
            .await;
        assert!(config.contains("\"password_setup_required\":true"));
        assert!(f.state.password_setup_required());

        let login = f
            .request(
                "POST",
                &f.path("/api/auth/login"),
                r#"{"password":"admin"}"#,
                "",
                true,
            )
            .await;
        assert!(login.starts_with("HTTP/1.1 409"), "{login}");

        let mismatch = f
            .request(
                "POST",
                &f.path("/api/auth/bootstrap"),
                r#"{"password":"Strong-fixture-pass123!","confirmation":"Different-fixture-pass456!"}"#,
                "",
                true,
            )
            .await;
        assert!(mismatch.starts_with("HTTP/1.1 400"), "{mismatch}");
        let weak = f
            .request(
                "POST",
                &f.path("/api/auth/bootstrap"),
                r#"{"password":"short","confirmation":"short"}"#,
                "",
                true,
            )
            .await;
        assert!(weak.starts_with("HTTP/1.1 400"), "{weak}");
        assert!(f.state.password_setup_required());

        let initialized = f
            .request(
                "POST",
                &f.path("/api/auth/bootstrap"),
                r#"{"password":"Strong-fixture-pass123!","confirmation":"Strong-fixture-pass123!"}"#,
                "",
                true,
            )
            .await;
        assert!(initialized.starts_with("HTTP/1.1 200"), "{initialized}");
        assert!(!f.state.password_setup_required());
        assert!(f.state.verify_admin_password("Strong-fixture-pass123!"));
        let cookie = header_values(&initialized, "set-cookie")[0]
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let authenticated = f
            .request(
                "GET",
                &f.path("/api/auth/status"),
                "",
                &format!("Cookie: {cookie}\r\n"),
                true,
            )
            .await;
        assert!(authenticated.contains("\"authenticated\":true"));

        let repeated = f
            .request(
                "POST",
                &f.path("/api/auth/bootstrap"),
                r#"{"password":"Another-fixture-pass456!","confirmation":"Another-fixture-pass456!"}"#,
                "",
                true,
            )
            .await;
        assert!(repeated.starts_with("HTTP/1.1 409"), "{repeated}");

        let state_path = f.state.state_path.as_deref().unwrap();
        let saved = crate::config::load_saved_state(state_path).unwrap();
        assert!(crate::config::verify_password(
            "Strong-fixture-pass123!",
            &saved.admin_password_hash
        ));
    }
    #[tokio::test]
    async fn anonymous_login_page_obeys_disguise_setting() {
        let f = Fixture::new();
        assert!(f.security.settings.read().unwrap().disguise_login);
        let disguised = f.request("GET", &f.path("/"), "", "", true).await;
        assert!(disguised.contains("家庭控制中心"));
        assert!(disguised.contains("智能家居"));
        assert!(!disguised.contains("Meridian"));

        f.security.settings.write().unwrap().disguise_login = false;
        let management = f.request("GET", &f.path("/"), "", "", true).await;
        assert!(management.contains("Meridian 管理平台"));
        assert!(management.contains("请输入管理员密码登录。"));
        assert!(!management.contains("智能家居"));
        // The toggle changes only anonymous presentation; login remains protected
        // by the same password verification and session flow.
        let login = f
            .request(
                "POST",
                &f.path("/api/auth/login"),
                r#"{"password":"Strong-fixture-pass123!"}"#,
                "",
                true,
            )
            .await;
        assert!(login.starts_with("HTTP/1.1 200"));
    }
    #[tokio::test]
    async fn http_cannot_accept_credentials_or_return_dashboard() {
        let f = Fixture::new();
        let page = f.request("GET", &f.path("/"), "", "", false).await;
        assert!(page.starts_with("HTTP/1.1 308"));
        assert!(page.contains("\r\nLocation: https://home.example.com:9443/"));
        assert!(!page.contains("智能家居"));
        let r = f
            .request(
                "POST",
                &f.path("/api/auth/login"),
                r#"{"password":"Strong-fixture-pass123!"}"#,
                "",
                false,
            )
            .await;
        assert!(r.starts_with("HTTP/1.1 426"));
    }
    #[tokio::test]
    async fn authentication_protects_assets_and_password_change_revokes_sessions() {
        let f = Fixture::new();
        let login = f
            .request(
                "POST",
                &f.path("/api/auth/login"),
                r#"{"password":"Strong-fixture-pass123!"}"#,
                "",
                true,
            )
            .await;
        assert!(login.starts_with("HTTP/1.1 200"));
        let cookie = header_values(&login, "set-cookie")[0]
            .split(';')
            .next()
            .unwrap()
            .to_string();
        assert!(login.contains("; Secure"));
        assert!(login.contains("HttpOnly; SameSite=Strict"));
        let sid = cookie.split_once('=').unwrap().1;
        let token = f.security.management_csrf(sid);
        let header = format!("Cookie: {cookie}\r\nOrigin: https://home.example.com:9443\r\nX-Management-Token: {token}\r\n");
        let script = f
            .request("GET", &f.path("/mihomo-ui.js"), "", &header, true)
            .await;
        assert!(script.starts_with("HTTP/1.1 200"));
        assert!(!script.contains("'/api/"));
        let version = f
            .request("GET", &f.path("/api/project/version"), "", &header, true)
            .await;
        assert!(version.starts_with("HTTP/1.1 200"));
        let metadata: serde_json::Value =
            serde_json::from_str(version.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(metadata["version"], crate::project::version());
        assert_eq!(metadata["repository_url"], crate::project::REPOSITORY_URL);
        let settings = f
            .request("GET", &f.path("/api/security/settings"), "", &header, true)
            .await;
        assert!(!settings.contains("PRIVATE KEY"));
        assert!(!settings.contains("private_key_pem"));
        let change = f
            .request(
                "POST",
                &f.path("/api/auth/password"),
                r#"{"old_password":"Strong-fixture-pass123!","new_password":"Another-fixture-pass456!"}"#,
                &header,
                true,
            )
            .await;
        assert!(change.starts_with("HTTP/1.1 200"));
        assert!(f
            .request("GET", &f.path("/mihomo-ui.js"), "", &header, true)
            .await
            .starts_with("HTTP/1.1 401"));
        assert!(f.state.public_password_ready());
    }
    #[tokio::test]
    async fn traffic_is_authenticated_and_blocking_uses_management_protection() {
        let f = Fixture::new();
        let login = f
            .request(
                "POST",
                &f.path("/api/auth/login"),
                r#"{"password":"Strong-fixture-pass123!"}"#,
                "",
                true,
            )
            .await;
        let cookie = header_values(&login, "set-cookie")[0]
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let sid = cookie.split_once('=').unwrap().1;
        let token = f.security.management_csrf(sid);
        let header = format!("Cookie: {cookie}\r\nOrigin: https://home.example.com:9443\r\nX-Management-Token: {token}\r\n");
        assert!(f
            .request(
                "GET",
                &f.path("/api/traffic?period=month&month=2026-11"),
                "",
                &header,
                true
            )
            .await
            .starts_with("HTTP/1.1 200"));
        for query in [
            "period=year",
            "period=month&month=2026-13",
            "period=day&period=month",
            "period=day&month=2026-11",
            "path=../../etc/passwd",
        ] {
            assert!(
                f.request(
                    "GET",
                    &f.path(&format!("/api/traffic?{query}")),
                    "",
                    &header,
                    true
                )
                .await
                .starts_with("HTTP/1.1 400"),
                "{query}"
            );
        }
        let body = r#"{"blocking":{"enabled":true,"entries":[{"id":"bad","enabled":true,"match_type":"url","target":"https://example.com/private","method":"reject"}]}}"#;
        assert!(f
            .request(
                "POST",
                &f.path("/api/mihomo/settings/patch"),
                body,
                &format!("Cookie: {cookie}\r\nOrigin: https://home.example.com:9443\r\n"),
                true
            )
            .await
            .starts_with("HTTP/1.1 403"));
        let invalid = f
            .request(
                "POST",
                &f.path("/api/mihomo/settings/patch"),
                body,
                &header,
                true,
            )
            .await;
        assert!(invalid.starts_with("HTTP/1.1 400"));
        assert!(invalid.contains("URL"));
    }
    #[test]
    fn traffic_query_strict_parameters() {
        assert_eq!(
            traffic_query("/hidden/api/traffic?period=month&month=2026%2D11").unwrap(),
            ("month".into(), Some("2026-11".into()))
        );
        assert!(traffic_query("/api/traffic?period=month&month=2026-11&month=2026-12").is_err());
    }
    #[test]
    fn domain_binding_and_origin_validation_reject_ip_and_spoofed_headers() {
        assert!(host_allowed(
            "GET / HTTP/1.1\r\nHost: Home.Example.com:9443\r\n",
            "home.example.com"
        ));
        for host in [
            "192.168.5.1:9443",
            "evil.com",
            "home.example.com.evil.com",
            "home.example.com@evil.com",
            "",
        ] {
            assert!(!host_allowed(
                &format!("GET / HTTP/1.1\r\nHost: {host}\r\n"),
                "home.example.com"
            ));
        }
        assert!(!host_allowed(
            "GET / HTTP/1.1\r\nHost: home.example.com\r\nHost: home.example.com\r\n",
            "home.example.com"
        ));
        let good="POST /hidden/api/auth/login HTTP/1.1\r\nHost: home.example.com:9443\r\nContent-Type: application/json\r\n";
        assert!(valid_request_origin("POST", good, true));
        assert!(!valid_request_origin(
            "POST",
            &format!("{good}Origin: https://evil.com\r\n"),
            true
        ));
        assert!(!valid_request_origin(
            "POST",
            &good.replace("application/json", "text/plain"),
            true
        ));
        assert!(!valid_request_origin(
            "POST",
            &format!("{good}Sec-Fetch-Site: cross-site\r\n"),
            true
        ));
    }
    #[tokio::test]
    async fn real_tls_domain_binding_accepts_domain_and_denies_ip_or_wrong_host() {
        let f = Fixture::new();
        let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http.local_addr().unwrap();
        drop(http);
        let tls = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_addr = tls.local_addr().unwrap();
        drop(tls);
        let patch:SettingsPatch=serde_json::from_value(serde_json::json!({
            "current_password":"Strong-fixture-pass123!","entry_path":f.security.settings.read().unwrap().entry_path,"bound_domain":"home.example.com",
            "captcha_enabled":false,"captcha_id":"","max_failures":5,"lock_minutes":15,"public_enabled":false,"https_port":tls_addr.port(),"wan_interface":"ppp0"
        })).unwrap();
        f.security.apply(patch, &f.state, http_addr.port()).unwrap();
        let cert = f.security.settings.read().unwrap().certificate_pem.clone();
        let (st, mh) = (f.state.clone(), f.mihomo.clone());
        let task = tokio::spawn(run_web_server(http_addr, st, mh));
        let client = reqwest::Client::builder()
            .no_proxy()
            .add_root_certificate(reqwest::Certificate::from_pem(cert.as_bytes()).unwrap())
            .resolve("home.example.com", tls_addr)
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let url = format!(
            "https://home.example.com:{}{}",
            tls_addr.port(),
            f.path("/")
        );
        let mut response = None;
        for _ in 0..25 {
            if let Ok(r) = client.get(&url).send().await {
                response = Some(r);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let response = response.expect("HTTPS listener must accept configured domain");
        assert_eq!(response.status(), 200);
        assert!(response.text().await.unwrap().contains("智能家居"));
        assert_eq!(
            client
                .get(&url)
                .header("Host", "127.0.0.1")
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
        let ip_url = format!("https://127.0.0.1:{}{}", tls_addr.port(), f.path("/"));
        assert!(client.get(ip_url).send().await.is_err());
        task.abort();
        let _ = task.await;
    }

    #[tokio::test]
    async fn keep_alive_gzip_and_etag_work_without_bypassing_auth() {
        let f = Fixture::new();
        let login = f
            .request(
                "POST",
                &f.path("/api/auth/login"),
                r#"{"password":"Strong-fixture-pass123!"}"#,
                "",
                true,
            )
            .await;
        assert!(login.starts_with("HTTP/1.1 200"));
        let cookie = header_values(&login, "set-cookie")[0]
            .split(';')
            .next()
            .unwrap()
            .to_string();

        // 1. Authenticated GET with Accept-Encoding: gzip gets compressed JS + ETag.
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let (st, mh, sec) = (f.state.clone(), f.mihomo.clone(), f.security.clone());
        let task = tokio::spawn(async move {
            handle_http(
                server,
                st,
                mh,
                sec,
                "192.0.2.17:10001".parse().unwrap(),
                true,
                9090,
            )
            .await
            .unwrap();
        });
        let req1 = format!(
            "GET {} HTTP/1.1\r\nHost: home.example.com:9443\r\nCookie: {cookie}\r\nAccept-Encoding: gzip\r\n\r\n",
            f.path("/dashboard.js")
        );
        client.write_all(req1.as_bytes()).await.unwrap();
        let mut raw1 = vec![0u8; 65536];
        let mut collected = Vec::new();
        let (head_len, content_len) = loop {
            let n = client.read(&mut raw1).await.unwrap();
            assert!(n > 0);
            collected.extend_from_slice(&raw1[..n]);
            if let Some(pos) = collected.windows(4).position(|w| w == b"\r\n\r\n") {
                let h = String::from_utf8_lossy(&collected[..pos]);
                let cl: usize = header_values(&h, "content-length")[0].parse().unwrap();
                if collected.len() >= pos + 4 + cl {
                    break (pos + 4, cl);
                }
            }
        };
        let head1 = String::from_utf8_lossy(&collected[..head_len]).into_owned();
        assert!(head1.starts_with("HTTP/1.1 200 OK"), "{head1}");
        assert!(head1.contains("Connection: keep-alive"), "{head1}");
        assert!(head1.contains("Content-Encoding: gzip"), "{head1}");
        assert!(
            content_len < include_bytes!("dashboard.js").len(),
            "gzipped JS should be smaller"
        );
        let etag = header_values(&head1, "etag")[0].to_string();

        // 2. Second request on the SAME keep-alive connection with If-None-Match gets 304.
        let req2 = format!(
            "GET {} HTTP/1.1\r\nHost: home.example.com:9443\r\nCookie: {cookie}\r\nIf-None-Match: {etag}\r\nConnection: close\r\n\r\n",
            f.path("/dashboard.js")
        );
        client.write_all(req2.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut rest = String::new();
        client.read_to_string(&mut rest).await.unwrap();
        task.await.unwrap();
        assert!(rest.starts_with("HTTP/1.1 304 Not Modified"), "{rest}");
        assert!(rest.contains("Connection: close"), "{rest}");

        // 3. Unauthenticated request with valid ETag must still return 401.
        let unauth = f
            .request(
                "GET",
                &f.path("/dashboard.js"),
                "",
                &format!("If-None-Match: {etag}\r\n"),
                true,
            )
            .await;
        assert!(unauth.starts_with("HTTP/1.1 401 "), "{unauth}");
    }
}

#[derive(Serialize)]
struct StatusResponse {
    uptime_secs: u64,
    rss_kb: u64,
    cpu_affinity: String,
    sys_cpu_realtime_percent: Option<f64>,
    sys_cpu_average_24h: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sys_cpu_percent: Option<f64>,
    sys_cpu_coverage_secs: u64,
    sys_temperature_celsius: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sys_temperature_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sys_temperature_source: Option<String>,
    sys_mem_total_kb: u64,
    sys_mem_used_kb: u64,
    sys_mem_percent: f64,
    is_default_password: bool,
    ipv6_lan_detected: bool,
    sr7410_enabled: bool,
    mihomo: MihomoStatus,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginReq {
    password: String,
    #[serde(default)]
    captcha: Option<CaptchaProof>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BootstrapPasswordReq {
    password: String,
    confirmation: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangePasswordReq {
    old_password: String,
    new_password: String,
    #[serde(default)]
    captcha: Option<CaptchaProof>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MihomoActionReq {
    action: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct MihomoControlReq {
    name: String,
    group: String,
    node: String,
}

#[derive(Deserialize)]
struct MihomoAdRulesReq {
    url: String,
    #[serde(default)]
    use_proxy: Option<bool>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CloseConnectionReq {
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlatformUpdateReq {
    sr7410_enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MihomoAdRulesToggleReq {
    enabled: bool,
}

fn traffic_query(raw_path: &str) -> Result<(String, Option<String>), String> {
    let url = reqwest::Url::parse(&format!("https://localhost{raw_path}"))
        .map_err(|_| "流量查询参数无效")?;
    let mut period = None;
    let mut month = None;
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "period" if period.is_none() => period = Some(value.into_owned()),
            "month" if month.is_none() => month = Some(value.into_owned()),
            _ => return Err("流量查询参数重复或无效".into()),
        }
    }
    let period = period.unwrap_or_else(|| "day".into());
    if !matches!(period.as_str(), "day" | "7day" | "month")
        || month.as_ref().is_some_and(|_| period != "month")
    {
        return Err("请选择今日、近 7 天或按月统计".into());
    }
    Ok((period, month))
}

fn read_proc_status() -> (u64, String) {
    let mut rss = 0u64;
    let mut cpus = "?".to_string();
    if let Ok(s) = std::fs::read_to_string("/proc/self/status") {
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                rss = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("Cpus_allowed_list:") {
                cpus = rest.trim().to_string();
            }
        }
    }
    (rss, cpus)
}

/// On-demand system CPU usage percentage from `/proc/stat` (only read when Web UI is open).
/// On-demand system memory usage from `/proc/meminfo` (only read when Web UI is open).
fn read_system_mem() -> (u64, u64, f64) {
    let Ok(raw) = std::fs::read_to_string("/proc/meminfo") else {
        return (0, 0, 0.0);
    };
    let mut total = 0u64;
    let mut avail = None;
    let mut free = 0u64;
    let mut buffers = 0u64;
    let mut cached = 0u64;
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let key = parts.next().unwrap_or("");
        let val = parts
            .next()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        match key {
            "MemTotal:" => total = val,
            "MemAvailable:" => avail = Some(val),
            "MemFree:" => free = val,
            "Buffers:" => buffers = val,
            "Cached:" => cached = val,
            _ => {}
        }
    }
    let available = avail.unwrap_or_else(|| free.saturating_add(buffers).saturating_add(cached));
    let used = total.saturating_sub(available);
    let pct = if total > 0 {
        ((used as f64 / total as f64) * 1000.0).round() / 10.0
    } else {
        0.0
    };
    (total, used, pct)
}

fn extract_session_cookie(req_head: &str, secure: bool) -> Option<String> {
    for line in req_head.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("cookie") {
                for pair in v.split(';') {
                    if let Some((ck, cv)) = pair.trim().split_once('=') {
                        if ck.trim() == cookie_name(secure) {
                            return Some(cv.trim().to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

fn header_values<'a>(head: &'a str, name: &str) -> Vec<&'a str> {
    head.lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
        .collect()
}
fn host_allowed(head: &str, domain: &str) -> bool {
    let hosts = header_values(head, "host");
    if hosts.len() != 1
        || hosts[0].is_empty()
        || !hosts[0]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".:-[]".contains(&b))
    {
        return false;
    }
    let Ok(url) = reqwest::Url::parse(&format!("https://{}", hosts[0])) else {
        return false;
    };
    domain.is_empty()
        || url
            .host_str()
            .is_some_and(|h| h.trim_end_matches('.').eq_ignore_ascii_case(domain))
}
fn valid_request_origin(method: &str, head: &str, secure: bool) -> bool {
    if method != "GET" && method != "POST" {
        return false;
    }
    if method == "POST" {
        if header_values(head, "sec-fetch-site").contains(&"cross-site") {
            return false;
        }
        let origins = header_values(head, "origin");
        if origins.len() > 1 {
            return false;
        }
        if let Some(origin) = origins.first() {
            let hosts = header_values(head, "host");
            if hosts.len() != 1 {
                return false;
            }
            let expected = format!("{}://{}", if secure { "https" } else { "http" }, hosts[0]);
            let (Ok(a), Ok(b)) = (reqwest::Url::parse(origin), reqwest::Url::parse(&expected))
            else {
                return false;
            };
            if a.origin() != b.origin() {
                return false;
            }
        }
        let types = header_values(head, "content-type");
        let logout = head
            .lines()
            .next()
            .is_some_and(|s| s.contains("/api/auth/logout "));
        if !logout
            && (types.len() != 1
                || types[0].split(';').next().unwrap_or("").trim() != "application/json")
        {
            return false;
        }
    }
    true
}
fn scoped_asset(asset: &str, entry: &str) -> String {
    asset
        .replace("/api/", &format!("/{entry}/api/"))
        .replace("src=\"/", &format!("src=\"/{entry}/"))
        .replace("__ENTRY_PATH__", entry)
}

const MAX_KEEPALIVE_REQUESTS: usize = 100;
const KEEPALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const REQUEST_HANDLE_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECTION_MAX_LIFETIME: Duration = Duration::from_secs(300);

struct CachedAsset {
    gzip: std::borrow::Cow<'static, [u8]>,
    etag: String,
}

impl CachedAsset {
    fn inflate_plain(&self) -> Vec<u8> {
        crate::gzip::decompress(&self.gzip).unwrap_or_default()
    }
}

struct CachedAssetEntry {
    entry_path: String,
    assets: std::collections::HashMap<&'static str, Arc<CachedAsset>>,
}

/// Zero-heap static asset helper for unscoped files (e.g. 487 KiB xterm.js, CSS, SVG).
/// Borrows the compile-time pre-compressed bytes directly from `.rodata`.
fn static_precompressed_asset(key: &'static str, gz: &'static [u8]) -> Arc<CachedAsset> {
    static STATIC_CACHE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<&'static str, Arc<CachedAsset>>>,
    > = std::sync::OnceLock::new();
    let mut guard = STATIC_CACHE
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
        .lock()
        .unwrap();
    if let Some(asset) = guard.get(key) {
        return Arc::clone(asset);
    }
    let digest = ring::digest::digest(&ring::digest::SHA256, gz);
    let etag = format!("\"{}\"", web_security::hex(&digest.as_ref()[..8]));
    let asset = Arc::new(CachedAsset {
        gzip: std::borrow::Cow::Borrowed(gz),
        etag,
    });
    guard.insert(key, Arc::clone(&asset));
    asset
}

/// Lazily caches scoped JS/HTML assets compressed once per `entry_path` without
/// keeping a duplicate uncompressed `plain` copy permanently on the heap.
fn cached_scoped_asset(
    key: &'static str,
    entry_path: &str,
    security: &Security,
    build: impl FnOnce() -> Vec<u8>,
) -> Arc<CachedAsset> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<CachedAssetEntry>> =
        std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| {
        std::sync::Mutex::new(CachedAssetEntry {
            entry_path: String::new(),
            assets: std::collections::HashMap::new(),
        })
    });
    {
        let guard = cache.lock().unwrap();
        if guard.entry_path == entry_path {
            if let Some(asset) = guard.assets.get(key) {
                return Arc::clone(asset);
            }
        }
    }
    let plain = build();
    let gzip = crate::gzip::compress(&plain);
    let digest = ring::digest::digest(&ring::digest::SHA256, &gzip);
    let etag = format!("\"{}\"", web_security::hex(&digest.as_ref()[..8]));
    let asset = Arc::new(CachedAsset {
        gzip: std::borrow::Cow::Owned(gzip),
        etag,
    });
    // Guard against a concurrent entry_path rotation overwriting newer cache entries.
    if security.settings.read().unwrap().entry_path == entry_path {
        let mut guard = cache.lock().unwrap();
        if guard.entry_path != entry_path {
            guard.entry_path = entry_path.to_owned();
            guard.assets.clear();
        }
        guard.assets.insert(key, Arc::clone(&asset));
    }
    asset
}

fn accepts_gzip(head: &str) -> bool {
    header_values(head, "accept-encoding").iter().any(|value| {
        value.split(',').any(|part| {
            let mut tokens = part.trim().split(';');
            let encoding = tokens.next().unwrap_or("").trim();
            if !encoding.eq_ignore_ascii_case("gzip") {
                return false;
            }
            !tokens.any(|param| {
                param
                    .trim()
                    .strip_prefix("q=")
                    .or_else(|| param.trim().strip_prefix("Q="))
                    .is_some_and(|q| q.trim().parse::<f32>().ok() == Some(0.0))
            })
        })
    })
}

fn if_none_match_matches(head: &str, etag: &str) -> bool {
    header_values(head, "if-none-match").iter().any(|value| {
        value.split(',').any(|candidate| {
            let trimmed = candidate.trim();
            trimmed == "*" || trimmed == etag || trimmed.strip_prefix("W/") == Some(etag)
        })
    })
}

fn client_wants_keep_alive(head: &str) -> bool {
    let version = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(2))
        .unwrap_or("");
    let connection_tokens: Vec<&str> = header_values(head, "connection")
        .into_iter()
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .collect();
    if version.eq_ignore_ascii_case("HTTP/1.1") {
        !connection_tokens
            .iter()
            .any(|token| token.eq_ignore_ascii_case("close"))
    } else {
        false
    }
}

struct HttpConn<'a, S> {
    stream: &'a mut S,
    keep_alive: bool,
    accept_gzip: bool,
}

impl<S> HttpConn<'_, S> {
    fn connection_header(&self) -> &'static str {
        if self.keep_alive {
            "Connection: keep-alive\r\nKeep-Alive: timeout=15, max=100\r\n"
        } else {
            "Connection: close\r\n"
        }
    }
}
fn management_request_allowed(head: &str, security: &Security, sid: &str) -> bool {
    let origins = header_values(head, "origin");
    let tokens = header_values(head, "x-management-token");
    origins.len() == 1
        && tokens.len() == 1
        && security.management_csrf_valid(sid, tokens[0])
        && valid_request_origin("POST", head, true)
}
fn terminal_request_allowed(head: &str, security: &Security, sid: &str) -> bool {
    let origins = header_values(head, "origin");
    let tokens = header_values(head, "x-terminal-token");
    origins.len() == 1
        && tokens.len() == 1
        && security.terminal_csrf_valid(sid, tokens[0])
        && valid_request_origin("POST", head, true)
}
async fn terminal_json<S: AsyncWrite + Unpin>(
    stream: &mut HttpConn<'_, S>,
    result: Result<serde_json::Value, (u16, String)>,
) -> io::Result<()> {
    let (status, value) = match result {
        Ok(value) => ("200 OK", value),
        Err((code, error)) => (
            match code {
                400 => "400 Bad Request",
                401 => "401 Unauthorized",
                403 => "403 Forbidden",
                404 => "404 Not Found",
                409 => "409 Conflict",
                413 => "413 Payload Too Large",
                429 => "429 Too Many Requests",
                _ => "503 Service Unavailable",
            },
            serde_json::json!({"error":error}),
        ),
    };
    write_response(
        stream,
        status,
        "application/json",
        value.to_string().as_bytes(),
    )
    .await
}

async fn operation_json<S: AsyncWrite + Unpin>(
    stream: &mut HttpConn<'_, S>,
    outcome: impl Into<management_operations::SharedOutcome>,
) -> io::Result<()> {
    let outcome = outcome.into();
    let code = outcome.code;
    let status = match code {
        200 => "200 OK",
        202 => "202 Accepted",
        400 => "400 Bad Request",
        401 => "401 Unauthorized",
        403 => "403 Forbidden",
        404 => "404 Not Found",
        409 => "409 Conflict",
        413 => "413 Payload Too Large",
        429 => "429 Too Many Requests",
        500 => "500 Internal Server Error",
        _ => "503 Service Unavailable",
    };
    write_response(stream, status, "application/json", outcome.body.as_ref()).await
}

async fn mihomo_operation(
    mihomo: Arc<MihomoManager>,
    path: String,
    body: Vec<u8>,
) -> management_operations::Outcome {
    let result: Result<serde_json::Value, String> = async {
        match path.as_str() {
            "/api/components/install" | "/api/components/config" | "/api/components/tun" | "/api/components/uninstall" => {
                mihomo.component_request(&path, &body).await
            }
            "/api/program/cache/clear" | "/api/program/defaults/restore" => {
                mihomo.program_maintenance_request(&path, &body).await
            }
            "/api/mihomo/settings/patch" | "/api/mihomo/settings" => {
                let patch = serde_json::from_slice(&body).map_err(|_| "Mihomo 设置格式无效")?;
                mihomo.patch_settings(patch).await?;
                Ok(serde_json::json!({"ok":true,"settings":mihomo.settings_view(),"status":mihomo.status().await}))
            }
            "/api/mihomo/action" => {
                let request: MihomoActionReq = serde_json::from_slice(&body).map_err(|_| "操作参数无效")?;
                match request.action.as_str() {
                    "start" => mihomo.start().await?,
                    "stop" => mihomo.stop().await?,
                    "restart" => mihomo.restart().await?,
                    _ => return Err("未知的 Mihomo 操作".into()),
                }
                Ok(serde_json::json!({"ok":true,"status":mihomo.status().await}))
            }
            "/api/mihomo/quanx/update" => {
                mihomo.update_quanx(true).await?;
                Ok(serde_json::json!({"ok":true,"settings":mihomo.settings_view(),"status":mihomo.status().await}))
            }
            "/api/mihomo/select" | "/api/mihomo/provider/update" | "/api/mihomo/delay" => {
                let request: MihomoControlReq = serde_json::from_slice(&body).map_err(|_| "操作参数无效")?;
                match path.as_str() {
                    "/api/mihomo/select" => mihomo.select_proxy(&request.group, &request.node).await
                        .map(|runtime| serde_json::json!({"ok":true,"runtime":runtime})),
                    "/api/mihomo/provider/update" => mihomo.refresh_provider(&request.name).await
                        .map(|runtime| serde_json::json!({"ok":true,"runtime":runtime})),
                    _ => mihomo.test_proxy(&request.name).await
                        .map(|delay| serde_json::json!({"ok":true,"delay_ms":delay})),
                }
            }
            "/api/mihomo/ad-rules/toggle" => {
                let request: MihomoAdRulesToggleReq = serde_json::from_slice(&body).map_err(|_| "广告策略开关参数无效")?;
                mihomo.set_ad_rules_enabled(request.enabled).await?;
                Ok(serde_json::json!({"ok":true,"ad_rules":mihomo.ad_rules_status()}))
            }
            "/api/mihomo/ad-rules/validate" | "/api/mihomo/ad-rules/import" => {
                let request: MihomoAdRulesReq = serde_json::from_slice(&body).map_err(|_| "策略导入参数无效")?;
                let report = if path.ends_with("/validate") {
                    mihomo.validate_ad_rules_with_proxy(&request.url, request.use_proxy).await?
                } else {
                    mihomo.import_ad_rules_with_options(&request.url, request.use_proxy, false).await?
                };
                Ok(serde_json::json!({"ok":true,"rule_count":report.rule_count,"preview":report.preview,"ad_rules":mihomo.ad_rules_status(),"settings":mihomo.settings_view()}))
            }
            "/api/mihomo/connections/close" => {
                let request: CloseConnectionReq = if body.is_empty() {
                    CloseConnectionReq::default()
                } else {
                    serde_json::from_slice(&body).map_err(|_| "关闭连接参数无效")?
                };
                if request.id.trim().is_empty() {
                    mihomo.close_all_connections().await?;
                } else {
                    mihomo.close_connection(&request.id).await?;
                }
                Ok(serde_json::json!({"ok":true}))
            }
            "/api/mihomo/group/test" => {
                let request: MihomoControlReq = serde_json::from_slice(&body).map_err(|_| "测速参数无效")?;
                let delays = mihomo.test_group_delays(&request.group).await?;
                Ok(serde_json::json!({"ok":true,"group":request.group,"delays":delays}))
            }
            "/api/mihomo/ad-block-records/clear" => {
                mihomo.clear_ad_block_records().await?;
                Ok(serde_json::json!({"ok":true}))
            }
            "/api/rules/providers/refresh" => {
                let request: MihomoControlReq = serde_json::from_slice(&body).map_err(|_| "规则源参数无效")?;
                crate::rule_tools::refresh(&mihomo, &request.name).await
            }
            _ => Err("操作不存在".into()),
        }
    }.await;
    match result {
        Ok(value) => (200, value),
        Err(error) => (400, serde_json::json!({"ok":false,"error":error})),
    }
}
async fn not_found<S: AsyncWrite + Unpin>(stream: &mut HttpConn<'_, S>) -> io::Result<()> {
    write_response(
        stream,
        "404 Not Found",
        "text/plain; charset=utf-8",
        b"Not Found",
    )
    .await
}

async fn terminal_page_cached<S: AsyncWrite + Unpin>(
    conn: &mut HttpConn<'_, S>,
    asset: &CachedAsset,
    allow_same_origin_frame: bool,
    allow_same_origin_child_frames: bool,
) -> io::Result<()> {
    let frame_source = if allow_same_origin_child_frames {
        "'self' "
    } else {
        ""
    };
    let frame_ancestors = if allow_same_origin_frame {
        "'self'"
    } else {
        "'none'"
    };
    let frame_option = if allow_same_origin_frame {
        "SAMEORIGIN"
    } else {
        "DENY"
    };
    let csp = format!("default-src 'none'; script-src 'self' https://*.geetest.com https://*.geevisit.com https://*.gsensebot.com; style-src 'self' 'unsafe-inline' https://*.geetest.com https://*.geevisit.com https://*.gsensebot.com; connect-src 'self' https://*.geetest.com https://*.geevisit.com https://*.gsensebot.com; img-src 'self' data: blob: https://*.geetest.com https://*.geevisit.com https://*.gsensebot.com; frame-src {frame_source}https://*.geetest.com https://*.geevisit.com https://*.gsensebot.com; font-src 'self'; base-uri 'none'; object-src 'none'; form-action 'self'; frame-ancestors {frame_ancestors}");
    let plain_owned;
    let (encoding_line, payload): (&str, &[u8]) = if conn.accept_gzip {
        ("Content-Encoding: gzip\r\nVary: Accept-Encoding\r\n", asset.gzip.as_ref())
    } else {
        plain_owned = asset.inflate_plain();
        ("", &plain_owned)
    };
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n{}{}Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: {}\r\nReferrer-Policy: no-referrer\r\nPermissions-Policy: camera=(), microphone=(), geolocation=()\r\nContent-Security-Policy: {}\r\n\r\n",
        payload.len(),
        encoding_line,
        conn.connection_header(),
        frame_option,
        csp
    );
    conn.stream.write_all(header.as_bytes()).await?;
    conn.stream.write_all(payload).await?;
    conn.stream.flush().await
}

async fn write_static_asset<S: AsyncWrite + Unpin>(
    conn: &mut HttpConn<'_, S>,
    req_head: &str,
    content_type: &str,
    asset: &CachedAsset,
) -> io::Result<()> {
    if if_none_match_matches(req_head, &asset.etag) {
        let hdr = format!(
            "HTTP/1.1 304 Not Modified\r\nETag: {}\r\nVary: Accept-Encoding\r\n{}Cache-Control: private, no-cache\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: frame-ancestors 'none'; object-src 'none'; base-uri 'self'\r\n\r\n",
            asset.etag,
            conn.connection_header()
        );
        conn.stream.write_all(hdr.as_bytes()).await?;
        return conn.stream.flush().await;
    }
    let plain_owned;
    let (encoding_line, body): (&str, &[u8]) = if conn.accept_gzip {
        ("Content-Encoding: gzip\r\n", asset.gzip.as_ref())
    } else {
        plain_owned = asset.inflate_plain();
        ("", &plain_owned)
    };
    let hdr = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}ETag: {}\r\nVary: Accept-Encoding\r\n{}Cache-Control: private, no-cache\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: frame-ancestors 'none'; object-src 'none'; base-uri 'self'\r\n\r\n",
        content_type,
        body.len(),
        encoding_line,
        asset.etag,
        conn.connection_header()
    );
    conn.stream.write_all(hdr.as_bytes()).await?;
    conn.stream.write_all(body).await?;
    conn.stream.flush().await
}

pub async fn run_web_server(
    listen_addr: SocketAddr,
    state: Arc<AppState>,
    mihomo: Arc<MihomoManager>,
) -> io::Result<()> {
    let security = Security::load(state.state_path.as_deref()).map_err(io::Error::other)?;
    let listener = TcpListener::bind(listen_addr).await?;
    let mut changes = security.revision.subscribe();
    // Separate LAN and WAN concurrency pools so WAN connection floods cannot starve LAN management.
    let lan_slots = Arc::new(tokio::sync::Semaphore::new(48));
    let wan_slots = Arc::new(tokio::sync::Semaphore::new(24));
    let mut tls_listener = None;
    let mut acceptor = None;
    configure_https(
        &security,
        &state,
        &mihomo,
        listen_addr,
        &mut tls_listener,
        &mut acceptor,
    )
    .await;
    crate::project_update::mark_ready(&mihomo, acceptor.is_some()).await;
    eprintln!("[web] home console listening on {} (LAN only)", listen_addr);
    loop {
        tokio::select! {
            result = listener.accept() => {
                let (stream, peer) = match result {
                    Ok(pair) => pair,
                    Err(e) => {
                        eprintln!("[web] HTTP accept error (continuing): {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                if !is_lan_ipv4(peer.ip()) { continue; }
                let Ok(permit) = lan_slots.clone().try_acquire_owned() else { continue; };
                let (st,mh,sec) = (state.clone(),mihomo.clone(),security.clone());
                tokio::spawn(async move {
                    let _permit=permit;
                    let _=handle_http(stream,st,mh,sec,peer,false,listen_addr.port()).await;
                });
            }
            result = async { match tls_listener.as_ref() { Some(l) => l.accept().await, None => std::future::pending().await } } => {
                let (stream,peer) = match result {
                    Ok(pair) => pair,
                    Err(e) => {
                        eprintln!("[web] HTTPS accept error (continuing): {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let is_lan = is_lan_ipv4(peer.ip());
                let public = security.is_public_effective(&state);
                if !peer.is_ipv4() || (!is_lan && !public) { continue; }
                let pool = if is_lan { &lan_slots } else { &wan_slots };
                let Ok(permit) = pool.clone().try_acquire_owned() else { continue; };
                let (st,mh,sec) = (state.clone(),mihomo.clone(),security.clone());
                let tls = acceptor.as_ref().unwrap().clone();
                tokio::spawn(async move {
                    let _permit=permit;
                    if let Ok(Ok(stream)) = tokio::time::timeout(Duration::from_secs(5),tls.accept(stream)).await {
                        let domain=sec.settings.read().unwrap().bound_domain.clone();
                        if !domain.is_empty() && !stream.get_ref().1.server_name().is_some_and(|s| s.eq_ignore_ascii_case(&domain)) { return; }
                        let _=handle_http(stream,st,mh,sec,peer,true,listen_addr.port()).await;
                    }
                });
            }
            _ = changes.changed() => {
                configure_https(&security, &state, &mihomo, listen_addr, &mut tls_listener, &mut acceptor).await;
            }
        }
    }
}

async fn configure_https(
    security: &Security,
    state: &AppState,
    mihomo: &MihomoManager,
    http: SocketAddr,
    listener: &mut Option<TcpListener>,
    acceptor: &mut Option<tokio_rustls::TlsAcceptor>,
) {
    *listener = None;
    *acceptor = None;
    let settings = security.settings.read().unwrap().clone();
    let public = security.is_public_effective(state);
    let configured = async {
        let config = web_security::tls_config(&settings)?;
        let socket = TcpListener::bind(SocketAddr::new(http.ip(), settings.https_port))
            .await
            .map_err(|_| "HTTPS 端口被占用或无法监听".to_string())?;
        Ok::<_, String>((socket, tokio_rustls::TlsAcceptor::from(config)))
    }
    .await;
    let mut error = None;
    if !http.ip().is_loopback() {
        let http_port = http.port();
        let https_port = settings.https_port;
        let lan_if = mihomo.settings().lan_interface;
        let wan_if = settings.wan_interface.clone();
        let allow_public = public && configured.is_ok();
        let fw_result = tokio::task::spawn_blocking(move || {
            crate::sys::configure_web_firewall(http_port, https_port, &lan_if, &wan_if, allow_public)
        })
        .await;
        match fw_result {
            Ok(Ok(())) => {}
            Ok(Err(e)) => error = Some(e),
            Err(_) => error = Some("配置 Web 防火墙任务失败".into()),
        }
    }
    let status = if let Some(error) = error {
        error
    } else {
        match configured {
            Ok((socket, tls)) => {
                *listener = Some(socket);
                *acceptor = Some(tls);
                if public {
                    "HTTPS 已启动，允许 WAN 访问"
                } else {
                    "HTTPS 已启动，仅允许局域网"
                }
                .to_string()
            }
            Err(e) => {
                if settings.public_enabled {
                    e
                } else {
                    "公网入口已关闭；配置证书后可使用 HTTPS".into()
                }
            }
        }
    };
    *security.listener_status.write().unwrap() = status;
}

async fn write_response<S: AsyncWrite + Unpin>(
    conn: &mut HttpConn<'_, S>,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    write_response_with_cookie(conn, status, content_type, body, None).await
}

async fn write_response_with_cookie<S: AsyncWrite + Unpin>(
    conn: &mut HttpConn<'_, S>,
    status: &str,
    content_type: &str,
    body: &[u8],
    set_cookie: Option<&str>,
) -> io::Result<()> {
    let cookie_line = match set_cookie {
        Some(c) => format!("Set-Cookie: {}\r\n", c),
        None => String::new(),
    };
    let compressed = if conn.accept_gzip && body.len() >= 2048 && content_type.starts_with("application/json") {
        let gz = crate::gzip::compress(body);
        (gz.len() < body.len()).then_some(gz)
    } else {
        None
    };
    let (encoding_line, payload) = match compressed.as_deref() {
        Some(gz) => ("Content-Encoding: gzip\r\nVary: Accept-Encoding\r\n", gz),
        None => ("", body),
    };
    let hdr = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}{}{}Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: frame-ancestors 'none'; object-src 'none'; base-uri 'self'\r\n\r\n",
        status,
        content_type,
        payload.len(),
        encoding_line,
        cookie_line,
        conn.connection_header()
    );
    conn.stream.write_all(hdr.as_bytes()).await?;
    conn.stream.write_all(payload).await?;
    conn.stream.flush().await
}

async fn handle_http(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    state: Arc<AppState>,
    mihomo: Arc<MihomoManager>,
    security: Arc<Security>,
    peer: SocketAddr,
    secure: bool,
    http_port: u16,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let connection_deadline = tokio::time::Instant::now() + CONNECTION_MAX_LIFETIME;

    for request_index in 0..MAX_KEEPALIVE_REQUESTS {
        let remaining_conn = connection_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining_conn.is_zero() {
            return Ok(());
        }
        let mut header_end = None;
        let mut content_len = 0usize;
        let base_timeout = if request_index == 0 {
            REQUEST_HANDLE_TIMEOUT
        } else {
            KEEPALIVE_IDLE_TIMEOUT
        };
        let read_timeout = base_timeout.min(remaining_conn);

        let read_complete = tokio::time::timeout(read_timeout, async {
            loop {
                if header_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        if pos > 16_384 {
                            return Ok::<bool, io::Error>(false);
                        }
                        header_end = Some(pos + 4);
                        let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                        let mut length_seen = false;
                        for line in hdr_str.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("transfer-encoding") {
                                    return Ok(false);
                                }
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    if length_seen {
                                        return Ok(false);
                                    }
                                    length_seen = true;
                                    content_len = match v.trim().parse::<usize>() {
                                        Ok(n) if n <= 524_288 => n,
                                        Ok(_) => {
                                            let mut conn = HttpConn {
                                                stream: &mut stream,
                                                keep_alive: false,
                                                accept_gzip: false,
                                            };
                                            write_response(
                                                &mut conn,
                                                "413 Payload Too Large",
                                                "application/json",
                                                br#"{"error":"request too large"}"#,
                                            )
                                            .await?;
                                            return Ok(false);
                                        }
                                        _ => return Ok(false),
                                    };
                                }
                            } else {
                                return Ok(false);
                            }
                        }
                    } else if buf.len() > 16_384 {
                        return Ok(false);
                    }
                }
                if let Some(end) = header_end {
                    if buf.len() >= end + content_len {
                        return Ok(true);
                    }
                }
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    return Ok(false);
                }
                buf.extend_from_slice(&tmp[..n]);
                let max_buf = header_end
                    .map(|end| (end + content_len).max(16_388 + 524_288))
                    .unwrap_or(16_388 + 524_288);
                if buf.len() > max_buf {
                    let mut conn = HttpConn {
                        stream: &mut stream,
                        keep_alive: false,
                        accept_gzip: false,
                    };
                    write_response(
                        &mut conn,
                        "413 Payload Too Large",
                        "application/json",
                        br#"{"error":"request too large"}"#,
                    )
                    .await?;
                    return Ok(false);
                }
            }
        })
        .await;

        let Ok(Ok(true)) = read_complete else {
            return Ok(());
        };
        let end = match header_end {
            Some(e) => e,
            None => return Ok(()),
        };
        let req_head = String::from_utf8_lossy(&buf[..end]).into_owned();
        let body = buf[end..end + content_len].to_vec();
        buf.drain(..end + content_len);
        if buf.capacity() > 65_536 && buf.is_empty() {
            buf = Vec::with_capacity(4096);
        }

        let keep_alive = secure
            && request_index + 1 < MAX_KEEPALIVE_REQUESTS
            && tokio::time::Instant::now() + Duration::from_secs(5) < connection_deadline
            && client_wants_keep_alive(&req_head);
        let mut conn = HttpConn {
            stream: &mut stream,
            keep_alive,
            accept_gzip: accepts_gzip(&req_head),
        };
        let handled = tokio::time::timeout(
            REQUEST_HANDLE_TIMEOUT,
            handle_http_request(
                &mut conn, &req_head, &body, &state, &mihomo, &security, peer, secure, http_port,
            ),
        )
        .await;
        match handled {
            Ok(Ok(())) => {
                if !conn.keep_alive {
                    return Ok(());
                }
            }
            Ok(Err(error)) => return Err(error),
            Err(_) => return Ok(()),
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_http_request<S: AsyncWrite + Unpin>(
    stream: &mut HttpConn<'_, S>,
    req_head: &str,
    body: &[u8],
    state: &Arc<AppState>,
    mihomo: &Arc<MihomoManager>,
    security: &Arc<Security>,
    peer: SocketAddr,
    secure: bool,
    http_port: u16,
) -> io::Result<()> {
    let mut first = req_head.lines().next().unwrap_or("").split_whitespace();
    let method = first.next().unwrap_or("");
    let raw_path = first.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or(raw_path);
    let (entry_path, bound_domain, https_port) = {
        let s = security.settings.read().unwrap();
        (s.entry_path.clone(), s.bound_domain.clone(), s.https_port)
    };
    if !host_allowed(req_head, &bound_domain) {
        return not_found(stream).await;
    }
    let prefix = format!("/{entry_path}");
    let path = if path == prefix {
        "/"
    } else if path.starts_with(&(prefix.clone() + "/")) {
        &path[prefix.len()..]
    } else {
        return not_found(stream).await;
    };
    if !secure {
        stream.keep_alive = false;
        if method == "GET" {
            let destination = if bound_domain.is_empty() {
                header_values(req_head, "host")
                    .first()
                    .and_then(|h| h.split(':').next())
                    .unwrap_or("home.local")
                    .to_string()
            } else {
                bound_domain.clone()
            };
            let location = format!(
                "https://{}:{}/{}{}",
                destination, https_port, entry_path, path
            );
            let reply=format!("HTTP/1.1 308 Permanent Redirect\r\nLocation: {}\r\nContent-Length: 0\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",location);
            return stream.stream.write_all(reply.as_bytes()).await;
        }
        return write_response(
            stream,
            "426 Upgrade Required",
            "application/json",
            br#"{"error":"HTTPS required"}"#,
        )
        .await;
    }
    if !valid_request_origin(method, req_head, secure) {
        return write_response(
            stream,
            "403 Forbidden",
            "application/json",
            br#"{"error":"request rejected"}"#,
        )
        .await;
    }
    let sid = extract_session_cookie(req_head, secure);
    let authed = sid
        .as_deref()
        .map(|t| security.session_valid(t, secure))
        .unwrap_or(false);

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            if authed {
                let page = cached_scoped_asset("/ui.html", &entry_path, security, || {
                    scoped_asset(&embedded_utf8(UI_HTML_GZ), &entry_path).into_bytes()
                });
                return terminal_page_cached(stream, &page, false, true).await;
            }
            let disguised = security.settings.read().unwrap().disguise_login;
            let login_key = if disguised {
                "/login.html#disguised"
            } else {
                "/login.html#direct"
            };
            let page = cached_scoped_asset(login_key, &entry_path, security, || {
                let raw = embedded_utf8(LOGIN_HTML_GZ);
                let html = if disguised {
                    raw
                } else {
                    raw.replace(
                        "<title>家庭控制中心</title>",
                        "<title>Meridian 管理平台</title>",
                    )
                    .replace("<span>智能家居</span>", "<span>Meridian</span>")
                    .replace(
                        "<h1 id=\"entry-title\">家庭控制中心</h1>",
                        "<h1 id=\"entry-title\">Meridian 管理平台</h1>",
                    )
                    .replace("请输入管理密码。", "请输入管理员密码登录。")
                    .replace("</svg>加密连接</p>", "</svg>安全管理平台</p>")
                };
                scoped_asset(&html, &entry_path).into_bytes()
            });
            return terminal_page_cached(stream, &page, false, false).await;
        }
        ("GET", "/login.css") => {
            let asset = static_precompressed_asset("/login.css", LOGIN_CSS_GZ);
            return write_static_asset(stream, req_head, "text/css; charset=utf-8", &asset).await;
        }
        ("GET", "/login-ui.js") => {
            let asset = cached_scoped_asset("/login-ui.js", &entry_path, security, || {
                scoped_asset(&embedded_utf8(LOGIN_UI_JS_GZ), &entry_path).into_bytes()
            });
            return write_static_asset(
                stream,
                req_head,
                "application/javascript; charset=utf-8",
                &asset,
            )
            .await;
        }
        ("GET", "/favicon.ico") => {
            return write_response(stream, "204 No Content", "image/x-icon", b"").await
        }
        ("GET", "/api/auth/config") => {
            return write_response(
                stream,
                "200 OK",
                "application/json",
                security.public_config(state).to_string().as_bytes(),
            )
            .await
        }
        ("GET", "/api/auth/status") => {
            let data = if authed {
                serde_json::json!({"authenticated":true,"is_default_password":state.is_default_password()})
            } else {
                serde_json::json!({"authenticated":false})
            };
            return write_response(
                stream,
                "200 OK",
                "application/json",
                data.to_string().as_bytes(),
            )
            .await;
        }
        ("POST", "/api/auth/login") => {
            let result = match serde_json::from_slice::<LoginReq>(body) {
                Ok(req) => {
                    security
                        .login(peer.ip(), secure, req.password, req.captcha, state.clone())
                        .await
                }
                Err(_) => Err((400, "请求格式无效".into())),
            };
            return match result {
                Ok(token) => {
                    let cookie = format!(
                        "{}={}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{}",
                        cookie_name(secure),
                        token,
                        web_security::SESSION_AGE,
                        if secure { "; Secure" } else { "" }
                    );
                    write_response_with_cookie(
                        stream,
                        "200 OK",
                        "application/json",
                        br#"{"ok":true}"#,
                        Some(&cookie),
                    )
                    .await
                }
                Err((code, error)) => {
                    let status = match code {
                        429 => "429 Too Many Requests",
                        503 => "503 Service Unavailable",
                        400 => "400 Bad Request",
                        409 => "409 Conflict",
                        _ => "401 Unauthorized",
                    };
                    write_response(
                        stream,
                        status,
                        "application/json",
                        serde_json::json!({"ok":false,"error":error})
                            .to_string()
                            .as_bytes(),
                    )
                    .await
                }
            };
        }
        ("POST", "/api/auth/bootstrap") => {
            if body.len() > 4096 {
                return write_response(
                    stream,
                    "413 Payload Too Large",
                    "application/json",
                    "{\"error\":\"请求过大\"}".as_bytes(),
                )
                .await;
            }
            let result = match serde_json::from_slice::<BootstrapPasswordReq>(body) {
                Ok(request) => security.initialize_password(
                    secure,
                    state,
                    &request.password,
                    &request.confirmation,
                ),
                Err(_) => Err((400, "密码设置格式无效".into())),
            };
            return match result {
                Ok(token) => {
                    let cookie = format!(
                        "{}={}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{}",
                        cookie_name(secure),
                        token,
                        web_security::SESSION_AGE,
                        if secure { "; Secure" } else { "" }
                    );
                    write_response_with_cookie(
                        stream,
                        "200 OK",
                        "application/json",
                        br#"{"ok":true}"#,
                        Some(&cookie),
                    )
                    .await
                }
                Err((code, error)) => {
                    let status = match code {
                        409 => "409 Conflict",
                        503 => "503 Service Unavailable",
                        _ => "400 Bad Request",
                    };
                    write_response(
                        stream,
                        status,
                        "application/json",
                        serde_json::json!({"ok":false,"error":error})
                            .to_string()
                            .as_bytes(),
                    )
                    .await
                }
            };
        }
        ("POST", "/api/auth/logout") => {
            if !authed
                || !management_request_allowed(req_head, security, sid.as_deref().unwrap_or(""))
            {
                return terminal_json(stream, Err((403, "请求验证失败，请刷新页面".into()))).await;
            }
            security.revoke(sid.as_deref());
            let cookie = format!(
                "{}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{}",
                cookie_name(secure),
                if secure { "; Secure" } else { "" }
            );
            return write_response_with_cookie(
                stream,
                "200 OK",
                "application/json",
                br#"{"ok":true}"#,
                Some(&cookie),
            )
            .await;
        }
        _ => {}
    }

    // All remaining /api/* endpoints require valid login session
    if !authed {
        return write_response(
            stream,
            "401 Unauthorized",
            "application/json",
            br#"{"ok":false,"error":"unauthorized"}"#,
        )
        .await;
    }
    if path.starts_with("/api/terminal/") {
        if !crate::platform::sr7410_enabled() {
            return terminal_json(
                stream,
                Err((403, "需先在运行设置中启用 ZTE SR7410 专属模式".into())),
            )
            .await;
        }
        let owner = sid.as_deref().unwrap();
        if body.len() > 24 * 1024 {
            return terminal_json(stream, Err((413, "终端请求过大".into()))).await;
        }
        if method == "POST" && !terminal_request_allowed(req_head, security, owner) {
            return terminal_json(stream, Err((403, "终端请求验证失败，请刷新页面".into()))).await;
        }
        let result: Result<serde_json::Value, (u16, String)> = match (method, path) {
            ("GET", "/api/terminal/config") => Ok(serde_json::json!({
                "available":security.terminals.available(), "csrf":security.terminal_csrf(owner),
                "transport":"ssh", "max_sessions":crate::terminal::MAX_SESSIONS,
                "idle_seconds":crate::terminal::IDLE_SECONDS, "max_age_seconds":crate::terminal::MAX_AGE_SECONDS,
                "high_risk_command_guard":security.settings.read().unwrap().high_risk_command_guard
            })),
            ("POST", "/api/terminal/open") => {
                match serde_json::from_slice::<crate::terminal::OpenRequest>(body) {
                    Ok(request) => match security
                        .reauthenticate(peer.ip(), request.password, request.captcha, state.clone())
                        .await
                    {
                        Ok(()) => security
                            .terminals
                            .open(owner, security, request.cols, request.rows)
                            .map(|r| serde_json::to_value(r).unwrap())
                            .map_err(|(c, e)| (c, e.into())),
                        Err(e) => Err(e),
                    },
                    Err(_) => Err((400, "终端连接参数无效".into())),
                }
            }
            ("POST", "/api/terminal/io") => {
                match serde_json::from_slice::<crate::terminal::IoRequest>(body) {
                    Ok(request) => security
                        .terminals
                        .io(owner, request)
                        .await
                        .map(|r| serde_json::to_value(r).unwrap())
                        .map_err(|(c, e)| (c, e.into())),
                    Err(_) => Err((400, "终端参数无效".into())),
                }
            }
            ("POST", "/api/terminal/close") => {
                match serde_json::from_slice::<crate::terminal::CloseRequest>(body) {
                    Ok(request) => security
                        .terminals
                        .close(owner, &request.id)
                        .await
                        .map(|_| serde_json::json!({"ok":true}))
                        .map_err(|(c, e)| (c, e.into())),
                    Err(_) => Err((400, "终端参数无效".into())),
                }
            }
            _ => Err((404, "接口不存在".into())),
        };
        return terminal_json(stream, result).await;
    }
    if method == "POST" && !management_request_allowed(req_head, security, sid.as_deref().unwrap())
    {
        return terminal_json(stream, Err((403, "请求验证失败，请刷新页面".into()))).await;
    }

    if method == "POST"
        && matches!(
            path,
            "/api/mihomo/settings/patch"
                | "/api/components/install"
                | "/api/components/config"
                | "/api/components/tun"
                | "/api/components/uninstall"
                | "/api/program/cache/clear"
                | "/api/program/defaults/restore"
                | "/api/mihomo/settings"
                | "/api/mihomo/action"
                | "/api/mihomo/quanx/update"
                | "/api/mihomo/select"
                | "/api/mihomo/provider/update"
                | "/api/mihomo/delay"
                | "/api/mihomo/ad-rules/toggle"
                | "/api/mihomo/ad-rules/validate"
                | "/api/mihomo/ad-rules/import"
                | "/api/mihomo/ad-block-records/clear"
                | "/api/mihomo/connections/close"
                | "/api/mihomo/group/test"
                | "/api/rules/providers/refresh"
        )
    {
        if path.starts_with("/api/mihomo/ad-rules/") && body.len() > 4096 {
            return operation_json(
                stream,
                (
                    413,
                    serde_json::json!({"ok":false,"error":"策略请求超过大小限制"}),
                ),
            )
            .await;
        }
        let response = match management_operations::operations().start(
            sid.as_deref().unwrap(),
            mihomo_operation(mihomo.clone(), path.into(), body.into()),
        ) {
            Ok(operation) => operation.wait_shared(Duration::from_secs(20)).await,
            Err(response) => response.into(),
        };
        return operation_json(stream, response).await;
    }

    match (method, path) {
        ("GET", "/api/components") => {
            terminal_json(stream, Ok(mihomo.component_snapshot().await)).await
        }
        ("GET", "/api/components/directories") => {
            let manager = mihomo.clone();
            let value = tokio::task::spawn_blocking(move || manager.component_directories()).await;
            terminal_json(stream, value.map_err(|_| (500, "无法读取存储目录".into()))).await
        }
        ("POST", "/api/components/directory/check") => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Check {
                path: String,
                #[serde(default)]
                id: Option<String>,
            }
            let request = serde_json::from_slice::<Check>(body);
            let result = match request {
                Ok(request) if request.path.len() <= 4096 => tokio::task::spawn_blocking(move || {
                    MihomoManager::component_directory_check(&request.path, request.id.as_deref())
                })
                .await
                .map_err(|_| (500, "目录检查失败".into())),
                _ => Err((400, "目录参数无效".into())),
            };
            match result {
                Ok(value) if value["ok"] == false => operation_json(stream, (400, value)).await,
                result => terminal_json(stream, result).await,
            }
        }
        ("GET", "/api/mihomo/operations") => {
            let id = raw_path
                .split_once('?')
                .and_then(|(_, query)| query.strip_prefix("id="))
                .filter(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
                .unwrap_or("");
            operation_json(
                stream,
                management_operations::operations().poll_shared(sid.as_deref().unwrap(), id),
            )
            .await
        }
        ("GET", "/api/diagnostics") => {
            terminal_json(
                stream,
                crate::diagnostics::snapshot(mihomo.clone(), security.clone()).await,
            )
            .await
        }
        ("GET", "/api/diagnostics/logs") => {
            let lines = reqwest::Url::parse(&format!("https://localhost{raw_path}"))
                .ok()
                .and_then(|u| {
                    u.query_pairs()
                        .find(|(k, _)| k == "lines")
                        .and_then(|(_, v)| v.parse::<usize>().ok())
                })
                .unwrap_or(200);
            terminal_json(stream, crate::diagnostics::read_redacted_logs(mihomo, lines).await).await
        }
        ("POST", "/api/diagnostics/probe") => {
            terminal_json(stream, crate::diagnostics::run_connectivity_probe(mihomo).await).await
        }
        ("GET", "/api/platform") => {
            terminal_json(
                stream,
                Ok(serde_json::json!({
                    "ok": true,
                    "sr7410_enabled": crate::platform::sr7410_enabled()
                })),
            )
            .await
        }
        ("POST", "/api/platform") => {
            let result = match serde_json::from_slice::<PlatformUpdateReq>(body) {
                Ok(req) => {
                    let next = crate::platform::PlatformSettings {
                        sr7410_enabled: req.sr7410_enabled,
                    };
                    crate::platform::save_settings(state.state_path.as_deref(), next)
                        .map(|()| {
                            crate::temperature::invalidate_cache();
                            let lan_if = mihomo.settings().lan_interface;
                            if next.sr7410_enabled {
                                crate::sys::apply_sr7410_network_tuning(&lan_if);
                            } else {
                                crate::sys::reset_sr7410_network_tuning(&lan_if);
                            }
                            serde_json::json!({
                                "ok": true,
                                "sr7410_enabled": next.sr7410_enabled
                            })
                        })
                        .map_err(|e| (500, e))
                }
                Err(_) => Err((400, "平台模式参数无效".into())),
            };
            terminal_json(stream, result).await
        }
        ("GET", "/api/lan/clients") => {
            let lan_if = mihomo.settings().lan_interface;
            let clients = tokio::task::spawn_blocking(move || {
                crate::sys::discover_lan_clients(&lan_if)
            })
            .await
            .unwrap_or_default();
            terminal_json(
                stream,
                Ok(serde_json::json!({
                    "ok": true,
                    "clients": clients
                })),
            )
            .await
        }
        ("GET", "/api/backup/export") => {
            let mut settings = mihomo.settings_view();
            if let Some(obj) = settings.as_object_mut() {
                obj.remove("proxy_password_configured");
                obj.remove("download_proxy_configured");
            }
            let backup = serde_json::json!({
                "format": "meridian_backup_v1",
                "version": crate::project::version(),
                "exported_at": web_security::now(),
                "platform": crate::platform::current_settings(),
                "mihomo_settings": settings,
            });
            terminal_json(stream, Ok(serde_json::json!({"ok": true, "backup": backup}))).await
        }
        ("POST", "/api/backup/restore") => {
            let result: Result<serde_json::Value, (u16, String)> = async {
                let payload: serde_json::Value =
                    serde_json::from_slice(body).map_err(|_| (400, "备份文件 JSON 格式无效".into()))?;
                if payload.get("format").and_then(|v| v.as_str()) != Some("meridian_backup_v1") {
                    return Err((400, "不支持的备份文件格式，请使用 meridian_backup_v1 备份".into()));
                }
                let settings_patch = payload
                    .get("mihomo_settings")
                    .and_then(|v| v.as_object())
                    .cloned()
                    .ok_or((400, "备份文件缺少 mihomo_settings 字段".into()))?;
                mihomo
                    .patch_settings(settings_patch)
                    .await
                    .map_err(|e| (400, e))?;
                if let Some(plat_val) = payload.get("platform") {
                    if let Ok(plat) = serde_json::from_value::<crate::platform::PlatformSettings>(plat_val.clone()) {
                        let _ = crate::platform::save_settings(state.state_path.as_deref(), plat);
                        crate::temperature::invalidate_cache();
                    }
                }
                Ok(serde_json::json!({
                    "ok": true,
                    "settings": mihomo.settings_view(),
                    "status": mihomo.status().await,
                    "sr7410_enabled": crate::platform::sr7410_enabled(),
                }))
            }
            .await;
            terminal_json(stream, result).await
        }
        ("GET", "/api/rules/providers") => {
            terminal_json(stream, Ok(crate::rule_tools::providers(mihomo).await)).await
        }
        ("POST", "/api/rules/inspect") => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Inspect {
                domain: String,
            }
            let result = match serde_json::from_slice::<Inspect>(body) {
                Ok(request) => crate::rule_tools::inspect(mihomo, &request.domain)
                    .await
                    .map_err(|error| (400, error)),
                Err(_) => Err((400, "域名查询参数无效".into())),
            };
            terminal_json(stream, result).await
        }
        ("GET", "/api/project/update" | "/api/project/update/status") => {
            let result = crate::project_update::request(
                state.state_path.clone(),
                sid.clone().unwrap(),
                "status".into(),
                Vec::new(),
                mihomo.settings().binary_path,
            )
            .await;
            terminal_json(stream, result).await
        }
        ("POST", "/api/project/update/download") => {
            let proxy = match crate::project_update::download_proxy(body) {
                Ok(proxy) => proxy,
                Err(error) => return terminal_json(stream, Err(error)).await,
            };
            let settings = mihomo.settings();
            let profile = match crate::project::DownloadProfile::from_settings(&settings, proxy) {
                Ok(profile) => profile,
                Err(error) => return terminal_json(stream, Err((400, error.into()))).await,
            };
            let owner = sid.as_ref().unwrap().clone();
            let worker_owner = owner.clone();
            let state_path = state.state_path.clone();
            let response = match management_operations::operations().start(&owner, async move {
                let result = crate::project_update::download_candidate(
                    state_path,
                    worker_owner,
                    settings.binary_path,
                    profile,
                )
                .await;
                match result {
                    Ok(value) => (200, value),
                    Err((code, error)) => (code, serde_json::json!({"ok":false,"error":error})),
                }
            }) {
                Ok(operation) => operation.wait_shared(Duration::from_secs(20)).await,
                Err(response) => response.into(),
            };
            operation_json(stream, response).await
        }
        (
            "POST",
            "/api/project/update/begin"
            | "/api/project/update/chunk"
            | "/api/project/update/validate"
            | "/api/project/update/install"
            | "/api/project/update/rollback",
        ) => {
            let action = path.rsplit('/').next().unwrap().to_owned();
            let result = crate::project_update::request(
                state.state_path.clone(),
                sid.clone().unwrap(),
                action,
                body.to_vec(),
                mihomo.settings().binary_path,
            )
            .await;
            terminal_json(stream, result).await
        }
        ("GET", "/api/project/version") => {
            terminal_json(
                stream,
                Ok(serde_json::json!({"ok":true,"version":crate::project::version(),"repository_url":crate::project::REPOSITORY_URL})),
            )
            .await
        }
        ("GET", "/api/project/releases/latest") => {
            let proxy = match crate::project::proxy_query(raw_path) {
                Ok(proxy) => proxy,
                Err(error) => return terminal_json(stream, Err((400, error.into()))).await,
            };
            let profile = match crate::project::DownloadProfile::from_settings(
                &mihomo.settings(),
                proxy,
            ) {
                Ok(profile) => profile,
                Err(error) => return terminal_json(stream, Err((400, error.into()))).await,
            };
            let result = crate::project::release_checker()
                .latest(&profile)
                .await
                .map(|status| serde_json::to_value(status).unwrap());
            terminal_json(stream, result.map_err(|error| (502, error.into()))).await
        }
        ("GET", "/api/session") => {
            terminal_json(
                stream,
                Ok(serde_json::json!({"csrf":security.management_csrf(sid.as_deref().unwrap())})),
            )
            .await
        }
        ("GET", "/api/access") => {
            if !crate::platform::sr7410_enabled() {
                return terminal_json(
                    stream,
                    Ok(serde_json::json!({
                        "sr7410_disabled": true,
                        "status": {"available": false},
                        "csrf": security.management_csrf(sid.as_deref().unwrap()),
                        "https_public_enabled": security.settings.read().unwrap().public_enabled,
                    })),
                )
                .await;
            }
            let mut view = security.access.view().await;
            view["csrf"] = serde_json::json!(security.management_csrf(sid.as_deref().unwrap()));
            view["https_public_enabled"] =
                serde_json::json!(security.settings.read().unwrap().public_enabled);
            terminal_json(stream, Ok(view)).await
        }
        ("POST", "/api/access") => {
            if !crate::platform::sr7410_enabled() {
                return terminal_json(
                    stream,
                    Err((403, "需先在运行设置中启用 ZTE SR7410 专属模式".into())),
                )
                .await;
            }
            let prepared = async {
                if body.len() > 24 * 1024 {
                    return Err((413, "请求过大".into()));
                }
                let request: crate::access::AccessRequest =
                    serde_json::from_slice(body).map_err(|_| (400, "访问设置参数无效".into()))?;
                let next = request.settings();
                security
                    .reauthenticate(peer.ip(), request.password, request.captcha, state.clone())
                    .await?;
                Ok(next)
            }
            .await;
            let next = match prepared {
                Ok(next) => next,
                Err(error) => return terminal_json(stream, Err(error)).await,
            };
            let owner = sid.as_ref().unwrap().clone();
            let worker_owner = owner.clone();
            let security_task = security.clone();
            let response = match management_operations::operations().start(&owner, async move {
                let _transition = security_task.transition.lock().await;
                if !security_task.session_valid(&worker_owner, true) {
                    return (401, serde_json::json!({"ok":false,"error":"登录已过期"}));
                }
                match security_task.access.apply(next).await {
                    Ok(view) => (200, view),
                    Err((code, error)) => (code, serde_json::json!({"ok":false,"error":error})),
                }
            }) {
                Ok(operation) => operation.wait_shared(Duration::from_secs(20)).await,
                Err(response) => response.into(),
            };
            operation_json(stream, response).await
        }
        ("GET", "/brand-icon.svg") => {
            let asset = static_precompressed_asset("/brand-icon.svg", BRAND_ICON_SVG_GZ);
            write_static_asset(stream, req_head, "image/svg+xml; charset=utf-8", &asset).await
        }
        ("GET", "/dashboard.css") => {
            let asset = static_precompressed_asset("/dashboard.css", DASHBOARD_CSS_GZ);
            write_static_asset(stream, req_head, "text/css; charset=utf-8", &asset).await
        }
        ("GET", "/dashboard.js") => {
            let asset = cached_scoped_asset("/dashboard.js", &entry_path, security, || {
                scoped_asset(&embedded_utf8(DASHBOARD_JS_GZ), &entry_path).into_bytes()
            });
            write_static_asset(
                stream,
                req_head,
                "application/javascript; charset=utf-8",
                &asset,
            )
            .await
        }
        ("GET", "/terminal") => {
            if !crate::platform::sr7410_enabled() {
                return write_response(
                    stream,
                    "403 Forbidden",
                    "text/plain; charset=utf-8",
                    "需先在运行设置中启用 ZTE SR7410 专属模式".as_bytes(),
                )
                .await;
            }
            let page = cached_scoped_asset("/terminal.html", &entry_path, security, || {
                scoped_asset(&embedded_utf8(TERMINAL_HTML_GZ), &entry_path).into_bytes()
            });
            terminal_page_cached(stream, &page, true, true).await
        }
        ("GET", "/terminal-ui.js") | ("GET", "/vendor/xterm.js") => {
            let asset = if path == "/terminal-ui.js" {
                cached_scoped_asset("/terminal-ui.js", &entry_path, security, || {
                    scoped_asset(&embedded_utf8(TERMINAL_UI_JS_GZ), &entry_path).into_bytes()
                })
            } else {
                static_precompressed_asset("/vendor/xterm.js", XTERM_JS_GZ)
            };
            write_static_asset(
                stream,
                req_head,
                "application/javascript; charset=utf-8",
                &asset,
            )
            .await
        }
        ("GET", "/terminal.css") | ("GET", "/vendor/xterm.css") => {
            let asset = if path == "/terminal.css" {
                static_precompressed_asset("/terminal.css", TERMINAL_CSS_GZ)
            } else {
                static_precompressed_asset("/vendor/xterm.css", XTERM_CSS_GZ)
            };
            write_static_asset(stream, req_head, "text/css; charset=utf-8", &asset).await
        }
        ("GET", "/mihomo-ui.js") | ("GET", "/security-ui.js") | ("GET", "/components-ui.js") => {
            let asset = if path == "/mihomo-ui.js" {
                cached_scoped_asset("/mihomo-ui.js", &entry_path, security, || {
                    scoped_asset(&embedded_utf8(MIHOMO_UI_JS_GZ), &entry_path).into_bytes()
                })
            } else if path == "/components-ui.js" {
                cached_scoped_asset("/components-ui.js", &entry_path, security, || {
                    scoped_asset(&embedded_utf8(COMPONENTS_UI_JS_GZ), &entry_path).into_bytes()
                })
            } else {
                cached_scoped_asset("/security-ui.js", &entry_path, security, || {
                    scoped_asset(&embedded_utf8(SECURITY_UI_JS_GZ), &entry_path).into_bytes()
                })
            };
            write_static_asset(
                stream,
                req_head,
                "application/javascript; charset=utf-8",
                &asset,
            )
            .await
        }
        ("GET", "/api/security/settings") => {
            write_response(
                stream,
                "200 OK",
                "application/json",
                security.view(state).to_string().as_bytes(),
            )
            .await
        }
        ("POST", "/api/security/settings") => {
            let result = async {
                let patch: SettingsPatch =
                    serde_json::from_slice(body).map_err(|_| (400, "安全设置格式无效".into()))?;
                security
                    .reauthenticate(
                        peer.ip(),
                        patch.current_password.clone(),
                        patch.captcha.clone(),
                        state.clone(),
                    )
                    .await?;
                let _transition = security.transition.lock().await;
                if !security.session_valid(sid.as_deref().unwrap(), true) {
                    return Err((401, "登录已过期".into()));
                }
                security
                    .apply(patch, state, http_port)
                    .map_err(|e| (400, e))?;
                Ok(serde_json::json!({"ok":true}))
            }
            .await;
            terminal_json(stream, result).await
        }
        ("POST", "/api/auth/password") => {
            let result = async {
                let req: ChangePasswordReq =
                    serde_json::from_slice(body).map_err(|_| (400, "密码设置格式无效".into()))?;
                security
                    .reauthenticate(
                        peer.ip(),
                        req.old_password.clone(),
                        req.captcha,
                        state.clone(),
                    )
                    .await?;
                let _transition = security.transition.lock().await;
                if !security.session_valid(sid.as_deref().unwrap(), true) {
                    return Err((401, "登录已过期".into()));
                }
                state
                    .change_admin_password(&req.old_password, &req.new_password)
                    .map_err(|e| (400, e))?;
                security.revoke_all();
                Ok(serde_json::json!({"ok":true}))
            }
            .await;
            terminal_json(stream, result).await
        }
        ("GET", "/api/status") => {
            let lan_if = mihomo.settings().lan_interface;
            let metrics = Arc::clone(&state.system_metrics);
            let proc_stats = tokio::task::spawn_blocking(move || {
                let (rss_kb, cpu_affinity) = read_proc_status();
                let sys_cpu_realtime_percent = metrics.cpu_realtime_percent();
                let (sys_mem_total_kb, sys_mem_used_kb, sys_mem_percent) = read_system_mem();
                let ipv6_lan_detected = crate::sys::lan_has_global_ipv6(&lan_if);
                (
                    rss_kb,
                    cpu_affinity,
                    sys_cpu_realtime_percent,
                    sys_mem_total_kb,
                    sys_mem_used_kb,
                    sys_mem_percent,
                    ipv6_lan_detected,
                )
            })
            .await
            .unwrap_or((0, "?".into(), None, 0, 0, 0.0, false));
            let (
                rss_kb,
                cpu_affinity,
                sys_cpu_realtime_percent,
                sys_mem_total_kb,
                sys_mem_used_kb,
                sys_mem_percent,
                ipv6_lan_detected,
            ) = proc_stats;
            let (sys_cpu_average_24h, sys_cpu_coverage_secs) =
                state.system_metrics.cpu_24h_summary();
            let temperature = crate::temperature::temperature_reading().await;
            let sys_temperature_celsius = temperature.as_ref().map(|reading| reading.celsius);
            let sys_temperature_label = temperature
                .as_ref()
                .map(|reading| reading.label.clone());
            let sys_temperature_source = temperature
                .as_ref()
                .map(|reading| reading.source.clone());
            let resp = StatusResponse {
                uptime_secs: state.started_at.elapsed().as_secs(),
                rss_kb,
                cpu_affinity,
                sys_cpu_realtime_percent,
                sys_cpu_average_24h,
                sys_cpu_percent: sys_cpu_average_24h,
                sys_cpu_coverage_secs,
                sys_temperature_celsius,
                sys_temperature_label,
                sys_temperature_source,
                sys_mem_total_kb,
                sys_mem_used_kb,
                sys_mem_percent,
                is_default_password: state.is_default_password(),
                ipv6_lan_detected,
                sr7410_enabled: crate::platform::sr7410_enabled(),
                mihomo: mihomo.status().await,
            };
            let json = serde_json::to_vec(&resp).unwrap_or_default();
            write_response(stream, "200 OK", "application/json", &json).await
        }
        ("GET", "/api/traffic") => {
            let result = match traffic_query(raw_path) {
                Ok((period, month)) => mihomo.traffic_summary(&period, month.as_deref()).await,
                Err(error) => Err(error),
            };
            match result {
                Ok(value) => {
                    write_response(
                        stream,
                        "200 OK",
                        "application/json",
                        value.to_string().as_bytes(),
                    )
                    .await
                }
                Err(error) => {
                    write_response(
                        stream,
                        "400 Bad Request",
                        "application/json",
                        serde_json::json!({"error":error}).to_string().as_bytes(),
                    )
                    .await
                }
            }
        }
        ("GET", "/api/mihomo/connections") => {
            let result = mihomo.runtime_connections().await;
            let (status, response) = match result {
                Ok(connections) => ("200 OK", serde_json::json!({"ok":true,"runtime":connections})),
                Err(error) => (
                    "503 Service Unavailable",
                    serde_json::json!({"ok":false,"error":error}),
                ),
            };
            write_response(
                stream,
                status,
                "application/json",
                response.to_string().as_bytes(),
            )
            .await
        }
        ("GET", "/api/mihomo/runtime" | "/api/mihomo/overview") => {
            let result = if path.ends_with("/overview") {
                mihomo
                    .runtime_overview()
                    .await
                    .map(|value| serde_json::to_value(value).unwrap())
            } else {
                let version = reqwest::Url::parse(&format!("https://localhost{raw_path}"))
                    .ok()
                    .and_then(|url| {
                        url.query_pairs()
                            .find(|(key, _)| key == "topology_version")
                            .map(|(_, value)| value.into_owned())
                    })
                    .filter(|version| version.len() <= 128);
                mihomo
                    .runtime_conditional(version.as_deref())
                    .await
                    .map(|value| serde_json::to_value(value).unwrap())
            };
            let (status, response) = match result {
                Ok(runtime) => ("200 OK", serde_json::json!({"ok":true, "runtime":runtime})),
                Err(error) => (
                    "503 Service Unavailable",
                    serde_json::json!({"ok":false, "error":error}),
                ),
            };
            write_response(
                stream,
                status,
                "application/json",
                response.to_string().as_bytes(),
            )
            .await
        }
        ("GET", "/api/mihomo/ad-block-records") => match mihomo.ad_block_records().await {
            Ok(records) => {
                write_response(
                    stream,
                    "200 OK",
                    "application/json",
                    serde_json::json!({"ok":true,"records":records,"storage":mihomo.ad_block_writer.stats()})
                        .to_string()
                        .as_bytes(),
                )
                .await
            }
            Err(_) => {
                let response = serde_json::json!({"ok":false,"error":"拦截记录读取失败"});
                write_response(
                    stream,
                    "500 Internal Server Error",
                    "application/json",
                    response.to_string().as_bytes(),
                )
                .await
            }
        },
        ("GET", "/api/mihomo") => {
            let response = serde_json::json!({
                "ok": true,
                "settings": mihomo.settings_view(),
                "status": mihomo.status().await,
                "ad_rules": mihomo.ad_rules_status()
            });
            let json = response.to_string();
            write_response(stream, "200 OK", "application/json", json.as_bytes()).await
        }
        _ => write_response(stream, "404 Not Found", "text/plain", b"not found").await,
    }
}

#[cfg(test)]
#[path = "mihomo_ad_rules_http_tests.rs"]
mod mihomo_ad_rules_http_tests;
