// Included inside web::security_tests to exercise the actual HTTP gates.
fn maintenance_response_json(response: &str) -> serde_json::Value {
    serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
}

async fn maintenance_login_headers(fixture: &Fixture) -> (String, String) {
    let login = fixture
        .request(
            "POST",
            &fixture.path("/api/auth/login"),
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
        .to_owned();
    let owner = cookie.split_once('=').unwrap().1;
    let csrf = fixture.security.management_csrf(owner);
    (
        format!("Cookie: {cookie}\r\nOrigin: https://home.example.com:9443\r\nX-Management-Token: {csrf}\r\n"),
        format!("Cookie: {cookie}\r\nOrigin: https://home.example.com:9443\r\n"),
    )
}

const MAINTENANCE_GET_PATHS: &[&str] = &[
    "/api/diagnostics",
    "/api/rules/providers",
    "/api/project/update",
    "/api/project/update/status",
];
const MAINTENANCE_POST_PATHS: &[&str] = &[
    "/api/program/cache/clear",
    "/api/program/defaults/restore",
    "/api/rules/inspect",
    "/api/rules/providers/refresh",
    "/api/project/update/begin",
    "/api/project/update/chunk",
    "/api/project/update/validate",
    "/api/project/update/install",
    "/api/project/update/rollback",
    "/api/project/update/download",
];

#[tokio::test]
async fn maintenance_http_routes_reject_anonymous_and_missing_or_foreign_csrf() {
    let fixture = Fixture::new();
    for path in MAINTENANCE_GET_PATHS {
        let response = fixture
            .request("GET", &fixture.path(path), "", "", true)
            .await;
        assert!(response.starts_with("HTTP/1.1 401"), "anonymous GET {path}");
    }
    for path in MAINTENANCE_POST_PATHS {
        let response = fixture
            .request("POST", &fixture.path(path), "{}", "", true)
            .await;
        assert!(
            response.starts_with("HTTP/1.1 401"),
            "anonymous POST {path}"
        );
    }
    let (first, missing) = maintenance_login_headers(&fixture).await;
    let (_, other_session) = maintenance_login_headers(&fixture).await;
    let first_token = header_values(&first, "x-management-token")[0];
    let foreign = format!("{other_session}X-Management-Token: {first_token}\r\n");
    for path in MAINTENANCE_POST_PATHS {
        for headers in [&missing, &foreign] {
            let response = fixture
                .request("POST", &fixture.path(path), "{}", headers, true)
                .await;
            assert!(response.starts_with("HTTP/1.1 403"), "CSRF POST {path}");
        }
    }
    assert!(!fixture.mihomo.status().await.running);
}

#[tokio::test]
async fn maintenance_http_authenticated_status_is_readable_and_diagnostics_are_redacted() {
    let fixture = Fixture::new();
    let (headers, _) = maintenance_login_headers(&fixture).await;
    for path in MAINTENANCE_GET_PATHS {
        let response = fixture
            .request("GET", &fixture.path(path), "", &headers, true)
            .await;
        assert!(
            response.starts_with("HTTP/1.1 200"),
            "authenticated GET {path}"
        );
        let value = maintenance_response_json(&response);
        assert_eq!(value["ok"], true);
        if *path == "/api/diagnostics" {
            assert!(value["report"].is_object());
            assert!(value["text"].is_string());
            assert!(value["report"]["processes"]["manager"].is_object());
            assert!(value["report"]["checks"].is_array());
            let body = response.split_once("\r\n\r\n").unwrap().1;
            let security = fixture.security.settings.read().unwrap();
            for sensitive in [
                security.private_key_pem.as_str(),
                security.certificate_pem.as_str(),
                security.entry_path.as_str(),
                "home.example.com",
                "Strong-fixture-pass123!",
            ] {
                assert!(
                    sensitive.is_empty() || !body.contains(sensitive),
                    "diagnostics leaked a sensitive source value"
                );
            }
            assert!(
                !body.contains(fixture.dir.to_string_lossy().as_ref()),
                "diagnostics leaked a local path"
            );
            for key in [
                "settings",
                "private_key_pem",
                "certificate_pem",
                "csrf",
                "binary_path",
                "data_dir",
                "quanx_config_url",
            ] {
                assert!(
                    !value["report"].as_object().unwrap().contains_key(key),
                    "unexpected diagnostic key {key}"
                );
            }
        } else if *path == "/api/rules/providers" {
            assert!(value["providers"].is_array());
        } else {
            assert!(value["supported"].is_boolean());
            assert!(value["can_rollback"].is_boolean());
        }
    }
}

#[tokio::test]
async fn maintenance_http_invalid_requests_do_not_start_core_or_change_settings() {
    let fixture = Fixture::new();
    let (headers, _) = maintenance_login_headers(&fixture).await;
    let original = fixture.mihomo.settings_view();
    let requests = [
        (
            "/api/rules/inspect",
            r#"{"domain":"https://example.com/path"}"#,
        ),
        ("/api/rules/inspect", r#"{"domain":"127.0.0.1"}"#),
        (
            "/api/rules/inspect",
            r#"{"domain":"example.com","resolve":true}"#,
        ),
        (
            "/api/rules/providers/refresh",
            r#"{"name":"missing-fixture-provider"}"#,
        ),
        (
            "/api/project/update/begin",
            r#"{"name":"../candidate","size":33554433,"sha256":"invalid"}"#,
        ),
        (
            "/api/project/update/chunk",
            r#"{"id":"../candidate","offset":0,"data_base64":"AA=="}"#,
        ),
        ("/api/project/update/validate", r#"{"id":"../candidate"}"#),
        ("/api/project/update/install", r#"{"id":"../candidate"}"#),
        ("/api/project/update/rollback", r#"{"unexpected":true}"#),
        ("/api/project/update/rollback", "not-json"),
        (
            "/api/project/update/download",
            r#"{"proxy":true,"url":"https://untrusted.invalid/program"}"#,
        ),
        ("/api/project/update/download", r#"{"proxy":"false"}"#),
        ("/api/project/update/download", "null"),
        ("/api/project/update/download", "[]"),
    ];
    for (path, body) in requests {
        let response = fixture
            .request("POST", &fixture.path(path), body, &headers, true)
            .await;
        assert!(response.starts_with("HTTP/1.1 400"), "invalid POST {path}");
        let value = maintenance_response_json(&response);
        assert_ne!(value["ok"], true, "invalid POST {path}");
        assert!(
            value["error"]
                .as_str()
                .is_some_and(|error| !error.is_empty()),
            "invalid POST {path} must report the rejection"
        );
    }
    assert!(
        fixture.mihomo.settings_view() == original,
        "rejected maintenance request changed saved configuration"
    );
    let status = fixture.mihomo.status().await;
    assert!(!status.running);
    assert!(!status.redirect_enabled);
}

#[tokio::test]
async fn maintenance_http_release_options_reject_unknown_or_duplicate_query_before_network() {
    let fixture = Fixture::new();
    let (headers, _) = maintenance_login_headers(&fixture).await;
    for query in [
        "proxy=true&proxy=false",
        "proxy=1",
        "url=https://untrusted.invalid",
    ] {
        let response = fixture
            .request(
                "GET",
                &fixture.path(&format!("/api/project/releases/latest?{query}")),
                "",
                &headers,
                true,
            )
            .await;
        assert!(response.starts_with("HTTP/1.1 400"));
        assert!(maintenance_response_json(&response)["error"].is_string());
    }
}
