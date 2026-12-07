// Included inside web::security_tests; these tests never access the network.
const COMPONENT_GET_PATHS: &[&str] = &["/api/components", "/api/components/directories"];
const COMPONENT_POST_PATHS: &[&str] = &[
    "/api/components/directory/check",
    "/api/components/install",
    "/api/components/config",
    "/api/components/tun",
];

#[tokio::test]
async fn components_http_require_login_and_session_bound_management_protection() {
    let fixture = Fixture::new();
    for path in COMPONENT_GET_PATHS {
        let response = fixture
            .request("GET", &fixture.path(path), "", "", true)
            .await;
        assert!(response.starts_with("HTTP/1.1 401"), "anonymous GET {path}");
    }
    for path in COMPONENT_POST_PATHS {
        let response = fixture
            .request("POST", &fixture.path(path), "{}", "", true)
            .await;
        assert!(
            response.starts_with("HTTP/1.1 401"),
            "anonymous POST {path}"
        );
    }
    let (valid, missing) = maintenance_login_headers(&fixture).await;
    let (_, second_session) = maintenance_login_headers(&fixture).await;
    let token = header_values(&valid, "x-management-token")[0];
    let foreign = format!("{second_session}X-Management-Token: {token}\r\n");
    let cross_origin = valid.replace("https://home.example.com:9443", "https://foreign.invalid");
    for path in COMPONENT_POST_PATHS {
        for headers in [&missing, &foreign, &cross_origin] {
            let response = fixture
                .request("POST", &fixture.path(path), "{}", headers, true)
                .await;
            assert!(response.starts_with("HTTP/1.1 403"), "CSRF POST {path}");
        }
    }
    assert!(!fixture.mihomo.status().await.running);
}

#[tokio::test]
async fn components_http_status_is_readable_before_installation_and_redacted() {
    let fixture = Fixture::new();
    fixture
        .mihomo
        .patch_settings(
            serde_json::json!({
                "download_proxy":"http://fixture-user:Fixture-Password-12345@127.0.0.1:10808"
            })
            .as_object()
            .unwrap()
            .clone(),
        )
        .await
        .unwrap();
    let (headers, _) = maintenance_login_headers(&fixture).await;
    let response = fixture
        .request("GET", &fixture.path("/api/components"), "", &headers, true)
        .await;
    assert!(response.starts_with("HTTP/1.1 200"));
    let value = maintenance_response_json(&response);
    assert_eq!(value["ok"], true);
    let components = value["components"].as_array().expect("component catalog");
    assert_eq!(components.len(), 3);
    for id in ["base", "quic", "tun"] {
        let component = components
            .iter()
            .find(|entry| entry["id"] == id)
            .expect("known component");
        assert_eq!(component["installed"], false, "{id}");
        assert_eq!(component["running"], false, "{id}");
        assert!(component["pid"].is_null(), "unexpected process for {id}");
    }
    for secret in [
        "Fixture-Password-12345",
        "fixture-user",
        "Strong-fixture-pass123!",
        "http://fixture-user:Fixture-Password-12345@127.0.0.1:10808",
    ] {
        assert!(
            !response.contains(secret),
            "component response exposed {secret}"
        );
    }
}

#[tokio::test]
async fn components_http_invalid_mutations_cannot_download_or_start_a_process() {
    let fixture = Fixture::new();
    let (headers, _) = maintenance_login_headers(&fixture).await;
    let settings = fixture.mihomo.settings_view();
    let cases = [
        (
            "/api/components/install",
            r#"{"id":"../base","directory":"/proc","proxy":false}"#,
        ),
        (
            "/api/components/install",
            r#"{"id":"unknown","directory":"/proc","proxy":false}"#,
        ),
        (
            "/api/components/install",
            r#"{"id":"base","directory":"relative/path","proxy":false}"#,
        ),
        (
            "/api/components/install",
            r#"{"id":"base","directory":"/proc","proxy":false}"#,
        ),
        (
            "/api/components/install",
            r#"{"id":"base","directory":"/sys","proxy":false}"#,
        ),
        (
            "/api/components/install",
            r#"{"id":"base","directory":"/proc","proxy":false,"url":"http://127.0.0.1:9/fixture"}"#,
        ),
        ("/api/components/config", r#"{"id":"base","enabled":true}"#),
        ("/api/components/config", r#"{"id":"quic","enabled":true}"#),
        ("/api/components/config", r#"{"id":"tun","enabled":true}"#),
        (
            "/api/components/config",
            r#"{"id":"unknown","enabled":false}"#,
        ),
        (
            "/api/components/config",
            r#"{"id":"quic","enabled":"true"}"#,
        ),
        (
            "/api/components/tun",
            r#"{"interface_name":"tun0","stack":"unknown","auto_route":false,"strict_route":false}"#,
        ),
        (
            "/api/components/tun",
            r#"{"interface_name":"tun0;id","stack":"system","auto_route":false,"strict_route":false}"#,
        ),
    ];
    for (path, body) in cases {
        let response = fixture
            .request("POST", &fixture.path(path), body, &headers, true)
            .await;
        assert!(
            response.starts_with("HTTP/1.1 400") || response.starts_with("HTTP/1.1 409"),
            "invalid component mutation {path}: {response}"
        );
        let value = maintenance_response_json(&response);
        assert_eq!(value["ok"], false, "invalid mutation {path}");
        assert!(value["error"].is_string());
        assert!(!fixture.mihomo.status().await.running);
        assert_eq!(
            fixture.mihomo.settings_view(),
            settings,
            "settings changed for {path}"
        );
    }
}

#[tokio::test]
async fn components_http_persistent_directory_checks_reject_ephemeral_and_relative_paths() {
    let fixture = Fixture::new();
    let (headers, _) = maintenance_login_headers(&fixture).await;
    for path in ["relative/path", "/proc", "/sys", "/dev"] {
        let body = serde_json::json!({"path":path}).to_string();
        let response = fixture
            .request(
                "POST",
                &fixture.path("/api/components/directory/check"),
                &body,
                &headers,
                true,
            )
            .await;
        let value = maintenance_response_json(&response);
        assert!(
            value["ok"] != true || value["writable"] != true || value["persistent"] != true,
            "unsafe component directory accepted: {path}"
        );
    }
    assert!(!fixture.mihomo.status().await.running);
}
