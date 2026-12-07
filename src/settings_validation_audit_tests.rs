// Included inside mihomo::tests to cover the shared HTTP settings boundary.
#[test]
fn audited_http_url_validation_requires_a_parseable_host_and_port() {
    for url in [
        "",
        "http://",
        "https://",
        "http://#bad",
        "http://?token=example",
        "http:example.invalid",
        "https:/example.invalid",
        "http:///example.invalid",
        "https:////example.invalid",
        "http://\\example.invalid",
        "http://user@",
        "http://:80/path",
        "https://[::1",
        "https://example.invalid:99999/path",
        "https://example.invalid:not-a-port/path",
        "ftp://example.invalid/file",
        "file:///etc/passwd",
        "https://example.invalid/a b",
        "https://example.invalid/line\nfeed",
        "https://example.invalid/\u{0085}hidden",
    ] {
        assert!(
            validate_http_url(url).is_err(),
            "accepted invalid URL {url:?}"
        );
    }
}

#[test]
fn audited_http_url_validation_preserves_tokens_credentials_ipv6_and_unicode() {
    for url in [
        "https://example.invalid/subscription?token=public-fixture%2Btoken",
        "http://user:Fixture-Password-12345@example.invalid:8080/path",
        "http://127.0.0.1:10808",
        "http://[::1]:10808",
        "https://example.invalid/订阅",
        "https://例子.测试/path",
        "https://example.invalid/path#label",
    ] {
        assert!(validate_http_url(url).is_ok(), "rejected valid URL {url:?}");
    }
}

#[test]
fn audited_settings_reject_invalid_provider_rule_and_download_addresses() {
    let mut settings = MihomoSettings {
        data_dir: "fixture-data".into(),
        ..Default::default()
    };
    settings.proxy_providers.push(ProxyProvider {
        name: "fixture".into(),
        url: "http://#bad".into(),
        update_interval_minutes: 60,
    });
    assert!(validate_settings(&settings).is_err());
    settings.proxy_providers.clear();
    settings.rule_providers.push(RuleProvider {
        enabled: true,
        name: "fixture".into(),
        url: "http://user@".into(),
        behavior: "domain".into(),
        format: "yaml".into(),
        policy: "PROXY".into(),
        update_interval_hours: 24,
    });
    assert!(validate_settings(&settings).is_err());
    settings.rule_providers.clear();
    settings.download_proxy = "http://:10808".into();
    assert!(validate_settings(&settings).is_err());
    settings.download_proxy = "http://127.0.0.1:10808".into();
    assert!(validate_settings(&settings).is_ok());
}

#[test]
fn audited_restart_time_requires_two_ascii_digits_per_field() {
    for value in [
        "+1:00", "01:+0", "1:00", "01:0", "24:00", "23:60", " 1:00", "01: 0",
    ] {
        assert_eq!(parse_hhmm(value), None, "accepted invalid time {value:?}");
    }
    for (value, expected) in [("00:00", 0), ("01:00", 60), ("04:00", 240), ("23:59", 1439)] {
        assert_eq!(parse_hhmm(value), Some(expected));
    }
}
