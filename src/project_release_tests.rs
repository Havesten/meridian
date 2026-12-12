use super::*;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap()
}
async fn fixture(code: u16, body: Vec<u8>) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/latest", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 8192];
        let n = stream.read(&mut request).await.unwrap();
        let request = String::from_utf8_lossy(&request[..n]).to_ascii_lowercase();
        assert!(request.contains("accept: application/vnd.github+json"));
        assert!(!request.contains("authorization:"));
        let header = format!(
            "HTTP/1.1 {code} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(header.as_bytes()).await;
        let _ = stream.write_all(&body).await;
    });
    (url, task)
}
async fn metadata(assets: serde_json::Value, architecture: &str) -> CheckedRelease {
    let body = serde_json::to_vec(&json!({"tag_name":"v2.3.0","draft":false,"prerelease":false,"published_at":"2026-12-07T00:00:00Z","html_url":"https://untrusted.invalid","assets":assets})).unwrap();
    let (url, task) = fixture(200, body.clone()).await;
    let mut checked = fetch_release(&client(), &url, "proxy").await.unwrap();
    task.await.unwrap();
    checked = release_metadata(
        serde_json::from_slice(&body).unwrap(),
        checked.status,
        architecture,
    )
    .unwrap();
    checked
}
fn asset(name: &str, digest: Option<&str>) -> serde_json::Value {
    json!({"name":name,"size":131072,"browser_download_url":official_asset_url("v2.3.0",name),"digest":digest})
}

#[test]
fn stable_versions_and_release_display_compare_numerically() {
    assert_eq!(version(), "1.5.1");
    assert_eq!(numeric_version("v1.5.1"), numeric_version(version()));
    assert!(numeric_version(version()) > numeric_version("1.2.0"));
    assert!(numeric_version(version()) > numeric_version("1.1"));
    assert_eq!(numeric_version("v1.1.0"), numeric_version("1.1"));
    assert!(numeric_version("v1.10.0") > numeric_version("1.9"));
    for tag in [
        "1",
        "v",
        "1.0-beta",
        "192.0.2.1",
        "../1.1",
        "1.-1",
        "1.18446744073709551616",
    ] {
        assert!(numeric_version(tag).is_none());
    }
}
#[tokio::test]
async fn official_architecture_asset_digest_and_fixed_link_are_selected() {
    let digest = format!("sha256:{}", "a".repeat(64));
    let checked = metadata(
        json!([
            asset("meridian-linux-amd64", Some(&digest)),
            asset("meridian-linux-arm64", Some(&digest))
        ]),
        "aarch64",
    )
    .await;
    assert!(checked.status.download_available);
    assert!(checked.status.update_available);
    assert_eq!(checked.status.transport, "proxy");
    assert_eq!(
        checked.status.asset_name.as_deref(),
        Some("meridian-linux-arm64")
    );
    assert_eq!(
        checked.status.release_url.as_deref(),
        Some("https://github.com/Havesten/meridian/releases/tag/v2.3.0")
    );
    assert_eq!(checked.asset.unwrap().digest, Some("a".repeat(64)));
}
#[tokio::test]
async fn unsupported_or_unverifiable_or_untrusted_assets_cannot_be_downloaded() {
    let digest = format!("sha256:{}", "b".repeat(64));
    let mut untrusted = asset("meridian-linux-arm64", Some(&digest));
    untrusted["browser_download_url"] = json!("https://untrusted.invalid/program");
    let mut too_large = asset("meridian-linux-arm64", Some(&digest));
    too_large["size"] = json!(crate::project_update::MAX_BYTES + 1);
    for assets in [
        json!([]),
        json!([asset("meridian-linux-amd64", Some(&digest))]),
        json!([asset("meridian-linux-arm64", None)]),
        json!([untrusted]),
        json!([too_large]),
        json!([
            asset("meridian-linux-arm64", Some(&digest)),
            asset("meridian-linux-arm64", Some(&digest))
        ]),
    ] {
        let checked = metadata(assets, "aarch64").await;
        assert!(!checked.status.download_available);
        assert!(checked.asset.is_none());
    }
    assert!(
        !metadata(
            json!([asset("meridian-linux-arm64", Some(&digest))]),
            "mips"
        )
        .await
        .status
        .download_available
    );
}
#[tokio::test]
async fn same_release_checksum_manifest_enables_missing_digest() {
    let mut manifest = asset("SHA256SUMS", None);
    manifest["size"] = json!(256);
    let checked = metadata(
        json!([asset("meridian-linux-arm64", None), manifest]),
        "aarch64",
    )
    .await;
    assert!(checked.status.download_available);
    assert_eq!(
        checked.asset.unwrap().checksums.as_deref(),
        Some("https://github.com/Havesten/meridian/releases/download/v2.3.0/SHA256SUMS")
    );
}
#[test]
fn checksums_require_one_exact_filename_and_valid_sha256() {
    let name = "meridian-linux-arm64";
    let hash = "a".repeat(64);
    for separator in ["  ", " *"] {
        assert_eq!(
            checksum_for(format!("{hash}{separator}{name}\n").as_bytes(), name),
            Some(hash.clone())
        );
    }
    for text in [
        format!("{hash}  ../{name}\n"),
        format!("{hash}  ./{name}\n"),
        format!("bad  {name}\n"),
        format!("{hash}  {name} extra\n"),
        format!("{hash}  {name}\n{hash}  {name}\n"),
    ] {
        assert!(checksum_for(text.as_bytes(), name).is_none());
    }
}
#[test]
fn proxy_choice_is_explicit_and_identity_changes_with_effective_credentials() {
    let mut settings = crate::mihomo::MihomoSettings::default();
    settings.mixed_port = 12345;
    settings.proxy_username = "fixture-user".into();
    settings.proxy_password = "fixture-secret".into();
    let profile = DownloadProfile::from_settings(&settings, true).unwrap();
    assert_eq!(profile.proxy.as_deref(), Some("http://127.0.0.1:12345"));
    assert_eq!(profile.credentials.as_ref().unwrap().0, "fixture-user");
    assert!(!profile.identity.contains("fixture"));
    assert_eq!(profile.identity.len(), 64);
    settings.proxy_password.push('2');
    let changed = DownloadProfile::from_settings(&settings, true).unwrap();
    assert_ne!(profile.identity, changed.identity);
    let direct = DownloadProfile::from_settings(&settings, false).unwrap();
    assert!(direct.proxy.is_none());
    assert!(direct.credentials.is_none());
    assert_ne!(direct.identity, profile.identity);
    settings.download_proxy = "not a proxy".into();
    assert!(DownloadProfile::from_settings(&settings, true).is_err());
    assert!(DownloadProfile::from_settings(&settings, false).is_ok());
    settings.download_proxy = "http://fixture-user:fixture-pass@127.0.0.1:23456".into();
    let explicit = DownloadProfile::from_settings(&settings, true).unwrap();
    assert!(explicit.credentials.is_none());
    assert_ne!(explicit.identity, profile.identity);
}
#[tokio::test]
async fn authenticated_proxy_connects_only_to_configured_proxy_and_cached_errors_deduplicate() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut requests = Vec::new();
        while let Ok(Ok((mut stream, _))) =
            tokio::time::timeout(Duration::from_millis(250), listener.accept()).await
        {
            let mut bytes = [0; 8192];
            let n = stream.read(&mut bytes).await.unwrap();
            requests.push(String::from_utf8_lossy(&bytes[..n]).to_ascii_lowercase());
            stream
                .write_all(b"HTTP/1.1 502 Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        }
        requests
    });
    let mut settings = crate::mihomo::MihomoSettings::default();
    settings.mixed_port = port;
    settings.proxy_username = "fixture-user".into();
    settings.proxy_password = "fixture-password".into();
    let profile = DownloadProfile::from_settings(&settings, true).unwrap();
    let checker = ReleaseChecker::new();
    let (first, second) = tokio::join!(checker.latest(&profile), checker.latest(&profile));
    assert!(first.is_err() && second.is_err());
    for error in [first.err().unwrap(), second.err().unwrap()] {
        assert!(!error.contains("fixture"));
        assert!(!error.contains(&port.to_string()));
    }
    let requests = server.await.unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with("connect api.github.com:443"));
    use base64::Engine;
    let credentials = base64::engine::general_purpose::STANDARD
        .encode("fixture-user:fixture-password")
        .to_ascii_lowercase();
    assert!(requests[0].contains(&format!("proxy-authorization: basic {credentials}")));
}
#[tokio::test]
async fn cached_checks_are_isolated_by_effective_proxy_identity() {
    let mut settings = crate::mihomo::MihomoSettings::default();
    let direct = DownloadProfile::from_settings(&settings, false).unwrap();
    settings.proxy_password = "fixture-secret".into();
    let proxy = DownloadProfile::from_settings(&settings, true).unwrap();
    let checker = ReleaseChecker::new();
    for profile in [&direct, &proxy] {
        checker
            .profiles
            .lock()
            .await
            .push_back(Arc::new(ProfileCache {
                identity: profile.identity.clone(),
                entry: Mutex::new(Some(CachedCheck {
                    created: Instant::now(),
                    result: Err(if profile.transport == "direct" {
                        "fixture-direct"
                    } else {
                        "fixture-proxy"
                    }),
                })),
            }));
    }
    assert_eq!(checker.latest(&direct).await.err(), Some("fixture-direct"));
    assert_eq!(checker.latest(&proxy).await.err(), Some("fixture-proxy"));
}
#[test]
fn only_explicit_proxy_query_and_https_github_release_hosts_are_allowed() {
    assert!(proxy_query("/latest").unwrap());
    assert!(!proxy_query("/latest?proxy=false").unwrap());
    for query in [
        "proxy=1",
        "proxy=false&proxy=true",
        "url=https://untrusted.invalid",
        "proxy=true&url=x",
    ] {
        assert!(proxy_query(&format!("/latest?{query}")).is_err());
    }
    for url in ["https://github.com/Havesten/meridian/releases/download/v1.1/meridian-linux-arm64","https://release-assets.githubusercontent.com/github-production-release-asset/test?sig=test","https://objects.githubusercontent.com/test"] { assert!(allowed_download_url(&reqwest::Url::parse(url).unwrap())); }
    for url in [
        "http://github.com/test",
        "https://github.com.evil.invalid/test",
        "https://release-assets.githubusercontent.com.evil.invalid/test",
        "https://user:pass@github.com/test",
        "https://github.com:8443/test",
        "https://127.0.0.1/test",
        "file:///tmp/program",
    ] {
        assert!(!allowed_download_url(&reqwest::Url::parse(url).unwrap()));
    }
}
#[tokio::test]
async fn no_release_rate_limit_invalid_metadata_and_size_limit_remain_distinct() {
    for (code, body, no_release) in [
        (404, b"{}".to_vec(), true),
        (429, b"{}".to_vec(), false),
        (200, b"not json".to_vec(), false),
        (200, vec![b'x'; MAX_RELEASE_BYTES + 1], false),
    ] {
        let (url, task) = fixture(code, body).await;
        let result = fetch_release(&client(), &url, "direct").await;
        if no_release {
            let checked = result.unwrap();
            assert!(checked.status.no_release);
            assert!(!checked.status.download_available);
        } else {
            assert!(result.is_err());
        }
        task.await.unwrap();
    }
}
