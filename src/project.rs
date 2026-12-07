//! Public project metadata and bounded, read-only GitHub release checks.
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

pub const REPOSITORY_URL: &str = "https://github.com/Havesten/meridian";
const LATEST_RELEASE_API: &str = "https://api.github.com/repos/Havesten/meridian/releases/latest";
const MAX_RELEASE_BYTES: usize = 256 * 1024;
const CACHE_TTL: Duration = Duration::from_secs(300);
const ERROR_TTL: Duration = Duration::from_secs(30);

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
        .strip_suffix(".0")
        .unwrap_or(env!("CARGO_PKG_VERSION"))
}

#[derive(Clone, Debug, Serialize)]
pub struct ReleaseStatus {
    pub ok: bool,
    pub current_version: &'static str,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub no_release: bool,
    pub release_url: Option<String>,
    pub published_at: Option<String>,
    pub checked_at: u64,
}

#[derive(Deserialize)]
struct GithubRelease {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    published_at: Option<String>,
}

type CheckResult = Result<ReleaseStatus, &'static str>;
struct CachedCheck {
    created: Instant,
    result: CheckResult,
}

pub struct ReleaseChecker {
    client: reqwest::Client,
    cache: Mutex<Option<CachedCheck>>,
}

impl ReleaseChecker {
    fn new() -> Result<Self, &'static str> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(4))
            .timeout(Duration::from_secs(10))
            .user_agent(concat!("Meridian/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| "无法初始化版本检查")?;
        Ok(Self {
            client,
            cache: Mutex::new(None),
        })
    }

    pub async fn latest(&self) -> CheckResult {
        self.check(LATEST_RELEASE_API).await
    }

    async fn check(&self, endpoint: &str) -> CheckResult {
        // The public route never accepts a caller-supplied URL or token. One
        // in-flight request also serves concurrent clicks; failures are brief.
        let mut cache = self.cache.lock().await;
        if let Some(cached) = cache.as_ref() {
            let ttl = if cached.result.is_ok() {
                CACHE_TTL
            } else {
                ERROR_TTL
            };
            if cached.created.elapsed() < ttl {
                return cached.result.clone();
            }
        }
        let result = fetch_release(&self.client, endpoint).await;
        *cache = Some(CachedCheck {
            created: Instant::now(),
            result: result.clone(),
        });
        result
    }
}

pub fn release_checker() -> Result<&'static ReleaseChecker, &'static str> {
    static CHECKER: OnceLock<Result<ReleaseChecker, &'static str>> = OnceLock::new();
    CHECKER
        .get_or_init(ReleaseChecker::new)
        .as_ref()
        .map_err(|error| *error)
}

async fn fetch_release(client: &reqwest::Client, endpoint: &str) -> CheckResult {
    let mut response = client
        .get(endpoint)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await
        .map_err(|_| "无法连接 GitHub，请稍后重试")?;
    let checked_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut status = ReleaseStatus {
        ok: true,
        current_version: version(),
        latest_version: None,
        update_available: false,
        no_release: false,
        release_url: None,
        published_at: None,
        checked_at,
    };
    match response.status().as_u16() {
        404 => {
            status.no_release = true;
            return Ok(status);
        }
        403 | 429 => return Err("GitHub 请求受限，请稍后重试"),
        200 => {}
        _ => return Err("GitHub 暂时无法提供版本信息"),
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| "版本信息读取失败")? {
        if bytes.len().saturating_add(chunk.len()) > MAX_RELEASE_BYTES {
            return Err("版本信息超过大小限制");
        }
        bytes.extend_from_slice(&chunk);
    }
    let release: GithubRelease =
        serde_json::from_slice(&bytes).map_err(|_| "GitHub 版本信息无效")?;
    if release.draft || release.prerelease {
        return Err("GitHub 尚无有效的正式版本");
    }
    let latest = numeric_version(&release.tag_name).ok_or("GitHub 版本号格式无效")?;
    let current = numeric_version(env!("CARGO_PKG_VERSION")).ok_or("当前版本号无效")?;
    // Construct the destination from the fixed repository, not untrusted HTML
    // or an upstream URL field. Tags are strictly numeric stable versions.
    let mut url = reqwest::Url::parse(REPOSITORY_URL).unwrap();
    url.path_segments_mut()
        .unwrap()
        .extend(["releases", "tag", &release.tag_name]);
    status.latest_version = Some(release.tag_name.trim_start_matches(['v', 'V']).to_owned());
    status.update_available = latest > current;
    status.release_url = Some(url.into());
    status.published_at = release
        .published_at
        .filter(|date| date.len() <= 32 && date.is_ascii());
    Ok(status)
}

fn numeric_version(tag: &str) -> Option<[u64; 3]> {
    if tag.is_empty() || tag.len() > 64 {
        return None;
    }
    let tag = tag.strip_prefix(['v', 'V']).unwrap_or(tag);
    let components = tag.split('.').collect::<Vec<_>>();
    if !(2..=3).contains(&components.len()) {
        return None;
    }
    let mut parsed = [0; 3];
    for (index, part) in components.iter().enumerate() {
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        parsed[index] = part.parse().ok()?;
    }
    Some(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    async fn fixture(status: u16, body: String) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/latest", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 4096];
            let n = stream.read(&mut request).await.unwrap();
            let request = String::from_utf8_lossy(&request[..n]).to_lowercase();
            assert!(request.contains("accept: application/vnd.github+json"));
            assert!(!request.contains("authorization:"));
            let header = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            let _ = stream.write_all(header.as_bytes()).await;
            let _ = stream.write_all(body.as_bytes()).await;
        });
        (endpoint, task)
    }
    fn client() -> reqwest::Client {
        reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap()
    }
    #[test]
    fn stable_versions_compare_numerically() {
        assert_eq!(version(), "1.0");
        assert_eq!(numeric_version("v1.0.0"), numeric_version("1.0"));
        assert!(numeric_version("v1.10.0") > numeric_version("1.9"));
        for tag in [
            "1",
            "v",
            "1.0-beta",
            "1.0.1.2", // public-check: version-test
            "../1.1",
            "1.-1",
            "1.18446744073709551616",
        ] {
            assert!(numeric_version(tag).is_none());
        }
    }
    #[tokio::test]
    async fn valid_release_is_cached_and_link_stays_in_repository() {
        let (url, task) = fixture(200, r#"{"tag_name":"v1.10.0","draft":false,"prerelease":false,"html_url":"https://untrusted.invalid","published_at":"2026-12-07T00:00:00Z"}"#.into()).await;
        let checker = ReleaseChecker {
            client: client(),
            cache: Mutex::new(None),
        };
        let (first, second) = tokio::join!(checker.check(&url), checker.check(&url));
        let first = first.unwrap();
        assert!(first.update_available);
        assert_eq!(first.latest_version.as_deref(), Some("1.10.0"));
        assert_eq!(
            first.release_url.as_deref(),
            Some("https://github.com/Havesten/meridian/releases/tag/v1.10.0")
        );
        assert_eq!(first.checked_at, second.unwrap().checked_at);
        task.await.unwrap();
    }
    #[tokio::test]
    async fn no_release_is_distinct_from_rate_limit_and_invalid_response() {
        for (code, body, no_release) in [
            (404, "{}", true),
            (429, "{}", false),
            (200, "not json", false),
            (
                200,
                r#"{"tag_name":"v2.0","draft":false,"prerelease":true}"#,
                false,
            ),
        ] {
            let (url, task) = fixture(code, body.into()).await;
            let result = fetch_release(&client(), &url).await;
            if no_release {
                let status = result.unwrap();
                assert!(status.no_release);
                assert!(!status.update_available);
                assert!(status.latest_version.is_none());
            } else {
                assert!(result.is_err());
            }
            task.await.unwrap();
        }
    }
    #[tokio::test]
    async fn oversized_response_is_rejected() {
        let (url, task) = fixture(200, "x".repeat(MAX_RELEASE_BYTES + 1)).await;
        assert_eq!(
            fetch_release(&client(), &url).await.unwrap_err(),
            "版本信息超过大小限制"
        );
        task.await.unwrap();
    }
}
