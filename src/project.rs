//! Fixed official release metadata and explicitly selected download transport.
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

pub const REPOSITORY_URL: &str = "https://github.com/Havesten/meridian";
const LATEST_RELEASE_API: &str = "https://api.github.com/repos/Havesten/meridian/releases/latest";
const MAX_RELEASE_BYTES: usize = 256 * 1024;
const MAX_CHECKSUM_BYTES: usize = 256 * 1024;
const CACHE_TTL: Duration = Duration::from_secs(300);
const ERROR_TTL: Duration = Duration::from_secs(30);
const MAX_PROFILES: usize = 8;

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
    pub download_available: bool,
    pub asset_name: Option<String>,
    pub download_size: Option<u64>,
    pub transport: &'static str,
}

// Never serialize or log a profile: it may contain proxy authentication.
#[derive(Clone)]
pub struct DownloadProfile {
    proxy: Option<String>,
    credentials: Option<(String, String)>,
    identity: String,
    pub transport: &'static str,
}
impl DownloadProfile {
    pub(crate) fn component_client(&self) -> Result<reqwest::Client, &'static str> {
        // The OSS origin is fixed by the component catalog; no ambient proxy or redirect.
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .https_only(true)
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(180))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("Meridian/", env!("CARGO_PKG_VERSION")));
        if let Some(endpoint) = &self.proxy {
            let mut proxy = reqwest::Proxy::all(endpoint).map_err(|_| "下载代理配置无效")?;
            if let Some((username, password)) = &self.credentials {
                proxy = proxy.basic_auth(username, password);
            }
            builder = builder.proxy(proxy);
        }
        builder.build().map_err(|_| "无法创建组件下载连接")
    }
    pub fn from_settings(
        settings: &crate::mihomo::MihomoSettings,
        proxy: bool,
    ) -> Result<Self, &'static str> {
        let (endpoint, credentials) = if !proxy {
            (None, None)
        } else if !settings.download_proxy.trim().is_empty() {
            let parsed = reqwest::Url::parse(settings.download_proxy.trim())
                .map_err(|_| "下载代理配置无效")?;
            if !matches!(parsed.scheme(), "http" | "https")
                || parsed.host_str().is_none()
                || parsed.fragment().is_some()
            {
                return Err("下载代理配置无效");
            }
            (Some(parsed.to_string()), None)
        } else {
            if settings.mixed_port == 0 {
                return Err("本机代理端口无效");
            }
            let credentials =
                if settings.proxy_username.is_empty() && settings.proxy_password.is_empty() {
                    None
                } else {
                    Some((
                        settings.proxy_username.clone(),
                        settings.proxy_password.clone(),
                    ))
                };
            (
                Some(format!("http://127.0.0.1:{}", settings.mixed_port)),
                credentials,
            )
        };
        let identity =
            serde_json::to_vec(&(&endpoint, &credentials)).map_err(|_| "下载代理配置无效")?;
        let identity = crate::web_security::hex(
            ring::digest::digest(&ring::digest::SHA256, &identity).as_ref(),
        );
        Ok(Self {
            proxy: endpoint,
            credentials,
            identity,
            transport: if proxy { "proxy" } else { "direct" },
        })
    }
    pub(crate) fn client(&self, download: bool) -> Result<reqwest::Client, &'static str> {
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .https_only(true)
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(if download { 120 } else { 15 }))
            .user_agent(concat!("Meridian/", env!("CARGO_PKG_VERSION")));
        if let Some(endpoint) = &self.proxy {
            let mut proxy = reqwest::Proxy::all(endpoint).map_err(|_| "下载代理配置无效")?;
            if let Some((username, password)) = &self.credentials {
                proxy = proxy.basic_auth(username, password);
            }
            builder = builder.proxy(proxy);
        }
        builder = builder.redirect(if download {
            reqwest::redirect::Policy::custom(|attempt| {
                if attempt.previous().len() >= 5 || !allowed_download_url(attempt.url()) {
                    attempt.error("release redirect rejected")
                } else {
                    attempt.follow()
                }
            })
        } else {
            reqwest::redirect::Policy::none()
        });
        builder.build().map_err(|_| "无法初始化官方版本连接")
    }
}

pub fn proxy_query(raw_path: &str) -> Result<bool, &'static str> {
    match raw_path.split_once('?').map(|(_, query)| query) {
        None | Some("") | Some("proxy=true") => Ok(true),
        Some("proxy=false") => Ok(false),
        _ => Err("版本检查参数无效"),
    }
}

#[derive(Clone, Deserialize)]
struct GithubAsset {
    name: String,
    size: u64,
    browser_download_url: String,
    #[serde(default)]
    digest: Option<String>,
}
#[derive(Deserialize)]
struct GithubRelease {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    published_at: Option<String>,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}
#[derive(Clone)]
pub(crate) struct ReleaseAsset {
    pub name: String,
    pub size: u64,
    pub url: String,
    pub version: String,
    digest: Option<String>,
    checksums: Option<String>,
}
#[derive(Clone)]
struct CheckedRelease {
    status: ReleaseStatus,
    asset: Option<ReleaseAsset>,
}
type CheckResult = Result<CheckedRelease, &'static str>;
struct CachedCheck {
    created: Instant,
    result: CheckResult,
}
struct ProfileCache {
    identity: String,
    entry: Mutex<Option<CachedCheck>>,
}
pub struct ReleaseChecker {
    profiles: Mutex<VecDeque<Arc<ProfileCache>>>,
}
impl ReleaseChecker {
    fn new() -> Self {
        Self {
            profiles: Mutex::new(VecDeque::new()),
        }
    }
    async fn checked(&self, profile: &DownloadProfile) -> CheckResult {
        let entry = {
            let mut profiles = self.profiles.lock().await;
            if let Some(entry) = profiles
                .iter()
                .find(|entry| entry.identity == profile.identity)
            {
                Arc::clone(entry)
            } else {
                if profiles.len() >= MAX_PROFILES {
                    profiles.pop_front();
                }
                let entry = Arc::new(ProfileCache {
                    identity: profile.identity.clone(),
                    entry: Mutex::new(None),
                });
                profiles.push_back(Arc::clone(&entry));
                entry
            }
        };
        let mut cache = entry.entry.lock().await;
        if let Some(cached) = cache.as_ref() {
            if cached.created.elapsed()
                < if cached.result.is_ok() {
                    CACHE_TTL
                } else {
                    ERROR_TTL
                }
            {
                return cached.result.clone();
            }
        }
        let result = match profile.client(false) {
            Ok(client) => fetch_release(&client, LATEST_RELEASE_API, profile.transport).await,
            Err(error) => Err(error),
        };
        *cache = Some(CachedCheck {
            created: Instant::now(),
            result: result.clone(),
        });
        result
    }
    pub async fn latest(&self, profile: &DownloadProfile) -> Result<ReleaseStatus, &'static str> {
        self.checked(profile).await.map(|release| release.status)
    }
    pub(crate) async fn candidate(
        &self,
        profile: &DownloadProfile,
    ) -> Result<ReleaseAsset, &'static str> {
        self.checked(profile)
            .await?
            .asset
            .ok_or("最新版本暂无适用于本机的可验证文件")
    }
}
pub fn release_checker() -> &'static ReleaseChecker {
    static CHECKER: OnceLock<ReleaseChecker> = OnceLock::new();
    CHECKER.get_or_init(ReleaseChecker::new)
}
pub(crate) fn asset_name(architecture: &str) -> Option<&'static str> {
    match architecture {
        "aarch64" => Some("meridian-linux-arm64"),
        "x86_64" => Some("meridian-linux-amd64"),
        _ => None,
    }
}
fn official_asset_url(tag: &str, name: &str) -> String {
    format!("{REPOSITORY_URL}/releases/download/{tag}/{name}")
}
fn valid_asset(asset: &GithubAsset, tag: &str, name: &str, maximum: u64) -> bool {
    asset.name == name
        && asset.size > 0
        && asset.size <= maximum
        && asset.browser_download_url == official_asset_url(tag, name)
}
pub(crate) fn allowed_download_url(url: &reqwest::Url) -> bool {
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.port_or_known_default() == Some(443)
        && url.fragment().is_none()
        && matches!(
            url.host_str(),
            Some(
                "github.com"
                    | "release-assets.githubusercontent.com"
                    | "objects.githubusercontent.com"
                    | "github-releases.githubusercontent.com"
            )
        )
        && (url.host_str() != Some("github.com")
            || url
                .path()
                .starts_with("/Havesten/meridian/releases/download/"))
}
fn digest_sha256(digest: &str) -> Option<String> {
    let digest = digest.strip_prefix("sha256:")?;
    (digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| digest.to_ascii_lowercase())
}
async fn bounded_body(
    mut response: reqwest::Response,
    limit: usize,
    error: &'static str,
) -> Result<Vec<u8>, &'static str> {
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(error);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| "官方版本数据读取失败")? {
        if bytes.len().saturating_add(chunk.len()) > limit {
            return Err(error);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
async fn fetch_release(
    client: &reqwest::Client,
    endpoint: &str,
    transport: &'static str,
) -> CheckResult {
    let response = client
        .get(endpoint)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await
        .map_err(|_| "GitHub 连接失败，请检查连接设置")?;
    let checked_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let status = ReleaseStatus {
        ok: true,
        current_version: version(),
        latest_version: None,
        update_available: false,
        no_release: false,
        release_url: None,
        published_at: None,
        checked_at,
        download_available: false,
        asset_name: None,
        download_size: None,
        transport,
    };
    match response.status().as_u16() {
        404 => {
            return Ok(CheckedRelease {
                status: ReleaseStatus {
                    no_release: true,
                    ..status
                },
                asset: None,
            })
        }
        403 | 429 => return Err("GitHub 请求受限，请稍后重试"),
        200 => {}
        _ => return Err("版本信息暂不可用"),
    }
    let bytes = bounded_body(response, MAX_RELEASE_BYTES, "版本信息超过大小限制").await?;
    let release: GithubRelease =
        serde_json::from_slice(&bytes).map_err(|_| "GitHub 版本信息无效")?;
    release_metadata(release, status, std::env::consts::ARCH)
}
fn release_metadata(
    release: GithubRelease,
    mut status: ReleaseStatus,
    architecture: &str,
) -> CheckResult {
    status.download_available = false;
    status.asset_name = None;
    status.download_size = None;
    if release.draft || release.prerelease {
        return Err("GitHub 尚无有效的正式版本");
    }
    let latest = numeric_version(&release.tag_name).ok_or("GitHub 版本号格式无效")?;
    let current = numeric_version(env!("CARGO_PKG_VERSION")).ok_or("当前版本号无效")?;
    let version = release.tag_name.trim_start_matches(['v', 'V']).to_owned();
    status.latest_version = Some(version.clone());
    status.update_available = latest > current;
    status.release_url = Some(format!(
        "{REPOSITORY_URL}/releases/tag/{}",
        release.tag_name
    ));
    status.published_at = release
        .published_at
        .filter(|date| date.len() <= 32 && date.is_ascii());
    let asset = asset_name(architecture).and_then(|name| {
        let mut matching = release.assets.iter().filter(|asset| {
            valid_asset(
                asset,
                &release.tag_name,
                name,
                crate::project_update::MAX_BYTES,
            ) && asset.size >= 65536
        });
        let asset = matching.next()?;
        if matching.next().is_some() {
            return None;
        }
        let digest = asset.digest.as_deref().and_then(digest_sha256);
        let checksums = release
            .assets
            .iter()
            .find(|asset| {
                valid_asset(
                    asset,
                    &release.tag_name,
                    "SHA256SUMS",
                    MAX_CHECKSUM_BYTES as u64,
                )
            })
            .map(|asset| asset.browser_download_url.clone());
        if digest.is_none() && checksums.is_none() {
            return None;
        }
        Some(ReleaseAsset {
            name: name.into(),
            size: asset.size,
            url: asset.browser_download_url.clone(),
            version,
            digest,
            checksums,
        })
    });
    if let Some(asset) = &asset {
        status.download_available = true;
        status.asset_name = Some(asset.name.clone());
        status.download_size = Some(asset.size);
    }
    Ok(CheckedRelease { status, asset })
}
pub(crate) async fn verified_asset_sha(
    client: &reqwest::Client,
    asset: &ReleaseAsset,
) -> Result<String, &'static str> {
    if let Some(digest) = &asset.digest {
        return Ok(digest.clone());
    }
    let url = asset
        .checksums
        .as_deref()
        .ok_or("官方版本未提供 SHA-256 校验值")?;
    let response = client
        .get(url)
        .timeout(Duration::from_secs(20))
        .send()
        .await
        .map_err(|_| "无法下载官方校验文件")?;
    if response.status() != reqwest::StatusCode::OK {
        return Err("官方校验文件不可用");
    }
    let bytes = bounded_body(response, MAX_CHECKSUM_BYTES, "官方校验文件超过大小限制").await?;
    checksum_for(&bytes, &asset.name).ok_or("官方程序校验值缺失、重复或无效")
}
fn checksum_for(bytes: &[u8], name: &str) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut found = None;
    for line in text.lines() {
        let mut fields = line.split_ascii_whitespace();
        let Some(hash) = fields.next() else { continue };
        let Some(file) = fields.next() else { continue };
        if file.strip_prefix('*').unwrap_or(file) != name {
            continue;
        }
        if fields.next().is_some() || found.is_some() {
            return None;
        }
        found = digest_sha256(&format!("sha256:{hash}"));
        found.as_ref()?;
    }
    found
}
pub(crate) fn numeric_version(tag: &str) -> Option<[u64; 3]> {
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
#[path = "project_release_tests.rs"]
mod tests;
