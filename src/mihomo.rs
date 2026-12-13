use crate::quanx;
use crate::storage;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore};
use tokio::task::JoinSet;

#[path = "mihomo_ad_rules.rs"]
mod ad_rules;
#[path = "components.rs"]
mod components;
#[path = "mihomo_control.rs"]
mod control;
#[path = "program_maintenance.rs"]
mod program_maintenance;

const DEFAULT_MIXED_PORT: u16 = 2335;
const DEFAULT_REDIR_PORT: u16 = 12346;
const DEFAULT_DNS_PORT: u16 = 15354;
const BEIJING_OFFSET_SECS: u64 = 8 * 60 * 60;
const AD_RULE_PROVIDER_NAME: &str = "__meridian_ads";
const AD_RULE_FILE_NAME: &str = "meridian_ads.yaml";
const AD_RULE_CANDIDATE_FILE_NAME: &str = "meridian_ads_candidate.yaml";
const CORE_READY_TIMEOUT: Duration = Duration::from_secs(30);
const CORE_STOP_GRACE: Duration = Duration::from_secs(3);
const CORE_STOP_KILL_WAIT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Serialize)]
pub struct AdRulesReport {
    pub rule_count: usize,
    pub preview: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdRulesStatus {
    pub installed: bool,
    pub enabled: bool,
    pub rule_count: usize,
}

struct AdRulesRollback {
    active: PathBuf,
    backup: PathBuf,
    had_previous: bool,
    committed: bool,
}

impl Drop for AdRulesRollback {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        if let Err(error) = self.restore() {
            eprintln!("[mihomo] 广告策略文件恢复未完成：{error}");
        }
    }
}

impl AdRulesRollback {
    fn restore(&mut self) -> Result<(), String> {
        if self.committed {
            return Ok(());
        }
        if self.had_previous {
            fs::rename(&self.backup, &self.active)
                .map_err(|error| format!("恢复原广告策略失败：{error}"))?;
        } else {
            restore_file(&self.active, None)?;
        }
        self.committed = true;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MihomoSettings {
    pub enabled: bool,
    pub redirect_enabled: bool,
    pub lan_interface: String,
    pub binary_path: String,
    pub data_dir: String,
    pub mixed_port: u16,
    pub proxy_username: String,
    pub proxy_password: String,
    pub redir_port: u16,
    pub dns_port: u16,
    pub dns: DnsSettings,
    pub blocking: crate::blocking::BlockSettings,
    pub ad_rules_enabled: bool,
    pub ad_rules_source_url: String,
    pub ad_rules_use_proxy: bool,
    pub ad_rules_auto_update: bool,
    pub ad_rules_update_interval_hours: u32,
    pub lan_bypass_clients: Vec<String>,
    pub ipv6_dns_leak_guard: bool,
    pub hardware_direct_offload: bool,
    pub close_connections_on_switch: bool,
    pub geo_auto_update: bool,
    pub geo_update_interval_hours: u32,
    pub route_cn_direct: bool,
    pub default_policy: String,
    pub proxy_groups: Vec<ProxyGroup>,
    pub imported_proxy_groups: Vec<ProxyGroup>,
    pub quanx_enabled: bool,
    pub quanx_config_url: String,
    pub quanx_auto_update: bool,
    pub quanx_update_interval_hours: u32,
    pub download_proxy: String,
    pub daily_restart_enabled: bool,
    pub daily_restart_time: String,
    pub proxy_providers: Vec<ProxyProvider>,
    pub rule_providers: Vec<RuleProvider>,
}

impl Default for MihomoSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            redirect_enabled: false,
            lan_interface: String::new(),
            binary_path: String::new(),
            data_dir: String::new(),
            mixed_port: DEFAULT_MIXED_PORT,
            proxy_username: String::new(),
            proxy_password: String::new(),
            redir_port: DEFAULT_REDIR_PORT,
            dns_port: DEFAULT_DNS_PORT,
            dns: DnsSettings::default(),
            blocking: crate::blocking::BlockSettings::default(),
            ad_rules_enabled: true,
            ad_rules_source_url: String::new(),
            ad_rules_use_proxy: true,
            ad_rules_auto_update: false,
            ad_rules_update_interval_hours: 24,
            lan_bypass_clients: Vec::new(),
            ipv6_dns_leak_guard: false,
            hardware_direct_offload: false,
            close_connections_on_switch: false,
            geo_auto_update: true,
            geo_update_interval_hours: 168,
            route_cn_direct: true,
            default_policy: "PROXY".into(),
            proxy_groups: Vec::new(),
            imported_proxy_groups: Vec::new(),
            quanx_enabled: true,
            quanx_config_url: String::new(),
            quanx_auto_update: false,
            quanx_update_interval_hours: 24,
            download_proxy: String::new(),
            daily_restart_enabled: true,
            daily_restart_time: "04:00".into(),
            proxy_providers: Vec::new(),
            rule_providers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsSettings {
    pub enhanced_mode: String,
    pub nameserver: Vec<String>,
    pub default_nameserver: Vec<String>,
    pub proxy_server_nameserver: Vec<String>,
    pub fallback: Vec<String>,
    pub respect_rules: bool,
}

impl Default for DnsSettings {
    fn default() -> Self {
        Self {
            enhanced_mode: "redir-host".into(),
            nameserver: vec![
                "https://doh.pub/dns-query".into(),
                "https://dns.alidns.com/dns-query".into(),
            ],
            default_nameserver: vec!["119.29.29.29".into(), "223.5.5.5".into()],
            proxy_server_nameserver: vec![
                "https://doh.pub/dns-query".into(),
                "https://dns.alidns.com/dns-query".into(),
            ],
            fallback: Vec::new(),
            respect_rules: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyProvider {
    pub name: String,
    pub url: String,
    pub update_interval_minutes: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleProvider {
    #[serde(default = "default_rule_enabled")]
    pub enabled: bool,
    pub name: String,
    pub url: String,
    pub behavior: String,
    pub format: String,
    pub policy: String,
    pub update_interval_hours: u32,
}

fn default_rule_enabled() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyGroup {
    pub name: String,
    pub group_type: String,
    #[serde(default)]
    pub filter: String,
    #[serde(default)]
    pub members: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MihomoStatus {
    pub enabled: bool,
    pub running: bool,
    pub binary_found: bool,
    pub redirect_enabled: bool,
    pub lan_interface: String,
    pub available_lan_interfaces: Vec<String>,
    pub pid: Option<u32>,
    pub binary_path: String,
    pub data_dir: String,
    pub config_path: String,
    pub last_error: String,
    pub quanx_enabled: bool,
    pub quanx_last_update_unix: Option<u64>,
    pub quanx_imported_rule_count: usize,
    pub quanx_skipped_rule_count: usize,
    pub quanx_last_error: String,
}

pub struct MihomoManager {
    components: components::Components,
    pub(super) traffic: crate::traffic_runtime::TrafficMonitor,
    home: PathBuf,
    database_path: PathBuf,
    config_path: PathBuf,
    quanx_cache_path: PathBuf,
    settings: RwLock<MihomoSettings>,
    controller_state: control::ControllerState,
    transition: AsyncMutex<()>,
    child: AsyncMutex<Option<Child>>,
    last_error: RwLock<String>,
    last_start_attempt: Mutex<Option<Instant>>,
    last_restart_day: Mutex<Option<u64>>,
    quanx_cache: RwLock<QuanxCache>,
    quanx_last_error: RwLock<String>,
    quanx_update: AsyncMutex<()>,
    quanx_last_attempt: Mutex<Option<Instant>>,
    ad_rules_cache: Mutex<Option<CachedAdRulesCheck>>,
    ad_log_notify: Arc<Notify>,
    ad_rules_last_refresh: Mutex<Option<Instant>>,
    pub(crate) ad_block_writer: storage::AdBlockWriter,
}

#[derive(Clone, PartialEq, Eq)]
struct AdRulesFileStamp {
    path: PathBuf,
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    mtime_nsec: i64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

struct CachedAdRulesCheck {
    stamp: AdRulesFileStamp,
    rule_count: Option<usize>,
}

fn ad_rules_file_stamp(path: &Path, metadata: &fs::Metadata) -> AdRulesFileStamp {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        AdRulesFileStamp {
            path: path.to_path_buf(),
            len: metadata.len(),
            modified: metadata.modified().ok(),
            dev: metadata.dev(),
            ino: metadata.ino(),
            mtime_nsec: metadata.mtime_nsec(),
            ctime: metadata.ctime(),
            ctime_nsec: metadata.ctime_nsec(),
        }
    }
    #[cfg(not(unix))]
    {
        AdRulesFileStamp {
            path: path.to_path_buf(),
            len: metadata.len(),
            modified: metadata.modified().ok(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct QuanxCache {
    source_url: String,
    rules: Vec<String>,
    groups: Vec<ProxyGroup>,
    last_updated_unix: Option<u64>,
    imported_rule_count: usize,
    skipped_rule_count: usize,
}

impl MihomoManager {
    pub fn new(home: impl Into<PathBuf>, lan_if: String) -> Self {
        let home = home.into();
        let settings_path = home.join("settings.json");
        let database_root = home.parent().unwrap_or(&home);
        let database_path = storage::application_db_path(database_root);
        let config_path = home.join("config.yaml");
        let quanx_cache_path = home.join("quanx-cache.json");
        let mut settings =
            match storage::load_json(&database_path, "mihomo_settings", Some(&settings_path)) {
                Ok(Some(settings)) => settings,
                Ok(None) => MihomoSettings::default(),
                Err(error) => {
                    eprintln!("[storage] Mihomo settings load failed: {error}");
                    MihomoSettings::default()
                }
            };
        // Existing installations inherit their startup interface until an
        // administrator saves a specific LAN interface in the web settings.
        if settings.lan_interface.trim().is_empty() {
            settings.lan_interface = lan_if;
        } else {
            settings.lan_interface = settings.lan_interface.trim().to_string();
        }
        let quanx_cache = if settings.quanx_config_url.trim().is_empty() {
            QuanxCache::default()
        } else {
            match storage::load_json(&database_path, "quanx_cache", Some(&quanx_cache_path)) {
                Ok(Some(cache)) => cache,
                Ok(None) => QuanxCache::default(),
                Err(error) => {
                    eprintln!("[storage] import cache load failed: {error}");
                    QuanxCache::default()
                }
            }
        };
        settings.imported_proxy_groups = quanx_cache
            .groups
            .iter()
            .filter(|group| {
                !settings
                    .proxy_groups
                    .iter()
                    .any(|manual| manual.name.to_lowercase() == group.name.to_lowercase())
            })
            .cloned()
            .collect();
        if settings.data_dir.trim().is_empty() {
            settings.data_dir = home.to_string_lossy().into_owned();
        }
        let legacy_default_binary = home.join("mihomo");
        if Path::new(&settings.binary_path) == legacy_default_binary
            && !legacy_default_binary.is_file()
        {
            settings.binary_path.clear();
        }
        let ad_block_writer = storage::AdBlockWriter::new(database_path.clone());
        Self {
            components: components::Components::new(&database_path),
            traffic: crate::traffic_runtime::TrafficMonitor::new(
                Path::new(&settings.data_dir).join("traffic-history.json"),
            ),
            home,
            database_path,
            config_path,
            quanx_cache_path,
            settings: RwLock::new(settings),
            controller_state: control::ControllerState::default(),
            transition: AsyncMutex::new(()),
            child: AsyncMutex::new(None),
            last_error: RwLock::new(String::new()),
            last_start_attempt: Mutex::new(None),
            last_restart_day: Mutex::new(None),
            quanx_cache: RwLock::new(quanx_cache),
            quanx_last_error: RwLock::new(String::new()),
            quanx_update: AsyncMutex::new(()),
            quanx_last_attempt: Mutex::new(None),
            ad_rules_cache: Mutex::new(None),
            ad_log_notify: Arc::new(Notify::new()),
            ad_rules_last_refresh: Mutex::new(None),
            ad_block_writer,
        }
    }

    pub fn settings(&self) -> MihomoSettings {
        self.settings.read().unwrap().clone()
    }

    pub fn settings_view(&self) -> Value {
        let settings = self.settings();
        let configured = !settings.proxy_password.is_empty();
        let download_configured = !settings.download_proxy.is_empty();
        let mut view = serde_json::to_value(settings).unwrap_or_else(|_| json!({}));
        if let Some(object) = view.as_object_mut() {
            object.remove("proxy_password");
            object.remove("download_proxy");
            object.insert(
                "download_proxy_configured".into(),
                json!(download_configured),
            );
            object.insert("proxy_password_configured".into(), json!(configured));
        }
        view
    }

    fn render_for_settings(&self, settings: &MihomoSettings) -> Result<Vec<u8>, String> {
        let ad_path = ad_rules_file_path(settings);
        let relative_ad_path = (settings.ad_rules_enabled
            && self.cached_ad_rules_count(&ad_path).is_some())
        .then_some(format!("./rule_providers/{AD_RULE_FILE_NAME}"));
        self.render_for_settings_with_ad_path(settings, relative_ad_path.as_deref())
    }

    fn render_for_settings_with_ad_path(
        &self,
        settings: &MihomoSettings,
        ad_path: Option<&str>,
    ) -> Result<Vec<u8>, String> {
        let cache = self.quanx_cache.read().unwrap();
        let rules = if !settings.quanx_enabled || settings.quanx_config_url.trim().is_empty() {
            &[][..]
        } else {
            &cache.rules
        };
        self.render_for_settings_with_ad_path_and_rules(settings, ad_path, rules)
    }

    fn render_for_settings_with_ad_path_and_rules(
        &self,
        settings: &MihomoSettings,
        ad_path: Option<&str>,
        rules: &[String],
    ) -> Result<Vec<u8>, String> {
        let base = self.component_render(
            self.add_controller_config(render_config_with_quanx(settings, rules)?)?,
        )?;
        let mut config: Value =
            serde_json::from_slice(&base).map_err(|_| "生成 Mihomo 配置失败".to_string())?;
        config["log-level"] = json!(if ad_path.is_some() { "info" } else { "warning" });
        let Some(path) = ad_path else {
            return serde_json::to_vec_pretty(&config)
                .map_err(|_| "生成 Mihomo 配置失败".to_string());
        };
        let providers = config["rule-providers"]
            .as_object_mut()
            .ok_or_else(|| "Mihomo 规则源配置无效".to_string())?;
        if providers.contains_key(AD_RULE_PROVIDER_NAME) {
            return Err("规则源名称与广告策略保留名称冲突，请重命名现有规则源".into());
        }
        providers.insert(
            AD_RULE_PROVIDER_NAME.into(),
            json!({
                "type": "file",
                "behavior": "domain",
                "format": "yaml",
                "path": path
            }),
        );
        config["rules"]
            .as_array_mut()
            .ok_or_else(|| "Mihomo 分流规则配置无效".to_string())?
            .insert(
                0,
                Value::String(format!(
                    "RULE-SET,{AD_RULE_PROVIDER_NAME},REJECT,no-resolve"
                )),
            );
        if settings.hardware_direct_offload {
            if let Some(filter) = config["dns"]["fake-ip-filter"].as_array_mut() {
                let insert_at = filter
                    .iter()
                    .take_while(|v| v.as_str().is_some_and(|s| s.ends_with(",real-ip")))
                    .count();
                filter.insert(
                    insert_at,
                    Value::String(format!("RULE-SET,{AD_RULE_PROVIDER_NAME},fake-ip")),
                );
            }
        }
        serde_json::to_vec_pretty(&config).map_err(|_| "生成 Mihomo 配置失败".to_string())
    }

    fn cached_ad_rules_count(&self, path: &Path) -> Option<usize> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(_) => {
                *self.ad_rules_cache.lock().unwrap() = None;
                return None;
            }
        };
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || metadata.len() > ad_rules::MAX_DOWNLOAD_BYTES as u64
        {
            *self.ad_rules_cache.lock().unwrap() = None;
            return None;
        }
        let stamp = ad_rules_file_stamp(path, &metadata);
        if let Some(cached) = self.ad_rules_cache.lock().unwrap().as_ref() {
            if cached.stamp == stamp {
                return cached.rule_count;
            }
        }
        let rule_count = load_valid_ad_rules(path).map(|parsed| parsed.domains.len());
        *self.ad_rules_cache.lock().unwrap() = Some(CachedAdRulesCheck { stamp, rule_count });
        rule_count
    }

    pub fn ad_rules_status(&self) -> AdRulesStatus {
        let settings = self.settings();
        let path = ad_rules_file_path(&settings);
        match self.cached_ad_rules_count(&path) {
            Some(rule_count) => AdRulesStatus {
                installed: true,
                enabled: settings.ad_rules_enabled,
                rule_count,
            },
            None => AdRulesStatus {
                installed: false,
                enabled: false,
                rule_count: 0,
            },
        }
    }

    pub async fn set_ad_rules_enabled(&self, enabled: bool) -> Result<(), String> {
        let _transition = self.transition.lock().await;
        let mut settings = self.settings();
        if enabled && self.cached_ad_rules_count(&ad_rules_file_path(&settings)).is_none() {
            return Err("请先导入有效的广告策略，再开启广告拦截".into());
        }
        if settings.ad_rules_enabled == enabled {
            return Ok(());
        }
        settings.ad_rules_enabled = enabled;
        let result = self.apply_settings_unlocked(settings, false).await;
        if result.is_ok() {
            self.ad_log_notify.notify_one();
        }
        result
    }

    pub async fn validate_ad_rules_with_proxy(
        &self,
        source: &str,
        use_proxy: Option<bool>,
    ) -> Result<AdRulesReport, String> {
        let _transition = self.transition.lock().await;
        let (staged, report, _yaml) = self.prepare_ad_rules(source, use_proxy).await?;
        let _ = fs::remove_file(staged);
        Ok(report)
    }

    pub async fn import_ad_rules_with_options(
        &self,
        source: &str,
        use_proxy: Option<bool>,
        skip_if_unchanged: bool,
    ) -> Result<AdRulesReport, String> {
        let _transition = self.transition.lock().await;
        let (staged_payload, report, new_yaml) = self.prepare_ad_rules(source, use_proxy).await?;
        let mut settings = self.settings();
        let active_payload = ad_rules_file_path(&settings);
        if skip_if_unchanged {
            if let Ok(existing) = fs::read(&active_payload) {
                if existing == new_yaml {
                    let _ = fs::remove_file(&staged_payload);
                    *self.ad_rules_last_refresh.lock().unwrap() = Some(Instant::now());
                    return Ok(report);
                }
            }
        }
        let previous_pid = self.status().await.pid;
        let backup_payload = active_payload.with_file_name(format!(
            "meridian_ads.previous-{}.yaml",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        if let Some(parent) = active_payload.parent() {
            fs::create_dir_all(parent).map_err(|_| "无法准备广告策略存储目录".to_string())?;
        }
        let had_previous = active_payload.exists();
        if had_previous {
            fs::rename(&active_payload, &backup_payload)
                .map_err(|_| "无法安全备份现有广告策略，未应用新内容".to_string())?;
        }
        if let Err(error) = fs::rename(&staged_payload, &active_payload) {
            let restored = if had_previous {
                fs::rename(&backup_payload, &active_payload)
                    .map_err(|e| format!("恢复原广告策略失败：{e}"))
            } else {
                Ok(())
            };
            return Err(operation_recovery_error(
                format!("无法暂存新广告策略：{error}"),
                restored,
            ));
        }
        let mut rollback = AdRulesRollback {
            active: active_payload.clone(),
            backup: backup_payload.clone(),
            had_previous,
            committed: false,
        };
        settings.ad_rules_source_url = source.trim().to_string();
        if let Some(proxy_flag) = use_proxy {
            settings.ad_rules_use_proxy = proxy_flag;
        }
        let result = self
            .apply_settings_unlocked_with_timeout(settings.clone(), true, Duration::from_secs(8))
            .await;
        if let Err(error) = result {
            if let Err(restore_error) = rollback.restore() {
                let error = operation_recovery_error(error, Err(restore_error));
                self.set_error(error.clone());
                return Err(error);
            }
            if previous_pid.is_some() && self.status().await.pid != previous_pid {
                let reloaded = async {
                    if settings.redirect_enabled {
                        crate::sys::disable_all_mihomo_redirects_async().await?;
                    }
                    self.stop_process().await?;
                    self.start_process().await?;
                    if settings.redirect_enabled && self.is_running().await {
                        crate::sys::enable_mihomo_redirect_with_options_async(
                            settings.lan_interface.clone(),
                            settings.dns_port,
                            settings.redir_port,
                            settings.lan_bypass_clients.clone(),
                            settings.ipv6_dns_leak_guard,
                            settings.hardware_direct_offload,
                        )
                        .await?;
                    }
                    Ok::<(), String>(())
                }
                .await;
                let error = operation_recovery_error(error, reloaded);
                self.set_error(error.clone());
                return Err(error);
            }
            return Err(error);
        }
        if had_previous {
            let _ = fs::remove_file(&backup_payload);
        }
        rollback.committed = true;
        *self.ad_rules_last_refresh.lock().unwrap() = Some(Instant::now());
        self.ad_log_notify.notify_one();
        Ok(report)
    }

    async fn resolve_ad_rules_proxy(
        &self,
        settings: &MihomoSettings,
        override_use_proxy: Option<bool>,
    ) -> Option<String> {
        let use_proxy = override_use_proxy.unwrap_or(settings.ad_rules_use_proxy);
        if !use_proxy {
            return None;
        }
        let configured = settings.download_proxy.trim();
        if !configured.is_empty() {
            return Some(configured.to_string());
        }
        if self.is_running().await {
            return Some(format!("http://127.0.0.1:{}", settings.mixed_port));
        }
        None
    }

    async fn prepare_ad_rules(
        &self,
        source: &str,
        override_use_proxy: Option<bool>,
    ) -> Result<(PathBuf, AdRulesReport, Vec<u8>), String> {
        // Reject unsafe URLs before any network access.
        ad_rules::validate_source_url(source)?;
        let settings = self.settings();
        let proxy_url = self
            .resolve_ad_rules_proxy(&settings, override_use_proxy)
            .await;
        let bytes = ad_rules::download_with_proxy(source, proxy_url.as_deref()).await?;
        let parsed = ad_rules::parse_payload(&bytes)?;
        validate_settings(&settings)?;
        if !Path::new(&settings.binary_path).is_file() {
            return Err("找不到 Mihomo 程序，无法验证候选策略；现有配置保持不变".into());
        }
        let staged_payload = Path::new(&settings.data_dir)
            .join("rule_providers")
            .join(AD_RULE_CANDIDATE_FILE_NAME);
        let candidate_config = self.config_path.with_extension("ad-validate.yaml");
        if let Some(parent) = staged_payload.parent() {
            fs::create_dir_all(parent).map_err(|_| "无法准备广告策略暂存目录".to_string())?;
        }
        write_private_atomic(&staged_payload, &parsed.yaml)?;
        let candidate_result = async {
            let relative_path = format!("./rule_providers/{AD_RULE_CANDIDATE_FILE_NAME}");
            let candidate =
                self.render_for_settings_with_ad_path(&settings, Some(&relative_path))?;
            write_private_atomic(&candidate_config, &candidate)?;
            self.validate_component_candidate(&settings, &candidate_config, Duration::from_secs(8))
                .await
        }
        .await;
        let _ = fs::remove_file(&candidate_config);
        if let Err(error) = candidate_result {
            let _ = fs::remove_file(&staged_payload);
            return Err(error);
        }
        Ok((
            staged_payload,
            AdRulesReport {
                rule_count: parsed.domains.len(),
                preview: parsed.domains.into_iter().take(5).collect(),
            },
            parsed.yaml,
        ))
    }

    pub async fn refresh_ad_rules_if_due(&self) -> Result<(), String> {
        let settings = self.settings();
        if !settings.ad_rules_enabled
            || !settings.ad_rules_auto_update
            || settings.ad_rules_source_url.trim().is_empty()
        {
            return Ok(());
        }
        let interval = Duration::from_secs(u64::from(settings.ad_rules_update_interval_hours.max(1)) * 3600);
        {
            let guard = self.ad_rules_last_refresh.lock().unwrap();
            if guard.is_some_and(|at| at.elapsed() < interval) {
                return Ok(());
            }
        }
        let _ = self
            .import_ad_rules_with_options(&settings.ad_rules_source_url, None, true)
            .await?;
        Ok(())
    }

    pub async fn status(&self) -> MihomoStatus {
        let settings = self.settings();
        let (running, pid) = {
            let mut child = self.child.lock().await;
            let mut pid = None;
            let running = match child.as_mut() {
                Some(process) => match process.try_wait() {
                    Ok(None) => {
                        pid = process.id();
                        true
                    }
                    Ok(Some(status)) => {
                        *child = None;
                        if !status.success() {
                            self.set_error(format!("Mihomo exited with status {}", status));
                        }
                        false
                    }
                    Err(error) => {
                        self.set_error(format!("Mihomo status check failed: {}", error));
                        false
                    }
                },
                None => false,
            };
            (running, pid)
        };
        let redirect_enabled = if settings.redirect_enabled {
            match crate::sys::is_mihomo_redirect_enabled_cached_async(
                settings.lan_interface.clone(),
            )
            .await
            {
                Ok(enabled) => enabled,
                Err(error) => {
                    self.set_error(error);
                    false
                }
            }
        } else {
            false
        };
        let cache = self.quanx_cache.read().unwrap();
        MihomoStatus {
            enabled: settings.enabled,
            running,
            binary_found: Path::new(&settings.binary_path).is_file(),
            redirect_enabled,
            lan_interface: settings.lan_interface.clone(),
            available_lan_interfaces: crate::sys::available_lan_interfaces_cached(),
            pid,
            binary_path: settings.binary_path,
            data_dir: settings.data_dir,
            config_path: self.config_path.to_string_lossy().into_owned(),
            last_error: self.last_error.read().unwrap().clone(),
            quanx_enabled: settings.quanx_enabled,
            quanx_last_update_unix: cache.last_updated_unix,
            quanx_imported_rule_count: cache.imported_rule_count,
            quanx_skipped_rule_count: cache.skipped_rule_count,
            quanx_last_error: self.quanx_last_error.read().unwrap().clone(),
        }
    }

    pub async fn apply_settings(&self, next: MihomoSettings) -> Result<(), String> {
        let _transition = self.transition.lock().await;
        self.apply_settings_unlocked(next, false).await
    }

    pub async fn patch_settings(&self, mut patch: Map<String, Value>) -> Result<(), String> {
        let _transition = self.transition.lock().await;
        let clear_download = match patch.remove("clear_download_proxy") {
            None => false,
            Some(Value::Bool(clear)) => clear,
            _ => return Err("清除下载代理选项必须是布尔值".into()),
        };
        if clear_download {
            patch.insert("download_proxy".into(), json!(""));
        } else if patch
            .get("download_proxy")
            .is_some_and(|v| v.as_str() == Some(""))
        {
            patch.remove("download_proxy");
        }
        let clear_password = match patch.remove("clear_proxy_password") {
            None => false,
            Some(Value::Bool(clear)) => clear,
            _ => return Err("清除代理密码选项必须是布尔值".into()),
        };
        if clear_password {
            patch.insert("proxy_username".into(), json!(""));
            patch.insert("proxy_password".into(), json!(""));
        } else if patch
            .get("proxy_password")
            .is_some_and(|v| v.as_str() == Some(""))
        {
            patch.remove("proxy_password");
        }
        let mut current = serde_json::to_value(self.settings()).map_err(|e| e.to_string())?;
        let object = current.as_object_mut().unwrap();
        for (key, value) in patch {
            if !object.contains_key(&key) || key == "imported_proxy_groups" {
                return Err("不能修改此 Mihomo 设置字段".into());
            }
            object.insert(key, value);
        }
        let next =
            serde_json::from_value(current).map_err(|_| "Mihomo 设置格式无效".to_string())?;
        self.apply_settings_unlocked(next, false).await
    }

    async fn apply_settings_unlocked(
        &self,
        next: MihomoSettings,
        force_restart: bool,
    ) -> Result<(), String> {
        self.apply_settings_unlocked_with_timeout(next, force_restart, Duration::from_secs(90))
            .await
    }

    async fn apply_settings_unlocked_with_timeout(
        &self,
        next: MihomoSettings,
        force_restart: bool,
        validation_timeout: Duration,
    ) -> Result<(), String> {
        self.apply_settings_inner_with_timeout(next, force_restart, validation_timeout)
            .await
    }

    async fn reconcile_proxy_access(&self) -> Result<(), String> {
        if self.is_running().await {
            crate::access::reconcile_for_home(&self.home).await
        } else {
            crate::access::pause_proxy_for_home(&self.home).await
        }
    }

    async fn apply_settings_inner(
        &self,
        next: MihomoSettings,
        force_restart: bool,
    ) -> Result<(), String> {
        self.apply_settings_inner_with_timeout(next, force_restart, Duration::from_secs(90))
            .await
    }

    async fn apply_settings_inner_with_timeout(
        &self,
        next: MihomoSettings,
        force_restart: bool,
        validation_timeout: Duration,
    ) -> Result<(), String> {
        let next = self.normalize_settings_candidate(next)?;
        let old = self.settings();
        let was_running = self.is_running().await;
        let settings_changed = serde_json::to_value(&old).map_err(|e| e.to_string())?
            != serde_json::to_value(&next).map_err(|e| e.to_string())?;
        // An unchanged save must not write, validate a second core or disturb
        // listeners. The firmware can still remove capture rules while the
        // core remains alive, so an explicit unchanged enable must reconcile
        // the requested firewall state instead of returning a false success.
        if !force_restart && !settings_changed && next.enabled == was_running {
            if next.enabled && next.redirect_enabled {
                if let Err(error) = crate::sys::ensure_mihomo_redirect_with_options_async(
                    next.lan_interface.clone(),
                    next.dns_port,
                    next.redir_port,
                    next.lan_bypass_clients.clone(),
                    next.ipv6_dns_leak_guard,
                    next.hardware_direct_offload,
                )
                .await
                {
                    self.set_error(error.clone());
                    return Err(error);
                }
                self.set_error(String::new());
            }
            return Ok(());
        }
        let old_config = fs::read(&self.config_path).ok();
        let candidate = self.render_for_settings(&next)?;
        let core_changed = old_config.as_deref() != Some(candidate.as_slice())
            || old.binary_path != next.binary_path
            || old.data_dir != next.data_dir;
        let needs_transition = force_restart
            || core_changed
            || old.enabled != next.enabled
            || old.redirect_enabled != next.redirect_enabled
            || ((old.lan_interface != next.lan_interface
                || old.lan_bypass_clients != next.lan_bypass_clients
                || old.ipv6_dns_leak_guard != next.ipv6_dns_leak_guard
                || old.hardware_direct_offload != next.hardware_direct_offload)
                && (old.redirect_enabled || next.redirect_enabled))
            || next.enabled != was_running;
        // Scheduling and disabled-source edits need persistence, but they do
        // not alter the running configuration or require a firewall change.
        if !needs_transition {
            storage::save_json_async(&self.database_path, "mihomo_settings", &next).await?;
            *self.settings.write().unwrap() = next.clone();
            self.finish_settings_update(&old, &next);
            self.invalidate_runtime_cache();
            return Ok(());
        }
        fs::create_dir_all(&self.home).map_err(|e| format!("create Mihomo directory: {}", e))?;
        if !(old.enabled && !next.enabled) {
            fs::create_dir_all(&next.data_dir)
                .map_err(|e| format!("create Mihomo data directory: {}", e))?;
        }
        let candidate_path = self.config_path.with_extension("yaml.new");
        write_private_atomic(&candidate_path, &candidate)?;
        // Validate a newly selected core even while it is disabled so a bad
        // binary cannot be saved accidentally. Default restoration passes a
        // forced transition with the target disabled and intentionally skips
        // this check, allowing recovery when the old core is missing.
        if (next.enabled || (!force_restart && core_changed))
            && Path::new(&next.binary_path).is_file()
        {
            if let Err(error) = self
                .validate_component_candidate(&next, &candidate_path, validation_timeout)
                .await
            {
                let _ = fs::remove_file(&candidate_path);
                return Err(error);
            }
        }
        // Validate while the current network remains active. Only pause the
        // public entry immediately before committing an actual transition.
        if let Err(error) = crate::access::pause_proxy_for_home(&self.home).await {
            let _ = fs::remove_file(&candidate_path);
            return Err(error);
        }
        self.invalidate_runtime_cache();
        let result = self
            .activate_settings_candidate(
                &old,
                &next,
                old_config.as_deref(),
                &candidate_path,
                was_running,
                core_changed,
                force_restart,
            )
            .await;
        let access = self.reconcile_proxy_access().await;
        let result = merge_operation_result(result, access);
        if let Err(error) = &result {
            self.set_error(error.clone());
        }
        result
    }

    fn normalize_settings_candidate(
        &self,
        mut next: MihomoSettings,
    ) -> Result<MihomoSettings, String> {
        normalize_github_rule_urls(&mut next);
        crate::blocking::validate(&mut next.blocking)?;
        let old = self.settings();
        next.lan_interface = next.lan_interface.trim().to_string();
        if next.lan_interface.is_empty() {
            // An older full-settings client must not reset a saved interface.
            next.lan_interface = old.lan_interface.clone();
        }
        next.imported_proxy_groups = if next.quanx_config_url.trim().is_empty() {
            Vec::new()
        } else {
            let manual_names: std::collections::HashSet<String> = next
                .proxy_groups
                .iter()
                .map(|group| group.name.to_lowercase())
                .collect();
            self.quanx_cache
                .read()
                .unwrap()
                .groups
                .iter()
                .filter(|group| !manual_names.contains(&group.name.to_lowercase()))
                .cloned()
                .collect()
        };
        if next.quanx_config_url.trim().is_empty()
            && old
                .imported_proxy_groups
                .iter()
                .any(|group| group.name == next.default_policy)
            && !next
                .proxy_groups
                .iter()
                .any(|group| group.name == next.default_policy)
        {
            next.default_policy = "PROXY".into();
        }
        validate_settings(&next)?;
        self.component_preflight_settings(&next)?;
        if next.lan_interface != old.lan_interface
            && !crate::sys::available_lan_interfaces().contains(&next.lan_interface)
        {
            return Err("找不到指定的 LAN 接口，请选择设备上现有的局域网接口".into());
        }
        Ok(next)
    }

    #[allow(clippy::too_many_arguments)]
    async fn activate_settings_candidate(
        &self,
        old: &MihomoSettings,
        next: &MihomoSettings,
        old_config: Option<&[u8]>,
        candidate_path: &Path,
        was_running: bool,
        core_changed: bool,
        force_restart: bool,
    ) -> Result<(), String> {
        let prepare = async {
            if old.redirect_enabled {
                crate::sys::disable_all_mihomo_redirects_async().await?;
            }
            let should_stop = was_running && (!next.enabled || core_changed || force_restart);
            if should_stop {
                self.stop_process().await?;
            }
            Ok::<(), String>(())
        }
        .await;
        if let Err(error) = prepare {
            let _ = fs::remove_file(candidate_path);
            return Err(self
                .restore_after_error(error, old, old_config, was_running)
                .await);
        }
        if let Err(error) = fs::rename(&candidate_path, &self.config_path) {
            return Err(self
                .restore_after_error(
                    format!("activate Mihomo config: {}", error),
                    old,
                    old_config,
                    was_running,
                )
                .await);
        }
        if let Err(error) =
            storage::save_json_async(&self.database_path, "mihomo_settings", next).await
        {
            return Err(self
                .restore_after_error(error, old, old_config, was_running)
                .await);
        }
        *self.settings.write().unwrap() = next.clone();

        let apply_result = async {
            if next.enabled && (!was_running || core_changed || force_restart) {
                self.start_process().await?;
            }
            if next.redirect_enabled {
                if !next.enabled || !self.is_running().await {
                    return Err("请先启动 Mihomo，再开启透明接管".into());
                }
                crate::sys::enable_mihomo_redirect_with_options_async(
                    next.lan_interface.clone(),
                    next.dns_port,
                    next.redir_port,
                    next.lan_bypass_clients.clone(),
                    next.ipv6_dns_leak_guard,
                    next.hardware_direct_offload,
                )
                .await?;
            }
            Ok::<(), String>(())
        }
        .await;

        if let Err(error) = apply_result {
            return Err(self
                .restore_after_error(error, old, old_config, was_running)
                .await);
        }
        self.set_error(String::new());
        self.finish_settings_update(old, next);
        self.invalidate_runtime_cache();
        Ok(())
    }

    fn finish_settings_update(&self, old: &MihomoSettings, next: &MihomoSettings) {
        if next.quanx_config_url.trim().is_empty() {
            self.set_quanx_cache(QuanxCache::default());
            let _ = fs::remove_file(&self.quanx_cache_path);
            *self.quanx_last_error.write().unwrap() = String::new();
        }
        if old.quanx_config_url != next.quanx_config_url
            || old.download_proxy != next.download_proxy
            || old.quanx_enabled != next.quanx_enabled
        {
            *self.quanx_last_attempt.lock().unwrap() = None;
        }
    }

    pub async fn start(&self) -> Result<(), String> {
        let mut settings = self.settings();
        settings.enabled = true;
        self.apply_settings(settings).await
    }

    pub async fn stop(&self) -> Result<(), String> {
        let mut settings = self.settings();
        settings.enabled = false;
        settings.redirect_enabled = false;
        // Applying the transition already performs checked global cleanup
        // when transparent capture was enabled. Core-only installations do
        // not need an unrelated iptables command to stop their process.
        self.apply_settings(settings).await
    }

    pub async fn restart(&self) -> Result<(), String> {
        let _transition = self.transition.lock().await;
        self.restart_unlocked().await
    }

    async fn restart_unlocked(&self) -> Result<(), String> {
        crate::access::pause_proxy_for_home(&self.home).await?;
        let result = self.restart_inner().await;
        let access = self.reconcile_proxy_access().await;
        let result = merge_operation_result(result, access);
        if let Err(error) = &result {
            self.set_error(error.clone());
        }
        result
    }

    async fn restart_inner(&self) -> Result<(), String> {
        let settings = self.settings();
        if !settings.enabled {
            return Err("Mihomo 未启用，请先启动".into());
        }
        let redirect = settings.redirect_enabled;
        if redirect {
            crate::sys::disable_all_mihomo_redirects_async().await?;
        }
        self.stop_process().await?;
        let result = self.start_process().await;
        if result.is_ok() && redirect {
            crate::sys::enable_mihomo_redirect_with_options_async(
                settings.lan_interface.clone(),
                settings.dns_port,
                settings.redir_port,
                settings.lan_bypass_clients.clone(),
                settings.ipv6_dns_leak_guard,
                settings.hardware_direct_offload,
            )
            .await?;
        }
        result
    }

    pub async fn start_if_enabled(&self) -> Result<(), String> {
        let _transition = self.transition.lock().await;
        self.start_if_enabled_unlocked().await
    }

    async fn start_if_enabled_unlocked(&self) -> Result<(), String> {
        crate::access::pause_proxy_for_home(&self.home).await?;
        let result = self.start_if_enabled_inner().await;
        let access = self.reconcile_proxy_access().await;
        let result = merge_operation_result(result, access);
        if let Err(error) = &result {
            self.set_error(error.clone());
        }
        result
    }

    async fn start_if_enabled_inner(&self) -> Result<(), String> {
        let settings = self.settings();
        if !settings.enabled {
            return Ok(());
        }
        self.start_process().await?;
        if settings.redirect_enabled {
            crate::sys::enable_mihomo_redirect_with_options_async(
                settings.lan_interface.clone(),
                settings.dns_port,
                settings.redir_port,
                settings.lan_bypass_clients.clone(),
                settings.ipv6_dns_leak_guard,
                settings.hardware_direct_offload,
            )
            .await?;
        }
        Ok(())
    }

    pub async fn shutdown(&self) {
        let _transition = self.transition.lock().await;
        if let Err(error) = crate::access::pause_proxy_for_home(&self.home).await {
            self.set_error(error);
        }
        let cleanup = crate::sys::disable_all_mihomo_redirects_async().await;
        let stopped = self.stop_process().await;
        let mut errors = Vec::new();
        collect_recovery_error(&mut errors, "清理接管规则", cleanup);
        collect_recovery_error(&mut errors, "停止核心", stopped);
        if let Err(error) = recovery_result(errors) {
            self.set_error(error);
        }
    }

    #[cfg(test)]
    pub async fn supervise_tick(&self, now_unix: u64) {
        self.supervise_tick_with_redirect_check(now_unix, true)
            .await;
    }

    async fn supervise_tick_with_redirect_check(&self, now_unix: u64, check_redirect: bool) {
        let _transition = self.transition.lock().await;
        let settings = self.settings();
        if !settings.enabled {
            return;
        }
        if settings.binary_path.trim().is_empty() {
            let cleanup = crate::sys::disable_all_mihomo_redirects_async().await;
            self.set_error(operation_recovery_error(
                "尚未设置 Mihomo 程序路径，请下载 Mihomo 并填写程序路径".into(),
                cleanup,
            ));
            return;
        }
        let day = beijing_day_minute(now_unix).0;
        let running = self.is_running().await;
        let do_restart = if running {
            let mut last_restart = self.last_restart_day.lock().unwrap();
            if !daily_restart_due(
                settings.daily_restart_enabled,
                &settings.daily_restart_time,
                now_unix,
                *last_restart,
            ) {
                false
            } else {
                *last_restart = Some(day);
                true
            }
        } else {
            false
        };
        if do_restart {
            if let Err(error) = self.restart_unlocked().await {
                self.set_error(error);
            }
            return;
        }
        if running {
            if check_redirect {
                if crate::platform::sr7410_enabled() {
                    let lan_if = settings.lan_interface.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        crate::sys::apply_sr7410_network_tuning(&lan_if);
                    })
                    .await;
                }
                if settings.redirect_enabled {
                    if let Err(error) = crate::sys::ensure_mihomo_redirect_with_options_async(
                        settings.lan_interface,
                        settings.dns_port,
                        settings.redir_port,
                        settings.lan_bypass_clients,
                        settings.ipv6_dns_leak_guard,
                        settings.hardware_direct_offload,
                    )
                    .await
                    {
                        self.set_error(error);
                    }
                }
            }
            return;
        }
        if settings.redirect_enabled {
            if let Err(error) = crate::sys::disable_all_mihomo_redirects_async().await {
                self.set_error(error);
                return;
            }
        }
        let can_retry = {
            let mut last = self.last_start_attempt.lock().unwrap();
            let allowed = last
                .map(|at| at.elapsed() >= Duration::from_secs(30))
                .unwrap_or(true);
            if allowed {
                *last = Some(Instant::now());
            }
            allowed
        };
        if can_retry {
            if let Err(error) = self.start_if_enabled_unlocked().await {
                self.set_error(error);
            }
        }
    }

    pub(crate) async fn is_running(&self) -> bool {
        let mut child = self.child.lock().await;
        match child.as_mut() {
            Some(process) => match process.try_wait() {
                Ok(None) => true,
                Ok(Some(status)) => {
                    *child = None;
                    if !status.success() {
                        self.set_error(format!("Mihomo exited with status {}", status));
                    }
                    false
                }
                Err(error) => {
                    self.set_error(format!("Mihomo status check failed: {}", error));
                    false
                }
            },
            None => false,
        }
    }

    async fn start_process_inner(&self) -> Result<(), String> {
        if self.is_running().await {
            return Ok(());
        }
        if self.child.lock().await.is_some() {
            return Err("旧核心进程尚未确认退出，未启动新的核心".into());
        }
        let settings = self.settings();
        let binary = Path::new(&settings.binary_path);
        if settings.binary_path.trim().is_empty() {
            let error = "尚未设置 Mihomo 程序路径，请下载 Mihomo 并填写程序路径".to_string();
            self.set_error(error.clone());
            return Err(error);
        }
        if !binary.is_file() {
            let error = format!("找不到 Mihomo 程序：{}", settings.binary_path);
            self.set_error(error.clone());
            return Err(error);
        }
        fs::create_dir_all(&self.home).map_err(|e| format!("create Mihomo home: {}", e))?;
        self.protect_controller_directory()?;
        fs::create_dir_all(&settings.data_dir)
            .map_err(|e| format!("create Mihomo data directory: {}", e))?;
        let config = self.render_for_settings(&settings)?;
        write_private_atomic(&self.config_path, &config)?;
        self.validate_component_candidate(&settings, &self.config_path, Duration::from_secs(90))
            .await?;

        let mut command = Command::new(binary);
        self.component_command_env(&mut command)?;
        let mut child = command
            .arg("-d")
            .arg(&settings.data_dir)
            .arg("-f")
            .arg(&self.config_path)
            .current_dir(&settings.data_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("启动 Mihomo 失败：{}", e))?;

        let diagnostics = Arc::new(Mutex::new(Vec::new()));
        let diag_active = Arc::new(AtomicBool::new(true));
        if let Some(stdout) = child.stdout.take() {
            capture_core_diagnostics(stdout, Arc::clone(&diagnostics), Arc::clone(&diag_active));
        }
        if let Some(stderr) = child.stderr.take() {
            capture_core_diagnostics(stderr, Arc::clone(&diagnostics), Arc::clone(&diag_active));
        }
        // Keep ownership before any readiness await. If the supervisor is
        // cancelled during startup, shutdown can still stop and reap it.
        *self.child.lock().await = Some(child);
        self.invalidate_runtime_cache();
        let ready = wait_core_ready_for(
            CoreReadyChild::Managed(&self.child),
            &settings,
            &self.controller_socket(),
            &diagnostics,
            CORE_READY_TIMEOUT,
        )
        .await;
        diag_active.store(false, Ordering::Relaxed);
        if let Err(error) = ready {
            let mut child = self.child.lock().await;
            let stopped = match child.as_mut() {
                Some(child) => terminate_core(child, CORE_STOP_GRACE, CORE_STOP_KILL_WAIT).await,
                None => Ok(()),
            };
            if stopped.is_ok() {
                *child = None;
            }
            let error = operation_recovery_error(error, stopped);
            self.set_error(error.clone());
            return Err(error);
        }
        self.invalidate_runtime_cache();
        self.set_error(String::new());
        Ok(())
    }

    pub async fn update_quanx(&self, force: bool) -> Result<(), String> {
        let _update = self.quanx_update.lock().await;
        let result = self.update_quanx_unlocked(force).await;
        if let Err(error) = &result {
            *self.quanx_last_error.write().unwrap() = error.clone();
        }
        result
    }

    async fn update_quanx_unlocked(&self, force: bool) -> Result<(), String> {
        let settings = self.settings();
        if !settings.quanx_enabled {
            return if force {
                Err("Quantumult X 已关闭，请先开启后再更新".into())
            } else {
                Ok(())
            };
        }
        if !force && !settings.quanx_auto_update {
            return Ok(());
        }
        if settings.quanx_config_url.trim().is_empty() {
            return Err("请先填写 Quantumult X 配置 URL".into());
        }

        let now = unix_now();
        let interval = u64::from(settings.quanx_update_interval_hours) * 3600;
        if !force {
            let fresh = {
                let cache = self.quanx_cache.read().unwrap();
                cache.source_url == settings.quanx_config_url
                    && cache
                        .last_updated_unix
                        .map(|last| now >= last && now - last < interval)
                        .unwrap_or(false)
            };
            if fresh {
                return Ok(());
            }
            let mut last_attempt = self.quanx_last_attempt.lock().unwrap();
            if last_attempt
                .map(|last| last.elapsed() < Duration::from_secs(300))
                .unwrap_or(false)
            {
                return Ok(());
            }
            *last_attempt = Some(Instant::now());
        } else {
            *self.quanx_last_attempt.lock().unwrap() = Some(Instant::now());
        }

        let update = self.fetch_quanx_rules(&settings).await;
        let (parsed, mut groups, rules, skipped_count) = match update {
            Ok(result) => result,
            Err(error) => {
                *self.quanx_last_error.write().unwrap() = error.clone();
                return Err(error);
            }
        };
        let _transition = self.transition.lock().await;
        let old = self.settings();
        if !old.quanx_enabled
            || old.quanx_config_url != settings.quanx_config_url
            || (!force && !old.quanx_auto_update)
        {
            return Err("Quantumult X 设置在下载期间发生变化，请重新更新".into());
        }

        let mut cached_groups = groups.clone();
        let manual_names: std::collections::HashSet<String> = old
            .proxy_groups
            .iter()
            .map(|group| group.name.to_lowercase())
            .collect();
        groups.retain(|group| !manual_names.contains(&group.name.to_lowercase()));
        let mut known_groups: std::collections::HashSet<String> = old
            .proxy_groups
            .iter()
            .map(|group| group.name.clone())
            .collect();
        known_groups.extend(groups.iter().map(|group| group.name.clone()));
        for group in &mut groups {
            group
                .members
                .retain(|member| quanx::is_builtin_policy(member) || known_groups.contains(member));
        }
        for group in &mut cached_groups {
            group
                .members
                .retain(|member| quanx::is_builtin_policy(member) || known_groups.contains(member));
        }

        let mut next = old.clone();
        next.imported_proxy_groups = groups.clone();
        if let Some(final_policy) = parsed.final_policy.as_deref().map(quanx::normalize_policy) {
            if !quanx::is_builtin_policy(&final_policy) && !known_groups.contains(&final_policy) {
                return Err(format!("QX final 策略「{}」没有对应的策略组", final_policy));
            }
            next.default_policy = final_policy;
        }
        let valid_policies: std::collections::HashSet<String> = known_groups
            .iter()
            .cloned()
            .chain(
                [
                    "DIRECT",
                    "PROXY",
                    "REJECT",
                    "REJECT-DROP",
                    "PASS",
                    "COMPATIBLE",
                ]
                .into_iter()
                .map(str::to_string),
            )
            .collect();
        let mut compiled = Vec::with_capacity(rules.len());
        let mut rejected_policy_count = 0usize;
        for rule in rules {
            if valid_policies.contains(&rule.policy) {
                compiled.push(rule.render());
            } else {
                rejected_policy_count += 1;
            }
        }
        let skipped_count = skipped_count + rejected_policy_count;
        if compiled.is_empty() {
            return Err("配置中没有可转换且策略有效的分流规则，保留现有规则".into());
        }
        if compiled.len() > 30_000 {
            return Err("Quantumult X 规则超过 30000 条，拒绝加载以控制路由器内存占用".into());
        }
        validate_settings(&next)?;

        let old_cache = self.quanx_cache();
        let old_cache_file = fs::read(&self.quanx_cache_path).ok();
        let old_config = fs::read(&self.config_path).ok();
        let was_running = self.is_running().await;
        let next_cache = QuanxCache {
            source_url: next.quanx_config_url.clone(),
            rules: compiled.clone(),
            groups: cached_groups,
            last_updated_unix: Some(now),
            imported_rule_count: compiled.len(),
            skipped_rule_count: skipped_count,
        };
        let ad_path = ad_rules_file_path(&next);
        let relative_ad_path = (next.ad_rules_enabled
            && self.cached_ad_rules_count(&ad_path).is_some())
        .then_some(format!("./rule_providers/{AD_RULE_FILE_NAME}"));
        let candidate = self.render_for_settings_with_ad_path_and_rules(
            &next,
            relative_ad_path.as_deref(),
            &compiled,
        )?;
        fs::create_dir_all(&self.home).map_err(|e| format!("create Mihomo directory: {}", e))?;
        let candidate_path = self.config_path.with_extension("yaml.new");
        write_private_atomic(&candidate_path, &candidate)?;
        if Path::new(&next.binary_path).is_file() {
            if let Err(error) = self
                .validate_component_candidate(&next, &candidate_path, Duration::from_secs(90))
                .await
            {
                let _ = fs::remove_file(&candidate_path);
                *self.quanx_last_error.write().unwrap() = error.clone();
                return Err(error);
            }
        }

        let config_changed = old_config.as_deref() != Some(candidate.as_slice());
        if let Err(error) = crate::access::pause_proxy_for_home(&self.home).await {
            let _ = fs::remove_file(&candidate_path);
            return Err(error);
        }
        let prepare = async {
            if old.redirect_enabled {
                crate::sys::disable_all_mihomo_redirects_async().await?;
            }
            if was_running && config_changed {
                self.stop_process().await?;
            }
            Ok::<(), String>(())
        }
        .await;
        if let Err(error) = prepare {
            let _ = fs::remove_file(&candidate_path);
            let restored = self
                .restore_quanx_update(
                    &old,
                    &old_cache,
                    old_cache_file.as_deref(),
                    old_config.as_deref(),
                    was_running,
                )
                .await;
            let access = self.reconcile_proxy_access().await;
            let error = operation_recovery_error(operation_recovery_error(error, restored), access);
            self.set_error(error.clone());
            return Err(error);
        }
        let write_result = async {
            fs::rename(&candidate_path, &self.config_path)
                .map_err(|e| format!("activate Quantumult X rules: {}", e))?;
            storage::save_json_async(&self.database_path, "mihomo_settings", &next).await?;
            storage::save_json_async(&self.database_path, "quanx_cache", &next_cache).await?;
            Ok::<(), String>(())
        }
        .await;
        if let Err(error) = write_result {
            let restored = self
                .restore_quanx_update(
                    &old,
                    &old_cache,
                    old_cache_file.as_deref(),
                    old_config.as_deref(),
                    was_running,
                )
                .await;
            let access = self.reconcile_proxy_access().await;
            let error = operation_recovery_error(operation_recovery_error(error, restored), access);
            *self.quanx_last_error.write().unwrap() = error.clone();
            self.set_error(error.clone());
            return Err(error);
        }

        *self.settings.write().unwrap() = next.clone();
        self.set_quanx_cache(next_cache);
        let apply_result = async {
            if was_running && config_changed {
                self.start_process().await?;
            }
            if next.redirect_enabled && self.is_running().await {
                crate::sys::enable_mihomo_redirect_with_options_async(
                    next.lan_interface.clone(),
                    next.dns_port,
                    next.redir_port,
                    next.lan_bypass_clients.clone(),
                    next.ipv6_dns_leak_guard,
                    next.hardware_direct_offload,
                )
                .await?;
            }
            Ok::<(), String>(())
        }
        .await;
        if let Err(error) = apply_result {
            let restored = self
                .restore_quanx_update(
                    &old,
                    &old_cache,
                    old_cache_file.as_deref(),
                    old_config.as_deref(),
                    was_running,
                )
                .await;
            let access = self.reconcile_proxy_access().await;
            let error = operation_recovery_error(operation_recovery_error(error, restored), access);
            *self.quanx_last_error.write().unwrap() = error.clone();
            self.set_error(error.clone());
            return Err(error);
        }
        *self.quanx_last_error.write().unwrap() = String::new();
        self.reconcile_proxy_access().await
    }

    async fn fetch_quanx_rules(
        &self,
        settings: &MihomoSettings,
    ) -> Result<
        (
            quanx::ParsedConfig,
            Vec<ProxyGroup>,
            Vec<quanx::ConvertedRule>,
            usize,
        ),
        String,
    > {
        let client = build_download_client(&settings.download_proxy)?;
        let config_text = fetch_text(&client, &settings.quanx_config_url, 2 * 1024 * 1024).await?;
        let parsed = quanx::parse_config(&config_text)?;
        let groups: Vec<ProxyGroup> = parsed
            .policy_groups
            .iter()
            .map(|group| ProxyGroup {
                name: group.name.clone(),
                group_type: group.group_type.clone(),
                filter: group.filter.clone(),
                members: group.members.clone(),
            })
            .collect();
        let mut rules = Vec::new();
        let mut skipped = 0usize;
        for line in &parsed.local_rules {
            match quanx::convert_rule_line(line, None) {
                Some(rule) => rules.push(rule),
                None if !line.trim().is_empty() => skipped += 1,
                None => {}
            }
        }

        let semaphore = std::sync::Arc::new(Semaphore::new(4));
        let mut tasks = JoinSet::new();
        for (index, source) in parsed.remote_filters.iter().cloned().enumerate() {
            let client = client.clone();
            let semaphore = std::sync::Arc::clone(&semaphore);
            tasks.spawn(async move {
                let _permit = semaphore.acquire_owned().await.map_err(|e| e.to_string())?;
                let content = fetch_text(&client, &source.url, 4 * 1024 * 1024).await;
                Ok::<_, String>((index, source, content))
            });
        }
        let mut downloads: Vec<Option<(quanx::RemoteFilter, String)>> =
            (0..parsed.remote_filters.len()).map(|_| None).collect();
        let mut total_bytes = 0usize;
        while let Some(result) = tasks.join_next().await {
            let (index, source, content) = result
                .map_err(|e| format!("等待分流规则下载失败：{}", e))?
                .map_err(|e| format!("分流规则下载失败：{}", e))?;
            let content = content.map_err(|e| {
                let label = if source.tag.is_empty() {
                    &source.url
                } else {
                    &source.tag
                };
                format!("规则「{}」下载失败：{}", label, e)
            })?;
            total_bytes = total_bytes.saturating_add(content.len());
            if total_bytes > 8 * 1024 * 1024 {
                return Err("远程规则总大小超过 8 MiB，保留现有规则".into());
            }
            downloads[index] = Some((source, content));
        }
        for (source, content) in downloads.into_iter().flatten() {
            for line in content.lines() {
                match quanx::convert_rule_line(line, source.force_policy.as_deref()) {
                    Some(rule) => {
                        if rules.len() >= 30_000 {
                            return Err("Quantumult X 规则超过 30000 条，保留现有规则".into());
                        }
                        rules.push(rule);
                    }
                    None if !line.trim().is_empty()
                        && !line.trim_start().starts_with('#')
                        && !line.trim_start().starts_with(';') =>
                    {
                        skipped += 1
                    }
                    None => {}
                }
            }
        }

        Ok((parsed, groups, rules, skipped))
    }

    fn quanx_cache(&self) -> QuanxCache {
        self.quanx_cache.read().unwrap().clone()
    }

    fn set_quanx_cache(&self, cache: QuanxCache) {
        *self.quanx_cache.write().unwrap() = cache;
    }

    async fn restore_quanx_update(
        &self,
        settings: &MihomoSettings,
        cache: &QuanxCache,
        cache_file: Option<&[u8]>,
        config_file: Option<&[u8]>,
        was_running: bool,
    ) -> Result<(), String> {
        let mut errors = Vec::new();
        self.set_quanx_cache(cache.clone());
        collect_recovery_error(
            &mut errors,
            "恢复导入缓存文件",
            restore_file(&self.quanx_cache_path, cache_file),
        );
        collect_recovery_error(
            &mut errors,
            "恢复导入缓存存储",
            storage::save_json_async(&self.database_path, "quanx_cache", cache).await,
        );
        collect_recovery_error(
            &mut errors,
            "恢复运行配置",
            self.restore_previous(settings, config_file, was_running)
                .await,
        );
        recovery_result(errors)
    }

    async fn stop_process_inner(&self) -> Result<(), String> {
        self.invalidate_runtime_cache();
        crate::traffic_runtime::sample_before_stop(self).await;
        if let Err(error) = self.traffic.flush_async().await {
            eprintln!("[traffic] flush before core stop failed: {error}");
        }
        let mut child = self.child.lock().await;
        if let Some(process) = child.as_mut() {
            if let Err(error) = terminate_core(process, CORE_STOP_GRACE, CORE_STOP_KILL_WAIT).await
            {
                // Retain ownership until a later attempt can prove exit. A
                // failed stop must never permit a replacement core to start.
                self.set_error(error.clone());
                return Err(error);
            }
        }
        *child = None;
        self.invalidate_runtime_cache();
        Ok(())
    }

    async fn restore_previous(
        &self,
        old: &MihomoSettings,
        old_config: Option<&[u8]>,
        was_running: bool,
    ) -> Result<(), String> {
        let mut errors = Vec::new();
        if old.redirect_enabled || self.settings().redirect_enabled {
            collect_recovery_error(
                &mut errors,
                "清理接管规则",
                crate::sys::disable_all_mihomo_redirects_async().await,
            );
        }
        if let Err(error) = self.stop_process().await {
            errors.push(error);
            return Err(errors.join("；"));
        }
        let restored_config = restore_file(&self.config_path, old_config);
        let config_ok = restored_config.is_ok();
        collect_recovery_error(&mut errors, "恢复配置文件", restored_config);
        collect_recovery_error(
            &mut errors,
            "恢复设置存储",
            storage::save_json_async(&self.database_path, "mihomo_settings", old).await,
        );
        *self.settings.write().unwrap() = old.clone();
        if was_running && config_ok {
            collect_recovery_error(&mut errors, "重新启动核心", self.start_process().await);
        }
        if old.redirect_enabled && was_running && self.is_running().await {
            collect_recovery_error(
                &mut errors,
                "恢复接管规则",
                crate::sys::enable_mihomo_redirect_with_options_async(
                    old.lan_interface.clone(),
                    old.dns_port,
                    old.redir_port,
                    old.lan_bypass_clients.clone(),
                    old.ipv6_dns_leak_guard,
                    old.hardware_direct_offload,
                )
                .await,
            );
        }
        recovery_result(errors)
    }

    async fn restore_after_error(
        &self,
        error: String,
        old: &MihomoSettings,
        old_config: Option<&[u8]>,
        was_running: bool,
    ) -> String {
        let error = operation_recovery_error(
            error,
            self.restore_previous(old, old_config, was_running).await,
        );
        self.set_error(error.clone());
        error
    }

    fn set_error(&self, error: String) {
        *self.last_error.write().unwrap() = error;
    }
}

pub async fn run_supervisor(manager: std::sync::Arc<MihomoManager>) {
    let mut timer = tokio::time::interval(Duration::from_secs(15));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut tick: u64 = 0;
    loop {
        timer.tick().await;
        // Core liveness and daily restart remain on a 15-second cadence, while
        // iptables drift verification runs once per minute to cut fork overhead.
        let check_redirect = tick % 4 == 0;
        tick = tick.wrapping_add(1);
        manager
            .supervise_tick_with_redirect_check(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
                check_redirect,
            )
            .await;
        manager.supervise_components().await;
    }
}

pub async fn run_quanx_updater(manager: std::sync::Arc<MihomoManager>) {
    let mut timer = tokio::time::interval(Duration::from_secs(60));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        timer.tick().await;
        if let Err(error) = manager.update_quanx(false).await {
            eprintln!("[mihomo] Quantumult X rule refresh failed: {}", error);
        }
        if let Err(error) = manager.refresh_ad_rules_if_due().await {
            eprintln!("[mihomo] ad-rules scheduled refresh failed: {}", error);
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn build_download_client(proxy: &str) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .connect_timeout(Duration::from_secs(10))
        .user_agent("meridian/1.5 QuantumultX-rule-importer");
    if !proxy.trim().is_empty() {
        let configured =
            reqwest::Proxy::all(proxy.trim()).map_err(|e| format!("下载代理地址无效：{}", e))?;
        builder = builder.proxy(configured);
    }
    builder
        .build()
        .map_err(|e| format!("创建规则下载器失败：{}", e))
}

async fn fetch_text(
    client: &reqwest::Client,
    url: &str,
    max_bytes: usize,
) -> Result<String, String> {
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("请求失败：{}", e.without_url()))?;
    if !response.status().is_success() {
        return Err(format!("HTTP {}", response.status()));
    }
    if response
        .content_length()
        .map(|length| length > max_bytes as u64)
        .unwrap_or(false)
    {
        return Err(format!("响应超过 {} 字节上限", max_bytes));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("读取响应失败：{}", e.without_url()))?
    {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("响应超过 {} 字节上限", max_bytes));
        }
        body.extend_from_slice(&chunk);
    }
    let text = String::from_utf8(body).map_err(|_| "响应不是有效 UTF-8 文本".to_string())?;
    let prefix = text
        .trim_start()
        .chars()
        .take(32)
        .collect::<String>()
        .to_ascii_lowercase();
    if prefix.starts_with("<!doctype html") || prefix.starts_with("<html") {
        return Err("下载结果为 HTML 网页，请使用原始文本 URL".into());
    }
    Ok(text)
}

pub fn expand_slim_geo_rule(rule: &str) -> Vec<String> {
    let trimmed = rule.trim();
    let mut parts = trimmed.split(',');
    let Some(kind) = parts.next() else {
        return vec![trimmed.to_string()];
    };
    if !kind.eq_ignore_ascii_case("IP-ASN") {
        return vec![trimmed.to_string()];
    }
    let Some(asn) = parts.next().map(str::trim) else {
        return vec![trimmed.to_string()];
    };
    let Some(policy) = parts.next().map(str::trim).filter(|p| !p.is_empty()) else {
        return vec![trimmed.to_string()];
    };
    let cidrs: &[(u8, u8, u8, u8, u8)] = match asn {
        "62041" => &[
            (91, 108, 4, 0, 22),
            (91, 108, 8, 0, 22),
            (91, 108, 56, 0, 22),
            (149, 154, 160, 0, 21),
            (149, 154, 168, 0, 22),
        ],
        "62014" => &[(91, 108, 16, 0, 22), (149, 154, 172, 0, 22)],
        "59930" => &[(91, 108, 12, 0, 22), (91, 108, 20, 0, 22)],
        "44907" => &[(91, 105, 192, 0, 23), (95, 161, 64, 0, 20)],
        "211157" => &[(185, 76, 151, 0, 24)],
        _ => return vec![trimmed.to_string()],
    };
    cidrs
        .iter()
        .map(|(a, b, c, d, p)| format!("IP-CIDR,{a}.{b}.{c}.{d}/{p},{policy},no-resolve"))
        .collect()
}

fn validate_settings(settings: &MihomoSettings) -> Result<(), String> {
    if !settings.lan_interface.is_empty() {
        crate::sys::validate_lan_interface_name(&settings.lan_interface)?;
    }
    validate_dns(&settings.dns)?;
    crate::blocking::compile(&settings.blocking)?;
    if (!settings.proxy_username.is_empty() || !settings.proxy_password.is_empty())
        && !crate::access::strong_proxy_credentials(
            &settings.proxy_username,
            &settings.proxy_password,
        )
    {
        return Err(
            "代理用户名应为 3–64 位安全字符；密码应为 16–128 位，包含字母、数字、符号中的两类"
                .into(),
        );
    }
    if settings.data_dir.trim().is_empty() {
        return Err("Mihomo 数据目录不能为空".into());
    }
    if settings.binary_path.chars().any(|c| c.is_control())
        || settings.data_dir.chars().any(|c| c.is_control())
    {
        return Err("路径不能包含换行或空字符".into());
    }
    if !(1..=65535).contains(&settings.mixed_port)
        || !(1..=65535).contains(&settings.redir_port)
        || !(1..=65535).contains(&settings.dns_port)
    {
        return Err("端口必须在 1–65535 范围内".into());
    }
    if settings.mixed_port == settings.redir_port
        || settings.mixed_port == settings.dns_port
        || settings.redir_port == settings.dns_port
    {
        return Err("混合代理、透明代理和 DNS 端口不能重复".into());
    }
    if !(1..=168).contains(&settings.geo_update_interval_hours) {
        return Err("GEO 数据更新间隔应为 1–168 小时".into());
    }
    if parse_hhmm(&settings.daily_restart_time).is_none() {
        return Err("每日重启时间格式应为 HH:MM".into());
    }
    if settings.proxy_providers.len() > 32 || settings.rule_providers.len() > 64 {
        return Err("最多支持 32 个订阅和 64 个规则源".into());
    }
    let mut names = std::collections::HashSet::new();
    for provider in &settings.proxy_providers {
        validate_name(&provider.name)?;
        if !names.insert(provider.name.to_ascii_lowercase()) {
            return Err(format!("订阅名称重复：{}", provider.name));
        }
        validate_http_url(&provider.url)?;
        if !(5..=10080).contains(&provider.update_interval_minutes) {
            return Err(format!(
                "订阅「{}」更新间隔应为 5–10080 分钟",
                provider.name
            ));
        }
    }
    let provider_names = names.clone();
    names.clear();
    if settings.proxy_groups.len() + settings.imported_proxy_groups.len() > 64 {
        return Err("最多支持 64 个自定义策略组".into());
    }
    if settings.quanx_enabled
        && settings.quanx_auto_update
        && settings.quanx_config_url.trim().is_empty()
    {
        return Err("启用 Quantumult X 自动更新时必须填写配置 URL".into());
    }
    if !(1..=168).contains(&settings.quanx_update_interval_hours) {
        return Err("Quantumult X 更新间隔应为 1–168 小时".into());
    }
    if !(1..=168).contains(&settings.ad_rules_update_interval_hours) {
        return Err("广告规则更新间隔应为 1–168 小时".into());
    }
    if !settings.ad_rules_source_url.trim().is_empty() {
        ad_rules::validate_source_url(settings.ad_rules_source_url.trim())?;
    }
    if settings.lan_bypass_clients.len() > 64 {
        return Err("局域网绕过设备最多支持 64 条".into());
    }
    for client in &settings.lan_bypass_clients {
        crate::sys::validate_bypass_client(client)?;
    }
    if !settings.quanx_config_url.trim().is_empty() {
        validate_http_url(&settings.quanx_config_url)?;
    }
    if !settings.download_proxy.trim().is_empty() {
        validate_http_url(&settings.download_proxy)?;
    }
    let mut seen_group_names = std::collections::HashSet::from(["proxy".to_string()]);
    let mut group_names = std::collections::HashSet::from(["PROXY".to_string()]);
    for group in settings
        .proxy_groups
        .iter()
        .chain(&settings.imported_proxy_groups)
    {
        validate_group_name(&group.name)?;
        let normalized = group.name.to_lowercase();
        if !seen_group_names.insert(normalized.clone())
            || provider_names.contains(&normalized)
            || ["direct", "reject", "reject-drop", "pass", "compatible"]
                .contains(&normalized.as_str())
        {
            return Err(format!("策略组名称重复或保留：{}", group.name));
        }
        group_names.insert(group.name.clone());
        if !matches!(
            group.group_type.as_str(),
            "select" | "url-test" | "fallback" | "load-balance"
        ) {
            return Err(format!("策略组「{}」的类型无效", group.name));
        }
        if group.filter.len() > 256 || group.filter.chars().any(char::is_control) {
            return Err(format!("策略组「{}」的筛选表达式无效", group.name));
        }
        if group.members.len() > 128
            || group.members.iter().any(|member| {
                member.trim().is_empty() || member.chars().any(|c| c.is_control() || c == ',')
            })
        {
            return Err(format!("策略组「{}」的成员列表无效", group.name));
        }
    }
    validate_policy(&settings.default_policy, &group_names, "默认策略")?;
    for group in settings
        .proxy_groups
        .iter()
        .chain(&settings.imported_proxy_groups)
    {
        for member in &group.members {
            validate_policy(
                member,
                &group_names,
                &format!("策略组「{}」的成员", group.name),
            )?;
        }
    }
    validate_group_cycles(settings)?;
    for rule in &settings.rule_providers {
        validate_name(&rule.name)?;
        if !names.insert(rule.name.to_ascii_lowercase()) {
            return Err(format!("规则源名称重复：{}", rule.name));
        }
        validate_http_url(&rule.url)?;
        if !matches!(rule.behavior.as_str(), "domain" | "ipcidr" | "classical") {
            return Err(format!("规则源「{}」的 behavior 无效", rule.name));
        }
        if !matches!(rule.format.as_str(), "yaml" | "text" | "mrs") {
            return Err(format!("规则源「{}」的格式无效", rule.name));
        }
        validate_policy(
            &rule.policy,
            &group_names,
            &format!("规则源「{}」的策略", rule.name),
        )?;
        if !(1..=168).contains(&rule.update_interval_hours) {
            return Err(format!("规则源「{}」更新间隔应为 1–168 小时", rule.name));
        }
    }
    Ok(())
}

fn validate_group_cycles(settings: &MihomoSettings) -> Result<(), String> {
    fn visit<'a>(
        name: &'a str,
        groups: &std::collections::HashMap<&'a str, &'a ProxyGroup>,
        visiting: &mut std::collections::HashSet<&'a str>,
        visited: &mut std::collections::HashSet<&'a str>,
    ) -> Result<(), String> {
        if visited.contains(name) {
            return Ok(());
        }
        if !visiting.insert(name) {
            return Err(format!("策略组存在循环引用：{}", name));
        }
        if let Some(group) = groups.get(name) {
            for member in &group.members {
                if groups.contains_key(member.as_str()) {
                    visit(member, groups, visiting, visited)?;
                }
            }
        }
        visiting.remove(name);
        visited.insert(name);
        Ok(())
    }
    let groups: std::collections::HashMap<&str, &ProxyGroup> = settings
        .proxy_groups
        .iter()
        .chain(&settings.imported_proxy_groups)
        .map(|group| (group.name.as_str(), group))
        .collect();
    let mut visiting = std::collections::HashSet::new();
    let mut visited = std::collections::HashSet::new();
    for name in groups.keys() {
        visit(name, &groups, &mut visiting, &mut visited)?;
    }
    Ok(())
}

#[cfg(test)]
fn render_config(settings: &MihomoSettings) -> Result<Vec<u8>, String> {
    render_config_with_quanx(settings, &[])
}

fn settings_without_quanx(settings: &MihomoSettings) -> MihomoSettings {
    let disabled: std::collections::HashSet<&str> = settings
        .imported_proxy_groups
        .iter()
        .map(|group| group.name.as_str())
        .collect();
    let fallback = |policy: &str| {
        if disabled.contains(policy) {
            "PROXY".to_string()
        } else {
            policy.to_string()
        }
    };
    let mut effective = settings.clone();
    effective.default_policy = fallback(&settings.default_policy);
    for group in &mut effective.proxy_groups {
        let mut seen = std::collections::HashSet::new();
        group.members = group
            .members
            .iter()
            .map(|member| fallback(member))
            .filter(|member| seen.insert(member.clone()))
            .collect();
    }
    for provider in &mut effective.rule_providers {
        provider.policy = fallback(&provider.policy);
    }
    effective.imported_proxy_groups.clear();
    effective
}

fn render_config_with_quanx(
    settings: &MihomoSettings,
    quanx_rules: &[String],
) -> Result<Vec<u8>, String> {
    validate_settings(settings)?;
    // Keep saved references intact while the import is paused. Only the
    // effective configuration falls back, so enabling it restores every link.
    let effective;
    let settings = if settings.quanx_enabled {
        settings
    } else {
        effective = settings_without_quanx(settings);
        &effective
    };
    let mut proxy_providers = Map::new();
    for provider in &settings.proxy_providers {
        proxy_providers.insert(
            provider.name.clone(),
            json!({
                "type": "http",
                "url": provider.url,
                "path": format!("./proxy_providers/{}.yaml", provider.name),
                "interval": provider.update_interval_minutes * 60,
                "health-check": {
                    "enable": true,
                    "lazy": true,
                    "url": "http://www.gstatic.com/generate_204",
                    "interval": 600
                }
            }),
        );
    }

    let mut rule_providers = Map::new();
    let blocking = crate::blocking::compile(&settings.blocking)?;
    let mut rules: Vec<Value> = blocking.rules.iter().cloned().map(Value::String).collect();
    let mut expanded_quanx_rules = Vec::new();
    if settings.quanx_enabled {
        let mut seen_expanded = std::collections::HashSet::new();
        for rule in quanx_rules {
            for expanded in expand_slim_geo_rule(rule) {
                if seen_expanded.insert(expanded.clone()) {
                    expanded_quanx_rules.push(expanded.clone());
                    rules.push(Value::String(expanded));
                }
            }
        }
    }
    for rule in settings.rule_providers.iter().filter(|rule| rule.enabled) {
        rule_providers.insert(
            rule.name.clone(),
            json!({
                "type": "http",
                "url": rule.url,
                "path": format!("./rule_providers/{}.{}", rule.name, rule.format),
                "interval": rule.update_interval_hours * 3600,
                "behavior": rule.behavior,
                "format": rule.format
            }),
        );
        rules.push(Value::String(format!(
            "RULE-SET,{},{},no-resolve",
            rule.name, rule.policy
        )));
    }
    if settings.route_cn_direct {
        rules.push(Value::String("GEOIP,CN,DIRECT,no-resolve".into()));
    }
    rules.push(Value::String(format!("MATCH,{}", settings.default_policy)));

    let provider_names: Vec<String> = settings
        .proxy_providers
        .iter()
        .map(|p| p.name.clone())
        .collect();
    let proxy_group = if provider_names.is_empty() {
        json!({"name":"PROXY","type":"select","proxies":["DIRECT"]})
    } else {
        json!({"name":"PROXY","type":"select","use":provider_names,"empty-fallback":"REJECT"})
    };
    let mut proxy_groups = vec![proxy_group];
    for group in settings
        .proxy_groups
        .iter()
        .chain(&settings.imported_proxy_groups)
    {
        let mut rendered = if group.group_type == "select" {
            json!({
                "name": group.name,
                "type": group.group_type,
                "empty-fallback": "REJECT"
            })
        } else {
            json!({
                "name": group.name,
                "type": group.group_type,
                "empty-fallback": "REJECT",
                "lazy": true,
                "url": "https://www.gstatic.com/generate_204",
                "interval": 600
            })
        };
        if !provider_names.is_empty() {
            rendered["use"] = json!(provider_names);
        }
        if !group.members.is_empty() {
            rendered["proxies"] = json!(group.members);
        } else if provider_names.is_empty() {
            rendered["proxies"] = json!(["DIRECT"]);
        }
        if !group.filter.is_empty() {
            rendered["filter"] = json!(group.filter);
        }
        proxy_groups.push(rendered);
    }
    let effective_enhanced_mode = if settings.hardware_direct_offload {
        "fake-ip"
    } else {
        settings.dns.enhanced_mode.as_str()
    };
    let mut dns_obj = json!({
        "enable": true,
        "listen": format!("0.0.0.0:{}", settings.dns_port),
        "ipv6": false,
        "enhanced-mode": effective_enhanced_mode,
        "fake-ip-range": "198.18.0.1/16",
        "use-hosts": true,
        "respect-rules": settings.dns.respect_rules,
        "default-nameserver": settings.dns.default_nameserver,
        "proxy-server-nameserver": settings.dns.proxy_server_nameserver,
        "nameserver": settings.dns.nameserver,
        "fallback": settings.dns.fallback
    });
    if settings.hardware_direct_offload {
        let rule_filter = build_hardware_offload_fake_ip_filter(
            settings,
            &blocking,
            &expanded_quanx_rules,
        );
        dns_obj["fake-ip-filter-mode"] = json!("rule");
        dns_obj["fake-ip-filter"] = json!(rule_filter);
    } else {
        let mut fake_ip_filter = vec![
            "*.lan".to_string(),
            "*.local".to_string(),
            "localhost".to_string(),
        ];
        fake_ip_filter.extend(blocking.fake_ip_filter);
        dns_obj["fake-ip-filter"] = json!(fake_ip_filter);
    }
    let config = json!({
        "mixed-port": settings.mixed_port,
        "redir-port": settings.redir_port,
        "allow-lan": true,
        "bind-address": "*",
        "authentication": if settings.proxy_username.is_empty() { Vec::<String>::new() } else { vec![format!("{}:{}", settings.proxy_username, settings.proxy_password)] },
        "skip-auth-prefixes": ["127.0.0.0/8", "::1/128"],
        "mode": "rule",
        "log-level": "warning",
        "ipv6": false,
        "find-process-mode": "off",
        "tcp-concurrent": true,
        "unified-delay": true,
        "keep-alive-interval": 30,
        "geodata-mode": false,
        "geox-url": {
            "mmdb": "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/country-lite.mmdb"
        },
        "geo-auto-update": settings.geo_auto_update,
        "geo-update-interval": settings.geo_update_interval_hours,
        "geodata-loader": "memconservative",
        "profile": {"store-selected": true, "store-fake-ip": effective_enhanced_mode == "fake-ip"},
        "hosts": blocking.hosts,
        "sniffer": {
            "enable": true,
            "sniff": {
                "HTTP": {"ports": [80, "8080-8880"], "override-destination": true},
                "TLS": {"ports": [443, 8443]},
                "QUIC": {"ports": [443, 8443]}
            }
        },
        "dns": dns_obj,
        "proxy-providers": Value::Object(proxy_providers),
        "rule-providers": Value::Object(rule_providers),
        "proxy-groups": proxy_groups,
        "rules": rules
    });
    serde_json::to_vec_pretty(&config).map_err(|e| e.to_string())
}

const BUILTIN_CN_DIRECT_SUFFIXES: &[&str] = &[
    "cn",
    "qq.com",
    "gtimg.com",
    "tencent.com",
    "myqcloud.com",
    "qcloud.com",
    "wechat.com",
    "weixin.com",
    "bilibili.com",
    "hdslb.com",
    "bilivideo.com",
    "biliapi.net",
    "biliapi.com",
    "taobao.com",
    "tmall.com",
    "alicdn.com",
    "aliyun.com",
    "aliyuncs.com",
    "alipay.com",
    "alipayobjects.com",
    "amap.com",
    "baidu.com",
    "bdstatic.com",
    "baidupcs.com",
    "bdimg.com",
    "bcebos.com",
    "jd.com",
    "360buyimg.com",
    "jdcloud.com",
    "douyin.com",
    "douyincdn.com",
    "douyinpic.com",
    "douyinvod.com",
    "bytedance.com",
    "byteimg.com",
    "bytedns.net",
    "pstatp.com",
    "toutiao.com",
    "snssdk.com",
    "ixigua.com",
    "kuaishou.com",
    "kwimgs.com",
    "yximgs.com",
    "weibo.com",
    "sina.com",
    "163.com",
    "126.net",
    "netease.com",
    "mi.com",
    "xiaomi.com",
    "xiaomi.net",
    "miui.com",
    "huawei.com",
    "hicloud.com",
    "dbankcdn.com",
    "iqiyi.com",
    "qiyipic.com",
    "youku.com",
    "ykimg.com",
    "mgtv.com",
    "zhihu.com",
    "zhimg.com",
    "xiaohongshu.com",
    "xhscdn.com",
    "meituan.com",
    "meituan.net",
    "dianping.com",
    "pinduoduo.com",
    "yangkeduo.com",
    "pddpic.com",
    "steamcontent.com",
    "steamserver.net",
    "dl.steam.clngaa.com",
    "xz.pphimalayanrt.com",
    "st.dl.eccdnx.com",
    "st.dl.bscstorage.net",
    "st.dl.pinyuncloud.com",
    "cdn-apple.com",
    "icloud-content.com",
    "douyu.com",
    "huya.com",
    "msstatic.com",
    "115.com",
    "aliyundrive.com",
    "alipan.com",
    "xunlei.com",
    "sandai.net",
    "ctfile.com",
    "dingtalk.com",
];

fn map_domain_rule_to_fake_ip_filter(rule: &str) -> Option<String> {
    let mut parts = rule.split(',');
    let rule_type = parts.next()?.trim();
    let payload = parts.next()?.trim();
    let policy = parts.next()?.trim();
    if payload.is_empty() || policy.is_empty() {
        return None;
    }
    if !matches!(
        rule_type,
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-REGEX" | "DOMAIN-WILDCARD"
    ) {
        return None;
    }
    let action = if policy.eq_ignore_ascii_case("DIRECT") {
        "real-ip"
    } else {
        "fake-ip"
    };
    Some(format!("{rule_type},{payload},{action}"))
}

/// Build Scheme-B rule-based `dns.fake-ip-filter` for hardware direct offload:
/// - Local / NTP / connectivity / DNS-zero domains -> `real-ip`
/// - Blocking REJECT rules -> `fake-ip` (so blocked domains still enter core)
/// - User QX & enabled domain/classical rule-providers -> `DIRECT` maps to `real-ip`, others to `fake-ip`
/// - Built-in high-bandwidth CN & CDN domains (when `route_cn_direct` is on) -> `real-ip` (hardware FFE)
/// - Unmatched fallback -> `MATCH,fake-ip` (or `MATCH,real-ip` if `default_policy` is `DIRECT`)
fn build_hardware_offload_fake_ip_filter(
    settings: &MihomoSettings,
    blocking: &crate::blocking::CompiledBlocking,
    expanded_quanx_rules: &[String],
) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut push = |entry: String| {
        if seen.insert(entry.clone()) {
            out.push(entry);
        }
    };

    for entry in [
        "DOMAIN-SUFFIX,lan,real-ip",
        "DOMAIN-SUFFIX,local,real-ip",
        "DOMAIN,localhost,real-ip",
        "DOMAIN-SUFFIX,home.arpa,real-ip",
        "DOMAIN-SUFFIX,msftconnecttest.com,real-ip",
        "DOMAIN-SUFFIX,msftncsi.com,real-ip",
        "DOMAIN-SUFFIX,ntp.org,real-ip",
        "DOMAIN,time.apple.com,real-ip",
        "DOMAIN,time.windows.com,real-ip",
        "DOMAIN,time.android.com,real-ip",
    ] {
        push(entry.to_string());
    }

    for entry in &blocking.fake_ip_filter {
        let trimmed = entry.trim();
        if let Some(suffix) = trimmed.strip_prefix('.') {
            if !suffix.is_empty() {
                push(format!("DOMAIN-WILDCARD,*.{suffix},real-ip"));
            }
        } else if !trimmed.is_empty() {
            push(format!("DOMAIN,{trimmed},real-ip"));
        }
    }

    for rule in &blocking.rules {
        if let Some(mapped) = map_domain_rule_to_fake_ip_filter(rule) {
            push(mapped);
        }
    }

    for rule in expanded_quanx_rules {
        if let Some(mapped) = map_domain_rule_to_fake_ip_filter(rule) {
            push(mapped);
        }
    }

    for provider in settings.rule_providers.iter().filter(|r| r.enabled) {
        if !matches!(provider.behavior.as_str(), "domain" | "classical") {
            continue;
        }
        let action = if provider.policy.eq_ignore_ascii_case("DIRECT") {
            "real-ip"
        } else {
            "fake-ip"
        };
        push(format!("RULE-SET,{},{action}", provider.name));
    }

    if settings.route_cn_direct {
        for suffix in BUILTIN_CN_DIRECT_SUFFIXES {
            push(format!("DOMAIN-SUFFIX,{suffix},real-ip"));
        }
    }

    let fallback_action = if settings.default_policy.eq_ignore_ascii_case("DIRECT") {
        "real-ip"
    } else {
        "fake-ip"
    };
    push(format!("MATCH,{fallback_action}"));
    out
}

fn validate_dns(dns: &DnsSettings) -> Result<(), String> {
    if !matches!(dns.enhanced_mode.as_str(), "redir-host" | "fake-ip") {
        return Err("DNS 模式应为 redir-host 或 fake-ip".into());
    }
    for (label, entries, required) in [
        ("上游 DNS", &dns.nameserver, true),
        ("引导 DNS", &dns.default_nameserver, true),
        ("节点域名 DNS", &dns.proxy_server_nameserver, true),
        ("备用 DNS", &dns.fallback, false),
    ] {
        if (required && entries.is_empty()) || entries.len() > 16 {
            return Err(format!("{}需要 1–16 个地址（备用可为空）", label));
        }
        for entry in entries {
            if entry.trim().is_empty() || entry.len() > 1024 || entry.chars().any(char::is_control)
            {
                return Err(format!("{}地址无效", label));
            }
        }
    }
    Ok(())
}

fn validate_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 32
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    {
        return Err(format!(
            "名称「{}」仅可含 1–32 位英文字母、数字、下划线或短横线",
            name
        ));
    }
    Ok(())
}

fn validate_group_name(name: &str) -> Result<(), String> {
    if name.trim().is_empty()
        || name.chars().count() > 64
        || name.chars().any(|c| c.is_control() || c == ',')
    {
        return Err("策略组名称不能为空、不能超过 64 个字符，也不能包含逗号或控制字符".into());
    }
    Ok(())
}

fn validate_policy(
    policy: &str,
    group_names: &std::collections::HashSet<String>,
    label: &str,
) -> Result<(), String> {
    if ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"].contains(&policy)
        || group_names.contains(policy)
    {
        Ok(())
    } else {
        Err(format!("{}「{}」没有对应的策略组", label, policy))
    }
}

fn validate_http_url(url: &str) -> Result<(), String> {
    let parsed = reqwest::Url::parse(url);
    let authority = url.split_once("://").map(|(_, rest)| rest).unwrap_or("");
    if !(url.starts_with("https://") || url.starts_with("http://"))
        || authority.is_empty()
        || authority.starts_with('/')
        || authority.starts_with('\\')
        || url.chars().any(|c| c.is_control() || c.is_whitespace())
        || !parsed.as_ref().is_ok_and(|parsed| {
            matches!(parsed.scheme(), "http" | "https")
                && parsed.host_str().is_some_and(|host| !host.is_empty())
        })
    {
        return Err("订阅和规则地址必须是完整的 HTTP/HTTPS URL".into());
    }
    Ok(())
}

fn parse_hhmm(value: &str) -> Option<u32> {
    if value.len() != 5
        || value.as_bytes().get(2) != Some(&b':')
        || !value.as_bytes()[..2].iter().all(u8::is_ascii_digit)
        || !value.as_bytes()[3..].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let (hour, minute) = value.split_once(':')?;
    let hour: u32 = hour.parse().ok()?;
    let minute: u32 = minute.parse().ok()?;
    if hour < 24 && minute < 60 {
        Some(hour * 60 + minute)
    } else {
        None
    }
}

fn daily_restart_due(enabled: bool, time: &str, now_unix: u64, last_day: Option<u64>) -> bool {
    if !enabled {
        return false;
    }
    let (day, minute) = beijing_day_minute(now_unix);
    parse_hhmm(time) == Some(minute) && last_day != Some(day)
}

fn normalize_github_rule_urls(settings: &mut MihomoSettings) {
    settings.quanx_config_url = quanx::normalize_github_url(settings.quanx_config_url.trim());
    for provider in &mut settings.rule_providers {
        provider.url = quanx::normalize_github_url(provider.url.trim());
    }
}

fn beijing_day_minute(now_unix: u64) -> (u64, u32) {
    let local = now_unix.saturating_add(BEIJING_OFFSET_SECS);
    (local / 86_400, ((local % 86_400) / 60) as u32)
}

// Never persist raw core output: provider URLs, credentials and destinations
// may be included in diagnostics. Drain both pipes with bounded line buffers
// and retain only a small set of useful, fixed error categories.
fn capture_core_diagnostics(
    mut reader: impl AsyncRead + Send + Unpin + 'static,
    diagnostics: Arc<Mutex<Vec<&'static str>>>,
    active: Arc<AtomicBool>,
) {
    tokio::spawn(async move {
        let mut chunk = [0u8; 1024];
        let mut line = Vec::with_capacity(1024);
        let mut oversized = false;
        loop {
            let count = match reader.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(count) => count,
            };
            if !active.load(Ordering::Relaxed) {
                if !line.is_empty() {
                    line.clear();
                    line.shrink_to_fit();
                }
                continue;
            }
            for byte in &chunk[..count] {
                if *byte == b'\n' {
                    if !oversized {
                        record_core_diagnostic(&line, &diagnostics);
                    }
                    line.clear();
                    oversized = false;
                } else if line.len() < 4096 {
                    line.push(*byte);
                } else {
                    oversized = true;
                }
            }
        }
        if active.load(Ordering::Relaxed) && !oversized && !line.is_empty() {
            record_core_diagnostic(&line, &diagnostics);
        }
    });
}

fn record_core_diagnostic(line: &[u8], diagnostics: &Mutex<Vec<&'static str>>) {
    // Diagnostic categories are ASCII markers. Match directly in the bounded
    // byte buffer so malformed core output does not allocate a lowercase copy.
    let category = if contains_ascii_case_insensitive(line, b"address already in use") {
        "监听端口已被占用"
    } else if contains_ascii_case_insensitive(line, b"permission denied") {
        "核心文件或监听权限不足"
    } else if contains_ascii_case_insensitive(line, b"no such file") {
        "核心所需文件缺失"
    } else if contains_ascii_case_insensitive(line, b"panic:")
        || contains_ascii_case_insensitive(line, b"fatal error:")
    {
        "核心发生内部异常"
    } else if (contains_ascii_case_insensitive(line, b"error")
        || contains_ascii_case_insensitive(line, b"failed"))
        && (contains_ascii_case_insensitive(line, b"config")
            || contains_ascii_case_insensitive(line, b"parse")
            || contains_ascii_case_insensitive(line, b"rule"))
    {
        "核心配置或规则加载失败"
    } else {
        return;
    };
    let mut saved = diagnostics.lock().unwrap();
    if saved.len() < 8 && !saved.contains(&category) {
        saved.push(category);
        eprintln!("[mihomo] core diagnostic: {category}");
    }
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

enum CoreReadyChild<'a> {
    Managed(&'a AsyncMutex<Option<Child>>),
    #[cfg(test)]
    Borrowed(&'a mut Child),
}

impl CoreReadyChild<'_> {
    async fn try_wait(&mut self) -> Result<Option<std::process::ExitStatus>, String> {
        match self {
            Self::Managed(children) => children
                .lock()
                .await
                .as_mut()
                .ok_or_else(|| "核心进程已退出或停止".to_string())?
                .try_wait()
                .map_err(|error| error.to_string()),
            #[cfg(test)]
            Self::Borrowed(child) => child.try_wait().map_err(|error| error.to_string()),
        }
    }
}

#[cfg(test)]
async fn wait_core_ready(
    child: &mut Child,
    settings: &MihomoSettings,
    controller: &Path,
    diagnostics: &Mutex<Vec<&'static str>>,
    timeout: Duration,
) -> Result<(), String> {
    wait_core_ready_for(
        CoreReadyChild::Borrowed(child),
        settings,
        controller,
        diagnostics,
        timeout,
    )
    .await
}

async fn wait_core_ready_for(
    mut child: CoreReadyChild<'_>,
    settings: &MihomoSettings,
    controller: &Path,
    diagnostics: &Mutex<Vec<&'static str>>,
    timeout: Duration,
) -> Result<(), String> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .unix_socket(controller)
        .timeout(Duration::from_millis(350))
        .build()
        .map_err(|_| "无法创建核心就绪探测".to_string())?;
    let deadline = tokio::time::Instant::now() + timeout;
    // Retain one log subscription across listener polling attempts. Core
    // providers may still be initializing while every port already accepts.
    let running_probe = probe_core_running(&client, settings.mixed_port, timeout);
    tokio::pin!(running_probe);
    let mut running_ready = false;
    let mut missing = "控制接口、代理引擎初始化及 DNS 监听器";
    loop {
        if let Some(status) = child.try_wait().await? {
            let safe = diagnostics.lock().unwrap().join("；");
            return Err(format!(
                "Mihomo 启动后退出：{status}{}",
                if safe.is_empty() {
                    String::new()
                } else {
                    format!("（{safe}）")
                }
            ));
        }
        let probe = async {
            let controller_probe = async {
                let Ok(response) = client.get("http://localhost/version").send().await else {
                    return false;
                };
                if !response.status().is_success() {
                    return false;
                }
                // A valid HTTP response proves the local API is accepting
                // work; its version body is unnecessary for readiness.
                true
            };
            let mixed_probe = async {
                if !running_ready {
                    running_ready = (&mut running_probe).await;
                }
                running_ready
            };
            let listeners_probe = async {
                // These listeners are always emitted by render_config. DNS
                // TCP and UDP must both be active before LAN redirection.
                let (redir, dns_tcp) = tokio::join!(
                    TcpStream::connect(("127.0.0.1", settings.redir_port)),
                    TcpStream::connect(("127.0.0.1", settings.dns_port)),
                );
                redir.is_ok() && dns_tcp.is_ok()
            };
            let dns_probe = async {
                let Ok(socket) = UdpSocket::bind(("127.0.0.1", 0)).await else {
                    return false;
                };
                if socket
                    .connect(("127.0.0.1", settings.dns_port))
                    .await
                    .is_err()
                {
                    return false;
                }
                // Empty question is deliberately answered FORMERR locally by
                // the DNS server. It verifies UDP without an upstream query,
                // invented host records or changes to the user's rules.
                let query = [0x7a, 0x91, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                if socket.send(&query).await.is_err() {
                    return false;
                }
                let mut answer = [0u8; 512];
                matches!(socket.recv(&mut answer).await, Ok(n) if n >= 12
                    && answer[..2] == query[..2] && answer[2] & 0x80 != 0)
            };
            tokio::join!(controller_probe, mixed_probe, listeners_probe, dns_probe)
        };
        let attempt_end = (tokio::time::Instant::now() + Duration::from_millis(400)).min(deadline);
        if let Ok((controller, mixed, listeners, dns)) =
            tokio::time::timeout_at(attempt_end, probe).await
        {
            if controller && mixed && listeners && dns {
                if child.try_wait().await?.is_none() {
                    return Ok(());
                }
                continue;
            }
            missing = if !controller {
                "控制接口"
            } else if !mixed {
                "代理引擎初始化（含订阅与规则源）"
            } else if !listeners {
                "透明代理或 DNS TCP 监听器"
            } else {
                "DNS UDP 监听器"
            };
        }
        if tokio::time::Instant::now() >= deadline {
            let safe = diagnostics.lock().unwrap().join("；");
            return Err(format!(
                "Mihomo 启动就绪超时（{missing}），尚未启用透明接管{}",
                if safe.is_empty() {
                    String::new()
                } else {
                    format!("；{safe}")
                }
            ));
        }
        tokio::time::sleep_until(
            (tokio::time::Instant::now() + Duration::from_millis(100)).min(deadline),
        )
        .await;
    }
}

// The controller and listeners become available before provider initialization.
// A SOCKS greeting alone therefore cannot prove that the tunnel is Running.
// This deliberately invalid target is normalized to an empty host by the
// pinned core. Only Running accepts external SOCKS connections far enough to
// report invalid metadata; that check precedes DNS, rules and outbound dialing.
// Subscribe through the structured controller API: events are published even
// when stdout logging is silent, and no raw log text is retained or persisted.
async fn probe_core_running(client: &reqwest::Client, mixed_port: u16, timeout: Duration) -> bool {
    let source_ports = Mutex::new(Vec::new());
    let read_marker = async {
        loop {
            let response = client
                .get("http://localhost/logs?level=warning&format=structured")
                .timeout(timeout)
                .send()
                .await;
            if let Ok(mut response) = response {
                if response.status().is_success() {
                    let mut line = Vec::with_capacity(1024);
                    let mut oversized = false;
                    while let Ok(Some(chunk)) = response.chunk().await {
                        for byte in chunk {
                            if byte == b'\n' {
                                if !oversized
                                    && running_probe_marker(&line, &source_ports.lock().unwrap())
                                {
                                    return true;
                                }
                                line.clear();
                                oversized = false;
                            } else if line.len() < 4096 {
                                line.push(byte);
                            } else {
                                oversized = true;
                            }
                        }
                    }
                }
            }
            // Refused connections are expected before the local controller
            // socket is created. A failed/closed stream may be retried.
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let send_probes = async {
        loop {
            send_running_probe(mixed_port, Some(&source_ports)).await;
            // The log endpoint flushes its headers only on the first event.
            // Retry the local probe to cover subscription establishment races.
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let ready = tokio::select! {
        ready = read_marker => ready,
        _ = send_probes => false,
    };
    if ready {
        // The pinned HTTP log handler notices peer closure on a later write.
        // Two local events retire its buffered writer and subscription now,
        // instead of retaining them until another production warning arrives.
        for _ in 0..2 {
            send_running_probe(mixed_port, None).await;
        }
    }
    ready
}

async fn send_running_probe(mixed_port: u16, source_ports: Option<&Mutex<Vec<u16>>>) {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", mixed_port)).await else {
        return;
    };
    if stream.write_all(&[5, 1, 0]).await.is_err() {
        return;
    }
    let mut hello = [0; 2];
    if stream.read_exact(&mut hello).await.is_err() || hello != [5, 0] {
        return;
    }
    if let (Some(source_ports), Ok(source)) = (source_ports, stream.local_addr()) {
        let mut ports = source_ports.lock().unwrap();
        if ports.len() == 16 {
            ports.remove(0);
        }
        ports.push(source.port());
    }
    // CONNECT domain ".", port 0: valid SOCKS framing, invalid metadata.
    // It cannot reach a resolver, rules or an outbound, even in Running.
    if stream
        .write_all(&[5, 1, 0, 3, 1, b'.', 0, 0])
        .await
        .is_err()
    {
        return;
    }
    let mut answer = [0; 10];
    if stream.read_exact(&mut answer).await.is_ok() {
        // EOF follows metadata processing, not merely the SOCKS handshake.
        let _ = stream.read(&mut [0u8; 1]).await;
    }
}

fn running_probe_marker(line: &[u8], source_ports: &[u16]) -> bool {
    let Ok(event) = serde_json::from_slice::<Value>(line) else {
        return false;
    };
    let Some(message) = event.get("message").and_then(Value::as_str) else {
        return false;
    };
    matches!(
        event.get("level").and_then(Value::as_str),
        Some("warn" | "warning")
    ) && message.starts_with("[Metadata] not valid: &constant.Metadata{NetWork:0, Type:3, ")
        && message.contains(", DstPort:0x0, ")
        && message.contains(r#", Host:"", "#)
        && source_ports
            .iter()
            .any(|port| message.contains(&format!(", SrcPort:0x{port:x}, ")))
}

fn ad_rules_file_path(settings: &MihomoSettings) -> PathBuf {
    Path::new(&settings.data_dir)
        .join("rule_providers")
        .join(AD_RULE_FILE_NAME)
}

fn load_valid_ad_rules(path: &Path) -> Option<ad_rules::ParsedAdRules> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > ad_rules::MAX_DOWNLOAD_BYTES as u64
    {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    ad_rules::parse_payload(&bytes).ok()
}

fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {}", parent.display(), e))?;
    }
    let tmp = path.with_extension("tmp");
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("write {}: {}", tmp.display(), e))?;
    file.write_all(bytes)
        .map_err(|e| format!("write {}: {}", tmp.display(), e))?;
    file.sync_all()
        .map_err(|e| format!("sync {}: {}", tmp.display(), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("protect {}: {}", tmp.display(), e))?;
    }
    fs::rename(&tmp, path).map_err(|e| format!("activate {}: {}", path.display(), e))
}

async fn terminate_core(
    process: &mut Child,
    grace: Duration,
    kill_wait: Duration,
) -> Result<(), String> {
    if process
        .try_wait()
        .map_err(|error| format!("核对核心退出状态失败：{error}"))?
        .is_some()
    {
        return Ok(());
    }
    if let Some(pid) = process.id() {
        let result = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
        if result != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(format!("请求核心退出失败：{error}"));
            }
        }
    }
    match tokio::time::timeout(grace, process.wait()).await {
        Ok(Ok(_)) => return Ok(()),
        Ok(Err(error)) => return Err(format!("等待核心退出失败：{error}")),
        Err(_) => {}
    }
    process
        .start_kill()
        .map_err(|error| format!("强制停止核心失败：{error}"))?;
    match tokio::time::timeout(kill_wait, process.wait()).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(error)) => Err(format!("确认核心终止失败：{error}")),
        Err(_) => Err("核心停止超时，已保留进程状态，未继续切换配置".into()),
    }
}

fn collect_recovery_error(errors: &mut Vec<String>, stage: &str, result: Result<(), String>) {
    if let Err(error) = result {
        errors.push(format!("{stage}：{error}"));
    }
}

fn recovery_result(errors: Vec<String>) -> Result<(), String> {
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("；"))
    }
}

fn operation_recovery_error(error: String, restored: Result<(), String>) -> String {
    match restored {
        Ok(()) => error,
        Err(recovery) => format!("{error}；恢复未完成：{recovery}"),
    }
}

fn merge_operation_result(
    operation: Result<(), String>,
    access: Result<(), String>,
) -> Result<(), String> {
    match operation {
        Ok(()) => access,
        Err(error) => Err(operation_recovery_error(error, access)),
    }
}

fn restore_file(path: &Path, bytes: Option<&[u8]>) -> Result<(), String> {
    match bytes {
        Some(data) => write_private_atomic(path, data),
        None => match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(format!("移除待恢复文件失败：{error}")),
        },
    }
}

#[cfg(test)]
#[path = "mihomo_lifecycle_tests.rs"]
mod lifecycle_tests;

#[cfg(test)]
#[path = "mihomo_lan_tests.rs"]
mod lan_tests;

#[cfg(test)]
#[path = "mihomo_reliability_tests.rs"]
mod reliability_tests;

#[cfg(test)]
mod tests {
    use super::*;
    include!("settings_validation_audit_tests.rs");
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn quanx_fixture() -> (
        String,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let revision = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));
        let server_revision = Arc::clone(&revision);
        let server_requests = Arc::clone(&requests);
        let server_base = base.clone();
        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let revision = server_revision.load(Ordering::SeqCst);
                server_requests.fetch_add(1, Ordering::SeqCst);
                let base = server_base.clone();
                tokio::spawn(async move {
                    let mut request = [0u8; 4096];
                    let size = stream.read(&mut request).await.unwrap();
                    let request = String::from_utf8_lossy(&request[..size]);
                    let path = request.split_whitespace().nth(1).unwrap_or("");
                    let (status, body) = match path {
                        "/config" | "/config2" => ("200 OK", format!(
                            "[policy]\nstatic=AI,proxy,direct\nurl-latency-benchmark=香港节点,server-tag-regex=港|HK\n[filter_local]\nhost,local.example,direct\nfinal,AI\n[filter_remote]\n{base}/a,force-policy=AI,enabled=true\n{base}/b,enabled=true\n{base}/disabled,enabled=false\n[rewrite_remote]\n{base}/must-not-fetch\n"
                        )),
                        "/a" if revision == 2 => ("500 Broken", "failed".into()),
                        "/a" if revision == 3 => ("200 OK", "host-regex,([invalid,proxy\n".into()),
                        "/a" => {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            ("200 OK", format!("host-suffix,rev{revision}.example,proxy\nip-cidr,192.0.2.0/24,direct,no-resolve\nuser-agent,unsupported,reject\n"))
                        }
                        "/b" => ("200 OK", "host,ads.example,reject\n".into()),
                        _ => ("404 Missing", "not used".into()),
                    };
                    let response = format!("HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });
        (format!("{base}/config"), revision, requests, task)
    }

    fn temporary_home(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "meridian-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn temporary_manager(root: &Path) -> MihomoManager {
        // Application storage lives above the core directory. Keep that parent
        // unique too, and let each test remove its complete root after use.
        MihomoManager::new(root.join("mihomo"), "test-if-missing".into())
    }

    #[test]
    fn temporary_managers_do_not_share_application_database() {
        let first_root = temporary_home("database-isolation-first");
        let second_root = temporary_home("database-isolation-second");
        let first = temporary_manager(&first_root);
        let mut settings = first.settings();
        settings.proxy_groups.push(ProxyGroup {
            name: "AI".into(),
            group_type: "select".into(),
            filter: String::new(),
            members: vec!["DIRECT".into()],
        });
        storage::save_json(&first.database_path, "mihomo_settings", &settings).unwrap();

        let second = temporary_manager(&second_root);
        assert_ne!(first.database_path, second.database_path);
        assert!(first.database_path.starts_with(&first_root));
        assert!(second.database_path.starts_with(&second_root));
        assert!(second.settings().proxy_groups.is_empty());
        assert_eq!(
            temporary_manager(&first_root).settings().proxy_groups[0].name,
            "AI"
        );
        drop(first);
        drop(second);
        fs::remove_dir_all(first_root).unwrap();
        fs::remove_dir_all(second_root).unwrap();
    }

    #[tokio::test]
    async fn mihomo_program_path_remains_unset_until_configured() {
        let root = temporary_home("mihomo-path-unset");
        let home = root.join("mihomo");
        let initial = MihomoManager::new(&home, "test-if-missing".into());
        let mut legacy = initial.settings();
        legacy.binary_path = home.join("mihomo").to_string_lossy().into_owned();
        storage::save_json(&initial.database_path, "mihomo_settings", &legacy).unwrap();
        drop(initial);

        let manager = MihomoManager::new(&home, "test-if-missing".into());
        let settings = manager.settings();
        assert!(settings.binary_path.is_empty());
        validate_settings(&settings).unwrap();
        let error = manager.start_process().await.unwrap_err();
        assert!(error.contains("尚未设置 Mihomo 程序路径"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn proxy_auth_validation_and_view_do_not_expose_password() {
        let home = temporary_home("proxy-auth-view");
        let manager = temporary_manager(&home);
        let mut settings = manager.settings();
        settings.proxy_username = "test-user".into();
        settings.proxy_password = "Fixture-Password-12345".into();
        assert!(validate_settings(&settings).is_ok());
        let rendered: Value =
            serde_json::from_slice(&render_config_with_quanx(&settings, &[]).unwrap()).unwrap();
        assert_eq!(
            rendered["authentication"],
            json!(["test-user:Fixture-Password-12345"])
        );
        assert_eq!(
            rendered["skip-auth-prefixes"],
            json!(["127.0.0.0/8", "::1/128"])
        );
        *manager.settings.write().unwrap() = settings.clone();
        let view = manager.settings_view();
        assert_eq!(view["proxy_username"], "test-user");
        assert_eq!(view["proxy_password_configured"], true);
        assert!(view.get("proxy_password").is_none());
        assert!(!view.to_string().contains("Fixture-Password"));
        for (user, password) in [
            ("a", "Fixture-Password-12345"),
            ("name:injected", "Fixture-Password-12345"),
            ("test-user", "short123"),
            ("test-user", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            ("test-user", "Fixture-Password-12345\n"),
            ("", "Fixture-Password-12345"),
            ("test-user", ""),
        ] {
            settings.proxy_username = user.into();
            settings.proxy_password = password.into();
            assert!(validate_settings(&settings).is_err());
        }
        fs::remove_dir_all(home).unwrap();
    }

    #[tokio::test]
    async fn proxy_password_patch_preserves_secret_until_explicit_clear() {
        let home = temporary_home("proxy-auth-patch");
        let manager = temporary_manager(&home);
        manager
            .patch_settings(
                json!({"proxy_username":"test-user", "proxy_password":"Fixture-Password-12345"})
                    .as_object()
                    .unwrap()
                    .clone(),
            )
            .await
            .unwrap();
        manager
            .patch_settings(
                json!({"proxy_password":"", "daily_restart_time":"05:45"})
                    .as_object()
                    .unwrap()
                    .clone(),
            )
            .await
            .unwrap();
        assert_eq!(manager.settings().proxy_password, "Fixture-Password-12345");
        manager
            .patch_settings(
                json!({"dns": manager.settings().dns})
                    .as_object()
                    .unwrap()
                    .clone(),
            )
            .await
            .unwrap();
        assert_eq!(manager.settings().proxy_password, "Fixture-Password-12345");
        let reloaded = temporary_manager(&home);
        assert_eq!(reloaded.settings().proxy_password, "Fixture-Password-12345");
        assert!(manager
            .patch_settings(
                json!({"clear_proxy_password":"yes"})
                    .as_object()
                    .unwrap()
                    .clone()
            )
            .await
            .is_err());
        manager
            .patch_settings(
                json!({"clear_proxy_password":true})
                    .as_object()
                    .unwrap()
                    .clone(),
            )
            .await
            .unwrap();
        assert!(manager.settings().proxy_password.is_empty());
        assert!(manager.settings().proxy_username.is_empty());
        let rendered: Value =
            serde_json::from_slice(&fs::read(&manager.config_path).unwrap()).unwrap();
        assert_eq!(rendered["authentication"], json!([]));
        fs::remove_dir_all(home).unwrap();
    }

    #[tokio::test]
    async fn real_core_requires_http_and_socks_auth_except_router_loopback() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use tokio::net::TcpSocket;
        let Some(binary) = std::env::var_os("MIHOMO_TEST_BIN") else {
            return;
        };
        // No packet is sent: connecting a UDP socket only asks the local routing
        // table for an interface address. Loopback clients are intentionally exempt.
        let route = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        route.connect("192.0.2.1:9").unwrap();
        let source = route.local_addr().unwrap().ip();
        assert!(
            !source.is_loopback(),
            "real authentication test needs a non-loopback interface"
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = listener.local_addr().unwrap().port();
        let fixture = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let _ = stream.read(&mut [0u8; 4096]).await;
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nAUTH_OK").await;
                });
            }
        });
        let home = temporary_home("real-proxy-auth");
        let manager = MihomoManager::new(home.join("home"), "test-if-missing".into());
        let mut settings = manager.settings();
        let free_port = || {
            std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        };
        settings.binary_path = PathBuf::from(binary).to_string_lossy().into_owned();
        settings.data_dir = home.join("data").to_string_lossy().into_owned();
        settings.mixed_port = free_port();
        settings.redir_port = free_port();
        settings.dns_port = free_port();
        settings.route_cn_direct = false;
        settings.geo_auto_update = false;
        settings.default_policy = "DIRECT".into();
        settings.enabled = true;
        settings.proxy_username = "test-user".into();
        settings.proxy_password = "Fixture-Password-12345".into();
        manager.apply_settings(settings.clone()).await.unwrap(); // Runs the real core's -t.
        let address = std::net::SocketAddr::new(source, settings.mixed_port);
        async fn connect(
            source: std::net::IpAddr,
            target: std::net::SocketAddr,
        ) -> tokio::net::TcpStream {
            let socket = TcpSocket::new_v4().unwrap();
            socket.bind(std::net::SocketAddr::new(source, 0)).unwrap();
            tokio::time::timeout(Duration::from_secs(3), socket.connect(target))
                .await
                .unwrap()
                .unwrap()
        }
        for credentials in [
            None,
            Some("test-user:incorrect-password"),
            Some("test-user:Fixture-Password-12345"),
        ] {
            let mut stream = connect(source, address).await;
            let auth = credentials
                .map(|value| format!("Proxy-Authorization: Basic {}\r\n", STANDARD.encode(value)))
                .unwrap_or_default();
            stream.write_all(format!("GET http://127.0.0.1:{target_port}/ HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n{auth}Connection: close\r\n\r\n").as_bytes()).await.unwrap();
            let mut response = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
                .await
                .unwrap()
                .unwrap();
            let response = String::from_utf8_lossy(&response);
            if credentials == Some("test-user:Fixture-Password-12345") {
                assert!(
                    response.starts_with("HTTP/1.1 200"),
                    "authenticated HTTP proxy failed"
                );
                assert!(response.contains("AUTH_OK"));
            } else {
                assert!(
                    matches!(response.split_whitespace().nth(1), Some("407" | "403")),
                    "HTTP proxy did not reject missing or invalid credentials: {:?}",
                    response.lines().next()
                );
                assert!(!response.contains("AUTH_OK"));
            }
        }
        let mut stream = connect(source, address).await;
        stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut greeting = [0; 2];
        stream.read_exact(&mut greeting).await.unwrap();
        // Mihomo may demand username/password even if the client did not
        // advertise that method. In either case anonymous access is denied.
        assert_eq!(greeting[0], 5);
        assert!(matches!(greeting[1], 2 | 255));
        drop(stream);
        for password in ["incorrect-password", "Fixture-Password-12345"] {
            let mut stream = connect(source, address).await;
            stream.write_all(&[5, 1, 2]).await.unwrap();
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 2]);
            let mut auth = vec![1, settings.proxy_username.len() as u8];
            auth.extend(settings.proxy_username.as_bytes());
            auth.push(password.len() as u8);
            auth.extend(password.as_bytes());
            stream.write_all(&auth).await.unwrap();
            stream.read_exact(&mut greeting).await.unwrap();
            if password != "Fixture-Password-12345" {
                assert_ne!(greeting[1], 0, "SOCKS proxy accepted wrong credentials");
                continue;
            }
            assert_eq!(greeting, [1, 0]);
            let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
            request.extend(target_port.to_be_bytes());
            stream.write_all(&request).await.unwrap();
            let mut reply = [0; 4];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply[..3], &[5, 0, 0]);
            let remaining = match reply[3] {
                1 => 6,
                4 => 18,
                _ => panic!("unexpected SOCKS address"),
            };
            stream.read_exact(&mut vec![0; remaining]).await.unwrap();
            stream
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut response = String::new();
            tokio::time::timeout(Duration::from_secs(5), stream.read_to_string(&mut response))
                .await
                .unwrap()
                .unwrap();
            assert!(response.contains("AUTH_OK"));
        }
        let loopback = reqwest::Client::builder()
            .no_proxy()
            .proxy(
                reqwest::Proxy::http(format!("http://127.0.0.1:{}", settings.mixed_port)).unwrap(),
            )
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        assert_eq!(
            loopback
                .get(format!("http://127.0.0.1:{target_port}/"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "AUTH_OK"
        );
        let runtime = manager.runtime().await.unwrap();
        assert!(runtime.traffic.download_total >= 7);
        assert!(runtime.traffic.upload_total > 0);
        manager.shutdown().await;
        fixture.abort();
        fs::remove_dir_all(home).unwrap();
    }

    #[tokio::test]
    async fn quanx_refresh_preserves_order_updates_cache_and_rolls_back_download_failure() {
        let (url, revision, requests, server) = quanx_fixture().await;
        let home = temporary_home("qx-update");
        let manager = temporary_manager(&home);
        let mut settings = manager.settings();
        settings.route_cn_direct = false;
        settings.quanx_config_url = url;
        manager.apply_settings(settings).await.unwrap();
        manager.update_quanx(true).await.unwrap();
        assert_eq!(requests.load(Ordering::SeqCst), 3);
        let status = manager.status().await;
        assert_eq!(status.quanx_imported_rule_count, 4);
        assert_eq!(status.quanx_skipped_rule_count, 1);
        let config: Value =
            serde_json::from_slice(&fs::read(&manager.config_path).unwrap()).unwrap();
        assert_eq!(config["rules"][0], "DOMAIN,local.example,DIRECT");
        assert_eq!(config["rules"][1], "DOMAIN-SUFFIX,rev0.example,AI");
        assert_eq!(config["rules"][2], "IP-CIDR,192.0.2.0/24,AI,no-resolve");
        assert_eq!(config["rules"][3], "DOMAIN,ads.example,REJECT");
        assert_eq!(config["rules"][4], "MATCH,AI");
        assert_eq!(manager.settings().imported_proxy_groups.len(), 2);

        // A new manager must use the persisted rules without requesting the network.
        let reloaded = temporary_manager(&home);
        assert_eq!(reloaded.quanx_cache().rules, manager.quanx_cache().rules);
        assert_eq!(reloaded.settings().default_policy, "AI");
        manager.update_quanx(false).await.unwrap();
        assert_eq!(requests.load(Ordering::SeqCst), 3);

        let mut settings = manager.settings();
        settings.quanx_auto_update = true;
        manager.apply_settings(settings).await.unwrap();
        manager.update_quanx(false).await.unwrap();
        assert_eq!(requests.load(Ordering::SeqCst), 3);
        revision.store(1, Ordering::SeqCst);
        manager.quanx_cache.write().unwrap().last_updated_unix = Some(unix_now() - 25 * 3600);
        *manager.quanx_last_attempt.lock().unwrap() = None;
        manager.update_quanx(false).await.unwrap();
        assert!(manager.quanx_cache().rules[1].contains("rev1.example"));

        let previous_config = fs::read(&manager.config_path).unwrap();
        let previous_cache_rules = manager.quanx_cache().rules;
        let previous_cache_source = manager.quanx_cache().source_url;
        revision.store(2, Ordering::SeqCst);
        assert!(manager.update_quanx(true).await.is_err());
        assert_eq!(fs::read(&manager.config_path).unwrap(), previous_config);
        let restored_cache = manager.quanx_cache();
        assert_eq!(restored_cache.rules, previous_cache_rules);
        assert_eq!(restored_cache.source_url, previous_cache_source);
        assert!(!manager.status().await.quanx_last_error.is_empty());

        // Clearing the URL removes imported rules and fixes their default policy reference.
        let mut settings = manager.settings();
        settings.quanx_config_url.clear();
        settings.quanx_auto_update = false;
        manager.apply_settings(settings).await.unwrap();
        assert!(manager.quanx_cache().rules.is_empty());
        assert!(manager.settings().imported_proxy_groups.is_empty());
        assert_eq!(manager.settings().default_policy, "PROXY");
        server.abort();
        fs::remove_dir_all(&home).unwrap();
    }

    #[tokio::test]
    async fn quanx_new_source_refreshes_immediately_and_manual_group_override_can_be_removed() {
        let (url, revision, requests, server) = quanx_fixture().await;
        let home = temporary_home("qx-source-change");
        let manager = temporary_manager(&home);
        let mut settings = manager.settings();
        settings.route_cn_direct = false;
        settings.quanx_config_url = url;
        settings.quanx_auto_update = true;
        manager.apply_settings(settings).await.unwrap();
        manager.update_quanx(false).await.unwrap();
        assert_eq!(requests.load(Ordering::SeqCst), 3);

        let mut settings = manager.settings();
        settings.quanx_config_url.push('2');
        settings.proxy_groups.push(ProxyGroup {
            name: "AI".into(),
            group_type: "fallback".into(),
            filter: String::new(),
            members: vec!["PROXY".into()],
        });
        manager.apply_settings(settings).await.unwrap();
        revision.store(1, Ordering::SeqCst);
        manager.update_quanx(false).await.unwrap();
        assert_eq!(requests.load(Ordering::SeqCst), 6);
        assert!(manager.quanx_cache().rules[1].contains("rev1.example"));
        assert_eq!(manager.settings().proxy_groups[0].group_type, "fallback");
        assert_eq!(manager.settings().imported_proxy_groups.len(), 1);

        // The template's original group survives manual overrides and process restarts.
        let reloaded = temporary_manager(&home);
        let mut settings = reloaded.settings();
        settings.proxy_groups.clear();
        reloaded.apply_settings(settings).await.unwrap();
        let settings = reloaded.settings();
        assert_eq!(settings.imported_proxy_groups.len(), 2);
        assert_eq!(settings.imported_proxy_groups[0].name, "AI");
        assert_eq!(settings.imported_proxy_groups[0].group_type, "select");
        assert_eq!(
            settings.imported_proxy_groups[0].members,
            vec!["PROXY", "DIRECT"]
        );
        assert_eq!(requests.load(Ordering::SeqCst), 6);
        server.abort();
        fs::remove_dir_all(&home).unwrap();
    }

    #[tokio::test]
    async fn quanx_config_validation_preserves_previous_rules_when_core_rejects_new_rules() {
        let Some(binary) = std::env::var_os("MIHOMO_TEST_BIN") else {
            return;
        };
        let (url, revision, _, server) = quanx_fixture().await;
        let home = temporary_home("qx-validate");
        let manager = temporary_manager(&home);
        let mut settings = manager.settings();
        settings.binary_path = binary.to_string_lossy().into_owned();
        settings.route_cn_direct = false;
        settings.geo_auto_update = false;
        settings.quanx_config_url = url;
        manager.apply_settings(settings).await.unwrap();
        manager.update_quanx(true).await.unwrap();
        let previous = fs::read(&manager.config_path).unwrap();
        revision.store(3, Ordering::SeqCst);
        let error = manager.update_quanx(true).await.unwrap_err();
        assert!(error.contains("配置校验"), "{error}");
        assert_eq!(fs::read(&manager.config_path).unwrap(), previous);
        server.abort();
        fs::remove_dir_all(&home).unwrap();
    }

    #[tokio::test]
    #[ignore = "requires explicit QX_TEST_URL, optional QX_TEST_PROXY and MIHOMO_TEST_BIN"]
    async fn live_quanx_config_import_and_core_validation() {
        let url = std::env::var("QX_TEST_URL").expect("set QX_TEST_URL");
        let home = temporary_home("qx-live");
        let manager = temporary_manager(&home);
        let mut settings = manager.settings();
        settings.quanx_config_url = url;
        settings.download_proxy = std::env::var("QX_TEST_PROXY").unwrap_or_default();
        if let Ok(binary) = std::env::var("MIHOMO_TEST_BIN") {
            settings.binary_path = binary;
        }
        manager.apply_settings(settings).await.unwrap();
        manager.update_quanx(true).await.unwrap();
        let status = manager.status().await;
        println!(
            "Imported {} rules; skipped {}; policy groups {}",
            status.quanx_imported_rule_count,
            status.quanx_skipped_rule_count,
            manager.settings().imported_proxy_groups.len()
        );
        assert!(status.quanx_imported_rule_count > 0);
        fs::remove_dir_all(&home).unwrap();
    }

    fn sample() -> MihomoSettings {
        let mut settings = MihomoSettings::default();
        settings.binary_path = "/mnt/usb/mihomo".into();
        settings.data_dir = "/mnt/usb/meridian".into();
        settings.proxy_providers.push(ProxyProvider {
            name: "airport_main".into(),
            url: "https://example.com/sub?token=secret".into(),
            update_interval_minutes: 60,
        });
        settings.rule_providers.push(RuleProvider {
            enabled: true,
            name: "geosite_proxy".into(),
            url: "https://raw.githubusercontent.com/example/rules/main/proxy.mrs".into(),
            behavior: "domain".into(),
            format: "mrs".into(),
            policy: "PROXY".into(),
            update_interval_hours: 24,
        });
        settings
    }

    #[test]
    fn generated_config_contains_native_auto_updates_and_rules() {
        let config: Value = serde_json::from_slice(&render_config(&sample()).unwrap()).unwrap();
        assert_eq!(config["geo-auto-update"], true);
        assert_eq!(config["geo-update-interval"], 168);
        assert_eq!(config["proxy-providers"]["airport_main"]["interval"], 3600);
        assert_eq!(config["rule-providers"]["geosite_proxy"]["format"], "mrs");
        assert_eq!(
            config["rules"][0],
            "RULE-SET,geosite_proxy,PROXY,no-resolve"
        );
        assert_eq!(config["rules"][1], "GEOIP,CN,DIRECT,no-resolve");
        assert_eq!(config["rules"][2], "MATCH,PROXY");
        assert_eq!(
            config["proxy-providers"]["airport_main"]["health-check"]["lazy"],
            true
        );
    }

    #[test]
    fn quanx_render_preserves_ad_rules_and_omits_select_health_check() {
        let mut settings = sample();
        settings.proxy_groups.push(ProxyGroup {
            name: "ManualGroup".into(),
            group_type: "select".into(),
            filter: String::new(),
            members: vec!["PROXY".into(), "DIRECT".into()],
        });
        settings.proxy_groups.push(ProxyGroup {
            name: "AutoGroup".into(),
            group_type: "url-test".into(),
            filter: String::new(),
            members: Vec::new(),
        });
        let manager = MihomoManager::new(
            std::env::temp_dir().join("meridian-qx-ad-preserve-test"),
            "br0".into(),
        );
        let rendered = manager
            .render_for_settings_with_ad_path_and_rules(
                &settings,
                Some("./rule_providers/meridian_ads.yaml"),
                &["DOMAIN-SUFFIX,example.org,PROXY".into()],
            )
            .unwrap();
        let config: Value = serde_json::from_slice(&rendered).unwrap();
        assert_eq!(config["log-level"], "info");
        assert_eq!(
            config["rules"][0],
            "RULE-SET,__meridian_ads,REJECT,no-resolve"
        );
        assert!(config["rule-providers"]["__meridian_ads"].is_object());
        let groups = config["proxy-groups"].as_array().unwrap();
        let manual = groups.iter().find(|g| g["name"] == "ManualGroup").unwrap();
        assert!(manual.get("url").is_none());
        assert!(manual.get("interval").is_none());
        let auto = groups.iter().find(|g| g["name"] == "AutoGroup").unwrap();
        assert_eq!(auto["lazy"], true);
    }

    #[test]
    fn legacy_settings_keep_ad_and_rule_sources_enabled() {
        let mut saved = serde_json::to_value(sample()).unwrap();
        saved.as_object_mut().unwrap().remove("ad_rules_enabled");
        saved["rule_providers"][0]
            .as_object_mut()
            .unwrap()
            .remove("enabled");
        let settings: MihomoSettings = serde_json::from_value(saved).unwrap();
        assert!(settings.ad_rules_enabled);
        assert!(settings.rule_providers[0].enabled);
        let active: Value = serde_json::from_slice(&render_config(&settings).unwrap()).unwrap();
        assert!(active["rule-providers"].get("geosite_proxy").is_some());
    }

    #[test]
    fn disabling_rule_source_removes_provider_and_match_but_keeps_saved_definition() {
        let mut settings = sample();
        settings.rule_providers[0].enabled = false;
        let disabled: Value = serde_json::from_slice(&render_config(&settings).unwrap()).unwrap();
        assert!(disabled["rule-providers"].as_object().unwrap().is_empty());
        assert_eq!(
            disabled["rules"],
            json!(["GEOIP,CN,DIRECT,no-resolve", "MATCH,PROXY"])
        );
        let saved = serde_json::to_value(&settings).unwrap();
        assert_eq!(saved["rule_providers"][0]["name"], "geosite_proxy");
        assert_eq!(saved["rule_providers"][0]["enabled"], false);
        settings.rule_providers[0].enabled = true;
        let enabled: Value = serde_json::from_slice(&render_config(&settings).unwrap()).unwrap();
        assert!(enabled["rule-providers"].get("geosite_proxy").is_some());
        assert_eq!(
            enabled["rules"][0],
            "RULE-SET,geosite_proxy,PROXY,no-resolve"
        );
    }

    #[test]
    fn invalid_saved_ad_policy_is_preserved_but_omitted_from_runtime_config() {
        let home = temporary_home("invalid-ad-policy");
        let manager = temporary_manager(&home);
        let settings = manager.settings();
        let policy_path = ad_rules_file_path(&settings);
        fs::create_dir_all(policy_path.parent().unwrap()).unwrap();
        fs::write(
            &policy_path,
            include_bytes!("mihomo_ad_rules_fixtures/awa_payload.yaml"),
        )
        .unwrap();
        let valid: Value =
            serde_json::from_slice(&manager.render_for_settings(&settings).unwrap()).unwrap();
        assert_eq!(valid["log-level"], "info");
        assert!(valid["rule-providers"].get(AD_RULE_PROVIDER_NAME).is_some());
        assert!(manager.ad_rules_status().installed);

        fs::write(&policy_path, b"payload: [broken").unwrap();
        let invalid: Value =
            serde_json::from_slice(&manager.render_for_settings(&settings).unwrap()).unwrap();
        assert_eq!(invalid["log-level"], "warning");
        assert!(invalid["rule-providers"]
            .get(AD_RULE_PROVIDER_NAME)
            .is_none());
        assert!(!manager.ad_rules_status().installed);
        assert_eq!(fs::read(&policy_path).unwrap(), b"payload: [broken");
        // Verify metadata-keyed cache reuses parsed count and clears on removal.
        fs::write(
            &policy_path,
            include_bytes!("mihomo_ad_rules_fixtures/awa_payload.yaml"),
        )
        .unwrap();
        let first = manager.ad_rules_status();
        let second = manager.ad_rules_status();
        assert!(first.installed && first.rule_count > 0 && first.rule_count == second.rule_count);
        assert!(manager.ad_rules_cache.lock().unwrap().is_some());
        fs::remove_file(&policy_path).unwrap();
        assert!(!manager.ad_rules_status().installed);
        assert!(manager.ad_rules_cache.lock().unwrap().is_none());
        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn manual_blocks_precede_imports_and_providers_and_survive_rule_updates() {
        let mut settings = sample();
        settings.blocking = serde_json::from_value(json!({"enabled":true,"entries":[
            {"id":"one","enabled":true,"match_type":"exact_domain","target":"telemetry.example.com","method":"dns_zero"},
            {"id":"two","enabled":true,"match_type":"wildcard_domain","target":"*.blocked.example","method":"reject_drop"}
        ]})).unwrap();
        let imported = vec!["DOMAIN,telemetry.example.com,DIRECT".to_string()];
        let rendered: Value =
            serde_json::from_slice(&render_config_with_quanx(&settings, &imported).unwrap())
                .unwrap();
        assert_eq!(rendered["rules"][0], "DOMAIN,telemetry.example.com,REJECT");
        assert_eq!(
            rendered["rules"][1],
            "DOMAIN-WILDCARD,*.blocked.example,REJECT-DROP"
        );
        assert_eq!(rendered["rules"][2], imported[0]);
        assert_eq!(rendered["dns"]["use-hosts"], true);
        assert_eq!(
            rendered["hosts"]["telemetry.example.com"],
            json!(["0.0.0.0", "::"])
        );
        settings.blocking.enabled = false;
        let disabled: Value =
            serde_json::from_slice(&render_config_with_quanx(&settings, &imported).unwrap())
                .unwrap();
        assert_eq!(disabled["rules"][0], imported[0]);
        assert_eq!(disabled["hosts"], json!({}));
    }

    #[test]
    fn rejects_cycles_between_manual_and_imported_policy_groups() {
        let mut settings = sample();
        settings.proxy_groups.push(ProxyGroup {
            name: "manual".into(),
            group_type: "select".into(),
            filter: String::new(),
            members: vec!["template".into()],
        });
        settings.imported_proxy_groups.push(ProxyGroup {
            name: "template".into(),
            group_type: "select".into(),
            filter: String::new(),
            members: vec!["manual".into()],
        });
        assert!(validate_settings(&settings)
            .unwrap_err()
            .contains("循环引用"));
        settings.imported_proxy_groups[0].members = vec!["PROXY".into()];
        validate_settings(&settings).unwrap();
    }

    #[test]
    fn supports_custom_rule_policies_and_unicode_policy_groups() {
        let mut settings = sample();
        settings.proxy_groups.push(ProxyGroup {
            name: "自动选择".into(),
            group_type: "url-test".into(),
            filter: String::new(),
            members: Vec::new(),
        });
        settings.proxy_groups.push(ProxyGroup {
            name: "故障切换".into(),
            group_type: "fallback".into(),
            filter: String::new(),
            members: Vec::new(),
        });
        settings.proxy_groups.push(ProxyGroup {
            name: "负载均衡".into(),
            group_type: "load-balance".into(),
            filter: String::new(),
            members: Vec::new(),
        });
        settings.rule_providers[0].policy = "自动选择".into();
        settings.default_policy = "自动选择".into();
        settings.rule_providers.push(RuleProvider {
            name: "geosite_direct".into(),
            enabled: true,
            url: "https://raw.githubusercontent.com/example/rules/main/direct.txt".into(),
            behavior: "ipcidr".into(),
            format: "text".into(),
            policy: "DIRECT".into(),
            update_interval_hours: 24,
        });
        settings.rule_providers.push(RuleProvider {
            name: "geosite_reject".into(),
            enabled: true,
            url: "https://raw.githubusercontent.com/example/rules/main/reject.yaml".into(),
            behavior: "classical".into(),
            format: "yaml".into(),
            policy: "REJECT".into(),
            update_interval_hours: 24,
        });
        let config: Value = serde_json::from_slice(&render_config(&settings).unwrap()).unwrap();
        assert_eq!(config["proxy-groups"][1]["name"], "自动选择");
        assert_eq!(config["proxy-groups"][1]["type"], "url-test");
        assert_eq!(
            config["rules"][0],
            "RULE-SET,geosite_proxy,自动选择,no-resolve"
        );
        assert_eq!(config["rules"][4], "MATCH,自动选择");
    }

    #[test]
    fn generated_config_includes_imported_quanx_rules_and_policy_groups() {
        let mut settings = sample();
        settings.imported_proxy_groups.push(ProxyGroup {
            name: "香港节点".into(),
            group_type: "url-test".into(),
            filter: "港|HK".into(),
            members: Vec::new(),
        });
        let rules = vec![
            "DOMAIN-SUFFIX,example.com,PROXY".to_string(),
            "IP-CIDR,192.0.2.0/24,DIRECT,no-resolve".to_string(),
        ];
        let config: Value =
            serde_json::from_slice(&render_config_with_quanx(&settings, &rules).unwrap()).unwrap();
        assert_eq!(config["proxy-groups"][1]["name"], "香港节点");
        assert_eq!(config["proxy-groups"][1]["filter"], "港|HK");
        assert_eq!(config["rules"][0], rules[0]);
        assert_eq!(config["rules"][1], rules[1]);
    }

    #[test]
    fn generated_config_passes_mihomo_binary_check_when_configured() {
        let Some(binary) = std::env::var_os("MIHOMO_TEST_BIN") else {
            return;
        };
        let mut settings = sample();
        // Syntax validation must not depend on downloading GeoIP databases.
        settings.route_cn_direct = false;
        settings.proxy_groups.push(ProxyGroup {
            name: "自动选择".into(),
            group_type: "url-test".into(),
            filter: String::new(),
            members: Vec::new(),
        });
        settings.proxy_groups.push(ProxyGroup {
            name: "故障切换".into(),
            group_type: "fallback".into(),
            filter: String::new(),
            members: Vec::new(),
        });
        settings.proxy_groups.push(ProxyGroup {
            name: "负载均衡".into(),
            group_type: "load-balance".into(),
            filter: String::new(),
            members: Vec::new(),
        });
        settings.rule_providers[0].policy = "自动选择".into();
        settings.default_policy = "自动选择".into();
        settings.rule_providers.push(RuleProvider {
            name: "geosite_direct".into(),
            enabled: true,
            url: "https://raw.githubusercontent.com/example/rules/main/direct.txt".into(),
            behavior: "ipcidr".into(),
            format: "text".into(),
            policy: "DIRECT".into(),
            update_interval_hours: 24,
        });
        settings.rule_providers.push(RuleProvider {
            name: "geosite_reject".into(),
            enabled: true,
            url: "https://raw.githubusercontent.com/example/rules/main/reject.yaml".into(),
            behavior: "classical".into(),
            format: "yaml".into(),
            policy: "REJECT".into(),
            update_interval_hours: 24,
        });

        let dir = std::env::temp_dir().join(format!(
            "meridian-mihomo-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.yaml");
        fs::write(&config_path, render_config(&settings).unwrap()).unwrap();
        let output = std::process::Command::new(binary)
            .arg("-t")
            .arg("-d")
            .arg(&dir)
            .arg("-f")
            .arg(&config_path)
            .output()
            .unwrap();
        let detail = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let _ = fs::remove_dir_all(&dir);
        assert!(
            output.status.success(),
            "Mihomo rejected generated config: {detail}"
        );
    }

    #[tokio::test]
    async fn manager_start_restart_stop_lifecycle_with_mihomo_binary() {
        let Some(binary) = std::env::var_os("MIHOMO_TEST_BIN") else {
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "meridian-mihomo-lifecycle-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let mut settings = MihomoSettings::default();
        let base_port = 30_000 + (std::process::id() % 20_000) as u16;
        settings.binary_path = PathBuf::from(binary).to_string_lossy().into_owned();
        settings.data_dir = dir.join("data").to_string_lossy().into_owned();
        settings.mixed_port = base_port;
        settings.redir_port = base_port + 1;
        settings.dns_port = base_port + 2;
        settings.enabled = true;
        settings.geo_auto_update = false;
        settings.route_cn_direct = false;
        let manager = MihomoManager::new(dir.join("home"), "test-if-missing".into());

        manager.apply_settings(settings).await.unwrap();
        assert!(manager.status().await.running);
        manager.restart().await.unwrap();
        assert!(manager.status().await.running);
        manager.stop().await.unwrap();
        assert!(!manager.status().await.running);
        assert!(!manager.settings().enabled);
        manager.shutdown().await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn github_blob_rule_links_convert_to_raw_urls() {
        let mut settings = sample();
        settings.rule_providers[0].url =
            "https://github.com/owner/rules/blob/main/rules/proxy.mrs".into();
        normalize_github_rule_urls(&mut settings);
        assert_eq!(
            settings.rule_providers[0].url,
            "https://raw.githubusercontent.com/owner/rules/main/rules/proxy.mrs"
        );
        assert!(validate_settings(&settings).is_ok());
    }

    #[test]
    fn rejects_invalid_urls_names_and_duplicate_ports() {
        let mut settings = sample();
        settings.proxy_providers[0].url = "https://".into();
        assert!(validate_settings(&settings).is_err());
        settings = sample();
        settings.rule_providers[0].name = "bad/name".into();
        assert!(validate_settings(&settings).is_err());
        settings = sample();
        settings.dns_port = settings.redir_port;
        assert!(validate_settings(&settings).is_err());
        settings = sample();
        settings.proxy_groups.push(ProxyGroup {
            name: "airport_main".into(),
            group_type: "select".into(),
            filter: String::new(),
            members: Vec::new(),
        });
        assert!(validate_settings(&settings).is_err());
        settings = sample();
        settings.default_policy = "proxy".into();
        assert!(validate_settings(&settings).is_err());
    }

    #[test]
    fn scheduled_restart_uses_beijing_time_and_one_daily_marker() {
        let local_4am = 20 * 60 * 60;
        let (day, minute) = beijing_day_minute(local_4am);
        assert_eq!(minute, 4 * 60);
        assert!(daily_restart_due(true, "04:00", local_4am, None));
        assert!(!daily_restart_due(true, "04:00", local_4am, Some(day)));
        assert!(!daily_restart_due(false, "04:00", local_4am, None));
        assert_eq!(parse_hhmm("24:00"), None);
        assert_eq!(parse_hhmm("4:0"), None);
    }

    #[test]
    fn hardware_direct_offload_renders_scheme_b_fake_ip_filter_and_perf_flags() {
        let mut settings = sample();
        settings.hardware_direct_offload = true;
        settings.route_cn_direct = true;
        settings.dns.enhanced_mode = "redir-host".into();
        settings.rule_providers.push(RuleProvider {
            enabled: true,
            name: "cn_ip".into(),
            url: "https://example.com/cn_ip.yaml".into(),
            behavior: "ipcidr".into(),
            format: "yaml".into(),
            policy: "DIRECT".into(),
            update_interval_hours: 24,
        });
        settings.rule_providers.push(RuleProvider {
            enabled: true,
            name: "cn_dom".into(),
            url: "https://example.com/cn_dom.yaml".into(),
            behavior: "domain".into(),
            format: "yaml".into(),
            policy: "DIRECT".into(),
            update_interval_hours: 24,
        });
        let qx = vec![
            "DOMAIN-SUFFIX,google.com,PROXY".to_string(),
            "DOMAIN-SUFFIX,baidu.com,DIRECT".to_string(),
            "IP-CIDR,198.51.100.0/24,DIRECT,no-resolve".to_string(),
        ];
        let rendered: Value =
            serde_json::from_slice(&render_config_with_quanx(&settings, &qx).unwrap()).unwrap();
        assert_eq!(rendered["find-process-mode"], "off");
        assert_eq!(rendered["tcp-concurrent"], true);
        assert_eq!(rendered["unified-delay"], true);
        assert_eq!(rendered["keep-alive-interval"], 30);
        assert_eq!(rendered["dns"]["enhanced-mode"], "fake-ip");
        assert_eq!(rendered["dns"]["fake-ip-filter-mode"], "rule");
        assert_eq!(rendered["profile"]["store-fake-ip"], true);
        let filter: Vec<&str> = rendered["dns"]["fake-ip-filter"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(filter.contains(&"DOMAIN-SUFFIX,google.com,fake-ip"));
        assert!(filter.contains(&"DOMAIN-SUFFIX,baidu.com,real-ip"));
        assert!(filter.contains(&"RULE-SET,cn_dom,real-ip"));
        assert!(!filter.iter().any(|r| r.contains("cn_ip")));
        assert!(!filter.iter().any(|r| r.contains("IP-CIDR")));
        assert!(filter.contains(&"DOMAIN-SUFFIX,cn,real-ip"));
        assert_eq!(filter.last(), Some(&"MATCH,fake-ip"));
    }
}
