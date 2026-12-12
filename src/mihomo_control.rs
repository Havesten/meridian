use super::*;
use std::collections::{BTreeMap, VecDeque};
use std::io::Read;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};

const AD_BLOCK_PROVIDER: &str = "__meridian_ads";
const AD_BLOCK_RULE_MATCH: &str = "ruleset(__meridian_ads)";
const MAX_AD_LOG_LINE: usize = 16 * 1024;
const MAX_AD_LOG_BUFFER: usize = 256 * 1024;
const MAX_CONTROLLER_BYTES: usize = 8 * 1024 * 1024;
const CONNECTIONS_CACHE_TTL: Duration = Duration::from_secs(2);
const TOPOLOGY_CACHE_TTL: Duration = Duration::from_secs(12);
const CONTROLLER_READ_TIMEOUT: Duration = Duration::from_secs(2);
const RUNTIME_READ_BUDGET: Duration = Duration::from_secs(3);

/// Independent read caches never hold the transition lock. The epoch and child
/// identity prevent a slow response from an old core becoming a fresh cache.
#[derive(Default)]
pub(super) struct ControllerState {
    client: Mutex<Option<(u64, reqwest::Client)>>,
    cached_identity: Mutex<Option<(u32, String)>>,
    epoch: AtomicU64,
    topology: AsyncMutex<Option<CachedTopology>>,
    connections: AsyncMutex<Option<CachedConnections>>,
    summary_support: Mutex<Option<(String, bool)>>,
    blocking: OnceLock<Arc<Semaphore>>,
}

struct CachedTopology {
    identity: String,
    epoch: u64,
    created: Instant,
    value: Result<Arc<MihomoRuntime>, String>,
}

struct CachedConnections {
    identity: String,
    epoch: u64,
    created: Instant,
    detailed: bool,
    value: Result<Arc<ConnectionsSnapshot>, String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuntimeNode {
    pub name: String,
    pub node_type: String,
    pub provider: String,
    pub alive: Option<bool>,
    pub delay_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuntimeProvider {
    pub name: String,
    pub node_count: usize,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuntimeGroup {
    pub name: String,
    pub group_type: String,
    pub selected: String,
    pub members: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuntimeConnection {
    pub id: String,
    pub host: String,
    pub source: String,
    pub destination: String,
    pub network: String,
    pub rule: String,
    pub rule_payload: String,
    pub chains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct RuntimeTraffic {
    pub upload_total: u64,
    pub download_total: u64,
    pub connections: usize,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct MihomoRuntime {
    pub running: bool,
    #[serde(serialize_with = "serialize_shared_vec")]
    pub providers: Arc<Vec<RuntimeProvider>>,
    #[serde(serialize_with = "serialize_shared_vec")]
    pub nodes: Arc<Vec<RuntimeNode>>,
    #[serde(serialize_with = "serialize_shared_vec")]
    pub groups: Arc<Vec<RuntimeGroup>>,
    pub topology_version: String,
    #[serde(skip_serializing)]
    pub connections: Vec<RuntimeConnection>,
    pub connection_count: usize,
    pub traffic: RuntimeTraffic,
}

fn serialize_shared_vec<S: serde::Serializer, T: Serialize>(
    value: &Arc<Vec<T>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    value.as_ref().serialize(serializer)
}

/// Conditional replies share the immutable topology allocation. Dynamic
/// counters and the recent connection window are always included.
pub struct MihomoRuntimeReply {
    runtime: MihomoRuntime,
    topology_unchanged: bool,
}

impl Serialize for MihomoRuntimeReply {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let runtime = &self.runtime;
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("running", &runtime.running)?;
        map.serialize_entry("topology_version", &runtime.topology_version)?;
        map.serialize_entry("topology_unchanged", &self.topology_unchanged)?;
        map.serialize_entry("node_count", &runtime.nodes.len())?;
        map.serialize_entry("group_count", &runtime.groups.len())?;
        if !self.topology_unchanged {
            map.serialize_entry("providers", runtime.providers.as_ref())?;
            map.serialize_entry("nodes", runtime.nodes.as_ref())?;
            map.serialize_entry("groups", runtime.groups.as_ref())?;
        }
        map.serialize_entry("connection_count", &runtime.connection_count)?;
        map.serialize_entry("traffic", &runtime.traffic)?;
        map.end()
    }
}

fn topology_version(identity: &str, runtime: &MihomoRuntime) -> String {
    struct HashWriter(ring::digest::Context);
    impl std::io::Write for HashWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut hash = HashWriter(ring::digest::Context::new(&ring::digest::SHA256));
    serde_json::to_writer(
        &mut hash,
        &(
            identity,
            runtime.providers.as_ref(),
            runtime.nodes.as_ref(),
            runtime.groups.as_ref(),
        ),
    )
    .expect("serializable runtime topology");
    hash.0
        .finish()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct MihomoOverview {
    pub running: bool,
    pub node_count: Option<usize>,
    pub group_count: Option<usize>,
    pub connection_count: usize,
    #[cfg(test)]
    #[serde(skip_serializing)]
    pub connections: Vec<RuntimeConnection>,
    pub traffic: RuntimeTraffic,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct MihomoConnections {
    pub running: bool,
    pub connections: Vec<RuntimeConnection>,
}

#[derive(Debug, Clone, Default)]
struct ConnectionsSnapshot {
    traffic: RuntimeTraffic,
    proxy_upload_total: Option<u64>,
    proxy_download_total: Option<u64>,
    connections: Vec<RuntimeConnection>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CoreMetadata {
    host: String,
    #[serde(rename = "sourceIP")]
    source_ip: String,
    #[serde(rename = "sourcePort")]
    source_port: Value,
    #[serde(rename = "destinationIP")]
    destination_ip: String,
    #[serde(rename = "destinationPort")]
    destination_port: Value,
    network: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CoreConnection {
    id: String,
    metadata: CoreMetadata,
    rule: String,
    #[serde(rename = "rulePayload")]
    rule_payload: String,
    chains: Vec<String>,
}

impl From<CoreConnection> for RuntimeConnection {
    fn from(connection: CoreConnection) -> Self {
        let metadata = connection.metadata;
        let port = |value: Value| match value {
            Value::String(value) => value,
            Value::Number(value) => value.to_string(),
            _ => String::new(),
        };
        Self {
            id: connection.id,
            host: metadata.host,
            source: format!("{}:{}", metadata.source_ip, port(metadata.source_port)),
            destination: format!(
                "{}:{}",
                metadata.destination_ip,
                port(metadata.destination_port)
            ),
            network: metadata.network,
            rule: connection.rule,
            rule_payload: connection.rule_payload,
            chains: connection.chains,
        }
    }
}

#[derive(Default)]
struct ConnectionList {
    count: usize,
    recent: VecDeque<RuntimeConnection>,
}

impl<'de> Deserialize<'de> for ConnectionList {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = ConnectionList;
            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a connections array")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                let mut result = ConnectionList::default();
                while let Some(connection) = sequence.next_element::<CoreConnection>()? {
                    result.count = result.count.saturating_add(1);
                    if result.recent.len() == 30 {
                        result.recent.pop_front();
                    }
                    result.recent.push_back(connection.into());
                }
                Ok(result)
            }
        }
        deserializer.deserialize_seq(Visitor)
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CoreConnections {
    #[serde(rename = "connectionCount")]
    connection_count: Option<usize>,
    #[serde(rename = "uploadTotal")]
    upload_total: u64,
    #[serde(rename = "downloadTotal")]
    download_total: u64,
    #[serde(rename = "proxyUploadTotal")]
    proxy_upload_total: Option<u64>,
    #[serde(rename = "proxyDownloadTotal")]
    proxy_download_total: Option<u64>,
    connections: Option<ConnectionList>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CoreConnectionSummary {
    #[serde(rename = "connectionCount")]
    connection_count: Option<usize>,
    #[serde(rename = "uploadTotal")]
    upload_total: u64,
    #[serde(rename = "downloadTotal")]
    download_total: u64,
    connections: Option<CountOnlyConnectionList>,
}

#[derive(Default)]
struct CountOnlyConnectionList(usize);

impl<'de> Deserialize<'de> for CountOnlyConnectionList {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = CountOnlyConnectionList;
            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a connections array")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                use serde::de::IgnoredAny;
                let mut count = 0usize;
                while sequence.next_element::<IgnoredAny>()?.is_some() {
                    count = count.saturating_add(1);
                }
                Ok(CountOnlyConnectionList(count))
            }
        }
        deserializer.deserialize_seq(Visitor)
    }
}

impl CoreConnectionSummary {
    fn traffic(self) -> RuntimeTraffic {
        let count = self.connections.map_or(0, |list| list.0);
        RuntimeTraffic {
            upload_total: self.upload_total,
            download_total: self.download_total,
            connections: self.connection_count.unwrap_or(count).max(count),
        }
    }
}

impl ConnectionsSnapshot {
    fn from_reader(reader: impl Read) -> Result<Self, String> {
        let core: CoreConnections =
            serde_json::from_reader(reader).map_err(|_| "Mihomo 返回了无效连接状态".to_string())?;
        let connections = core.connections.unwrap_or_default();
        Ok(Self {
            traffic: RuntimeTraffic {
                upload_total: core.upload_total,
                download_total: core.download_total,
                connections: core
                    .connection_count
                    .unwrap_or(connections.count)
                    .max(connections.count),
            },
            proxy_upload_total: core.proxy_upload_total,
            proxy_download_total: core.proxy_download_total,
            connections: connections.recent.into_iter().rev().collect(),
        })
    }
}

/// Bridges the HTTP body into a blocking streaming deserializer. At most two
/// queued chunks and thirty rendered connections are retained, even when the
/// core has thousands of active connections. Dropping an HTTP read unblocks it.
struct ControllerBodyReader {
    chunks: tokio::sync::mpsc::Receiver<Vec<u8>>,
    current: std::io::Cursor<Vec<u8>>,
}

impl Read for ControllerBodyReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        loop {
            let count = std::io::Read::read(&mut self.current, buffer)?;
            if count > 0 {
                return Ok(count);
            }
            match self.chunks.blocking_recv() {
                Some(chunk) => self.current = std::io::Cursor::new(chunk),
                None => return Ok(0),
            }
        }
    }
}

#[derive(Deserialize)]
struct AdLogLine<'a> {
    #[serde(borrow)]
    message: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow)]
    payload: Option<std::borrow::Cow<'a, str>>,
}

fn parse_ad_block_log_line(line: &[u8]) -> Option<crate::storage::AdBlockRecord> {
    // Fast zero-allocation pre-filter: >99% of controller info logs are regular
    // traffic and never mention the dedicated ad rule provider.
    if !contains_ascii_case_insensitive(line, AD_BLOCK_PROVIDER.as_bytes()) {
        return None;
    }
    let parsed: AdLogLine<'_> = serde_json::from_slice(line).ok()?;
    let message = parsed.message.as_deref().or(parsed.payload.as_deref())?;
    let lower = message.to_ascii_lowercase();
    let rule_at = lower.find(AD_BLOCK_RULE_MATCH)?;
    let after_rule = &lower[rule_at + AD_BLOCK_RULE_MATCH.len()..];
    let using = after_rule.find(" using ")?;
    let action = after_rule[using + " using ".len()..]
        .split_whitespace()
        .next()?;
    if action != "reject" {
        return None;
    }

    let network_start = message.find('[')? + 1;
    let network_end = message[network_start..].find(']')? + network_start;
    let network = &message[network_start..network_end];
    if !network.eq_ignore_ascii_case("tcp") && !network.eq_ignore_ascii_case("udp") {
        return None;
    }
    let destination = message
        .split_once(" --> ")?
        .1
        .split_once(" match ")?
        .0
        .trim();
    let host = host_from_destination(destination)?;
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    Some(crate::storage::AdBlockRecord { timestamp, host })
}

fn host_from_destination(destination: &str) -> Option<String> {
    let address = destination.trim();
    let host = if let Some(rest) = address.strip_prefix('[') {
        let end = rest.find(']')?;
        &rest[..end]
    } else if let Some((host, port)) = address.rsplit_once(':') {
        if port.parse::<u16>().is_ok() {
            host
        } else {
            address
        }
    } else {
        address
    };
    let host = host.trim_end_matches('.');
    if host.is_empty()
        || host.len() > 253
        || !host.is_ascii()
        || host
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':')))
    {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

impl MihomoManager {
    async fn controller_blocking_permit(
        &self,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, String> {
        self.controller_state
            .blocking
            .get_or_init(|| Arc::new(Semaphore::new(2)))
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| "状态处理任务已停止".to_string())
    }
    /// Follows Mihomo's local controller log stream and stores only successful
    /// matches against the dedicated ad rule provider routed to REJECT.
    pub async fn run_ad_block_log_capture(self: Arc<Self>) {
        loop {
            if !self.settings.read().unwrap().ad_rules_enabled || !self.ad_rules_status().enabled {
                // Zero idle wakeups while ad blocking is disabled; wake immediately
                // when toggled or when rules are imported.
                self.ad_log_notify.notified().await;
                continue;
            }
            if !self.is_running().await {
                let _ = tokio::time::timeout(
                    Duration::from_secs(5),
                    self.ad_log_notify.notified(),
                )
                .await;
                continue;
            }
            if let Err(error) = self.capture_ad_block_log_stream().await {
                eprintln!("[mihomo] ad block log stream unavailable: {error}");
                let _ = tokio::time::timeout(
                    Duration::from_secs(3),
                    self.ad_log_notify.notified(),
                )
                .await;
            }
        }
    }

    async fn capture_ad_block_log_stream(&self) -> Result<(), String> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .unix_socket(self.controller_socket())
            .build()
            .map_err(|_| "cannot create controller log connection".to_string())?;
        let mut url = reqwest::Url::parse("http://localhost/").unwrap();
        url.path_segments_mut().unwrap().extend(["logs"]);
        url.query_pairs_mut()
            .append_pair("level", "info")
            .append_pair("format", "structured");
        let mut response = client
            .get(url)
            .send()
            .await
            .map_err(|_| "cannot connect to controller log stream".to_string())?;
        if !response.status().is_success() {
            return Err(format!(
                "controller log stream returned HTTP {}",
                response.status().as_u16()
            ));
        }

        let mut pending = Vec::with_capacity(8192);
        let mut records = Vec::with_capacity(32);
        loop {
            let chunk = response.chunk().await;
            let chunk = match chunk {
                Ok(Some(chunk)) => chunk,
                Ok(None) => {
                    self.flush_ad_block_records(&mut records);
                    return Err("controller log stream ended".into());
                }
                Err(_) => {
                    self.flush_ad_block_records(&mut records);
                    return Err("controller log stream ended".into());
                }
            };
            if pending.len().saturating_add(chunk.len()) > MAX_AD_LOG_BUFFER {
                pending.clear();
                continue;
            }
            pending.extend_from_slice(&chunk);
            let mut offset = 0usize;
            while let Some(rel) = pending[offset..].iter().position(|&byte| byte == b'\n') {
                let end = offset + rel;
                let mut line = &pending[offset..end];
                offset = end + 1;
                if line.len() > MAX_AD_LOG_LINE {
                    continue;
                }
                if let Some(stripped) = line.strip_suffix(b"\r") {
                    line = stripped;
                }
                if let Some(record) = parse_ad_block_log_line(line) {
                    let generation = self.ad_block_writer.generation();
                    records.push((generation, record));
                    if records.len() >= 32 {
                        self.flush_ad_block_records(&mut records);
                    }
                }
            }
            if offset > 0 {
                pending.drain(..offset);
            }
            if pending.len() > MAX_AD_LOG_LINE {
                pending.clear();
            }
            // The dedicated writer batches on its own. Hand off this
            // chunk before the next await, including during shutdown.
            self.flush_ad_block_records(&mut records);
        }
    }

    fn flush_ad_block_records(&self, records: &mut Vec<(u64, crate::storage::AdBlockRecord)>) {
        if records.is_empty() {
            return;
        }
        self.ad_block_writer.enqueue(std::mem::take(records));
    }

    pub async fn ad_block_records(&self) -> Result<Vec<crate::storage::AdBlockRecord>, String> {
        self.ad_block_writer.records(200).await
    }

    pub async fn clear_ad_block_records(&self) -> Result<(), String> {
        self.ad_block_writer.clear().await
    }

    pub async fn traffic_counters(&self) -> Result<(String, crate::traffic::Counters), String> {
        tokio::time::timeout(RUNTIME_READ_BUDGET, self.traffic_counters_unlocked())
            .await
            .map_err(|_| "读取流量状态超时，请稍后重试".to_string())?
    }

    pub(crate) async fn traffic_counters_unlocked(
        &self,
    ) -> Result<(String, crate::traffic::Counters), String> {
        let identity = self.core_identity().await?;
        let response = self.connections_snapshot(&identity).await?;
        let upload_bytes = response
            .proxy_upload_total
            .ok_or("核心不支持独立代理上传计数")?;
        let download_bytes = response
            .proxy_download_total
            .ok_or("核心不支持独立代理下载计数")?;
        Ok((
            identity,
            crate::traffic::Counters {
                upload_bytes,
                download_bytes,
            },
        ))
    }

    pub async fn traffic_summary(
        &self,
        period: &str,
        month: Option<&str>,
    ) -> Result<Value, String> {
        self.traffic.summary_async(period, month).await
    }

    pub async fn flush_traffic(&self) {
        if let Err(error) = self.traffic.flush_async().await {
            eprintln!("[traffic] could not flush history: {error}");
        }
    }

    pub(super) fn controller_socket(&self) -> PathBuf {
        self.home.join("controller.sock")
    }

    pub(super) fn invalidate_runtime_cache(&self) {
        self.controller_state.epoch.fetch_add(1, Ordering::AcqRel);
        *self.controller_state.cached_identity.lock().unwrap() = None;
        *self.controller_state.client.lock().unwrap() = None;
    }

    async fn core_identity(&self) -> Result<String, String> {
        if !self.is_running().await {
            return Err("核心未运行".into());
        }
        let pid = self
            .child
            .lock()
            .await
            .as_ref()
            .and_then(|child| child.id())
            .ok_or("核心未运行")?;
        if let Some((cached_pid, cached_id)) = self
            .controller_state
            .cached_identity
            .lock()
            .unwrap()
            .as_ref()
        {
            if *cached_pid == pid {
                return Ok(cached_id.clone());
            }
        }
        let identity = tokio::task::spawn_blocking(move || {
            let stat =
                fs::read_to_string(format!("/proc/{pid}/stat")).map_err(|_| "核心状态不可用")?;
            let start = stat
                .rsplit_once(") ")
                .and_then(|(_, fields)| fields.split_whitespace().nth(19))
                .ok_or("核心启动时间不可用")?;
            Ok::<String, String>(format!("{pid}:{start}"))
        })
        .await
        .map_err(|_| "核心状态不可用".to_string())??;
        *self.controller_state.cached_identity.lock().unwrap() = Some((pid, identity.clone()));
        Ok(identity)
    }

    fn controller_client(&self) -> Result<reqwest::Client, String> {
        let epoch = self.controller_state.epoch.load(Ordering::Acquire);
        let mut slot = self.controller_state.client.lock().unwrap();
        if let Some((cached_epoch, client)) = slot.as_ref() {
            if *cached_epoch == epoch {
                return Ok(client.clone());
            }
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .unix_socket(self.controller_socket())
            // Keep one idle Unix socket alive within the same core epoch;
            // invalidate_runtime_cache() drops the client on core restart.
            .pool_max_idle_per_host(1)
            .pool_idle_timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(1))
            .build()
            .map_err(|_| "无法创建 Mihomo 控制连接".to_string())?;
        *slot = Some((epoch, client.clone()));
        Ok(client)
    }

    async fn connections_snapshot(
        &self,
        identity: &str,
    ) -> Result<Arc<ConnectionsSnapshot>, String> {
        self.connections_snapshot_for(identity, true).await
    }

    async fn connections_summary_snapshot(
        &self,
        identity: &str,
    ) -> Result<Arc<ConnectionsSnapshot>, String> {
        self.connections_snapshot_for(identity, false).await
    }

    async fn connections_snapshot_for(
        &self,
        identity: &str,
        detailed: bool,
    ) -> Result<Arc<ConnectionsSnapshot>, String> {
        let mut cache = self.controller_state.connections.lock().await;
        let epoch = self.controller_state.epoch.load(Ordering::Acquire);
        if self.core_identity().await.as_deref() != Ok(identity) {
            return Err("核心状态已变化，请重试".into());
        }
        if let Some(cached) = cache.as_ref() {
            if cached.identity == identity
                && cached.epoch == epoch
                && (!detailed || cached.detailed)
                && cached.created.elapsed() < CONNECTIONS_CACHE_TTL
            {
                return cached.value.clone();
            }
        }
        let result = self
            .read_connections(identity, detailed)
            .await
            .map(Arc::new);
        if self.controller_state.epoch.load(Ordering::Acquire) != epoch
            || self.core_identity().await.as_deref() != Ok(identity)
        {
            return Err("核心状态已变化，请重试".into());
        }
        *cache = Some(CachedConnections {
            identity: identity.into(),
            epoch,
            created: Instant::now(),
            detailed,
            value: result.clone(),
        });
        result
    }

    async fn read_connections(
        &self,
        identity: &str,
        detailed: bool,
    ) -> Result<ConnectionsSnapshot, String> {
        let use_summary = self
            .controller_state
            .summary_support
            .lock()
            .unwrap()
            .as_ref()
            .filter(|(cached, _)| cached == identity)
            .map_or(true, |(_, supported)| *supported);
        let endpoint = if use_summary {
            if detailed {
                "http://localhost/connections/summary"
            } else {
                "http://localhost/connections/summary?limit=0"
            }
        } else {
            "http://localhost/connections"
        };
        let mut response = self
            .controller_client()?
            .get(endpoint)
            .timeout(CONTROLLER_READ_TIMEOUT)
            .send()
            .await
            .map_err(|_| "读取 Mihomo 连接状态超时或失败".to_string())?;
        if use_summary && matches!(response.status().as_u16(), 404 | 405) {
            *self.controller_state.summary_support.lock().unwrap() = Some((identity.into(), false));
            response = self
                .controller_client()?
                .get("http://localhost/connections")
                .timeout(CONTROLLER_READ_TIMEOUT)
                .send()
                .await
                .map_err(|_| "读取 Mihomo 连接状态超时或失败".to_string())?;
        } else if use_summary && response.status().is_success() {
            *self.controller_state.summary_support.lock().unwrap() = Some((identity.into(), true));
        }
        if !response.status().is_success() {
            return Err("读取 Mihomo 连接状态失败".into());
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_CONTROLLER_BYTES as u64)
        {
            return Err("Mihomo 状态数据超过 8 MiB".into());
        }
        let (sender, chunks) = tokio::sync::mpsc::channel(2);
        let parser = tokio::task::spawn_blocking(move || {
            let reader = ControllerBodyReader {
                chunks,
                current: std::io::Cursor::new(Vec::new()),
            };
            if detailed {
                ConnectionsSnapshot::from_reader(reader)
            } else {
                let core: CoreConnectionSummary = serde_json::from_reader(reader)
                    .map_err(|_| "Mihomo 返回了无效连接状态".to_string())?;
                Ok(ConnectionsSnapshot {
                    traffic: core.traffic(),
                    ..Default::default()
                })
            }
        });
        let mut total = 0usize;
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "读取 Mihomo 连接状态失败")?
        {
            total = total.saturating_add(chunk.len());
            if total > MAX_CONTROLLER_BYTES {
                return Err("Mihomo 状态数据超过 8 MiB".into());
            }
            for part in chunk.chunks(16 * 1024) {
                sender
                    .send(part.to_vec())
                    .await
                    .map_err(|_| "Mihomo 返回了无效连接状态")?;
            }
        }
        drop(sender);
        parser
            .await
            .map_err(|_| "无法解析 Mihomo 连接状态".to_string())?
    }

    pub(super) fn protect_controller_directory(&self) -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&self.home, fs::Permissions::from_mode(0o700))
            .map_err(|_| "无法保护 Mihomo 控制接口目录".into())
    }

    pub(super) fn add_controller_config(&self, config: Vec<u8>) -> Result<Vec<u8>, String> {
        let mut value: Value = serde_json::from_slice(&config).map_err(|e| e.to_string())?;
        value["external-controller-unix"] = json!(self.controller_socket());
        serde_json::to_vec_pretty(&value).map_err(|e| e.to_string())
    }

    pub(crate) async fn controller_request(
        &self,
        method: reqwest::Method,
        path: &[&str],
        body: Option<Value>,
        query: &[(&str, &str)],
    ) -> Result<Value, String> {
        if !self.is_running().await {
            return Err("Mihomo 未运行，请先启动核心".into());
        }
        let client = self.controller_client()?;
        let mut url = reqwest::Url::parse("http://localhost/").unwrap();
        url.path_segments_mut()
            .unwrap()
            .extend(path.iter().copied());
        url.query_pairs_mut().extend_pairs(query.iter().copied());
        let readonly = method == reqwest::Method::GET
            && !path
                .iter()
                .any(|part| matches!(*part, "delay" | "healthcheck"));
        let mut request = client.request(method, url).timeout(if readonly {
            CONTROLLER_READ_TIMEOUT
        } else {
            Duration::from_secs(50)
        });
        if let Some(body) = body {
            request = request
                .header("Content-Type", "application/json")
                .body(body.to_string());
        }
        let mut response = request.send().await.map_err(|_| {
            "无法连接 Mihomo 控制接口，核心可能正在启动或订阅更新超时，请稍后重试".to_string()
        })?;
        if !response.status().is_success() {
            // Core errors can include subscription URLs and credentials. Never relay raw bodies.
            return Err(format!("Mihomo 操作失败（HTTP {}），请检查订阅是否为 Clash/Mihomo 格式、是否过期及网络连通性", response.status().as_u16()));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| "读取 Mihomo 状态失败")? {
            if bytes.len().saturating_add(chunk.len()) > MAX_CONTROLLER_BYTES {
                return Err("Mihomo 状态数据超过 8 MiB".into());
            }
            bytes.extend_from_slice(&chunk);
        }
        if bytes.is_empty() {
            return Ok(Value::Null);
        }
        if bytes.len() >= 32 * 1024 {
            let permit = self.controller_blocking_permit().await?;
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                serde_json::from_slice(&bytes).map_err(|_| "Mihomo 返回了无效状态".to_string())
            })
            .await
            .map_err(|_| "无法解析 Mihomo 状态".to_string())?
        } else {
            serde_json::from_slice(&bytes).map_err(|_| "Mihomo 返回了无效状态".into())
        }
    }

    pub async fn runtime(&self) -> Result<MihomoRuntime, String> {
        tokio::time::timeout(RUNTIME_READ_BUDGET, self.runtime_unlocked())
            .await
            .map_err(|_| "读取核心状态超时，请稍后重试".to_string())?
    }

    pub async fn runtime_conditional(
        &self,
        known_version: Option<&str>,
    ) -> Result<MihomoRuntimeReply, String> {
        let runtime = self.runtime().await?;
        let topology_unchanged = known_version
            .is_some_and(|known| !known.is_empty() && known == runtime.topology_version);
        Ok(MihomoRuntimeReply {
            runtime,
            topology_unchanged,
        })
    }

    pub async fn runtime_overview(&self) -> Result<MihomoOverview, String> {
        tokio::time::timeout(RUNTIME_READ_BUDGET, self.runtime_overview_unlocked())
            .await
            .map_err(|_| "读取核心状态超时，请稍后重试".to_string())?
    }

    pub async fn runtime_connections(&self) -> Result<MihomoConnections, String> {
        tokio::time::timeout(RUNTIME_READ_BUDGET, async {
            if !self.is_running().await {
                return Ok(MihomoConnections::default());
            }
            let identity = self.core_identity().await?;
            let epoch = self.controller_state.epoch.load(Ordering::Acquire);
            let snapshot = self.connections_snapshot(&identity).await?;
            if self.controller_state.epoch.load(Ordering::Acquire) != epoch {
                return Err("核心状态已变化，请重试".to_string());
            }
            Ok(MihomoConnections {
                running: true,
                connections: snapshot.connections.clone(),
            })
        })
        .await
        .map_err(|_| "读取核心连接超时，请稍后重试".to_string())?
    }

    async fn runtime_overview_unlocked(&self) -> Result<MihomoOverview, String> {
        if !self.is_running().await {
            return Ok(MihomoOverview::default());
        }
        let identity = self.core_identity().await?;
        let epoch = self.controller_state.epoch.load(Ordering::Acquire);
        let snapshot = self.connections_summary_snapshot(&identity).await?;
        if self.controller_state.epoch.load(Ordering::Acquire) != epoch {
            return Err("核心状态已变化，请重试".into());
        }
        let topology = self.controller_state.topology.try_lock().ok();
        let known = topology
            .as_ref()
            .and_then(|topology| topology.as_ref())
            .filter(|cache| cache.identity == identity && cache.epoch == epoch)
            .and_then(|cache| cache.value.as_ref().ok());
        Ok(MihomoOverview {
            running: true,
            node_count: known.map(|runtime| runtime.nodes.len()),
            group_count: known.map(|runtime| runtime.groups.len()),
            connection_count: snapshot.traffic.connections,
            #[cfg(test)]
            connections: Vec::new(),
            traffic: snapshot.traffic.clone(),
        })
    }

    async fn runtime_unlocked(&self) -> Result<MihomoRuntime, String> {
        if !self.is_running().await {
            return Ok(MihomoRuntime {
                topology_version: "stopped".into(),
                ..Default::default()
            });
        }
        let identity = self.core_identity().await?;
        let epoch = self.controller_state.epoch.load(Ordering::Acquire);
        let (topology, connections) = tokio::try_join!(
            self.runtime_topology(&identity),
            self.connections_summary_snapshot(&identity)
        )?;
        if self.controller_state.epoch.load(Ordering::Acquire) != epoch {
            return Err("核心状态已变化，请重试".into());
        }
        let mut runtime = (*topology).clone();
        runtime.traffic = connections.traffic.clone();
        runtime.connection_count = connections.traffic.connections;
        runtime.connections.clear();
        Ok(runtime)
    }

    async fn runtime_topology(&self, identity: &str) -> Result<Arc<MihomoRuntime>, String> {
        let mut cache = self.controller_state.topology.lock().await;
        let epoch = self.controller_state.epoch.load(Ordering::Acquire);
        if self.core_identity().await.as_deref() != Ok(identity) {
            return Err("核心状态已变化，请重试".into());
        }
        if let Some(cached) = cache.as_ref() {
            if cached.identity == identity
                && cached.epoch == epoch
                && cached.created.elapsed() < TOPOLOGY_CACHE_TTL
            {
                return cached.value.clone();
            }
        }
        let result: Result<Arc<MihomoRuntime>, String> = async {
            let (proxies, providers) = tokio::try_join!(
                self.controller_request(reqwest::Method::GET, &["proxies"], None, &[]),
                self.controller_request(reqwest::Method::GET, &["providers", "proxies"], None, &[]),
            )?;
            let settings = self.settings();
            let identity = identity.to_owned();
            let permit = self.controller_blocking_permit().await?;
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let mut runtime = runtime_view(&settings, &proxies, &providers);
                runtime.topology_version = topology_version(&identity, &runtime);
                Arc::new(runtime)
            })
            .await
            .map_err(|_| "无法整理 Mihomo 拓扑状态".to_string())
        }
        .await;
        if self.controller_state.epoch.load(Ordering::Acquire) != epoch
            || self.core_identity().await.as_deref() != Ok(identity)
        {
            return Err("核心状态已变化，请重试".into());
        }
        if result.is_ok() {
            *cache = Some(CachedTopology {
                identity: identity.into(),
                epoch,
                created: Instant::now(),
                value: result.clone(),
            });
        }
        result
    }

    pub async fn select_proxy(&self, group: &str, node: &str) -> Result<MihomoRuntime, String> {
        let _transition = self.transition.lock().await;
        let runtime = self.runtime_unlocked().await?;
        self.component_check_node(&runtime, node).await?;
        let target = runtime
            .groups
            .iter()
            .find(|g| g.name == group)
            .ok_or_else(|| "找不到策略组".to_string())?;
        if target.group_type != "Selector" {
            return Err("自动策略由核心选路；请先将该组改为手动选择并保存".into());
        }
        if !target.members.iter().any(|member| member == node) {
            return Err("该节点不属于当前策略组，请刷新节点或检查筛选条件".into());
        }
        self.invalidate_runtime_cache();
        let result = self
            .controller_request(
                reqwest::Method::PUT,
                &["proxies", group],
                Some(json!({"name": node})),
                &[],
            )
            .await;
        self.invalidate_runtime_cache();
        result?;
        if self.settings().close_connections_on_switch {
            let _ = self.close_all_connections().await;
        }
        let updated = self.runtime_unlocked().await?;
        if !updated
            .groups
            .iter()
            .any(|g| g.name == group && g.selected == node)
        {
            return Err("核心未确认策略切换，请刷新后重试".into());
        }
        Ok(updated)
    }

    pub async fn refresh_provider(&self, name: &str) -> Result<MihomoRuntime, String> {
        let _transition = self.transition.lock().await;
        if !self
            .settings()
            .proxy_providers
            .iter()
            .any(|p| p.name == name)
        {
            return Err("找不到已保存的订阅".into());
        }
        self.invalidate_runtime_cache();
        let result = self
            .controller_request(
                reqwest::Method::PUT,
                &["providers", "proxies", name],
                None,
                &[],
            )
            .await;
        self.invalidate_runtime_cache();
        result?;
        self.runtime_unlocked().await
    }

    pub async fn test_proxy(&self, name: &str) -> Result<u64, String> {
        self.test_proxy_with_url(name, "https://www.gstatic.com/generate_204")
            .await
    }

    async fn test_proxy_with_url(&self, name: &str, url: &str) -> Result<u64, String> {
        let runtime = self.runtime().await?;
        self.component_check_node(&runtime, name).await?;
        let path = if let Some(node) = runtime.nodes.iter().find(|node| node.name == name) {
            vec![
                "providers",
                "proxies",
                node.provider.as_str(),
                name,
                "healthcheck",
            ]
        } else if runtime.groups.iter().any(|group| group.name == name) {
            vec!["proxies", name, "delay"]
        } else {
            return Err("找不到节点或策略组".into());
        };
        let result = self
            .controller_request(
                reqwest::Method::GET,
                &path,
                None,
                &[("timeout", "5000"), ("url", url)],
            )
            .await?;
        self.invalidate_runtime_cache();
        result["delay"]
            .as_u64()
            .ok_or_else(|| "节点连通测试失败".into())
    }

    pub async fn close_connection(&self, id: &str) -> Result<(), String> {
        let trimmed = id.trim();
        if trimmed.is_empty()
            || trimmed.len() > 128
            || trimmed
                .bytes()
                .any(|b| !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
        {
            return Err("连接 ID 格式无效".into());
        }
        self.controller_request(reqwest::Method::DELETE, &["connections", trimmed], None, &[])
            .await?;
        self.invalidate_runtime_cache();
        Ok(())
    }

    pub async fn close_all_connections(&self) -> Result<(), String> {
        self.controller_request(reqwest::Method::DELETE, &["connections"], None, &[])
            .await?;
        self.invalidate_runtime_cache();
        Ok(())
    }

    pub async fn test_group_delays(&self, group: &str) -> Result<Value, String> {
        let runtime = self.runtime().await?;
        if !runtime.groups.iter().any(|g| g.name == group) {
            return Err("找不到指定策略组".into());
        }
        let result = self
            .controller_request(
                reqwest::Method::GET,
                &["group", group, "delay"],
                None,
                &[
                    ("timeout", "5000"),
                    ("url", "https://www.gstatic.com/generate_204"),
                ],
            )
            .await?;
        self.invalidate_runtime_cache();
        Ok(result)
    }
}

fn runtime_view(settings: &MihomoSettings, proxies: &Value, providers: &Value) -> MihomoRuntime {
    let mut nodes = BTreeMap::new();
    let mut provider_views = Vec::new();
    for configured in &settings.proxy_providers {
        let provider = &providers["providers"][&configured.name];
        let list = provider["proxies"].as_array();
        provider_views.push(RuntimeProvider {
            name: configured.name.clone(),
            node_count: list.map_or(0, Vec::len),
            updated_at: provider["updatedAt"].as_str().unwrap_or_default().into(),
        });
        for node in list.into_iter().flatten() {
            let Some(name) = node["name"].as_str() else {
                continue;
            };
            let latest = node["history"].as_array().and_then(|h| h.last());
            let delay = latest.and_then(|h| h["delay"].as_u64()).filter(|d| *d > 0);
            nodes.insert(
                name.to_string(),
                RuntimeNode {
                    name: name.into(),
                    node_type: node["type"].as_str().unwrap_or("Unknown").into(),
                    provider: configured.name.clone(),
                    alive: node["alive"].as_bool(),
                    delay_ms: delay,
                },
            );
        }
    }
    let names = std::iter::once("PROXY").chain(
        settings
            .proxy_groups
            .iter()
            .chain(
                settings
                    .imported_proxy_groups
                    .iter()
                    .filter(|_| settings.quanx_enabled),
            )
            .map(|g| g.name.as_str()),
    );
    let groups = names
        .filter_map(|name| {
            let group = &proxies["proxies"][name];
            let members = group["all"].as_array()?;
            Some(RuntimeGroup {
                name: name.into(),
                group_type: group["type"].as_str().unwrap_or_default().into(),
                selected: group["now"].as_str().unwrap_or_default().into(),
                members: members
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect(),
            })
        })
        .collect();
    MihomoRuntime {
        running: true,
        nodes: Arc::new(nodes.into_values().collect()),
        providers: Arc::new(provider_views),
        groups: Arc::new(groups),
        topology_version: String::new(),
        connections: Vec::new(),
        connection_count: 0,
        traffic: RuntimeTraffic::default(),
    }
}

#[cfg(test)]
fn traffic_view(connections: &Value) -> RuntimeTraffic {
    RuntimeTraffic {
        upload_total: connections["uploadTotal"].as_u64().unwrap_or_default(),
        download_total: connections["downloadTotal"].as_u64().unwrap_or_default(),
        connections: connections["connections"].as_array().map_or(0, Vec::len),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn ad_block_log_parser_keeps_only_the_dedicated_reject_provider_and_host() {
        let accepted = serde_json::json!({
            "message":"[TCP] 192.168.5.20:51000 --> Ads.Example.com:443 match RuleSet(__meridian_ads) using REJECT"
        });
        let record = parse_ad_block_log_line(accepted.to_string().as_bytes()).unwrap();
        assert_eq!(record.host, "ads.example.com");

        for message in [
            "[TCP] 192.168.5.20:51000 --> example.com:443 match RuleSet(other) using REJECT",
            "[TCP] 192.168.5.20:51000 --> example.com:443 match RuleSet(__meridian_ads) using DIRECT",
            "[TCP] 192.168.5.20:51000 --> example.com:443 match RuleSet(__meridian_ads) using REJECT-DROP",
            "[TCP] 192.168.5.20:51000 --> example.com:443 match DomainSuffix(__meridian_ads) using REJECT",
            "[TCP] 192.168.5.20:51000 --> bad host:443 match RuleSet(__meridian_ads) using REJECT",
        ] {
            let line = serde_json::json!({"message":message}).to_string();
            assert!(parse_ad_block_log_line(line.as_bytes()).is_none(), "{message}");
        }
        // Payload-only structured events and case-insensitive provider names still match.
        let payload_event = serde_json::json!({
            "payload": "[UDP] 192.168.5.20:51001 --> Track.Example.com:443 match RuleSet(__MERIDIAN_ADS) using REJECT"
        });
        let record = parse_ad_block_log_line(payload_event.to_string().as_bytes()).unwrap();
        assert_eq!(record.host, "track.example.com");
        // Fast pre-filter rejects non-matching lines before JSON parsing.
        assert!(parse_ad_block_log_line(b"not json at all without provider").is_none());
    }

    #[tokio::test]
    async fn clearing_discards_buffered_records_and_keeps_later_hits() {
        let root = std::env::temp_dir().join(format!(
            "meridian-ad-clear-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let home = root.join("mihomo");
        let manager = MihomoManager::new(&home, "test-if".into());
        let record = |host: &str| crate::storage::AdBlockRecord {
            timestamp: 1_800_000_000,
            host: host.into(),
        };
        let mut pending = vec![(0, record("before-clear.example"))];

        manager.clear_ad_block_records().await.unwrap();
        manager.flush_ad_block_records(&mut pending);
        manager.ad_block_writer.flush().await.unwrap();
        assert!(manager.ad_block_records().await.unwrap().is_empty());

        let generation = manager.ad_block_writer.generation();
        pending.push((generation, record("after-clear.example")));
        manager.flush_ad_block_records(&mut pending);
        manager.ad_block_writer.flush().await.unwrap();
        let records = manager.ad_block_records().await.unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].host, "after-clear.example");
        manager.ad_block_writer.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn traffic_uses_core_totals_and_all_connections_before_display_limit() {
        let connections = json!({"uploadTotal": 123456, "downloadTotal": 987654,
            "connections": (0..45).map(|i| json!({"id": i})).collect::<Vec<_>>()});
        let traffic = traffic_view(&connections);
        assert_eq!(traffic.upload_total, 123456);
        assert_eq!(traffic.download_total, 987654);
        assert_eq!(traffic.connections, 45);
        let missing = traffic_view(&Value::Null);
        assert_eq!(missing.upload_total, 0);
        assert_eq!(missing.download_total, 0);
        assert_eq!(missing.connections, 0);
    }

    #[test]
    fn streamed_connections_count_every_entry_but_retain_only_thirty_and_numeric_ports() {
        let payload = json!({
            "proxyUploadTotal": 4, "proxyDownloadTotal": 9,
            "uploadTotal": 100, "downloadTotal": 200,
            "connections": (0..1200).map(|index| json!({
                "metadata": {"host": format!("host-{index}.example"), "sourceIP": "192.0.2.1", "sourcePort": 12345, "destinationIP": "192.0.2.2", "destinationPort": "443"},
                "rule": "MATCH", "chains": ["DIRECT"], "ignored": [1,2,3]
            })).collect::<Vec<_>>()
        }).to_string();
        let snapshot = ConnectionsSnapshot::from_reader(payload.as_bytes()).unwrap();
        assert_eq!(snapshot.traffic.connections, 1200);
        assert_eq!(snapshot.connections.len(), 30);
        assert_eq!(snapshot.connections[0].host, "host-1199.example");
        assert_eq!(snapshot.connections[29].host, "host-1170.example");
        assert_eq!(snapshot.connections[0].source, "192.0.2.1:12345");
        assert_eq!(snapshot.connections[0].destination, "192.0.2.2:443");
        assert_eq!(snapshot.proxy_upload_total, Some(4));
        assert_eq!(snapshot.proxy_download_total, Some(9));
        assert!(ConnectionsSnapshot::from_reader(&b"{\"connections\":["[..]).is_err());
        assert_eq!(
            ConnectionsSnapshot::from_reader(&b"{\"connections\":null}"[..])
                .unwrap()
                .traffic
                .connections,
            0
        );
    }

    #[test]
    fn summary_parsing_counts_connections_without_retaining_detail() {
        let payload = json!({
            "uploadTotal": 17,
            "downloadTotal": 29,
            "connections": (0..4).map(|index| json!({"metadata":{"host":format!("host-{index}.example")}})).collect::<Vec<_>>()
        }).to_string();
        let summary: CoreConnectionSummary = serde_json::from_str(&payload).unwrap();
        let traffic = summary.traffic();
        assert_eq!(traffic.upload_total, 17);
        assert_eq!(traffic.download_total, 29);
        assert_eq!(traffic.connections, 4);

        let count_only: CoreConnectionSummary =
            serde_json::from_str(r#"{"connectionCount":9,"uploadTotal":1,"downloadTotal":2}"#)
                .unwrap();
        assert_eq!(count_only.traffic().connections, 9);
    }

    #[cfg(unix)]
    struct FakeController {
        manager: Arc<MihomoManager>,
        requests: Arc<std::sync::atomic::AtomicUsize>,
        delay_ms: Arc<std::sync::atomic::AtomicU64>,
        compact_supported: Arc<std::sync::atomic::AtomicBool>,
        summary_requests: Arc<std::sync::atomic::AtomicUsize>,
        root: PathBuf,
        server: tokio::task::JoinHandle<()>,
    }

    #[cfg(unix)]
    impl FakeController {
        async fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "meridian-runtime-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let manager = Arc::new(MihomoManager::new(root.join("mihomo"), "test-if".into()));
            fs::create_dir_all(&manager.home).unwrap();
            let listener = tokio::net::UnixListener::bind(manager.controller_socket()).unwrap();
            let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let delay_ms = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let compact_supported = Arc::new(std::sync::atomic::AtomicBool::new(true));
            let summary_requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let compact = compact_supported.clone();
            let summary_count = summary_requests.clone();
            let request_count = requests.clone();
            let delay = delay_ms.clone();
            let server = tokio::spawn(async move {
                loop {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let request_count = request_count.clone();
                    let delay = delay.clone();
                    let compact = compact.clone();
                    let summary_count = summary_count.clone();
                    tokio::spawn(async move {
                        let mut request = vec![0; 4096];
                        let length = socket.read(&mut request).await.unwrap();
                        let path = String::from_utf8_lossy(&request[..length])
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or("")
                            .to_string();
                        request_count.fetch_add(1, Ordering::AcqRel);
                        tokio::time::sleep(Duration::from_millis(delay.load(Ordering::Acquire)))
                            .await;
                        let path = path.split('?').next().unwrap_or("");
                        let unsupported =
                            path == "/connections/summary" && !compact.load(Ordering::Acquire);
                        if path == "/connections/summary" {
                            summary_count.fetch_add(1, Ordering::AcqRel);
                        }
                        let body = match path {
                            "/connections/summary" => json!({"proxyUploadTotal": 4, "proxyDownloadTotal":9, "uploadTotal":100, "downloadTotal":200, "connectionCount":45, "connections": (15..45).map(|index| json!({"metadata":{"host":format!("host-{index}.example")}})).collect::<Vec<_>>()}),
                            "/connections" => json!({"proxyUploadTotal": 4, "proxyDownloadTotal":9, "uploadTotal":100, "downloadTotal":200, "connections": (0..45).map(|index| json!({"metadata":{"host":format!("host-{index}.example")}})).collect::<Vec<_>>()}),
                            "/proxies" => json!({"proxies":{"PROXY":{"type":"Selector","now":"DIRECT","all":["DIRECT"]}}}),
                            _ => json!({"providers":{}}),
                        }.to_string();
                        let status = if unsupported {
                            "404 Not Found"
                        } else {
                            "200 OK"
                        };
                        let response = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                        let _ = socket.write_all(response.as_bytes()).await;
                    });
                }
            });
            let child = Command::new("sh")
                .arg("-c")
                .arg("exec sleep 60")
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            *manager.child.lock().await = Some(child);
            Self {
                manager,
                requests,
                delay_ms,
                compact_supported,
                summary_requests,
                root,
                server,
            }
        }

        async fn finish(self) {
            if let Some(mut child) = self.manager.child.lock().await.take() {
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
            self.server.abort();
            let _ = fs::remove_dir_all(self.root);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn conditional_runtime_shares_topology_and_omits_only_unchanged_fields() {
        let fixture = FakeController::new().await;
        let first = fixture.manager.runtime().await.unwrap();
        let second = fixture.manager.runtime().await.unwrap();
        assert!(Arc::ptr_eq(&first.nodes, &second.nodes));
        assert!(Arc::ptr_eq(&first.groups, &second.groups));
        let reply = fixture
            .manager
            .runtime_conditional(Some(&first.topology_version))
            .await
            .unwrap();
        let view = serde_json::to_value(reply).unwrap();
        assert_eq!(view["topology_unchanged"], true);
        assert_eq!(view["connection_count"], 45);
        assert!(view.get("connections").is_none());
        assert!(first.connections.is_empty());
        for field in ["nodes", "providers", "groups"] {
            assert!(view.get(field).is_none());
        }
        fixture.manager.invalidate_runtime_cache();
        let refreshed = fixture.manager.runtime().await.unwrap();
        assert_eq!(
            first.topology_version, refreshed.topology_version,
            "unchanged content keeps its version across cache refreshes"
        );
        assert_ne!(
            topology_version("different-core", &refreshed),
            refreshed.topology_version
        );
        fixture.finish().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn old_core_summary_fallback_is_probed_once_per_core_identity() {
        let fixture = FakeController::new().await;
        fixture.compact_supported.store(false, Ordering::Release);
        let first = fixture.manager.runtime_overview().await.unwrap();
        assert_eq!(first.connection_count, 45);
        assert!(first.connections.is_empty());
        assert_eq!(fixture.summary_requests.load(Ordering::Acquire), 1);
        fixture.manager.invalidate_runtime_cache();
        fixture.manager.runtime_overview().await.unwrap();
        assert_eq!(fixture.summary_requests.load(Ordering::Acquire), 1);
        assert_eq!(fixture.requests.load(Ordering::Acquire), 3);
        fixture.finish().await;
    }

    #[test]
    fn disabled_quanx_does_not_publish_retained_imported_groups() {
        let mut settings = MihomoSettings::default();
        settings.imported_proxy_groups.push(ProxyGroup {
            name: "imported".into(),
            group_type: "select".into(),
            filter: String::new(),
            members: vec!["DIRECT".into()],
        });
        let proxies = json!({"proxies":{"PROXY":{"all":["DIRECT"]},"imported":{"all":["DIRECT"]}}});
        let enabled = runtime_view(&settings, &proxies, &json!({}));
        assert!(enabled.groups.iter().any(|group| group.name == "imported"));
        settings.quanx_enabled = false;
        let disabled = runtime_view(&settings, &proxies, &json!({}));
        assert!(!disabled.groups.iter().any(|group| group.name == "imported"));
        assert_eq!(
            settings.imported_proxy_groups.len(),
            1,
            "the switch preserves retained imported data"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn concurrent_runtime_reads_share_snapshots_and_overview_skips_topology_queries() {
        let fixture = FakeController::new().await;
        let (first, second) = tokio::join!(fixture.manager.runtime(), fixture.manager.runtime());
        let first = first.unwrap();
        let second = second.unwrap();
        assert_eq!(first.connection_count, 45);
        assert_eq!(second.connection_count, 45);
        assert!(first.connections.is_empty());
        assert!(second.connections.is_empty());
        assert_eq!(fixture.requests.load(Ordering::Acquire), 3);
        let overview = fixture.manager.runtime_overview().await.unwrap();
        assert_eq!(overview.connection_count, 45);
        assert_eq!(overview.group_count, Some(1));
        assert_eq!(fixture.requests.load(Ordering::Acquire), 3);
        fixture.manager.invalidate_runtime_cache();
        let overview = fixture.manager.runtime_overview().await.unwrap();
        assert_eq!(overview.group_count, None);
        assert_eq!(fixture.requests.load(Ordering::Acquire), 4);
        fixture.finish().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn overview_omits_connection_details_until_the_detail_read() {
        let fixture = FakeController::new().await;
        let overview = fixture.manager.runtime_overview().await.unwrap();
        let view = serde_json::to_value(&overview).unwrap();
        assert_eq!(overview.connection_count, 45);
        assert_eq!(overview.traffic.upload_total, 100);
        assert_eq!(overview.traffic.download_total, 200);
        assert!(overview.connections.is_empty());
        assert!(view.get("connections").is_none());
        assert_eq!(fixture.requests.load(Ordering::Acquire), 1);

        let details = fixture.manager.runtime_connections().await.unwrap();
        assert_eq!(details.connections.len(), 30);
        assert_eq!(details.connections[0].host, "host-44.example");
        assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
        fixture.finish().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn slow_status_reads_do_not_hold_transition_or_publish_invalidated_state() {
        let fixture = FakeController::new().await;
        fixture.delay_ms.store(200, Ordering::Release);
        let manager = fixture.manager.clone();
        let read = tokio::spawn(async move { manager.runtime_overview().await });
        while fixture.requests.load(Ordering::Acquire) == 0 {
            tokio::task::yield_now().await;
        }
        let transition =
            tokio::time::timeout(Duration::from_millis(50), fixture.manager.transition.lock())
                .await
                .expect("read held transition lock");
        fixture.manager.invalidate_runtime_cache();
        drop(transition);
        assert!(read.await.unwrap().is_err());
        fixture.delay_ms.store(0, Ordering::Release);
        assert_eq!(
            fixture
                .manager
                .runtime_overview()
                .await
                .unwrap()
                .connection_count,
            45
        );
        assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
        fixture.finish().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn core_identity_change_rejects_slow_response_even_without_invalidation() {
        let fixture = FakeController::new().await;
        fixture.delay_ms.store(200, Ordering::Release);
        let manager = fixture.manager.clone();
        let read = tokio::spawn(async move { manager.runtime_overview().await });
        while fixture.requests.load(Ordering::Acquire) == 0 {
            tokio::task::yield_now().await;
        }
        if let Some(mut child) = fixture.manager.child.lock().await.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        assert!(read.await.unwrap().is_err());
        fixture.finish().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stalled_controller_reads_have_a_short_deadline_and_cache_the_failure() {
        let fixture = FakeController::new().await;
        fixture.delay_ms.store(5000, Ordering::Release);
        let started = Instant::now();
        let result =
            tokio::time::timeout(Duration::from_secs(4), fixture.manager.runtime_overview()).await;
        assert!(result
            .expect("controller read exceeded its deadline")
            .is_err());
        assert!(started.elapsed() >= CONTROLLER_READ_TIMEOUT);
        assert!(fixture.manager.runtime_overview().await.is_err());
        assert_eq!(fixture.requests.load(Ordering::Acquire), 1);
        fixture.finish().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn runtime_deadline_includes_waiting_for_a_shared_read() {
        let fixture = FakeController::new().await;
        let guard = fixture.manager.controller_state.connections.lock().await;
        let started = Instant::now();
        assert!(
            tokio::time::timeout(Duration::from_secs(4), fixture.manager.runtime_overview())
                .await
                .unwrap()
                .is_err()
        );
        assert!(started.elapsed() >= RUNTIME_READ_BUDGET);
        assert_eq!(fixture.requests.load(Ordering::Acquire), 0);
        drop(guard);
        fixture.finish().await;
    }

    #[test]
    fn runtime_never_exposes_provider_urls_or_node_credentials() {
        let mut settings = MihomoSettings::default();
        settings.proxy_providers.push(ProxyProvider {
            name: "sub".into(),
            url: "https://secret.example/token".into(),
            update_interval_minutes: 60,
        });
        let providers = json!({"providers":{"sub":{"url":"secret-url","proxies":[{"name":"node","type":"Vless","password":"secret-password","uuid":"secret-uuid","history":[{"delay":42}]}]}}});
        let proxies = json!({"proxies":{"PROXY":{"type":"Selector","now":"node","all":["node"]}}});
        let view = runtime_view(&settings, &proxies, &providers);
        assert_eq!(view.nodes.len(), 1);
        assert_eq!(view.nodes[0].delay_ms, Some(42));
        let serialized = serde_json::to_string(&view).unwrap();
        assert!(!serialized.contains("secret"));
    }

    #[tokio::test]
    async fn real_core_subscription_policy_switch_routing_and_selection_persistence() {
        let Some(binary) = std::env::var_os("MIHOMO_TEST_BIN") else {
            return;
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let special = "节点 / 百分% # 中文";
        let fixture = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buffer = vec![0; 8192];
                    let size = stream.read(&mut buffer).await.unwrap();
                    let request = String::from_utf8_lossy(&buffer[..size]);
                    let path = request.split_whitespace().nth(1).unwrap_or("");
                    let body = if request.starts_with("CONNECT ") {
                        stream
                            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                            .await
                            .unwrap();
                        let _ = stream.read(&mut [0; 8192]).await.unwrap();
                        "via-proxy".into()
                    } else if path == "/sub" {
                        json!({"proxies":[
                            {"name":special,"type":"http","server":"127.0.0.1","port":port},
                            {"name":"second","type":"http","server":"127.0.0.1","port":port}
                        ]})
                        .to_string()
                    } else if path.starts_with("http://route.invalid/") {
                        "via-proxy".into()
                    } else {
                        "via-direct".into()
                    };
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    stream.write_all(response.as_bytes()).await.unwrap();
                });
            }
        });
        let home = std::env::temp_dir().join(format!(
            "zx-control-{}-{}",
            std::process::id(),
            super::super::unix_now()
        ));
        let manager = MihomoManager::new(home.join("home"), "test-if-missing".into());
        let mut settings = manager.settings();
        settings.binary_path = PathBuf::from(binary).to_string_lossy().into_owned();
        settings.data_dir = home.join("data").to_string_lossy().into_owned();
        let free_port = || {
            std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        };
        settings.mixed_port = free_port();
        settings.redir_port = free_port();
        settings.dns_port = free_port();
        settings.enabled = true;
        settings.geo_auto_update = false;
        settings.route_cn_direct = false;
        settings.proxy_providers.push(ProxyProvider {
            name: "sub".into(),
            url: format!("http://127.0.0.1:{port}/sub"),
            update_interval_minutes: 60,
        });
        settings.proxy_groups.push(ProxyGroup {
            name: "AI / 中文".into(),
            group_type: "select".into(),
            filter: String::new(),
            members: vec!["PROXY".into(), "DIRECT".into()],
        });
        settings.proxy_groups.push(ProxyGroup {
            name: "Empty subscription filter".into(),
            group_type: "select".into(),
            filter: "^no-matching-node$".into(),
            members: Vec::new(),
        });
        settings.quanx_config_url = format!("http://127.0.0.1:{port}/qx");
        manager.set_quanx_cache(QuanxCache {
            source_url: settings.quanx_config_url.clone(),
            rules: vec![
                "DOMAIN,route.invalid,AI / 中文".into(),
                "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve".into(),
            ],
            ..Default::default()
        });
        manager.apply_settings(settings.clone()).await.unwrap();
        let runtime = manager.runtime().await.unwrap();
        assert_eq!(runtime.providers[0].node_count, 2);
        assert_eq!(runtime.nodes.len(), 2);
        assert_eq!(
            runtime
                .groups
                .iter()
                .find(|g| g.name == "Empty subscription filter")
                .unwrap()
                .members,
            vec!["REJECT"]
        );
        assert!(runtime
            .groups
            .iter()
            .find(|g| g.name == "AI / 中文")
            .unwrap()
            .members
            .contains(&special.to_string()));
        manager.select_proxy("AI / 中文", special).await.unwrap();
        assert!(manager
            .select_proxy("AI / 中文", "nonexistent")
            .await
            .is_err());
        assert!(manager.refresh_provider("not-saved").await.is_err());
        manager.refresh_provider("sub").await.unwrap();
        assert!(manager
            .test_proxy_with_url(special, "http://route.invalid/check")
            .await
            .is_ok());
        let client = reqwest::Client::builder()
            .no_proxy()
            .proxy(
                reqwest::Proxy::all(format!("http://127.0.0.1:{}", settings.mixed_port)).unwrap(),
            )
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let proxied = client
            .get("http://route.invalid/check")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(proxied, "via-proxy");
        let direct = client
            .get(format!("http://127.0.0.1:{port}/direct"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(direct, "via-direct");
        manager.select_proxy("AI / 中文", "second").await.unwrap();
        // A DNS-only edit from another page must preserve the latest running state and schedule.
        manager
            .patch_settings(
                json!({"daily_restart_time":"05:30"})
                    .as_object()
                    .unwrap()
                    .clone(),
            )
            .await
            .unwrap();
        let mut dns = settings.dns.clone();
        dns.respect_rules = true;
        manager
            .patch_settings(json!({"dns":dns}).as_object().unwrap().clone())
            .await
            .unwrap();
        assert!(manager.settings().enabled);
        assert_eq!(manager.settings().daily_restart_time, "05:30");
        assert!(manager.settings().dns.respect_rules);
        assert!(manager
            .patch_settings(json!({"unknown":true}).as_object().unwrap().clone())
            .await
            .is_err());
        tokio::time::sleep(Duration::from_millis(300)).await;
        manager.restart().await.unwrap();
        let runtime = manager.runtime().await.unwrap();
        assert_eq!(
            runtime
                .groups
                .iter()
                .find(|g| g.name == "AI / 中文")
                .unwrap()
                .selected,
            "second"
        );
        manager.shutdown().await;
        fixture.abort();
        fs::remove_dir_all(home).unwrap();
    }
}
