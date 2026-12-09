use crate::config::{
    hash_password, normalize_outbound_group, parse_daily_hm, save_state_atomic, verify_password,
    OutboundGroup, ProxyNode, SavedState, MIN_URLTEST_INTERVAL_SECS,
};
use crate::fakeip::{DomainRules, FakeIpPool};
use crate::outbound::{test_node_latency, ProxyStream};
use crate::sys::get_original_dst_v4;
use crate::vless::TargetAddr;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

/// Zero-lock, zero-allocation stream wrapper that increments atomic byte counters
/// as chunks flow through (no background timer, ~1 ns per read/write buffer).
struct CountingStream<'a, S> {
    inner: S,
    up: &'a AtomicU64,
    down: &'a AtomicU64,
}

impl<'a, S> CountingStream<'a, S> {
    fn new(inner: S, up: &'a AtomicU64, down: &'a AtomicU64) -> Self {
        Self { inner, up, down }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let n = buf.filled().len().saturating_sub(before);
            if n > 0 {
                self.up.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                self.down.fetch_add(*n as u64, Ordering::Relaxed);
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub const OUTBOUND_GROUP_PREFIX: &str = "group:";
const CST_OFFSET_SECS: u64 = 8 * 3600;

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnRecord {
    pub ts_secs: u64,
    pub mode: String,
    pub peer: String,
    pub target: String,
    pub group: String,
    pub node: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportSummary {
    pub total: usize,
    pub added: usize,
    pub overwritten: usize,
    pub skipped: usize,
    pub new_tags: Vec<String>,
    pub duplicate_tags: Vec<String>,
    pub unsupported_tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DomainCheckResult {
    pub domain: String,
    /// "direct_group" | "proxy" | "unmatched_direct"
    pub action: String,
    pub matched_group: Option<String>,
    pub configured_outbound: String,
    pub resolved_node: Option<String>,
    pub dns_behavior: String,
    pub traffic_path: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupTestResult {
    pub group_name: String,
    pub selected: Option<String>,
    pub best_latency_ms: Option<i64>,
    pub tested: usize,
    pub last_tested_unix: u64,
}

pub enum RouteDecision {
    Direct(String),
    Proxy(Box<ProxyNode>, String),
}

pub struct AppState {
    pub started_at: Instant,
    pub lan_if: String,
    pub dns_port: u16,
    pub tcp_port: u16,
    pub state_path: Option<String>,
    pub system_metrics: Arc<crate::system_metrics::SystemMetrics>,
    pub nodes: RwLock<Vec<ProxyNode>>,
    pub outbound_groups: RwLock<Vec<OutboundGroup>>,
    pub active_node_tag: RwLock<String>,
    pub admin_password_hash: RwLock<String>,
    pub prev_cpu_stat: Mutex<Option<(u64, u64)>>,
    pub latencies_ms: RwLock<HashMap<String, i64>>,
    pub pool: Arc<FakeIpPool>,
    pub rules: Arc<DomainRules>,
    pub active_conns: AtomicU64,
    pub total_conns: AtomicU64,
    pub failed_conns: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
    pub recent_conns: RwLock<VecDeque<ConnRecord>>,
}

impl AppState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        nodes: Vec<ProxyNode>,
        outbound_groups: Vec<OutboundGroup>,
        default_tag: Option<String>,
        admin_password_hash: String,
        pool: Arc<FakeIpPool>,
        rules: Arc<DomainRules>,
        lan_if: String,
        dns_port: u16,
        tcp_port: u16,
        state_path: Option<String>,
    ) -> Self {
        let active_tag = default_tag
            .filter(|t| nodes.iter().any(|n| n.tag == *t && n.supported))
            .or_else(|| nodes.iter().find(|n| n.supported).map(|n| n.tag.clone()))
            .unwrap_or_default();
        let norm_groups = outbound_groups
            .into_iter()
            .map(normalize_outbound_group)
            .collect();
        let metrics_path = state_path.as_deref().map(|path| {
            crate::storage::application_db_path(
                std::path::Path::new(path)
                    .parent()
                    .unwrap_or_else(|| std::path::Path::new(".")),
            )
        });
        Self {
            started_at: Instant::now(),
            lan_if,
            dns_port,
            tcp_port,
            state_path,
            system_metrics: Arc::new(crate::system_metrics::SystemMetrics::new(metrics_path)),
            nodes: RwLock::new(nodes),
            outbound_groups: RwLock::new(norm_groups),
            active_node_tag: RwLock::new(active_tag),
            admin_password_hash: RwLock::new(admin_password_hash),
            prev_cpu_stat: Mutex::new(None),
            latencies_ms: RwLock::new(HashMap::new()),
            pool,
            rules,
            active_conns: AtomicU64::new(0),
            total_conns: AtomicU64::new(0),
            failed_conns: AtomicU64::new(0),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
            recent_conns: RwLock::new(VecDeque::with_capacity(32)),
        }
    }

    pub fn verify_admin_password(&self, pw: &str) -> bool {
        let stored = self.admin_password_hash.read().unwrap();
        verify_password(pw, &stored)
    }

    pub fn is_default_password(&self) -> bool {
        let stored = self.admin_password_hash.read().unwrap();
        stored.trim().is_empty()
            || (!stored.starts_with("v2:") && verify_password("admin", &stored))
    }

    pub fn public_password_ready(&self) -> bool {
        self.admin_password_hash.read().unwrap().starts_with("v2:")
    }

    pub fn password_setup_required(&self) -> bool {
        self.admin_password_hash.read().unwrap().trim().is_empty()
    }

    pub fn initialize_admin_password(&self, new_pw: &str) -> Result<(), String> {
        let trimmed = new_pw.trim();
        validate_admin_password(trimmed)?;
        let hashed = hash_password(trimmed);
        let mut stored_hash = self.admin_password_hash.write().unwrap();
        if !stored_hash.trim().is_empty() {
            return Err("管理密码已完成初始化，请使用登录页面登录".into());
        }
        if let Some(path) = self.state_path.as_deref() {
            let saved = SavedState {
                active_node_tag: self.active_node_tag.read().unwrap().clone(),
                nodes: self.nodes.read().unwrap().clone(),
                groups: self.rules.get_groups(),
                outbound_groups: self.outbound_groups.read().unwrap().clone(),
                admin_password_hash: hashed.clone(),
            };
            save_state_atomic(path, &saved)?;
        }
        *stored_hash = hashed;
        Ok(())
    }

    pub fn change_admin_password(&self, old_pw: &str, new_pw: &str) -> Result<(), String> {
        if !self.verify_admin_password(old_pw) {
            return Err("当前密码不正确".to_string());
        }
        let trimmed = new_pw.trim();
        validate_admin_password(trimmed)?;
        let hashed = hash_password(trimmed);
        *self.admin_password_hash.write().unwrap() = hashed;
        Ok(())
    }

    pub fn persist_state(&self) {
        if let Some(ref path) = self.state_path {
            let saved = SavedState {
                active_node_tag: self.active_node_tag.read().unwrap().clone(),
                nodes: self.nodes.read().unwrap().clone(),
                groups: self.rules.get_groups(),
                outbound_groups: self.outbound_groups.read().unwrap().clone(),
                admin_password_hash: self.admin_password_hash.read().unwrap().clone(),
            };
            if let Err(e) = save_state_atomic(path, &saved) {
                eprintln!("[state] save {} failed: {}", path, e);
            }
        }
    }

    pub fn current_default_node(&self) -> Option<ProxyNode> {
        let tag = self.active_node_tag.read().unwrap().clone();
        let nodes = self.nodes.read().unwrap();
        nodes
            .iter()
            .find(|n| n.tag == tag && n.supported)
            .or_else(|| nodes.iter().find(|n| n.supported))
            .cloned()
    }

    pub fn find_supported_node(&self, tag: &str) -> Option<ProxyNode> {
        let nodes = self.nodes.read().unwrap();
        nodes.iter().find(|n| n.tag == tag && n.supported).cloned()
    }

    pub fn find_node_by_tag(&self, tag: &str) -> Option<ProxyNode> {
        let nodes = self.nodes.read().unwrap();
        nodes.iter().find(|n| n.tag == tag).cloned()
    }

    /// Replace an existing node by `original_tag`, cascading tag renames across all references.
    pub fn update_node_by_tag(&self, original_tag: &str, updated: ProxyNode) -> Result<(), String> {
        let new_tag = updated.tag.clone();
        {
            let mut nodes = self.nodes.write().unwrap();
            let pos = nodes
                .iter()
                .position(|n| n.tag == original_tag)
                .ok_or_else(|| format!("未找到节点: {}", original_tag))?;
            if new_tag != original_tag && nodes.iter().any(|n| n.tag == new_tag) {
                return Err(format!("节点名称「{}」已存在，请换一个名称", new_tag));
            }
            nodes[pos] = updated;
        }
        if new_tag != original_tag {
            {
                let mut active = self.active_node_tag.write().unwrap();
                if *active == original_tag {
                    *active = new_tag.clone();
                }
            }
            {
                let mut ogs = self.outbound_groups.write().unwrap();
                for g in ogs.iter_mut() {
                    for m in g.members.iter_mut() {
                        if *m == original_tag {
                            *m = new_tag.clone();
                        }
                    }
                    if g.selected.as_deref() == Some(original_tag) {
                        g.selected = Some(new_tag.clone());
                    }
                }
            }
            {
                let mut dgs = self.rules.get_groups();
                let mut changed = false;
                for dg in dgs.iter_mut() {
                    if dg.outbound == original_tag {
                        dg.outbound = new_tag.clone();
                        changed = true;
                    }
                }
                if changed {
                    self.rules.set_groups(dgs);
                }
            }
            let mut lats = self.latencies_ms.write().unwrap();
            if let Some(v) = lats.remove(original_tag) {
                lats.insert(new_tag, v);
            }
        }
        Ok(())
    }

    pub fn get_outbound_groups(&self) -> Vec<OutboundGroup> {
        self.outbound_groups.read().unwrap().clone()
    }

    pub fn set_outbound_groups(&self, incoming: Vec<OutboundGroup>) {
        let existing = self.outbound_groups.read().unwrap().clone();
        let mut next = Vec::with_capacity(incoming.len());
        for raw in incoming {
            let mut g = normalize_outbound_group(raw);
            // Preserve runtime selection/timestamp if group already existed and selection is still valid
            if let Some(old) = existing.iter().find(|x| x.name == g.name) {
                if g.selected.is_none() {
                    if let Some(ref old_sel) = old.selected {
                        if g.members.contains(old_sel) {
                            g.selected = Some(old_sel.clone());
                        }
                    }
                }
                if g.last_tested_unix == 0 {
                    g.last_tested_unix = old.last_tested_unix;
                }
            }
            if !next.iter().any(|x: &OutboundGroup| x.name == g.name) {
                next.push(g);
            }
        }
        *self.outbound_groups.write().unwrap() = next;
    }

    pub fn resolve_outbound_group_node(&self, group_name: &str) -> Option<ProxyNode> {
        let group = {
            let groups = self.outbound_groups.read().unwrap();
            groups.iter().find(|g| g.name == group_name).cloned()
        }?;
        if let Some(ref sel) = group.selected {
            if let Some(node) = self.find_supported_node(sel) {
                return Some(node);
            }
        }
        for member in &group.members {
            if let Some(node) = self.find_supported_node(member) {
                return Some(node);
            }
        }
        None
    }

    pub fn select_node_by_tag(&self, tag: &str) -> Result<(), String> {
        let nodes = self.nodes.read().unwrap();
        let node = nodes
            .iter()
            .find(|n| n.tag == tag)
            .ok_or_else(|| format!("未找到节点: {}", tag))?;
        if !node.supported {
            return Err("该节点配置不完整，暂不支持启用".to_string());
        }
        *self.active_node_tag.write().unwrap() = node.tag.clone();
        Ok(())
    }

    pub fn delete_node_by_tag(&self, tag: &str) -> Result<(), String> {
        {
            let mut nodes = self.nodes.write().unwrap();
            let before = nodes.len();
            nodes.retain(|n| n.tag != tag);
            if nodes.len() == before {
                return Err(format!("未找到节点: {}", tag));
            }
            let mut active = self.active_node_tag.write().unwrap();
            if *active == tag {
                *active = nodes
                    .iter()
                    .find(|n| n.supported)
                    .map(|n| n.tag.clone())
                    .unwrap_or_default();
            }
        }
        {
            let mut og = self.outbound_groups.write().unwrap();
            for g in og.iter_mut() {
                g.members.retain(|m| m != tag);
                if g.selected.as_deref() == Some(tag) {
                    g.selected = None;
                }
            }
        }
        self.latencies_ms.write().unwrap().remove(tag);
        Ok(())
    }

    /// Check or apply batch node import (`mode`: "check" | "overwrite" | "skip").
    pub fn import_nodes(&self, incoming: Vec<ProxyNode>, mode: &str) -> ImportSummary {
        let mut nodes = self.nodes.write().unwrap();
        let mut new_tags = Vec::new();
        let mut duplicate_tags = Vec::new();
        let mut unsupported_tags = Vec::new();
        let mut added = 0usize;
        let mut overwritten = 0usize;
        let mut skipped = 0usize;

        let mut deduped: Vec<ProxyNode> = Vec::new();
        for n in incoming {
            if let Some(pos) = deduped.iter().position(|x| x.tag == n.tag) {
                deduped[pos] = n;
            } else {
                deduped.push(n);
            }
        }
        let total = deduped.len();

        for n in deduped {
            if !n.supported {
                unsupported_tags.push(n.tag.clone());
            }
            if let Some(pos) = nodes.iter().position(|x| x.tag == n.tag) {
                duplicate_tags.push(n.tag.clone());
                if mode == "overwrite" {
                    nodes[pos] = n;
                    overwritten += 1;
                } else if mode == "skip" {
                    skipped += 1;
                }
            } else {
                new_tags.push(n.tag.clone());
                if mode == "overwrite" || mode == "skip" {
                    nodes.push(n);
                    added += 1;
                }
            }
        }

        if mode == "overwrite" || mode == "skip" {
            nodes.sort_by_key(|n| !n.supported);
            let mut active = self.active_node_tag.write().unwrap();
            if active.is_empty() {
                if let Some(first) = nodes.iter().find(|n| n.supported) {
                    *active = first.tag.clone();
                }
            }
        }

        ImportSummary {
            total,
            added,
            overwritten,
            skipped,
            new_tags,
            duplicate_tags,
            unsupported_tags,
        }
    }

    pub fn resolve_route(&self, target: &TargetAddr) -> Result<RouteDecision, String> {
        match target {
            TargetAddr::Domain(host, _) => {
                if let Some((group_name, outbound)) = self.rules.match_group(host) {
                    if outbound == "__direct__" {
                        return Ok(RouteDecision::Direct(group_name));
                    }
                    if let Some(og_name) = outbound.strip_prefix(OUTBOUND_GROUP_PREFIX) {
                        if let Some(node) = self.resolve_outbound_group_node(og_name) {
                            return Ok(RouteDecision::Proxy(Box::new(node), group_name));
                        }
                    } else if outbound != "__default__" {
                        if let Some(node) = self.find_supported_node(&outbound) {
                            return Ok(RouteDecision::Proxy(Box::new(node), group_name));
                        }
                    }
                    let node = self
                        .current_default_node()
                        .ok_or_else(|| "没有可用的代理节点".to_string())?;
                    return Ok(RouteDecision::Proxy(Box::new(node), group_name));
                }
                Ok(RouteDecision::Direct("默认直连".to_string()))
            }
            TargetAddr::Ip(ip, _) => {
                if is_private_ip(*ip) {
                    return Ok(RouteDecision::Direct("局域网".to_string()));
                }
                Ok(RouteDecision::Direct("默认直连".to_string()))
            }
        }
    }

    /// Diagnostic domain check: explains exact DNS + traffic path for any input domain/URL.
    pub fn check_domain(&self, raw_input: &str) -> Result<DomainCheckResult, String> {
        let domain = normalize_check_domain(raw_input)
            .ok_or_else(|| "请输入有效的域名（例如 openai.com 或 www.baidu.com）".to_string())?;

        match self.rules.match_group(&domain) {
            Some((group_name, outbound)) if outbound == "__direct__" => Ok(DomainCheckResult {
                domain,
                action: "direct_group".to_string(),
                matched_group: Some(group_name.clone()),
                configured_outbound: "直连 DIRECT".to_string(),
                resolved_node: None,
                dns_behavior: "正常 DNS 解析（返回真实 IP）".to_string(),
                traffic_path: "走路由器原厂 FFE 硬件高速通道（0% CPU 直连）".to_string(),
                summary: format!(
                    "命中直连分组「{}」：DNS 返回正常真实 IP，流量走路由器硬件高速通道。",
                    group_name
                ),
            }),
            Some((group_name, outbound)) => {
                let (configured_outbound, resolved_node) =
                    if let Some(og_name) = outbound.strip_prefix(OUTBOUND_GROUP_PREFIX) {
                        let node_tag = self
                            .resolve_outbound_group_node(og_name)
                            .or_else(|| self.current_default_node())
                            .map(|n| n.tag);
                        (format!("出口分组「{}」", og_name), node_tag)
                    } else if outbound == "__default__" {
                        let node_tag = self.current_default_node().map(|n| n.tag);
                        ("跟随默认节点".to_string(), node_tag)
                    } else {
                        let node_tag = self
                            .find_supported_node(&outbound)
                            .or_else(|| self.current_default_node())
                            .map(|n| n.tag);
                        (format!("指定节点「{}」", outbound), node_tag)
                    };
                let exit_desc = match &resolved_node {
                    Some(tag) => format!("{}（实际出口：{}）", configured_outbound, tag),
                    None => format!("{}（当前无可用节点）", configured_outbound),
                };
                Ok(DomainCheckResult {
                    domain,
                    action: "proxy".to_string(),
                    matched_group: Some(group_name.clone()),
                    configured_outbound,
                    resolved_node,
                    dns_behavior: "返回 Fake-IP (198.19.240.x)".to_string(),
                    traffic_path: format!("走代理出口：{}", exit_desc),
                    summary: format!(
                        "命中代理分组「{}」：DNS 一律返回 Fake-IP，流量走指定代理出口 {}。",
                        group_name, exit_desc
                    ),
                })
            }
            None => Ok(DomainCheckResult {
                domain,
                action: "unmatched_direct".to_string(),
                matched_group: None,
                configured_outbound: "未匹配（系统默认直连）".to_string(),
                resolved_node: None,
                dns_behavior: "正常 DNS 解析（返回真实 IP）".to_string(),
                traffic_path: "走原本系统高速硬件通道（原厂 FFE 转发）".to_string(),
                summary: "未匹配任何域名分组：DNS 返回正常真实 IP，流量走原本系统高速硬件通道。"
                    .to_string(),
            }),
        }
    }

    pub fn push_conn(
        &self,
        mode: &str,
        peer: String,
        target: String,
        group: String,
        node: String,
        status: String,
    ) {
        let mut q = self.recent_conns.write().unwrap();
        if q.len() >= 30 {
            q.pop_front();
        }
        q.push_back(ConnRecord {
            ts_secs: self.started_at.elapsed().as_secs(),
            mode: mode.to_string(),
            peer,
            target,
            group,
            node,
            status,
        });
    }
}

fn validate_admin_password(trimmed: &str) -> Result<(), String> {
    let classes = [
        trimmed.chars().any(|c| c.is_lowercase()),
        trimmed.chars().any(|c| c.is_uppercase()),
        trimmed.chars().any(|c| c.is_ascii_digit()),
        trimmed.chars().any(|c| !c.is_alphanumeric()),
    ]
    .iter()
    .filter(|c| **c)
    .count();
    if trimmed.chars().count() < 12 || trimmed.len() > 128 || classes < 2 {
        return Err("管理密码至少 12 位，包含字母、数字、符号中的两类，最多 128 字节".to_string());
    }
    Ok(())
}

pub fn normalize_check_domain(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
    {
        s = rest;
    }
    if let Some((host, _)) = s.split_once('/') {
        s = host;
    }
    if let Some((host, _)) = s.split_once('?') {
        s = host;
    }
    if let Some((host, _)) = s.split_once(':') {
        s = host;
    }
    let cleaned = s.trim_matches('.').to_ascii_lowercase();
    if cleaned.is_empty() || cleaned.contains(char::is_whitespace) {
        None
    } else {
        Some(cleaned)
    }
}

/// Run urltest (204 latency) for a single OutboundGroup, selecting the lowest-latency healthy member.
pub async fn run_urltest_for_group(
    state: &Arc<AppState>,
    group_name: &str,
) -> Option<GroupTestResult> {
    let members = {
        let groups = state.outbound_groups.read().unwrap();
        groups
            .iter()
            .find(|g| g.name == group_name)
            .map(|g| g.members.clone())
    }?;

    let target_nodes: Vec<ProxyNode> = {
        let nodes = state.nodes.read().unwrap();
        members
            .iter()
            .filter_map(|tag| nodes.iter().find(|n| n.tag == *tag && n.supported).cloned())
            .collect()
    };

    let mut handles = Vec::with_capacity(target_nodes.len());
    for node in target_nodes {
        handles.push(tokio::spawn(async move {
            let tag = node.tag.clone();
            let res = test_node_latency(&node).await;
            (tag, res)
        }));
    }

    let mut best: Option<(String, u64)> = None;
    let mut updates = Vec::new();
    let mut tested = 0usize;

    for h in handles {
        if let Ok((tag, res)) = h.await {
            tested += 1;
            match res {
                Ok(ms) => {
                    updates.push((tag.clone(), ms as i64));
                    if best.as_ref().map(|(_, b)| ms < *b).unwrap_or(true) {
                        best = Some((tag, ms));
                    }
                }
                Err(_) => {
                    updates.push((tag, -1));
                }
            }
        }
    }

    {
        let mut lat_map = state.latencies_ms.write().unwrap();
        for (tag, ms) in updates {
            lat_map.insert(tag, ms);
        }
    }

    let now = now_unix_secs();
    let (selected, best_ms) = match best {
        Some((tag, ms)) => (Some(tag), Some(ms as i64)),
        None => (None, None),
    };

    let final_selected = {
        let mut groups = state.outbound_groups.write().unwrap();
        let g = groups.iter_mut().find(|g| g.name == group_name)?;
        if let Some(ref best_tag) = selected {
            g.selected = Some(best_tag.clone());
        } else if g.selected.is_none() {
            g.selected = g.members.first().cloned();
        }
        g.last_tested_unix = now;
        g.selected.clone()
    };

    state.persist_state();
    eprintln!(
        "[urltest] group [{}] tested {} nodes -> selected {:?} ({:?} ms)",
        group_name, tested, final_selected, best_ms
    );

    Some(GroupTestResult {
        group_name: group_name.to_string(),
        selected: final_selected,
        best_latency_ms: best_ms,
        tested,
        last_tested_unix: now,
    })
}

pub fn is_group_due_for_urltest(g: &OutboundGroup, now_unix: u64) -> bool {
    if g.members.is_empty() {
        return false;
    }
    if g.schedule_mode == "daily" {
        let (target_h, target_m) = parse_daily_hm(&g.daily_time).unwrap_or((4, 0));
        let target_min = target_h * 60 + target_m;
        let now_cst = now_unix.saturating_add(CST_OFFSET_SECS);
        let today_day = now_cst / 86_400;
        let cur_min = ((now_cst % 86_400) / 60) as u32;
        let last_day = if g.last_tested_unix == 0 {
            0
        } else {
            g.last_tested_unix.saturating_add(CST_OFFSET_SECS) / 86_400
        };
        today_day > last_day && cur_min >= target_min
    } else {
        let interval = g.interval_secs.max(MIN_URLTEST_INTERVAL_SECS);
        g.last_tested_unix == 0 || now_unix.saturating_sub(g.last_tested_unix) >= interval
    }
}

/// Background scheduler that triggers urltest for OutboundGroups on interval or daily schedule.
pub async fn run_urltest_scheduler(state: Arc<AppState>) {
    let mut ticker = tokio::time::interval(Duration::from_secs(20));
    // Skip immediate tick at t=0 so startup finishes cleanly first
    ticker.tick().await;
    loop {
        ticker.tick().await;
        let now = now_unix_secs();
        let due_names: Vec<String> = {
            let groups = state.outbound_groups.read().unwrap();
            groups
                .iter()
                .filter(|g| is_group_due_for_urltest(g, now))
                .map(|g| g.name.clone())
                .collect()
        };
        for name in due_names {
            let _ = run_urltest_for_group(&state, &name).await;
        }
    }
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

async fn connect_direct_prefer_v4(target: &TargetAddr) -> io::Result<TcpStream> {
    match target {
        TargetAddr::Ip(ip, port) => {
            let addr = SocketAddr::new(*ip, *port);
            tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(addr))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timeout"))?
        }
        TargetAddr::Domain(host, port) => {
            let addrs: Vec<SocketAddr> = tokio::time::timeout(
                Duration::from_secs(4),
                tokio::net::lookup_host((host.as_str(), *port)),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns timeout"))??
            .collect();
            let chosen = addrs
                .iter()
                .find(|a| a.is_ipv4())
                .or_else(|| addrs.first())
                .copied()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no ip resolved"))?;
            tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(chosen))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timeout"))?
        }
    }
}

async fn relay_target(
    mut inbound: TcpStream,
    peer: SocketAddr,
    target: TargetAddr,
    mode: &'static str,
    state: Arc<AppState>,
) {
    state.active_conns.fetch_add(1, Ordering::Relaxed);
    state.total_conns.fetch_add(1, Ordering::Relaxed);

    let target_disp = target.display();
    match state.resolve_route(&target) {
        Ok(RouteDecision::Direct(group)) => match connect_direct_prefer_v4(&target).await {
            Ok(mut outbound) => {
                let _ = outbound.set_nodelay(true);
                state.push_conn(
                    mode,
                    peer.ip().to_string(),
                    target_disp,
                    group,
                    "DIRECT".to_string(),
                    "ok".to_string(),
                );
                let mut counted =
                    CountingStream::new(&mut inbound, &state.bytes_up, &state.bytes_down);
                let _ = copy_bidirectional(&mut counted, &mut outbound).await;
            }
            Err(e) => {
                state.failed_conns.fetch_add(1, Ordering::Relaxed);
                state.push_conn(
                    mode,
                    peer.ip().to_string(),
                    target_disp,
                    group,
                    "DIRECT".to_string(),
                    format!("err: {}", e),
                );
            }
        },
        Ok(RouteDecision::Proxy(node, group)) => match ProxyStream::connect(&node, &target).await {
            Ok(mut outbound) => {
                state.push_conn(
                    mode,
                    peer.ip().to_string(),
                    target_disp,
                    group,
                    node.tag.clone(),
                    "ok".to_string(),
                );
                let mut counted =
                    CountingStream::new(&mut inbound, &state.bytes_up, &state.bytes_down);
                let _ = copy_bidirectional(&mut counted, &mut outbound).await;
            }
            Err(e) => {
                state.failed_conns.fetch_add(1, Ordering::Relaxed);
                state.push_conn(
                    mode,
                    peer.ip().to_string(),
                    target_disp.clone(),
                    group,
                    node.tag.clone(),
                    format!("err: {}", e),
                );
                eprintln!(
                    "[{}] {} -> {} via [{}] failed: {}",
                    mode, peer, target_disp, node.tag, e
                );
            }
        },
        Err(e) => {
            state.failed_conns.fetch_add(1, Ordering::Relaxed);
            state.push_conn(
                mode,
                peer.ip().to_string(),
                target_disp,
                "-".to_string(),
                "-".to_string(),
                format!("err: {}", e),
            );
        }
    }

    state.active_conns.fetch_sub(1, Ordering::Relaxed);
}

/// Transparent TCP proxy listener using iptables REDIRECT + SO_ORIGINAL_DST.
pub async fn run_transparent_proxy(
    listen_addr: SocketAddr,
    state: Arc<AppState>,
) -> io::Result<()> {
    let listener = TcpListener::bind(listen_addr).await?;
    eprintln!("[tproxy] transparent REDIRECT listener on {}", listen_addr);

    loop {
        let (inbound, peer) = listener.accept().await?;
        let _ = inbound.set_nodelay(true);
        let orig_dst = match get_original_dst_v4(&inbound) {
            Ok(dst) => dst,
            Err(e) => {
                eprintln!("[tproxy] SO_ORIGINAL_DST failed for {}: {}", peer, e);
                continue;
            }
        };

        if orig_dst.port() == listen_addr.port() && orig_dst.ip().is_loopback() {
            continue;
        }

        let target = if state.pool.contains(*orig_dst.ip()) {
            match state.pool.lookup_domain(*orig_dst.ip()) {
                Some(domain) => TargetAddr::Domain(domain, orig_dst.port()),
                None => {
                    eprintln!("[tproxy] unknown Fake-IP {} from {}", orig_dst, peer);
                    continue;
                }
            }
        } else {
            TargetAddr::Ip(IpAddr::V4(*orig_dst.ip()), orig_dst.port())
        };

        let st = Arc::clone(&state);
        tokio::spawn(async move {
            relay_target(inbound, peer, target, "tproxy", st).await;
        });
    }
}

/// Lightweight Mixed SOCKS5 + HTTP CONNECT proxy (e.g. :2334).
pub async fn run_mixed_proxy(listen_addr: SocketAddr, state: Arc<AppState>) -> io::Result<()> {
    let listener = TcpListener::bind(listen_addr).await?;
    eprintln!("[mixed] SOCKS5/HTTP proxy listener on {}", listen_addr);

    loop {
        let (stream, peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let _ = handle_mixed_client(stream, peer, st).await;
        });
    }
}

async fn handle_mixed_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    state: Arc<AppState>,
) -> io::Result<()> {
    let mut first = [0u8; 1];
    stream.read_exact(&mut first).await?;

    if first[0] == 0x05 {
        let mut nmethods = [0u8; 1];
        stream.read_exact(&mut nmethods).await?;
        let mut methods = vec![0u8; nmethods[0] as usize];
        stream.read_exact(&mut methods).await?;
        stream.write_all(&[0x05, 0x00]).await?;

        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != 0x05 || hdr[1] != 0x01 {
            stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            return Ok(());
        }
        let target = match hdr[3] {
            0x01 => {
                let mut ip = [0u8; 4];
                let mut port = [0u8; 2];
                stream.read_exact(&mut ip).await?;
                stream.read_exact(&mut port).await?;
                TargetAddr::Ip(IpAddr::V4(Ipv4Addr::from(ip)), u16::from_be_bytes(port))
            }
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                let mut host = vec![0u8; len[0] as usize];
                let mut port = [0u8; 2];
                stream.read_exact(&mut host).await?;
                stream.read_exact(&mut port).await?;
                let domain = String::from_utf8_lossy(&host).to_string();
                TargetAddr::Domain(domain, u16::from_be_bytes(port))
            }
            0x04 => {
                let mut ip = [0u8; 16];
                let mut port = [0u8; 2];
                stream.read_exact(&mut ip).await?;
                stream.read_exact(&mut port).await?;
                TargetAddr::Ip(IpAddr::V6(Ipv6Addr::from(ip)), u16::from_be_bytes(port))
            }
            _ => {
                stream
                    .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await?;
                return Ok(());
            }
        };

        stream
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        relay_target(stream, peer, target, "socks5", state).await;
    } else {
        let mut buf = vec![first[0]];
        let mut tmp = [0u8; 1024];
        loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Ok(());
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 8192 {
                break;
            }
        }
        let text = String::from_utf8_lossy(&buf);
        let first_line = text.lines().next().unwrap_or("");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let uri = parts.next().unwrap_or("");

        if method.eq_ignore_ascii_case("CONNECT") {
            let (host, port) = parse_host_port(uri, 443);
            let target = host_to_target(host, port);
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            relay_target(stream, peer, target, "http", state).await;
        } else if let Some(rest) = uri.strip_prefix("http://") {
            let (authority, path) = match rest.find('/') {
                Some(i) => (&rest[..i], &rest[i..]),
                None => (rest, "/"),
            };
            let (host, port) = parse_host_port(authority, 80);
            let target = host_to_target(host, port);
            let mut rebuilt = format!("{} {} HTTP/1.1\r\n", method, path);
            if let Some(pos) = text.find("\r\n") {
                rebuilt.push_str(&text[pos + 2..]);
            }

            state.active_conns.fetch_add(1, Ordering::Relaxed);
            state.total_conns.fetch_add(1, Ordering::Relaxed);
            let target_disp = target.display();
            match state.resolve_route(&target) {
                Ok(RouteDecision::Direct(group)) => {
                    if let Ok(mut out) = connect_direct_prefer_v4(&target).await {
                        let _ = out.write_all(rebuilt.as_bytes()).await;
                        state.push_conn(
                            "http",
                            peer.ip().to_string(),
                            target_disp,
                            group,
                            "DIRECT".into(),
                            "ok".into(),
                        );
                        let mut counted =
                            CountingStream::new(&mut stream, &state.bytes_up, &state.bytes_down);
                        let _ = copy_bidirectional(&mut counted, &mut out).await;
                    } else {
                        state.failed_conns.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Ok(RouteDecision::Proxy(node, group)) => {
                    if let Ok(mut out) = ProxyStream::connect(&node, &target).await {
                        let _ = out.write_all(rebuilt.as_bytes()).await;
                        state.push_conn(
                            "http",
                            peer.ip().to_string(),
                            target_disp,
                            group,
                            node.tag,
                            "ok".into(),
                        );
                        let mut counted =
                            CountingStream::new(&mut stream, &state.bytes_up, &state.bytes_down);
                        let _ = copy_bidirectional(&mut counted, &mut out).await;
                    } else {
                        state.failed_conns.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(_) => {
                    state.failed_conns.fetch_add(1, Ordering::Relaxed);
                }
            }
            state.active_conns.fetch_sub(1, Ordering::Relaxed);
        }
    }
    Ok(())
}

fn parse_host_port(s: &str, default_port: u16) -> (&str, u16) {
    if let Some(idx) = s.rfind(':') {
        if let Ok(p) = s[idx + 1..].parse::<u16>() {
            return (&s[..idx], p);
        }
    }
    (s, default_port)
}

fn host_to_target(host: &str, port: u16) -> TargetAddr {
    if let Ok(ip) = host.parse::<IpAddr>() {
        TargetAddr::Ip(ip, port)
    } else {
        TargetAddr::Domain(host.to_string(), port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DomainGroup;
    use crate::fakeip::find_duplicate_domains;

    fn dummy_node(tag: &str) -> ProxyNode {
        ProxyNode {
            protocol: "http".into(),
            tag: tag.into(),
            server: "192.0.2.1".into(),
            server_port: 443,
            uuid: [0u8; 16],
            uuid_str: String::new(),
            flow: String::new(),
            username: String::new(),
            password: String::new(),
            tls_enabled: true,
            tls_insecure: false,
            sni: "192.0.2.1".into(),
            ws_enabled: false,
            ws_path: String::new(),
            ws_host: String::new(),
            early_data_len: 0,
            is_reality: false,
            reality_public_key: [0u8; 32],
            reality_short_id: [0u8; 8],
            supported: true,
        }
    }

    #[test]
    fn test_domain_check_three_cases_and_outbound_group() {
        let nodes = vec![dummy_node("HK-1"), dummy_node("JP-1")];
        let og = vec![OutboundGroup {
            name: "高速优选".into(),
            members: vec!["HK-1".into(), "JP-1".into()],
            schedule_mode: "interval".into(),
            interval_secs: 3600,
            daily_time: "04:00".into(),
            selected: Some("JP-1".into()),
            last_tested_unix: 100,
        }];
        let rules = Arc::new(DomainRules::new(vec![
            DomainGroup {
                name: "直连白名单".into(),
                outbound: "__direct__".into(),
                domains: vec!["baidu.com".into()],
            },
            DomainGroup {
                name: "AI 服务".into(),
                outbound: "group:高速优选".into(),
                domains: vec!["openai.com".into()],
            },
        ]));
        let pool = Arc::new(FakeIpPool::new(Ipv4Addr::new(198, 19, 240, 0), 4096));
        let st = AppState::new(
            nodes,
            og,
            Some("HK-1".into()),
            String::new(),
            pool,
            rules,
            "br0".into(),
            15353,
            12345,
            None,
        );

        let r1 = st.check_domain("https://www.baidu.com/s?wd=1").unwrap();
        assert_eq!(r1.action, "direct_group");
        assert_eq!(r1.matched_group.as_deref(), Some("直连白名单"));

        let r2 = st.check_domain("api.openai.com").unwrap();
        assert_eq!(r2.action, "proxy");
        assert_eq!(r2.matched_group.as_deref(), Some("AI 服务"));
        assert_eq!(r2.resolved_node.as_deref(), Some("JP-1"));

        let r3 = st.check_domain("qq.com").unwrap();
        assert_eq!(r3.action, "unmatched_direct");
        assert_eq!(r3.matched_group, None);
    }

    #[test]
    fn test_duplicate_domains_and_urltest_schedule() {
        let dups = find_duplicate_domains(&[
            DomainGroup {
                name: "组A".into(),
                outbound: "__default__".into(),
                domains: vec!["openai.com".into(), "google.com".into()],
            },
            DomainGroup {
                name: "组B".into(),
                outbound: "__default__".into(),
                domains: vec![".OpenAI.com.".into(), "github.com".into()],
            },
        ]);
        assert_eq!(dups.len(), 1);
        assert_eq!(dups[0].domain, "openai.com");
        assert_eq!(dups[0].groups, vec!["组A", "组B"]);

        // Daily schedule test: 2026-01-01 04:05 CST = 2025-12-31 20:05 UTC
        let base_day_utc_midnight = 20_454u64 * 86_400; // arbitrary day
        let cst_04_05 = base_day_utc_midnight + 4 * 3600 + 5 * 60 - CST_OFFSET_SECS;
        let g = OutboundGroup {
            name: "g".into(),
            members: vec!["n1".into()],
            schedule_mode: "daily".into(),
            interval_secs: 3600,
            daily_time: "04:00".into(),
            selected: None,
            last_tested_unix: 0,
        };
        assert!(is_group_due_for_urltest(&g, cst_04_05));
        let mut g_done = g.clone();
        g_done.last_tested_unix = cst_04_05;
        assert!(!is_group_due_for_urltest(&g_done, cst_04_05 + 60));
    }
}
