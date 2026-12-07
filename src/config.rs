use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::digest::{Context as ShaContext, SHA256};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

pub const DEFAULT_ADMIN_PASSWORD: &str = "admin";
pub const DEFAULT_URLTEST_INTERVAL_SECS: u64 = 3600;
pub const MIN_URLTEST_INTERVAL_SECS: u64 = 300;
pub const DEFAULT_URLTEST_DAILY_TIME: &str = "04:00";

fn default_protocol() -> String {
    "vless".to_string()
}

fn default_supported() -> bool {
    true
}

fn default_schedule_mode() -> String {
    "interval".to_string()
}

fn default_interval_secs() -> u64 {
    DEFAULT_URLTEST_INTERVAL_SECS
}

fn default_daily_time() -> String {
    DEFAULT_URLTEST_DAILY_TIME.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyNode {
    /// "vless" | "http" | "socks" | "hysteria2"
    #[serde(default = "default_protocol")]
    pub protocol: String,
    pub tag: String,
    pub server: String,
    pub server_port: u16,
    #[serde(default)]
    pub uuid: [u8; 16],
    #[serde(default)]
    pub uuid_str: String,
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub tls_enabled: bool,
    #[serde(default)]
    pub tls_insecure: bool,
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub ws_enabled: bool,
    #[serde(default)]
    pub ws_path: String,
    #[serde(default)]
    pub ws_host: String,
    #[serde(default)]
    pub early_data_len: usize,
    #[serde(default)]
    pub is_reality: bool,
    #[serde(default)]
    pub reality_public_key: [u8; 32],
    #[serde(default)]
    pub reality_short_id: [u8; 8],
    #[serde(default = "default_supported")]
    pub supported: bool,
}

impl ProxyNode {
    pub fn transport_label(&self) -> String {
        match self.protocol.as_str() {
            "http" => {
                if self.tls_enabled {
                    "HTTP+TLS".to_string()
                } else {
                    "HTTP".to_string()
                }
            }
            "socks" => "SOCKS5".to_string(),
            "hysteria2" => "Hysteria2".to_string(),
            _ => {
                if self.is_reality {
                    if !self.flow.is_empty() {
                        "VLESS+REALITY+Vision".to_string()
                    } else {
                        "VLESS+REALITY".to_string()
                    }
                } else if self.ws_enabled {
                    if self.tls_enabled {
                        "VLESS+TLS+WS".to_string()
                    } else {
                        "VLESS+WS".to_string()
                    }
                } else if self.tls_enabled {
                    "VLESS+TLS".to_string()
                } else {
                    "VLESS+TCP".to_string()
                }
            }
        }
    }

    /// Export this node as clean sing-box compatible JSON for viewing/editing in Web UI.
    pub fn to_singbox_json(&self) -> serde_json::Value {
        let mut obj = serde_json::Map::new();
        obj.insert("type".into(), serde_json::json!(self.protocol));
        obj.insert("tag".into(), serde_json::json!(self.tag));
        obj.insert("server".into(), serde_json::json!(self.server));
        obj.insert("server_port".into(), serde_json::json!(self.server_port));

        match self.protocol.as_str() {
            "vless" => {
                obj.insert("uuid".into(), serde_json::json!(self.uuid_str));
                if !self.flow.is_empty() {
                    obj.insert("flow".into(), serde_json::json!(self.flow));
                }
                if self.tls_enabled || self.is_reality {
                    let mut tls = serde_json::Map::new();
                    tls.insert("enabled".into(), serde_json::json!(true));
                    if !self.sni.is_empty() {
                        tls.insert("server_name".into(), serde_json::json!(self.sni));
                    }
                    if self.tls_insecure {
                        tls.insert("insecure".into(), serde_json::json!(true));
                    }
                    if self.is_reality {
                        let pbk = URL_SAFE_NO_PAD.encode(self.reality_public_key);
                        let sid = hex_encode(&self.reality_short_id)
                            .trim_end_matches("00")
                            .to_string();
                        tls.insert(
                            "reality".into(),
                            serde_json::json!({
                                "enabled": true,
                                "public_key": pbk,
                                "short_id": sid
                            }),
                        );
                    }
                    obj.insert("tls".into(), serde_json::Value::Object(tls));
                }
                if self.ws_enabled {
                    let path = if self.early_data_len > 0 {
                        format!("{}?ed={}", self.ws_path, self.early_data_len)
                    } else {
                        self.ws_path.clone()
                    };
                    obj.insert(
                        "transport".into(),
                        serde_json::json!({
                            "type": "ws",
                            "path": path,
                            "headers": {
                                "Host": self.ws_host
                            }
                        }),
                    );
                }
            }
            "http" => {
                if !self.username.is_empty() {
                    obj.insert("username".into(), serde_json::json!(self.username));
                }
                if !self.password.is_empty() {
                    obj.insert("password".into(), serde_json::json!(self.password));
                }
                if self.tls_enabled {
                    let mut tls = serde_json::Map::new();
                    tls.insert("enabled".into(), serde_json::json!(true));
                    if !self.sni.is_empty() {
                        tls.insert("server_name".into(), serde_json::json!(self.sni));
                    }
                    if self.tls_insecure {
                        tls.insert("insecure".into(), serde_json::json!(true));
                    }
                    obj.insert("tls".into(), serde_json::Value::Object(tls));
                }
            }
            "socks" => {
                if !self.username.is_empty() {
                    obj.insert("username".into(), serde_json::json!(self.username));
                }
                if !self.password.is_empty() {
                    obj.insert("password".into(), serde_json::json!(self.password));
                }
            }
            "hysteria2" => {
                obj.insert("password".into(), serde_json::json!(self.password));
                let mut tls = serde_json::Map::new();
                tls.insert("enabled".into(), serde_json::json!(true));
                if !self.sni.is_empty() {
                    tls.insert("server_name".into(), serde_json::json!(self.sni));
                }
                if self.tls_insecure {
                    tls.insert("insecure".into(), serde_json::json!(true));
                }
                obj.insert("tls".into(), serde_json::Value::Object(tls));
            }
            _ => {}
        }

        serde_json::Value::Object(obj)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundGroup {
    pub name: String,
    #[serde(default)]
    pub members: Vec<String>,
    /// "interval" | "daily"
    #[serde(default = "default_schedule_mode")]
    pub schedule_mode: String,
    /// Interval in seconds when schedule_mode == "interval" (default 3600, min 300).
    #[serde(default = "default_interval_secs")]
    pub interval_secs: u64,
    /// Daily execution time "HH:MM" (UTC+8) when schedule_mode == "daily".
    #[serde(default = "default_daily_time")]
    pub daily_time: String,
    /// Currently selected lowest-latency member tag.
    #[serde(default)]
    pub selected: Option<String>,
    /// Last urltest completion Unix timestamp (seconds).
    #[serde(default)]
    pub last_tested_unix: u64,
}

pub fn parse_daily_hm(s: &str) -> Option<(u32, u32)> {
    let (h_str, m_str) = s.trim().split_once(':')?;
    let h: u32 = h_str.parse().ok()?;
    let m: u32 = m_str.parse().ok()?;
    if h < 24 && m < 60 {
        Some((h, m))
    } else {
        None
    }
}

pub fn normalize_outbound_group(mut g: OutboundGroup) -> OutboundGroup {
    g.name = g.name.trim().to_string();
    if g.name.is_empty() {
        g.name = "未命名出口组".to_string();
    }
    let mut members: Vec<String> = Vec::new();
    for m in g.members {
        let t = m.trim().to_string();
        if !t.is_empty() && !members.contains(&t) {
            members.push(t);
        }
    }
    g.members = members;
    g.schedule_mode = if g.schedule_mode == "daily" {
        "daily".to_string()
    } else {
        "interval".to_string()
    };
    g.interval_secs = if g.interval_secs == 0 {
        DEFAULT_URLTEST_INTERVAL_SECS
    } else {
        g.interval_secs.max(MIN_URLTEST_INTERVAL_SECS)
    };
    g.daily_time = match parse_daily_hm(&g.daily_time) {
        Some((h, m)) => format!("{:02}:{:02}", h, m),
        None => DEFAULT_URLTEST_DAILY_TIME.to_string(),
    };
    if let Some(ref sel) = g.selected {
        if !g.members.contains(sel) {
            g.selected = None;
        }
    }
    g
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn sha256_salted_hex(salt_hex: &str, password: &str) -> String {
    let mut ctx = ShaContext::new(&SHA256);
    ctx.update(salt_hex.as_bytes());
    ctx.update(b":");
    ctx.update(password.as_bytes());
    hex_encode(ctx.finish().as_ref())
}

pub fn hash_password(password: &str) -> String {
    let mut salt = [0u8; 16];
    getrandom::getrandom(&mut salt).expect("OS randomness unavailable");
    let salt_hex = hex_encode(&salt);
    let mut derived = [0; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        std::num::NonZeroU32::new(120_000).unwrap(),
        salt_hex.as_bytes(),
        password.as_bytes(),
        &mut derived,
    );
    format!("v2:{}:{}", salt_hex, hex_encode(&derived))
}

pub fn verify_password(password: &str, stored_hash: &str) -> bool {
    if stored_hash.trim().is_empty() {
        return password == DEFAULT_ADMIN_PASSWORD;
    }
    if let Some(hash) = stored_hash.strip_prefix("v2:") {
        let Some((salt, digest)) = hash.split_once(':') else {
            return false;
        };
        if salt.len() != 32 || digest.len() != 64 || !digest.is_ascii() {
            return false;
        }
        let decoded: Option<Vec<u8>> = (0..digest.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&digest[i..i + 2], 16).ok())
            .collect();
        return decoded.is_some_and(|d| {
            ring::pbkdf2::verify(
                ring::pbkdf2::PBKDF2_HMAC_SHA256,
                std::num::NonZeroU32::new(120_000).unwrap(),
                salt.as_bytes(),
                password.as_bytes(),
                &d,
            )
            .is_ok()
        });
    }
    let mut parts = stored_hash.split(':');
    if parts.next() != Some("v1") {
        return false;
    }
    let (Some(salt_hex), Some(expected_hex), None) = (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let actual_hex = sha256_salted_hex(salt_hex, password);
    let a = actual_hex.as_bytes();
    let b = expected_hex.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedState {
    pub active_node_tag: String,
    pub nodes: Vec<ProxyNode>,
    pub groups: Vec<DomainGroup>,
    #[serde(default)]
    pub outbound_groups: Vec<OutboundGroup>,
    #[serde(default)]
    pub admin_password_hash: String,
}

pub fn load_saved_state<P: AsRef<Path>>(path: P) -> Option<SavedState> {
    let legacy_path = path.as_ref();
    let db_path = crate::storage::sibling_db_path(legacy_path);
    crate::storage::load_json(&db_path, "saved_state", Some(legacy_path))
        .ok()
        .flatten()
}

pub fn save_state_atomic<P: AsRef<Path>>(path: P, state: &SavedState) -> Result<(), String> {
    let db_path = crate::storage::sibling_db_path(path.as_ref());
    crate::storage::save_json(&db_path, "saved_state", state)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainGroup {
    pub name: String,
    /// "__default__", "__direct__", "group:<outbound_group_name>", or a specific node tag
    pub outbound: String,
    pub domains: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub nodes: Vec<ProxyNode>,
    pub domain_groups: Vec<DomainGroup>,
    pub dns_upstream: String,
}

#[derive(Deserialize)]
struct SingBoxConfig {
    #[serde(default)]
    dns: Option<SbDns>,
    #[serde(default)]
    outbounds: Vec<SbOutbound>,
}

#[derive(Deserialize)]
struct SbDns {
    #[serde(default)]
    servers: Vec<SbDnsServer>,
}

#[derive(Deserialize)]
struct SbDnsServer {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    server: String,
}

#[derive(Deserialize)]
struct SbOutbound {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    server: String,
    #[serde(default)]
    server_port: u16,
    #[serde(default)]
    uuid: String,
    #[serde(default)]
    flow: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    tls: Option<SbTls>,
    #[serde(default)]
    transport: Option<SbTransport>,
}

#[derive(Deserialize)]
struct SbTls {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    server_name: String,
    #[serde(default)]
    insecure: bool,
    #[serde(default)]
    reality: Option<SbReality>,
}

#[derive(Deserialize)]
struct SbReality {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    public_key: String,
    #[serde(default)]
    short_id: String,
}

#[derive(Deserialize)]
struct SbTransport {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    headers: HashMap<String, String>,
}

pub fn parse_uuid(s: &str) -> Result<[u8; 16], String> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return Err(format!("invalid uuid length: {}", s));
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("invalid uuid hex: {}", s))?;
    }
    Ok(out)
}

fn parse_ws_early_data(path: &str) -> (String, usize) {
    if let Some(idx) = path.find("?ed=") {
        let base = path[..idx].to_string();
        let rest = &path[idx + 4..];
        let num_str = rest.split('&').next().unwrap_or("0");
        let ed = num_str.parse::<usize>().unwrap_or(0);
        (
            if base.is_empty() {
                "/".to_string()
            } else {
                base
            },
            ed,
        )
    } else if path.is_empty() {
        ("/".to_string(), 0)
    } else {
        (path.to_string(), 0)
    }
}

fn parse_reality_pubkey(s: &str) -> Option<[u8; 32]> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .ok()?;
    if decoded.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Some(out)
}

fn parse_reality_short_id(s: &str) -> [u8; 8] {
    let mut out = [0u8; 8];
    let hex = s.trim();
    let pairs = (hex.len() / 2).min(8);
    for (i, slot) in out.iter_mut().enumerate().take(pairs) {
        if let Ok(b) = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16) {
            *slot = b;
        }
    }
    out
}

fn sb_outbound_to_node(ob: SbOutbound) -> Option<ProxyNode> {
    if ob.server.is_empty() || ob.server_port == 0 {
        return None;
    }
    let kind = ob.kind.trim().to_ascii_lowercase();
    let tag = if ob.tag.trim().is_empty() {
        format!("{}:{}", ob.server, ob.server_port)
    } else {
        ob.tag.trim().to_string()
    };

    let tls_enabled = ob.tls.as_ref().map(|t| t.enabled).unwrap_or(false);
    let tls_insecure = ob.tls.as_ref().map(|t| t.insecure).unwrap_or(false);
    let sni = ob
        .tls
        .as_ref()
        .map(|t| t.server_name.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| ob.server.clone());

    match kind.as_str() {
        "vless" => {
            let uuid = parse_uuid(&ob.uuid).ok()?;
            let reality_cfg = ob.tls.as_ref().and_then(|t| t.reality.as_ref());
            let is_reality = reality_cfg.map(|r| r.enabled).unwrap_or(false);
            let (reality_public_key, reality_short_id, reality_ok) = if is_reality {
                let pk = reality_cfg.and_then(|r| parse_reality_pubkey(&r.public_key));
                let sid = reality_cfg
                    .map(|r| parse_reality_short_id(&r.short_id))
                    .unwrap_or([0u8; 8]);
                match pk {
                    Some(k) => (k, sid, true),
                    None => ([0u8; 32], sid, false),
                }
            } else {
                ([0u8; 32], [0u8; 8], true)
            };
            let (ws_enabled, ws_path, ws_host, early_data_len) = match ob.transport {
                Some(ref tr) if tr.kind == "ws" => {
                    let (p, ed) = parse_ws_early_data(&tr.path);
                    let host = tr
                        .headers
                        .get("Host")
                        .or_else(|| tr.headers.get("host"))
                        .cloned()
                        .unwrap_or_else(|| sni.clone());
                    (true, p, host, ed)
                }
                _ => (false, "/".to_string(), sni.clone(), 0),
            };
            Some(ProxyNode {
                protocol: "vless".to_string(),
                tag,
                server: ob.server,
                server_port: ob.server_port,
                uuid,
                uuid_str: ob.uuid,
                flow: ob.flow.trim().to_string(),
                username: String::new(),
                password: String::new(),
                tls_enabled,
                tls_insecure,
                sni,
                ws_enabled,
                ws_path,
                ws_host,
                early_data_len,
                is_reality,
                reality_public_key,
                reality_short_id,
                supported: reality_ok,
            })
        }
        "http" => Some(ProxyNode {
            protocol: "http".to_string(),
            tag,
            server: ob.server,
            server_port: ob.server_port,
            uuid: [0u8; 16],
            uuid_str: String::new(),
            flow: String::new(),
            username: ob.username,
            password: ob.password,
            tls_enabled,
            tls_insecure,
            sni,
            ws_enabled: false,
            ws_path: String::new(),
            ws_host: String::new(),
            early_data_len: 0,
            is_reality: false,
            reality_public_key: [0u8; 32],
            reality_short_id: [0u8; 8],
            supported: true,
        }),
        "socks" | "socks5" => Some(ProxyNode {
            protocol: "socks".to_string(),
            tag,
            server: ob.server,
            server_port: ob.server_port,
            uuid: [0u8; 16],
            uuid_str: String::new(),
            flow: String::new(),
            username: ob.username,
            password: ob.password,
            tls_enabled: false,
            tls_insecure: false,
            sni: String::new(),
            ws_enabled: false,
            ws_path: String::new(),
            ws_host: String::new(),
            early_data_len: 0,
            is_reality: false,
            reality_public_key: [0u8; 32],
            reality_short_id: [0u8; 8],
            supported: true,
        }),
        "hysteria2" => Some(ProxyNode {
            protocol: "hysteria2".to_string(),
            tag,
            server: ob.server,
            server_port: ob.server_port,
            uuid: [0u8; 16],
            uuid_str: String::new(),
            flow: String::new(),
            username: String::new(),
            password: ob.password,
            tls_enabled: true,
            tls_insecure,
            sni,
            ws_enabled: false,
            ws_path: String::new(),
            ws_host: String::new(),
            early_data_len: 0,
            is_reality: false,
            reality_public_key: [0u8; 32],
            reality_short_id: [0u8; 8],
            supported: true,
        }),
        _ => None,
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hex_str, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn parse_query_params(query: &str) -> HashMap<String, String> {
    let mut params = HashMap::new();
    for kv in query.split('&') {
        if let Some((k, v)) = kv.split_once('=') {
            params.insert(k.to_ascii_lowercase(), percent_decode(v));
        }
    }
    params
}

fn split_uri_parts(rest: &str) -> (&str, &str, String) {
    let (main, frag) = match rest.split_once('#') {
        Some((m, f)) => (m, percent_decode(f)),
        None => (rest, String::new()),
    };
    let (authority, query) = match main.split_once('?') {
        Some((a, q)) => (a, q),
        None => (main, ""),
    };
    let authority = authority.trim_end_matches('/');
    (authority, query, frag)
}

fn parse_hostport(hostport: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = hostport.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else {
            default_port
        };
        return Some((host.to_string(), port));
    }
    if let Some((host, p_str)) = trimmed.rsplit_once(':') {
        if let Ok(port) = p_str.parse::<u16>() {
            return Some((host.to_string(), port));
        }
    }
    Some((trimmed.to_string(), default_port))
}

fn parse_share_uri(line: &str) -> Option<ProxyNode> {
    let trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix("vless://") {
        let (authority, query, frag) = split_uri_parts(rest);
        let (uuid_str, hostport) = authority.split_once('@')?;
        let uuid = parse_uuid(uuid_str).ok()?;
        let (server, server_port) = parse_hostport(hostport, 443)?;
        let params = parse_query_params(query);
        let security = params.get("security").map(|s| s.as_str()).unwrap_or("");
        let tls_enabled = security == "tls" || security == "reality";
        let is_reality = security == "reality";
        let tls_insecure = params
            .get("allowinsecure")
            .or_else(|| params.get("insecure"))
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let sni = params
            .get("sni")
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| server.clone());
        let tr_type = params.get("type").map(|s| s.as_str()).unwrap_or("tcp");
        let ws_enabled = tr_type == "ws";
        let raw_path = params.get("path").map(|s| s.as_str()).unwrap_or("/");
        let (ws_path, early_data_len) = if ws_enabled {
            parse_ws_early_data(raw_path)
        } else {
            ("/".to_string(), 0)
        };
        let ws_host = params
            .get("host")
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| sni.clone());
        let tag = if frag.trim().is_empty() {
            format!("{}:{}", server, server_port)
        } else {
            frag.trim().to_string()
        };
        let flow = params.get("flow").cloned().unwrap_or_default();
        let (reality_public_key, reality_short_id, reality_ok) = if is_reality {
            let pk = params.get("pbk").and_then(|s| parse_reality_pubkey(s));
            let sid = params
                .get("sid")
                .map(|s| parse_reality_short_id(s))
                .unwrap_or([0u8; 8]);
            match pk {
                Some(k) => (k, sid, true),
                None => ([0u8; 32], sid, false),
            }
        } else {
            ([0u8; 32], [0u8; 8], true)
        };
        return Some(ProxyNode {
            protocol: "vless".to_string(),
            tag,
            server,
            server_port,
            uuid,
            uuid_str: uuid_str.to_string(),
            flow,
            username: String::new(),
            password: String::new(),
            tls_enabled,
            tls_insecure,
            sni,
            ws_enabled,
            ws_path,
            ws_host,
            early_data_len,
            is_reality,
            reality_public_key,
            reality_short_id,
            supported: reality_ok,
        });
    }

    if let Some(rest) = trimmed
        .strip_prefix("hysteria2://")
        .or_else(|| trimmed.strip_prefix("hy2://"))
    {
        let (authority, query, frag) = split_uri_parts(rest);
        let (auth, hostport) = authority.split_once('@')?;
        let password = percent_decode(auth);
        let (server, server_port) = parse_hostport(hostport, 443)?;
        let params = parse_query_params(query);
        let sni = params
            .get("sni")
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| server.clone());
        let tls_insecure = params
            .get("insecure")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let tag = if frag.trim().is_empty() {
            format!("{}:{}", server, server_port)
        } else {
            frag.trim().to_string()
        };
        return Some(ProxyNode {
            protocol: "hysteria2".to_string(),
            tag,
            server,
            server_port,
            uuid: [0u8; 16],
            uuid_str: String::new(),
            flow: String::new(),
            username: String::new(),
            password,
            tls_enabled: true,
            tls_insecure,
            sni,
            ws_enabled: false,
            ws_path: String::new(),
            ws_host: String::new(),
            early_data_len: 0,
            is_reality: false,
            reality_public_key: [0u8; 32],
            reality_short_id: [0u8; 8],
            supported: true,
        });
    }

    if let Some((proto, tls_enabled, default_port, rest)) = trimmed
        .strip_prefix("https://")
        .map(|r| ("http", true, 443u16, r))
        .or_else(|| {
            trimmed
                .strip_prefix("http://")
                .map(|r| ("http", false, 80u16, r))
        })
        .or_else(|| {
            trimmed
                .strip_prefix("socks5://")
                .map(|r| ("socks", false, 1080u16, r))
        })
        .or_else(|| {
            trimmed
                .strip_prefix("socks://")
                .map(|r| ("socks", false, 1080u16, r))
        })
    {
        let (authority, query, frag) = split_uri_parts(rest);
        let (username, password, hostport) = match authority.split_once('@') {
            Some((userinfo, hp)) => match userinfo.split_once(':') {
                Some((u, p)) => (percent_decode(u), percent_decode(p), hp),
                None => (percent_decode(userinfo), String::new(), hp),
            },
            None => (String::new(), String::new(), authority),
        };
        let (server, server_port) = parse_hostport(hostport, default_port)?;
        let params = parse_query_params(query);
        let sni = params
            .get("sni")
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| server.clone());
        let tls_insecure = params
            .get("insecure")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let tag = if frag.trim().is_empty() {
            format!("{}:{}", server, server_port)
        } else {
            frag.trim().to_string()
        };
        return Some(ProxyNode {
            protocol: proto.to_string(),
            tag,
            server,
            server_port,
            uuid: [0u8; 16],
            uuid_str: String::new(),
            flow: String::new(),
            username,
            password,
            tls_enabled,
            tls_insecure,
            sni,
            ws_enabled: false,
            ws_path: String::new(),
            ws_host: String::new(),
            early_data_len: 0,
            is_reality: false,
            reality_public_key: [0u8; 32],
            reality_short_id: [0u8; 8],
            supported: true,
        });
    }

    None
}

/// Parse pasted node import content (supports VLESS, HTTP, SOCKS5, Hysteria2):
/// - JSON array of sing-box outbound objects (`import.json`)
/// - Single JSON outbound object
/// - Full sing-box config JSON (`{ "outbounds": [...] }`)
/// - Plain URI lines (`vless://`, `hy2://`, `hysteria2://`, `http://`, `https://`, `socks5://`)
pub fn parse_nodes_import(raw: &str) -> Result<Vec<ProxyNode>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("粘贴内容为空".to_string());
    }

    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        let val: serde_json::Value =
            serde_json::from_str(trimmed).map_err(|e| format!("JSON 格式错误: {}", e))?;
        let obs: Vec<SbOutbound> = if val.is_array() {
            serde_json::from_value(val).map_err(|e| format!("解析节点数组失败: {}", e))?
        } else if let Some(arr) = val.get("outbounds") {
            serde_json::from_value(arr.clone())
                .map_err(|e| format!("解析 outbounds 失败: {}", e))?
        } else {
            let single: SbOutbound =
                serde_json::from_value(val).map_err(|e| format!("解析单个节点失败: {}", e))?;
            vec![single]
        };
        let nodes: Vec<ProxyNode> = obs.into_iter().filter_map(sb_outbound_to_node).collect();
        if nodes.is_empty() {
            return Err(
                "未在 JSON 中找到有效节点（支持 vless / http / socks / hysteria2）".to_string(),
            );
        }
        return Ok(nodes);
    }

    let nodes: Vec<ProxyNode> = trimmed.lines().filter_map(parse_share_uri).collect();
    if nodes.is_empty() {
        return Err(
            "无法识别的格式，请粘贴 JSON（单个对象或数组）或 vless:// / hy2:// / http:// / socks5:// 链接"
                .to_string(),
        );
    }
    Ok(nodes)
}

pub fn load_singbox_config<P: AsRef<Path>>(path: P) -> Result<LoadedConfig, String> {
    let raw = fs::read_to_string(path.as_ref())
        .map_err(|e| format!("failed to read {}: {}", path.as_ref().display(), e))?;
    let cfg: SingBoxConfig =
        serde_json::from_str(&raw).map_err(|e| format!("invalid json: {}", e))?;

    let mut nodes: Vec<ProxyNode> = cfg
        .outbounds
        .into_iter()
        .filter_map(sb_outbound_to_node)
        .collect();

    nodes.sort_by_key(|n| !n.supported);

    let mut dns_upstream = "119.29.29.29:53".to_string();
    if let Some(dns) = cfg.dns {
        for srv in &dns.servers {
            if srv.kind == "udp" && srv.tag == "dnspod-dns" && !srv.server.is_empty() {
                dns_upstream = if srv.server.contains(':') {
                    srv.server.clone()
                } else {
                    format!("{}:53", srv.server)
                };
            }
        }
    }

    Ok(LoadedConfig {
        nodes,
        domain_groups: Vec::new(),
        dns_upstream,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORKSPACE_IMPORT_FIXTURE: &str = r#"[
        {"type":"vless","tag":"fixture-vless","server":"vless.example.org","server_port":443,"uuid":"00112233-4455-6677-8899-aabbccddeeff"},
        {"type":"http","tag":"fixture-http","server":"http.example.org","server_port":8080,"username":"fixture-user","password":"fixture-password"},
        {"type":"socks","tag":"fixture-socks","server":"socks.example.org","server_port":1080,"username":"fixture-user","password":"fixture-password"},
        {"type":"hysteria2","tag":"fixture-hysteria2","server":"hy2.example.org","server_port":443,"password":"fixture-password"}
    ]"#;

    #[test]
    fn test_parse_uuid_and_ed() {
        let u = parse_uuid("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        assert_eq!(u[0], 0x00);
        assert_eq!(u[15], 0xff);
        assert_eq!(parse_ws_early_data("/?ed=2560"), ("/".to_string(), 2560));
    }

    #[test]
    fn test_parse_multi_protocol_import() {
        let arr = r#"[
            {"type":"vless","tag":"n1","server":"192.0.2.1","server_port":443,"uuid":"00112233-4455-6677-8899-aabbccddeeff","tls":{"enabled":true,"server_name":"example.com"},"transport":{"type":"ws","path":"/?ed=2560","headers":{"Host":"example.com"}}},
            {"type":"http","tag":"h1","server":"h.example.com","server_port":443,"username":"u","password":"p","tls":{"enabled":true,"server_name":"h.example.com"}},
            {"type":"socks","tag":"s1","server":"s.example.com","server_port":1080,"username":"u","password":"p"},
            {"type":"hysteria2","tag":"hy1","server":"hy.example.com","server_port":443,"password":"pw","tls":{"enabled":true,"server_name":"hy.example.com","insecure":true}},
            {"type":"shadowsocks","tag":"ignored","server":"x","server_port":8388}
        ]"#;
        let nodes = parse_nodes_import(arr).unwrap();
        assert_eq!(nodes.len(), 4);
        assert_eq!(nodes[0].protocol, "vless");
        assert_eq!(nodes[0].early_data_len, 2560);
        assert_eq!(nodes[1].protocol, "http");
        assert!(nodes[1].tls_enabled);
        assert_eq!(nodes[1].username, "u");
        assert_eq!(nodes[2].protocol, "socks");
        assert_eq!(nodes[3].protocol, "hysteria2");
        assert!(nodes[3].tls_insecure);
        assert_eq!(nodes[3].password, "pw");

        let uris = "\
vless://00000000-0000-0000-0000-000000000000@192.0.2.1:2053?type=ws&security=tls&sni=cdn.example.com&host=cdn.example.com&path=%2F%3Fed%3D2560#TestVless
hy2://secret@hy.example.com:443?sni=hy.example.com&insecure=1#TestHy2
socks5://user:pass@192.0.2.1:1080#TestSocks
https://user:pass@proxy.example.com:443#TestHttps";
        let nodes2 = parse_nodes_import(uris).unwrap();
        assert_eq!(nodes2.len(), 4);
        assert_eq!(nodes2[0].tag, "TestVless");
        assert_eq!(nodes2[1].protocol, "hysteria2");
        assert!(nodes2[1].tls_insecure);
        assert_eq!(nodes2[2].protocol, "socks");
        assert_eq!(nodes2[3].protocol, "http");
        assert!(nodes2[3].tls_enabled);
    }

    #[test]
    fn test_parse_protocol_fixture_json() {
        let nodes = parse_nodes_import(WORKSPACE_IMPORT_FIXTURE).expect("parse protocol fixture");
        assert!(nodes.iter().any(|n| n.protocol == "vless"));
        assert!(nodes.iter().any(|n| n.protocol == "http"));
        assert!(nodes.iter().any(|n| n.protocol == "socks"));
        assert!(nodes.iter().any(|n| n.protocol == "hysteria2"));
    }

    #[test]
    fn test_normalize_outbound_group_min_interval() {
        let g = normalize_outbound_group(OutboundGroup {
            name: "  香港优选 ".into(),
            members: vec!["A".into(), "B".into(), "A".into()],
            schedule_mode: "interval".into(),
            interval_secs: 60, // below min 300
            daily_time: "25:99".into(),
            selected: Some("C".into()),
            last_tested_unix: 0,
        });
        assert_eq!(g.name, "香港优选");
        assert_eq!(g.members, vec!["A", "B"]);
        assert_eq!(g.interval_secs, MIN_URLTEST_INTERVAL_SECS);
        assert_eq!(g.daily_time, DEFAULT_URLTEST_DAILY_TIME);
        assert_eq!(g.selected, None);
    }

    #[test]
    fn test_password_hash_and_verify() {
        assert!(verify_password("admin", ""));
        assert!(!verify_password("wrong", ""));
        let h = hash_password("my_secret_123");
        assert!(h.starts_with("v2:"));
        assert!(verify_password("my_secret_123", &h));
        assert!(!verify_password("admin", &h));
    }

    #[test]
    fn test_node_to_singbox_json_roundtrip() {
        let nodes = parse_nodes_import(WORKSPACE_IMPORT_FIXTURE).expect("parse protocol fixture");
        for proto in ["vless", "http", "socks", "hysteria2"] {
            let n = nodes
                .iter()
                .find(|x| x.protocol == proto)
                .expect("proto present");
            let json_str = serde_json::to_string_pretty(&n.to_singbox_json()).unwrap();
            let reparsed = parse_nodes_import(&json_str).expect("reparse");
            assert_eq!(reparsed.len(), 1);
            assert_eq!(reparsed[0].tag, n.tag);
            assert_eq!(reparsed[0].protocol, n.protocol);
            assert_eq!(reparsed[0].server, n.server);
            assert_eq!(reparsed[0].server_port, n.server_port);
        }
    }
}
