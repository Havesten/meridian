//! Authentication policy and HTTPS configuration. Never serialize secrets into a public response.
use crate::proxy::AppState;
use ring::{digest, hmac};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const SESSION_AGE: u64 = 8 * 3600;
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub entry_path: String,
    pub bound_domain: String,
    /// Show the neutral smart-home login page to anonymous visitors.
    pub disguise_login: bool,
    /// Best-effort filter for recognizable destructive commands submitted in Web SSH.
    pub high_risk_command_guard: bool,
    pub certificate_auto: bool,
    pub captcha_enabled: bool,
    pub captcha_id: String,
    pub captcha_key: String,
    pub max_failures: u32,
    pub lock_minutes: u32,
    pub public_enabled: bool,
    pub https_port: u16,
    pub wan_interface: String,
    pub certificate_pem: String,
    pub private_key_pem: String,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            entry_path: String::new(),
            bound_domain: String::new(),
            disguise_login: true,
            high_risk_command_guard: false,
            certificate_auto: true,
            captcha_enabled: false,
            captcha_id: String::new(),
            captcha_key: String::new(),
            max_failures: 5,
            lock_minutes: 15,
            public_enabled: false,
            https_port: 9443,
            wan_interface: "ppp0".into(),
            certificate_pem: String::new(),
            private_key_pem: String::new(),
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsPatch {
    pub entry_path: String,
    pub bound_domain: String,
    #[serde(default = "default_disguise_login")]
    pub disguise_login: bool,
    #[serde(default)]
    pub high_risk_command_guard: Option<bool>,
    pub current_password: String,
    #[serde(default)]
    pub captcha: Option<CaptchaProof>,
    pub captcha_enabled: bool,
    pub captcha_id: String,
    #[serde(default)]
    pub captcha_key: String,
    #[serde(default)]
    pub clear_captcha_key: bool,
    pub max_failures: u32,
    pub lock_minutes: u32,
    pub public_enabled: bool,
    pub https_port: u16,
    pub wan_interface: String,
    #[serde(default)]
    pub certificate_pem: String,
    #[serde(default)]
    pub private_key_pem: String,
    #[serde(default)]
    pub regenerate_certificate: bool,
}
fn default_disguise_login() -> bool {
    true
}
#[derive(Clone, Deserialize, Serialize, Default)]
struct Attempt {
    failures: u32,
    last: u64,
    until: u64,
    #[serde(skip)]
    busy: bool,
}
struct Session {
    token: String,
    expires: u64,
    secure: bool,
}
#[derive(Default)]
struct Runtime {
    attempts: HashMap<IpAddr, Attempt>,
    sessions: VecDeque<Session>,
    used_lots: HashMap<String, u64>,
    recent_lan: VecDeque<u64>,
    recent_wan: VecDeque<u64>,
}
pub struct Security {
    pub settings: RwLock<Settings>,
    pub access: crate::access::AccessManager,
    pub terminals: Arc<crate::terminal::Terminals>,
    runtime: Mutex<Runtime>,
    path: PathBuf,
    attempts_path: PathBuf,
    pub revision: tokio::sync::watch::Sender<u64>,
    pub transition: tokio::sync::Mutex<()>,
    pub listener_status: RwLock<String>,
    tls_meta: RwLock<(bool, String)>,
    client: reqwest::Client,
    verifier_slots: Arc<tokio::sync::Semaphore>,
}
#[derive(Deserialize, Serialize, Clone)]
pub struct CaptchaProof {
    pub lot_number: String,
    pub captcha_output: String,
    pub pass_token: String,
    pub gen_time: String,
}
pub fn settings_path(state_path: Option<&str>) -> PathBuf {
    crate::storage::application_db_path(
        state_path
            .and_then(|p| Path::new(p).parent())
            .unwrap_or(Path::new(".")),
    )
}
fn legacy_settings_path(state_path: Option<&str>) -> PathBuf {
    state_path
        .and_then(|p| Path::new(p).parent())
        .unwrap_or(Path::new("."))
        .join("web-security.json")
}
fn legacy_attempts_path(db_path: &Path) -> PathBuf {
    db_path.with_file_name("web-lockouts.json")
}
pub fn save_private(path: &Path, value: &impl Serialize) -> Result<(), String> {
    save_private_key(path, "web_security_settings", value)
}
fn save_private_key(path: &Path, key: &str, value: &impl Serialize) -> Result<(), String> {
    crate::storage::save_json(path, key, value).map_err(|_| "安全配置保存失败".to_string())
}
pub fn reset(state_path: Option<&str>) -> Result<(), String> {
    let path = settings_path(state_path);
    let legacy_settings = legacy_settings_path(state_path);
    let mut settings: Settings =
        crate::storage::load_json(&path, "web_security_settings", Some(&legacy_settings))
            .map_err(|_| "安全配置读取失败")?
            .unwrap_or_default();
    settings.captcha_enabled = false;
    settings.public_enabled = false;
    settings.bound_domain.clear();
    save_private(&path, &settings)?;
    save_private_key(&path, "web_lockouts", &HashMap::<IpAddr, Attempt>::new())
}
impl Security {
    pub fn load(state_path: Option<&str>) -> Result<Arc<Self>, String> {
        let path = settings_path(state_path);
        let legacy_settings = legacy_settings_path(state_path);
        let mut settings: Settings =
            crate::storage::load_json(&path, "web_security_settings", Some(&legacy_settings))
                .map_err(|_| "安全配置无效；请使用 reset-security 恢复")?
                .unwrap_or_default();
        if settings.entry_path.is_empty() {
            let mut bytes = [0; 16];
            getrandom::getrandom(&mut bytes).map_err(|_| "安全随机数生成失败")?;
            settings.entry_path = hex(&bytes);
            save_private(&path, &settings)?;
        }
        if settings.certificate_pem.is_empty() && settings.private_key_pem.is_empty() {
            generate_certificate(&mut settings)?;
            save_private(&path, &settings)?;
        }
        let attempts_path = path.clone();
        let attempts: HashMap<IpAddr, Attempt> =
            crate::storage::load_json(&path, "web_lockouts", Some(&legacy_attempts_path(&path)))
                .map_err(|_| "登录锁定数据损坏；请使用 reset-security 恢复")?
                .unwrap_or_default();
        let (revision, _) = tokio::sync::watch::channel(0);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| "验证服务初始化失败")?;
        let tls_meta = (tls_config(&settings).is_ok(), certificate_fingerprint(&settings));
        Ok(Arc::new(Self {
            settings: RwLock::new(settings),
            access: crate::access::AccessManager::new(state_path),
            terminals: Arc::new(crate::terminal::Terminals::default()),
            runtime: Mutex::new(Runtime {
                attempts,
                ..Runtime::default()
            }),
            path,
            attempts_path,
            revision,
            transition: tokio::sync::Mutex::new(()),
            listener_status: RwLock::new("检查中".into()),
            tls_meta: RwLock::new(tls_meta),
            client,
            verifier_slots: Arc::new(tokio::sync::Semaphore::new(4)),
        }))
    }
    pub fn is_public_effective(&self, state: &AppState) -> bool {
        let s = self.settings.read().unwrap();
        s.public_enabled && s.captcha_enabled && state.public_password_ready()
    }
    pub fn view(&self, state: &AppState) -> Value {
        let s = self.settings.read().unwrap();
        let (tls_configured, cert_sha256) = self.tls_meta.read().unwrap().clone();
        json!({"entry_path": s.entry_path, "bound_domain": s.bound_domain, "disguise_login": s.disguise_login, "high_risk_command_guard": s.high_risk_command_guard, "captcha_enabled": s.captcha_enabled, "captcha_id": s.captcha_id, "captcha_key_configured": !s.captcha_key.is_empty(),
          "max_failures": s.max_failures, "lock_minutes": s.lock_minutes, "public_enabled": s.public_enabled, "https_port": s.https_port,
          "wan_interface": s.wan_interface, "tls_configured": tls_configured, "certificate_sha256": cert_sha256,
          "certificate_auto": s.certificate_auto, "public_password_ready": state.public_password_ready(), "listener_status": self.listener_status.read().unwrap().clone()})
    }
    pub fn public_config(&self, state: &AppState) -> Value {
        let s = self.settings.read().unwrap();
        json!({"captcha_enabled": s.captcha_enabled, "captcha_id": if s.captcha_enabled { s.captcha_id.as_str() } else { "" }, "password_setup_required": state.password_setup_required()})
    }
    pub fn apply(&self, p: SettingsPatch, state: &AppState, http_port: u16) -> Result<(), String> {
        if !state.verify_admin_password(&p.current_password) {
            return Err("当前密码不正确".into());
        }
        let mut s = self.settings.read().unwrap().clone();
        let entry = p.entry_path.trim_matches('/');
        if entry.len() < 16
            || entry.len() > 96
            || !entry
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err("隐藏路径应为 16–96 位字母、数字、下划线或短横线".into());
        }
        s.entry_path = entry.into();
        s.disguise_login = p.disguise_login;
        if let Some(enabled) = p.high_risk_command_guard {
            s.high_risk_command_guard = enabled;
        }
        let domain = p
            .bound_domain
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !domain.is_empty() {
            if domain.parse::<IpAddr>().is_ok() {
                return Err("暂不支持绑定 IP 地址，请改用已解析至服务器的域名".into());
            }
            if domain.len() > 253
                || !domain.contains('.')
                || domain.split('.').any(|label| {
                    label.is_empty()
                        || label.len() > 63
                        || label.starts_with('-')
                        || label.ends_with('-')
                        || !label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
                return Err("绑定域名格式无效，请填写有效域名，不含协议和端口".into());
            }
        }
        let domain_changed = s.bound_domain != domain;
        s.bound_domain = domain;
        s.captcha_enabled = p.captcha_enabled;
        s.captcha_id = p.captcha_id.trim().into();
        if p.clear_captcha_key {
            s.captcha_key.clear();
        }
        if !p.captcha_key.trim().is_empty() {
            s.captcha_key = p.captcha_key.trim().into();
        }
        if s.captcha_id.len() > 128
            || s.captcha_key.len() > 256
            || (!s.captcha_id.is_empty()
                && !s
                    .captcha_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
        {
            return Err("GeeTest 参数格式无效".into());
        }
        if s.captcha_enabled && (s.captcha_id.len() < 16 || s.captcha_key.len() < 16) {
            return Err("请先填写 GeeTest v4 的 ID 和 Key".into());
        }
        if !(3..=20).contains(&p.max_failures) || !(1..=1440).contains(&p.lock_minutes) {
            return Err("失败次数应为 3–20 次，锁定时间应为 1–1440 分钟".into());
        }
        if p.https_port < 1024
            || [
                http_port, 2334, 2335, 7890, 7891, 7892, 9091, 1053, 12345, 15353,
            ]
            .contains(&p.https_port)
        {
            return Err("HTTPS 端口无效或与现有服务冲突".into());
        }
        if p.wan_interface.is_empty()
            || p.wan_interface.len() > 15
            || !p
                .wan_interface
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        {
            return Err("WAN 网卡名称无效".into());
        }
        s.max_failures = p.max_failures;
        s.lock_minutes = p.lock_minutes;
        s.https_port = p.https_port;
        s.wan_interface = p.wan_interface;
        s.public_enabled = p.public_enabled;
        if !p.certificate_pem.is_empty() || !p.private_key_pem.is_empty() {
            if p.certificate_pem.len() > 65536
                || p.private_key_pem.len() > 32768
                || p.certificate_pem.is_empty()
                || p.private_key_pem.is_empty()
            {
                return Err("请同时提供完整 PEM 证书链和私钥".into());
            }
            s.certificate_pem = p.certificate_pem;
            s.private_key_pem = p.private_key_pem;
            s.certificate_auto = false;
            validate_tls_settings(&s)?;
        } else if p.regenerate_certificate || (domain_changed && s.certificate_auto) {
            generate_certificate(&mut s)?;
        }
        // A domain change and an existing custom certificate must be checked
        // together; an accepted Host/SNI alone does not make the cert match it.
        validate_tls_settings(&s)?;
        if s.public_enabled {
            if !state.public_password_ready() {
                return Err("请先修改为至少 12 位的强密码，再开启公网访问".into());
            }
            if !s.captcha_enabled {
                return Err("公网访问需要开启 GeeTest 验证".into());
            }
            tls_config(&s)?;
        }
        let tls_meta = (tls_config(&s).is_ok(), certificate_fingerprint(&s));
        save_private(&self.path, &s)?;
        *self.settings.write().unwrap() = s;
        *self.tls_meta.write().unwrap() = tls_meta;
        self.runtime.lock().unwrap().sessions.clear();
        self.revision.send_modify(|r| *r += 1);
        Ok(())
    }
    pub fn session_valid(&self, token: &str, secure: bool) -> bool {
        let mut rt = self.runtime.lock().unwrap();
        rt.sessions.retain(|s| s.expires > now());
        rt.sessions
            .iter()
            .any(|s| s.secure == secure && s.token == token)
    }
    pub fn revoke(&self, token: Option<&str>) {
        self.runtime
            .lock()
            .unwrap()
            .sessions
            .retain(|s| Some(s.token.as_str()) != token);
    }
    pub fn revoke_all(&self) {
        self.runtime.lock().unwrap().sessions.clear();
        self.revision.send_modify(|r| *r += 1);
    }
    fn new_session(&self, secure: bool) -> Result<String, String> {
        let mut bytes = [0; 32];
        getrandom::getrandom(&mut bytes).map_err(|_| "登录暂不可用")?;
        let token = hex(&bytes);
        let mut rt = self.runtime.lock().unwrap();
        while rt.sessions.len() >= 16 {
            rt.sessions.pop_front();
        }
        rt.sessions.push_back(Session {
            token: token.clone(),
            expires: now() + SESSION_AGE,
            secure,
        });
        Ok(token)
    }
    fn begin(self: &Arc<Self>, ip: IpAddr) -> Result<AttemptGuard, String> {
        let mut rt = self.runtime.lock().unwrap();
        let t = now();
        let is_lan = crate::sys::is_lan_ipv4(ip);
        rt.attempts
            .retain(|_, a| a.busy || a.until > t || a.last + 86400 > t);
        let recent_len = {
            let recent = if is_lan {
                &mut rt.recent_lan
            } else {
                &mut rt.recent_wan
            };
            recent.retain(|at| *at + 60 > t);
            recent.len()
        };
        let max_attempts = if is_lan { 4096 + 256 } else { 4096 };
        if recent_len >= 60 || (!rt.attempts.contains_key(&ip) && rt.attempts.len() >= max_attempts)
        {
            return Err("请求过于频繁，请稍后重试".into());
        }
        let a = rt.attempts.entry(ip).or_default();
        if a.until > t {
            return Err(format!("登录已锁定，请在 {} 秒后重试", a.until - t));
        }
        if a.busy || a.last == t {
            return Err("请求过于频繁，请稍后重试".into());
        }
        if a.until != 0 {
            a.failures = 0;
            a.until = 0;
        }
        a.busy = true;
        a.last = t;
        if is_lan {
            rt.recent_lan.push_back(t);
        } else {
            rt.recent_wan.push_back(t);
        }
        Ok(AttemptGuard {
            security: Arc::clone(self),
            ip,
        })
    }
    async fn finish(&self, ip: IpAddr, success: bool, count_failure: bool) -> Result<(), String> {
        let snapshot = {
            let (max_failures, lock_minutes) = {
                let s = self.settings.read().unwrap();
                (s.max_failures, s.lock_minutes)
            };
            let mut rt = self.runtime.lock().unwrap();
            let changed = if success {
                rt.attempts.remove(&ip).is_some_and(|a| a.failures > 0 || a.until > 0)
            } else if count_failure {
                let a = rt.attempts.entry(ip).or_default();
                a.failures += 1;
                a.last = now();
                if a.failures >= max_failures {
                    a.until = now() + u64::from(lock_minutes) * 60;
                }
                true
            } else {
                false
            };
            changed.then(|| rt.attempts.clone())
        };
        if let Some(attempts) = snapshot {
            let path = self.attempts_path.clone();
            tokio::task::spawn_blocking(move || save_private_key(&path, "web_lockouts", &attempts))
                .await
                .map_err(|_| "安全配置保存失败".to_string())??;
        }
        Ok(())
    }
    pub async fn login(
        self: &Arc<Self>,
        ip: IpAddr,
        secure: bool,
        password: String,
        proof: Option<CaptchaProof>,
        state: Arc<AppState>,
    ) -> Result<String, (u16, String)> {
        if state.password_setup_required() {
            return Err((409, "请先初始化管理密码".into()));
        }
        self.reauthenticate(ip, password, proof, state).await?;
        self.new_session(secure).map_err(|s| (503, s))
    }
    pub fn initialize_password(
        &self,
        secure: bool,
        state: &AppState,
        password: &str,
        confirmation: &str,
    ) -> Result<String, (u16, String)> {
        if !state.password_setup_required() {
            return Err((409, "管理密码已完成初始化，请使用登录页面登录".into()));
        }
        if password != confirmation {
            return Err((400, "两次输入的管理密码不一致".into()));
        }
        if let Err(error) = state.initialize_admin_password(password) {
            return Err(if state.password_setup_required() {
                (400, error)
            } else {
                (409, "管理密码已完成初始化，请使用登录页面登录".into())
            });
        }
        self.new_session(secure).map_err(|error| (503, error))
    }
    pub fn terminal_csrf(&self, sid: &str) -> String {
        hex(hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, sid.as_bytes()),
            b"home terminal csrf v1",
        )
        .as_ref())
    }
    pub fn terminal_csrf_valid(&self, sid: &str, token: &str) -> bool {
        if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let bytes: Result<Vec<u8>, _> = (0..64)
            .step_by(2)
            .map(|i| u8::from_str_radix(&token[i..i + 2], 16))
            .collect();
        bytes.is_ok_and(|bytes| {
            hmac::verify(
                &hmac::Key::new(hmac::HMAC_SHA256, sid.as_bytes()),
                b"home terminal csrf v1",
                &bytes,
            )
            .is_ok()
        })
    }
    pub fn management_csrf(&self, sid: &str) -> String {
        hex(hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, sid.as_bytes()),
            b"meridian management csrf v1",
        )
        .as_ref())
    }
    pub fn management_csrf_valid(&self, sid: &str, token: &str) -> bool {
        if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let bytes: Result<Vec<u8>, _> = (0..64)
            .step_by(2)
            .map(|i| u8::from_str_radix(&token[i..i + 2], 16))
            .collect();
        bytes.is_ok_and(|bytes| {
            hmac::verify(
                &hmac::Key::new(hmac::HMAC_SHA256, sid.as_bytes()),
                b"meridian management csrf v1",
                &bytes,
            )
            .is_ok()
        })
    }
    pub async fn reauthenticate(
        self: &Arc<Self>,
        ip: IpAddr,
        password: String,
        proof: Option<CaptchaProof>,
        state: Arc<AppState>,
    ) -> Result<(), (u16, String)> {
        let revision = *self.revision.borrow();
        let _attempt = self.begin(ip).map_err(|s| (429, s))?;
        let _slot = self
            .verifier_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| (429, "请求过于频繁，请稍后重试".into()))?;
        let config = self.settings.read().unwrap().clone();
        if config.captcha_enabled {
            if let Err(message) = self.verify_captcha(&config, proof).await {
                self.finish(ip, false, true).await.map_err(|s| (503, s))?;
                return Err((401, message));
            }
        }
        let correct = password.len() <= 1024
            && tokio::task::spawn_blocking(move || state.verify_admin_password(&password))
                .await
                .unwrap_or(false);
        self.finish(ip, correct, true).await.map_err(|s| (503, s))?;
        if !correct {
            return Err((401, "密码或验证信息不正确".into()));
        }
        if *self.revision.borrow() != revision {
            return Err((401, "登录设置已更新，请刷新后重试".into()));
        }
        Ok(())
    }
    async fn verify_captcha(
        &self,
        s: &Settings,
        proof: Option<CaptchaProof>,
    ) -> Result<(), String> {
        self.verify_captcha_at(s, proof, "https://gcaptcha4.geetest.com/validate")
            .await
    }
    async fn verify_captcha_at(
        &self,
        s: &Settings,
        proof: Option<CaptchaProof>,
        endpoint: &str,
    ) -> Result<(), String> {
        let p = proof.ok_or("请先完成人机验证")?;
        if p.lot_number.len() < 16
            || p.lot_number.len() > 128
            || !p
                .lot_number
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || p.captcha_output.is_empty()
            || p.captcha_output.len() > 8192
            || p.pass_token.is_empty()
            || p.pass_token.len() > 4096
        {
            return Err("验证信息无效，请重新验证".into());
        }
        let generated = p.gen_time.parse::<u64>().map_err(|_| "验证时间无效")?;
        if generated > now() + 60 || generated + 600 < now() {
            return Err("验证已过期，请重新验证".into());
        }
        {
            let mut rt = self.runtime.lock().unwrap();
            rt.used_lots.retain(|_, t| *t > now());
            if rt.used_lots.contains_key(&p.lot_number) || rt.used_lots.len() >= 4096 {
                return Err("验证已使用，请重新验证".into());
            }
            // Reserve before awaiting the upstream, so concurrent replay also fails.
            rt.used_lots.insert(p.lot_number.clone(), now() + 660);
        }
        let signature = hex(hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, s.captcha_key.as_bytes()),
            p.lot_number.as_bytes(),
        )
        .as_ref());
        let response = self
            .client
            .post(endpoint)
            .query(&[("captcha_id", &s.captcha_id)])
            .form(&[
                ("lot_number", p.lot_number.as_str()),
                ("captcha_output", &p.captcha_output),
                ("pass_token", &p.pass_token),
                ("gen_time", &p.gen_time),
                ("sign_token", &signature),
            ])
            .send()
            .await
            .map_err(|_| "验证服务暂不可用，请稍后重试")?;
        verify_response(response, &p.lot_number).await
    }
}
async fn verify_response(mut response: reqwest::Response, lot: &str) -> Result<(), String> {
    if !response.status().is_success() {
        return Err("验证服务暂不可用，请稍后重试".into());
    }
    let mut raw = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| "验证服务响应异常")? {
        if raw.len() + chunk.len() > 32768 {
            return Err("验证服务响应异常".into());
        }
        raw.extend_from_slice(&chunk);
    }
    let v: Value = serde_json::from_slice(&raw).map_err(|_| "验证服务响应异常")?;
    validate_captcha_result(&v, lot)
}
fn validate_captcha_result(v: &Value, lot: &str) -> Result<(), String> {
    if v["result"] != "success"
        || v["status"] == "error"
        || v["captcha_args"]["lot_number"]
            .as_str()
            .is_some_and(|l| l != lot)
    {
        return Err("人机验证失败，请重新验证".into());
    }
    Ok(())
}
struct AttemptGuard {
    security: Arc<Security>,
    ip: IpAddr,
}
impl Drop for AttemptGuard {
    fn drop(&mut self) {
        if let Some(a) = self
            .security
            .runtime
            .lock()
            .unwrap()
            .attempts
            .get_mut(&self.ip)
        {
            a.busy = false;
        }
    }
}
fn generate_certificate(s: &mut Settings) -> Result<(), String> {
    let mut names = vec![
        "home.local".to_string(),
        "localhost".to_string(),
        "127.0.0.1".to_string(),
    ];
    if !s.bound_domain.is_empty() {
        names.push(s.bound_domain.clone());
    }
    let mut params = rcgen::CertificateParams::new(names).map_err(|_| "证书域名无效")?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Smart Home");
    let t = time::OffsetDateTime::now_utc();
    params.not_before = t - time::Duration::days(1);
    params.not_after = t
        .replace_year(t.year() + 10)
        .unwrap_or(t + time::Duration::days(3652));
    let key = rcgen::KeyPair::generate().map_err(|_| "证书密钥生成失败")?;
    let cert = params.self_signed(&key).map_err(|_| "自签证书生成失败")?;
    s.certificate_pem = cert.pem();
    s.private_key_pem = key.serialize_pem();
    s.certificate_auto = true;
    Ok(())
}
pub fn tls_config(s: &Settings) -> Result<Arc<rustls::ServerConfig>, String> {
    if !s.bound_domain.is_empty() && s.bound_domain.parse::<IpAddr>().is_ok() {
        return Err("暂不支持绑定 IP 地址，请改用已解析至服务器的域名".into());
    }
    let certs: Vec<_> = CertificateDer::pem_slice_iter(s.certificate_pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|_| "PEM 证书无效")?;
    if certs.is_empty() {
        return Err("请先配置 HTTPS 证书和私钥".into());
    }
    let leaf = certs[0].clone();
    let key =
        PrivateKeyDer::from_pem_slice(s.private_key_pem.as_bytes()).map_err(|_| "PEM 私钥无效")?;
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| "TLS 配置失败")?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(|_| "证书与私钥不匹配")?;
    verify_certificate_domain(&s.bound_domain, &leaf)?;
    Ok(Arc::new(config))
}
fn validate_tls_settings(s: &Settings) -> Result<Arc<rustls::ServerConfig>, String> {
    tls_config(s)
}
fn verify_certificate_domain(domain: &str, cert: &CertificateDer<'_>) -> Result<(), String> {
    if domain.is_empty() {
        return Ok(());
    }
    let parsed =
        rustls::server::ParsedCertificate::try_from(cert).map_err(|_| "无法解析服务器证书")?;
    let server_name = rustls::pki_types::ServerName::try_from(domain.to_string())
        .map_err(|_| "绑定域名无效；请填写有效 DNS 域名")?;
    rustls::client::verify_server_name(&parsed, &server_name)
        .map_err(|_| "叶证书的 DNS SAN 与绑定域名不匹配，请更换包含该域名的证书")?;
    Ok(())
}
fn certificate_fingerprint(s: &Settings) -> String {
    CertificateDer::from_pem_slice(s.certificate_pem.as_bytes())
        .map(|c| hex(digest::digest(&digest::SHA256, &c).as_ref()))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (Arc<Security>, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "home-security-{}-{}",
            std::process::id(),
            hex(&{
                let mut b = [0; 8];
                getrandom::getrandom(&mut b).unwrap();
                b
            })
        ));
        std::fs::create_dir(&dir).unwrap();
        let sec = Security::load(dir.join("state.json").to_str()).unwrap();
        (sec, dir)
    }
    fn custom_certificate_settings(sans: &[&str]) -> Settings {
        let mut settings = Settings::default();
        settings.bound_domain = "admin.example.com".into();
        let names = sans
            .iter()
            .map(|name| (*name).to_string())
            .collect::<Vec<_>>();
        let params = rcgen::CertificateParams::new(names).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        settings.certificate_pem = cert.pem();
        settings.private_key_pem = key.serialize_pem();
        settings.certificate_auto = false;
        settings
    }
    #[test]
    fn login_disguise_is_enabled_for_existing_settings_by_default() {
        let settings: Settings = serde_json::from_value(json!({})).unwrap();
        assert!(settings.disguise_login);
    }
    #[test]
    fn custom_certificate_requires_matching_leaf_dns_san() {
        let matching = custom_certificate_settings(&["admin.example.com"]);
        assert!(validate_tls_settings(&matching).is_ok());

        let mut changed_domain = matching.clone();
        changed_domain.bound_domain = "new.example.com".into();
        let error = validate_tls_settings(&changed_domain).err().unwrap();
        assert!(error.contains("DNS SAN"));

        let mismatching = custom_certificate_settings(&["other.example.com"]);
        let error = validate_tls_settings(&mismatching).err().unwrap();
        assert!(error.contains("DNS SAN"));
        assert!(!error.contains("BEGIN CERTIFICATE"));
        assert!(!error.contains("PRIVATE KEY"));
    }
    #[test]
    fn custom_certificate_rejects_ip_binding_and_nonmatching_private_key() {
        let mut ip_bound = custom_certificate_settings(&["admin.example.com"]);
        ip_bound.bound_domain = "192.0.2.10".into();
        let error = validate_tls_settings(&ip_bound).err().unwrap();
        assert!(error.contains("不支持绑定 IP 地址"));
        assert!(!error.contains("BEGIN CERTIFICATE"));

        let mut mismatched_key = custom_certificate_settings(&["admin.example.com"]);
        mismatched_key.private_key_pem = rcgen::KeyPair::generate().unwrap().serialize_pem();
        let error = validate_tls_settings(&mismatched_key).err().unwrap();
        assert!(error.contains("证书与私钥不匹配"));
        assert!(!error.contains("BEGIN CERTIFICATE"));
        assert!(!error.contains("PRIVATE KEY"));
    }
    #[tokio::test]
    async fn lockout_persists_and_rejects_parallel_attempts() {
        let (sec, dir) = fixture();
        let ip = "192.0.2.10".parse().unwrap();
        let guard = sec.begin(ip).unwrap();
        assert!(sec.begin(ip).is_err());
        drop(guard);
        for _ in 0..5 {
            sec.finish(ip, false, true).await.unwrap();
        }
        assert!(sec.begin(ip).err().unwrap().contains("锁定"));
        let restored = Security::load(dir.join("state.json").to_str()).unwrap();
        assert!(restored.begin(ip).is_err());
        restored
            .runtime
            .lock()
            .unwrap()
            .attempts
            .get_mut(&ip)
            .unwrap()
            .until = now() - 1;
        restored
            .runtime
            .lock()
            .unwrap()
            .attempts
            .get_mut(&ip)
            .unwrap()
            .last = now() - 2;
        assert!(restored.begin(ip).is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn sessions_expire_and_cannot_cross_transport() {
        let (s, dir) = fixture();
        let token = s.new_session(false).unwrap();
        assert!(s.session_valid(&token, false));
        assert!(!s.session_valid(&token, true));
        s.runtime.lock().unwrap().sessions[0].expires = now() - 1;
        assert!(!s.session_valid(&token, false));
        let token = s.new_session(true).unwrap();
        s.revoke(Some(&token));
        assert!(!s.session_valid(&token, true));
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn geetest_errors_and_mismatched_lots_fail_closed() {
        assert!(validate_captcha_result(
            &json!({"result":"success","captcha_args":{"lot_number":"ok"}}),
            "ok"
        )
        .is_ok());
        for v in [
            json!({}),
            json!({"result":"fail"}),
            json!({"result":"success","status":"error"}),
            json!({"result":"success","captcha_args":{"lot_number":"wrong"}}),
        ] {
            assert!(validate_captcha_result(&v, "ok").is_err());
        }
    }
    #[tokio::test]
    async fn missing_expired_and_replayed_proofs_fail() {
        let (s, dir) = fixture();
        let config = Settings::default();
        assert!(s.verify_captcha(&config, None).await.is_err());
        let mut p = CaptchaProof {
            lot_number: "1234567890abcdef".into(),
            captcha_output: "output".into(),
            pass_token: "token".into(),
            gen_time: "1".into(),
        };
        assert!(s.verify_captcha(&config, Some(p.clone())).await.is_err());
        p.gen_time = now().to_string();
        s.runtime
            .lock()
            .unwrap()
            .used_lots
            .insert(p.lot_number.clone(), now() + 600);
        assert!(s
            .verify_captcha(&config, Some(p))
            .await
            .unwrap_err()
            .contains("已使用"));
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[tokio::test]
    async fn geetest_posts_signed_proof_and_upstream_outage_never_passes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut s, dir) = fixture();
        Arc::get_mut(&mut s).unwrap().client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let proof = CaptchaProof {
            lot_number: "0123456789abcdef0123456789abcdef".into(),
            captcha_output: "some-output".into(),
            pass_token: "fixture-token".into(),
            gen_time: now().to_string(),
        };
        let mut config = Settings::default();
        config.captcha_id = "fixture-id".into();
        config.captcha_key = "fixture-key".into();
        let expected = hex(hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, config.captcha_key.as_bytes()),
            proof.lot_number.as_bytes(),
        )
        .as_ref());
        let lot = proof.lot_number.clone();
        let task = tokio::spawn(async move {
            let (mut stream, _) = server.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut buf = [0; 4096];
            loop {
                let n = stream.read(&mut buf).await.unwrap();
                assert!(n > 0);
                raw.extend_from_slice(&buf[..n]);
                if let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&raw[..end]);
                    let length = head
                        .lines()
                        .filter_map(|l| l.split_once(':'))
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                        .unwrap()
                        .1
                        .trim()
                        .parse::<usize>()
                        .unwrap();
                    if raw.len() >= end + 4 + length {
                        break;
                    }
                }
            }
            let request = String::from_utf8(raw).unwrap();
            assert!(request.starts_with("POST /validate?captcha_id=fixture-id "));
            assert!(request.contains(&format!("sign_token={expected}")));
            assert!(request.contains("captcha_output=some-output"));
            assert!(!request.contains("fixture-key"));
            let body = json!({"result":"success","captcha_args":{"lot_number":lot}}).to_string();
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        });
        let endpoint = format!("http://{address}/validate");
        assert!(s
            .verify_captcha_at(&config, Some(proof.clone()), &endpoint)
            .await
            .is_ok());
        task.await.unwrap();
        assert!(s
            .verify_captcha_at(&config, Some(proof.clone()), &endpoint)
            .await
            .unwrap_err()
            .contains("已使用"));
        let mut other = proof;
        other.lot_number.push('1');
        assert!(s
            .verify_captcha_at(&config, Some(other), &endpoint)
            .await
            .unwrap_err()
            .contains("暂不可用"));
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn generated_certificate_is_private_and_survives_reload() {
        use std::os::unix::fs::PermissionsExt;
        let (s, dir) = fixture();
        let first = s.settings.read().unwrap().clone();
        assert!(tls_config(&first).is_ok());
        assert!(first.certificate_auto);
        assert_eq!(first.entry_path.len(), 32);
        assert_eq!(
            std::fs::metadata(&s.path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let loaded = Security::load(dir.join("state.json").to_str()).unwrap();
        assert_eq!(
            certificate_fingerprint(&first),
            certificate_fingerprint(&loaded.settings.read().unwrap())
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
