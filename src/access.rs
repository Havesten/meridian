//! Fixed router access policy. HTTP authentication, Origin and session token are
//! checked by the caller before `apply`; no caller-controlled command is run.
use crate::web_security::CaptchaProof;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::Mutex;

const SCRIPT: &str = "/Plugin/sr7410-ssh/network-access.sh";
const MAX_FILE: u64 = 2 * 1024 * 1024;
static TRANSITION: Mutex<()> = Mutex::const_new(());
type ApiResult<T> = Result<T, (u16, String)>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessSettings {
    pub ssh_wan_enabled: bool,
    pub proxy_wan_enabled: bool,
}
impl Default for AccessSettings {
    fn default() -> Self {
        Self {
            ssh_wan_enabled: true,
            proxy_wan_enabled: false,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessRequest {
    pub ssh_wan_enabled: bool,
    pub proxy_wan_enabled: bool,
    pub password: String,
    pub captcha: Option<CaptchaProof>,
}
impl AccessRequest {
    pub fn settings(&self) -> AccessSettings {
        AccessSettings {
            ssh_wan_enabled: self.ssh_wan_enabled,
            proxy_wan_enabled: self.proxy_wan_enabled,
        }
    }
}

pub struct AccessManager {
    path: PathBuf,
    config: PathBuf,
    script: PathBuf,
}

#[derive(Default)]
struct ProxyConfig {
    port: u16,
    username: String,
    ready: bool,
}

/// Keep the accepted alphabet identical to the shell guard and Mihomo settings.
pub fn strong_proxy_credentials(username: &str, password: &str) -> bool {
    (3..=64).contains(&username.len())
        && username
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        && (16..=128).contains(&password.len())
        && password
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!@#%_+=.-".contains(&b))
        && u8::from(password.bytes().any(|b| b.is_ascii_alphabetic()))
            + u8::from(password.bytes().any(|b| b.is_ascii_digit()))
            + u8::from(password.bytes().any(|b| !b.is_ascii_alphanumeric()))
            >= 2
}

fn read_regular(path: &Path, max: u64) -> Result<Option<Vec<u8>>, String> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("读取访问配置失败".into()),
    };
    if !metadata.file_type().is_file() || metadata.len() > max {
        return Err("访问配置文件类型或大小不正确".into());
    }
    fs::read(path)
        .map(Some)
        .map_err(|_| "读取访问配置失败".into())
}

fn encode(settings: AccessSettings) -> Vec<u8> {
    format!(
        "version=1\nssh_wan_enabled={}\nproxy_wan_enabled={}\n",
        u8::from(settings.ssh_wan_enabled),
        u8::from(settings.proxy_wan_enabled)
    )
    .into_bytes()
}
fn decode(bytes: &[u8]) -> Result<AccessSettings, String> {
    for ssh in [false, true] {
        for proxy in [false, true] {
            let value = AccessSettings {
                ssh_wan_enabled: ssh,
                proxy_wan_enabled: proxy,
            };
            if bytes == encode(value) {
                return Ok(value);
            }
        }
    }
    Err("访问配置损坏，已拒绝修改".into())
}
fn save(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or("访问配置目录无效")?;
    fs::create_dir_all(parent).map_err(|_| "创建访问配置目录失败")?;
    if fs::symlink_metadata(parent)
        .map_err(|_| "访问配置目录无效")?
        .file_type()
        .is_symlink()
    {
        return Err("拒绝链接访问配置目录".into());
    }
    read_regular(path, 256)?;
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let temporary = path.with_extension(format!("conf.{}.{}.new", std::process::id(), seq));
    let _ = fs::remove_file(&temporary);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)
        .map_err(|_| "写入访问配置失败")?;
    let result = (|| {
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| "设置访问配置权限失败")?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| "写入访问配置失败")?;
        fs::rename(&temporary, path).map_err(|_| "保存访问配置失败")?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}
fn proxy_config(path: &Path) -> ProxyConfig {
    let Ok(Some(raw)) = read_regular(path, MAX_FILE) else {
        return ProxyConfig::default();
    };
    let Ok(config) = serde_json::from_slice::<Value>(&raw) else {
        return ProxyConfig::default();
    };
    let Some(port) = config["mixed-port"]
        .as_u64()
        .filter(|p| (1024..=65535).contains(p))
    else {
        return ProxyConfig::default();
    };
    let mut result = ProxyConfig {
        port: port as u16,
        ..Default::default()
    };
    if config.get("skip-auth-prefixes").is_some_and(|v| {
        !v.as_array().is_some_and(|prefixes| {
            prefixes
                .iter()
                .all(|v| matches!(v.as_str(), Some("127.0.0.0/8" | "::1/128")))
        })
    }) {
        return result;
    }
    let Some(auth) = config["authentication"].as_array().filter(|a| a.len() == 1) else {
        return result;
    };
    let Some((user, password)) = auth[0].as_str().and_then(|s| s.split_once(':')) else {
        return result;
    };
    if strong_proxy_credentials(user, password) {
        result.username = user.into();
        result.ready = true;
    }
    result
}

/// Mihomo's home is fixed by AppState, never supplied by an HTTP request.
/// Hosts without SR7410 mode enabled or without the router helper have no WAN policy.
pub async fn pause_proxy_for_home(home: &Path) -> Result<(), String> {
    if !crate::platform::sr7410_enabled() || !Path::new(SCRIPT).exists() {
        return Ok(());
    }
    validate_router_home(home)?;
    let state = home.parent().ok_or("Mihomo目录无效")?.join("state.json");
    AccessManager::new(state.to_str()).pause_proxy().await
}
pub async fn reconcile_for_home(home: &Path) -> Result<(), String> {
    if !crate::platform::sr7410_enabled() || !Path::new(SCRIPT).exists() {
        return Ok(());
    }
    validate_router_home(home)?;
    let state = home.parent().ok_or("Mihomo目录无效")?.join("state.json");
    AccessManager::new(state.to_str()).reconcile().await
}
fn validate_router_home(home: &Path) -> Result<(), String> {
    let expected = Path::new("/Plugin/meridian/mihomo");
    let actual = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let expected = fs::canonicalize(expected).unwrap_or_else(|_| expected.to_path_buf());
    if actual == expected {
        Ok(())
    } else {
        Err("已安装公网访问防护时，Mihomo配置目录必须使用/Plugin/meridian/mihomo；运行数据仍可存放U盘".into())
    }
}

impl AccessManager {
    pub fn new(state_path: Option<&str>) -> Self {
        let home = state_path
            .and_then(|p| Path::new(p).parent())
            .unwrap_or(Path::new("."));
        Self {
            path: home.join("access.conf"),
            config: home.join("mihomo/config.yaml"),
            script: SCRIPT.into(),
        }
    }
    async fn run(&self, action: &'static str) -> Result<Value, String> {
        let metadata =
            fs::symlink_metadata(&self.script).map_err(|_| "路由器访问控制组件尚未安装")?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o022 != 0 {
            return Err("访问控制组件权限无效".into());
        }
        let mut command = Command::new(&self.script);
        command
            .arg(action)
            .env_clear()
            .env("PATH", "/bin:/sbin:/usr/bin:/usr/sbin")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .process_group(0);
        let mut child = command.spawn().map_err(|_| "启动访问控制组件失败")?;
        let pid = child.id();
        let mut stdout = child.stdout.take().ok_or("读取访问控制状态失败")?;
        let operation = async {
            let mut bytes = Vec::new();
            (&mut stdout)
                .take(4097)
                .read_to_end(&mut bytes)
                .await
                .map_err(|_| "读取访问控制状态失败")?;
            if bytes.len() > 4096 {
                return Err("访问控制状态过大".to_string());
            }
            let status = child.wait().await.map_err(|_| "等待访问控制组件失败")?;
            if !status.success() {
                return Err("应用访问策略失败，已尝试恢复原设置".into());
            }
            serde_json::from_slice(&bytes).map_err(|_| "访问控制状态格式无效".into())
        };
        match tokio::time::timeout(Duration::from_secs(12), operation).await {
            Ok(result) => {
                if result.is_err() && child.id().is_some() {
                    if let Some(pid) = pid {
                        unsafe {
                            libc::kill(-(pid as i32), libc::SIGKILL);
                        }
                    }
                    let _ = child.wait().await;
                }
                result
            }
            Err(_) => {
                if let Some(pid) = pid {
                    unsafe {
                        libc::kill(-(pid as i32), libc::SIGKILL);
                    }
                }
                let _ = child.wait().await;
                Err("访问策略操作超时，已尝试恢复原设置".into())
            }
        }
    }
    async fn view_unlocked(&self) -> Value {
        let loaded = read_regular(&self.path, 256).and_then(|v| v.map(|b| decode(&b)).transpose());
        let settings = loaded.as_ref().ok().and_then(|v| *v).unwrap_or_default();
        let mut error = loaded.err().unwrap_or_default();
        let status = match self.run("status").await {
            Ok(value) => value,
            Err(message) => {
                if error.is_empty() {
                    error = message;
                }
                json!({"available":false})
            }
        };
        let proxy = proxy_config(&self.config);
        json!({
            "settings": settings, "ssh_wan_enabled":settings.ssh_wan_enabled,
            "proxy_wan_enabled":settings.proxy_wan_enabled, "ssh_port":status["ssh_port"].as_u64().unwrap_or(22),
            "proxy_port":proxy.port, "proxy_auth_required":true, "proxy_username":proxy.username,
            "proxy_password_configured":proxy.ready, "status":status, "last_error":error
        })
    }
    pub async fn view(&self) -> Value {
        let _guard = TRANSITION.lock().await;
        self.view_unlocked().await
    }
    pub async fn apply(&self, next: AccessSettings) -> ApiResult<Value> {
        let _guard = TRANSITION.lock().await;
        let previous = read_regular(&self.path, 256).map_err(|m| (503, m))?;
        if let Some(bytes) = &previous {
            decode(bytes).map_err(|m| (503, m))?;
        }
        if next.proxy_wan_enabled && !proxy_config(&self.config).ready {
            return Err((
                400,
                "请先保存并应用独立代理账号和至少16位的强密码，再开放公网代理".into(),
            ));
        }
        let before = self.run("status").await.map_err(|m| (503, m))?;
        if next.ssh_wan_enabled && before["ssh_key_only"] != true {
            return Err((
                409,
                "SSH服务未运行或未确认仅密钥认证，已拒绝开放公网".into(),
            ));
        }
        if next.proxy_wan_enabled && before["proxy_paused"] == true {
            return Err((409, "代理配置正在更新，请完成后重试".into()));
        }
        save(&self.path, &encode(next)).map_err(|m| (503, m))?;
        let applied = self.run("apply").await.and_then(|status| {
            if status["ipv4_guarded"] != true
                || status["ipv6_guarded"] != true
                || status["ssh_wan_effective"] != next.ssh_wan_enabled
                || status["proxy_wan_effective"] != next.proxy_wan_enabled
            {
                Err("访问规则未通过实际生效检查".into())
            } else {
                Ok(status)
            }
        });
        if let Err(message) = applied {
            let restored = match previous {
                Some(bytes) => save(&self.path, &bytes),
                None => fs::remove_file(&self.path).map_err(|_| "恢复访问设置失败".into()),
            };
            let rolled_back = self.run("apply").await;
            return Err((
                503,
                if restored.is_ok() && rolled_back.is_ok() {
                    format!("{}；原设置已恢复", message)
                } else {
                    "访问策略未通过验证，恢复检查也失败，请通过本地管理检查访问防护".into()
                },
            ));
        }
        Ok(self.view_unlocked().await)
    }
    /// Must complete before changing a running core's port or authentication.
    pub async fn pause_proxy(&self) -> Result<(), String> {
        let _guard = TRANSITION.lock().await;
        let status = self.run("pause-proxy").await?;
        if status["ipv4_guarded"] == true
            && status["ipv6_guarded"] == true
            && status["proxy_paused"] == true
            && status["proxy_wan_effective"] == false
        {
            Ok(())
        } else {
            Err("代理公网入口未确认关闭，已停止修改代理配置".into())
        }
    }
    /// Call after a configuration transition (including its rollback).
    pub async fn reconcile(&self) -> Result<(), String> {
        let _guard = TRANSITION.lock().await;
        let status = self.run("resume-proxy").await?;
        if status["ipv4_guarded"] == true && status["ipv6_guarded"] == true {
            Ok(())
        } else {
            Err("公网访问防护未通过检查".into())
        }
    }
}

#[cfg(test)]
#[path = "access_tests.rs"]
mod tests;
