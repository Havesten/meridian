//! Runtime administrator state and system metrics ownership.
use crate::config::{hash_password, save_state_atomic, verify_password, SavedState};
use std::sync::{Arc, RwLock};
use std::time::Instant;

pub struct AppState {
    pub started_at: Instant,
    pub state_path: Option<String>,
    pub system_metrics: Arc<crate::system_metrics::SystemMetrics>,
    pub admin_password_hash: RwLock<String>,
}

impl AppState {
    pub fn new(admin_password_hash: String, state_path: Option<String>) -> Self {
        let metrics_path = state_path.as_deref().map(|path| {
            crate::storage::application_db_path(
                std::path::Path::new(path)
                    .parent()
                    .unwrap_or_else(|| std::path::Path::new(".")),
            )
        });
        Self {
            started_at: Instant::now(),
            state_path,
            system_metrics: Arc::new(crate::system_metrics::SystemMetrics::new(metrics_path)),
            admin_password_hash: RwLock::new(admin_password_hash),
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
                admin_password_hash: hashed.clone(),
                ..SavedState::default()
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
        let mut stored_hash = self.admin_password_hash.write().unwrap();
        if let Some(ref path) = self.state_path {
            let saved = SavedState {
                admin_password_hash: hashed.clone(),
                ..SavedState::default()
            };
            save_state_atomic(path, &saved).map_err(|e| format!("保存新密码失败：{}", e))?;
        }
        *stored_hash = hashed;
        Ok(())
    }

    pub fn persist_state(&self) {
        if let Some(ref path) = self.state_path {
            let saved = SavedState {
                admin_password_hash: self.admin_password_hash.read().unwrap().clone(),
                ..SavedState::default()
            };
            if let Err(e) = save_state_atomic(path, &saved) {
                eprintln!("[state] save {} failed: {}", path, e);
            }
        }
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
