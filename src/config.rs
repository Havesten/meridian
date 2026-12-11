//! Persistent administrator password storage and PBKDF2-HMAC-SHA256 verification.
use ring::digest::{Context as ShaContext, SHA256};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const DEFAULT_ADMIN_PASSWORD: &str = "admin";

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

/// Persisted application identity document. Legacy native-proxy arrays stay
/// deserializable so existing SQLite databases upgrade cleanly without data loss.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SavedState {
    pub active_node_tag: String,
    pub nodes: Vec<serde_json::Value>,
    pub groups: Vec<serde_json::Value>,
    pub outbound_groups: Vec<serde_json::Value>,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_password_hash_and_verify() {
        assert!(verify_password("admin", ""));
        assert!(!verify_password("wrong", ""));
        let h = hash_password("my_secret_123");
        assert!(h.starts_with("v2:"));
        assert!(verify_password("my_secret_123", &h));
        assert!(!verify_password("admin", &h));
    }
}
