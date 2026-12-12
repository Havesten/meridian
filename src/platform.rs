//! Platform-specific capability gating.
//!
//! ZTE SR7410-specific integrations (vendor `/proc/tempsensor`, `/Plugin/sr7410-ssh`
//! WAN access guard & local Web SSH terminal, and `/Plugin` directory hints) are
//! disabled by default so Meridian behaves as a clean generic Linux router manager
//! unless explicitly enabled from the Web Settings page.

use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

const PLATFORM_SETTINGS_KEY: &str = "platform_settings";

static SR7410_ENABLED: AtomicBool = AtomicBool::new(false);
#[cfg(test)]
static SR7410_TEST_ENABLE_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PlatformSettings {
    pub sr7410_enabled: bool,
}

/// Fast lock-free check used by platform-gated modules.
#[inline]
pub fn sr7410_enabled() -> bool {
    #[cfg(test)]
    {
        SR7410_ENABLED.load(Ordering::Relaxed)
            || SR7410_TEST_ENABLE_COUNT.load(Ordering::Relaxed) > 0
    }
    #[cfg(not(test))]
    {
        SR7410_ENABLED.load(Ordering::Relaxed)
    }
}

/// Initialize the runtime platform switch from persisted SQLite configuration.
/// Always defaults to `false` when absent or unreadable.
pub fn init_from_state_path(state_path: Option<&str>) {
    let enabled = state_path
        .map(Path::new)
        .and_then(|path| {
            let db = crate::storage::application_db_path(
                path.parent().unwrap_or_else(|| Path::new(".")),
            );
            crate::storage::load_json::<PlatformSettings>(&db, PLATFORM_SETTINGS_KEY, None)
                .ok()
                .flatten()
        })
        .map(|settings| settings.sr7410_enabled)
        .unwrap_or(false);
    SR7410_ENABLED.store(enabled, Ordering::Relaxed);
}

pub fn current_settings() -> PlatformSettings {
    PlatformSettings {
        sr7410_enabled: sr7410_enabled(),
    }
}

pub fn save_settings(state_path: Option<&str>, settings: PlatformSettings) -> Result<(), String> {
    if let Some(path) = state_path {
        let db = crate::storage::application_db_path(
            Path::new(path).parent().unwrap_or_else(|| Path::new(".")),
        );
        crate::storage::save_json(&db, PLATFORM_SETTINGS_KEY, &settings)?;
    }
    SR7410_ENABLED.store(settings.sr7410_enabled, Ordering::Relaxed);
    Ok(())
}

#[cfg(test)]
pub(crate) struct ScopedSr7410Enable;

#[cfg(test)]
impl ScopedSr7410Enable {
    pub(crate) fn new() -> Self {
        SR7410_TEST_ENABLE_COUNT.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

#[cfg(test)]
impl Drop for ScopedSr7410Enable {
    fn drop(&mut self) {
        SR7410_TEST_ENABLE_COUNT.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_platform_settings_disables_sr7410() {
        assert!(!PlatformSettings::default().sr7410_enabled);
    }

    #[test]
    fn scoped_enable_refcount_works() {
        let _guard = ScopedSr7410Enable::new();
        assert!(sr7410_enabled());
    }
}
