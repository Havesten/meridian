#![cfg(unix)]

use super::*;
use std::os::unix::fs::PermissionsExt;

const CLI_INTERFACE: &str = "test-if-missing";

struct TestRoot(PathBuf);

impl TestRoot {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "meridian-lan-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn home(&self) -> PathBuf {
        self.0.join("home")
    }

    fn validation_count(&self) -> Vec<u8> {
        fs::read(self.0.join("validation-count")).unwrap()
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn existing_interface() -> String {
    crate::sys::available_lan_interfaces()
        .into_iter()
        .next()
        .expect("LAN regression tests need an existing non-loopback interface")
}

fn absent_interface() -> String {
    let available = crate::sys::available_lan_interfaces();
    (0..1000)
        .map(|number| format!("test-miss-{number}"))
        .find(|name| !available.contains(name))
        .expect("must find a valid, absent test interface name")
}

fn write_validator(root: &TestRoot, exit_code: u8) -> PathBuf {
    let path = root.0.join("validate-core");
    fs::write(
        &path,
        format!(
            "#!/bin/sh\nprintf 'x' >> \"$(dirname \"$0\")/validation-count\"\nexit {exit_code}\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

async fn disabled_manager(root: &TestRoot, interface: &str) -> MihomoManager {
    let binary = write_validator(root, 0);
    let manager = MihomoManager::new(root.home(), interface.into());
    let mut settings = manager.settings();
    settings.binary_path = binary.to_string_lossy().into_owned();
    settings.route_cn_direct = false;
    manager.apply_settings(settings).await.unwrap();
    assert_eq!(root.validation_count(), b"x");
    assert!(!manager.settings().enabled);
    assert!(!manager.settings().redirect_enabled);
    assert!(!manager.is_running().await);
    manager
}

#[test]
fn legacy_json_without_lan_interface_inherits_constructor_cli() {
    let root = TestRoot::new("legacy");
    let home = root.home();
    fs::create_dir_all(&home).unwrap();
    let mut legacy = serde_json::to_value(MihomoSettings::default()).unwrap();
    legacy.as_object_mut().unwrap().remove("lan_interface");
    fs::write(
        home.join("settings.json"),
        serde_json::to_vec(&legacy).unwrap(),
    )
    .unwrap();

    let manager = MihomoManager::new(&home, CLI_INTERFACE.into());
    assert_eq!(manager.settings().lan_interface, CLI_INTERFACE);
    assert!(manager.database_path.is_file());
    assert!(!home.join("settings.json").exists());
}

#[test]
fn explicitly_saved_lan_interface_wins_over_a_new_constructor_cli() {
    let root = TestRoot::new("saved");
    let saved_interface = existing_interface();
    let mut settings = MihomoSettings::default();
    settings.lan_interface = saved_interface.clone();
    storage::save_json(
        &storage::application_db_path(&root.0),
        "mihomo_settings",
        &settings,
    )
    .unwrap();

    let manager = MihomoManager::new(root.home(), CLI_INTERFACE.into());
    assert_eq!(manager.settings().lan_interface, saved_interface);
    let reopened = MihomoManager::new(root.home(), "another-cli".into());
    assert_eq!(reopened.settings().lan_interface, saved_interface);
}

#[tokio::test]
async fn invalid_or_absent_lan_switch_leaves_database_config_and_settings_untouched() {
    let root = TestRoot::new("rejected");
    let manager = disabled_manager(&root, CLI_INTERFACE).await;
    let original_settings = serde_json::to_value(manager.settings()).unwrap();
    let original_db = fs::read(&manager.database_path).unwrap();
    let original_config = fs::read(&manager.config_path).unwrap();
    write_validator(&root, 97);
    let missing = absent_interface();
    for interface in [
        "br+",
        "bad/name",
        "lo",
        "-lan",
        "1234567890123456",
        &missing,
    ] {
        let mut next = manager.settings();
        next.lan_interface = interface.into();
        assert!(
            manager.apply_settings(next).await.is_err(),
            "invalid or absent interface must be rejected: {interface}"
        );
        assert_eq!(
            serde_json::to_value(manager.settings()).unwrap(),
            original_settings
        );
        assert_eq!(fs::read(&manager.database_path).unwrap(), original_db);
        assert_eq!(fs::read(&manager.config_path).unwrap(), original_config);
        assert_eq!(root.validation_count(), b"x");
        assert!(!manager.config_path.with_extension("yaml.new").exists());
    }
}

#[tokio::test]
async fn disabled_lan_switch_only_persists_without_validation_or_config_rewrite() {
    let root = TestRoot::new("disabled");
    let manager = disabled_manager(&root, CLI_INTERFACE).await;
    let original_config = fs::read(&manager.config_path).unwrap();
    let modified = fs::metadata(&manager.config_path)
        .unwrap()
        .modified()
        .unwrap();
    write_validator(&root, 97);
    let selected = existing_interface();
    let mut next = manager.settings();
    next.lan_interface = format!("  {selected}  ");

    manager.apply_settings(next).await.unwrap();

    assert_eq!(manager.settings().lan_interface, selected);
    assert_eq!(root.validation_count(), b"x");
    assert_eq!(fs::read(&manager.config_path).unwrap(), original_config);
    assert_eq!(
        fs::metadata(&manager.config_path)
            .unwrap()
            .modified()
            .unwrap(),
        modified
    );
    assert!(!manager.config_path.with_extension("yaml.new").exists());
    assert!(!manager.is_running().await);
    let saved: MihomoSettings = storage::load_json(&manager.database_path, "mihomo_settings", None)
        .unwrap()
        .unwrap();
    assert_eq!(saved.lan_interface, selected);
    let reopened = MihomoManager::new(root.home(), "another-cli".into());
    assert_eq!(reopened.settings().lan_interface, selected);
}

#[tokio::test]
async fn old_full_settings_without_lan_field_keep_current_custom_interface() {
    let root = TestRoot::new("old-client");
    let selected = existing_interface();
    let manager = disabled_manager(&root, &selected).await;
    let original_config = fs::read(&manager.config_path).unwrap();
    write_validator(&root, 97);
    let mut old_client = serde_json::to_value(manager.settings()).unwrap();
    old_client.as_object_mut().unwrap().remove("lan_interface");
    old_client["daily_restart_time"] = json!("05:45");
    let next: MihomoSettings = serde_json::from_value(old_client).unwrap();
    assert!(next.lan_interface.is_empty());
    assert_eq!(
        manager
            .normalize_settings_candidate(next.clone())
            .unwrap()
            .lan_interface,
        selected
    );

    manager.apply_settings(next).await.unwrap();

    assert_eq!(manager.settings().lan_interface, selected);
    assert_eq!(manager.settings().daily_restart_time, "05:45");
    assert_eq!(root.validation_count(), b"x");
    assert_eq!(fs::read(&manager.config_path).unwrap(), original_config);
    let reopened = MihomoManager::new(root.home(), CLI_INTERFACE.into());
    assert_eq!(reopened.settings().lan_interface, selected);
    assert_eq!(reopened.settings().daily_restart_time, "05:45");
}
