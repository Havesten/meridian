//! Confirmed program maintenance. Paths and authentication remain intact.
use super::*;

fn default_program_settings(current: &MihomoSettings) -> MihomoSettings {
    MihomoSettings {
        binary_path: current.binary_path.clone(),
        data_dir: current.data_dir.clone(),
        lan_interface: current.lan_interface.clone(),
        proxy_username: current.proxy_username.clone(),
        proxy_password: current.proxy_password.clone(),
        // Keep the custom file as user data; re-enable it only deliberately.
        ad_rules_enabled: false,
        ..MihomoSettings::default()
    }
}

impl MihomoManager {
    pub(crate) async fn program_maintenance_request(
        &self,
        path: &str,
        body: &[u8],
    ) -> Result<Value, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Request {
            confirmed: bool,
        }
        if body.len() > 256 {
            return Err("维护请求超过大小限制".into());
        }
        let request: Request = serde_json::from_slice(body).map_err(|_| "维护操作需要再次确认")?;
        if !request.confirmed {
            return Err("维护操作尚未确认".into());
        }
        // Source refresh takes this lock before transition; keep that order.
        let _quanx = self.quanx_update.lock().await;
        let transition = self.transition.lock().await;
        match path {
            "/api/program/cache/clear" => {
                let (files, bytes) = self.clear_component_cache_unlocked().await?;
                self.invalidate_runtime_cache();
                drop(transition);
                Ok(
                    json!({"ok":true,"removed_files":files,"removed_bytes":bytes,
                    "settings":self.settings_view(),"status":self.status().await}),
                )
            }
            "/api/program/defaults/restore" => {
                // Serialize with source updates as well as core/component changes.
                let next = default_program_settings(&self.settings());
                self.restore_program_defaults_unlocked(next).await?;
                self.set_quanx_cache(QuanxCache::default());
                *self.quanx_last_error.write().unwrap() = String::new();
                *self.quanx_last_attempt.lock().unwrap() = None;
                self.invalidate_runtime_cache();
                drop(transition);
                let mut view = self.component_snapshot().await;
                view["defaults_restored"] = json!(true);
                Ok(view)
            }
            _ => Err("维护操作不存在".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn manager() -> (PathBuf, MihomoManager) {
        let root = std::env::temp_dir().join(format!(
            "meridian-program-maintenance-{}-{}",
            std::process::id(),
            crate::web_security::hex(&rand_bytes())
        ));
        let manager = MihomoManager::new(root.join("mihomo"), "test-maintenance-if".into());
        (root, manager)
    }
    fn rand_bytes() -> [u8; 8] {
        let mut bytes = [0; 8];
        getrandom::getrandom(&mut bytes).unwrap();
        bytes
    }
    fn subscription_fixture() -> (MihomoSettings, QuanxCache) {
        let group = ProxyGroup {
            name: "Fixture group".into(),
            group_type: "select".into(),
            filter: String::new(),
            members: vec!["PROXY".into()],
        };
        let cache = QuanxCache {
            source_url: "https://fixture.invalid/quanx.yaml".into(),
            rules: vec!["DOMAIN,fixture.example,Fixture group".into()],
            groups: vec![group.clone()],
            last_updated_unix: Some(1_700_000_000),
            imported_rule_count: 1,
            skipped_rule_count: 0,
        };
        let mut settings = MihomoSettings::default();
        settings.quanx_config_url = cache.source_url.clone();
        settings.imported_proxy_groups = vec![group];
        (settings, cache)
    }
    #[test]
    fn defaults_clear_sources_and_rules_but_preserve_installation_and_authentication() {
        let mut current = MihomoSettings::default();
        current.enabled = true;
        current.redirect_enabled = true;
        current.binary_path = "/mnt/core".into();
        current.data_dir = "/mnt/data".into();
        current.lan_interface = "br-fixture".into();
        current.proxy_username = "fixture-user".into();
        current.proxy_password = "fixture-secret".into();
        current.quanx_config_url = "https://fixture.invalid/source".into();
        current.daily_restart_time = "22:22".into();
        let reset = default_program_settings(&current);
        assert!(!reset.enabled && !reset.redirect_enabled && !reset.ad_rules_enabled);
        assert!(
            reset.quanx_config_url.is_empty()
                && reset.proxy_providers.is_empty()
                && reset.rule_providers.is_empty()
                && reset.proxy_groups.is_empty()
        );
        for (a, b) in [
            (&reset.binary_path, &current.binary_path),
            (&reset.data_dir, &current.data_dir),
            (&reset.lan_interface, &current.lan_interface),
            (&reset.proxy_username, &current.proxy_username),
            (&reset.proxy_password, &current.proxy_password),
        ] {
            assert_eq!(a, b);
        }
        assert_eq!(
            reset.daily_restart_time,
            MihomoSettings::default().daily_restart_time
        );
    }
    #[tokio::test]
    async fn maintenance_rejects_missing_false_and_extra_confirmation_without_changing_settings() {
        let (root, manager) = manager();
        let before = serde_json::to_value(manager.settings()).unwrap();
        for body in [
            b"{}".as_slice(),
            b"{\"confirmed\":false}",
            b"{\"confirmed\":true,\"path\":\"/tmp\"}",
        ] {
            assert!(manager
                .program_maintenance_request("/api/program/defaults/restore", body)
                .await
                .is_err());
            assert_eq!(serde_json::to_value(manager.settings()).unwrap(), before);
        }
        let _ = fs::remove_dir_all(root);
    }
    #[tokio::test]
    async fn configuration_batch_rolls_back_all_keys_when_one_write_fails() {
        let (root, manager) = manager();
        storage::save_json(&manager.database_path, "first", &json!("original")).unwrap();
        let connection = rusqlite::Connection::open(&manager.database_path).unwrap();
        connection.execute_batch("CREATE TRIGGER fixture_reject BEFORE INSERT ON app_config WHEN NEW.config_key='rejected' BEGIN SELECT RAISE(ABORT,'fixture rejection'); END;").unwrap();
        assert!(storage::save_json_batch_async(
            &manager.database_path,
            &[("first", json!("changed")), ("rejected", json!(true))]
        )
        .await
        .is_err());
        assert_eq!(
            storage::load_json::<Value>(&manager.database_path, "first", None).unwrap(),
            Some(json!("original"))
        );
        assert!(
            storage::load_json::<Value>(&manager.database_path, "rejected", None)
                .unwrap()
                .is_none()
        );
        drop(connection);
        fs::remove_dir_all(root).unwrap();
    }
    #[tokio::test]
    async fn failed_defaults_batch_restores_old_quanx_cache_before_rollback_render() {
        let (root, manager) = manager();
        let (mut old_settings, old_cache) = subscription_fixture();
        old_settings.data_dir = manager.home.to_string_lossy().into_owned();
        *manager.settings.write().unwrap() = old_settings.clone();
        manager.set_quanx_cache(old_cache.clone());
        storage::save_json(&manager.database_path, "mihomo_settings", &old_settings).unwrap();
        storage::save_json(&manager.database_path, "quanx_cache", &old_cache).unwrap();
        fs::create_dir_all(&manager.home).unwrap();
        let before_config = manager.render_for_settings(&old_settings).unwrap();
        fs::write(&manager.config_path, &before_config).unwrap();
        let connection = rusqlite::Connection::open(&manager.database_path).unwrap();
        connection.execute_batch("CREATE TRIGGER reject_defaults_commit BEFORE UPDATE OF json_value ON app_config WHEN NEW.config_key='quanx_cache' AND instr(CAST(NEW.json_value AS TEXT),'\"rules\":[]')>0 BEGIN SELECT RAISE(ABORT,'fixture defaults rejection'); END;").unwrap();
        let mut next = default_program_settings(&old_settings);
        next.binary_path.clear();
        let error = manager
            .restore_program_defaults_unlocked(next)
            .await
            .unwrap_err();
        assert!(error.contains("fixture defaults rejection"), "{error}");
        assert_eq!(
            serde_json::to_value(manager.quanx_cache().groups).unwrap(),
            serde_json::to_value(old_cache.groups).unwrap()
        );
        assert_eq!(manager.quanx_cache().rules, old_cache.rules);
        assert_eq!(
            manager.settings().quanx_config_url,
            old_settings.quanx_config_url
        );
        assert!(manager
            .render_for_settings(&manager.settings())
            .unwrap()
            .windows("Fixture group".len())
            .any(|window| window == b"Fixture group"));
        assert_eq!(fs::read(&manager.config_path).unwrap(), before_config);
        assert_eq!(
            storage::load_json::<MihomoSettings>(&manager.database_path, "mihomo_settings", None)
                .unwrap()
                .unwrap()
                .quanx_config_url,
            old_settings.quanx_config_url
        );
        assert_eq!(
            storage::load_json::<QuanxCache>(&manager.database_path, "quanx_cache", None)
                .unwrap()
                .unwrap()
                .rules,
            old_cache.rules
        );
        assert_eq!(
            storage::load_json::<Value>(&manager.database_path, "component_transition", None)
                .unwrap(),
            Some(Value::Null)
        );
        drop(connection);
        fs::remove_dir_all(root).unwrap();
    }
    #[tokio::test]
    async fn boot_recovers_old_quanx_cache_from_default_settings_journal() {
        let (root, first) = manager();
        let (old_settings, old_cache) = subscription_fixture();
        let mut defaults = default_program_settings(&old_settings);
        defaults.binary_path.clear();
        storage::save_json(&first.database_path, "mihomo_settings", &defaults).unwrap();
        storage::save_json(&first.database_path, "quanx_cache", &QuanxCache::default()).unwrap();
        let staged = json!({"managed":false,"base":{},"quic":{},"tun":{},"bridge_secret":"","tun_settings":{}});
        let old_components = staged.clone();
        let journal = json!({"old":old_components,"settings":old_settings.clone(),"quanx_cache":old_cache.clone()});
        storage::save_json(&first.database_path, "component_settings", &staged).unwrap();
        storage::save_json(&first.database_path, "component_transition", &Some(journal)).unwrap();
        drop(first);
        let restarted = MihomoManager::new(root.join("mihomo"), "test-maintenance-if".into());
        assert!(
            restarted.quanx_cache().groups.is_empty(),
            "empty persisted URL must initially skip the old cache"
        );
        restarted.component_boot().await.unwrap();
        assert_eq!(
            restarted.settings().quanx_config_url,
            old_settings.quanx_config_url
        );
        assert_eq!(
            serde_json::to_value(restarted.settings().imported_proxy_groups).unwrap(),
            serde_json::to_value(old_settings.imported_proxy_groups).unwrap()
        );
        assert_eq!(
            serde_json::to_value(restarted.quanx_cache().groups).unwrap(),
            serde_json::to_value(old_cache.groups).unwrap()
        );
        assert_eq!(restarted.quanx_cache().rules, old_cache.rules);
        assert_eq!(
            storage::load_json::<Value>(&restarted.database_path, "component_transition", None)
                .unwrap(),
            Some(Value::Null)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn disabled_program_can_restore_defaults_when_core_binary_is_missing() {
        let (root, manager) = manager();
        let mut current = manager.settings();
        current.enabled = false;
        current.redirect_enabled = false;
        current.lan_interface = "br0".into();
        current.binary_path = root.join("missing-mihomo").to_string_lossy().into_owned();
        current.data_dir = root.join("data").to_string_lossy().into_owned();
        *manager.settings.write().unwrap() = current.clone();
        storage::save_json(&manager.database_path, "mihomo_settings", &current).unwrap();

        let next = default_program_settings(&current);
        manager
            .restore_program_defaults_unlocked(next)
            .await
            .expect("disabled maintenance must not require a runnable core");
        assert!(!manager.settings().enabled);
        assert!(!manager.settings().redirect_enabled);
        assert_eq!(manager.settings().binary_path, current.binary_path);
        assert!(manager.config_path.is_file());
        fs::remove_dir_all(root).unwrap();
    }
}
