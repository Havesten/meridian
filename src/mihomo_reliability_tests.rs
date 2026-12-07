use super::*;
use std::os::unix::process::ExitStatusExt;

struct TestRoot(PathBuf);

impl TestRoot {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "meridian-reliability-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn manager(&self) -> MihomoManager {
        MihomoManager::new(self.0.join("home"), "test-if-missing".into())
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn imported_group() -> ProxyGroup {
    ProxyGroup {
        name: "Imported".into(),
        group_type: "select".into(),
        filter: String::new(),
        members: vec!["PROXY".into()],
    }
}

async fn wait_file(path: &Path) {
    for _ in 0..100 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("fixture did not become ready");
}

#[test]
fn legacy_quanx_defaults_enabled_and_explicit_false_round_trips() {
    let old: MihomoSettings = serde_json::from_value(json!({})).unwrap();
    assert!(old.quanx_enabled);
    let paused: MihomoSettings = serde_json::from_value(json!({"quanx_enabled": false})).unwrap();
    assert!(!paused.quanx_enabled);
    assert_eq!(
        serde_json::to_value(paused).unwrap()["quanx_enabled"],
        false
    );
}

#[tokio::test]
async fn quanx_pause_preserves_imports_and_restores_group_references_without_fetching() {
    let root = TestRoot::new("quanx-toggle");
    let manager = root.manager();
    let url = "http://127.0.0.1:9/config".to_string();
    let cache = QuanxCache {
        source_url: url.clone(),
        rules: vec!["DOMAIN,qx.example,Imported".into()],
        groups: vec![imported_group()],
        imported_rule_count: 1,
        ..QuanxCache::default()
    };
    manager.set_quanx_cache(cache.clone());
    storage::save_json_async(&manager.database_path, "quanx_cache", &cache)
        .await
        .unwrap();
    let mut settings = manager.settings();
    settings.route_cn_direct = false;
    settings.quanx_config_url = url.clone();
    settings.quanx_auto_update = true;
    settings.default_policy = "Imported".into();
    settings.proxy_groups.push(ProxyGroup {
        name: "Manual".into(),
        group_type: "select".into(),
        filter: String::new(),
        members: vec!["Imported".into(), "PROXY".into(), "DIRECT".into()],
    });
    settings.rule_providers.push(RuleProvider {
        enabled: true,
        name: "extra".into(),
        url: "http://127.0.0.1:9/extra".into(),
        behavior: "classical".into(),
        format: "yaml".into(),
        policy: "Imported".into(),
        update_interval_hours: 24,
    });
    manager.apply_settings(settings).await.unwrap();
    let active_config = fs::read(&manager.config_path).unwrap();
    manager
        .patch_settings(Map::from_iter([("quanx_enabled".into(), json!(false))]))
        .await
        .unwrap();
    let saved = manager.settings();
    assert!(!saved.quanx_enabled);
    assert_eq!(saved.quanx_config_url, url);
    assert!(saved.quanx_auto_update && saved.ad_rules_enabled && saved.rule_providers[0].enabled);
    assert_eq!(saved.imported_proxy_groups.len(), 1);
    assert_eq!(saved.default_policy, "Imported");
    assert_eq!(saved.proxy_groups[0].members[0], "Imported");
    let paused: Value = serde_json::from_slice(&fs::read(&manager.config_path).unwrap()).unwrap();
    assert!(paused["proxy-groups"]
        .as_array()
        .unwrap()
        .iter()
        .all(|g| g["name"] != "Imported"));
    let manual = paused["proxy-groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["name"] == "Manual")
        .unwrap();
    assert_eq!(manual["proxies"], json!(["PROXY", "DIRECT"]));
    assert!(paused["rules"]
        .as_array()
        .unwrap()
        .contains(&json!("MATCH,PROXY")));
    assert!(paused["rules"]
        .as_array()
        .unwrap()
        .contains(&json!("RULE-SET,extra,PROXY,no-resolve")));
    assert!(!paused["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|rule| rule.as_str().unwrap().contains("qx.example")));
    manager.update_quanx(false).await.unwrap();
    assert!(manager
        .update_quanx(true)
        .await
        .unwrap_err()
        .contains("已关闭"));
    let reloaded = root.manager();
    assert!(!reloaded.settings().quanx_enabled);
    assert!(!reloaded.status().await.quanx_enabled);
    assert_eq!(reloaded.quanx_cache().rules, cache.rules);
    reloaded
        .patch_settings(Map::from_iter([("quanx_enabled".into(), json!(true))]))
        .await
        .unwrap();
    assert_eq!(fs::read(&reloaded.config_path).unwrap(), active_config);
}

#[tokio::test]
async fn pausing_quanx_during_download_prevents_late_import_commit() {
    use tokio::net::TcpListener;
    let root = TestRoot::new("quanx-race");
    let manager = Arc::new(root.manager());
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
    let mut settings = manager.settings();
    settings.route_cn_direct = false;
    settings.quanx_config_url = format!("http://{}/config", listener.local_addr().unwrap());
    manager.apply_settings(settings).await.unwrap();
    let original = fs::read(&manager.config_path).unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 2048];
        stream.read(&mut request).await.unwrap();
        started_tx.send(()).unwrap();
        resume_rx.await.unwrap();
        let body = "[policy]\nstatic=Imported,proxy,direct\n[filter_local]\nhost,qx.example,Imported\nfinal,Imported\n";
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
    });
    let task_manager = Arc::clone(&manager);
    let updating = tokio::spawn(async move { task_manager.update_quanx(true).await });
    tokio::time::timeout(Duration::from_secs(2), started_rx)
        .await
        .unwrap()
        .unwrap();
    manager
        .patch_settings(Map::from_iter([("quanx_enabled".into(), json!(false))]))
        .await
        .unwrap();
    resume_tx.send(()).unwrap();
    assert!(updating
        .await
        .unwrap()
        .unwrap_err()
        .contains("下载期间发生变化"));
    assert!(!manager.settings().quanx_enabled);
    assert!(manager.quanx_cache().rules.is_empty());
    assert_eq!(fs::read(&manager.config_path).unwrap(), original);
    server.await.unwrap();
}

#[test]
fn restore_file_reports_write_and_delete_failures_and_tolerates_missing_file() {
    let root = TestRoot::new("restore-file");
    let directory = root.0.join("directory");
    fs::create_dir(&directory).unwrap();
    assert!(restore_file(&directory, Some(b"old config")).is_err());
    assert!(restore_file(&directory, None).is_err());
    assert!(restore_file(&root.0.join("absent"), None).is_ok());
}

#[tokio::test]
async fn rollback_aggregates_config_and_database_failures() {
    let root = TestRoot::new("rollback-errors");
    let mut manager = root.manager();
    fs::create_dir_all(&manager.config_path).unwrap();
    manager.database_path = root.0.join("blocked-db");
    fs::create_dir(&manager.database_path).unwrap();
    let old = manager.settings();
    let error = manager
        .restore_after_error("原操作失败".into(), &old, Some(b"old config"), false)
        .await;
    assert!(error.contains("原操作失败") && error.contains("恢复未完成"));
    assert!(error.contains("恢复配置文件") && error.contains("恢复设置存储"));
    assert_eq!(manager.status().await.last_error, error);
}

#[tokio::test]
async fn cancelled_start_keeps_process_owned_until_confirmed_stop() {
    use std::os::unix::fs::PermissionsExt;
    let root = TestRoot::new("cancel-start");
    let manager = Arc::new(root.manager());
    let binary = root.0.join("slow-ready-core");
    let started = root.0.join("started");
    fs::write(
        &binary,
        format!(
            "#!/bin/sh\n[ \"$1\" = -t ] && exit 0\ntrap 'exit 0' TERM\nprintf started > '{}'\nwhile :; do sleep 0.02; done\n",
            started.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
    let mut settings = manager.settings();
    settings.binary_path = binary.to_string_lossy().into_owned();
    settings.route_cn_direct = false;
    manager.apply_settings(settings).await.unwrap();
    let starting_manager = Arc::clone(&manager);
    let starting = tokio::spawn(async move { starting_manager.start_process().await });
    wait_file(&started).await;
    let pid = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if let Some(pid) = manager.child.lock().await.as_ref().and_then(Child::id) {
                break pid;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("starting process must be registered before readiness");
    // A readiness check must not keep the process lock while waiting on ports.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), manager.status())
            .await
            .unwrap()
            .running
    );
    starting.abort();
    assert!(starting.await.unwrap_err().is_cancelled());
    assert_eq!(
        manager.child.lock().await.as_ref().and_then(Child::id),
        Some(pid)
    );
    manager.stop_process().await.unwrap();
    assert!(manager.child.lock().await.is_none());
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
}

#[tokio::test]
async fn core_only_stop_does_not_require_transparent_firewall_commands() {
    let root = TestRoot::new("core-only-stop");
    let manager = root.manager();
    let mut settings = manager.settings();
    settings.route_cn_direct = false;
    manager.apply_settings(settings).await.unwrap();
    let child = Command::new("/bin/sleep")
        .arg("30")
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    *manager.child.lock().await = Some(child);
    manager.settings.write().unwrap().enabled = true;
    manager.stop().await.unwrap();
    assert!(!manager.settings().enabled);
    assert!(manager.child.lock().await.is_none());
}

#[tokio::test]
async fn core_stop_uses_graceful_sigterm_before_force() {
    let root = TestRoot::new("graceful");
    let marker = root.0.join("graceful");
    let ready = root.0.join("ready");
    let mut child = Command::new("/bin/sh").arg("-c")
        .arg("trap 'printf graceful > \"$1\"; exit 0' TERM; printf ready > \"$2\"; while :; do sleep 0.02; done")
        .arg("test-core").arg(&marker).arg(&ready).kill_on_drop(true).spawn().unwrap();
    wait_file(&ready).await;
    terminate_core(&mut child, Duration::from_secs(1), Duration::from_secs(1))
        .await
        .unwrap();
    assert!(child.try_wait().unwrap().unwrap().success());
    assert_eq!(fs::read(marker).unwrap(), b"graceful");
}

#[tokio::test]
async fn core_stop_escalates_when_sigterm_is_ignored_and_confirms_exit() {
    let root = TestRoot::new("force");
    let ready = root.0.join("ready");
    let mut child = Command::new("/bin/sh")
        .arg("-c")
        .arg("trap '' TERM; printf ready > \"$1\"; exec sleep 30")
        .arg("test-core")
        .arg(&ready)
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    wait_file(&ready).await;
    let began = Instant::now();
    terminate_core(
        &mut child,
        Duration::from_millis(50),
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert!(began.elapsed() >= Duration::from_millis(40));
    assert!(began.elapsed() < Duration::from_secs(2));
    assert_eq!(
        child.try_wait().unwrap().unwrap().signal(),
        Some(libc::SIGKILL)
    );
}
