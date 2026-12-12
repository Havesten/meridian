use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::{TcpListener, UnixListener};

fn temporary_root(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "meridian-lifecycle-{label}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ))
}

#[tokio::test]
async fn identical_save_skips_validation_and_disk_writes() {
    use std::os::unix::fs::PermissionsExt;
    let root = temporary_root("no-op");
    fs::create_dir_all(&root).unwrap();
    let binary = root.join("validate-core");
    let count = root.join("validation-count");
    fs::write(
        &binary,
        format!("#!/bin/sh\nprintf 'x' >> '{}'\nexit 0\n", count.display()),
    )
    .unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
    let manager = MihomoManager::new(root.join("home"), "test-if-missing".into());
    let mut settings = manager.settings();
    settings.binary_path = binary.to_string_lossy().into_owned();
    settings.route_cn_direct = false;
    manager.apply_settings(settings).await.unwrap();
    assert_eq!(fs::read(&count).unwrap(), b"x");
    let original_config = fs::read(&manager.config_path).unwrap();
    let original_db = fs::read(&manager.database_path).unwrap();
    // A broken validator proves the fast path never starts a core validation
    // process. Exact no-op also must not rewrite SQLite or the config.
    fs::write(&binary, "#!/bin/sh\nexit 97\n").unwrap();
    manager.apply_settings(manager.settings()).await.unwrap();
    manager.patch_settings(Map::new()).await.unwrap();
    assert_eq!(fs::read(&count).unwrap(), b"x");
    assert_eq!(fs::read(&manager.config_path).unwrap(), original_config);
    assert_eq!(fs::read(&manager.database_path).unwrap(), original_db);
    assert!(!manager.config_path.with_extension("yaml.new").exists());
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
#[ignore = "requires root in disposable network and mount namespaces with private sysfs"]
async fn unchanged_enable_repairs_missing_and_incomplete_redirect_without_core_restart() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    assert_eq!(
        std::env::var("MERIDIAN_TEST_REDIRECT_NETNS").as_deref(),
        Ok("1")
    );
    assert_eq!(unsafe { libc::geteuid() }, 0);
    assert_ne!(
        fs::metadata("/proc/self/ns/net").unwrap().ino(),
        fs::metadata("/proc/1/ns/net").unwrap().ino()
    );
    assert_ne!(
        fs::metadata("/proc/self/ns/mnt").unwrap().ino(),
        fs::metadata("/proc/1/ns/mnt").unwrap().ino()
    );
    let command = |program: &str, args: &[&str]| {
        let output = std::process::Command::new(program)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{program} {args:?}: {:?}",
            output.status
        );
        String::from_utf8(output.stdout).unwrap()
    };
    assert_eq!(command("ip", &["-o", "link", "show"]).lines().count(), 1);
    command("ip", &["link", "add", "lan0", "type", "dummy"]);
    command("ip", &["link", "set", "lan0", "up"]);
    let root = temporary_root("redirect-drift");
    fs::create_dir_all(&root).unwrap();
    let binary = root.join("broken-validator");
    fs::write(&binary, "#!/bin/sh\nexit 97\n").unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
    let manager = MihomoManager::new(root.join("home"), "lan0".into());
    let mut settings = manager.settings();
    settings.enabled = true;
    settings.redirect_enabled = true;
    settings.daily_restart_enabled = false;
    settings.route_cn_direct = false;
    settings.binary_path = binary.to_string_lossy().into_owned();
    storage::save_json_async(&manager.database_path, "mihomo_settings", &settings)
        .await
        .unwrap();
    *manager.settings.write().unwrap() = settings;
    fs::create_dir_all(&manager.home).unwrap();
    fs::write(&manager.config_path, b"preserved configuration\n").unwrap();
    let child = Command::new("/bin/sh")
        .args(["-c", "exec sleep 60"])
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let pid = child.id();
    *manager.child.lock().await = Some(child);
    let database = fs::read(&manager.database_path).unwrap();
    let config = fs::read(&manager.config_path).unwrap();
    // Match SR7410 firmware drift: its NAT chain vanished, but the private
    // QUIC filter chain and reference remain. An unchanged UI enable payload
    // must re-create NAT and clean the orphan filter reference exactly once.
    command("iptables", &["-t", "filter", "-N", "ZXMIHOMO_QUIC"]);
    command(
        "iptables",
        &[
            "-t",
            "filter",
            "-A",
            "ZXMIHOMO_QUIC",
            "-p",
            "udp",
            "--dport",
            "443",
            "-j",
            "REJECT",
        ],
    );
    command(
        "iptables",
        &[
            "-t",
            "filter",
            "-A",
            "FORWARD",
            "-i",
            "lan0",
            "!",
            "-o",
            "lan0",
            "-j",
            "ZXMIHOMO_QUIC",
        ],
    );
    assert!(!manager.status().await.redirect_enabled);
    let enable = || {
        let mut patch = Map::new();
        patch.insert("enabled".into(), json!(true));
        patch.insert("redirect_enabled".into(), json!(true));
        patch
    };
    manager.patch_settings(enable()).await.unwrap();
    assert!(manager.status().await.redirect_enabled);
    assert_eq!(manager.status().await.pid, pid);
    assert_eq!(
        command("iptables", &["-t", "nat", "-S", "ZXMIHOMO"])
            .lines()
            .count(),
        12
    );
    // A surviving PREROUTING jump is insufficient if a DNS rule was removed.
    command(
        "iptables",
        &[
            "-t",
            "nat",
            "-D",
            "ZXMIHOMO",
            "-p",
            "udp",
            "--dport",
            "53",
            "-j",
            "REDIRECT",
            "--to-ports",
            "15354",
        ],
    );
    assert!(manager.status().await.redirect_enabled);
    manager.patch_settings(enable()).await.unwrap();
    assert_eq!(
        command("iptables", &["-t", "nat", "-S", "ZXMIHOMO"])
            .lines()
            .count(),
        12
    );
    // Packet counters demonstrate the healthy fast path does not rewrite the
    // owned chains. A full firewall reapply would reset this counter to zero.
    command(
        "iptables",
        &[
            "-t",
            "nat",
            "-R",
            "ZXMIHOMO",
            "1",
            "-p",
            "udp",
            "--dport",
            "53",
            "-j",
            "REDIRECT",
            "--to-ports",
            "15354",
            "-c",
            "7",
            "777",
        ],
    );
    manager.patch_settings(enable()).await.unwrap();
    let saved = command("iptables-save", &["-c", "-t", "nat"]);
    assert!(
        saved.contains("[7:777] -A ZXMIHOMO"),
        "healthy capture was rewritten"
    );
    assert_eq!(manager.status().await.pid, pid);
    assert_eq!(fs::read(&manager.database_path).unwrap(), database);
    assert_eq!(fs::read(&manager.config_path).unwrap(), config);
    assert!(!manager.config_path.with_extension("yaml.new").exists());
    // The periodic supervisor must repair firmware drift even when no UI
    // action arrives, while keeping the running core and saved files intact.
    crate::sys::disable_all_mihomo_redirects_async()
        .await
        .unwrap();
    assert!(!manager.status().await.redirect_enabled);
    manager.supervise_tick(0).await;
    assert!(manager.status().await.redirect_enabled);
    command(
        "iptables",
        &[
            "-t",
            "nat",
            "-D",
            "ZXMIHOMO",
            "-p",
            "udp",
            "--dport",
            "53",
            "-j",
            "REDIRECT",
            "--to-ports",
            "15354",
        ],
    );
    manager.supervise_tick(0).await;
    assert_eq!(
        command("iptables", &["-t", "nat", "-S", "ZXMIHOMO"])
            .lines()
            .count(),
        12
    );
    command(
        "iptables",
        &[
            "-t",
            "nat",
            "-R",
            "ZXMIHOMO",
            "1",
            "-p",
            "udp",
            "--dport",
            "53",
            "-j",
            "REDIRECT",
            "--to-ports",
            "15354",
            "-c",
            "7",
            "777",
        ],
    );
    manager.supervise_tick(0).await;
    assert!(command("iptables-save", &["-c", "-t", "nat"]).contains("[7:777] -A ZXMIHOMO"));
    assert_eq!(manager.status().await.pid, pid);
    assert_eq!(fs::read(&manager.database_path).unwrap(), database);
    assert_eq!(fs::read(&manager.config_path).unwrap(), config);
    manager
        .child
        .lock()
        .await
        .as_mut()
        .unwrap()
        .kill()
        .await
        .unwrap();
    crate::sys::disable_all_mihomo_redirects_async()
        .await
        .unwrap();
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn scheduling_only_save_persists_without_revalidating_or_rewriting_config() {
    use std::os::unix::fs::PermissionsExt;
    let root = temporary_root("schedule");
    fs::create_dir_all(&root).unwrap();
    let binary = root.join("validate-core");
    fs::write(&binary, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
    let home = root.join("home");
    let manager = MihomoManager::new(&home, "test-if-missing".into());
    let mut settings = manager.settings();
    settings.binary_path = binary.to_string_lossy().into_owned();
    settings.route_cn_direct = false;
    manager.apply_settings(settings).await.unwrap();
    let config = fs::read(&manager.config_path).unwrap();
    let modified = fs::metadata(&manager.config_path)
        .unwrap()
        .modified()
        .unwrap();
    fs::write(&binary, "#!/bin/sh\nexit 97\n").unwrap();
    let mut next = manager.settings();
    next.daily_restart_time = "05:30".into();
    next.quanx_update_interval_hours = 12;
    manager.apply_settings(next).await.unwrap();
    assert_eq!(fs::read(&manager.config_path).unwrap(), config);
    assert_eq!(
        fs::metadata(&manager.config_path)
            .unwrap()
            .modified()
            .unwrap(),
        modified
    );
    let restored = MihomoManager::new(&home, "test-if-missing".into());
    assert_eq!(restored.settings().daily_restart_time, "05:30");
    assert_eq!(restored.settings().quanx_update_interval_hours, 12);
    // A forced apply that enables the core must validate its target binary.
    // Disabled default restoration deliberately skips this check so recovery
    // still works when the previously configured core is missing.
    let mut enable = manager.settings();
    enable.enabled = true;
    let error = manager
        .apply_settings_unlocked(enable, true)
        .await
        .unwrap_err();
    assert!(error.contains("配置校验未通过"));
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn ready_probe_waits_for_running_after_listeners_and_reuses_log_subscription() {
    let root = temporary_root("ready");
    fs::create_dir_all(&root).unwrap();
    let socket_path = root.join("controller.sock");
    let unix = UnixListener::bind(&socket_path).unwrap();
    let mixed = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let redir = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let dns = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let dns_udp = UdpSocket::bind(dns.local_addr().unwrap()).await.unwrap();
    let mut settings = MihomoSettings::default();
    settings.mixed_port = mixed.local_addr().unwrap().port();
    settings.redir_port = redir.local_addr().unwrap().port();
    settings.dns_port = dns.local_addr().unwrap().port();
    let socks_seen = Arc::new(AtomicUsize::new(0));
    let socks_seen_task = Arc::clone(&socks_seen);
    let log_subscriptions = Arc::new(AtomicUsize::new(0));
    let subscriptions = Arc::clone(&log_subscriptions);
    let (markers, _) = tokio::sync::broadcast::channel::<Vec<u8>>(32);
    let controller_markers = markers.clone();
    let running_at = Instant::now() + Duration::from_millis(2200);
    let controller = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        loop {
            let (mut stream, _) = unix.accept().await.unwrap();
            let subscriptions = Arc::clone(&subscriptions);
            let mut markers = controller_markers.subscribe();
            tokio::spawn(async move {
                let mut request = [0u8; 512];
                let count = stream.read(&mut request).await.unwrap();
                let request = String::from_utf8_lossy(&request[..count]);
                if request.starts_with("GET /logs?level=warning&format=structured ") {
                    subscriptions.fetch_add(1, Ordering::SeqCst);
                    // Match the pinned core: headers flush on its first event.
                    let marker = markers.recv().await.unwrap();
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                        .await;
                    let _ = stream.write_all(&marker).await;
                    while let Ok(marker) = markers.recv().await {
                        if stream.write_all(&marker).await.is_err() {
                            break;
                        }
                    }
                } else {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                        )
                        .await;
                }
            });
        }
    });
    let socks = tokio::spawn(async move {
        loop {
            let (mut stream, peer) = mixed.accept().await.unwrap();
            let mut hello = [0; 3];
            if stream.read_exact(&mut hello).await.is_ok() && hello == [5, 1, 0] {
                socks_seen_task.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(&[5, 0]).await;
                let mut target = [0u8; 8];
                if stream.read_exact(&mut target).await.is_ok() {
                    assert_eq!(target, [5, 1, 0, 3, 1, b'.', 0, 0]);
                    let _ = stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await;
                    if Instant::now() >= running_at {
                        let mut marker = serde_json::to_vec(&json!({
                            "level": "warn",
                            "message": format!(
                                "[Metadata] not valid: &constant.Metadata{{NetWork:0, Type:3, SrcPort:0x{:x}, DstPort:0x0, Host:{:?}, DNSMode:0}}",
                                peer.port(), "",
                            ),
                        })).unwrap();
                        marker.push(b'\n');
                        let _ = markers.send(marker);
                    }
                }
            }
        }
    });
    let udp = tokio::spawn(async move {
        let mut query = [0u8; 512];
        loop {
            let (count, peer) = dns_udp.recv_from(&mut query).await.unwrap();
            assert_eq!(count, 12);
            assert_eq!(
                &query[4..6],
                &[0, 0],
                "must not ask an upstream DNS question"
            );
            query[2] |= 0x80;
            query[3] = 1;
            let _ = dns_udp.send_to(&query[..count], peer).await;
        }
    });
    let mut child = Command::new("/bin/sh")
        .args(["-c", "exec sleep 30"])
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let start = Instant::now();
    wait_core_ready(
        &mut child,
        &settings,
        &socket_path,
        &Mutex::new(Vec::new()),
        Duration::from_secs(4),
    )
    .await
    .unwrap();
    assert!(Instant::now() >= running_at);
    assert!(start.elapsed() >= Duration::from_millis(2100));
    assert!(
        socks_seen.load(Ordering::SeqCst) > 16,
        "late probes must still match their source ports"
    );
    assert_eq!(log_subscriptions.load(Ordering::SeqCst), 1);
    child.kill().await.unwrap();
    for task in [controller, socks, udp] {
        task.abort();
    }
    drop((redir, dns));
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn ready_probe_reports_exit_and_times_out_instead_of_accepting_alive_process() {
    let root = temporary_root("not-ready");
    let settings = MihomoSettings::default();
    let diagnostics = Mutex::new(Vec::new());
    let mut child = Command::new("/bin/sh")
        .args(["-c", "exit 23"])
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let error = wait_core_ready(
        &mut child,
        &settings,
        &root.join("missing.sock"),
        &diagnostics,
        Duration::from_secs(1),
    )
    .await
    .unwrap_err();
    assert!(error.contains("启动后退出"));
    let mut child = Command::new("/bin/sh")
        .args(["-c", "exec sleep 30"])
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let start = Instant::now();
    let error = wait_core_ready(
        &mut child,
        &settings,
        &root.join("missing.sock"),
        &diagnostics,
        Duration::from_millis(180),
    )
    .await
    .unwrap_err();
    assert!(error.contains("启动就绪超时"));
    assert!(start.elapsed() < Duration::from_secs(1));
    child.kill().await.unwrap();
}

#[test]
fn running_marker_requires_this_probe_and_the_invalid_socks_metadata() {
    let event = |message: String| {
        serde_json::to_vec(&json!({"level": "warn", "message": message})).unwrap()
    };
    let message = r#"[Metadata] not valid: &constant.Metadata{NetWork:0, Type:3, SrcPort:0xcafe, DstPort:0x0, Host:"", DNSMode:0}"#;
    assert!(running_probe_marker(&event(message.into()), &[0xcafe]));
    assert!(!running_probe_marker(&event(message.into()), &[0xbeef]));
    assert!(!running_probe_marker(
        &event(message.replace("Type:3", "Type:20")),
        &[0xcafe]
    ));
    assert!(!running_probe_marker(
        &event(message.replace("DstPort:0x0", "DstPort:0x50")),
        &[0xcafe]
    ));
    assert!(!running_probe_marker(
        &event(format!("provider failure: {message}")),
        &[0xcafe]
    ));
    assert!(!running_probe_marker(b"invalid JSON", &[0xcafe]));
}

#[tokio::test]
async fn real_core_running_probe_accepts_failed_empty_provider_with_silent_logging() {
    let Some(binary) = std::env::var_os("MIHOMO_TEST_BIN") else {
        return;
    };
    let root = temporary_root("silent-failed-provider");
    fs::create_dir_all(&root).unwrap();
    let failure = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let failure_url = format!("http://{}/provider", failure.local_addr().unwrap());
    let failure_task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = failure.accept().await.unwrap();
            let mut request = [0; 512];
            let _ = stream.read(&mut request).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    });
    let free = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let mixed_port = free.local_addr().unwrap().port();
    drop(free);
    let socket = root.join("controller.sock");
    let config = root.join("config.yaml");
    fs::write(
        &config,
        serde_json::to_vec(&json!({
            "mixed-port": mixed_port,
            "external-controller-unix": socket,
            "log-level": "silent",
            "mode": "rule",
            "dns": {"enable": false},
            "proxy-providers": {"unavailable": {
                "type": "http", "url": failure_url, "path": "failed.yaml",
                "interval": 3600, "health-check": {"enable": false},
            }},
            "proxy-groups": [{"name": "empty", "type": "select", "use": ["unavailable"]}],
            "rules": ["MATCH,REJECT"],
        }))
        .unwrap(),
    )
    .unwrap();
    let mut child = Command::new(binary)
        .arg("-d")
        .arg(&root)
        .arg("-f")
        .arg(&config)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let client = reqwest::Client::builder()
        .no_proxy()
        .unix_socket(socket.as_path())
        .build()
        .unwrap();
    let ready = tokio::time::timeout(
        Duration::from_secs(6),
        probe_core_running(&client, mixed_port, Duration::from_secs(6)),
    )
    .await;
    let still_alive = child.try_wait().unwrap().is_none();
    let _ = child.kill().await;
    failure_task.abort();
    fs::remove_dir_all(root).unwrap();
    assert!(
        matches!(ready, Ok(true)),
        "a failed empty provider must still complete Running initialization"
    );
    assert!(still_alive);
}

#[tokio::test]
async fn core_diagnostics_are_bounded_and_never_retain_raw_secrets() {
    let (mut writer, reader) = tokio::io::duplex(8192);
    let saved = Arc::new(Mutex::new(Vec::new()));
    capture_core_diagnostics(reader, Arc::clone(&saved), Arc::new(AtomicBool::new(true)));
    writer
        .write_all(b"error parse https://secret-user:secret-password@private.example/config\n")
        .await
        .unwrap();
    writer.write_all(&vec![b'x'; 5000]).await.unwrap();
    writer
        .write_all(b"\nlisten: address already in use: secret-host.example\n")
        .await
        .unwrap();
    drop(writer);
    for _ in 0..30 {
        if saved.lock().unwrap().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let result = saved.lock().unwrap().join(";");
    assert_eq!(saved.lock().unwrap().len(), 2);
    assert!(result.contains("配置或规则加载失败"));
    assert!(result.contains("端口已被占用"));
    assert!(!result.contains("secret"));
    assert!(!result.contains("private.example"));
}

#[test]
fn core_diagnostics_match_ascii_markers_without_utf8_conversion() {
    let saved = Mutex::new(Vec::new());
    record_core_diagnostic(b"ERROR: malformed \xff CONFIG", &saved);
    record_core_diagnostic(b"FaTaL ErRoR: panic", &saved);
    let result = saved.lock().unwrap().clone();
    assert_eq!(result, vec!["核心配置或规则加载失败", "核心发生内部异常"]);
}
