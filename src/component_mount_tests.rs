use super::*;

#[test]
fn audit_component_download_sources_are_fixed_to_the_catalog_release() {
    for item in catalog().unwrap().artifacts {
        let (primary, release) = component_download_urls(&item);
        assert_eq!(
            primary,
            format!(
                "{DOWNLOAD_BASE}/components/{}/{}",
                COMPONENT_VERSION, item.file
            )
        );
        assert_eq!(
            release,
            format!(
                "https://github.com/Havesten/meridian/releases/download/v{}/{}",
                COMPONENT_VERSION, item.file
            )
        );
        assert!(crate::project::allowed_download_url(
            &reqwest::Url::parse(&release).unwrap()
        ));
    }
}

#[test]
fn audit_component_manager_update_accepts_unchanged_v12_install_records() {
    assert_eq!(COMPONENT_VERSION, "1.2");
    for id in IDS {
        let item = artifact(id).unwrap();
        let directory = Path::new("/mnt/component-fixture");
        let expected = directory
            .join("meridian-components")
            .join(id)
            .join(format!("1.2-{}", &item.sha256[..16]))
            .join(&item.file);
        let installed = Installed {
            directory: directory.to_string_lossy().into_owned(),
            binary_path: expected.to_string_lossy().into_owned(),
            size_bytes: item.size_bytes,
            sha256: item.sha256.clone(),
            version: "1.2".into(),
            core_version: item.core_version.clone(),
            mount: MountIdentity {
                point: "/mnt".into(),
                device: "fixture".into(),
                source: "fixture".into(),
                fs_type: "ext4".into(),
            },
        };
        assert_eq!(installed_record_path(&installed).unwrap(), expected);
        let mut changed = installed.clone();
        changed.version = "1.2.1".into();
        assert!(
            installed_record_path(&changed).is_err(),
            "manager version must not replace the component identity"
        );
        let mut changed = installed.clone();
        changed.sha256.replace_range(
            ..1,
            if item.sha256.starts_with('0') {
                "1"
            } else {
                "0"
            },
        );
        assert!(
            installed_record_path(&changed).is_err(),
            "manager updates must not weaken digest binding"
        );
        let mut changed = installed.clone();
        changed.binary_path = expected.to_string_lossy().replace("1.2-", "1.2.1-");
        assert!(installed_record_path(&changed).is_err());
    }
}

async fn audit_component_download_fixture(
    primary_status: u16,
    release_status: u16,
) -> (
    String,
    std::sync::Arc<tokio::sync::Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let requests = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let observed = requests.clone();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                if stream.read_exact(&mut byte).await.is_err() {
                    break;
                }
                request.push(byte[0]);
                assert!(request.len() <= 8192);
            }
            let request = String::from_utf8(request).unwrap().to_ascii_lowercase();
            assert!(request.contains("accept-encoding: identity\r\n"));
            assert!(!request.contains("authorization:"));
            let route = request
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .to_string();
            let status = match route.as_str() {
                "/oss" => primary_status,
                "/release" => release_status,
                _ => panic!("unexpected fixture route"),
            };
            observed.lock().await.push(route);
            let body = b"verified-fixture";
            let header = format!(
                "HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(header.as_bytes()).await.unwrap();
            let _ = stream.write_all(body).await;
        }
    });
    (url, requests, task)
}

fn audit_component_fixture_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap()
}

#[tokio::test]
async fn audit_component_missing_oss_uses_release_only_for_404_or_410() {
    let client = audit_component_fixture_client();
    for status in [200, 404, 410, 302, 401, 403, 429, 500] {
        let (url, requests, task) = audit_component_download_fixture(status, 200).await;
        let result = fetch_component_response(
            &client,
            &format!("{url}/oss"),
            &client,
            &format!("{url}/release"),
        )
        .await;
        if matches!(status, 200 | 404 | 410) {
            assert_eq!(
                result.unwrap().bytes().await.unwrap().as_ref(),
                b"verified-fixture"
            );
        } else {
            assert!(
                result.is_err(),
                "status {status} must fail without another source"
            );
        }
        let expected = if matches!(status, 404 | 410) {
            vec!["/oss", "/release"]
        } else {
            vec!["/oss"]
        };
        assert_eq!(*requests.lock().await, expected);
        task.abort();
    }
}

#[tokio::test]
async fn audit_component_release_failure_and_primary_connection_failure_do_not_retry() {
    let client = audit_component_fixture_client();
    let (url, requests, task) = audit_component_download_fixture(404, 500).await;
    assert!(fetch_component_response(
        &client,
        &format!("{url}/oss"),
        &client,
        &format!("{url}/release")
    )
    .await
    .is_err());
    assert_eq!(*requests.lock().await, vec!["/oss", "/release"]);
    requests.lock().await.clear();
    let unavailable = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unavailable_url = format!("http://{}/oss", unavailable.local_addr().unwrap());
    drop(unavailable);
    assert!(fetch_component_response(
        &client,
        &unavailable_url,
        &client,
        &format!("{url}/release")
    )
    .await
    .is_err());
    assert!(requests.lock().await.is_empty());
    task.abort();
}

struct AuditTemp(PathBuf);
impl AuditTemp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "meridian-component-audit-{}",
            random_hex().unwrap()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn guard(&self) -> DirectoryGuard {
        let file = File::open(&self.0).unwrap();
        let all = mounts().unwrap();
        let mount = mount_for(&self.0, &all).unwrap().identity.clone();
        DirectoryGuard {
            path: self.0.clone(),
            file,
            mount,
            free: 1024 * 1024 * 1024,
            total: 2 * 1024 * 1024 * 1024,
        }
    }
}
impl Drop for AuditTemp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn audit_component_download_speed_is_live_bounded_and_stops_when_stalled() {
    let start = Instant::now();
    let mut progress = DownloadProgress::new(100_000, start);
    assert_eq!(progress.view(start).bytes_per_second, 0);
    progress.received(1000, start + Duration::from_millis(100));
    progress.received(6000, start + Duration::from_millis(600));
    assert_eq!(
        progress
            .view(start + Duration::from_millis(600))
            .bytes_per_second,
        10_000
    );
    assert_eq!(
        progress
            .view(start + Duration::from_millis(2700))
            .bytes_per_second,
        0
    );
    for millis in 3000..100_000 {
        progress.received(millis, start + Duration::from_millis(millis));
    }
    assert!(
        progress.samples.len() <= 22,
        "network chunks must not grow memory without a bound"
    );
    progress.phase = "verifying";
    assert_eq!(
        progress
            .view(start + Duration::from_secs(100))
            .bytes_per_second,
        0
    );
}

#[test]
fn audit_component_mount_checks_are_bounded_by_bytes_and_time() {
    let start = Instant::now();
    let mut schedule = DownloadGuardSchedule::new(start);
    assert!(!schedule.due(DOWNLOAD_GUARD_BYTES - 1, start + Duration::from_millis(100)));
    assert!(
        schedule.due(DOWNLOAD_GUARD_BYTES, start + Duration::from_millis(100)),
        "large transfers must recheck after each MiB even when fast"
    );
    assert!(!schedule.due(
        DOWNLOAD_GUARD_BYTES + DOWNLOAD_GUARD_BYTES / 2,
        start + Duration::from_millis(300)
    ));
    assert!(
        schedule.due(
            DOWNLOAD_GUARD_BYTES + DOWNLOAD_GUARD_BYTES / 2,
            start + DOWNLOAD_GUARD_INTERVAL + Duration::from_millis(100)
        ),
        "slow transfers must recheck at least every 500 ms"
    );
    assert!(
        schedule.due(
            2 * DOWNLOAD_GUARD_BYTES + DOWNLOAD_GUARD_BYTES / 2,
            start + DOWNLOAD_GUARD_INTERVAL + Duration::from_millis(200)
        ),
        "fast transfers must recheck again after another MiB"
    );
}

#[test]
fn audit_verified_component_cache_does_not_require_download_headroom() {
    let size = 40 * 1024 * 1024;
    let required_for_download = size + RESERVE_BYTES;
    assert!(
        !component_storage_sufficient(RESERVE_BYTES, size, false),
        "a fresh download requires room for the artifact and safety reserve"
    );
    assert!(component_storage_sufficient(RESERVE_BYTES, size, true),
        "a verified cache is already the final component and should be reusable with little free space");
    assert!(
        !component_storage_sufficient(required_for_download - 1, size, false),
        "a fresh download must retain the full artifact and reserve headroom"
    );
    assert!(
        component_storage_sufficient(required_for_download, size, false),
        "the temporary file is renamed into place, so one artifact plus the reserve is sufficient"
    );
}

#[test]
fn audit_component_cache_requires_owned_directories_and_matching_file_content() {
    let temp = AuditTemp::new();
    let guard = temp.guard();
    let mut item = artifact("quic").unwrap();
    let bytes = b"verified component cache fixture";
    item.size_bytes = bytes.len() as u64;
    item.sha256 =
        crate::web_security::hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref());
    assert!(!cached_component_matches(&guard, &item));
    let root = component_root(&guard).unwrap();
    let group = owned_dir(&root, &item.id).unwrap();
    let version = owned_dir(
        &group,
        &format!("{}-{}", COMPONENT_VERSION, &item.sha256[..16]),
    )
    .unwrap();
    let destination = version.join(&item.file);
    fs::write(&destination, bytes).unwrap();
    assert!(cached_component_matches(&guard, &item));
    fs::write(&destination, vec![0; bytes.len()]).unwrap();
    assert!(
        !cached_component_matches(&guard, &item),
        "equal length is not evidence of a verified cache"
    );
    fs::write(&destination, bytes).unwrap();
    let marker = root.join(".meridian-owner");
    fs::write(&marker, vec![b'x'; OWNER.len()]).unwrap();
    assert!(
        !cached_component_matches(&guard, &item),
        "foreign ownership must not authorize cache reuse"
    );
    fs::write(&marker, OWNER).unwrap();
    fs::remove_file(&marker).unwrap();
    assert!(!cached_component_matches(&guard, &item));
}

#[test]
fn audit_component_cache_rejects_links_at_every_managed_path() {
    use std::os::unix::fs::symlink;
    for linked in [
        "meridian-components",
        "quic",
        "version",
        ".meridian-owner",
        "binary",
    ] {
        let temp = AuditTemp::new();
        let guard = temp.guard();
        let mut item = artifact("quic").unwrap();
        let bytes = b"verified cache link fixture";
        item.size_bytes = bytes.len() as u64;
        item.sha256 =
            crate::web_security::hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref());
        let root = component_root(&guard).unwrap();
        let group = owned_dir(&root, &item.id).unwrap();
        let version = owned_dir(
            &group,
            &format!("{}-{}", COMPONENT_VERSION, &item.sha256[..16]),
        )
        .unwrap();
        let destination = version.join(&item.file);
        fs::write(&destination, bytes).unwrap();
        assert!(cached_component_matches(&guard, &item));
        let path = match linked {
            "meridian-components" => root,
            "quic" => group,
            "version" => version,
            ".meridian-owner" => root.join(linked),
            _ => destination,
        };
        let outside = temp.0.join("outside");
        fs::rename(&path, &outside).unwrap();
        symlink(&outside, &path).unwrap();
        assert!(
            !cached_component_matches(&guard, &item),
            "accepted linked {linked}"
        );
    }
}

async fn audit_component_slow_stream(
    truncate: bool,
) -> (reqwest::Response, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte).await.unwrap();
            request.push(byte[0]);
            assert!(request.len() < 8192);
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        for _ in 0..if truncate { 2 } else { 4 } {
            tokio::time::sleep(Duration::from_millis(120)).await;
            if stream.write_all(&[0x5a; 1024]).await.is_err() {
                break;
            }
        }
    });
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    (
        client
            .get(format!("http://{address}/component"))
            .send()
            .await
            .unwrap(),
        server,
    )
}

#[tokio::test]
async fn audit_component_download_stream_reports_bytes_during_a_locked_transition() {
    let temp = AuditTemp::new();
    let manager = Arc::new(MihomoManager::new(temp.0.join("home"), "br0".into()));
    let initial = manager.component_snapshot().await;
    assert!(initial["components"]
        .as_array()
        .unwrap()
        .iter()
        .all(|item| item["download"].is_null()));
    let (response, server) = audit_component_slow_stream(false).await;
    let mut item = artifact("quic").unwrap();
    item.size_bytes = 4096;
    item.sha256 = crate::web_security::hex(
        ring::digest::digest(&ring::digest::SHA256, &[0x5a; 4096]).as_ref(),
    );
    let worker = manager.clone();
    let path = temp.0.join("received.part");
    let write_path = path.clone();
    let download = tokio::spawn(async move {
        let _transition = worker.transition.lock().await;
        let progress = DownloadAttempt::new(&worker.components, "quic", item.size_bytes);
        let mut file = File::create(write_path).unwrap();
        let result = receive_component(response, &mut file, &item, &progress, || Ok(())).await;
        progress.finish(&result);
        result
    });
    let mut observed = Vec::new();
    let mut observed_speed = false;
    while !download.is_finished() {
        let snapshot =
            tokio::time::timeout(Duration::from_millis(100), manager.component_snapshot())
                .await
                .expect("status must remain readable while installation owns the transition lock");
        let component = snapshot["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == "quic")
            .unwrap();
        if component["download"]["phase"] == "downloading" {
            let bytes = component["download"]["received_bytes"].as_u64().unwrap();
            if bytes > 0 && bytes < 4096 {
                observed.push(bytes);
            }
            observed_speed |= component["download"]["bytes_per_second"].as_u64().unwrap() > 0;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    download.await.unwrap().unwrap();
    server.await.unwrap();
    assert!(observed.iter().any(|bytes| *bytes == 1024));
    assert!(observed.iter().any(|bytes| *bytes >= 2048));
    assert!(observed_speed);
    assert_eq!(fs::read(path).unwrap(), vec![0x5a; 4096]);
    let snapshot = manager.component_snapshot().await;
    let component = snapshot["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == "quic")
        .unwrap();
    assert_eq!(component["download"]["phase"], "completed");
    assert_eq!(component["download"]["received_bytes"], 4096);
    assert_eq!(component["download"]["bytes_per_second"], 0);
}

#[tokio::test(flavor = "current_thread")]
async fn audit_component_storage_sync_keeps_progress_responsive() {
    let temp = AuditTemp::new();
    let manager = Arc::new(MihomoManager::new(temp.0.join("home"), "br0".into()));
    let worker = manager.clone();
    let (started, ready) = tokio::sync::oneshot::channel();
    let storage = tokio::spawn(async move {
        let progress = DownloadAttempt::new(&worker.components, "quic", 4096);
        progress.received(4096);
        progress.phase("saving");
        let result = component_storage_io(move || {
            let _ = started.send(());
            // A slow USB flush must not stop the async timer or progress API.
            std::thread::sleep(Duration::from_millis(200));
            Ok(())
        })
        .await;
        progress.finish(&result);
        result
    });
    ready.await.unwrap();
    let began = Instant::now();
    tokio::time::sleep(Duration::from_millis(10)).await;
    let snapshot = manager.component_snapshot().await;
    assert!(
        began.elapsed() < Duration::from_millis(150),
        "storage flush blocked the async runtime"
    );
    let component = snapshot["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == "quic")
        .unwrap();
    assert_eq!(component["download"]["phase"], "saving");
    assert_eq!(component["download"]["received_bytes"], 4096);
    storage.await.unwrap().unwrap();
    assert_eq!(
        manager.components.downloads.read().unwrap()["quic"]
            .view(Instant::now())
            .phase,
        "completed"
    );
}

#[tokio::test]
async fn audit_component_interrupted_stream_reports_failure_and_preserves_existing_file() {
    let temp = AuditTemp::new();
    let components = Components::new(&temp.0.join("state.db"));
    let existing = temp.0.join("installed");
    fs::write(&existing, b"preserve-existing-installation").unwrap();
    let path = temp.0.join("received.part");
    let (response, server) = audit_component_slow_stream(true).await;
    let mut item = artifact("quic").unwrap();
    item.size_bytes = 4096;
    {
        let _temporary = DownloadTemp(path.clone());
        let mut file = File::create(&path).unwrap();
        let progress = DownloadAttempt::new(&components, "quic", item.size_bytes);
        let result = receive_component(response, &mut file, &item, &progress, || Ok(())).await;
        assert!(result.is_err());
        progress.finish(&result);
    }
    server.await.unwrap();
    let progress = components.downloads.read().unwrap();
    let view = progress["quic"].view(Instant::now());
    assert_eq!(view.phase, "failed");
    assert_eq!(view.received_bytes, 2048);
    assert_eq!(view.bytes_per_second, 0);
    assert!(!view.error.is_empty());
    assert!(!path.exists());
    assert_eq!(
        fs::read(existing).unwrap(),
        b"preserve-existing-installation"
    );
}

#[tokio::test]
async fn audit_component_download_rechecks_storage_before_writing_the_first_chunk() {
    let temp = AuditTemp::new();
    let components = Components::new(&temp.0.join("state.db"));
    let path = temp.0.join("received.part");
    let (response, server) = audit_component_slow_stream(false).await;
    let mut item = artifact("quic").unwrap();
    item.size_bytes = 4096;
    let mut checks = 0;
    {
        let _temporary = DownloadTemp(path.clone());
        let mut file = File::create(&path).unwrap();
        let progress = DownloadAttempt::new(&components, "quic", item.size_bytes);
        let result = receive_component(response, &mut file, &item, &progress, || {
            checks += 1;
            Err("fixture storage detached".into())
        })
        .await;
        assert_eq!(result.as_ref().unwrap_err(), "fixture storage detached");
        assert_eq!(
            file.metadata().unwrap().len(),
            0,
            "failed guard must prevent the first write"
        );
        progress.finish(&result);
    }
    server.abort();
    assert_eq!(checks, 1);
    assert!(!path.exists());
    assert_eq!(
        components.downloads.read().unwrap()["quic"]
            .view(Instant::now())
            .phase,
        "failed"
    );
}

#[test]
fn audit_component_cancelled_download_clears_only_its_temporary_file() {
    let temp = AuditTemp::new();
    let components = Components::new(&temp.0.join("state.db"));
    let path = temp.0.join("received.part");
    {
        let _temporary = DownloadTemp(path.clone());
        fs::write(&path, b"partial").unwrap();
        let progress = DownloadAttempt::new(&components, "tun", 1000);
        progress.received(7);
    }
    assert!(!path.exists());
    let progress = components.downloads.read().unwrap();
    let view = progress["tun"].view(Instant::now());
    assert_eq!(view.phase, "failed");
    assert_eq!(view.received_bytes, 7);
    assert!(!view.error.is_empty());
}

#[test]
fn audit_mountinfo_unescapes_names_and_matches_path_components() {
    let all = parse_mounts(concat!(
        "1 0 8:1 / / rw,relatime - ext4 /dev/root rw\n",
        "2 1 8:2 / /mnt/usb rw,relatime - ext4 /dev/sda1 rw\n",
        "3 1 8:3 / /mnt/usb\\040disk rw,relatime - ext4 /dev/sdb1 rw\n",
        "malformed\n",
    ));
    assert_eq!(all.len(), 3);
    assert_eq!(
        mount_for(Path::new("/mnt/usb/plugins"), &all)
            .unwrap()
            .identity
            .device,
        "8:2"
    );
    assert_eq!(
        mount_for(Path::new("/mnt/usb2/plugins"), &all)
            .unwrap()
            .identity
            .device,
        "8:1"
    );
    assert_eq!(
        mount_for(Path::new("/mnt/usb disk/plugins"), &all)
            .unwrap()
            .identity
            .device,
        "8:3"
    );
}

#[test]
fn audit_mountinfo_requires_writable_executable_persistent_storage() {
    let all = parse_mounts(concat!(
        "1 0 8:1 / / rw - ext4 /dev/root rw\n",
        "2 1 0:2 / /tmp rw - tmpfs tmpfs rw\n",
        "3 1 8:2 / /mnt/readonly ro - ext4 /dev/sda1 ro\n",
        "4 1 8:3 / /mnt/noexec rw,noexec - ext4 /dev/sdb1 rw\n",
        "5 1 8:4 / /mnt/usb rw - ext4 /dev/sdc1 rw\n",
        "6 1 0:6 / /Plugin rw - overlay overlay rw,lowerdir=/rom,upperdir=/mnt/usb/overlay,workdir=/mnt/usb/work\n",
        "7 1 0:7 / /volatile rw - overlay overlay rw,lowerdir=/rom,upperdir=/tmp/overlay,workdir=/tmp/work\n",
        "8 1 0:8 / /cycle rw - overlay overlay rw,lowerdir=/rom,upperdir=/cycle/upper,workdir=/cycle/work\n",
    ));
    for (path, expected) in [
        ("/mnt/usb", true),
        ("/Plugin/app", true),
        ("/tmp", false),
        ("/mnt/readonly", false),
        ("/mnt/noexec", false),
        ("/volatile/app", false),
        ("/cycle/app", false),
    ] {
        assert_eq!(
            persistent_mount(mount_for(Path::new(path), &all).unwrap(), &all, 0),
            expected,
            "{path}"
        );
    }
}

#[test]
fn audit_component_directory_rejects_relative_special_and_traversed_paths() {
    for path in [
        "",
        "relative",
        "../plugins",
        "/",
        "/tmp",
        "/proc",
        "/sys",
        "/dev",
        "/run",
        "/mnt/../proc",
    ] {
        assert!(
            DirectoryGuard::open(path, false).is_err(),
            "accepted unsafe directory {path}"
        );
    }
}

#[test]
fn audit_component_ids_and_embedded_artifact_paths_are_bounded() {
    for id in [
        "",
        "../base",
        "base/../../etc",
        "base;id",
        "BASE",
        "unknown",
    ] {
        assert!(valid_id(id).is_err());
        assert!(artifact(id).is_err());
    }
    let catalog = catalog().unwrap();
    assert_eq!(catalog.schema_version, 1);
    assert_eq!(catalog.version, COMPONENT_VERSION);
    let mut pairs = std::collections::BTreeSet::new();
    for item in catalog.artifacts {
        assert!(IDS.contains(&item.id.as_str()));
        assert!(matches!(item.arch.as_str(), "amd64" | "arm64"));
        assert_eq!(
            item.file,
            format!("meridian-{}-linux-{}", item.id, item.arch)
        );
        assert!(item.size_bytes > 0 && item.size_bytes <= MAX_ARTIFACT);
        assert_eq!(item.sha256.len(), 64);
        assert!(item.sha256.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(
            pairs.insert((item.id, item.arch)),
            "duplicate component architecture"
        );
    }
}

#[test]
fn audit_unowned_nonempty_component_root_is_never_adopted_or_modified() {
    let temp = AuditTemp::new();
    let root = temp.0.join("meridian-components");
    fs::create_dir(&root).unwrap();
    let unrelated = root.join("user-file.txt");
    fs::write(&unrelated, b"user-owned fixture data").unwrap();
    let previous_permissions = fs::metadata(&root).unwrap().permissions().mode();
    let guard = temp.guard();
    assert!(
        component_root(&guard).is_err(),
        "adopted a nonempty user directory"
    );
    assert!(!root.join(".meridian-owner").exists());
    assert_eq!(fs::read(&unrelated).unwrap(), b"user-owned fixture data");
    assert_eq!(
        fs::metadata(&root).unwrap().permissions().mode(),
        previous_permissions
    );
}

#[test]
fn audit_component_root_rejects_symlinks_and_foreign_owner_markers() {
    use std::os::unix::fs::symlink;
    let temp = AuditTemp::new();
    let outside = temp.0.join("outside");
    fs::create_dir(&outside).unwrap();
    let root = temp.0.join("meridian-components");
    symlink(&outside, &root).unwrap();
    let guard = temp.guard();
    assert!(component_root(&guard).is_err());
    assert!(!outside.join(".meridian-owner").exists());
    fs::remove_file(&root).unwrap();
    fs::create_dir(&root).unwrap();
    let marker = root.join(".meridian-owner");
    fs::write(&marker, b"another application's directory").unwrap();
    assert!(component_root(&guard).is_err());
    assert_eq!(
        fs::read(&marker).unwrap(),
        b"another application's directory"
    );
}

fn audit_elf(machine: u16) -> Vec<u8> {
    let mut bytes = vec![0u8; 131072];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    bytes[16] = 2;
    bytes[18..20].copy_from_slice(&machine.to_le_bytes());
    bytes[20] = 1;
    bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
    bytes[52] = 64;
    bytes[54] = 56;
    bytes[56] = 1;
    bytes[64] = 1;
    bytes[68] = 5;
    let len = bytes.len() as u64;
    bytes[96..104].copy_from_slice(&len.to_le_bytes());
    bytes[104..112].copy_from_slice(&len.to_le_bytes());
    bytes
}

#[test]
fn audit_component_elf_rejects_wrong_arch_dynamic_and_truncated_files() {
    let temp = AuditTemp::new();
    let path = temp.0.join("program");
    let mut bytes = audit_elf(183);
    fs::write(&path, &bytes).unwrap();
    assert!(validate_elf(&path, "arm64").is_ok());
    assert!(validate_elf(&path, "amd64").is_err());
    bytes[64] = 3;
    fs::write(&path, &bytes).unwrap();
    assert!(validate_elf(&path, "arm64").is_err(), "accepted PT_INTERP");
    bytes = audit_elf(183);
    bytes[96..104].copy_from_slice(&u64::MAX.to_le_bytes());
    fs::write(&path, &bytes).unwrap();
    assert!(
        validate_elf(&path, "arm64").is_err(),
        "accepted overflowing load segment"
    );
    fs::write(&path, b"not an ELF program").unwrap();
    assert!(validate_elf(&path, "arm64").is_err());
}

#[test]
fn audit_component_directory_replacement_on_same_device_invalidates_the_guard() {
    let temp = AuditTemp::new();
    let original = temp.0.join("selected");
    fs::create_dir(&original).unwrap();
    let guard = DirectoryGuard {
        path: original.clone(),
        file: File::open(&original).unwrap(),
        ..temp.guard()
    };
    assert!(guard.recheck().is_ok());
    fs::rename(&original, temp.0.join("renamed")).unwrap();
    fs::create_dir(&original).unwrap();
    assert_eq!(
        fs::metadata(&original).unwrap().dev(),
        guard.file.metadata().unwrap().dev()
    );
    assert!(
        guard.recheck().is_err(),
        "a replacement directory on the same filesystem retained approval"
    );
}

const TUN_RULE_FIXTURE: &str = concat!(
    "0: from all lookup local\n",
    "18990: from all fwmark 0x4d52 lookup main\n",
    "19000: from all to 198.18.0.0/30 lookup 18088\n",
    "19001: not from all dport 53 lookup main suppress_prefixlength 0\n",
    "19001: from all iif meridian0 [detached] goto 19010\n",
    "19002: not from all iif lo lookup 18088\n",
    "19002: from 0.0.0.0 iif lo lookup 18088\n",
    "19002: from 198.18.0.0/30 iif lo lookup 18088\n",
    "19010: from all nop\n",
    "32766: from all lookup main\n",
);
fn audit_tun_ownership() -> TunOwnership {
    TunOwnership {
        boot: "fixture".into(),
        namespace: 0,
        interface: "meridian0".into(),
        auto_route: true,
        binary: "/fixture/meridian-tun".into(),
        config: "/fixture/config.json".into(),
        pid: None,
        start_time: None,
        rules: None,
        routes: None,
    }
}
#[test]
fn audit_tun_preflight_reserves_the_entire_core_rule_range_and_table() {
    let clean = parse_tun_rules("0: from all lookup local\n32766: from all lookup main\n").unwrap();
    assert!(tun_network_available(&clean, &[]).is_ok());
    for priority in std::iter::once(BYPASS_RULE).chain(TUN_RULE..=TUN_RULE + 10) {
        let mut rules = clean.clone();
        rules.push(TunRule {
            priority,
            spec: vec!["from".into(), "all".into(), "lookup".into(), "main".into()],
        });
        assert!(
            tun_network_available(&rules, &[]).is_err(),
            "did not reserve priority {priority}"
        );
    }
    // Even an identical bypass belongs to its existing owner until journaled.
    assert!(tun_network_available(
        &parse_tun_rules("18990: from all fwmark 0x4d52 lookup main\n").unwrap(),
        &[]
    )
    .is_err());
    assert!(tun_network_available(
        &parse_tun_rules("15000: from all lookup 18088\n").unwrap(),
        &[]
    )
    .is_err());
    assert!(tun_network_available(&clean, &["default dev foreign0".into()]).is_err());
}
#[test]
fn audit_tun_crash_cleanup_recognizes_actual_rules_and_detached_interfaces() {
    let ownership = audit_tun_ownership();
    let rules = parse_tun_rules(TUN_RULE_FIXTURE).unwrap();
    let routes = vec!["default via 198.18.0.2 dev meridian0".into()];
    let (remove_rules, remove_routes, foreign) = tun_cleanup_plan(&ownership, &rules, &routes);
    assert!(!foreign);
    assert_eq!(remove_rules.len(), 8);
    assert_eq!(remove_routes, routes);
    assert!(remove_rules
        .iter()
        .all(|r| !r.spec.iter().any(|s| s == "[detached]")));
    assert_eq!(
        remove_rules.iter().filter(|r| r.priority == 19001).count(),
        2
    );
    assert_eq!(
        remove_rules.iter().filter(|r| r.priority == 19002).count(),
        3
    );
    assert!(remove_rules
        .iter()
        .all(|r| r.priority != 0 && r.priority != 32766));
}
#[test]
fn audit_tun_cleanup_preserves_foreign_rules_routes_and_duplicate_entries() {
    let mut ownership = audit_tun_ownership();
    let mut rules = parse_tun_rules(TUN_RULE_FIXTURE).unwrap();
    ownership.rules = Some(
        rules
            .iter()
            .filter(|r| (TUN_RULE..=TUN_RULE + 10).contains(&r.priority))
            .cloned()
            .collect(),
    );
    ownership.routes = Some(vec!["default dev meridian0".into()]);
    rules.push(TunRule {
        priority: 19005,
        spec: vec!["from".into(), "all".into(), "lookup".into(), "999".into()],
    });
    let duplicate = rules.iter().find(|r| r.priority == 19010).unwrap().clone();
    rules.push(duplicate);
    let routes = vec![
        "default dev meridian0".into(),
        "203.0.113.0/24 dev foreign0".into(),
        "192.0.2.0/24 dev meridian0".into(),
    ];
    let (remove_rules, remove_routes, foreign) = tun_cleanup_plan(&ownership, &rules, &routes);
    assert!(foreign);
    assert_eq!(remove_rules.len(), 8);
    assert_eq!(remove_routes, vec!["default dev meridian0"]);
    assert!(!remove_rules.iter().any(|r| r.priority == 19005));
    assert_eq!(
        remove_rules.iter().filter(|r| r.priority == 19010).count(),
        1
    );
}
#[tokio::test]
async fn audit_tun_boot_drops_old_namespace_journal_without_running_ip() {
    let temp = AuditTemp::new();
    let manager = MihomoManager::new(temp.0.join("home"), "br0".into());
    manager
        .save_tun_ownership(Some(audit_tun_ownership()))
        .await
        .unwrap();
    manager.component_boot().await.unwrap();
    assert!(manager.components.tun_ownership.lock().unwrap().is_none());
    assert!(storage::load_json::<Option<TunOwnership>>(
        &manager.database_path,
        "component_tun_ownership",
        None
    )
    .unwrap()
    .flatten()
    .is_none());
}
#[test]
fn audit_tun_deleted_executable_requires_recorded_pid_start_and_exact_config() {
    let mut ownership = audit_tun_ownership();
    ownership.pid = Some(123);
    ownership.start_time = Some("456".into());
    let command = b"/fixture/meridian-tun\0-f\0/fixture/config.json\0";
    let deleted = Path::new("/fixture/meridian-tun (deleted)");
    assert!(tun_process_matches(
        &ownership, 123, "456", deleted, command
    ));
    assert!(!tun_process_matches(
        &ownership, 124, "456", deleted, command
    ));
    assert!(!tun_process_matches(
        &ownership, 123, "457", deleted, command
    ));
    assert!(!tun_process_matches(
        &ownership,
        123,
        "456",
        deleted,
        b"core\0-f\0/foreign/config.json\0"
    ));
    assert!(!tun_process_matches(
        &ownership,
        123,
        "456",
        Path::new("/foreign/meridian-tun (deleted)"),
        command
    ));
    ownership.start_time = None;
    assert!(!tun_process_matches(
        &ownership, 123, "456", deleted, command
    ));
    ownership.pid = None;
    assert!(
        tun_process_matches(
            &ownership,
            123,
            "456",
            Path::new(&ownership.binary),
            command
        ),
        "spawn-to-PID-persistence recovery must still match intact executable and config"
    );
    assert!(!tun_process_matches(
        &ownership, 123, "456", deleted, command
    ));
}
#[tokio::test]
async fn audit_tun_process_scan_recovers_a_real_deleted_executable_with_saved_identity() {
    let temp = AuditTemp::new();
    let binary = temp.0.join("core");
    fs::copy("/bin/sh", &binary).unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
    let mut process = Command::new(&binary)
        .args(["-c", "read placeholder", "-f", "/fixture/config.json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let pid = process.id().unwrap();
    let start = process_start_time(pid).unwrap();
    let mut ownership = audit_tun_ownership();
    ownership.binary = binary.to_string_lossy().into_owned();
    ownership.pid = Some(pid);
    ownership.start_time = Some(start.clone());
    fs::remove_file(&binary).unwrap();
    assert!(fs::read_link(format!("/proc/{pid}/exe"))
        .unwrap()
        .to_string_lossy()
        .ends_with(" (deleted)"));
    assert!(tun_owned_processes(&ownership)
        .unwrap()
        .contains(&(pid, start)));
    ownership.start_time = Some("wrong-process-start".into());
    assert!(!tun_owned_processes(&ownership)
        .unwrap()
        .iter()
        .any(|(found, _)| *found == pid));
    terminate_core(&mut process, CORE_STOP_GRACE, CORE_STOP_KILL_WAIT)
        .await
        .unwrap();
}
#[tokio::test]
async fn audit_component_helpers_can_stop_and_disable_autostart_after_storage_disappears() {
    let temp = AuditTemp::new();
    let manager = MihomoManager::new(temp.0.join("home"), "br0".into());
    let mut config = ComponentSettings::default();
    config.managed = true;
    config.base.enabled = true;
    config.base.auto_start = true;
    config.quic.enabled = true;
    config.tun.enabled = true;
    // Deliberately absent install records reproduce unplugged/unreadable storage.
    manager.save_components(&config).await.unwrap();
    let previous = manager.settings_view();
    manager
        .configure_component("tun", Some(false), None)
        .await
        .unwrap();
    manager
        .configure_component("quic", Some(false), None)
        .await
        .unwrap();
    manager
        .configure_component("base", None, Some(false))
        .await
        .unwrap();
    let saved = manager.components.settings.read().unwrap().clone();
    assert!(!saved.tun.enabled && !saved.quic.enabled && !saved.base.auto_start);
    assert_eq!(manager.settings_view(), previous);
    assert!(!manager.status().await.running);
}

#[tokio::test]
#[ignore = "requires root in a disposable network namespace; sets only its private policy rules"]
async fn audit_tun_manager_namespace_cleanup_uses_exact_rules_and_recovers_saved_ownership() {
    assert_eq!(std::env::var("MERIDIAN_TEST_TUN_NETNS").as_deref(), Ok("1"));
    assert_eq!(unsafe { libc::geteuid() }, 0);
    assert_ne!(
        fs::metadata("/proc/self/ns/net").unwrap().ino(),
        fs::metadata("/proc/1/ns/net").unwrap().ino()
    );
    assert_eq!(
        tun_ip(&["-o".into(), "link".into(), "show".into()], false)
            .await
            .unwrap()
            .lines()
            .count(),
        1,
        "namespace must initially contain only loopback"
    );
    for captured in [false, true] {
        let temp = AuditTemp::new();
        let manager = MihomoManager::new(temp.0.join("home"), "br0".into());
        let (rules, routes) = tun_network_state().await.unwrap();
        tun_network_available(&rules, &routes).unwrap();
        tun_ip(
            &[
                "link".into(),
                "add".into(),
                "meridian0".into(),
                "type".into(),
                "dummy".into(),
            ],
            false,
        )
        .await
        .unwrap();
        tun_ip(
            &["link".into(), "set".into(), "meridian0".into(), "up".into()],
            false,
        )
        .await
        .unwrap();
        let mut ownership = audit_tun_ownership();
        (ownership.boot, ownership.namespace) = tun_namespace().unwrap();
        manager.save_tun_ownership(Some(ownership)).await.unwrap();
        for rule in parse_tun_rules(TUN_RULE_FIXTURE)
            .unwrap()
            .into_iter()
            .filter(|r| {
                r.priority == BYPASS_RULE || (TUN_RULE..=TUN_RULE + 10).contains(&r.priority)
            })
        {
            let mut args = vec![
                "-4".into(),
                "rule".into(),
                "add".into(),
                "priority".into(),
                rule.priority.to_string(),
            ];
            args.extend(rule.spec);
            tun_ip(&args, false).await.unwrap();
        }
        tun_ip(
            &[
                "-4".into(),
                "route".into(),
                "add".into(),
                "table".into(),
                TUN_TABLE.to_string(),
                "203.0.113.0/24".into(),
                "dev".into(),
                "meridian0".into(),
            ],
            false,
        )
        .await
        .unwrap();
        if captured {
            manager.capture_tun_network().await.unwrap();
        }
        // A killed TUN loses its device/routes, while detached policy rules remain.
        tun_ip(&["link".into(), "del".into(), "meridian0".into()], false)
            .await
            .unwrap();
        tun_ip(
            &[
                "-4".into(),
                "rule".into(),
                "add".into(),
                "priority".into(),
                "19005".into(),
                "lookup".into(),
                "999".into(),
            ],
            false,
        )
        .await
        .unwrap();
        // Recreate the manager to exercise persisted crash recovery, not RAM state.
        drop(manager);
        let manager = MihomoManager::new(temp.0.join("home"), "br0".into());
        assert!(
            manager.recover_tun_state().await.is_err(),
            "foreign rule must block completion"
        );
        let (rules, routes) = tun_network_state().await.unwrap();
        assert!(routes.is_empty());
        let reserved: Vec<_> = rules
            .iter()
            .filter(|r| {
                r.priority == BYPASS_RULE || (TUN_RULE..=TUN_RULE + 10).contains(&r.priority)
            })
            .collect();
        assert_eq!(reserved.len(), 1);
        assert_eq!(reserved[0].priority, 19005);
        assert_eq!(reserved[0].spec, vec!["from", "all", "lookup", "999"]);
        assert!(manager.components.tun_ownership.lock().unwrap().is_some());
        tun_ip(
            &[
                "-4".into(),
                "rule".into(),
                "del".into(),
                "priority".into(),
                "19005".into(),
                "from".into(),
                "all".into(),
                "lookup".into(),
                "999".into(),
            ],
            false,
        )
        .await
        .unwrap();
        manager.recover_tun_state().await.unwrap();
        assert!(manager.components.tun_ownership.lock().unwrap().is_none());
        let (rules, routes) = tun_network_state().await.unwrap();
        tun_network_available(&rules, &routes).unwrap();
    }
}

#[tokio::test]
#[ignore = "requires published amd64 components and root inside a disposable network namespace"]
async fn audit_component_manager_real_three_component_lifecycle_in_namespace() {
    assert_eq!(std::env::var("MERIDIAN_TEST_TUN_NETNS").as_deref(), Ok("1"));
    assert_eq!(unsafe { libc::geteuid() }, 0);
    assert_ne!(
        fs::metadata("/proc/self/ns/net").unwrap().ino(),
        fs::metadata("/proc/1/ns/net").unwrap().ino()
    );
    assert_eq!(
        tun_ip(&["-o".into(), "link".into(), "show".into()], false)
            .await
            .unwrap()
            .lines()
            .count(),
        1
    );
    tun_ip(
        &["link".into(), "set".into(), "lo".into(), "up".into()],
        false,
    )
    .await
    .unwrap();
    tun_ip(
        &[
            "link".into(),
            "add".into(),
            "lan0".into(),
            "type".into(),
            "dummy".into(),
        ],
        false,
    )
    .await
    .unwrap();
    tun_ip(
        &["link".into(), "set".into(), "lan0".into(), "up".into()],
        false,
    )
    .await
    .unwrap();
    tun_ip(
        &[
            "route".into(),
            "add".into(),
            "default".into(),
            "dev".into(),
            "lan0".into(),
        ],
        false,
    )
    .await
    .unwrap();
    let storage = std::env::var_os("MERIDIAN_TEST_COMPONENT_STORAGE")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache")))
        .expect("set MERIDIAN_TEST_COMPONENT_STORAGE to persistent local test storage");
    assert!(storage.is_absolute());
    fs::create_dir_all(&storage).unwrap();
    let root = AuditTemp(storage.join(format!("mc-{}", &random_hex().unwrap()[..12])));
    fs::create_dir(&root.0).unwrap();
    let home = root.0.join("home");
    let manager = MihomoManager::new(&home, "lan0".into());
    let guard = DirectoryGuard::open(root.0.to_str().unwrap(), true).unwrap();
    let mut components = ComponentSettings::default();
    for id in IDS {
        let item = artifact(id).unwrap();
        let group = owned_dir(&component_root(&guard).unwrap(), id).unwrap();
        let version = format!("{}-{}", COMPONENT_VERSION, &item.sha256[..16]);
        let target = owned_dir(&group, &version).unwrap().join(&item.file);
        let release = COMPONENT_VERSION;
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!(
                ".local/releases/meridian-{release}-components/components/{release}"
            ))
            .join(&item.file);
        assert_eq!(file_digest(&source).unwrap(), item.sha256);
        fs::copy(source, &target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
        components.get_mut(id).installed = Some(Installed {
            directory: guard.path.to_string_lossy().into_owned(),
            binary_path: guard
                .path
                .join("meridian-components")
                .join(id)
                .join(version)
                .join(&item.file)
                .to_string_lossy()
                .into_owned(),
            size_bytes: item.size_bytes,
            sha256: item.sha256,
            version: COMPONENT_VERSION.into(),
            core_version: item.core_version,
            mount: guard.mount.clone(),
        });
    }
    manager.save_components(&components).await.unwrap();
    let mut settings = manager.settings();
    settings.route_cn_direct = false;
    let dns = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let nameserver = format!("udp://{}", dns.local_addr().unwrap());
    let dns_server = tokio::spawn(async move {
        let mut query = [0u8; 4096];
        loop {
            let (length, source) = dns.recv_from(&mut query).await.unwrap();
            if length < 17 || query[4..6] != [0, 1] {
                continue;
            }
            let mut end = 12;
            while end < length && query[end] != 0 {
                end += usize::from(query[end]) + 1;
            }
            if end + 5 > length || query[end + 1..end + 5] != [0, 1, 0, 1] {
                continue;
            }
            let mut answer = Vec::from(&query[..2]);
            answer.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
            answer.extend_from_slice(&query[12..end + 5]);
            answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 7]);
            dns.send_to(&answer, source).await.unwrap();
        }
    });
    settings.dns.nameserver = vec![nameserver.clone()];
    settings.dns.default_nameserver = vec!["127.0.0.1".into()];
    settings.dns.proxy_server_nameserver = vec!["127.0.0.1".into()];
    settings.dns.fallback.clear();
    settings.dns.respect_rules = true;
    storage::save_json_async(&manager.database_path, "mihomo_settings", &settings)
        .await
        .unwrap();
    *manager.settings.write().unwrap() = settings;
    for id in ["base", "quic"] {
        manager
            .configure_component(id, Some(true), None)
            .await
            .unwrap();
    }
    let saved = manager.components.settings.read().unwrap().clone();
    let helper: Value = serde_json::from_slice(
        &fs::read(component_data_dir(saved.quic.installed.as_ref().unwrap()).join("config.json"))
            .unwrap(),
    )
    .unwrap();
    let base: Value =
        serde_json::from_slice(&manager.render_for_settings(&manager.settings()).unwrap()).unwrap();
    assert_eq!(helper["rules"], json!(["MATCH,REJECT"]));
    assert_eq!(
        base["dns"]["respect-rules"], true,
        "the user's base DNS routing policy changed"
    );
    assert_eq!(helper["dns"]["nameserver"], json!([nameserver]));
    assert!(
        helper["dns"].get("listen").is_none(),
        "helper opened a competing DNS listener"
    );
    let client = reqwest::Client::builder()
        .no_proxy()
        .unix_socket(home.join("quic-controller.sock"))
        .timeout(Duration::from_secs(4))
        .build()
        .unwrap();
    let response = client
        .get("http://localhost/dns/query?name=component-dns.example.org&type=A")
        .bearer_auth(&saved.bridge_secret)
        .send()
        .await
        .unwrap();
    assert!(
        response.status().is_success(),
        "helper DNS followed its rejecting traffic rule"
    );
    let response: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(response["Status"], 0);
    assert_eq!(
        response["Answer"][0]["data"].as_str().unwrap().trim(),
        "203.0.113.7"
    );
    assert_eq!(helper["dns"]["respect-rules"], false);
    println!(
        "PASS real helper DNS with rejecting traffic rules; base DNS routing policy preserved"
    );
    manager
        .configure_component("tun", Some(true), None)
        .await
        .unwrap();
    let all = manager.component_snapshot().await;
    assert!(all["components"]
        .as_array()
        .unwrap()
        .iter()
        .all(|c| c["running"] == true));
    let base_pid = manager.status().await.pid;
    for id in IDS {
        manager
            .configure_component(id, None, Some(true))
            .await
            .unwrap();
    }
    assert_eq!(
        manager.status().await.pid,
        base_pid,
        "autostart edits restarted base"
    );
    println!("PASS real base/quic/tun startup and independent autostart settings");
    manager
        .configure_component("tun", Some(false), None)
        .await
        .unwrap();
    let (rules, routes) = tun_network_state().await.unwrap();
    tun_network_available(&rules, &routes).unwrap();
    assert_eq!(manager.status().await.pid, base_pid);
    manager
        .configure_component("tun", Some(true), None)
        .await
        .unwrap();
    for id in ["quic", "tun"] {
        let pid = manager
            .components
            .children
            .lock()
            .await
            .get(id)
            .unwrap()
            .id()
            .unwrap();
        assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if manager
                .components
                .children
                .lock()
                .await
                .get_mut(id)
                .unwrap()
                .try_wait()
                .unwrap()
                .is_some()
            {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        if id == "tun" {
            manager.component_snapshot().await;
            let (rules, routes) = tun_network_state().await.unwrap();
            tun_network_available(&rules, &routes).unwrap();
        }
        manager.supervise_components().await;
        let mut children = manager.components.children.lock().await;
        let child = children.get_mut(id).unwrap();
        assert!(child.try_wait().unwrap().is_none());
        assert_ne!(child.id(), Some(pid));
    }
    println!("PASS independent stop and real QUIC/TUN SIGKILL recovery, including status-triggered route cleanup");
    let pid = manager.status().await.pid.unwrap();
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while manager.is_running().await {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    manager.component_snapshot().await;
    assert!(manager.components.children.lock().await.is_empty());
    let (rules, routes) = tun_network_state().await.unwrap();
    tun_network_available(&rules, &routes).unwrap();
    manager.start_process().await.unwrap();
    assert_ne!(manager.status().await.pid, Some(pid));
    manager.stop_process().await.unwrap();
    drop(manager);
    let manager = MihomoManager::new(&home, "lan0".into());
    manager.component_boot().await.unwrap();
    manager.start_process().await.unwrap();
    assert!(manager.component_snapshot().await["components"]
        .as_array()
        .unwrap()
        .iter()
        .all(|c| c["running"] == true));
    for id in ["tun", "quic", "base"] {
        manager
            .configure_component(id, Some(false), None)
            .await
            .unwrap();
    }
    assert!(!manager.status().await.running);
    assert!(manager.components.children.lock().await.is_empty());
    let (rules, routes) = tun_network_state().await.unwrap();
    tun_network_available(&rules, &routes).unwrap();
    println!("PASS real base SIGKILL recovery, persisted three-component autostart and full shutdown cleanup");
    dns_server.abort();
}
