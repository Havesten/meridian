use super::*;
use std::cell::{Cell, RefCell};
use std::os::unix::fs::PermissionsExt;

struct Fixture {
    root: PathBuf,
    dir: PathBuf,
    transaction: Transaction,
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("meridian-recovery-{}", token().unwrap()));
        fs::create_dir(&root).unwrap();
        let dir = root.join(DIRECTORY);
        fs::create_dir(&dir).unwrap();
        let target = root.join("app");
        fs::write(&target, b"old fixture program").unwrap();
        fs::write(dir.join("candidate.bin"), b"new fixture program").unwrap();
        let transaction = Transaction {
            id: "a".repeat(32),
            action: "install".into(),
            phase: "scheduled".into(),
            created: now(),
            target: target.clone(),
            service: root.join("service"),
            database: Some(root.join("app.sqlite3")),
            old_sha256: sha_file(&target).unwrap(),
            new_sha256: sha_file(&dir.join("candidate.bin")).unwrap(),
            boot_id: "previous-boot".into(),
            global_lock: root.join("maintenance.lock"),
            ..Transaction::default()
        };
        Self {
            root,
            dir,
            transaction,
        }
    }

    fn database(&self) -> &Path {
        self.transaction.database.as_deref().unwrap()
    }

    fn snapshot(&mut self, old_database: Option<i64>) {
        fs::write(self.dir.join("recovery.bin"), b"old fixture program").unwrap();
        if let Some(value) = old_database {
            set_database(self.database(), value);
            database_copy(self.database(), &self.dir.join("recovery.sqlite3")).unwrap();
            self.transaction.database_existed = true;
            self.transaction.database_sha256 =
                Some(sha_file(&self.dir.join("recovery.sqlite3")).unwrap());
        }
        self.transaction.backup_complete = true;
        self.transaction.activation_started = true;
        self.transaction.phase = "starting".into();
    }

    fn record(&self) {
        if !self.transaction.global_lock.exists() {
            fs::create_dir(&self.transaction.global_lock).unwrap();
        }
        fs::write(
            self.transaction.global_lock.join("owner"),
            &self.transaction.id,
        )
        .unwrap();
        fs::write(self.dir.join("transaction.lock"), &self.transaction.id).unwrap();
        write_json(&self.dir.join("transaction.json"), &self.transaction).unwrap();
    }

    fn recover(&self) -> Result<()> {
        recover_target_after_reboot(
            self.transaction.target.clone(),
            &[
                "worker".into(),
                "--meridian-update-recover".into(),
                self.transaction.target.to_string_lossy().into_owned(),
            ],
            false,
        )
    }

    fn assert_recovered(&self) {
        let saved: Transaction = read_json(&self.dir.join("transaction.json")).unwrap();
        assert_eq!(saved.phase, "recovered");
        assert_eq!(
            sha_file(&self.transaction.target).unwrap(),
            self.transaction.old_sha256
        );
        assert!(!self.dir.join("transaction.lock").exists());
        assert!(!self.transaction.global_lock.exists());
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn download_paths(fixture: &Fixture) -> Paths {
    Paths {
        target: fixture.transaction.target.clone(),
        service: fixture.transaction.service.clone(),
        core: None,
        dir: fixture.dir.clone(),
        database: None,
        global_lock: fixture.transaction.global_lock.clone(),
    }
}
async fn download_work(
    fixture: &Fixture,
    owner: &str,
) -> (Arc<DownloadWork>, Arc<tokio::sync::Mutex<()>>) {
    let gate = Arc::new(tokio::sync::Mutex::new(()));
    let lease = Arc::new(DownloadLease {
        _guard: Arc::clone(&gate).lock_owned().await,
        advertised: false,
    });
    (
        prepare_download_at(download_paths(fixture), owner, lease).unwrap(),
        gate,
    )
}
fn elf_version(version: &str) -> Vec<u8> {
    let mut bytes = super::tests::elf();
    bytes[65520..65700].fill(0);
    let marker = format!("Meridian release {version}; update-format=1");
    bytes[65520..65520 + marker.len()].copy_from_slice(marker.as_bytes());
    bytes
}
async fn download_response(
    body: Vec<u8>,
    declared: Option<u64>,
) -> (reqwest::Response, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/program", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 4096];
        let _ = stream.read(&mut request).await;
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            declared.unwrap_or(body.len() as u64)
        );
        let _ = stream.write_all(header.as_bytes()).await;
        let _ = stream.write_all(&body).await;
    });
    let response = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap()
        .get(url)
        .send()
        .await
        .unwrap();
    (response, task)
}
fn old_candidate(fixture: &Fixture, owner: &str) -> Upload {
    let bytes = elf_version("1.0");
    fs::write(fixture.dir.join("candidate.bin"), &bytes).unwrap();
    let upload = Upload {
        id: "b".repeat(32),
        owner: sha_bytes(owner.as_bytes()),
        name: "meridian".into(),
        size: bytes.len() as u64,
        sha256: sha_bytes(&bytes),
        created: now(),
        validated: true,
        source_version: Some("1.0".into()),
        source_file: None,
    };
    write_json(&fixture.dir.join("upload.json"), &upload).unwrap();
    upload
}

#[test]
fn format_one_markers_accept_future_versions_and_legacy_rollback() {
    let fixture = Fixture::new();
    let file = fixture.dir.join("marker.bin");
    for version in ["1.0", "1.1", "1.2", "1.2.0", "2.30.4"] {
        let bytes = elf_version(version);
        fs::write(&file, &bytes).unwrap();
        assert_eq!(
            validate_binary(&file, bytes.len() as u64, &sha_bytes(&bytes)).unwrap(),
            version
        );
    }
    for marker in [
        "Meridian release 1.2; update-format=2",
        "Meridian release 1.2; update-format=10",
        "Meridian release 1.2; update-format=1x",
        "Meridian release ../2.0; update-format=1",
    ] {
        let mut bytes = elf_version("1.2");
        bytes[65520..65700].fill(0);
        bytes[65520..65520 + marker.len()].copy_from_slice(marker.as_bytes());
        fs::write(&file, &bytes).unwrap();
        assert!(validate_binary(&file, bytes.len() as u64, &sha_bytes(&bytes)).is_err());
    }
    let marker = b"Meridian release 2.3; update-format=1";
    let mut bytes = elf_version("2.3");
    bytes[65500..65700].fill(0);
    bytes[65536 - marker.len()..65536].copy_from_slice(marker);
    bytes[65536] = b'0';
    fs::write(&file, &bytes).unwrap();
    assert!(validate_binary(&file, bytes.len() as u64, &sha_bytes(&bytes)).is_err());
    bytes[65500..65700].fill(0);
    let end = bytes.len();
    bytes[end - marker.len()..].copy_from_slice(marker);
    fs::write(&file, &bytes).unwrap();
    assert_eq!(
        validate_binary(&file, bytes.len() as u64, &sha_bytes(&bytes)).unwrap(),
        "2.3"
    );
}
#[test]
fn legacy_upload_metadata_has_unknown_version_until_actual_validation() {
    let fixture = Fixture::new();
    let old = old_candidate(&fixture, "owner");
    let mut value = serde_json::to_value(&old).unwrap();
    value.as_object_mut().unwrap().remove("source_version");
    value.as_object_mut().unwrap().remove("source_file");
    let legacy: Upload = serde_json::from_value(value).unwrap();
    assert!(legacy.view()["version"].is_null());
    write_json(&fixture.dir.join("upload.json"), &legacy).unwrap();
    let result = request_at(
        &download_paths(&fixture),
        "owner",
        "validate",
        &serde_json::to_vec(&json!({"id":old.id})).unwrap(),
    )
    .unwrap();
    assert_eq!(result["candidate"]["version"], "1.0");
}
#[tokio::test]
async fn official_stream_becomes_session_owned_verified_candidate_without_installing() {
    let fixture = Fixture::new();
    let previous = old_candidate(&fixture, "owner");
    let bytes = elf_version("2.3");
    let expected = sha_bytes(&bytes);
    let (work, gate) = download_work(&fixture, "owner").await;
    let part = work.part.clone();
    assert_eq!(
        read_json::<Upload>(&fixture.dir.join("upload.json"))
            .unwrap()
            .id,
        previous.id
    );
    let (response, server) = download_response(bytes.clone(), None).await;
    let mut candidate = receive_candidate(
        work,
        response,
        DownloadSpec {
            name: "meridian-linux-amd64".into(),
            size: bytes.len() as u64,
            version: "2.3.0".into(),
            sha256: expected.clone(),
        },
    )
    .await
    .unwrap();
    server.await.unwrap();
    assert!(candidate.validated);
    assert_eq!(candidate.source_version.as_deref(), Some("2.3.0"));
    assert_eq!(candidate.sha256, expected);
    assert_eq!(
        fs::read(upload_path(&download_paths(&fixture), &candidate).unwrap()).unwrap(),
        bytes
    );
    assert!(upload(&download_paths(&fixture), "foreign-owner", &candidate.id).is_err());
    assert!(upload(&download_paths(&fixture), "owner", &candidate.id).is_ok());
    assert!(!part.exists());
    assert!(!fixture.dir.join("transaction.lock").exists());
    assert!(!fixture.transaction.global_lock.exists());
    assert_eq!(
        fs::read(&fixture.transaction.target).unwrap(),
        b"old fixture program"
    );
    assert!(gate.try_lock_owned().is_ok());
    let downloaded = upload_path(&download_paths(&fixture), &candidate).unwrap();
    prepare_install_candidate(&download_paths(&fixture), &mut candidate).unwrap();
    assert!(candidate.source_file.is_none());
    assert!(!downloaded.exists());
    assert_eq!(
        sha_file(&fixture.dir.join("candidate.bin")).unwrap(),
        expected
    );
    assert!(read_json::<Upload>(&fixture.dir.join("upload.json"))
        .unwrap()
        .source_file
        .is_none());
    assert!(!fixture.dir.join("transaction.lock").exists());
}
#[tokio::test]
async fn failed_official_download_preserves_verified_candidate_and_cleans_parts() {
    for failure in [
        "hash",
        "version",
        "size",
        "architecture",
        "dynamic",
        "truncated",
    ] {
        let fixture = Fixture::new();
        let old = old_candidate(&fixture, "owner");
        let old_bytes = fs::read(fixture.dir.join("candidate.bin")).unwrap();
        let mut bytes = elf_version("2.3");
        if failure == "architecture" {
            bytes[18] = 0;
        }
        if failure == "dynamic" {
            bytes[64] = 3;
        }
        let size = bytes.len() as u64;
        let sha256 = if failure == "hash" {
            "0".repeat(64)
        } else {
            sha_bytes(&bytes)
        };
        let declared = if failure == "size" {
            Some(size + 1)
        } else if failure == "truncated" {
            bytes.truncate(bytes.len() / 2);
            Some(size)
        } else {
            None
        };
        let (work, gate) = download_work(&fixture, "owner").await;
        let part = work.part.clone();
        let (response, server) = download_response(bytes, declared).await;
        assert!(
            receive_candidate(
                work,
                response,
                DownloadSpec {
                    name: "meridian-linux-amd64".into(),
                    size,
                    version: if failure == "version" {
                        "9.9".into()
                    } else {
                        "2.3".into()
                    },
                    sha256
                }
            )
            .await
            .is_err(),
            "{failure}"
        );
        server.await.unwrap();
        assert!(!part.exists(), "{failure}");
        assert_eq!(
            read_json::<Upload>(&fixture.dir.join("upload.json"))
                .unwrap()
                .id,
            old.id
        );
        assert_eq!(
            fs::read(fixture.dir.join("candidate.bin")).unwrap(),
            old_bytes
        );
        assert!(gate.try_lock_owned().is_ok());
    }
}
#[tokio::test]
async fn download_reservation_rejects_other_sessions_and_existing_transactions() {
    let fixture = Fixture::new();
    old_candidate(&fixture, "owner");
    let gate = Arc::new(tokio::sync::Mutex::new(()));
    let lease = Arc::new(DownloadLease {
        _guard: Arc::clone(&gate).lock_owned().await,
        advertised: false,
    });
    assert!(prepare_download_at(download_paths(&fixture), "foreign", lease).is_err());
    fs::write(fixture.dir.join("transaction.lock"), b"fixture").unwrap();
    let lease = Arc::new(DownloadLease {
        _guard: Arc::clone(&gate).lock_owned().await,
        advertised: false,
    });
    assert!(prepare_download_at(download_paths(&fixture), "owner", lease).is_err());
    for body in [
        r#"{"proxy":true,"url":"https://untrusted.invalid"}"#,
        r#"{"proxy":"true"}"#,
        "null",
        "[]",
    ] {
        assert!(download_proxy(body.as_bytes()).is_err());
    }
    assert!(download_proxy(b"{}").unwrap());
    assert!(!download_proxy(br#"{"proxy":false}"#).unwrap());
}
#[tokio::test]
async fn cancelling_stream_keeps_download_lease_until_blocking_writer_exits() {
    let fixture = Fixture::new();
    let bytes = elf_version("2.3");
    let size = bytes.len() as u64;
    let sha256 = sha_bytes(&bytes);
    let (work, gate) = download_work(&fixture, "owner").await;
    let part = work.part.clone();
    let blocker = Arc::clone(&work);
    let (release_send, release_receive) = std::sync::mpsc::channel();
    let (started_send, started_receive) = tokio::sync::oneshot::channel();
    let holding = tokio::task::spawn_blocking(move || {
        let _file = blocker.file.lock().unwrap();
        started_send.send(()).unwrap();
        release_receive.recv().unwrap();
    });
    started_receive.await.unwrap();
    let (response, server) = download_response(bytes, None).await;
    let task = tokio::spawn(receive_candidate(
        work,
        response,
        DownloadSpec {
            name: "meridian-linux-amd64".into(),
            size,
            version: "2.3".into(),
            sha256,
        },
    ));
    tokio::time::sleep(Duration::from_millis(20)).await;
    task.abort();
    let _ = task.await;
    assert!(Arc::clone(&gate).try_lock_owned().is_err());
    assert!(part.exists());
    release_send.send(()).unwrap();
    holding.await.unwrap();
    server.await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(guard) = Arc::clone(&gate).try_lock_owned() {
                drop(guard);
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(!part.exists());
    assert!(!fixture.dir.join("upload.json").exists());
}

fn set_database(path: &Path, value: i64) {
    let database = rusqlite::Connection::open(path).unwrap();
    database
        .execute_batch("CREATE TABLE IF NOT EXISTS fixture(value INTEGER); DELETE FROM fixture;")
        .unwrap();
    database
        .execute("INSERT INTO fixture VALUES(?1)", [value])
        .unwrap();
}

fn database_value(path: &Path) -> i64 {
    rusqlite::Connection::open(path)
        .unwrap()
        .query_row("SELECT value FROM fixture", [], |row| row.get(0))
        .unwrap()
}

#[test]
fn reboot_helper_restores_program_and_database_without_execing_target() {
    let mut fixture = Fixture::new();
    fixture.snapshot(Some(7));
    fs::write(&fixture.transaction.target, b"new fixture program").unwrap();
    set_database(fixture.database(), 9);
    fixture.record();
    fixture.recover().unwrap();
    fixture.assert_recovered();
    assert_eq!(database_value(fixture.database()), 7);
}

#[test]
fn same_sha_candidate_still_restores_its_database_changes_after_reboot() {
    let mut fixture = Fixture::new();
    fixture.snapshot(Some(7));
    fixture.transaction.new_sha256 = fixture.transaction.old_sha256.clone();
    set_database(fixture.database(), 9);
    fixture.record();
    fixture.recover().unwrap();
    fixture.assert_recovered();
    assert_eq!(database_value(fixture.database()), 7);
}

#[test]
fn reboot_between_program_restore_and_database_restore_replays_both() {
    let mut fixture = Fixture::new();
    fixture.snapshot(Some(7));
    fixture.transaction.phase = "recovering".into();
    set_database(fixture.database(), 9);
    fixture.record();
    fixture.recover().unwrap();
    fixture.assert_recovered();
    assert_eq!(database_value(fixture.database()), 7);
}

#[test]
fn recovery_removes_database_and_sidecars_when_no_database_existed() {
    let mut fixture = Fixture::new();
    fixture.snapshot(None);
    fs::write(&fixture.transaction.target, b"new fixture program").unwrap();
    set_database(fixture.database(), 9);
    for suffix in ["-wal", "-shm", "-journal"] {
        fs::write(
            format!("{}{suffix}", fixture.database().display()),
            b"candidate sidecar",
        )
        .unwrap();
    }
    fixture.record();
    fixture.recover().unwrap();
    fixture.assert_recovered();
    assert!(!fixture.database().exists());
    for suffix in ["-wal", "-shm", "-journal"] {
        assert!(!Path::new(&format!("{}{suffix}", fixture.database().display())).exists());
    }
}

#[test]
fn corrupt_or_incomplete_backup_preserves_live_files_and_pending_lock() {
    for corrupt_database in [false, true] {
        let mut fixture = Fixture::new();
        fixture.snapshot(Some(7));
        fs::write(&fixture.transaction.target, b"new fixture program").unwrap();
        set_database(fixture.database(), 9);
        if corrupt_database {
            fs::write(fixture.dir.join("recovery.sqlite3"), b"corrupt").unwrap();
        } else {
            fixture.transaction.backup_complete = false;
        }
        fixture.record();
        assert!(fixture.recover().is_err());
        assert_eq!(
            sha_file(&fixture.transaction.target).unwrap(),
            fixture.transaction.new_sha256
        );
        assert_eq!(database_value(fixture.database()), 9);
        assert!(fixture.dir.join("transaction.lock").is_file());
        assert_eq!(
            fs::read_to_string(fixture.transaction.global_lock.join("owner")).unwrap(),
            fixture.transaction.id
        );
    }
}

#[test]
fn foreign_maintenance_lock_blocks_recovery_before_any_file_write() {
    let mut fixture = Fixture::new();
    fixture.snapshot(Some(7));
    fs::write(&fixture.transaction.target, b"new fixture program").unwrap();
    set_database(fixture.database(), 9);
    fixture.record();
    fs::write(
        fixture.transaction.global_lock.join("owner"),
        "foreign-owner",
    )
    .unwrap();
    assert!(fixture.recover().unwrap_err().contains("不属于"));
    assert_eq!(
        sha_file(&fixture.transaction.target).unwrap(),
        fixture.transaction.new_sha256
    );
    assert_eq!(database_value(fixture.database()), 9);
}

#[test]
fn completed_transaction_with_already_released_global_lock_finishes_idempotently() {
    let mut fixture = Fixture::new();
    fixture.transaction.phase = "committed".into();
    fs::write(&fixture.transaction.target, b"new fixture program").unwrap();
    fixture.record();
    release_global_lock(&fixture.transaction.global_lock, &fixture.transaction.id).unwrap();
    fixture.recover().unwrap();
    assert!(!fixture.dir.join("transaction.lock").exists());
    fixture.recover().unwrap();
}

#[test]
fn retired_lock_cleanup_is_idempotent_and_never_removes_foreign_locks() {
    let fixture = Fixture::new();
    fixture.record();
    let retired = fixture.transaction.global_lock.with_file_name(format!(
        ".meridian-maintenance-released-{}",
        fixture.transaction.id
    ));
    fs::rename(&fixture.transaction.global_lock, &retired).unwrap();
    release_global_lock(&fixture.transaction.global_lock, &fixture.transaction.id).unwrap();
    assert!(!retired.exists());
    release_global_lock(&fixture.transaction.global_lock, &fixture.transaction.id).unwrap();
    fs::create_dir(&fixture.transaction.global_lock).unwrap();
    fs::write(
        fixture.transaction.global_lock.join("owner"),
        "foreign-owner",
    )
    .unwrap();
    assert!(
        release_global_lock(&fixture.transaction.global_lock, &fixture.transaction.id).is_err()
    );
    assert!(fixture.transaction.global_lock.exists());
}

#[test]
fn preactivation_reboot_does_not_restore_an_unfinished_database_backup() {
    let fixture = Fixture::new();
    set_database(fixture.database(), 7);
    fs::write(fixture.dir.join("recovery.sqlite3"), b"partial old backup").unwrap();
    fixture.record();
    fixture.recover().unwrap();
    fixture.assert_recovered();
    assert_eq!(database_value(fixture.database()), 7);
}

#[test]
fn incomplete_activation_state_and_same_boot_failure_keep_the_scene_locked() {
    for same_boot in [false, true] {
        let mut fixture = Fixture::new();
        fixture.snapshot(Some(7));
        fs::write(&fixture.transaction.target, b"new fixture program").unwrap();
        set_database(fixture.database(), 9);
        if same_boot {
            fixture.transaction.boot_id = boot_id();
            fixture.transaction.phase = "failed".into();
        } else {
            fixture.transaction.activation_started = false;
        }
        fixture.record();
        assert!(fixture.recover().is_err());
        assert!(fixture.dir.join("transaction.lock").exists());
        assert_eq!(
            sha_file(&fixture.transaction.target).unwrap(),
            fixture.transaction.new_sha256
        );
        assert_eq!(database_value(fixture.database()), 9);
    }
}

#[tokio::test]
async fn cancelling_upload_waiter_does_not_release_its_blocking_work_slot() {
    let slots = Arc::new(tokio::sync::Semaphore::new(1));
    let work_slots = Arc::clone(&slots);
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    let waiter = tokio::spawn(async move {
        bounded_request_work(work_slots, move || {
            let _ = started_tx.send(());
            resume_rx.recv().unwrap();
        })
        .await
    });
    started_rx.await.unwrap();
    waiter.abort();
    assert!(waiter.await.unwrap_err().is_cancelled());
    assert_eq!(slots.available_permits(), 0);
    assert_eq!(
        bounded_request_work(Arc::clone(&slots), || ())
            .await
            .unwrap_err()
            .0,
        429
    );
    resume_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while slots.available_permits() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(bounded_request_work(slots, || 7).await.unwrap(), 7);
}

#[derive(Default)]
struct SimulatedIo {
    starts: Cell<usize>,
    stops: Cell<usize>,
    calls: RefCell<Vec<String>>,
    stopped: bool,
    fail_stop_at: Option<usize>,
    fail_start_at: Option<usize>,
    fail_new_health: bool,
    change_database: Option<PathBuf>,
}

impl WorkerIo for SimulatedIo {
    fn service(&self, action: &str, _: &str) -> Result<()> {
        self.calls.borrow_mut().push(action.into());
        if action == "stop" {
            self.stops.set(self.stops.get() + 1);
            if self.fail_stop_at == Some(self.stops.get()) {
                return Err("synthetic stop failure".into());
            }
        } else {
            self.starts.set(self.starts.get() + 1);
            if self.starts.get() == 1 {
                if let Some(path) = self.change_database.as_ref() {
                    set_database(path, 9);
                }
            }
            if self.fail_start_at == Some(self.starts.get()) {
                return Err("synthetic start failure".into());
            }
        }
        Ok(())
    }
    fn stopped(&self) -> bool {
        self.stopped
    }
    fn healthy(&self, _: &str, _: &str) -> bool {
        !self.fail_new_health || self.starts.get() > 1
    }
}

#[test]
fn stop_error_after_confirmed_exit_restarts_unchanged_original() {
    let mut fixture = Fixture::new();
    let io = SimulatedIo {
        stopped: true,
        fail_stop_at: Some(1),
        ..SimulatedIo::default()
    };
    run_transaction(&fixture.dir, &mut fixture.transaction, &io).unwrap();
    assert_eq!(fixture.transaction.phase, "recovered");
    assert!(fixture.transaction.error.contains("synthetic stop failure"));
    assert_eq!(io.starts.get(), 1);
    assert!(!fixture.transaction.activation_started);
    assert_eq!(
        sha_file(&fixture.transaction.target).unwrap(),
        fixture.transaction.old_sha256
    );
}

#[test]
fn unconfirmed_stop_never_replaces_files_or_starts_another_process() {
    let mut fixture = Fixture::new();
    let io = SimulatedIo {
        stopped: false,
        fail_stop_at: Some(1),
        ..SimulatedIo::default()
    };
    let error = run_transaction(&fixture.dir, &mut fixture.transaction, &io).unwrap_err();
    assert!(error.contains("synthetic stop failure") && error.contains("恢复未完成"));
    assert_eq!(io.starts.get(), 0);
    assert_eq!(
        sha_file(&fixture.transaction.target).unwrap(),
        fixture.transaction.old_sha256
    );
}

#[test]
fn database_backup_failure_restarts_old_service_without_activation() {
    let mut fixture = Fixture::new();
    set_database(fixture.database(), 7);
    fs::create_dir(fixture.dir.join("recovery.sqlite3")).unwrap();
    let io = SimulatedIo {
        stopped: true,
        ..SimulatedIo::default()
    };
    run_transaction(&fixture.dir, &mut fixture.transaction, &io).unwrap();
    assert_eq!(fixture.transaction.phase, "recovered");
    assert!(!fixture.transaction.activation_started);
    assert_eq!(io.starts.get(), 1);
    assert_eq!(database_value(fixture.database()), 7);
}

#[test]
fn failed_activation_restores_changed_or_newly_created_database() {
    for old_database in [None, Some(7)] {
        let mut fixture = Fixture::new();
        if let Some(value) = old_database {
            set_database(fixture.database(), value);
        }
        let io = SimulatedIo {
            stopped: true,
            fail_new_health: true,
            change_database: Some(fixture.database().into()),
            ..SimulatedIo::default()
        };
        run_transaction(&fixture.dir, &mut fixture.transaction, &io).unwrap();
        assert_eq!(fixture.transaction.phase, "recovered");
        assert_eq!(
            sha_file(&fixture.transaction.target).unwrap(),
            fixture.transaction.old_sha256
        );
        if let Some(value) = old_database {
            assert_eq!(database_value(fixture.database()), value);
        } else {
            assert!(!fixture.database().exists());
        }
    }
}

#[test]
fn failed_old_service_restart_reports_recovery_incomplete() {
    let mut fixture = Fixture::new();
    let io = SimulatedIo {
        stopped: true,
        fail_new_health: true,
        fail_start_at: Some(2),
        ..SimulatedIo::default()
    };
    let error = run_transaction(&fixture.dir, &mut fixture.transaction, &io).unwrap_err();
    assert!(
        error.contains("新程序未通过")
            && error.contains("恢复未完成")
            && error.contains("synthetic start failure")
    );
    assert_ne!(fixture.transaction.phase, "recovered");
    assert_eq!(
        sha_file(&fixture.transaction.target).unwrap(),
        fixture.transaction.old_sha256
    );
}

#[test]
fn rollback_accepts_only_an_empty_json_object() {
    let fixture = Fixture::new();
    let paths = Paths {
        target: fixture.transaction.target.clone(),
        service: fixture.transaction.service.clone(),
        core: None,
        dir: fixture.dir.clone(),
        database: None,
        global_lock: fixture.transaction.global_lock.clone(),
    };
    for body in [r#"{"ignored":true}"#, "[]", "null"] {
        assert!(request_at(&paths, "fixture", "rollback", body.as_bytes())
            .unwrap_err()
            .contains("参数"));
    }
    assert!(!request_at(&paths, "fixture", "rollback", b"{}")
        .unwrap_err()
        .contains("参数"));
}

#[test]
fn process_proof_requires_exact_service_argument_and_management_action() {
    let service = Path::new("/fixture/service");
    assert!(managing_service(
        b"sh\0/fixture/service\0_watchdog\0",
        service
    ));
    assert!(managing_service(b"sh\0/fixture/service\0stop\0", service));
    assert!(!managing_service(
        b"sh\0/other/service\0_watchdog\0",
        service
    ));
    assert!(!managing_service(
        b"sh\0/fixture/service-backup\0_watchdog\0",
        service
    ));
    assert!(!managing_service(
        b"sh\0/fixture/service\0_log_writer\0",
        service
    ));
    assert!(!managing_service(
        b"sh\0echo /fixture/service _watchdog\0",
        service
    ));
}

fn fake_process(proc_root: &Path, pid: &str, executable: &Path) {
    let process = proc_root.join(pid);
    fs::create_dir(&process).unwrap();
    fs::write(process.join("cmdline"), b"fixture-core\0").unwrap();
    std::os::unix::fs::symlink(executable, process.join("exe")).unwrap();
}

#[test]
fn configured_core_identity_survives_symlinks_and_deleted_files() {
    let fixture = Fixture::new();
    let core = fixture.root.join("custom-core");
    let alias = fixture.root.join("core-alias");
    fs::write(&core, b"fixture core").unwrap();
    std::os::unix::fs::symlink(&core, &alias).unwrap();
    assert_eq!(
        configured_core_path(alias.to_str().unwrap()).unwrap(),
        Some(core.clone())
    );
    let canonical = configured_core_path(core.to_str().unwrap()).unwrap();
    fs::remove_file(&core).unwrap();
    assert_eq!(
        configured_core_path(core.to_str().unwrap()).unwrap(),
        canonical
    );
    assert!(configured_core_path("invalid\ncore").is_err());
    assert_eq!(configured_core_path("").unwrap(), None);
    let proc_root = fixture.root.join("proc");
    fs::create_dir(&proc_root).unwrap();
    let io = RealWorker {
        dir: fixture.dir.clone(),
        target: fixture.transaction.target.clone(),
        service: fixture.transaction.service.clone(),
        core: canonical.clone(),
        database: None,
    };
    assert!(io.stopped_at(&proc_root));
    fake_process(
        &proc_root,
        "123",
        &PathBuf::from(format!("{} (deleted)", core.display())),
    );
    assert!(!io.stopped_at(&proc_root));
    let mut transaction = fixture.transaction.clone();
    transaction.core = canonical.clone();
    write_json(&fixture.dir.join("identity.json"), &transaction).unwrap();
    assert_eq!(
        read_json::<Transaction>(&fixture.dir.join("identity.json"))
            .unwrap()
            .core,
        canonical
    );
}

#[test]
fn stop_proof_checks_core_path_changed_while_settings_drained() {
    let fixture = Fixture::new();
    let old_core = fixture.root.join("old-core");
    let new_core = fixture.root.join("new-core");
    fs::write(&old_core, b"old").unwrap();
    fs::write(&new_core, b"new").unwrap();
    let connection = rusqlite::Connection::open(fixture.database()).unwrap();
    connection
        .execute(
            "CREATE TABLE app_config (config_key TEXT PRIMARY KEY, json_value BLOB)",
            [],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO app_config VALUES ('mihomo_settings', ?1)",
            [serde_json::to_vec(&json!({"binary_path":new_core.to_str().unwrap()})).unwrap()],
        )
        .unwrap();
    drop(connection);
    let proc_root = fixture.root.join("proc");
    fs::create_dir(&proc_root).unwrap();
    let io = RealWorker {
        dir: fixture.dir.clone(),
        target: fixture.transaction.target.clone(),
        service: fixture.transaction.service.clone(),
        core: Some(old_core),
        database: fixture.transaction.database.clone(),
    };
    assert!(io.stopped_at(&proc_root));
    fake_process(&proc_root, "123", &new_core);
    assert!(!io.stopped_at(&proc_root));
    fs::remove_dir_all(proc_root.join("123")).unwrap();
    assert!(io.stopped_at(&proc_root));
    fs::write(fixture.database(), b"invalid database").unwrap();
    assert!(!io.stopped_at(&proc_root));
}

#[test]
fn core_proof_never_creates_missing_database_or_ignores_active_unreadable_process() {
    let fixture = Fixture::new();
    assert_eq!(database_core_path(Some(fixture.database())).unwrap(), None);
    assert!(!fixture.database().exists());
    let proc_root = fixture.root.join("proc");
    fs::create_dir(&proc_root).unwrap();
    fs::create_dir(proc_root.join("123")).unwrap();
    let io = RealWorker {
        dir: fixture.dir.clone(),
        target: fixture.transaction.target.clone(),
        service: fixture.transaction.service.clone(),
        core: None,
        database: None,
    };
    assert!(!io.stopped_at(&proc_root));
}

#[test]
fn real_service_adapter_preserves_env_exit_status_and_bounded_timeout() {
    let fixture = Fixture::new();
    let service = &fixture.transaction.service;
    let observed = fixture.root.join("observed");
    fs::write(
        service,
        format!(
            "#!/bin/sh\nprintf '%s:%s' \"$1\" \"$MERIDIAN_UPDATE_ID\" > '{}'\n",
            observed.display()
        ),
    )
    .unwrap();
    fs::set_permissions(service, fs::Permissions::from_mode(0o700)).unwrap();
    let io = RealWorker {
        dir: fixture.dir.clone(),
        target: fixture.transaction.target.clone(),
        service: service.clone(),
        core: None,
        database: None,
    };
    io.service("start", "fixture-id").unwrap();
    assert_eq!(fs::read_to_string(&observed).unwrap(), "start:fixture-id");
    fs::write(service, "#!/bin/sh\nexit 7\n").unwrap();
    assert!(io.service("stop", "fixture-id").is_err());
    fs::write(service, "#!/bin/sh\nsleep 30 &\nwait\n").unwrap();
    let began = Instant::now();
    assert!(io
        .service_with_timeout("stop", "fixture-id", Duration::from_millis(30))
        .unwrap_err()
        .contains("超时"));
    assert!(began.elapsed() < Duration::from_secs(2));
}
