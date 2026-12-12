use super::*;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

fn complete_redirect_snapshots() -> (String, String) {
    let nat = "-P PREROUTING ACCEPT\n\
        -N MERIDIAN_NAT\n\
        -A PREROUTING -i lan0 -j MERIDIAN_NAT\n\
        -A MERIDIAN_NAT -p udp -m udp --dport 53 -j REDIRECT --to-ports 15354\n\
        -A MERIDIAN_NAT -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 15354\n\
        -A MERIDIAN_NAT -d 0.0.0.0/8 -j RETURN\n\
        -A MERIDIAN_NAT -d 10.0.0.0/8 -j RETURN\n\
        -A MERIDIAN_NAT -d 100.64.0.0/10 -j RETURN\n\
        -A MERIDIAN_NAT -d 127.0.0.0/8 -j RETURN\n\
        -A MERIDIAN_NAT -d 169.254.0.0/16 -j RETURN\n\
        -A MERIDIAN_NAT -d 172.16.0.0/12 -j RETURN\n\
        -A MERIDIAN_NAT -d 192.168.0.0/16 -j RETURN\n\
        -A MERIDIAN_NAT -d 224.0.0.0/4 -j RETURN\n\
        -A MERIDIAN_NAT -d 240.0.0.0/4 -j RETURN\n\
        -A MERIDIAN_NAT -p tcp -j REDIRECT --to-ports 12346\n";
    let filter = "-P FORWARD ACCEPT\n\
        -N MERIDIAN_QUIC\n\
        -A FORWARD -i lan0 ! -o lan0 -j MERIDIAN_QUIC\n\
        -A MERIDIAN_QUIC -p udp -m udp --dport 443 -j REJECT --reject-with icmp-port-unreachable\n";
    (nat.into(), filter.into())
}

#[test]
fn complete_redirect_check_accepts_firmware_defaults_and_unrelated_rules() {
    let (mut nat, mut filter) = complete_redirect_snapshots();
    nat.push_str("-N OTHER_APP\n-A PREROUTING -i foreign0 -j OTHER_APP\n");
    filter.push_str("-A INPUT -i lo -j ACCEPT\n");
    assert!(mihomo_redirect_snapshot_complete(
        &nat, &filter, "lan0", 15354, 12346
    ));
    let without_defaults = nat.replace(" -m udp", "").replace(" -m tcp", "");
    let filter = filter
        .replace(" -m udp", "")
        .replace(" --reject-with icmp-port-unreachable", "");
    assert!(mihomo_redirect_snapshot_complete(
        &without_defaults,
        &filter,
        "lan0",
        15354,
        12346
    ));
}

#[test]
fn complete_redirect_check_rejects_nat_and_filter_drift() {
    let (nat, filter) = complete_redirect_snapshots();
    for (candidate_nat, candidate_filter) in [
        (String::new(), filter.clone()),
        (nat.clone(), String::new()),
        (
            nat.replace(
                "-A MERIDIAN_NAT -p udp -m udp --dport 53 -j REDIRECT --to-ports 15354\n",
                "",
            ),
            filter.clone(),
        ),
        (
            nat.replace("--to-ports 12346", "--to-ports 12345"),
            filter.clone(),
        ),
        (nat.replace("-i lan0", "-i old0"), filter.clone()),
        (
            nat.clone(),
            filter.replace("-A FORWARD -i lan0 ! -o lan0 -j MERIDIAN_QUIC\n", ""),
        ),
        (nat.clone(), filter.replace("--dport 443", "--dport 444")),
        (
            nat.clone() + "-A PREROUTING -i old0 -j MERIDIAN_NAT\n",
            filter.clone(),
        ),
        (nat.clone() + "-A MERIDIAN_NAT -j ACCEPT\n", filter.clone()),
    ] {
        assert!(!mihomo_redirect_snapshot_complete(
            &candidate_nat,
            &candidate_filter,
            "lan0",
            15354,
            12346
        ));
    }
}

#[derive(Default)]
struct FakeIptables {
    nat: Vec<String>,
    filter: Vec<String>,
    calls: Vec<Vec<String>>,
    fail_snapshot: bool,
    fail_delete: bool,
    ignore_delete: bool,
}

impl FakeIptables {
    fn owned_rules() -> Self {
        Self {
            nat: [
                "-P PREROUTING ACCEPT",
                "-N MERIDIAN_NAT",
                "-A PREROUTING -i old-lan -j MERIDIAN_NAT",
                "-N OTHER_APP",
                "-A PREROUTING -i foreign-lan -j OTHER_APP",
            ]
            .map(str::to_owned)
            .to_vec(),
            filter: [
                "-P FORWARD ACCEPT",
                "-N MERIDIAN_QUIC",
                "-A FORWARD -i old-lan ! -o old-lan -p udp --dport 443 -j REJECT",
                "-A FORWARD -i orphan-lan ! -o orphan-lan -j MERIDIAN_QUIC",
                "-A MERIDIAN_QUIC -p udp --dport 443 -j REJECT",
                "-A FORWARD -i foreign-lan -p udp --dport 443 -j REJECT",
            ]
            .map(str::to_owned)
            .to_vec(),
            ..Self::default()
        }
    }

    fn result(success: bool, stdout: String) -> FirewallOutput {
        FirewallOutput {
            status: ExitStatus::from_raw(if success { 0 } else { 1 << 8 }),
            stdout: stdout.into_bytes(),
        }
    }

    fn run(&mut self, args: &[&str], _deadline: Instant) -> Result<FirewallOutput, String> {
        self.calls
            .push(args.iter().map(|arg| (*arg).to_owned()).collect());
        assert_eq!(args[0], "-t");
        let rules = match args[1] {
            "nat" => &mut self.nat,
            "filter" => &mut self.filter,
            _ => panic!("Unexpected table"),
        };
        let action = args[2];
        if action == "-S" {
            if self.fail_snapshot {
                return Err("synthetic snapshot failure".into());
            }
            return Ok(Self::result(true, rules.join("\n") + "\n"));
        }
        let chain = args[3];
        match action {
            "-D" => {
                if self.fail_delete {
                    return Ok(Self::result(false, String::new()));
                }
                if self.ignore_delete {
                    return Ok(Self::result(true, String::new()));
                }
                let expected = format!("-A {}", args[3..].join(" "));
                let index = rules.iter().position(|rule| rule == &expected);
                if let Some(index) = index {
                    rules.remove(index);
                }
                Ok(Self::result(index.is_some(), String::new()))
            }
            "-F" => {
                assert!(matches!(chain, "MERIDIAN_NATIVE" | "MERIDIAN_NAT" | "MERIDIAN_QUIC"));
                rules.retain(|rule| !rule.starts_with(&format!("-A {chain} ")));
                Ok(Self::result(true, String::new()))
            }
            "-X" => {
                assert!(matches!(chain, "MERIDIAN_NATIVE" | "MERIDIAN_NAT" | "MERIDIAN_QUIC"));
                if rules
                    .iter()
                    .filter_map(|line| capture_rule_tokens(line))
                    .any(|rule| targets_capture_chain(&rule, chain))
                {
                    return Ok(Self::result(false, String::new()));
                }
                rules.retain(|rule| rule != &format!("-N {chain}"));
                Ok(Self::result(true, String::new()))
            }
            _ => panic!("Unexpected mutation: {args:?}"),
        }
    }

    fn clear(&mut self) -> Result<(), String> {
        clear_capture_rules_with(false, &mut |args, deadline| self.run(args, deadline))
    }
}

#[test]
fn cleanup_confirms_owned_rules_gone_and_preserves_other_applications() {
    let mut fake = FakeIptables::owned_rules();
    fake.clear().unwrap();
    assert!(fake.nat.iter().all(|rule| !rule.contains("MERIDIAN_NAT")));
    assert!(fake.filter.iter().all(|rule| !rule.contains("MERIDIAN_NAT")));
    assert!(fake
        .nat
        .iter()
        .any(|rule| rule.contains("foreign-lan -j OTHER_APP")));
    assert!(fake
        .filter
        .iter()
        .any(|rule| rule.contains("foreign-lan -p udp")));
    let expected = (fake.nat.clone(), fake.filter.clone());
    fake.clear().unwrap();
    assert_eq!((fake.nat, fake.filter), expected);
}

#[test]
fn failed_snapshot_is_unknown_and_does_not_mutate_firewall() {
    let mut fake = FakeIptables {
        fail_snapshot: true,
        ..FakeIptables::owned_rules()
    };
    let expected = (fake.nat.clone(), fake.filter.clone());
    assert!(fake.clear().unwrap_err().contains("snapshot failure"));
    assert!(fake.calls.iter().all(|args| args[2] == "-S"));
    assert_eq!((fake.nat, fake.filter), expected);
}

#[test]
fn cleanup_reports_failed_deletions_and_remaining_owned_rules() {
    let mut fake = FakeIptables {
        fail_delete: true,
        ..FakeIptables::owned_rules()
    };
    let error = fake.clear().unwrap_err();
    assert!(error.contains("删除"));
    assert!(error.contains("清理后仍存在"));
    assert!(fake.nat.iter().any(|rule| rule.contains("-j MERIDIAN_NAT")));
    // Keep NAT ownership evidence after a failed legacy REJECT deletion, so
    // retrying can still identify the untagged rule without touching others.
    fake.fail_delete = false;
    fake.clear().unwrap();
    assert!(fake.filter.iter().all(|rule| !rule.contains("old-lan")));
}

#[test]
fn successful_noop_helper_cannot_falsely_confirm_cleanup() {
    let mut fake = FakeIptables {
        ignore_delete: true,
        ..FakeIptables::owned_rules()
    };
    assert!(fake.clear().unwrap_err().contains("清理后仍存在"));
}

#[test]
fn oversized_snapshot_is_rejected_before_any_mutation() {
    let mut fake = FakeIptables::owned_rules();
    fake.nat.extend(std::iter::repeat_n(
        "-A PREROUTING -j OTHER_APP".into(),
        MAX_CAPTURE_RULES,
    ));
    assert!(fake.clear().unwrap_err().contains("超过"));
    assert!(fake.calls.iter().all(|args| args[2] == "-S"));
}

struct CommandFixture {
    directory: PathBuf,
    executable: PathBuf,
}

impl CommandFixture {
    fn new(source: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let directory = std::env::temp_dir().join(format!(
            "meridian-firewall-command-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&directory).unwrap();
        let executable = directory.join("iptables");
        std::fs::write(&executable, format!("#!/bin/sh\n{source}\n")).unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self {
            directory,
            executable,
        }
    }
}

impl Drop for CommandFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

#[test]
fn command_timeout_does_not_wait_for_descendants_holding_output_pipes() {
    let fake = CommandFixture::new("sleep 30 &\nexit 0");
    let started = Instant::now();
    let result = firewall_command(
        fake.executable.as_os_str(),
        &[],
        Duration::from_millis(100),
        4096,
    );
    assert!(result.err().unwrap().contains("超时"));
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn command_output_limit_terminates_a_producer_without_allocating_unbounded_output() {
    let fake = CommandFixture::new("while :; do printf 012345678901234567890123456789; done");
    let started = Instant::now();
    let result = firewall_command(
        fake.executable.as_os_str(),
        &[],
        Duration::from_secs(1),
        1024,
    );
    assert!(result.err().unwrap().contains("安全上限"));
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn command_nonzero_exit_is_preserved_instead_of_becoming_empty_success() {
    let fake = CommandFixture::new("printf partial; exit 9");
    let result = firewall_command(
        fake.executable.as_os_str(),
        &[],
        Duration::from_secs(1),
        1024,
    )
    .unwrap();
    assert_eq!(result.status.code(), Some(9));
    assert_eq!(result.stdout, b"partial");
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_mutation_holds_serialization_until_blocking_work_finishes() {
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let running_lock = Arc::clone(&lock);
    let running_events = Arc::clone(&events);
    let running = tokio::spawn(async move {
        capture_mutation_async_with(running_lock, move || {
            running_events.lock().unwrap().push("enable started");
            let _ = started_tx.send(());
            release_rx
                .recv_timeout(Duration::from_secs(5))
                .map_err(|_| "test release was not sent".to_string())?;
            running_events.lock().unwrap().push("enable finished");
            Ok(())
        })
        .await
    });
    tokio::time::timeout(Duration::from_secs(2), started_rx)
        .await
        .unwrap()
        .unwrap();
    running.abort();
    assert!(running.await.unwrap_err().is_cancelled());
    assert!(Arc::clone(&lock).try_lock_owned().is_err());

    let (queued_tx, queued_rx) = tokio::sync::oneshot::channel();
    let cleanup_events = Arc::clone(&events);
    let cleanup = tokio::spawn(async move {
        let _ = queued_tx.send(());
        capture_mutation_async_with(lock, move || {
            cleanup_events.lock().unwrap().push("cleanup");
            Ok(())
        })
        .await
    });
    queued_rx.await.unwrap();
    assert!(!cleanup.is_finished());
    assert_eq!(*events.lock().unwrap(), vec!["enable started"]);
    release_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), cleanup)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        *events.lock().unwrap(),
        vec!["enable started", "enable finished", "cleanup"]
    );
}

#[test]
fn queued_mutations_leave_blocking_pool_free_and_cancel_without_running() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        let guard = Arc::clone(&lock).lock_owned().await;
        let cancelled_ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancelled_flag = Arc::clone(&cancelled_ran);
        let cancelled_lock = Arc::clone(&lock);
        let (queued_tx, queued_rx) = tokio::sync::oneshot::channel();
        let cancelled = tokio::spawn(async move {
            let _ = queued_tx.send(());
            capture_mutation_async_with(cancelled_lock, move || {
                cancelled_flag.store(true, Ordering::SeqCst);
                Ok(())
            })
            .await
        });
        queued_rx.await.unwrap();
        let (next_tx, next_rx) = tokio::sync::oneshot::channel();
        let next = tokio::spawn(async move {
            let _ = next_tx.send(());
            capture_mutation_async_with(lock, || Ok(42)).await
        });
        next_rx.await.unwrap();
        // Even with only one blocking worker, lock waiters must not consume
        // that worker. This also catches a ticket/Condvar pool deadlock.
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), tokio::task::spawn_blocking(|| 7))
                .await
                .unwrap()
                .unwrap(),
            7
        );
        cancelled.abort();
        assert!(cancelled.await.unwrap_err().is_cancelled());
        drop(guard);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), next)
                .await
                .unwrap()
                .unwrap()
                .unwrap(),
            42
        );
        assert!(!cancelled_ran.load(Ordering::SeqCst));
    });
}

#[tokio::test(flavor = "current_thread")]
async fn synchronous_mutation_fails_fast_when_busy_inside_async_runtime() {
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    let guard = Arc::clone(&lock).lock_owned().await;
    let error = capture_mutation_with(Arc::clone(&lock), || {
        panic!("busy mutation must not execute");
        #[allow(unreachable_code)]
        Ok(())
    })
    .unwrap_err();
    assert!(error.contains("正在更新"));
    drop(guard);
    assert_eq!(capture_mutation_with(lock, || Ok(42)).unwrap(), 42);
}

#[tokio::test]
async fn redirect_status_cache_hits_and_invalidates() {
    invalidate_mihomo_redirect_cache();
    record_mihomo_redirect_cache("lan_cache0", true);
    assert!(is_mihomo_redirect_enabled_cached_async("lan_cache0".into())
        .await
        .unwrap());
    invalidate_mihomo_redirect_cache();
    assert!(redirect_status_cache().lock().unwrap().is_none());
}
