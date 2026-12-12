//! Bounded, session-owned operations survive cancellation of their HTTP waiter.
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::future::Future;
use std::io::{self, Write};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Semaphore};

pub(super) type Outcome = (u16, Value);
const RETAINED: usize = 16;
const MAX_RUNNING: u32 = 4;
const RETENTION: Duration = Duration::from_secs(600);
const MAX_RESULT_BYTES: usize = 2 * 1024 * 1024;
const MAX_RETAINED_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
pub(super) struct SharedOutcome {
    pub code: u16,
    pub body: Arc<[u8]>,
}

impl From<Outcome> for SharedOutcome {
    fn from(outcome: Outcome) -> Self {
        Self::from_outcome(outcome, MAX_RESULT_BYTES)
    }
}

impl SharedOutcome {
    fn small(code: u16, value: Value) -> Self {
        Self {
            code,
            body: serde_json::to_vec(&value).expect("JSON response").into(),
        }
    }

    fn from_outcome((code, value): Outcome, limit: usize) -> Self {
        // Stop serialization at the cap: do not allocate another complete copy
        // of a potentially huge topology just to learn that it is too large.
        struct CappedBytes {
            bytes: Vec<u8>,
            limit: usize,
        }
        impl Write for CappedBytes {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if self.bytes.len().saturating_add(bytes.len()) > self.limit {
                    return Err(io::Error::other("result exceeds retention budget"));
                }
                self.bytes.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut output = CappedBytes {
            bytes: Vec::new(),
            limit,
        };
        if serde_json::to_writer(&mut output, &value).is_ok() {
            return Self {
                code,
                body: output.bytes.into(),
            };
        }
        if (200..300).contains(&code) {
            let mut omitted = json!({"ok":true,"result_omitted":true,"refresh_required":true});
            // A completed reset must still discard browser drafts when its
            // full snapshot is too large to retain for later polling.
            if value.get("ok").and_then(Value::as_bool) == Some(true)
                && value.get("defaults_restored").and_then(Value::as_bool) == Some(true)
            {
                omitted["defaults_restored"] = Value::Bool(true);
            }
            Self::small(code, omitted)
        } else {
            Self::small(
                code,
                json!({"ok":false,"result_omitted":true,"refresh_required":true,"error":"操作未成功，请刷新状态后重试"}),
            )
        }
    }

    #[cfg(test)]
    fn into_legacy(self) -> Outcome {
        (
            self.code,
            serde_json::from_slice(&self.body).expect("stored JSON response"),
        )
    }
}

pub(super) struct Operation {
    id: String,
    owner: String,
    created: Instant,
    completed_at: Mutex<Option<Instant>>,
    result: watch::Sender<Option<SharedOutcome>>,
}

impl Operation {
    fn response_shared(&self) -> SharedOutcome {
        self.result.borrow().clone().unwrap_or_else(|| {
            SharedOutcome::small(
                202,
                json!({"ok":true,"pending":true,"operation_id":self.id}),
            )
        })
    }

    #[cfg(test)]
    pub(super) async fn wait(&self, budget: Duration) -> Outcome {
        self.wait_shared(budget).await.into_legacy()
    }

    pub(super) async fn wait_shared(&self, budget: Duration) -> SharedOutcome {
        let mut result = self.result.subscribe();
        if result.borrow().is_none() {
            let _ = tokio::time::timeout(budget, result.changed()).await;
        }
        self.response_shared()
    }
}

pub(super) struct Operations {
    slots: Arc<Semaphore>,
    state: Arc<Mutex<RegistryState>>,
    retention: Duration,
    result_limit: usize,
    total_limit: usize,
}

struct RegistryState {
    closed: bool,
    reaper_running: bool,
    entries: BTreeMap<String, Arc<Operation>>,
}

impl Operations {
    pub(super) fn new() -> Self {
        Self::with_limits(RETENTION, MAX_RESULT_BYTES, MAX_RETAINED_BYTES)
    }

    fn with_limits(retention: Duration, result_limit: usize, total_limit: usize) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(MAX_RUNNING as usize)),
            state: Arc::new(Mutex::new(RegistryState {
                closed: false,
                reaper_running: false,
                entries: BTreeMap::new(),
            })),
            retention,
            result_limit,
            total_limit,
        }
    }

    pub(super) fn start<F>(&self, owner: &str, work: F) -> Result<Arc<Operation>, Outcome>
    where
        F: Future<Output = Outcome> + Send + 'static,
    {
        // Admission and shutdown share one gate: a request that was parsing
        // or authenticating when shutdown began cannot register new work. A
        // successfully admitted operation already owns its running permit.
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return Err((503, json!({"ok":false,"error":"服务正在停止，请稍后重试"})));
        }
        let permit = self.slots.clone().try_acquire_owned().map_err(|_| {
            (
                429,
                json!({"ok":false,"error":"已有操作正在进行，请等待完成"}),
            )
        })?;
        let mut bytes = [0u8; 16];
        getrandom::getrandom(&mut bytes)
            .map_err(|_| (503, json!({"ok":false,"error":"无法创建操作，请稍后重试"})))?;
        let id = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let (result, _) = watch::channel(None);
        let operation = Arc::new(Operation {
            id: id.clone(),
            owner: owner.into(),
            created: Instant::now(),
            completed_at: Mutex::new(None),
            result,
        });
        {
            let entries = &mut state.entries;
            entries.retain(|_, entry| !expired(entry, self.retention));
            while entries.len() >= RETAINED {
                let oldest = entries
                    .iter()
                    .filter(|(_, e)| e.result.borrow().is_some())
                    .min_by_key(|(_, e)| e.created)
                    .map(|(id, _)| id.clone());
                match oldest {
                    Some(id) => {
                        entries.remove(&id);
                    }
                    None => break,
                }
            }
            entries.insert(id, operation.clone());
        }
        drop(state);
        let running = operation.clone();
        let registry = Arc::downgrade(&self.state);
        let retention = self.retention;
        let result_limit = self.result_limit;
        let total_limit = self.total_limit;
        tokio::spawn(async move {
            let _permit = permit;
            let outcome = tokio::spawn(work)
                .await
                .unwrap_or_else(|_| (500, json!({"ok":false,"error":"操作异常，请检查服务状态"})));
            let outcome = tokio::task::spawn_blocking(move || {
                SharedOutcome::from_outcome(outcome, result_limit)
            })
            .await
            .unwrap_or_else(|_| {
                SharedOutcome::small(
                    500,
                    json!({"ok":false,"error":"无法准备操作结果，请刷新状态"}),
                )
            });
            let mut start_reaper = false;
            if let Some(registry) = registry.upgrade() {
                let mut state = registry.lock().unwrap();
                *running.completed_at.lock().unwrap() = Some(Instant::now());
                running.result.send_replace(Some(outcome));
                trim_results(&mut state, retention, total_limit);
                if !state.reaper_running {
                    state.reaper_running = true;
                    start_reaper = true;
                }
            } else {
                running.result.send_replace(Some(outcome));
            }
            // A single weak timer reclaims results even when no further HTTP
            // request arrives. Completed operations do not each retain a task.
            drop(_permit);
            drop(running);
            if start_reaper {
                reap_results(registry, retention).await;
            }
        });
        Ok(operation)
    }

    /// Stop admission atomically and wait for every accepted transaction.
    /// Cancelling this wait keeps the gate closed and never cancels work;
    /// callers must finish draining before tearing down the core or firewall.
    /// Transaction I/O owns its timeouts, so there is deliberately no outer
    /// deadline that could drop a future halfway through commit or rollback.
    pub(super) async fn close_and_drain(&self) {
        self.state.lock().unwrap().closed = true;
        let _all_running_slots = self.slots.acquire_many(MAX_RUNNING).await;
    }

    #[cfg(test)]
    pub(super) fn poll(&self, owner: &str, id: &str) -> Outcome {
        self.poll_shared(owner, id).into_legacy()
    }

    pub(super) fn poll_shared(&self, owner: &str, id: &str) -> SharedOutcome {
        let mut state = self.state.lock().unwrap();
        state
            .entries
            .retain(|_, entry| !expired(entry, self.retention));
        match state.entries.get(id).filter(|e| e.owner == owner) {
            Some(operation) => operation.response_shared(),
            None => SharedOutcome::small(
                404,
                json!({"ok":false,"error":"操作不存在或已过期，请刷新状态"}),
            ),
        }
    }
}

fn expired(entry: &Operation, retention: Duration) -> bool {
    entry
        .completed_at
        .lock()
        .unwrap()
        .is_some_and(|at| at.elapsed() >= retention)
}

async fn reap_results(registry: std::sync::Weak<Mutex<RegistryState>>, retention: Duration) {
    loop {
        let delay = {
            let Some(registry) = registry.upgrade() else {
                return;
            };
            let mut state = registry.lock().unwrap();
            state.entries.retain(|_, entry| !expired(entry, retention));
            let next = state
                .entries
                .values()
                .filter_map(|entry| *entry.completed_at.lock().unwrap())
                .map(|at| retention.saturating_sub(at.elapsed()))
                .min();
            let Some(delay) = next else {
                state.reaper_running = false;
                return;
            };
            delay
        };
        tokio::time::sleep(delay).await;
    }
}

fn trim_results(state: &mut RegistryState, retention: Duration, budget: usize) {
    state.entries.retain(|_, entry| !expired(entry, retention));
    let mut bytes: usize = state
        .entries
        .values()
        .map(|entry| {
            entry
                .result
                .borrow()
                .as_ref()
                .map_or(0, |result| result.body.len())
        })
        .sum();
    while bytes > budget {
        let oldest = state
            .entries
            .iter()
            .filter(|(_, entry)| entry.result.borrow().is_some())
            .min_by_key(|(_, entry)| *entry.completed_at.lock().unwrap())
            .map(|(id, _)| id.clone());
        let Some(id) = oldest else {
            break;
        };
        if let Some(entry) = state.entries.remove(&id) {
            bytes = bytes.saturating_sub(
                entry
                    .result
                    .borrow()
                    .as_ref()
                    .map_or(0, |result| result.body.len()),
            );
        }
    }
}

pub(super) fn operations() -> &'static Operations {
    static OPERATIONS: OnceLock<Operations> = OnceLock::new();
    OPERATIONS.get_or_init(Operations::new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn oversized_defaults_restore_keeps_committed_reset_marker_when_polled() {
        let registry = Operations::with_limits(Duration::from_secs(60), 256, 400);
        let operation = registry
            .start("owner", async {
                (
                    200,
                    json!({"ok":true,"defaults_restored":true,"snapshot":"x".repeat(4096)}),
                )
            })
            .unwrap();
        operation.wait_shared(Duration::from_secs(1)).await;
        let (code, body) = registry.poll("owner", &operation.id);
        assert_eq!(code, 200);
        assert_eq!(
            body,
            json!({"ok":true,"result_omitted":true,"refresh_required":true,"defaults_restored":true})
        );
    }

    #[test]
    fn oversized_other_results_do_not_claim_defaults_were_restored() {
        for (code, ok, marker) in [
            (200, json!(true), json!(false)),
            (200, json!(true), json!("true")),
            (200, json!(true), Value::Null),
            (200, json!(false), json!(true)),
            (200, Value::Null, json!(true)),
            (400, json!(true), json!(true)),
            (500, json!(false), json!(true)),
        ] {
            let result = SharedOutcome::from_outcome(
                (
                    code,
                    json!({"ok":ok,"defaults_restored":marker,"snapshot":"x".repeat(4096)}),
                ),
                256,
            );
            let (returned_code, body) = result.into_legacy();
            assert_eq!(returned_code, code);
            assert_eq!(body["result_omitted"], true);
            assert!(body.get("defaults_restored").is_none(), "{code}: {body}");
        }
    }

    #[tokio::test]
    async fn result_bytes_are_shared_capped_and_reclaimed_without_polling() {
        let registry = Operations::with_limits(Duration::from_millis(40), 256, 400);
        let operation = registry
            .start("owner", async {
                (200, json!({"ok":true,"large":"x".repeat(4096)}))
            })
            .unwrap();
        let result = operation.wait_shared(Duration::from_secs(1)).await;
        let polled = registry.poll_shared("owner", &operation.id);
        assert_eq!(result.code, 200);
        assert!(Arc::ptr_eq(&result.body, &polled.body));
        let value: Value = serde_json::from_slice(&result.body).unwrap();
        assert_eq!(value["refresh_required"], true);
        assert_eq!(
            value["ok"], true,
            "a committed transaction stays successful"
        );
        drop(operation);
        tokio::time::sleep(Duration::from_millis(90)).await;
        assert!(registry.state.lock().unwrap().entries.is_empty());
    }

    #[tokio::test]
    async fn retained_result_bytes_evict_oldest_completed_result() {
        let registry = Operations::with_limits(Duration::from_secs(60), 256, 300);
        let first = registry
            .start("owner", async { (200, json!({"v":"a".repeat(180)})) })
            .unwrap();
        first.wait_shared(Duration::from_secs(1)).await;
        let second = registry
            .start("owner", async { (200, json!({"v":"b".repeat(180)})) })
            .unwrap();
        second.wait_shared(Duration::from_secs(1)).await;
        assert_eq!(registry.poll_shared("owner", &first.id).code, 404);
        assert_eq!(registry.poll_shared("owner", &second.id).code, 200);
        let bytes: usize = registry
            .state
            .lock()
            .unwrap()
            .entries
            .values()
            .map(|entry| {
                entry
                    .result
                    .borrow()
                    .as_ref()
                    .map_or(0, |result| result.body.len())
            })
            .sum();
        assert!(bytes <= 300);
    }

    #[tokio::test]
    async fn cancellation_keeps_transaction_alive_and_results_are_session_owned() {
        let registry = Operations::new();
        let committed = Arc::new(AtomicBool::new(false));
        let signal = Arc::new(tokio::sync::Notify::new());
        let done = committed.clone();
        let release = signal.clone();
        let operation = registry
            .start("owner", async move {
                release.notified().await;
                done.store(true, Ordering::SeqCst);
                (200, json!({"ok":true}))
            })
            .unwrap();
        let waiting = operation.clone();
        let waiter = tokio::spawn(async move { waiting.wait(Duration::from_secs(20)).await });
        waiter.abort();
        assert_eq!(registry.poll("another-session", &operation.id).0, 404);
        assert_eq!(registry.poll("owner", &operation.id).0, 202);
        signal.notify_one();
        assert_eq!(operation.wait(Duration::from_secs(1)).await.0, 200);
        assert!(committed.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn operations_are_bounded_and_failed_work_releases_capacity() {
        let registry = Operations::new();
        let mut running = Vec::new();
        for _ in 0..4 {
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            let operation = registry
                .start("owner", async move {
                    let _ = rx.await;
                    (400, json!({"ok":false}))
                })
                .unwrap();
            running.push((tx, operation));
        }
        assert!(matches!(
            registry.start("owner", async { (200, json!({})) }),
            Err((429, _))
        ));
        let (tx, operation) = running.remove(0);
        tx.send(()).unwrap();
        assert_eq!(operation.wait(Duration::from_secs(1)).await.0, 400);
        tokio::task::yield_now().await;
        assert!(registry.start("owner", async { (200, json!({})) }).is_ok());
    }

    #[tokio::test]
    async fn shutdown_closes_admission_and_waits_for_every_accepted_transaction() {
        use std::sync::atomic::AtomicUsize;
        let registry = Arc::new(Operations::new());
        let committed = Arc::new(AtomicUsize::new(0));
        let mut accepted = Vec::new();
        for _ in 0..MAX_RUNNING {
            let (release, wait) = tokio::sync::oneshot::channel::<()>();
            let committed = Arc::clone(&committed);
            let operation = registry
                .start("owner", async move {
                    wait.await.unwrap();
                    committed.fetch_add(1, Ordering::SeqCst);
                    (200, json!({"ok":true}))
                })
                .unwrap();
            accepted.push((release, operation));
        }
        let closing = Arc::clone(&registry);
        let shutdown = tokio::spawn(async move { closing.close_and_drain().await });
        while !registry.state.lock().unwrap().closed {
            tokio::task::yield_now().await;
        }
        assert!(matches!(
            registry.start("late-request", async { (200, json!({})) }),
            Err((503, _))
        ));
        assert!(!shutdown.is_finished());
        for (index, (release, operation)) in accepted.into_iter().enumerate() {
            release.send(()).unwrap();
            assert_eq!(operation.wait(Duration::from_secs(1)).await.0, 200);
            if index + 1 < MAX_RUNNING as usize {
                assert!(
                    !shutdown.is_finished(),
                    "shutdown must wait for the remaining commits"
                );
            }
        }
        tokio::time::timeout(Duration::from_secs(1), shutdown)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(committed.load(Ordering::SeqCst), MAX_RUNNING as usize);
        assert!(matches!(
            registry.start("after-drain", async { (200, json!({})) }),
            Err((503, _))
        ));
    }

    #[tokio::test]
    async fn cancelling_shutdown_wait_keeps_gate_closed_and_transactions_alive() {
        let registry = Arc::new(Operations::new());
        let committed = Arc::new(AtomicBool::new(false));
        let finished = Arc::clone(&committed);
        let (release, wait) = tokio::sync::oneshot::channel::<()>();
        let operation = registry
            .start("owner", async move {
                wait.await.unwrap();
                finished.store(true, Ordering::SeqCst);
                (200, json!({"ok":true}))
            })
            .unwrap();
        let closing = Arc::clone(&registry);
        let shutdown = tokio::spawn(async move { closing.close_and_drain().await });
        while !registry.state.lock().unwrap().closed {
            tokio::task::yield_now().await;
        }
        shutdown.abort();
        assert!(shutdown.await.unwrap_err().is_cancelled());
        assert!(matches!(
            registry.start("late-request", async { (200, json!({})) }),
            Err((503, _))
        ));
        assert!(!committed.load(Ordering::SeqCst));
        release.send(()).unwrap();
        assert_eq!(operation.wait(Duration::from_secs(1)).await.0, 200);
        tokio::time::timeout(Duration::from_secs(1), registry.close_and_drain())
            .await
            .unwrap();
        assert!(committed.load(Ordering::SeqCst));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn admission_racing_shutdown_never_runs_work_after_drain() {
        use std::sync::atomic::AtomicUsize;
        let registry = Arc::new(Operations::new());
        let barrier = Arc::new(tokio::sync::Barrier::new(17));
        let committed = Arc::new(AtomicUsize::new(0));
        let mut requests = Vec::new();
        for _ in 0..16 {
            let registry = Arc::clone(&registry);
            let barrier = Arc::clone(&barrier);
            let committed = Arc::clone(&committed);
            requests.push(tokio::spawn(async move {
                barrier.wait().await;
                registry
                    .start("owner", async move {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        committed.fetch_add(1, Ordering::SeqCst);
                        (200, json!({"ok":true}))
                    })
                    .is_ok()
            }));
        }
        barrier.wait().await;
        registry.close_and_drain().await;
        let committed_at_drain = committed.load(Ordering::SeqCst);
        let mut admitted = 0;
        for request in requests {
            admitted += usize::from(request.await.unwrap());
        }
        assert_eq!(committed_at_drain, admitted);
        assert_eq!(committed.load(Ordering::SeqCst), committed_at_drain);
        assert!(registry.state.lock().unwrap().closed);
    }
}
