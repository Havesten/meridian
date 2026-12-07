//! Bounded, session-owned operations survive cancellation of their HTTP waiter.
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Semaphore};

pub(super) type Outcome = (u16, Value);
const RETAINED: usize = 16;
const MAX_RUNNING: u32 = 4;
const RETENTION: Duration = Duration::from_secs(600);

pub(super) struct Operation {
    id: String,
    owner: String,
    created: Instant,
    result: watch::Sender<Option<Outcome>>,
}

impl Operation {
    fn response(&self) -> Outcome {
        self.result.borrow().clone().unwrap_or_else(|| {
            (
                202,
                json!({"ok":true,"pending":true,"operation_id":self.id}),
            )
        })
    }

    pub(super) async fn wait(&self, budget: Duration) -> Outcome {
        let mut result = self.result.subscribe();
        if result.borrow().is_none() {
            let _ = tokio::time::timeout(budget, result.changed()).await;
        }
        self.response()
    }
}

pub(super) struct Operations {
    slots: Arc<Semaphore>,
    state: Mutex<RegistryState>,
}

struct RegistryState {
    closed: bool,
    entries: BTreeMap<String, Arc<Operation>>,
}

impl Operations {
    pub(super) fn new() -> Self {
        Self {
            slots: Arc::new(Semaphore::new(MAX_RUNNING as usize)),
            state: Mutex::new(RegistryState {
                closed: false,
                entries: BTreeMap::new(),
            }),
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
            result,
        });
        {
            let entries = &mut state.entries;
            entries.retain(|_, entry| {
                entry.result.borrow().is_none() || entry.created.elapsed() < RETENTION
            });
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
        tokio::spawn(async move {
            let _permit = permit;
            let outcome = tokio::spawn(work)
                .await
                .unwrap_or_else(|_| (500, json!({"ok":false,"error":"操作异常，请检查服务状态"})));
            running.result.send_replace(Some(outcome));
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

    pub(super) fn poll(&self, owner: &str, id: &str) -> Outcome {
        let state = self.state.lock().unwrap();
        match state.entries.get(id).filter(|e| {
            e.owner == owner && (e.result.borrow().is_none() || e.created.elapsed() < RETENTION)
        }) {
            Some(operation) => operation.response(),
            None => (
                404,
                json!({"ok":false,"error":"操作不存在或已过期，请刷新状态"}),
            ),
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
