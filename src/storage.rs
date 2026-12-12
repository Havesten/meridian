//! Small SQLite-backed JSON document store used for application configuration.
//! Legacy JSON files are imported once, copied to `*.legacy.bak`, then removed
//! only after the SQLite transaction commits successfully.
use rusqlite::{params, Connection, OptionalExtension};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_LEGACY_BYTES: u64 = 64 * 1024 * 1024;
const AD_BLOCK_RECORD_RETENTION_SECS: i64 = 30 * 24 * 60 * 60;
const MAX_DATABASE_CONNECTIONS: usize = 2;
const MAX_ASYNC_STORAGE_JOBS: usize = 4;
const AD_PRUNE_INTERVAL: Duration = Duration::from_secs(60 * 60);
const AD_BATCH_FLUSH_INTERVAL: Duration = Duration::from_secs(300);
const AD_BATCH_MAX_SIZE: usize = 128;

struct CachedConnection {
    connection: Connection,
    identity: DatabaseIdentity,
}

#[derive(PartialEq, Eq)]
struct DatabaseIdentity {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
    #[cfg(not(unix))]
    created: Option<SystemTime>,
}

fn database_identity(path: &Path) -> Result<DatabaseIdentity, String> {
    let metadata = fs::metadata(path).map_err(|_| "SQLite database path is no longer available")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(DatabaseIdentity {
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
    #[cfg(not(unix))]
    {
        Ok(DatabaseIdentity {
            created: metadata.created().ok(),
        })
    }
}

type ConnectionSlot = Arc<Mutex<Option<CachedConnection>>>;

fn connection_slot(path: &Path) -> ConnectionSlot {
    static POOL: OnceLock<Mutex<VecDeque<(PathBuf, ConnectionSlot)>>> = OnceLock::new();
    let mut pool = POOL
        .get_or_init(|| Mutex::new(VecDeque::new()))
        .lock()
        .unwrap();
    if let Some(index) = pool.iter().position(|(cached, _)| cached == path) {
        let entry = pool.remove(index).unwrap();
        let connection = entry.1.clone();
        pool.push_back(entry);
        return connection;
    }
    // Never evict an in-use slot: simultaneous requests for the same path
    // must still serialize on one connection instead of opening duplicates.
    if pool.len() >= MAX_DATABASE_CONNECTIONS {
        if let Some(index) = pool
            .iter()
            .position(|(_, slot)| Arc::strong_count(slot) == 1)
        {
            pool.remove(index);
        } else {
            return Arc::new(Mutex::new(None));
        }
    }
    let slot = Arc::new(Mutex::new(None));
    pool.push_back((path.to_path_buf(), slot.clone()));
    slot
}

fn with_connection<T>(
    path: &Path,
    action: impl FnOnce(&Connection) -> Result<T, String>,
) -> Result<T, String> {
    let slot = connection_slot(path);
    let mut cached = slot.lock().unwrap();
    let current = database_identity(path).ok();
    if cached
        .as_ref()
        .is_some_and(|connection| Some(&connection.identity) != current.as_ref())
    {
        *cached = None;
    }
    if cached.is_none() {
        let connection = open(path)?;
        *cached = Some(CachedConnection {
            identity: database_identity(path)?,
            connection,
        });
    }
    let result = action(&cached.as_ref().unwrap().connection);
    if result.is_err() {
        // Drop failed handles so disk replacement, I/O recovery and schema
        // errors are rechecked instead of indefinitely reusing a bad handle.
        *cached = None;
    }
    result
}

fn storage_permit() -> Result<tokio::sync::OwnedSemaphorePermit, String> {
    static GATE: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    GATE.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(MAX_ASYNC_STORAGE_JOBS)))
        .clone()
        .try_acquire_owned()
        .map_err(|_| "存储正忙，请稍后重试".into())
}

pub fn application_db_path(root: &Path) -> PathBuf {
    root.join("meridian.sqlite3")
}

pub fn sibling_db_path(legacy_path: &Path) -> PathBuf {
    application_db_path(legacy_path.parent().unwrap_or_else(|| Path::new(".")))
}

fn open(path: &Path) -> Result<Connection, String> {
    open_with_timeout(path, Duration::from_secs(5))
}

fn open_with_timeout(path: &Path, timeout: Duration) -> Result<Connection, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create database directory {}: {e}", parent.display()))?;
    }
    let connection = Connection::open(path).map_err(|e| format!("open SQLite database: {e}"))?;
    connection
        .busy_timeout(timeout)
        .map_err(|e| format!("configure SQLite database: {e}"))?;
    connection
        .execute_batch(
            "PRAGMA journal_mode=DELETE;
             PRAGMA synchronous=FULL;
             PRAGMA foreign_keys=ON;
             PRAGMA cache_size=-512;
             PRAGMA temp_store=MEMORY;
             CREATE TABLE IF NOT EXISTS app_config (
                 config_key TEXT PRIMARY KEY NOT NULL,
                 json_value BLOB NOT NULL,
                 updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS ad_block_records (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 occurred_at INTEGER NOT NULL,
                 host TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_ad_block_records_occurred_id
                 ON ad_block_records(occurred_at DESC, id DESC);",
        )
        .map_err(|e| format!("initialize SQLite database: {e}"))?;
    // Enable incremental auto_vacuum once for existing databases so deleted
    // ad-block records and replaced blobs can reclaim flash pages cleanly.
    let auto_vacuum: i64 = connection
        .query_row("PRAGMA auto_vacuum", [], |row| row.get(0))
        .unwrap_or(0);
    if auto_vacuum == 0 {
        let _ = connection.execute_batch("PRAGMA auto_vacuum=INCREMENTAL; VACUUM;");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("protect SQLite database: {e}"))?;
    }
    Ok(connection)
}

fn backup_legacy(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    let backup = path.with_extension(format!(
        "{}.legacy.bak",
        path.extension().and_then(|v| v.to_str()).unwrap_or("json")
    ));
    if !backup.exists() {
        fs::copy(path, &backup).map_err(|e| format!("backup legacy config: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&backup, fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("protect legacy backup: {e}"))?;
        }
    }
    Ok(())
}

fn timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .min(i64::MAX as u64) as i64
}

pub fn load_json<T: DeserializeOwned + Serialize>(
    db_path: &Path,
    key: &str,
    legacy_path: Option<&Path>,
) -> Result<Option<T>, String> {
    with_connection(db_path, |connection| {
        let stored: Option<Vec<u8>> = connection
            .query_row(
                "SELECT json_value FROM app_config WHERE config_key = ?1",
                [key],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("read SQLite config: {e}"))?;
        if let Some(raw) = stored {
            return serde_json::from_slice(&raw)
                .map(Some)
                .map_err(|e| format!("SQLite config `{key}` is invalid: {e}"));
        }

        let Some(legacy_path) = legacy_path else {
            return Ok(None);
        };
        let metadata = match fs::symlink_metadata(legacy_path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("inspect legacy config: {error}")),
        };
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || metadata.len() > MAX_LEGACY_BYTES
        {
            return Err("legacy config is unsafe or exceeds the migration limit".into());
        }
        let raw = fs::read(legacy_path).map_err(|e| format!("read legacy config: {e}"))?;
        let value: T = serde_json::from_slice(&raw)
            .map_err(|e| format!("legacy config is invalid; original retained: {e}"))?;
        backup_legacy(legacy_path)?;
        let serialized =
            serde_json::to_vec(&value).map_err(|e| format!("serialize migrated config: {e}"))?;
        connection
            .execute(
                "INSERT INTO app_config(config_key, json_value, updated_at) VALUES (?1, ?2, ?3)",
                params![key, serialized, timestamp()],
            )
            .map_err(|e| format!("migrate config to SQLite: {e}"))?;
        fs::remove_file(legacy_path).map_err(|e| format!("remove migrated legacy config: {e}"))?;
        Ok(Some(value))
    })
}

pub fn save_json<T: Serialize>(db_path: &Path, key: &str, value: &T) -> Result<(), String> {
    let raw = serde_json::to_vec(value).map_err(|e| format!("serialize SQLite config: {e}"))?;
    save_raw_json(db_path, key, &raw)
}

fn save_raw_json(db_path: &Path, key: &str, raw: &[u8]) -> Result<(), String> {
    with_connection(db_path, |connection| {
        connection
        .execute(
            "INSERT INTO app_config(config_key, json_value, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(config_key) DO UPDATE SET json_value=excluded.json_value, updated_at=excluded.updated_at",
            params![key, raw, timestamp()],
        )
        .map_err(|e| format!("save SQLite config: {e}"))?;
        Ok(())
    })
}

/// FULL synchronous transactions stay durable without occupying an async worker.
pub async fn save_json_async<T: Serialize>(
    db_path: &Path,
    key: &str,
    value: &T,
) -> Result<(), String> {
    let permit = storage_permit()?;
    let raw = serde_json::to_vec(value).map_err(|e| format!("serialize SQLite config: {e}"))?;
    let path = db_path.to_path_buf();
    let key = key.to_owned();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        save_raw_json(&path, &key, &raw)
    })
    .await
    .map_err(|_| "SQLite storage task failed".to_string())?
}

/// Commit related configuration documents together for a recoverable reset.
pub async fn save_json_batch_async(
    db_path: &Path,
    entries: &[(&str, serde_json::Value)],
) -> Result<(), String> {
    let mut seen = std::collections::HashSet::new();
    let rows = entries
        .iter()
        .map(|(key, value)| {
            if key.is_empty() || !seen.insert(*key) {
                return Err("Duplicate or empty configuration key".to_string());
            }
            Ok((
                key.to_string(),
                serde_json::to_vec(value).map_err(|e| format!("serialize SQLite config: {e}"))?,
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let permit = storage_permit()?;
    let path = db_path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        with_connection(&path, |connection| {
            let transaction = connection.unchecked_transaction().map_err(|e| format!("begin SQLite reset: {e}"))?;
            for (key, raw) in &rows {
                transaction.execute("INSERT INTO app_config(config_key,json_value,updated_at) VALUES (?1,?2,?3) ON CONFLICT(config_key) DO UPDATE SET json_value=excluded.json_value,updated_at=excluded.updated_at", params![key, raw, timestamp()])
                    .map_err(|e| format!("save SQLite reset: {e}"))?;
            }
            transaction.commit().map_err(|e| format!("commit SQLite reset: {e}"))
        })
    }).await.map_err(|_| "SQLite reset task failed".to_string())?
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdBlockRecord {
    pub timestamp: u64,
    pub host: String,
}

const MAX_AD_BLOCK_RECORDS: usize = 500;

#[cfg(test)]
pub fn append_ad_block_records(db_path: &Path, records: &[AdBlockRecord]) -> Result<(), String> {
    if records.is_empty() {
        return Ok(());
    }
    with_connection(db_path, |connection| {
        append_ad_records_on_connection(connection, records)
    })
}

fn append_ad_records_on_connection(
    connection: &Connection,
    records: &[AdBlockRecord],
) -> Result<(), String> {
    let transaction = connection
        .unchecked_transaction()
        .map_err(|e| format!("begin ad block record transaction: {e}"))?;
    for record in records {
        if record.host.is_empty()
            || record.host.len() > 253
            || record
                .host
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            continue;
        }
        transaction
            .execute(
                "INSERT INTO ad_block_records(occurred_at, host) VALUES (?1, ?2)",
                params![record.timestamp.min(i64::MAX as u64) as i64, record.host],
            )
            .map_err(|e| format!("write ad block record: {e}"))?;
    }
    let cutoff = timestamp().saturating_sub(AD_BLOCK_RECORD_RETENTION_SECS);
    transaction
        .execute(
            "DELETE FROM ad_block_records WHERE occurred_at < ?1",
            [cutoff],
        )
        .map_err(|e| format!("prune expired ad block records: {e}"))?;
    transaction
        .execute(
            "DELETE FROM ad_block_records WHERE id NOT IN (
                 SELECT id FROM ad_block_records ORDER BY occurred_at DESC, id DESC LIMIT ?1
             )",
            [MAX_AD_BLOCK_RECORDS as i64],
        )
        .map_err(|e| format!("prune ad block records: {e}"))?;
    transaction
        .commit()
        .map_err(|e| format!("commit ad block records: {e}"))
}

pub fn load_ad_block_records(db_path: &Path, limit: usize) -> Result<Vec<AdBlockRecord>, String> {
    with_connection(db_path, |connection| {
        let cutoff = timestamp().saturating_sub(AD_BLOCK_RECORD_RETENTION_SECS);
        let limit = limit.clamp(1, MAX_AD_BLOCK_RECORDS) as i64;
        let mut statement = connection
            .prepare(
                "SELECT occurred_at, host FROM ad_block_records
             WHERE occurred_at >= ?1 ORDER BY occurred_at DESC, id DESC LIMIT ?2",
            )
            .map_err(|e| format!("prepare ad block record query: {e}"))?;
        let rows = statement
            .query_map([cutoff, limit], |row| {
                Ok(AdBlockRecord {
                    timestamp: row.get::<_, i64>(0)?.max(0) as u64,
                    host: row.get(1)?,
                })
            })
            .map_err(|e| format!("query ad block records: {e}"))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("read ad block records: {e}"))
    })
}

#[cfg(test)]
pub fn clear_ad_block_records(db_path: &Path) -> Result<(), String> {
    with_connection(db_path, |connection| {
        connection
            .execute("DELETE FROM ad_block_records", [])
            .map_err(|e| format!("clear ad block records: {e}"))?;
        let _ = connection.execute_batch("PRAGMA incremental_vacuum(64);");
        Ok(())
    })
}

const MAX_PENDING_AD_RECORDS: usize = 512;
type StorageReply = tokio::sync::oneshot::Sender<Result<(), String>>;

#[derive(Debug, Clone, Serialize)]
pub struct AdBlockStorageStats {
    pub pending: usize,
    pub dropped: u64,
    pub clear_pending: bool,
    pub last_error: String,
}

struct QueuedAdRecord {
    sequence: u64,
    record: AdBlockRecord,
}

struct AdQueueState {
    pending: VecDeque<QueuedAdRecord>,
    in_flight_through: Option<u64>,
    generation: u64,
    next_sequence: u64,
    dropped: u64,
    last_error: String,
    clear_pending: bool,
    clear_replies: Vec<StorageReply>,
    flush_replies: Vec<StorageReply>,
    next_attempt: Instant,
    stopping: bool,
    committed_revision: u64,
    records_cache: Option<CachedAdRecords>,
}

struct CachedAdRecords {
    identity: DatabaseIdentity,
    revision: u64,
    created: Instant,
    records: Arc<Vec<AdBlockRecord>>,
}

struct AdQueue {
    state: Mutex<AdQueueState>,
    changed: Condvar,
    path: PathBuf,
}

/// A single owner of the log connection. Queue locks never cover disk I/O.
#[derive(Clone)]
pub struct AdBlockWriter {
    queue: Arc<AdQueue>,
    _owner: Arc<AdWriterOwner>,
}

struct AdWriterOwner {
    queue: Weak<AdQueue>,
}

impl Drop for AdWriterOwner {
    fn drop(&mut self) {
        // Arc runs this exactly once, including simultaneous last-handle drops.
        // The storage thread owns the queue but never an owner reference.
        if let Some(queue) = self.queue.upgrade() {
            queue.state.lock().unwrap().stopping = true;
            queue.changed.notify_one();
        }
    }
}

impl AdBlockWriter {
    pub fn new(path: PathBuf) -> Self {
        let queue = Arc::new(AdQueue {
            state: Mutex::new(AdQueueState {
                pending: VecDeque::new(),
                in_flight_through: None,
                generation: 0,
                next_sequence: 0,
                dropped: 0,
                last_error: String::new(),
                clear_pending: false,
                clear_replies: Vec::new(),
                flush_replies: Vec::new(),
                next_attempt: Instant::now() + AD_BATCH_FLUSH_INTERVAL,
                stopping: false,
                committed_revision: 0,
                records_cache: None,
            }),
            changed: Condvar::new(),
            path,
        });
        let worker = Arc::clone(&queue);
        if let Err(error) = std::thread::Builder::new()
            .name("ad-record-storage".into())
            .spawn(move || ad_record_worker(worker))
        {
            let mut state = queue.state.lock().unwrap();
            state.last_error = format!("启动广告记录存储线程失败：{error}");
            state.stopping = true;
        }
        let owner = Arc::new(AdWriterOwner {
            queue: Arc::downgrade(&queue),
        });
        Self {
            queue,
            _owner: owner,
        }
    }

    pub fn generation(&self) -> u64 {
        self.queue.state.lock().unwrap().generation
    }

    pub fn enqueue(&self, records: Vec<(u64, AdBlockRecord)>) {
        let mut state = self.queue.state.lock().unwrap();
        if state.stopping {
            state.dropped = state.dropped.saturating_add(records.len() as u64);
            return;
        }
        for (generation, record) in records {
            if generation != state.generation {
                continue;
            }
            if state.pending.len() == MAX_PENDING_AD_RECORDS {
                // The front batch stays queued until commit. Only evict rows
                // outside it: a concurrently committed row is never a drop.
                let evict = state.pending.iter().position(|item| {
                    state
                        .in_flight_through
                        .is_none_or(|through| item.sequence > through)
                });
                if let Some(index) = evict {
                    state.pending.remove(index);
                } else {
                    state.dropped = state.dropped.saturating_add(1);
                    continue;
                }
                state.dropped = state.dropped.saturating_add(1);
            }
            let sequence = state.next_sequence;
            state.next_sequence = state.next_sequence.wrapping_add(1);
            state.pending.push_back(QueuedAdRecord { sequence, record });
        }
        if state.pending.len() >= AD_BATCH_MAX_SIZE && state.last_error.is_empty() {
            state.next_attempt = Instant::now();
        }
        self.queue.changed.notify_one();
    }

    pub fn stats(&self) -> AdBlockStorageStats {
        let state = self.queue.state.lock().unwrap();
        AdBlockStorageStats {
            pending: state.pending.len(),
            dropped: state.dropped,
            clear_pending: state.clear_pending,
            last_error: state.last_error.clone(),
        }
    }

    pub async fn records(&self, limit: usize) -> Result<Vec<AdBlockRecord>, String> {
        let permit = storage_permit()?;
        let queue = self.queue.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            cached_ad_records(&queue, limit)
        })
        .await
        .map_err(|_| "广告记录读取任务失败".to_string())?
    }

    /// The generation changes before awaiting disk, so old buffered events can
    /// never be inserted again after a successful clear (even after a retry).
    pub async fn clear(&self) -> Result<(), String> {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        {
            let mut state = self.queue.state.lock().unwrap();
            if state.stopping {
                return Err("广告记录存储线程已停止".into());
            }
            state.generation = state.generation.wrapping_add(1);
            state.records_cache = None;
            state.pending.clear();
            state.clear_pending = true;
            state.clear_replies.push(reply);
            state.next_attempt = Instant::now();
            self.queue.changed.notify_one();
        }
        receiver
            .await
            .map_err(|_| "广告记录存储线程已停止".to_string())?
    }

    pub async fn flush(&self) -> Result<(), String> {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        {
            let mut state = self.queue.state.lock().unwrap();
            if state.stopping {
                return Err("广告记录存储线程已停止".into());
            }
            state.flush_replies.push(reply);
            state.next_attempt = Instant::now();
            self.queue.changed.notify_one();
        }
        receiver
            .await
            .map_err(|_| "广告记录存储线程已停止".to_string())?
    }

    pub async fn shutdown(&self) -> Result<(), String> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let result = loop {
            match tokio::time::timeout_at(deadline, self.flush()).await {
                Ok(Ok(())) => break Ok(()),
                Ok(Err(error)) => {
                    if tokio::time::Instant::now() + Duration::from_millis(100) >= deadline {
                        break Err(format!("广告记录未全部持久化：{error}"));
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(_) => break Err("等待广告记录落盘超时；待写记录未全部持久化".into()),
            }
        };
        let mut state = self.queue.state.lock().unwrap();
        state.stopping = true;
        self.queue.changed.notify_one();
        result
    }
}

fn cached_ad_records(queue: &AdQueue, limit: usize) -> Result<Vec<AdBlockRecord>, String> {
    let limit = limit.clamp(1, MAX_AD_BLOCK_RECORDS);
    let visible = |records: &[AdBlockRecord]| {
        let cutoff = timestamp()
            .saturating_sub(AD_BLOCK_RECORD_RETENTION_SECS)
            .max(0) as u64;
        records
            .iter()
            .filter(|record| record.timestamp >= cutoff)
            .take(limit)
            .cloned()
            .collect()
    };
    for _ in 0..3 {
        let identity = database_identity(&queue.path).ok();
        let (generation, revision, cached) = {
            let state = queue.state.lock().unwrap();
            let cached = state
                .records_cache
                .as_ref()
                .filter(|cached| {
                    Some(&cached.identity) == identity.as_ref()
                        && cached.revision == state.committed_revision
                        && cached.created.elapsed() < Duration::from_secs(2)
                })
                .map(|cached| cached.records.clone());
            (state.generation, state.committed_revision, cached)
        };
        if let Some(records) = cached {
            return Ok(visible(&records));
        }
        let records = Arc::new(load_ad_block_records(&queue.path, MAX_AD_BLOCK_RECORDS)?);
        let current_identity = database_identity(&queue.path)?;
        if identity
            .as_ref()
            .is_some_and(|before| before != &current_identity)
        {
            continue;
        }
        let mut state = queue.state.lock().unwrap();
        if state.generation != generation || state.committed_revision != revision {
            // In particular, a query racing a completed clear cannot publish
            // its old-generation rows as a fresh cached result.
            continue;
        }
        state.records_cache = Some(CachedAdRecords {
            identity: current_identity,
            revision,
            created: Instant::now(),
            records: records.clone(),
        });
        drop(state);
        return Ok(visible(&records));
    }
    Err("广告记录正在更新，请稍后重试".into())
}

enum AdWriteAction {
    Prune,
    Clear {
        generation: u64,
    },
    Append {
        generation: u64,
        through: u64,
        records: Vec<AdBlockRecord>,
    },
}

fn ad_record_worker(queue: Arc<AdQueue>) {
    let mut connection: Option<CachedConnection> = None;
    let mut backoff = Duration::from_millis(250);
    let mut next_prune = Instant::now() + AD_PRUNE_INTERVAL;
    loop {
        let action = {
            let mut state = queue.state.lock().unwrap();
            loop {
                if state.stopping {
                    return;
                }
                if !state.clear_pending && state.pending.is_empty() {
                    for reply in state.flush_replies.drain(..) {
                        let _ = reply.send(Ok(()));
                    }
                    if Instant::now() >= next_prune {
                        if queue.path.exists() {
                            break AdWriteAction::Prune;
                        }
                        next_prune = Instant::now() + AD_PRUNE_INTERVAL;
                    }
                    state = queue
                        .changed
                        .wait_timeout(state, next_prune.saturating_duration_since(Instant::now()))
                        .unwrap()
                        .0;
                    continue;
                }
                let delay = state.next_attempt.saturating_duration_since(Instant::now());
                if !delay.is_zero() {
                    state = queue.changed.wait_timeout(state, delay).unwrap().0;
                    continue;
                }
                if state.clear_pending {
                    break AdWriteAction::Clear {
                        generation: state.generation,
                    };
                }
                let records: Vec<_> = state
                    .pending
                    .iter()
                    .take(AD_BATCH_MAX_SIZE)
                    .map(|item| item.record.clone())
                    .collect();
                let through = state
                    .pending
                    .iter()
                    .take(AD_BATCH_MAX_SIZE)
                    .last()
                    .unwrap()
                    .sequence;
                state.in_flight_through = Some(through);
                break AdWriteAction::Append {
                    generation: state.generation,
                    through,
                    records,
                };
            }
        };
        let result = (|| {
            if connection.as_ref().is_some_and(|cached| {
                database_identity(&queue.path).ok().as_ref() != Some(&cached.identity)
            }) {
                connection = None;
            }
            if connection.is_none() {
                let handle = open_with_timeout(&queue.path, Duration::from_millis(250))?;
                connection = Some(CachedConnection {
                    identity: database_identity(&queue.path)?,
                    connection: handle,
                });
            }
            let connection = &connection.as_ref().unwrap().connection;
            match &action {
                AdWriteAction::Prune => {
                    let res = connection
                        .execute(
                            "DELETE FROM ad_block_records WHERE occurred_at < ?1",
                            [timestamp().saturating_sub(AD_BLOCK_RECORD_RETENTION_SECS)],
                        )
                        .map(|_| ())
                        .map_err(|e| format!("prune expired ad block records: {e}"));
                    if res.is_ok() {
                        let _ = connection.execute_batch("PRAGMA incremental_vacuum(32);");
                    }
                    res
                }
                AdWriteAction::Clear { .. } => {
                    let res = connection
                        .execute("DELETE FROM ad_block_records", [])
                        .map(|_| ())
                        .map_err(|e| format!("clear ad block records: {e}"));
                    if res.is_ok() {
                        let _ = connection.execute_batch("PRAGMA incremental_vacuum(64);");
                    }
                    res
                }
                AdWriteAction::Append { records, .. } => {
                    append_ad_records_on_connection(connection, records)
                }
            }
        })();
        let mut state = queue.state.lock().unwrap();
        state.in_flight_through = None;
        match result {
            Ok(()) => {
                state.committed_revision = state.committed_revision.wrapping_add(1);
                state.records_cache = None;
                next_prune = Instant::now() + AD_PRUNE_INTERVAL;
                match action {
                    AdWriteAction::Clear { generation } if generation == state.generation => {
                        state.clear_pending = false;
                        for reply in state.clear_replies.drain(..) {
                            let _ = reply.send(Ok(()));
                        }
                    }
                    AdWriteAction::Append {
                        generation,
                        through,
                        ..
                    } if generation == state.generation => {
                        while state
                            .pending
                            .front()
                            .is_some_and(|item| item.sequence <= through)
                        {
                            state.pending.pop_front();
                        }
                    }
                    _ => {}
                }
                state.last_error.clear();
                backoff = Duration::from_millis(250);
                state.next_attempt = if !state.flush_replies.is_empty()
                    || state.pending.len() >= 32
                    || state.clear_pending
                {
                    Instant::now()
                } else {
                    Instant::now() + AD_BATCH_FLUSH_INTERVAL
                };
            }
            Err(error) => {
                // Keep the complete batch until a transaction has committed.
                state.last_error = error.clone();
                for reply in state.clear_replies.drain(..) {
                    let _ = reply.send(Err(error.clone()));
                }
                for reply in state.flush_replies.drain(..) {
                    let _ = reply.send(Err(error.clone()));
                }
                state.next_attempt = Instant::now() + backoff;
                if matches!(action, AdWriteAction::Prune) {
                    next_prune = state.next_attempt;
                }
                backoff = (backoff * 2).min(Duration::from_secs(30));
                connection = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[tokio::test]
    async fn record_query_cache_is_shared_within_commit_revision_and_clear_invalidates_it() {
        let root = temporary_dir();
        let db = application_db_path(&root);
        let writer = AdBlockWriter::new(db.clone());
        let generation = writer.generation();
        writer.enqueue(vec![(
            generation,
            AdBlockRecord {
                timestamp: timestamp() as u64,
                host: "cache.example".into(),
            },
        )]);
        writer.flush().await.unwrap();
        assert_eq!(writer.records(500).await.unwrap().len(), 1);
        let cached = writer
            .queue
            .state
            .lock()
            .unwrap()
            .records_cache
            .as_ref()
            .unwrap()
            .records
            .clone();
        let locked = open(&db).unwrap();
        locked.execute_batch("BEGIN EXCLUSIVE").unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_millis(200), writer.records(1))
                .await
                .unwrap()
                .unwrap()
                .len(),
            1,
            "same-revision GET should not re-query a locked SQLite database"
        );
        assert!(Arc::ptr_eq(
            &cached,
            &writer
                .queue
                .state
                .lock()
                .unwrap()
                .records_cache
                .as_ref()
                .unwrap()
                .records
        ));
        locked.execute_batch("ROLLBACK").unwrap();
        writer.clear().await.unwrap();
        assert!(writer.records(500).await.unwrap().is_empty());
        writer.enqueue(vec![(
            generation,
            AdBlockRecord {
                timestamp: timestamp() as u64,
                host: "old-generation.example".into(),
            },
        )]);
        writer.flush().await.unwrap();
        assert!(writer.records(500).await.unwrap().is_empty());
        writer.shutdown().await.unwrap();
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn cached_connection_is_reused_and_record_get_is_read_only() {
        let root = temporary_dir();
        let db = application_db_path(&root);
        let _pinned_slot = connection_slot(&db);
        with_connection(&db, |connection| {
            connection.execute_batch("CREATE TEMP TABLE reuse_probe(value INTEGER); INSERT INTO reuse_probe VALUES (7);").unwrap();
            connection.pragma_update(None, "query_only", true).unwrap();
            Ok(())
        }).unwrap();
        assert!(load_ad_block_records(&db, 500).unwrap().is_empty());
        with_connection(&db, |connection| {
            assert_eq!(
                connection
                    .query_row("SELECT value FROM reuse_probe", [], |row| row
                        .get::<_, i64>(0))
                    .unwrap(),
                7
            );
            connection.pragma_update(None, "query_only", false).unwrap();
            assert_eq!(
                connection
                    .pragma_query_value(None, "synchronous", |row| row.get::<_, i64>(0))
                    .unwrap(),
                2,
                "FULL durability remains enabled"
            );
            Ok(())
        })
        .unwrap();
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn replaced_database_does_not_reuse_the_unlinked_connection() {
        let root = temporary_dir();
        let db = application_db_path(&root);
        save_json(&db, "before", &1).unwrap();
        fs::rename(&db, root.join("old.sqlite3")).unwrap();
        save_json(&db, "after", &2).unwrap();
        assert_eq!(load_json::<i64>(&db, "before", None).unwrap(), None);
        assert_eq!(load_json::<i64>(&db, "after", None).unwrap(), Some(2));
        let _ = fs::remove_dir_all(root);
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct Fixture {
        password_hash: String,
        enabled: bool,
    }

    fn temporary_dir() -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "meridian-storage-{}-{}-{}",
            std::process::id(),
            timestamp(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn writer_concurrent_last_handle_drop_stops_background_thread() {
        let root = temporary_dir();
        let writer = AdBlockWriter::new(application_db_path(&root));
        let queue = Arc::downgrade(&writer.queue);
        let start = Arc::new(std::sync::Barrier::new(17));
        let mut threads = Vec::new();
        for _ in 0..16 {
            let handle = writer.clone();
            let start = start.clone();
            threads.push(std::thread::spawn(move || {
                start.wait();
                drop(handle);
            }));
        }
        drop(writer);
        start.wait();
        for thread in threads {
            thread.join().unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while queue.strong_count() > 0 {
            assert!(
                Instant::now() < deadline,
                "last-handle drop leaked the storage worker"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn writer_shutdown_retries_transient_lock_before_stopping() {
        let root = temporary_dir();
        let db = application_db_path(&root);
        let locked = open(&db).unwrap();
        locked.execute_batch("BEGIN EXCLUSIVE").unwrap();
        let writer = AdBlockWriter::new(db.clone());
        writer.enqueue(vec![(
            writer.generation(),
            AdBlockRecord {
                timestamp: timestamp() as u64,
                host: "shutdown-retry.example.com".into(),
            },
        )]);
        let unlock = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(600));
            locked.execute_batch("ROLLBACK").unwrap();
        });
        writer
            .shutdown()
            .await
            .expect("shutdown must retry a short SQLite lock");
        unlock.join().unwrap();
        assert_eq!(writer.stats().pending, 0);
        assert_eq!(
            writer.records(500).await.unwrap()[0].host,
            "shutdown-retry.example.com"
        );
        assert!(
            writer.flush().await.is_err(),
            "new flushes must fail promptly after shutdown"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn durable_config_write_waits_for_database_without_blocking_async_worker() {
        let root = temporary_dir();
        let db = application_db_path(&root);
        let locked = open(&db).unwrap();
        locked.execute_batch("BEGIN EXCLUSIVE").unwrap();
        let save_path = db.clone();
        let save = tokio::spawn(async move {
            save_json_async(&save_path, "config", &serde_json::json!({"enabled": true})).await
        });
        tokio::time::timeout(
            Duration::from_millis(150),
            tokio::time::sleep(Duration::from_millis(20)),
        )
        .await
        .expect("durable config disk wait must not occupy the async worker");
        assert!(!save.is_finished());
        locked.execute_batch("ROLLBACK").unwrap();
        save.await.unwrap().unwrap();
        assert_eq!(
            load_json::<serde_json::Value>(&db, "config", None).unwrap(),
            Some(serde_json::json!({"enabled": true}))
        );
        drop(locked);
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn writer_retries_locked_database_without_losing_batch_or_blocking_async_timer() {
        let root = temporary_dir();
        let db = application_db_path(&root);
        let locked = open(&db).unwrap();
        locked.execute_batch("BEGIN EXCLUSIVE").unwrap();
        let writer = AdBlockWriter::new(db.clone());
        writer.enqueue(vec![(
            writer.generation(),
            AdBlockRecord {
                timestamp: timestamp() as u64,
                host: "retry.example.com".into(),
            },
        )]);
        let pending_writer = writer.clone();
        let attempt = tokio::spawn(async move { pending_writer.flush().await });
        tokio::time::timeout(
            Duration::from_millis(150),
            tokio::time::sleep(Duration::from_millis(20)),
        )
        .await
        .expect("SQLite must not block the single async worker");
        assert!(attempt.await.unwrap().is_err());
        assert_eq!(
            writer.stats().pending,
            1,
            "failed transaction remains queued"
        );
        assert!(!writer.stats().last_error.is_empty());
        locked.execute_batch("ROLLBACK").unwrap();
        writer.flush().await.unwrap();
        let records = writer.records(500).await.unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].host, "retry.example.com");
        assert_eq!(writer.stats().pending, 0);
        assert!(writer.stats().last_error.is_empty());
        writer.shutdown().await.unwrap();
        drop(locked);
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn writer_clear_failure_retries_and_never_resurrects_old_generation() {
        let root = temporary_dir();
        let db = application_db_path(&root);
        let now = timestamp() as u64;
        append_ad_block_records(
            &db,
            &[AdBlockRecord {
                timestamp: now,
                host: "persisted.example.com".into(),
            }],
        )
        .unwrap();
        let locked = open(&db).unwrap();
        locked.execute_batch("BEGIN EXCLUSIVE").unwrap();
        let writer = AdBlockWriter::new(db.clone());
        let old_generation = writer.generation();
        writer.enqueue(vec![(
            old_generation,
            AdBlockRecord {
                timestamp: now,
                host: "old.example.com".into(),
            },
        )]);
        assert!(writer.clear().await.is_err());
        assert!(writer.stats().clear_pending);
        writer.enqueue(vec![
            (
                old_generation,
                AdBlockRecord {
                    timestamp: now,
                    host: "late-old.example.com".into(),
                },
            ),
            (
                writer.generation(),
                AdBlockRecord {
                    timestamp: now,
                    host: "new.example.com".into(),
                },
            ),
        ]);
        locked.execute_batch("ROLLBACK").unwrap();
        writer.flush().await.unwrap();
        let records = writer.records(500).await.unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].host, "new.example.com");
        assert!(!writer.stats().clear_pending);
        writer.shutdown().await.unwrap();
        drop(locked);
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn writer_has_bounded_pending_memory_and_reports_overflow() {
        let root = temporary_dir();
        let db = application_db_path(&root);
        let locked = open(&db).unwrap();
        locked.execute_batch("BEGIN EXCLUSIVE").unwrap();
        let writer = AdBlockWriter::new(db.clone());
        writer.enqueue(
            (0..600)
                .map(|index| {
                    (
                        writer.generation(),
                        AdBlockRecord {
                            timestamp: timestamp() as u64,
                            host: format!("overflow-{index}.example.com"),
                        },
                    )
                })
                .collect(),
        );
        assert_eq!(writer.stats().pending, MAX_PENDING_AD_RECORDS);
        assert_eq!(writer.stats().dropped, 600 - MAX_PENDING_AD_RECORDS as u64);
        locked.execute_batch("ROLLBACK").unwrap();
        writer.flush().await.unwrap();
        assert_eq!(
            writer.records(500).await.unwrap().len(),
            MAX_AD_BLOCK_RECORDS
        );
        writer.shutdown().await.unwrap();
        drop(locked);
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn writer_overflow_never_counts_committed_in_flight_rows_as_dropped() {
        let root = temporary_dir();
        let db = application_db_path(&root);
        let locked = open(&db).unwrap();
        locked.execute_batch("BEGIN EXCLUSIVE").unwrap();
        let writer = AdBlockWriter::new(db.clone());
        let now = timestamp() as u64;
        let records = |start, count| {
            (start..start + count)
                .map(|index| {
                    (
                        writer.generation(),
                        AdBlockRecord {
                            timestamp: now,
                            host: format!("in-flight-{index}.example.com"),
                        },
                    )
                })
                .collect::<Vec<_>>()
        };
        let initial = records(0, AD_BATCH_MAX_SIZE);
        let additional = records(AD_BATCH_MAX_SIZE, 600);
        writer.enqueue(initial);
        tokio::time::timeout(Duration::from_secs(2), async {
            while writer
                .queue
                .state
                .lock()
                .unwrap()
                .in_flight_through
                .is_none()
            {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        writer.enqueue(additional);
        assert_eq!(writer.stats().pending, MAX_PENDING_AD_RECORDS);
        assert_eq!(
            writer.stats().dropped,
            (AD_BATCH_MAX_SIZE + 600 - MAX_PENDING_AD_RECORDS) as u64
        );
        locked.execute_batch("ROLLBACK").unwrap();
        writer.flush().await.unwrap();
        let committed: u64 = locked
            .query_row(
                "SELECT seq FROM sqlite_sequence WHERE name = 'ad_block_records'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            committed, 512,
            "in-flight rows must be reserved, rather than both committed and counted as dropped"
        );
        assert_eq!(
            committed + writer.stats().dropped,
            (AD_BATCH_MAX_SIZE + 600) as u64
        );
        assert_eq!(
            writer.records(500).await.unwrap().len(),
            MAX_AD_BLOCK_RECORDS
        );
        writer.shutdown().await.unwrap();
        drop(locked);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn migrates_legacy_json_and_keeps_recovery_copy() {
        let root = temporary_dir();
        let db = application_db_path(&root);
        let legacy = root.join("state.json");
        let expected = Fixture {
            password_hash: "secret-hash".into(),
            enabled: true,
        };
        fs::write(&legacy, serde_json::to_vec(&expected).unwrap()).unwrap();
        assert_eq!(
            load_json::<Fixture>(&db, "state", Some(&legacy)).unwrap(),
            Some(expected.clone())
        );
        assert!(!legacy.exists());
        assert!(root.join("state.json.legacy.bak").exists());
        assert_eq!(
            load_json::<Fixture>(&db, "state", None).unwrap(),
            Some(expected)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ad_block_records_are_bounded_ordered_and_clearable() {
        let root = temporary_dir();
        let db = application_db_path(&root);
        let now = timestamp() as u64;
        let records = (0..510)
            .map(|n| AdBlockRecord {
                timestamp: now - (509 - n),
                host: format!("ads{n}.example.com"),
            })
            .collect::<Vec<_>>();
        append_ad_block_records(&db, &records).unwrap();
        let loaded = load_ad_block_records(&db, 500).unwrap();
        assert_eq!(loaded.len(), 500);
        assert_eq!(loaded[0].timestamp, now);
        assert_eq!(loaded[499].timestamp, now - 499);

        let expired = AdBlockRecord {
            timestamp: now.saturating_sub(AD_BLOCK_RECORD_RETENTION_SECS as u64 + 1),
            host: "expired.example.com".into(),
        };
        append_ad_block_records(&db, &[expired.clone()]).unwrap();
        let connection = open(&db).unwrap();
        let expired_count: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM ad_block_records WHERE host = ?1",
                [&expired.host],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(expired_count, 0, "expired appended rows are pruned");

        // Reads filter old rows without taking a SQLite write lock. Cleanup
        // belongs to batched writes and the dedicated worker's periodic pass.
        connection
            .execute(
                "INSERT INTO ad_block_records(occurred_at, host) VALUES (?1, ?2)",
                params![expired.timestamp as i64, expired.host],
            )
            .unwrap();
        drop(connection);
        let after_read_prune = load_ad_block_records(&db, 500).unwrap();
        assert_eq!(after_read_prune.len(), 500);
        let connection = open(&db).unwrap();
        let expired_count: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM ad_block_records WHERE occurred_at < ?1",
                [timestamp().saturating_sub(AD_BLOCK_RECORD_RETENTION_SECS)],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(expired_count, 1, "GET must not mutate the record table");
        clear_ad_block_records(&db).unwrap();
        assert!(load_ad_block_records(&db, 500).unwrap().is_empty());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn invalid_legacy_is_preserved_and_not_imported() {
        let root = temporary_dir();
        let db = application_db_path(&root);
        let legacy = root.join("state.json");
        fs::write(&legacy, b"{bad").unwrap();
        assert!(load_json::<Fixture>(&db, "state", Some(&legacy)).is_err());
        assert_eq!(fs::read(&legacy).unwrap(), b"{bad");
        fs::remove_dir_all(root).unwrap();
    }
}
