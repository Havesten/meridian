use crate::mihomo::MihomoManager;
use crate::traffic::{Counters, TelemetrySample, TrafficStore};
use serde_json::Value;
use std::collections::VecDeque;
use std::fs::File;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone)]
pub struct TrafficMonitor {
    state: Arc<Mutex<MonitorState>>,
    path: PathBuf,
    admission: Arc<tokio::sync::Semaphore>,
    next_sample: Arc<AtomicU64>,
}

#[derive(Default)]
struct MonitorState {
    store: Option<TrafficStore>,
    storage: Option<StorageLease>,
    last_error: String,
    proxy_counter_available: bool,
    generation: u64,
    summaries: VecDeque<CachedSummary>,
    last_dispatch: Option<SampleStamp>,
}

struct CachedSummary {
    generation: u64,
    time_window: u64,
    period: String,
    month: Option<String>,
    value: Value,
}

#[derive(Clone, Copy)]
struct SampleStamp {
    sequence: u64,
    monotonic: Instant,
    at_unix: u64,
}

struct StorageLease {
    identity: String,
    path: PathBuf,
    // Keep the mounted filesystem pinned while TrafficStore uses its fd path.
    // A detach between checking mountinfo and flushing cannot redirect writes
    // into the underlying /mnt directory on the router's internal storage.
    _anchor: Option<File>,
}

#[derive(Debug, PartialEq, Eq)]
struct Mount {
    identity: String,
    point: PathBuf,
}

fn mount_field(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let digits = bytes.get(i + 1..i + 4)?;
            if !digits.iter().all(|b| (b'0'..=b'7').contains(b)) {
                return None;
            }
            let value = (digits[0] - b'0') as u16 * 64
                + (digits[1] - b'0') as u16 * 8
                + (digits[2] - b'0') as u16;
            decoded.push(u8::try_from(value).ok()?);
            i += 4;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

fn storage_mount(raw: &str, path: &Path) -> Option<Mount> {
    raw.lines()
        .filter_map(|line| {
            let (before, after) = line.split_once(" - ")?;
            let fields: Vec<_> = before.split_whitespace().collect();
            let filesystem: Vec<_> = after.split_whitespace().collect();
            if fields.len() < 6 || filesystem.len() < 2 {
                return None;
            }
            let point = PathBuf::from(mount_field(fields[4])?);
            if !point.starts_with("/mnt") || !path.starts_with(&point) {
                return None;
            }
            let supported = !matches!(
                filesystem[0],
                "tmpfs"
                    | "ramfs"
                    | "overlay"
                    | "rootfs"
                    | "proc"
                    | "sysfs"
                    | "devtmpfs"
                    | "squashfs"
            );
            Some((
                Mount {
                    identity: format!(
                        "{}:{}:{}:{}:{}:{}",
                        fields[0], fields[2], fields[3], fields[4], filesystem[0], filesystem[1]
                    ),
                    point,
                },
                supported,
            ))
        })
        .max_by_key(|(mount, _)| mount.point.components().count())
        .and_then(|(mount, supported)| supported.then_some(mount))
}

fn reject_symlink_components(root: &Path, relative: &Path) -> Result<(), String> {
    let mut current = root.to_path_buf();
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Err("流量存储路径不能包含上级目录或特殊路径".into());
        };
        current.push(name);
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err("流量存储路径含符号链接，已停止读写".into());
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(_) => return Err("无法核对流量存储路径，已停止读写".into()),
        }
    }
    Ok(())
}

fn storage_lease(path: &Path) -> Result<StorageLease, String> {
    if path.components().any(|c| c == Component::ParentDir) {
        return Err("流量存储路径不能包含上级目录".into());
    }
    if !path.starts_with("/mnt") {
        return Ok(StorageLease {
            identity: "local-storage".into(),
            path: path.to_path_buf(),
            _anchor: None,
        });
    }
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|_| "无法核对流量存储盘挂载状态，已暂停读写")?;
    let mount = storage_mount(&mountinfo, path)
        .ok_or("流量存储盘未挂载，已暂停读写；恢复后会重新读取盘上历史")?;
    let anchor = File::open(&mount.point).map_err(|_| "无法打开流量存储盘，已暂停读写")?;
    if !anchor.metadata().is_ok_and(|m| m.is_dir()) {
        return Err("流量存储盘挂载目录无效，已暂停读写".into());
    }
    let confirm = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|_| "无法复核流量存储盘，已暂停读写")?;
    if storage_mount(&confirm, path).as_ref() != Some(&mount) {
        return Err("流量存储盘挂载已变化，稍后重新读取历史".into());
    }
    #[cfg(target_os = "linux")]
    let root = {
        use std::os::fd::AsRawFd;
        PathBuf::from(format!("/proc/self/fd/{}", anchor.as_raw_fd()))
    };
    #[cfg(not(target_os = "linux"))]
    let root = mount.point.clone();
    let relative = path
        .strip_prefix(&mount.point)
        .map_err(|_| "流量存储路径不在挂载盘内")?;
    reject_symlink_components(&root, relative)?;
    Ok(StorageLease {
        identity: mount.identity,
        path: root.join(relative),
        _anchor: Some(anchor),
    })
}

impl MonitorState {
    fn invalidate(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.summaries.clear();
    }

    fn prepare(&mut self, storage: Result<StorageLease, String>) -> Result<(), String> {
        let storage = match storage {
            Ok(storage) => storage,
            Err(error) => {
                // Never flush an old in-memory image after a detach. On the
                // next attachment reload both history and persisted baselines.
                self.store = None;
                self.storage = None;
                self.proxy_counter_available = false;
                self.invalidate();
                self.last_error = error.clone();
                return Err(error);
            }
        };
        if self.storage.as_ref().map(|s| s.identity.as_str()) != Some(storage.identity.as_str()) {
            self.store = None;
            self.storage = Some(storage);
            self.proxy_counter_available = false;
            self.invalidate();
        }
        if self.store.is_none() {
            match TrafficStore::load(&self.storage.as_ref().unwrap().path) {
                Ok(store) => {
                    self.store = Some(store);
                    self.invalidate();
                    self.last_error.clear();
                }
                Err(error) => {
                    self.proxy_counter_available = false;
                    self.last_error = error.clone();
                    return Err(error);
                }
            }
        }
        Ok(())
    }
}

impl TrafficMonitor {
    pub fn new(path: PathBuf) -> Self {
        Self {
            // Loading is deliberately lazy: a missing USB must not establish
            // an empty history that later overwrites the newly mounted disk.
            state: Arc::new(Mutex::new(MonitorState::default())),
            path,
            admission: Arc::new(tokio::sync::Semaphore::new(2)),
            next_sample: Arc::new(AtomicU64::new(0)),
        }
    }

    #[cfg(test)]
    pub fn record(&self, sample: TelemetrySample) {
        self.record_on_storage(sample, storage_lease(&self.path));
    }

    #[cfg(test)]
    fn record_on_storage(&self, sample: TelemetrySample, storage: Result<StorageLease, String>) {
        self.record_ordered_on_storage(sample, storage, None);
    }

    fn sample_stamp(&self) -> SampleStamp {
        SampleStamp {
            sequence: self.next_sample.fetch_add(1, Ordering::Relaxed),
            monotonic: Instant::now(),
            at_unix: unix_now(),
        }
    }

    fn record_ordered_on_storage(
        &self,
        sample: TelemetrySample,
        storage: Result<StorageLease, String>,
        stamp: Option<SampleStamp>,
    ) {
        let now = sample.at_unix;
        let mut state = self.state.lock().unwrap();
        let mut confirmed_clock = false;
        if let Some(stamp) = stamp {
            if let Some(previous) = state.last_dispatch {
                if stamp.sequence <= previous.sequence || stamp.monotonic < previous.monotonic {
                    // A delayed job is not an NTP correction and must never
                    // replace either accepted counters or availability.
                    return;
                }
                confirmed_clock = true;
            }
            // Keep the first ordered observation even if persisted wall time
            // is in the future. A second ordered observation can then safely
            // establish a new baseline after a restart plus clock correction.
            state.last_dispatch = Some(stamp);
        }
        // Order is independent of storage identity. Reject an old job before
        // it can replace a newer mount lease or clear a newer error state.
        if state.prepare(storage).is_err() {
            return;
        }
        state.invalidate();
        let proxy_counter_available = sample.proxy.is_some();
        if let Err(error) = state
            .store
            .as_mut()
            .unwrap()
            .record_clock_adjusted(sample, confirmed_clock)
        {
            // In particular, a delayed older sample must not replace the
            // accepted baseline or its counter-availability state.
            state.last_error = error;
            return;
        }
        state.proxy_counter_available = proxy_counter_available;
        state.last_error = state
            .store
            .as_mut()
            .unwrap()
            .flush_if_due(now)
            .err()
            .unwrap_or_default();
    }

    pub fn summary(&self, period: &str, month: Option<&str>) -> Result<Value, String> {
        let mut state = self.state.lock().unwrap();
        state.prepare(storage_lease(&self.path))?;
        let now = unix_now();
        if let Some(cached) = state.summaries.iter().find(|cached| {
            cached.generation == state.generation
                && cached.time_window == now / 30
                && cached.period == period
                && cached.month.as_deref() == month
        }) {
            return Ok(cached.value.clone());
        }
        let store = state.store.as_ref().unwrap();
        let mut view = store.summary(now, period, month)?;
        view["storage_error"] = Value::String(state.last_error.clone());
        view["storage_path"] = Value::String(self.path.to_string_lossy().into_owned());
        view["storage_policy"] = Value::String("统计文件位置按服务启动时的数据目录固定；更改数据目录后重启服务生效。存储盘断开时暂停读写，恢复后重新读取该盘历史；未持久化且无法由累计计数恢复的区间会缺失。".into());
        view["proxy_scope"] = Value::String("proxy_only".into());
        view["proxy_description"] = Value::String("仅通过代理节点的连接，不含 DIRECT".into());
        view["proxy_counter_available"] = Value::Bool(state.proxy_counter_available);
        view["summary_generated_at_unix"] = now.into();
        view["wan_scope"] =
            Value::String("默认 WAN 出口网卡累计字节，包含路由器自身通信；不等同运营商账单".into());
        if state.summaries.len() >= 4 {
            state.summaries.pop_front();
        }
        let generation = state.generation;
        state.summaries.push_back(CachedSummary {
            generation,
            time_window: now / 30,
            period: period.into(),
            month: month.map(str::to_owned),
            value: view.clone(),
        });
        Ok(view)
    }

    pub async fn summary_async(&self, period: &str, month: Option<&str>) -> Result<Value, String> {
        let permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| "流量存储正忙，请稍后重试".to_string())?;
        let monitor = self.clone();
        let period = period.to_owned();
        let month = month.map(str::to_owned);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            monitor.summary(&period, month.as_deref())
        })
        .await
        .map_err(|_| "流量历史读取任务失败".to_string())?
    }

    pub fn flush(&self) {
        self.flush_on_storage(storage_lease(&self.path));
    }

    pub async fn flush_async(&self) -> Result<(), String> {
        let permit = self
            .admission
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| "流量存储任务已停止".to_string())?;
        let monitor = self.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            monitor.flush();
            let error = monitor.state.lock().unwrap().last_error.clone();
            if error.is_empty() {
                Ok(())
            } else {
                Err(error)
            }
        })
        .await
        .map_err(|_| "流量历史落盘任务失败".to_string())?
    }

    fn flush_on_storage(&self, storage: Result<StorageLease, String>) {
        let mut state = self.state.lock().unwrap();
        if state.prepare(storage).is_err() {
            return;
        }
        state.invalidate();
        state.last_error = state
            .store
            .as_mut()
            .unwrap()
            .flush()
            .err()
            .unwrap_or_default();
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn wan_from_route(raw: &str) -> Option<String> {
    raw.lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() < 8 || fields[1] != "00000000" || fields[7] != "00000000" {
                return None;
            }
            let name = fields[0];
            let flags = u32::from_str_radix(fields[3], 16).ok()?;
            if flags & 1 == 0
                || name == "lo"
                || name.len() > 15
                || !name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.:-".contains(&c))
            {
                return None;
            }
            Some((fields[6].parse::<u32>().ok()?, name.to_string()))
        })
        .min_by_key(|row| row.0)
        .map(|row| row.1)
}

fn read_wan() -> Option<(String, Counters)> {
    let interface = wan_from_route(&std::fs::read_to_string("/proc/net/route").ok()?)?;
    let root = PathBuf::from("/sys/class/net").join(&interface);
    let read = |field: &str| {
        std::fs::read_to_string(root.join(field))
            .ok()?
            .trim()
            .parse::<u64>()
            .ok()
    };
    let generation = read("ifindex")?;
    Some((
        format!("{interface}:{generation}"),
        Counters {
            upload_bytes: read("statistics/tx_bytes")?,
            download_bytes: read("statistics/rx_bytes")?,
        },
    ))
}

pub async fn sample(manager: &MihomoManager) {
    let stamp = manager.traffic.sample_stamp();
    let core = tokio::time::timeout(Duration::from_secs(5), manager.traffic_counters())
        .await
        .ok()
        .and_then(Result::ok);
    record_sample_async(&manager.traffic, core, stamp).await;
}

pub async fn sample_before_stop(manager: &MihomoManager) {
    let stamp = manager.traffic.sample_stamp();
    let core = tokio::time::timeout(Duration::from_secs(3), manager.traffic_counters_unlocked())
        .await
        .ok()
        .and_then(Result::ok);
    record_sample_async(&manager.traffic, core, stamp).await;
}

async fn record_sample_async(
    monitor: &TrafficMonitor,
    core: Option<(String, Counters)>,
    stamp: SampleStamp,
) {
    let Ok(permit) = monitor.admission.clone().acquire_owned().await else {
        return;
    };
    let monitor = monitor.clone();
    // Keep the time attached to the counter read, not to whichever time the
    // blocking pool later schedules this job. TrafficStore rejects old times.
    if tokio::task::spawn_blocking(move || {
        let _permit = permit;
        record_sample_with_stamp(&monitor, core, stamp.at_unix, Some(stamp));
    })
    .await
    .is_err()
    {
        eprintln!("[traffic] sampling storage task failed");
    }
}

#[cfg(test)]
fn record_sample(monitor: &TrafficMonitor, core: Option<(String, Counters)>, at_unix: u64) {
    record_sample_with_stamp(monitor, core, at_unix, None);
}

fn cached_boot_id() -> &'static str {
    static BOOT_ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    BOOT_ID
        .get_or_init(|| {
            std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .unwrap_or_default()
                .trim()
                .to_string()
        })
        .as_str()
}

fn record_sample_with_stamp(
    monitor: &TrafficMonitor,
    core: Option<(String, Counters)>,
    at_unix: u64,
    stamp: Option<SampleStamp>,
) {
    let boot_id = cached_boot_id();
    if boot_id.is_empty() {
        return;
    }
    let wan = read_wan();
    let sample = TelemetrySample {
        at_unix,
        boot_id: boot_id.to_owned(),
        core_session: core.as_ref().map(|value| value.0.clone()),
        proxy: core.map(|value| value.1),
        wan_interface: wan.as_ref().map(|value| value.0.clone()),
        wan: wan.map(|value| value.1),
    };
    monitor.record_ordered_on_storage(sample, storage_lease(&monitor.path), stamp);
}

pub async fn run_sampler(manager: Arc<MihomoManager>) {
    let mut timer = tokio::time::interval(Duration::from_secs(30));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        timer.tick().await;
        sample(&manager).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delayed_sample_cannot_switch_back_to_an_older_mount_lease() {
        let path = temp("ordered-mount");
        let old_path = temp("ordered-old-mount");
        let monitor = TrafficMonitor::new(path.clone());
        let now = 1_800_043_200;
        let mono = Instant::now();
        monitor.record_ordered_on_storage(
            telemetry(now, 100),
            lease(&path, "new-disk"),
            Some(SampleStamp {
                sequence: 2,
                monotonic: mono + Duration::from_secs(30),
                at_unix: now,
            }),
        );
        monitor.record_ordered_on_storage(
            telemetry(now - 30, 50),
            lease(&old_path, "old-disk"),
            Some(SampleStamp {
                sequence: 1,
                monotonic: mono,
                at_unix: now - 30,
            }),
        );
        assert_eq!(
            monitor
                .state
                .lock()
                .unwrap()
                .storage
                .as_ref()
                .unwrap()
                .identity,
            "new-disk"
        );
        monitor.record_ordered_on_storage(
            telemetry(now + 30, 200),
            lease(&path, "new-disk"),
            Some(SampleStamp {
                sequence: 3,
                monotonic: mono + Duration::from_secs(60),
                at_unix: now + 30,
            }),
        );
        assert_eq!(uploaded(&monitor, now + 30), 100);
        assert!(!old_path.exists());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn monotonic_order_distinguishes_ntp_rollback_from_delayed_jobs() {
        let path = temp("ntp-order");
        let monitor = TrafficMonitor::new(path.clone());
        let now = 1_800_043_200;
        let monotonic = Instant::now();
        let stamp = |sequence, seconds, at_unix| {
            Some(SampleStamp {
                sequence,
                monotonic: monotonic + Duration::from_secs(seconds),
                at_unix,
            })
        };
        monitor.record_ordered_on_storage(
            telemetry(now, 100),
            lease(&path, "disk"),
            stamp(1, 0, now),
        );
        monitor.record_ordered_on_storage(
            telemetry(now + 30, 200),
            lease(&path, "disk"),
            stamp(2, 30, now + 30),
        );
        monitor.record_ordered_on_storage(
            telemetry(now - 3600, 300),
            lease(&path, "disk"),
            stamp(4, 90, now - 3600),
        );
        let mut stale = telemetry(now + 60, 250);
        stale.proxy = None;
        monitor.record_ordered_on_storage(stale, lease(&path, "disk"), stamp(3, 60, now + 60));
        assert!(monitor.state.lock().unwrap().proxy_counter_available);
        monitor.record_ordered_on_storage(
            telemetry(now - 3570, 350),
            lease(&path, "disk"),
            stamp(5, 120, now - 3570),
        );
        let state = monitor.state.lock().unwrap();
        let view = state
            .store
            .as_ref()
            .unwrap()
            .summary(now + 60, "7day", None)
            .unwrap();
        assert_eq!(view["proxy"]["upload_bytes"], 150);
        assert_eq!(view["last_sample_unix"], now - 3570);
        assert_eq!(view["clock_adjustments"], 1);
        assert_eq!(view["partial"], true);
        drop(state);
        monitor.flush_on_storage(lease(&path, "disk"));
        let loaded = TrafficStore::load(&path)
            .unwrap()
            .summary(now + 60, "7day", None)
            .unwrap();
        assert_eq!(loaded["clock_adjustments"], 1);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn persisted_future_clock_rebases_only_after_two_ordered_observations() {
        let path = temp("persisted-ntp");
        let now = 1_800_043_200;
        seed(&path, now + 3600, 100, 200);
        let monitor = TrafficMonitor::new(path.clone());
        let mono = Instant::now();
        monitor.record_ordered_on_storage(
            telemetry(now, 250),
            lease(&path, "disk"),
            Some(SampleStamp {
                sequence: 1,
                monotonic: mono,
                at_unix: now,
            }),
        );
        assert!(monitor
            .state
            .lock()
            .unwrap()
            .last_error
            .contains("时间倒退"));
        monitor.record_ordered_on_storage(
            telemetry(now + 30, 300),
            lease(&path, "disk"),
            Some(SampleStamp {
                sequence: 2,
                monotonic: mono + Duration::from_secs(30),
                at_unix: now + 30,
            }),
        );
        let state = monitor.state.lock().unwrap();
        assert!(state.last_error.is_empty());
        assert_eq!(
            state
                .store
                .as_ref()
                .unwrap()
                .summary(now + 30, "7day", None)
                .unwrap()["clock_adjustments"],
            1
        );
        drop(state);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[tokio::test]
    async fn read_admission_is_bounded_and_generation_cache_is_invalidated() {
        let path = temp("bounded-cache");
        let monitor = TrafficMonitor::new(path.clone());
        let permits = monitor
            .admission
            .clone()
            .acquire_many_owned(2)
            .await
            .unwrap();
        assert!(tokio::time::timeout(
            Duration::from_millis(100),
            monitor.summary_async("day", None)
        )
        .await
        .unwrap()
        .is_err());
        assert!(monitor.state.lock().unwrap().store.is_none());
        drop(permits);
        monitor.record(telemetry(unix_now(), 100));
        monitor.summary_async("day", None).await.unwrap();
        monitor.summary_async("day", None).await.unwrap();
        assert_eq!(monitor.state.lock().unwrap().summaries.len(), 1);
        monitor.record(telemetry(unix_now() + 30, 200));
        assert!(monitor.state.lock().unwrap().summaries.is_empty());
        monitor.summary_async("day", None).await.unwrap();
        monitor
            .state
            .lock()
            .unwrap()
            .prepare(Err("detached".into()))
            .unwrap_err();
        assert!(
            monitor.state.lock().unwrap().summaries.is_empty(),
            "cached history must not bypass mount validation"
        );
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn delayed_sample_keeps_dispatch_time_and_cannot_replace_newer_counter_baseline() {
        let path = temp("delayed-sample");
        let monitor = TrafficMonitor::new(path.clone());
        let now = unix_now();
        let counters = |value| {
            Some((
                "same-core".to_string(),
                Counters {
                    upload_bytes: value,
                    download_bytes: 0,
                },
            ))
        };
        record_sample(&monitor, counters(100), now);
        record_sample(&monitor, counters(300), now + 60);
        // Simulate the earlier blocking-pool job completing after a newer one.
        record_sample(&monitor, counters(200), now + 30);
        record_sample(&monitor, None, now + 31);
        {
            let state = monitor.state.lock().unwrap();
            assert!(
                state.proxy_counter_available,
                "rejected old sample must not overwrite current availability"
            );
            let view = state
                .store
                .as_ref()
                .unwrap()
                .summary(now + 60, "7day", None)
                .unwrap();
            assert_eq!(view["last_sample_unix"], now + 60);
            assert_eq!(view["proxy"]["upload_bytes"], 200);
        }
        record_sample(&monitor, counters(400), now + 90);
        {
            let state = monitor.state.lock().unwrap();
            let view = state
                .store
                .as_ref()
                .unwrap()
                .summary(now + 90, "7day", None)
                .unwrap();
            assert_eq!(
                view["last_sample_unix"],
                now + 90,
                "sample keeps the pre-dispatch timestamp"
            );
            assert_eq!(
                view["proxy"]["upload_bytes"], 300,
                "late stale counters must not cause reset/double counting"
            );
        }
        monitor.flush();
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn slow_monitor_storage_does_not_block_async_timers() {
        let path = temp("async-isolation");
        let monitor = TrafficMonitor::new(path.clone());
        let worker_monitor = monitor.clone();
        let (locked, ready) = std::sync::mpsc::channel();
        let (release, wait_release) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _storage = worker_monitor.state.lock().unwrap();
            locked.send(()).unwrap();
            let _ = wait_release.recv_timeout(Duration::from_secs(2));
        });
        ready.recv_timeout(Duration::from_secs(1)).unwrap();
        let reader = monitor.clone();
        let pending = tokio::spawn(async move { reader.summary_async("day", None).await });
        tokio::time::timeout(
            Duration::from_millis(150),
            tokio::time::sleep(Duration::from_millis(20)),
        )
        .await
        .expect("traffic disk wait must not occupy the async worker");
        assert!(!pending.is_finished());
        release.send(()).unwrap();
        worker.join().unwrap();
        pending.await.unwrap().unwrap();
        monitor.flush_async().await.unwrap();
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    fn temp(label: &str) -> PathBuf {
        std::env::temp_dir()
            .join(format!(
                "traffic-runtime-{label}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ))
            .join("history.json")
    }

    fn lease(path: &Path, identity: &str) -> Result<StorageLease, String> {
        Ok(StorageLease {
            identity: identity.into(),
            path: path.into(),
            _anchor: None,
        })
    }

    fn telemetry(at_unix: u64, bytes: u64) -> TelemetrySample {
        TelemetrySample {
            at_unix,
            boot_id: "boot-a".into(),
            core_session: Some("core-a".into()),
            proxy: Some(Counters {
                upload_bytes: bytes,
                download_bytes: bytes * 2,
            }),
            wan_interface: Some("ppp0:3".into()),
            wan: Some(Counters {
                upload_bytes: bytes * 2,
                download_bytes: bytes * 4,
            }),
        }
    }

    fn seed(path: &Path, at: u64, first: u64, last: u64) {
        let mut store = TrafficStore::load(path).unwrap();
        store.record(telemetry(at, first)).unwrap();
        store.record(telemetry(at + 30, last)).unwrap();
        store.flush().unwrap();
    }

    fn uploaded(monitor: &TrafficMonitor, now: u64) -> u64 {
        monitor
            .state
            .lock()
            .unwrap()
            .store
            .as_ref()
            .unwrap()
            .summary(now, "day", None)
            .unwrap()["proxy"]["upload_bytes"]
            .as_u64()
            .unwrap()
    }

    #[test]
    fn first_mount_loads_existing_history_instead_of_overwriting_it() {
        let path = temp("late-mount");
        let monitor = TrafficMonitor::new(path.clone());
        let now = 1_796_371_200;
        assert!(monitor.state.lock().unwrap().store.is_none());
        monitor.record_on_storage(telemetry(now, 100), Err("not mounted".into()));
        assert!(!path.exists());
        seed(&path, now, 100, 200);
        monitor.record_on_storage(telemetry(now + 60, 300), lease(&path, "disk-a"));
        assert_eq!(uploaded(&monitor, now + 60), 200);
        monitor.flush_on_storage(lease(&path, "disk-a"));
        let loaded = TrafficStore::load(&path)
            .unwrap()
            .summary(now + 60, "day", None)
            .unwrap();
        assert_eq!(loaded["proxy"]["upload_bytes"], 200);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn fresh_summary_waits_for_sampling_and_missing_proxy_counters_are_explicit() {
        let path = temp("empty-summary");
        let monitor = TrafficMonitor::new(path.clone());
        let empty = monitor.summary("day", None).unwrap();
        assert_eq!(empty["last_sample_unix"], Value::Null);
        assert_eq!(empty["observed_since_unix"], Value::Null);
        assert_eq!(empty["proxy_counter_available"], false);
        assert_eq!(empty["proxy"]["coverage_seconds"], 0);
        assert_eq!(empty["partial"], true);
        assert_eq!(empty["proxy_scope"], "proxy_only");
        assert!(!path.exists());
        let now = unix_now();
        monitor.record(telemetry(now, 100));
        assert_eq!(
            monitor.summary("day", None).unwrap()["proxy_counter_available"],
            true
        );
        let mut missing = telemetry(now + 30, 200);
        missing.core_session = None;
        missing.proxy = None;
        monitor.record(missing);
        assert_eq!(
            monitor.summary("day", None).unwrap()["proxy_counter_available"],
            false
        );
        monitor.flush();
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn disconnect_discards_unflushed_image_and_reloads_disk_baseline_without_double_counting() {
        let path = temp("reconnect");
        let now = 1_796_371_200;
        seed(&path, now, 100, 200);
        let persisted = std::fs::read(&path).unwrap();
        let monitor = TrafficMonitor::new(path.clone());
        monitor.record_on_storage(telemetry(now + 60, 300), lease(&path, "disk-a"));
        assert_eq!(uploaded(&monitor, now + 60), 200);
        monitor.flush_on_storage(Err("detached".into()));
        assert_eq!(std::fs::read(&path).unwrap(), persisted);
        assert!(monitor.state.lock().unwrap().store.is_none());
        monitor.record_on_storage(telemetry(now + 90, 400), lease(&path, "disk-a"));
        assert_eq!(uploaded(&monitor, now + 90), 300);
        monitor.flush_on_storage(lease(&path, "disk-a"));
        let loaded = TrafficStore::load(&path)
            .unwrap()
            .summary(now + 90, "day", None)
            .unwrap();
        assert_eq!(loaded["proxy"]["upload_bytes"], 300);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn replacement_mount_uses_its_own_history_and_corruption_can_be_repaired_without_reset() {
        let path = temp("replace");
        let other = temp("other");
        let now = 1_796_371_200;
        seed(&path, now, 100, 200);
        seed(&other, now, 100, 700);
        let monitor = TrafficMonitor::new(path.clone());
        monitor.record_on_storage(telemetry(now + 60, 300), lease(&path, "disk-a"));
        std::fs::write(&path, b"not-json").unwrap();
        monitor.record_on_storage(telemetry(now + 90, 800), lease(&path, "disk-b"));
        monitor.flush_on_storage(lease(&path, "disk-b"));
        assert_eq!(std::fs::read(&path).unwrap(), b"not-json");
        assert!(monitor.state.lock().unwrap().last_error.contains("损坏"));
        std::fs::copy(&other, &path).unwrap();
        monitor.record_on_storage(telemetry(now + 90, 800), lease(&path, "disk-b"));
        assert_eq!(uploaded(&monitor, now + 90), 700);
        assert!(monitor.state.lock().unwrap().last_error.is_empty());
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        std::fs::remove_dir_all(other.parent().unwrap()).unwrap();
    }

    #[test]
    fn mount_parser_uses_components_escapes_identity_and_rejects_nested_memory_mounts() {
        let mounts = "20 1 8:1 / /mnt/usb rw - ext4 /dev/sda1 rw\n21 1 8:2 / /mnt/usb2 rw - ext4 /dev/sdb1 rw\n22 20 0:80 / /mnt/usb/cache rw - tmpfs tmpfs rw\n23 1 8:3 / /mnt/USB\\040Drive rw - ext4 /dev/sdc1 rw\n";
        assert_eq!(
            storage_mount(mounts, Path::new("/mnt/usb2/a.json"))
                .unwrap()
                .point,
            PathBuf::from("/mnt/usb2")
        );
        assert!(storage_mount(mounts, Path::new("/mnt/usb3/a.json")).is_none());
        assert!(storage_mount(mounts, Path::new("/mnt/usb/cache/a.json")).is_none());
        assert_eq!(
            storage_mount(mounts, Path::new("/mnt/USB Drive/a.json"))
                .unwrap()
                .point,
            PathBuf::from("/mnt/USB Drive")
        );
        let remounted = mounts.replacen("20 1", "24 1", 1);
        assert_ne!(
            storage_mount(mounts, Path::new("/mnt/usb/a.json")),
            storage_mount(&remounted, Path::new("/mnt/usb/a.json"))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mounted_directory_fd_prevents_writes_to_replaced_mountpoint() {
        use std::os::fd::AsRawFd;
        let path = temp("pinned");
        let root = path.parent().unwrap();
        std::fs::create_dir_all(root).unwrap();
        let anchor = File::open(root).unwrap();
        let anchored =
            PathBuf::from(format!("/proc/self/fd/{}", anchor.as_raw_fd())).join("history.json");
        let monitor = TrafficMonitor::new(path.clone());
        let now = 1_796_371_200;
        monitor.record_on_storage(
            telemetry(now, 100),
            Ok(StorageLease {
                identity: "disk-a".into(),
                path: anchored,
                _anchor: Some(anchor),
            }),
        );
        monitor.record_on_storage(telemetry(now + 30, 200), lease(&path, "disk-a"));
        let moved = root.with_extension("detached");
        std::fs::rename(root, &moved).unwrap();
        std::fs::create_dir_all(root).unwrap();
        monitor.flush_on_storage(lease(&path, "disk-a"));
        assert!(!path.exists());
        assert!(moved.join("history.json").exists());
        drop(monitor);
        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_dir_all(moved).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlink_inside_storage_and_parent_traversal_are_rejected() {
        use std::os::unix::fs::symlink;
        let path = temp("symlink");
        let root = path.parent().unwrap();
        std::fs::create_dir_all(root).unwrap();
        symlink("/tmp", root.join("link")).unwrap();
        assert!(reject_symlink_components(root, Path::new("link/history.json")).is_err());
        assert!(storage_lease(Path::new("/mnt/usb/../history.json")).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn wan_chooses_active_lowest_metric_default_route() {
        let routes = "Iface Destination Gateway Flags RefCnt Use Metric Mask\neth1 00000000 01010101 0003 0 0 100 00000000\nppp0 00000000 00000000 0001 0 0 0 00000000\nbr0 0005A8C0 00000000 0001 0 0 0 00FFFFFF\n";
        assert_eq!(wan_from_route(routes).as_deref(), Some("ppp0"));
        assert_eq!(
            wan_from_route("header\n../../tmp 00000000 00000000 0001 0 0 0 00000000\n"),
            None
        );
    }
}
