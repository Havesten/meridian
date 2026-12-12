//! Persistent sampled accounting. Proxy counters exclude DIRECT traffic.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use time::{Date, Month, OffsetDateTime};

const DAY: u64 = 86_400;
const OFFSET: u64 = 28_800;
const MAX_SAMPLE_GAP: u64 = 90;
const FLUSH_SECONDS: u64 = 900;
const FORMAT_VERSION: u32 = 2;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Counters {
    pub upload_bytes: u64,
    pub download_bytes: u64,
}
impl Counters {
    fn add(&mut self, other: Self) {
        self.upload_bytes = self.upload_bytes.saturating_add(other.upload_bytes);
        self.download_bytes = self.download_bytes.saturating_add(other.download_bytes);
    }
    fn delta(self, previous: Self) -> Option<Self> {
        Some(Self {
            upload_bytes: self.upload_bytes.checked_sub(previous.upload_bytes)?,
            download_bytes: self.download_bytes.checked_sub(previous.download_bytes)?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct TelemetrySample {
    pub at_unix: u64,
    pub boot_id: String,
    /// A stable boot_id + core PID + process start time. None when not running.
    pub core_session: Option<String>,
    pub proxy: Option<Counters>,
    pub wan_interface: Option<String>,
    pub wan: Option<Counters>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Accounting {
    #[serde(default)]
    bytes: Counters,
    #[serde(default)]
    coverage_seconds: u64,
    #[serde(default)]
    partial: bool,
    #[serde(default)]
    estimated_boundary: bool,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Bucket {
    proxy: Accounting,
    wan: Accounting,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Baseline {
    at_unix: u64,
    identity: String,
    counters: Counters,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Stored {
    version: u32,
    observed_since_unix: Option<u64>,
    last_sample_unix: Option<u64>,
    proxy_baseline: Option<Baseline>,
    wan_baseline: Option<Baseline>,
    #[serde(default)]
    clock_adjustments: u64,
    days: BTreeMap<u64, Bucket>,
}
impl Default for Stored {
    fn default() -> Self {
        Self {
            version: FORMAT_VERSION,
            observed_since_unix: None,
            last_sample_unix: None,
            proxy_baseline: None,
            wan_baseline: None,
            clock_adjustments: 0,
            days: BTreeMap::new(),
        }
    }
}

pub struct TrafficStore {
    path: PathBuf,
    stored: Stored,
    dirty: bool,
    last_flush_unix: Option<u64>,
}

fn day_index(at: u64) -> u64 {
    at.saturating_add(OFFSET) / DAY
}
fn day_start(day: u64) -> u64 {
    day.saturating_mul(DAY).saturating_sub(OFFSET)
}
fn account(bucket: &mut Bucket, proxy: bool) -> &mut Accounting {
    if proxy {
        &mut bucket.proxy
    } else {
        &mut bucket.wan
    }
}
fn date_at(at: u64) -> Result<Date, String> {
    let at = i64::try_from(at).map_err(|_| "流量时间超出范围")?;
    OffsetDateTime::from_unix_timestamp(at.checked_add(OFFSET as i64).ok_or("流量时间超出范围")?)
        .map(|d| d.date())
        .map_err(|_| "流量时间超出范围".into())
}
fn month_name(at: u64) -> Result<String, String> {
    let d = date_at(at)?;
    Ok(format!("{:04}-{:02}", d.year(), d.month() as u8))
}
fn month_range(name: &str) -> Result<(u64, u64), String> {
    if name.len() != 7
        || name.as_bytes()[4] != b'-'
        || !name
            .bytes()
            .enumerate()
            .all(|(i, b)| i == 4 || b.is_ascii_digit())
    {
        return Err("月份格式应为 YYYY-MM".into());
    }
    let year: i32 = name[..4].parse().map_err(|_| "月份无效")?;
    let month: u8 = name[5..].parse().map_err(|_| "月份无效")?;
    if !(1970..=9998).contains(&year) {
        return Err("月份超出范围".into());
    }
    let start = Date::from_calendar_date(year, Month::try_from(month).map_err(|_| "月份无效")?, 1)
        .map_err(|_| "月份无效")?;
    let end = Date::from_calendar_date(
        if month == 12 { year + 1 } else { year },
        Month::try_from(if month == 12 { 1 } else { month + 1 }).unwrap(),
        1,
    )
    .map_err(|_| "月份无效")?;
    let to_unix = |d: Date| {
        u64::try_from(d.midnight().assume_utc().unix_timestamp() - OFFSET as i64)
            .map_err(|_| "月份超出范围".to_string())
    };
    Ok((to_unix(start)?, to_unix(end)?))
}

impl TrafficStore {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        let stored = match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Stored::default(),
            Err(_) => return Err("无法读取流量历史文件，保留原文件".into()),
            Ok(metadata) => {
                if !metadata.is_file()
                    || metadata.file_type().is_symlink()
                    || metadata.len() > 64 * 1024 * 1024
                {
                    return Err("流量历史文件不安全或过大，保留原文件".into());
                }
                let mut bytes = Vec::new();
                fs::File::open(&path)
                    .and_then(|f| f.take(64 * 1024 * 1024 + 1).read_to_end(&mut bytes))
                    .map_err(|_| "无法读取流量历史文件，保留原文件")?;
                let data: Stored = serde_json::from_slice(&bytes)
                    .map_err(|_| "流量历史损坏，保留原文件并停止写入")?;
                if data.version != FORMAT_VERSION
                    || data.days.len() > 40_000
                    || data
                        .observed_since_unix
                        .zip(data.last_sample_unix)
                        .is_some_and(|(first, last)| first > last)
                    || data
                        .proxy_baseline
                        .as_ref()
                        .is_some_and(|b| Some(b.at_unix) > data.last_sample_unix)
                    || data
                        .wan_baseline
                        .as_ref()
                        .is_some_and(|b| Some(b.at_unix) > data.last_sample_unix)
                {
                    return Err("流量历史格式或版本无效，保留原文件".into());
                }
                data
            }
        };
        let last_flush_unix = stored.last_sample_unix;
        Ok(Self {
            path,
            stored,
            dirty: false,
            last_flush_unix,
        })
    }

    #[cfg(test)]
    pub fn record(&mut self, sample: TelemetrySample) -> Result<(), String> {
        self.record_clock_adjusted(sample, false)
    }

    /// Only the monitor's strictly ordered monotonic dispatch stamps may
    /// confirm a wall-clock correction. Plain callers still reject old data.
    pub(crate) fn record_clock_adjusted(
        &mut self,
        sample: TelemetrySample,
        confirmed_clock: bool,
    ) -> Result<(), String> {
        date_at(sample.at_unix)?;
        if sample.boot_id.is_empty()
            || sample.boot_id.len() > 128
            || sample
                .core_session
                .as_ref()
                .is_some_and(|v| v.is_empty() || v.len() > 256)
            || sample
                .wan_interface
                .as_ref()
                .is_some_and(|v| v.is_empty() || v.len() > 64)
        {
            return Err("流量采样标识无效".into());
        }
        if self
            .stored
            .last_sample_unix
            .is_some_and(|last| sample.at_unix < last)
        {
            if !confirmed_clock {
                return Err("采样时间倒退，等待系统时间恢复后继续统计".into());
            }
            // Counter continuity across a wall-clock jump cannot be assigned
            // to a trustworthy interval. Keep recorded history, establish new
            // baselines and explicitly mark the corrected day incomplete.
            self.stored.proxy_baseline = None;
            self.stored.wan_baseline = None;
            self.stored.last_sample_unix = None;
            self.stored.observed_since_unix = self
                .stored
                .observed_since_unix
                .map(|first| first.min(sample.at_unix));
            self.stored.clock_adjustments = self.stored.clock_adjustments.saturating_add(1);
            self.last_flush_unix = Some(sample.at_unix.saturating_sub(FLUSH_SECONDS));
        }
        if self.stored.last_sample_unix == Some(sample.at_unix) {
            return Ok(());
        }
        let proxy = sample.core_session.as_ref().and_then(|session| {
            sample.proxy.map(|counters| Baseline {
                at_unix: sample.at_unix,
                identity: format!("{}:{}", sample.boot_id, session),
                counters,
            })
        });
        let wan = sample.wan_interface.as_ref().and_then(|iface| {
            sample.wan.map(|counters| Baseline {
                at_unix: sample.at_unix,
                identity: format!("{}:{}", sample.boot_id, iface),
                counters,
            })
        });
        let old_proxy = self.stored.proxy_baseline.take();
        let old_wan = self.stored.wan_baseline.take();
        let proxy_changed = self.record_scope(old_proxy.as_ref(), proxy.as_ref(), sample.at_unix, true);
        let wan_changed = self.record_scope(old_wan.as_ref(), wan.as_ref(), sample.at_unix, false);
        let first_sample = self.stored.observed_since_unix.is_none();
        self.stored.proxy_baseline = proxy;
        self.stored.wan_baseline = wan;
        self.stored
            .observed_since_unix
            .get_or_insert(sample.at_unix);
        self.stored.last_sample_unix = Some(sample.at_unix);
        self.last_flush_unix.get_or_insert(sample.at_unix);
        if first_sample || proxy_changed || wan_changed {
            self.dirty = true;
        }
        Ok(())
    }

    fn record_scope(
        &mut self,
        previous: Option<&Baseline>,
        current: Option<&Baseline>,
        now: u64,
        proxy: bool,
    ) -> bool {
        let current_day = day_index(now);
        let Some((previous, current)) = previous.zip(current) else {
            account(self.stored.days.entry(current_day).or_default(), proxy).partial = true;
            return true;
        };
        let elapsed = now.saturating_sub(previous.at_unix);
        if previous.identity != current.identity {
            account(self.stored.days.entry(current_day).or_default(), proxy).partial = true;
            return true;
        }
        let Some(delta) = current.counters.delta(previous.counters) else {
            account(self.stored.days.entry(current_day).or_default(), proxy).partial = true;
            return true;
        };
        if elapsed == 0 {
            return false;
        }
        let has_bytes = delta.upload_bytes > 0 || delta.download_bytes > 0;
        if elapsed > MAX_SAMPLE_GAP {
            let item = account(self.stored.days.entry(current_day).or_default(), proxy);
            item.bytes.add(delta);
            item.partial = true;
            return true;
        }
        if day_index(previous.at_unix) == current_day {
            let item = account(self.stored.days.entry(current_day).or_default(), proxy);
            item.bytes.add(delta);
            item.coverage_seconds = item.coverage_seconds.saturating_add(elapsed);
            return has_bytes;
        }
        // At most one day boundary for a normal 15/30s sample. Attribution is an
        // estimate from interval length, explicitly exposed in summary.
        let boundary = day_start(current_day);
        let before = boundary.saturating_sub(previous.at_unix);
        let after = now.saturating_sub(boundary);
        let before_bytes = Counters {
            upload_bytes: ((delta.upload_bytes as u128 * before as u128) / elapsed as u128) as u64,
            download_bytes: ((delta.download_bytes as u128 * before as u128) / elapsed as u128)
                as u64,
        };
        let after_bytes = Counters {
            upload_bytes: delta.upload_bytes - before_bytes.upload_bytes,
            download_bytes: delta.download_bytes - before_bytes.download_bytes,
        };
        let item = account(
            self.stored
                .days
                .entry(day_index(previous.at_unix))
                .or_default(),
            proxy,
        );
        item.bytes.add(before_bytes);
        item.coverage_seconds = item.coverage_seconds.saturating_add(before);
        item.estimated_boundary = true;
        let item = account(self.stored.days.entry(current_day).or_default(), proxy);
        item.bytes.add(after_bytes);
        item.coverage_seconds = item.coverage_seconds.saturating_add(after);
        item.estimated_boundary = true;
        true
    }

    pub fn flush_if_due(&mut self, now_unix: u64) -> Result<bool, String> {
        if self.dirty
            && self
                .last_flush_unix
                .is_none_or(|last| now_unix.saturating_sub(last) >= FLUSH_SECONDS)
        {
            self.flush()?;
            self.last_flush_unix = Some(now_unix);
            Ok(true)
        } else {
            Ok(false)
        }
    }
    /// Call on graceful service shutdown as well as flush_if_due every sample.
    pub fn flush(&mut self) -> Result<(), String> {
        if !self.dirty {
            return Ok(());
        }
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent).map_err(|_| "创建流量历史目录失败")?;
        if fs::symlink_metadata(&self.path)
            .is_ok_and(|m| !m.is_file() || m.file_type().is_symlink())
        {
            return Err("流量历史目标不安全，停止写入".into());
        }
        static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let temporary = self
            .path
            .with_extension(format!("json.{}.{}.new", std::process::id(), seq));
        let _ = fs::remove_file(&temporary);
        let bytes = serde_json::to_vec(&self.stored).map_err(|_| "流量历史序列化失败")?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temporary)
            .map_err(|_| "创建流量历史临时文件失败，保留原文件")?;
        let result = (|| {
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, &self.path)?;
            #[cfg(unix)]
            fs::File::open(parent)?.sync_all()?;
            Ok::<(), std::io::Error>(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
            return Err("流量历史写入或同步失败，请检查存储；不会清空历史".into());
        }
        self.dirty = false;
        Ok(())
    }

    pub fn summary(
        &self,
        now_unix: u64,
        period: &str,
        month: Option<&str>,
    ) -> Result<Value, String> {
        let current_month = month_name(now_unix)?;
        let selected = month.unwrap_or(&current_month);
        let (start, end) = match period {
            "day" => (
                day_start(day_index(now_unix)),
                day_start(day_index(now_unix) + 1),
            ),
            "7day" => (
                day_start(day_index(now_unix).saturating_sub(6)),
                day_start(day_index(now_unix) + 1),
            ),
            "month" => month_range(selected)?,
            _ => return Err("统计周期应为 day、7day 或 month".into()),
        };
        let expected = now_unix.min(end).saturating_sub(start);
        let has_observations = self
            .stored
            .observed_since_unix
            .is_some_and(|first| first < end)
            && self
                .stored
                .last_sample_unix
                .is_some_and(|last| last >= start);
        let mut proxy = Accounting::default();
        let mut wan = Accounting::default();
        for (day, bucket) in self
            .stored
            .days
            .range(day_index(start)..day_index(end.saturating_sub(1)) + 1)
        {
            let _ = day;
            for (to, from) in [(&mut proxy, &bucket.proxy), (&mut wan, &bucket.wan)] {
                to.bytes.add(from.bytes);
                to.coverage_seconds = to.coverage_seconds.saturating_add(from.coverage_seconds);
                to.partial |= from.partial;
                to.estimated_boundary |= from.estimated_boundary;
            }
        }
        let view = |value: &Accounting| {
            let total = value.bytes.upload_bytes as u128 + value.bytes.download_bytes as u128;
            let pct = |bytes: u64| {
                if total == 0 {
                    0.0
                } else {
                    bytes as f64 / total as f64 * 100.0
                }
            };
            json!({"upload_bytes":value.bytes.upload_bytes,"download_bytes":value.bytes.download_bytes,"total_bytes":total.min(u64::MAX as u128) as u64,"upload_percent":pct(value.bytes.upload_bytes),"download_percent":pct(value.bytes.download_bytes),"coverage_seconds":value.coverage_seconds,"completeness_percent":if expected==0 {0.0} else {(value.coverage_seconds as f64/expected as f64*100.0).min(100.0)},"partial":!has_observations||value.partial||value.coverage_seconds<expected,"estimated_boundary":value.estimated_boundary})
        };
        let mut months = Vec::new();
        for day in self.stored.days.keys() {
            let name = month_name(day_start(*day).saturating_add(1))?;
            if months.last() != Some(&name) {
                months.push(name);
            }
        }
        Ok(
            json!({"period":period,"month":if period=="month" {Some(selected)}else {None},"timezone":"UTC+08:00","start_unix":start,"end_unix":end,"observed_since_unix":self.stored.observed_since_unix,"last_sample_unix":self.stored.last_sample_unix,"clock_adjustments":self.stored.clock_adjustments,"proxy":view(&proxy),"wan":view(&wan),"months":months,"partial":!has_observations||proxy.partial||wan.partial||proxy.coverage_seconds<expected||wan.coverage_seconds<expected,"expected_seconds":expected,"sample_interval_seconds":30,"proxy_scope":"proxy_only","wan_scope":"WAN接口计数；含路由器自身流量与传输开销","boundary_attribution":"短采样跨日按时间比例估算；超过90秒的间隔全部归当前日并标记不完整；重启或计数回退重新建立基线"}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn temp(label: &str) -> PathBuf {
        std::env::temp_dir()
            .join(format!(
                "traffic-{}-{}-{}",
                label,
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ))
            .join("history.json")
    }
    fn at(value: &str) -> u64 {
        let (year, month, day, hour, minute, second) = (
            value[0..4].parse().unwrap(),
            value[5..7].parse::<u8>().unwrap(),
            value[8..10].parse().unwrap(),
            value[11..13].parse().unwrap(),
            value[14..16].parse().unwrap(),
            value[17..19].parse().unwrap(),
        );
        (Date::from_calendar_date(year, Month::try_from(month).unwrap(), day)
            .unwrap()
            .with_hms(hour, minute, second)
            .unwrap()
            .assume_utc()
            .unix_timestamp()
            - OFFSET as i64) as u64
    }
    fn sample(at_unix: u64, up: u64, down: u64) -> TelemetrySample {
        TelemetrySample {
            at_unix,
            boot_id: "boot-a".into(),
            core_session: Some("core-a".into()),
            proxy: Some(Counters {
                upload_bytes: up,
                download_bytes: down,
            }),
            wan_interface: Some("ppp0".into()),
            wan: Some(Counters {
                upload_bytes: up.saturating_mul(2),
                download_bytes: down.saturating_mul(2),
            }),
        }
    }
    #[test]
    fn cross_midnight_and_month_preserve_totals() {
        let mut store = TrafficStore::load(temp("boundary")).unwrap();
        let before = at("2026-11-30 23:59:45");
        store.record(sample(before, 100, 100)).unwrap();
        store.record(sample(before + 30, 160, 280)).unwrap();
        let nov = store
            .summary(before + 30, "month", Some("2026-11"))
            .unwrap();
        let dec = store
            .summary(before + 30, "month", Some("2026-12"))
            .unwrap();
        assert_eq!(nov["proxy"]["upload_bytes"], 30);
        assert_eq!(dec["proxy"]["upload_bytes"], 30);
        assert_eq!(nov["proxy"]["download_bytes"], 90);
        assert_eq!(dec["proxy"]["download_bytes"], 90);
        assert_eq!(dec["proxy"]["upload_percent"], 25.0);
        assert_eq!(dec["proxy"]["estimated_boundary"], true);
        assert_eq!(dec["months"], json!(["2026-11", "2026-12"]));
        assert_eq!(dec["partial"], false);
        assert_eq!(nov["partial"], true);
    }
    #[test]
    fn reset_boot_core_iface_missing_and_duplicate_never_spike() {
        let mut store = TrafficStore::load(temp("reset")).unwrap();
        let now = at("2026-12-03 12:00:00");
        store.record(sample(now, 1000, 2000)).unwrap();
        store.record(sample(now + 30, 1100, 2200)).unwrap();
        store.record(sample(now + 30, u64::MAX, u64::MAX)).unwrap();
        store.record(sample(now + 60, 1, 2)).unwrap();
        let mut next = sample(now + 90, 99999, 99999);
        next.core_session = Some("core-b".into());
        next.boot_id = "boot-b".into();
        next.wan_interface = Some("eth1".into());
        store.record(next).unwrap();
        let mut missing = sample(now + 120, 0, 0);
        missing.proxy = None;
        missing.wan = None;
        store.record(missing).unwrap();
        store.record(sample(now + 150, 99999, 99999)).unwrap();
        let summary = store.summary(now + 150, "day", None).unwrap();
        assert_eq!(summary["proxy"]["upload_bytes"], 100);
        assert_eq!(summary["wan"]["upload_bytes"], 200);
        assert!(store.record(sample(now, 0, 0)).is_err());
    }
    #[test]
    fn persistent_baselines_continue_without_double_counting() {
        let path = temp("reload");
        let now = at("2026-12-03 12:00:00");
        {
            let mut store = TrafficStore::load(&path).unwrap();
            store.record(sample(now, 100, 200)).unwrap();
            store.record(sample(now + 30, 130, 260)).unwrap();
            assert!(!store.flush_if_due(now + 30).unwrap());
            assert!(store.flush_if_due(now + FLUSH_SECONDS).unwrap());
        }
        let mut store = TrafficStore::load(&path).unwrap();
        store.record(sample(now + 30, 130, 260)).unwrap();
        store.record(sample(now + 60, 160, 320)).unwrap();
        assert_eq!(
            store.summary(now + 60, "day", None).unwrap()["proxy"]["upload_bytes"],
            60
        );
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
    #[test]
    fn long_gap_has_no_invented_coverage_or_old_history() {
        let mut store = TrafficStore::load(temp("gap")).unwrap();
        let now = at("2026-12-01 10:00:00");
        store.record(sample(now, 100, 200)).unwrap();
        store.record(sample(now + DAY, 200, 400)).unwrap();
        let first = store.summary(now + DAY, "month", Some("2026-11")).unwrap();
        assert_eq!(first["proxy"]["total_bytes"], 0);
        assert_eq!(first["partial"], true);
        let today = store.summary(now + DAY, "day", None).unwrap();
        assert_eq!(today["proxy"]["upload_bytes"], 100);
        assert_eq!(today["proxy"]["coverage_seconds"], 0);
        assert_eq!(today["partial"], true);
        assert!(store.summary(now, "month", Some("2026-13")).is_err());
    }
    #[test]
    fn corrupt_history_is_not_overwritten() {
        let path = temp("corrupt");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"not-json").unwrap();
        assert!(TrafficStore::load(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"not-json");
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn rolling_week_zero_percent_and_future_month_are_honest() {
        let mut store = TrafficStore::load(temp("week")).unwrap();
        let now = at("2026-12-03 12:00:00");
        let empty = store.summary(now, "7day", None).unwrap();
        assert_eq!(empty["proxy"]["upload_percent"], 0.0);
        assert_eq!(empty["proxy"]["download_percent"], 0.0);
        assert_eq!(empty["partial"], true);
        store.record(sample(now, 0, 0)).unwrap();
        store.record(sample(now + 30, 20, 80)).unwrap();
        let week = store.summary(now + 30, "7day", None).unwrap();
        assert_eq!(week["proxy"]["total_bytes"], 100);
        assert_eq!(week["proxy"]["upload_percent"], 20.0);
        assert_eq!(week["proxy"]["download_percent"], 80.0);
        assert_eq!(week["start_unix"], day_start(day_index(now) - 6));
        assert_eq!(
            store.summary(now, "month", Some("2027-01")).unwrap()["partial"],
            true
        );
    }
}
