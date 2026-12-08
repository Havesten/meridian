use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CPU_HISTORY_WINDOW_SECS: u64 = 24 * 60 * 60;
const CPU_MAX_SAMPLE_GAP_SECS: u64 = 180;
const CPU_SAMPLE_LIMIT: usize = 1_500;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CpuSample {
    at_unix: u64,
    total_ticks: u64,
    idle_ticks: u64,
}

pub(crate) struct SystemMetrics {
    database_path: Option<PathBuf>,
    cpu_samples: Mutex<VecDeque<CpuSample>>,
    cpu_realtime_sample: Mutex<Option<(Instant, u64, u64)>>,
    last_persisted_at: Mutex<Option<u64>>,
}

impl SystemMetrics {
    pub(crate) fn new(database_path: Option<PathBuf>) -> Self {
        let loaded = database_path.as_deref().and_then(|path| {
            crate::storage::load_json::<Vec<CpuSample>>(path, "system_cpu_history", None)
                .ok()
                .flatten()
        });
        let samples = recent_cpu_samples(loaded.unwrap_or_default(), unix_now());
        Self {
            database_path,
            cpu_samples: Mutex::new(samples),
            cpu_realtime_sample: Mutex::new(None),
            last_persisted_at: Mutex::new(None),
        }
    }

    pub(crate) async fn sample_cpu(&self) {
        let Ok(raw) = fs::read_to_string("/proc/stat") else {
            return;
        };
        let Some((total_ticks, idle_ticks)) = parse_cpu_counters(&raw) else {
            return;
        };
        let now = unix_now();
        let (snapshot, clock_went_back) = {
            let mut samples = self.cpu_samples.lock().unwrap();
            let mut clock_went_back = false;
            if let Some(previous) = samples.back() {
                let time_went_back = now < previous.at_unix;
                let counters_reset =
                    total_ticks < previous.total_ticks || idle_ticks < previous.idle_ticks;
                if time_went_back || counters_reset {
                    samples.clear();
                    clock_went_back = time_went_back;
                } else if now == previous.at_unix {
                    return;
                }
            }
            samples.push_back(CpuSample {
                at_unix: now,
                total_ticks,
                idle_ticks,
            });
            let cutoff = now.saturating_sub(CPU_HISTORY_WINDOW_SECS + CPU_MAX_SAMPLE_GAP_SECS);
            while samples
                .front()
                .is_some_and(|sample| sample.at_unix < cutoff)
            {
                samples.pop_front();
            }
            while samples.len() > CPU_SAMPLE_LIMIT {
                samples.pop_front();
            }
            (samples.iter().cloned().collect::<Vec<_>>(), clock_went_back)
        };
        if clock_went_back {
            *self.last_persisted_at.lock().unwrap() = None;
        }
        let persist = {
            let mut last = self.last_persisted_at.lock().unwrap();
            let persist = last.is_none_or(|at| now.saturating_sub(at) >= 15 * 60);
            if persist {
                *last = Some(now);
            }
            persist
        };
        if persist {
            if let Some(path) = &self.database_path {
                if crate::storage::save_json_async(path, "system_cpu_history", &snapshot)
                    .await
                    .is_err()
                {
                    *self.last_persisted_at.lock().unwrap() = None;
                }
            }
        }
    }

    pub(crate) fn cpu_average_24h(&self) -> Option<f64> {
        let now = unix_now();
        let cutoff = now.saturating_sub(CPU_HISTORY_WINDOW_SECS);
        let samples: Vec<_> = self
            .cpu_samples
            .lock()
            .unwrap()
            .iter()
            .filter(|sample| {
                sample.at_unix >= cutoff.saturating_sub(CPU_MAX_SAMPLE_GAP_SECS)
                    && sample.at_unix <= now
            })
            .cloned()
            .collect();
        let mut weighted_usage = 0.0;
        let mut covered_seconds = 0.0;
        for pair in samples.windows(2) {
            add_cpu_interval(
                &pair[0],
                &pair[1],
                cutoff,
                &mut weighted_usage,
                &mut covered_seconds,
            );
        }
        (covered_seconds > 0.0).then(|| (weighted_usage / covered_seconds * 1000.0).round() / 10.0)
    }

    /// Return the CPU utilization since the previous status request.
    pub(crate) fn cpu_realtime_percent(&self) -> Option<f64> {
        let raw = fs::read_to_string("/proc/stat").ok()?;
        let (total, idle) = parse_cpu_counters(&raw)?;
        let now = Instant::now();
        let mut previous = self.cpu_realtime_sample.lock().unwrap();
        let last = previous.replace((now, total, idle));
        let (at, previous_total, previous_idle) = last?;
        cpu_percent_between(previous_total, previous_idle, total, idle, now.duration_since(at))
    }

    pub(crate) fn cpu_coverage_seconds_24h(&self) -> u64 {
        let now = unix_now();
        let cutoff = now.saturating_sub(CPU_HISTORY_WINDOW_SECS);
        let samples: Vec<_> = self
            .cpu_samples
            .lock()
            .unwrap()
            .iter()
            .filter(|sample| {
                sample.at_unix >= cutoff.saturating_sub(CPU_MAX_SAMPLE_GAP_SECS)
                    && sample.at_unix <= now
            })
            .cloned()
            .collect();
        let mut covered = 0.0;
        let mut ignored = 0.0;
        for pair in samples.windows(2) {
            add_cpu_interval(&pair[0], &pair[1], cutoff, &mut ignored, &mut covered);
        }
        covered as u64
    }
}

pub(crate) async fn run_sampler(metrics: std::sync::Arc<SystemMetrics>) {
    let mut interval = tokio::time::interval(Duration::from_secs(60));
    loop {
        interval.tick().await;
        metrics.sample_cpu().await;
    }
}

fn add_cpu_interval(
    left: &CpuSample,
    right: &CpuSample,
    cutoff: u64,
    weighted: &mut f64,
    covered: &mut f64,
) {
    let elapsed = right.at_unix.saturating_sub(left.at_unix);
    if elapsed == 0 || elapsed > CPU_MAX_SAMPLE_GAP_SECS || right.at_unix <= cutoff {
        return;
    }
    let overlap = right.at_unix.saturating_sub(left.at_unix.max(cutoff));
    let total = right.total_ticks.saturating_sub(left.total_ticks);
    let idle = right.idle_ticks.saturating_sub(left.idle_ticks);
    if total == 0 || idle > total {
        return;
    }
    let duration = overlap as f64;
    *weighted += ((total - idle) as f64 / total as f64) * duration;
    *covered += duration;
}

fn cpu_percent_between(
    previous_total: u64,
    previous_idle: u64,
    total: u64,
    idle: u64,
    elapsed: Duration,
) -> Option<f64> {
    if elapsed.is_zero() || elapsed > Duration::from_secs(CPU_MAX_SAMPLE_GAP_SECS) {
        return None;
    }
    let total = total.checked_sub(previous_total)?;
    let idle = idle.checked_sub(previous_idle)?;
    if total == 0 || idle > total {
        return None;
    }
    Some((((total - idle) as f64 / total as f64) * 1000.0).round() / 10.0)
}

fn parse_cpu_counters(raw: &str) -> Option<(u64, u64)> {
    let mut fields = raw.lines().next()?.split_whitespace();
    if fields.next()? != "cpu" {
        return None;
    }
    let values: Vec<u64> = fields.map(str::parse).collect::<Result<_, _>>().ok()?;
    if values.len() < 4 {
        return None;
    }
    // Linux's guest and guest_nice counters are already included in user/nice.
    let total = values
        .iter()
        .take(8)
        .try_fold(0u64, |sum, value| sum.checked_add(*value))?;
    let idle = values[3].checked_add(values.get(4).copied().unwrap_or(0))?;
    (total >= idle).then_some((total, idle))
}

fn recent_cpu_samples(mut samples: Vec<CpuSample>, now: u64) -> VecDeque<CpuSample> {
    let cutoff = now.saturating_sub(CPU_HISTORY_WINDOW_SECS + CPU_MAX_SAMPLE_GAP_SECS);
    samples.sort_by_key(|sample| sample.at_unix);
    let mut recent = VecDeque::new();
    for sample in samples.into_iter().filter(|sample| {
        sample.at_unix >= cutoff && sample.at_unix <= now && sample.total_ticks >= sample.idle_ticks
    }) {
        if recent
            .back()
            .is_some_and(|previous: &CpuSample| previous.at_unix == sample.at_unix)
        {
            *recent.back_mut().expect("last sample exists") = sample;
        } else {
            recent.push_back(sample);
        }
    }
    while recent.len() > CPU_SAMPLE_LIMIT {
        recent.pop_front();
    }
    recent
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn cpu_temperature_celsius() -> Option<f64> {
    static CACHE: OnceLock<Mutex<Option<(Instant, Option<f64>)>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    let mut cached = cache.lock().unwrap();
    if let Some((at, value)) = *cached {
        if at.elapsed() < Duration::from_secs(10) {
            return value;
        }
    }
    let value = discover_cpu_temperature();
    *cached = Some((Instant::now(), value));
    value
}

fn discover_cpu_temperature() -> Option<f64> {
    let mut readings = Vec::new();
    if let Ok(zones) = fs::read_dir("/sys/class/thermal") {
        for entry in zones.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
                continue;
            };
            if !name.starts_with("thermal_zone") {
                continue;
            }
            let label = fs::read_to_string(path.join("type")).unwrap_or_default();
            if is_cpu_sensor(&label) {
                if let Some(value) = read_temperature(&path.join("temp")) {
                    readings.push(value);
                }
            }
        }
    }
    if let Ok(chips) = fs::read_dir("/sys/class/hwmon") {
        for chip in chips.flatten() {
            let chip_path = chip.path();
            let chip_name = fs::read_to_string(chip_path.join("name")).unwrap_or_default();
            if let Ok(entries) = fs::read_dir(&chip_path) {
                for entry in entries.flatten() {
                    let Some(file) = entry.file_name().to_str().map(str::to_owned) else {
                        continue;
                    };
                    if !file.starts_with("temp") || !file.ends_with("_input") {
                        continue;
                    }
                    let label_path =
                        chip_path.join(file.trim_end_matches("_input").to_owned() + "_label");
                    let label =
                        fs::read_to_string(label_path).unwrap_or_else(|_| chip_name.clone());
                    if is_cpu_sensor(&label) || is_cpu_sensor(&chip_name) {
                        if let Some(value) = read_temperature(&entry.path()) {
                            readings.push(value);
                        }
                    }
                }
            }
        }
    }
    readings.into_iter().reduce(f64::max)
}

fn is_cpu_sensor(label: &str) -> bool {
    let label = label.to_ascii_lowercase();
    [
        "cpu",
        "soc",
        "package",
        "processor",
        "ap_thermal",
        "x86_pkg",
        "tdie",
        "tctl",
        "coretemp",
        "k10temp",
        "zenpower",
    ]
    .iter()
    .any(|term| label.contains(term))
}

fn read_temperature(path: &Path) -> Option<f64> {
    temperature_value(&fs::read_to_string(path).ok()?)
}

fn temperature_value(raw: &str) -> Option<f64> {
    let value: f64 = raw.trim().parse().ok()?;
    if !value.is_finite() {
        return None;
    }
    let celsius = if value.abs() > 200.0 {
        value / 1000.0
    } else {
        value
    };
    (10.0..=110.0).contains(&celsius).then_some(celsius)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(at_unix: u64, total_ticks: u64, idle_ticks: u64) -> CpuSample {
        CpuSample {
            at_unix,
            total_ticks,
            idle_ticks,
        }
    }

    #[test]
    fn parses_linux_cpu_counters_without_double_counting_guest_time() {
        assert_eq!(
            parse_cpu_counters("cpu  10 2 3 80 5 1 1 2 50 20\ncpu0 1 0 0 2"),
            Some((104, 85))
        );
        assert_eq!(parse_cpu_counters("cpu 10 2"), None);
        assert_eq!(parse_cpu_counters("cpu a b c d"), None);
    }

    #[test]
    fn persisted_samples_are_sorted_and_future_samples_are_discarded() {
        let recent = recent_cpu_samples(
            vec![
                sample(20, 200, 100),
                sample(120, 1200, 600),
                sample(10, 100, 50),
            ],
            100,
        );
        assert_eq!(
            recent.iter().map(|item| item.at_unix).collect::<Vec<_>>(),
            vec![10, 20]
        );
    }

    #[test]
    fn average_weights_elapsed_time_and_skips_large_gaps() {
        let cutoff = 100;
        let mut weighted = 0.0;
        let mut covered = 0.0;
        add_cpu_interval(
            &sample(90, 0, 0),
            &sample(110, 100, 50),
            cutoff,
            &mut weighted,
            &mut covered,
        );
        add_cpu_interval(
            &sample(110, 100, 50),
            &sample(400, 200, 100),
            cutoff,
            &mut weighted,
            &mut covered,
        );
        assert_eq!(covered, 10.0);
        let percent = (weighted / covered * 1000.0).round() / 10.0;
        assert!((percent - 50.0).abs() < 0.01);
    }

    #[test]
    fn realtime_usage_uses_the_latest_sample_interval() {
        let value = cpu_percent_between(1_000, 500, 1_100, 550, Duration::from_secs(10));
        assert_eq!(value, Some(50.0));
        assert_eq!(cpu_percent_between(1_000, 500, 1_100, 550, Duration::ZERO), None);
        assert_eq!(
            cpu_percent_between(1_000, 500, 1_100, 550, Duration::from_secs(181)),
            None
        );
    }

    #[test]
    fn temperature_detection_requires_cpu_sensor_and_sane_range() {
        assert!(is_cpu_sensor("cpu-thermal"));
        assert!(is_cpu_sensor("soc"));
        assert!(is_cpu_sensor("Tctl"));
        assert!(!is_cpu_sensor("ambient"));
        assert_eq!(temperature_value("42000"), Some(42.0));
        assert_eq!(temperature_value("42.5"), Some(42.5));
        assert_eq!(temperature_value("125000"), None);
        assert_eq!(temperature_value("not-a-number"), None);
    }
}
