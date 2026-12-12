use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const CACHE_TTL: Duration = Duration::from_secs(10);
const INITIAL_WAIT: Duration = Duration::from_millis(250);

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct TemperatureReading {
    pub(crate) celsius: f64,
    pub(crate) source: String,
    pub(crate) label: String,
}

#[derive(Default)]
struct Cache {
    reading: Option<TemperatureReading>,
    updated_at: Option<Instant>,
    refreshing: bool,
}

fn shared_probe() -> Arc<TemperatureProbe> {
    static PROBE: OnceLock<Arc<TemperatureProbe>> = OnceLock::new();
    Arc::clone(PROBE.get_or_init(|| Arc::new(TemperatureProbe::default())))
}

pub(crate) async fn temperature_reading() -> Option<TemperatureReading> {
    shared_probe().read(discover_reading).await
}

pub(crate) fn invalidate_cache() {
    let probe = shared_probe();
    let mut state = probe.state.lock().unwrap();
    state.updated_at = None;
}

#[derive(Default)]
struct TemperatureProbe {
    state: Mutex<Cache>,
}

impl TemperatureProbe {
    async fn read<F>(self: Arc<Self>, discover: F) -> Option<TemperatureReading>
    where
        F: FnOnce() -> Option<TemperatureReading> + Send + 'static,
    {
        {
            let mut state = self.state.lock().unwrap();
            if state.updated_at.is_some_and(|at| at.elapsed() < CACHE_TTL) {
                return state.reading.clone();
            }
            if state.refreshing {
                return state.reading.clone();
            }
            state.refreshing = true;
        }
        let (completed, receiver) = tokio::sync::oneshot::channel();
        let probe = Arc::clone(&self);
        tokio::spawn(async move {
            let reading = tokio::task::spawn_blocking(discover).await.unwrap_or(None);
            let mut state = probe.state.lock().unwrap();
            state.reading = reading;
            state.updated_at = Some(Instant::now());
            state.refreshing = false;
            drop(state);
            let _ = completed.send(());
        });
        let _ = tokio::time::timeout(INITIAL_WAIT, receiver).await;
        self.state.lock().unwrap().reading.clone()
    }
}

fn discover_reading() -> Option<TemperatureReading> {
    let vendor_sensor = crate::platform::sr7410_enabled().then_some(Path::new("/proc/tempsensor"));
    discover_from_paths(
        Path::new("/sys/class/thermal"),
        Path::new("/sys/class/hwmon"),
        vendor_sensor,
    )
}

fn discover_from_paths(
    thermal_root: &Path,
    hwmon_root: &Path,
    proc_sensor: Option<&Path>,
) -> Option<TemperatureReading> {
    let mut candidates = Vec::new();
    collect_thermal(thermal_root, &mut candidates);
    collect_hwmon(hwmon_root, &mut candidates);
    let vendor = proc_sensor
        .and_then(|path| fs::read_to_string(path).ok())
        .and_then(|raw| parse_proc_tempsensor(&raw));
    if let Some(best) = select_candidate(candidates) {
        // Some SR7410 firmware exposes both a generic board hwmon sensor and
        // the vendor temperature reading. Prefer the vendor value when the only
        // generic candidate would otherwise be shown as the primary device
        // temperature; explicit CPU/SoC thermal or hwmon readings remain
        // higher-confidence.
        if best.label == SensorKind::Device.label() {
            if let Some(celsius) = vendor {
                return Some(TemperatureReading {
                    celsius,
                    source: "proc_tempsensor".into(),
                    label: "设备温度".into(),
                });
            }
        }
        return Some(best);
    }
    let celsius = vendor?;
    Some(TemperatureReading {
        celsius,
        source: "proc_tempsensor".into(),
        label: "设备温度".into(),
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SensorKind {
    Cpu,
    Soc,
    Device,
}

impl SensorKind {
    fn rank(self) -> u8 {
        match self {
            Self::Cpu => 0,
            Self::Soc => 1,
            Self::Device => 2,
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Cpu => "CPU 温度",
            Self::Soc => "SoC 温度",
            Self::Device => "设备温度",
        }
    }
}

struct Candidate {
    kind: SensorKind,
    celsius: f64,
    source: &'static str,
}

fn select_candidate(candidates: Vec<Candidate>) -> Option<TemperatureReading> {
    let selected = candidates.into_iter().min_by(|left, right| {
        left.kind
            .rank()
            .cmp(&right.kind.rank())
            .then_with(|| right.celsius.total_cmp(&left.celsius))
    })?;
    Some(TemperatureReading {
        celsius: selected.celsius,
        source: selected.source.into(),
        label: selected.kind.label().into(),
    })
}

fn collect_thermal(root: &Path, candidates: &mut Vec<Candidate>) {
    let Ok(zones) = fs::read_dir(root) else {
        return;
    };
    for entry in zones.flatten() {
        let path = entry.path();
        if !entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with("thermal_zone"))
        {
            continue;
        }
        let label = fs::read_to_string(path.join("type")).unwrap_or_default();
        let Some(kind) = classify_sensor(&label) else {
            continue;
        };
        if let Some(celsius) = read_milli_celsius(&path.join("temp")) {
            candidates.push(Candidate {
                kind,
                celsius,
                source: "thermal",
            });
        }
    }
}

fn collect_hwmon(root: &Path, candidates: &mut Vec<Candidate>) {
    let Ok(chips) = fs::read_dir(root) else {
        return;
    };
    for chip in chips.flatten() {
        let chip_path = chip.path();
        let chip_name = fs::read_to_string(chip_path.join("name"))
            .or_else(|_| fs::read_to_string(chip_path.join("device/name")))
            .unwrap_or_default();
        for sensor_root in [chip_path.clone(), chip_path.join("device")] {
            let Ok(entries) = fs::read_dir(&sensor_root) else {
                continue;
            };
            for entry in entries.flatten() {
                let Some(file) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                let Some(index) = hwmon_temp_index(&file) else {
                    continue;
                };
                let stem = format!("temp{index}");
                if fs::read_to_string(sensor_root.join(format!("{stem}_fault")))
                    .ok()
                    .is_some_and(|v| v.trim() == "1")
                    || fs::read_to_string(sensor_root.join(format!("{stem}_enable")))
                        .ok()
                        .is_some_and(|v| v.trim() == "0")
                {
                    continue;
                }
                let sensor_label = fs::read_to_string(sensor_root.join(format!("{stem}_label")))
                    .unwrap_or_else(|_| chip_name.clone());
                let combined = format!("{sensor_label} {chip_name}");
                let Some(kind) = classify_sensor(&combined) else {
                    continue;
                };
                if let Some(celsius) = read_milli_celsius(&entry.path()) {
                    candidates.push(Candidate {
                        kind,
                        celsius,
                        source: "hwmon",
                    });
                }
            }
        }
    }
}

fn hwmon_temp_index(file: &str) -> Option<&str> {
    let rest = file.strip_prefix("temp")?.strip_suffix("_input")?;
    (!rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_digit())).then_some(rest)
}

fn classify_sensor(label: &str) -> Option<SensorKind> {
    let label = label.to_ascii_lowercase();
    if [
        "battery", "wifi", "wlan", "ambient", "skin", "adc", "voltage", "charger",
    ]
    .iter()
    .any(|term| label.contains(term))
    {
        return None;
    }
    if [
        "cpu",
        "processor",
        "package",
        "coretemp",
        "x86_pkg",
        "tdie",
        "tctl",
        "k10temp",
        "zenpower",
    ]
    .iter()
    .any(|term| label.contains(term))
    {
        return Some(SensorKind::Cpu);
    }
    if ["soc", "ap_thermal", "ap-thermal", "system-on-chip"]
        .iter()
        .any(|term| label.contains(term))
    {
        return Some(SensorKind::Soc);
    }
    Some(SensorKind::Device)
}

fn read_milli_celsius(path: &Path) -> Option<f64> {
    let value = fs::read_to_string(path).ok()?.trim().parse::<f64>().ok()?;
    let celsius = value / 1000.0;
    valid_temperature(celsius).then_some(celsius)
}

fn parse_proc_tempsensor(raw: &str) -> Option<f64> {
    raw.lines()
        .filter_map(|line| line.trim_start().strip_prefix("temper value:"))
        .filter_map(|value| value.trim().parse::<f64>().ok())
        .find(|value| valid_temperature(*value))
}

fn valid_temperature(value: f64) -> bool {
    value.is_finite() && (-40.0..=150.0).contains(&value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "meridian-temperature-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
        fn write(&self, relative: &str, contents: &str) -> PathBuf {
            let path = self.0.join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, contents).unwrap();
            path
        }
        fn roots(&self) -> (PathBuf, PathBuf, PathBuf) {
            (
                self.0.join("sys/class/thermal"),
                self.0.join("sys/class/hwmon"),
                self.0.join("proc/tempsensor"),
            )
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn reads_sr7410_proc_value_and_ignores_raw_fields() {
        let f = Fixture::new();
        let (thermal, hwmon, proc_sensor) = f.roots();
        f.write(
            "proc/tempsensor",
            "temper value: 45\ntemper dout: 397 (0x18d)\nvoltage: 397mV\n",
        );
        let r = discover_from_paths(&thermal, &hwmon, Some(&proc_sensor)).unwrap();
        assert_eq!(r.celsius, 45.0);
        assert_eq!(r.source, "proc_tempsensor");
        assert_eq!(r.label, "设备温度");
        assert!(discover_from_paths(&thermal, &hwmon, None).is_none());
    }
    #[test]
    fn thermal_cpu_is_preferred_to_generic_and_soc() {
        let f = Fixture::new();
        let (thermal, hwmon, proc_sensor) = f.roots();
        f.write("sys/class/thermal/thermal_zone0/type", "ambient");
        f.write("sys/class/thermal/thermal_zone0/temp", "60000");
        f.write("sys/class/thermal/thermal_zone1/type", "soc_thermal");
        f.write("sys/class/thermal/thermal_zone1/temp", "71000");
        f.write("sys/class/thermal/thermal_zone2/type", "cpu-thermal");
        f.write("sys/class/thermal/thermal_zone2/temp", "68000");
        let r = discover_from_paths(&thermal, &hwmon, Some(&proc_sensor)).unwrap();
        assert_eq!(r.celsius, 68.0);
        assert_eq!(r.label, "CPU 温度");
    }
    #[test]
    fn hwmon_layouts_skip_fault_and_disabled() {
        let f = Fixture::new();
        let (thermal, hwmon, proc_sensor) = f.roots();
        f.write("sys/class/hwmon/hwmon0/name", "coretemp");
        f.write("sys/class/hwmon/hwmon0/temp1_input", "98000");
        f.write("sys/class/hwmon/hwmon0/temp1_fault", "1");
        f.write("sys/class/hwmon/hwmon0/temp2_input", "87000");
        f.write("sys/class/hwmon/hwmon0/temp2_enable", "0");
        f.write("sys/class/hwmon/hwmon0/device/temp3_input", "76000");
        f.write("sys/class/hwmon/hwmon0/device/temp3_label", "Package id 0");
        let r = discover_from_paths(&thermal, &hwmon, Some(&proc_sensor)).unwrap();
        assert_eq!(r.celsius, 76.0);
        assert_eq!(r.label, "CPU 温度");
    }
    #[test]
    fn generic_fallback_excludes_noise_sensors() {
        let f = Fixture::new();
        let (thermal, hwmon, proc_sensor) = f.roots();
        f.write("sys/class/thermal/thermal_zone0/type", "wifi");
        f.write("sys/class/thermal/thermal_zone0/temp", "61000");
        f.write("sys/class/thermal/thermal_zone1/type", "board-sensor");
        f.write("sys/class/thermal/thermal_zone1/temp", "49000");
        let r = discover_from_paths(&thermal, &hwmon, Some(&proc_sensor)).unwrap();
        assert_eq!(r.celsius, 49.0);
        assert_eq!(r.label, "设备温度");
    }

    #[test]
    fn vendor_sensor_wins_over_generic_device_sensor() {
        let f = Fixture::new();
        let (thermal, hwmon, proc_sensor) = f.roots();
        f.write("sys/class/hwmon/hwmon0/name", "board_sensor");
        f.write("sys/class/hwmon/hwmon0/temp1_input", "49000");
        f.write("proc/tempsensor", "temper value: 57");
        let r = discover_from_paths(&thermal, &hwmon, Some(&proc_sensor)).unwrap();
        assert_eq!(r.celsius, 57.0);
        assert_eq!(r.source, "proc_tempsensor");
        assert_eq!(r.label, "设备温度");
    }

    #[test]
    fn explicit_cpu_sensor_still_wins_over_vendor_sensor() {
        let f = Fixture::new();
        let (thermal, hwmon, proc_sensor) = f.roots();
        f.write("sys/class/thermal/thermal_zone0/type", "cpu-thermal");
        f.write("sys/class/thermal/thermal_zone0/temp", "68000");
        f.write("proc/tempsensor", "temper value: 57");
        let r = discover_from_paths(&thermal, &hwmon, Some(&proc_sensor)).unwrap();
        assert_eq!(r.celsius, 68.0);
        assert_eq!(r.source, "thermal");
        assert_eq!(r.label, "CPU 温度");
    }
    #[test]
    fn validates_values_and_parser_shape() {
        assert!(valid_temperature(-5.0));
        assert!(valid_temperature(145.0));
        assert!(!valid_temperature(151.0));
        assert!(!valid_temperature(f64::NAN));
        assert_eq!(
            parse_proc_tempsensor("temper value: 45\ntemper dout: 397"),
            Some(45.0)
        );
        assert_eq!(parse_proc_tempsensor("temper value: 151"), None);
        assert_eq!(parse_proc_tempsensor("temper value: 45 C"), None);
        assert_eq!(hwmon_temp_index("temp2_input"), Some("2"));
        assert_eq!(hwmon_temp_index("temp_input"), None);
    }

    #[tokio::test]
    async fn slow_probe_has_a_wait_budget_and_only_one_refresh() {
        let probe = Arc::new(TemperatureProbe::default());
        let scans = Arc::new(AtomicU64::new(0));
        let scan_count = Arc::clone(&scans);
        let (release, blocked) = std::sync::mpsc::channel();
        let worker = Arc::clone(&probe);
        let first = tokio::spawn(async move {
            worker
                .read(move || {
                    scan_count.fetch_add(1, Ordering::SeqCst);
                    blocked.recv().unwrap();
                    Some(TemperatureReading {
                        celsius: 45.0,
                        source: "fixture".into(),
                        label: "设备温度".into(),
                    })
                })
                .await
        });
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), first)
                .await
                .unwrap()
                .unwrap(),
            None
        );
        assert_eq!(scans.load(Ordering::SeqCst), 1);
        assert_eq!(
            Arc::clone(&probe)
                .read(|| panic!("duplicate temperature scan"))
                .await,
            None
        );
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if !probe.state.lock().unwrap().refreshing {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let cached = Arc::clone(&probe)
            .read(|| panic!("fresh cache must not scan"))
            .await
            .unwrap();
        assert_eq!(cached.celsius, 45.0);
        assert_eq!(scans.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn standard_units_and_invalid_readings_allow_vendor_fallback() {
        let fixture = Fixture::new();
        let (thermal, hwmon, proc_sensor) = fixture.roots();
        let temp = fixture.write("sys/class/thermal/thermal_zone0/temp", "-5000");
        assert_eq!(read_milli_celsius(&temp), Some(-5.0));
        fs::write(&temp, "125000").unwrap();
        assert_eq!(read_milli_celsius(&temp), Some(125.0));
        fs::write(&temp, "151000").unwrap();
        fixture.write("sys/class/thermal/thermal_zone0/type", "cpu-thermal");
        fixture.write("proc/tempsensor", "temper value: 46");
        assert_eq!(
            discover_from_paths(&thermal, &hwmon, Some(&proc_sensor))
                .unwrap()
                .celsius,
            46.0
        );
    }
}
