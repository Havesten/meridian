//! Independently managed, verified components. No user directory is ever cleared.
use super::*;
use std::collections::{BTreeMap, VecDeque};
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

#[path = "component_cache.rs"]
mod cache;
#[path = "component_maintenance.rs"]
mod maintenance;
#[path = "component_uninstall.rs"]
mod uninstall;

pub(super) const DOWNLOAD_BASE: &str = "https://oss-v1-sq1.fuukir.cn/DL/Meridian";
// Manager-only releases continue to use this immutable, verified component
// catalog and its installed paths until component binaries themselves change.
pub(super) const COMPONENT_VERSION: &str = "1.2";
const OWNER: &str = "Meridian components v1\n";
const MAX_ARTIFACT: u64 = 160 * 1024 * 1024;
const RESERVE_BYTES: u64 = 8 * 1024 * 1024;
const IDS: [&str; 3] = ["base", "quic", "tun"];
const DOWNLOAD_SPEED_WINDOW: Duration = Duration::from_secs(2);
const DOWNLOAD_SPEED_SAMPLE: Duration = Duration::from_millis(100);
const DOWNLOAD_GUARD_INTERVAL: Duration = Duration::from_millis(500);
const DOWNLOAD_GUARD_BYTES: u64 = 1024 * 1024;

struct DownloadGuardSchedule {
    last_check: Instant,
    checked_bytes: u64,
}
impl DownloadGuardSchedule {
    fn new(now: Instant) -> Self {
        Self {
            last_check: now,
            checked_bytes: 0,
        }
    }
    fn due(&mut self, received_bytes: u64, now: Instant) -> bool {
        if received_bytes.saturating_sub(self.checked_bytes) < DOWNLOAD_GUARD_BYTES
            && now.duration_since(self.last_check) < DOWNLOAD_GUARD_INTERVAL
        {
            return false;
        }
        self.last_check = now;
        self.checked_bytes = received_bytes;
        true
    }
}

#[derive(Serialize)]
struct DownloadView {
    phase: &'static str,
    received_bytes: u64,
    total_bytes: u64,
    bytes_per_second: u64,
    error: String,
}
struct DownloadProgress {
    phase: &'static str,
    received_bytes: u64,
    total_bytes: u64,
    error: String,
    samples: VecDeque<(Instant, u64)>,
    last_received: Instant,
}
impl DownloadProgress {
    fn new(total_bytes: u64, now: Instant) -> Self {
        Self {
            phase: "downloading",
            received_bytes: 0,
            total_bytes,
            error: String::new(),
            samples: VecDeque::from([(now, 0)]),
            last_received: now,
        }
    }
    fn received(&mut self, received_bytes: u64, now: Instant) {
        self.received_bytes = received_bytes;
        self.last_received = now;
        // Keep at most one sample before the rolling window. Sampling rather
        // than retaining every network chunk bounds memory even on fast links.
        while self.samples.len() > 1
            && now.duration_since(self.samples[1].0) >= DOWNLOAD_SPEED_WINDOW
        {
            self.samples.pop_front();
        }
        if now.duration_since(self.samples.back().unwrap().0) >= DOWNLOAD_SPEED_SAMPLE {
            self.samples.push_back((now, received_bytes));
        }
    }
    fn view(&self, now: Instant) -> DownloadView {
        let bytes_per_second = if self.phase == "downloading"
            && now.duration_since(self.last_received) < DOWNLOAD_SPEED_WINDOW
        {
            let (time, bytes) = self.samples.front().unwrap();
            (self.received_bytes.saturating_sub(*bytes) as f64
                / now.duration_since(*time).as_secs_f64().max(0.1)) as u64
        } else {
            0
        };
        DownloadView {
            phase: self.phase,
            received_bytes: self.received_bytes,
            total_bytes: self.total_bytes,
            bytes_per_second,
            error: self.error.clone(),
        }
    }
}
struct DownloadAttempt<'a> {
    components: &'a Components,
    id: &'a str,
    finished: bool,
}
impl<'a> DownloadAttempt<'a> {
    fn new(components: &'a Components, id: &'a str, total_bytes: u64) -> Self {
        components.downloads.write().unwrap().insert(
            id.into(),
            DownloadProgress::new(total_bytes, Instant::now()),
        );
        Self {
            components,
            id,
            finished: false,
        }
    }
    fn received(&self, received_bytes: u64) {
        if let Some(progress) = self.components.downloads.write().unwrap().get_mut(self.id) {
            progress.received(received_bytes, Instant::now());
        }
    }
    fn phase(&self, phase: &'static str) {
        if let Some(progress) = self.components.downloads.write().unwrap().get_mut(self.id) {
            progress.phase = phase;
        }
    }
    fn finish(mut self, result: &Result<(), String>) {
        if let Some(progress) = self.components.downloads.write().unwrap().get_mut(self.id) {
            progress.phase = if result.is_ok() {
                "completed"
            } else {
                "failed"
            };
            progress.error = result.as_ref().err().cloned().unwrap_or_default();
        }
        self.finished = true;
    }
}
impl Drop for DownloadAttempt<'_> {
    fn drop(&mut self) {
        if !self.finished {
            if let Ok(mut downloads) = self.components.downloads.write() {
                if let Some(progress) = downloads.get_mut(self.id) {
                    progress.phase = "failed";
                    progress.error = "组件安装已中断，请重新获取组件状态".into();
                }
            }
        }
    }
}
struct DownloadTemp(PathBuf);
impl Drop for DownloadTemp {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

// USB writes, fsync and hashing may take seconds on router storage. They must
// not occupy either of the two async workers used by status/progress requests.
async fn component_storage_io<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| "组件存储任务失败".to_string())?
}

async fn receive_component(
    mut response: reqwest::Response,
    file: &mut File,
    item: &Artifact,
    progress: &DownloadAttempt<'_>,
    mut recheck: impl FnMut() -> Result<(), String>,
) -> Result<(), String> {
    if response
        .content_length()
        .is_some_and(|n| n != item.size_bytes)
    {
        return Err("下载文件大小与组件目录不符".into());
    }
    // Validate the selected mount before the first write, then at bounded byte
    // and time intervals. Re-reading mountinfo for every small HTTP chunk is
    // expensive on router flash/CPU; final commit still performs its own checks.
    recheck()?;
    let started = Instant::now();
    let mut guard_schedule = DownloadGuardSchedule::new(started);
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    let mut received = 0u64;
    let mut write_buf = Vec::with_capacity(128 * 1024);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "组件下载中断，现有安装保持不变")?
    {
        let next = received.saturating_add(chunk.len() as u64);
        if next > item.size_bytes {
            return Err("组件下载超过声明大小".into());
        }
        if guard_schedule.due(next, Instant::now()) {
            recheck()?;
        }
        digest.update(&chunk);
        write_buf.extend_from_slice(&chunk);
        if write_buf.len() >= 128 * 1024 {
            let mut target = file.try_clone().map_err(|_| "组件临时文件不可写")?;
            let bytes = std::mem::replace(&mut write_buf, Vec::with_capacity(128 * 1024));
            component_storage_io(move || {
                target
                    .write_all(&bytes)
                    .map_err(|_| "组件写入失败，请检查存储空间".to_string())
            })
            .await?;
        }
        received = next;
        progress.received(received);
    }
    if !write_buf.is_empty() {
        let mut target = file.try_clone().map_err(|_| "组件临时文件不可写")?;
        component_storage_io(move || {
            target
                .write_all(&write_buf)
                .map_err(|_| "组件写入失败，请检查存储空间".to_string())
        })
        .await?;
    }
    progress.phase("verifying");
    if received != item.size_bytes
        || crate::web_security::hex(digest.finish().as_ref()) != item.sha256
    {
        return Err("组件完整性校验失败，未启用下载文件".into());
    }
    Ok(())
}

#[derive(Clone, Deserialize)]
struct Catalog {
    schema_version: u32,
    version: String,
    artifacts: Vec<Artifact>,
}
#[derive(Clone, Deserialize, Serialize)]
struct Artifact {
    id: String,
    arch: String,
    file: String,
    size_bytes: u64,
    sha256: String,
    core_version: String,
    #[serde(default)]
    capabilities: Vec<String>,
}
fn catalog() -> Result<Catalog, String> {
    let c: Catalog =
        serde_json::from_str(include_str!("component_catalog.json")).map_err(|_| "组件目录无效")?;
    if c.schema_version != 1 || c.version != COMPONENT_VERSION {
        return Err("组件目录版本不匹配".into());
    }
    Ok(c)
}
fn arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        _ => "unsupported",
    }
}
fn artifact(id: &str) -> Result<Artifact, String> {
    valid_id(id)?;
    let a = catalog()?
        .artifacts
        .into_iter()
        .find(|a| a.id == id && a.arch == arch())
        .ok_or("当前架构暂无可用组件")?;
    if a.file != format!("meridian-{id}-linux-{}", arch())
        || a.size_bytes == 0
        || a.size_bytes > MAX_ARTIFACT
        || a.sha256.len() != 64
        || !a.sha256.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("组件校验信息无效".into());
    }
    Ok(a)
}
fn component_download_urls(item: &Artifact) -> (String, String) {
    let version = COMPONENT_VERSION;
    (
        format!("{DOWNLOAD_BASE}/components/{version}/{}", item.file),
        format!(
            "{}/releases/download/v{version}/{}",
            crate::project::REPOSITORY_URL,
            item.file
        ),
    )
}
async fn fetch_component_response(
    primary: &reqwest::Client,
    primary_url: &str,
    release: &reqwest::Client,
    release_url: &str,
) -> Result<reqwest::Response, String> {
    let response = primary
        .get(primary_url)
        .header(reqwest::header::ACCEPT_ENCODING, "identity")
        .send()
        .await
        .map_err(|_| "组件下载连接失败，请检查所选网络方式")?;
    let response = if matches!(
        response.status(),
        reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::GONE
    ) {
        // Only a missing OSS artifact selects the official release. Both
        // clients use the same explicit transport; connection and integrity
        // failures never retry through another route or source.
        drop(response);
        release
            .get(release_url)
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
            .send()
            .await
            .map_err(|_| "官方组件下载连接失败，请检查所选网络方式")?
    } else {
        response
    };
    if !response.status().is_success() {
        return Err("组件尚未发布或下载服务不可用，未修改现有安装".into());
    }
    Ok(response)
}
fn valid_id(id: &str) -> Result<(), String> {
    if IDS.contains(&id) {
        Ok(())
    } else {
        Err("组件名称无效".into())
    }
}
fn random_hex() -> Result<String, String> {
    let mut bytes = [0; 32];
    getrandom::getrandom(&mut bytes).map_err(|_| "无法生成组件凭据")?;
    Ok(crate::web_security::hex(&bytes))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct MountIdentity {
    point: PathBuf,
    device: String,
    source: String,
    fs_type: String,
}
#[derive(Clone)]
struct Mount {
    identity: MountIdentity,
    options: String,
    super_options: String,
}
fn unescape_mount(value: &str) -> String {
    value
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}
fn parse_mounts(text: &str) -> Vec<Mount> {
    text.lines()
        .filter_map(|line| {
            let (left, right) = line.split_once(" - ")?;
            let left: Vec<_> = left.split_whitespace().collect();
            let right: Vec<_> = right.split_whitespace().collect();
            if left.len() < 6 || right.len() < 3 {
                return None;
            }
            Some(Mount {
                identity: MountIdentity {
                    point: PathBuf::from(unescape_mount(left[4])),
                    device: left[2].into(),
                    source: unescape_mount(right[1]),
                    fs_type: right[0].into(),
                },
                options: left[5].into(),
                super_options: right[2].into(),
            })
        })
        .collect()
}
fn mounts() -> Result<Vec<Mount>, String> {
    fs::read_to_string("/proc/self/mountinfo")
        .map(|s| parse_mounts(&s))
        .map_err(|_| "无法确认存储挂载状态".into())
}
fn mount_for<'a>(path: &Path, mounts: &'a [Mount]) -> Result<&'a Mount, String> {
    mounts
        .iter()
        .filter(|m| path.starts_with(&m.identity.point))
        .max_by_key(|m| m.identity.point.as_os_str().len())
        .ok_or_else(|| "找不到目录所属存储".into())
}
fn persistent_mount(m: &Mount, all: &[Mount], depth: usize) -> bool {
    if depth > 3 || m.options.split(',').any(|s| s == "ro" || s == "noexec") {
        return false;
    }
    match m.identity.fs_type.as_str() {
        "ext2" | "ext3" | "ext4" | "xfs" | "btrfs" | "f2fs" | "ubifs" | "jffs2" | "vfat"
        | "exfat" | "ntfs" | "ntfs3" | "fuseblk" | "9p" | "drvfs" => true,
        "overlay" => m
            .super_options
            .split(',')
            .find_map(|s| s.strip_prefix("upperdir="))
            .and_then(|p| mount_for(Path::new(p), all).ok())
            .filter(|upper| upper.identity.point != m.identity.point)
            .is_some_and(|upper| persistent_mount(upper, all, depth + 1)),
        _ => false,
    }
}
#[derive(Serialize)]
pub(crate) struct DirectoryView {
    pub ok: bool,
    pub requested_path: String,
    pub path: String,
    pub free_bytes: u64,
    pub total_bytes: u64,
    pub writable: bool,
    pub persistent: bool,
    pub cache_available: bool,
    pub reason: String,
}
struct DirectoryGuard {
    path: PathBuf,
    file: File,
    mount: MountIdentity,
    free: u64,
    total: u64,
}
impl DirectoryGuard {
    fn open(requested: &str, probe: bool) -> Result<Self, String> {
        if requested.is_empty()
            || requested.len() > 4096
            || requested.chars().any(char::is_control)
            || !Path::new(requested).is_absolute()
        {
            return Err("请选择现有的绝对目录".into());
        }
        let path = fs::canonicalize(requested).map_err(|_| "目录不存在或不可访问")?;
        if path == Path::new("/")
            || [
                "/proc", "/sys", "/dev", "/run", "/tmp", "/var/run", "/var/tmp", "/bin", "/sbin",
                "/usr", "/etc",
            ]
            .iter()
            .any(|p| path.starts_with(p))
        {
            return Err("请选择 U 盘或插件存储目录".into());
        }
        let all = mounts()?;
        let m = mount_for(&path, &all)?;
        if !persistent_mount(m, &all, 0) {
            return Err("目录必须位于可写、可执行的持久存储，不能使用临时文件系统".into());
        }
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .map_err(|_| "目录不可访问")?;
        let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::fstatvfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err("无法读取存储空间".into());
        }
        let stat = unsafe { stat.assume_init() };
        if !probe && (stat.f_flag & libc::ST_RDONLY != 0) {
            return Err("目录为只读文件系统".into());
        }
        if !probe {
            if let Ok(c_path) = CString::new(path.as_os_str().as_encoded_bytes()) {
                if unsafe { libc::access(c_path.as_ptr(), libc::W_OK) } != 0 {
                    return Err("目录不可写".into());
                }
            }
        }
        let guard = Self {
            path,
            file,
            mount: m.identity.clone(),
            free: (stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64),
            total: (stat.f_blocks as u64).saturating_mul(stat.f_frsize as u64),
        };
        if probe {
            let name = CString::new(format!(".meridian-write-{}", random_hex()?)).unwrap();
            let fd = unsafe {
                libc::openat(
                    guard.file.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd < 0 {
                return Err("目录不可写".into());
            }
            let probe = unsafe { File::from_raw_fd(fd) };
            let synced = probe.sync_all().is_ok();
            drop(probe);
            let removed = unsafe { libc::unlinkat(guard.file.as_raw_fd(), name.as_ptr(), 0) } == 0;
            if !synced || !removed {
                return Err("目录写入检查未通过".into());
            }
        }
        guard.recheck()?;
        Ok(guard)
    }
    fn recheck(&self) -> Result<(), String> {
        let all = mounts()?;
        let now = mount_for(&self.path, &all)?;
        if now.identity != self.mount
            || !persistent_mount(now, &all, 0)
            || fs::canonicalize(&self.path).ok().as_ref() != Some(&self.path)
            || fs::metadata(&self.path).map(|m| (m.dev(), m.ino())).ok()
                != self.file.metadata().map(|m| (m.dev(), m.ino())).ok()
        {
            return Err("存储挂载已变化，请重新选择目录；未写入其他存储".into());
        }
        Ok(())
    }
    fn anchored(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
    }
    fn view(&self, requested: &str) -> DirectoryView {
        DirectoryView {
            ok: true,
            requested_path: requested.into(),
            path: self.path.to_string_lossy().into_owned(),
            free_bytes: self.free,
            total_bytes: self.total,
            writable: true,
            persistent: true,
            cache_available: false,
            reason: String::new(),
        }
    }
}
fn owned_dir(parent: &Path, name: &str) -> Result<PathBuf, String> {
    let path = parent.join(name);
    match fs::create_dir(&path) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(_) => return Err("无法创建组件目录".into()),
    }
    let meta = fs::symlink_metadata(&path).map_err(|_| "组件目录不可访问")?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err("组件目录不能是链接或普通文件".into());
    }
    Ok(path)
}
fn component_root(guard: &DirectoryGuard) -> Result<PathBuf, String> {
    let existing = guard.anchored().join("meridian-components");
    if let Ok(meta) = fs::symlink_metadata(&existing) {
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err("组件目录不能是链接或普通文件".into());
        }
        if !existing.join(".meridian-owner").exists()
            && fs::read_dir(&existing)
                .map_err(|_| "目标目录不可读取")?
                .next()
                .is_some()
        {
            return Err("目标目录已被其他文件占用，请选择其他目录".into());
        }
    }
    let root = owned_dir(&guard.anchored(), "meridian-components")?;
    let marker = root.join(".meridian-owner");
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&marker)
    {
        Ok(mut f) => {
            f.write_all(OWNER.as_bytes())
                .and_then(|_| f.sync_all())
                .map_err(|_| "无法登记组件目录")?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let m = fs::symlink_metadata(&marker).map_err(|_| "组件目录标记无效")?;
            if m.file_type().is_symlink()
                || m.len() != OWNER.len() as u64
                || fs::read_to_string(&marker).ok().as_deref() != Some(OWNER)
            {
                return Err("目标目录已被其他文件占用，请选择其他目录".into());
            }
        }
        Err(_) => return Err("无法登记组件目录".into()),
    }
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
        .map_err(|_| "无法保护组件配置目录")?;
    Ok(root)
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct ComponentConfig {
    enabled: bool,
    auto_start: bool,
    installed: Option<Installed>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Installed {
    directory: String,
    binary_path: String,
    size_bytes: u64,
    sha256: String,
    version: String,
    core_version: String,
    mount: MountIdentity,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct TunSettings {
    pub interface_name: String,
    pub stack: String,
    pub auto_route: bool,
    pub strict_route: bool,
}
impl Default for TunSettings {
    fn default() -> Self {
        Self {
            interface_name: "meridian0".into(),
            stack: "system".into(),
            auto_route: true,
            strict_route: true,
        }
    }
}
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct ComponentSettings {
    managed: bool,
    base: ComponentConfig,
    quic: ComponentConfig,
    tun: ComponentConfig,
    tun_settings: TunSettings,
    bridge_secret: String,
}
#[derive(Clone, Serialize, Deserialize)]
struct ComponentJournal {
    old: ComponentSettings,
    settings: MihomoSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    quanx_cache: Option<QuanxCache>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct TunOwnership {
    boot: String,
    namespace: u64,
    interface: String,
    auto_route: bool,
    binary: String,
    config: String,
    pid: Option<u32>,
    start_time: Option<String>,
    rules: Option<Vec<TunRule>>,
    routes: Option<Vec<String>>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct TunRule {
    priority: u32,
    spec: Vec<String>,
}
impl ComponentSettings {
    fn get(&self, id: &str) -> &ComponentConfig {
        match id {
            "base" => &self.base,
            "quic" => &self.quic,
            _ => &self.tun,
        }
    }
    fn get_mut(&mut self, id: &str) -> &mut ComponentConfig {
        match id {
            "base" => &mut self.base,
            "quic" => &mut self.quic,
            _ => &mut self.tun,
        }
    }
}
pub(super) struct Components {
    settings: RwLock<ComponentSettings>,
    children: AsyncMutex<BTreeMap<String, Child>>,
    errors: RwLock<BTreeMap<String, String>>,
    bridge_port: Mutex<Option<u16>>,
    downloads: RwLock<BTreeMap<String, DownloadProgress>>,
    tun_ownership: Mutex<Option<TunOwnership>>,
    load_error: bool,
}
impl Components {
    pub(super) fn new(database: &Path) -> Self {
        let (settings, error) =
            match storage::load_json::<ComponentSettings>(database, "component_settings", None) {
                Ok(s) => (s.unwrap_or_default(), None),
                Err(_) => (
                    ComponentSettings::default(),
                    Some("组件配置读取失败，未自动启动组件".to_string()),
                ),
            };
        let (tun_ownership, tun_error) = match storage::load_json::<Option<TunOwnership>>(
            database,
            "component_tun_ownership",
            None,
        ) {
            Ok(value) => (value.flatten(), None),
            Err(_) => (
                None,
                Some("TUN 恢复记录读取失败，未自动启动组件".to_string()),
            ),
        };
        let error = error.or(tun_error);
        let load_error = error.is_some();
        Self {
            settings: RwLock::new(settings),
            children: AsyncMutex::new(BTreeMap::new()),
            load_error,
            downloads: RwLock::new(BTreeMap::new()),
            errors: RwLock::new(error.into_iter().map(|e| ("base".into(), e)).collect()),
            bridge_port: Mutex::new(None),
            tun_ownership: Mutex::new(tun_ownership),
        }
    }
}
fn component_binary_path(directory: &Path, item: &Artifact) -> PathBuf {
    directory
        .join("meridian-components")
        .join(&item.id)
        .join(format!("{}-{}", COMPONENT_VERSION, &item.sha256[..16]))
        .join(&item.file)
}
fn component_storage_sufficient(free_bytes: u64, size_bytes: u64, reusable_cache: bool) -> bool {
    reusable_cache || free_bytes >= size_bytes.saturating_add(RESERVE_BYTES)
}
fn cached_component_matches(guard: &DirectoryGuard, item: &Artifact) -> bool {
    let root = guard.anchored().join("meridian-components");
    let group = root.join(&item.id);
    let version = group.join(format!("{}-{}", COMPONENT_VERSION, &item.sha256[..16]));
    let destination = version.join(&item.file);
    let real_dir = |path: &Path| {
        fs::symlink_metadata(path).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
    };
    if !real_dir(&root) || !real_dir(&group) || !real_dir(&version) {
        return false;
    }
    let marker = root.join(".meridian-owner");
    if fs::symlink_metadata(&marker)
        .ok()
        .is_none_or(|m| m.file_type().is_symlink() || m.len() != OWNER.len() as u64)
        || fs::read_to_string(marker).ok().as_deref() != Some(OWNER)
    {
        return false;
    }
    fs::symlink_metadata(&destination)
        .ok()
        .is_some_and(|m| m.is_file() && !m.file_type().is_symlink() && m.len() == item.size_bytes)
        && file_digest(&destination).ok().as_deref() == Some(item.sha256.as_str())
}
fn installed_record_path(installed: &Installed) -> Result<PathBuf, String> {
    let item = IDS
        .iter()
        .filter_map(|id| artifact(id).ok())
        .find(|a| {
            Path::new(&installed.binary_path).file_name() == Some(std::ffi::OsStr::new(&a.file))
        })
        .ok_or("组件文件不属于当前发布目录")?;
    let expected = component_binary_path(Path::new(&installed.directory), &item);
    if Path::new(&installed.binary_path) != expected
        || installed.sha256 != item.sha256
        || installed.size_bytes != item.size_bytes
        || installed.core_version != item.core_version
        || installed.version != COMPONENT_VERSION
    {
        return Err("组件安装记录或路径校验失败，请重新下载".into());
    }
    Ok(expected)
}
fn installed_guard(installed: &Installed) -> Result<DirectoryGuard, String> {
    let guard = DirectoryGuard::open(&installed.directory, false)?;
    let expected = installed_record_path(installed)?;
    if fs::canonicalize(&installed.binary_path).ok().as_ref() != Some(&expected) {
        return Err("组件安装记录或路径校验失败，请重新下载".into());
    }
    if guard.mount != installed.mount {
        return Err("原组件存储未挂载，请连接原存储后重试".into());
    }
    let binary =
        fs::symlink_metadata(&installed.binary_path).map_err(|_| "组件文件不存在，请重新下载")?;
    if !binary.is_file() || binary.file_type().is_symlink() || binary.len() != installed.size_bytes
    {
        return Err("组件文件不完整，请重新下载".into());
    }
    Ok(guard)
}
fn file_digest(path: &Path) -> Result<String, String> {
    use std::io::Read;
    let mut f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| "组件文件不可读")?;
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buffer = [0; 16 * 1024];
    loop {
        let n = f.read(&mut buffer).map_err(|_| "组件文件读取失败")?;
        if n == 0 {
            break;
        }
        context.update(&buffer[..n]);
    }
    Ok(crate::web_security::hex(context.finish().as_ref()))
}
fn verify_installed(installed: &Installed) -> Result<DirectoryGuard, String> {
    let guard = installed_guard(installed)?;
    if file_digest(Path::new(&installed.binary_path))? != installed.sha256 {
        return Err("组件完整性校验失败，请重新下载".into());
    }
    guard.recheck()?;
    Ok(guard)
}
fn component_info_name(id: &str) -> (&'static str, &'static str) {
    match id {
        "base" => ("基础代理组", "提供代理、DNS 与分流。其他组件依赖此组件。"),
        "quic" => ("QUIC 组", "提供 Hysteria2 与 TUIC 节点，使用独立进程。"),
        _ => (
            "TUN 组",
            "提供 TUN 接管，使用独立进程。与 LAN 重定向接管互斥。",
        ),
    }
}

impl MihomoManager {
    pub(crate) async fn component_request(&self, path: &str, body: &[u8]) -> Result<Value, String> {
        if body.len() > 8192 {
            return Err("组件请求超过大小限制".into());
        }
        let _transition = self.transition.lock().await;
        match path {
            "/api/components/install" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Request {
                    id: String,
                    directory: String,
                    #[serde(default)]
                    proxy: bool,
                    #[serde(default)]
                    cache_only: bool,
                }
                let r: Request = serde_json::from_slice(body).map_err(|_| "组件下载参数无效")?;
                self.install_component(&r.id, &r.directory, r.proxy, r.cache_only)
                    .await?;
            }
            "/api/components/uninstall" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Request {
                    id: String,
                    confirmed: bool,
                }
                let r: Request = serde_json::from_slice(body).map_err(|_| "组件卸载参数无效")?;
                if !r.confirmed {
                    return Err("请再次确认卸载组件".into());
                }
                self.uninstall_component(&r.id).await?;
            }
            "/api/components/config" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Request {
                    id: String,
                    enabled: Option<bool>,
                    auto_start: Option<bool>,
                    with_quic: Option<bool>,
                }
                let r: Request = serde_json::from_slice(body).map_err(|_| "组件运行参数无效")?;
                valid_id(&r.id)?;
                if r.enabled.is_none() && r.auto_start.is_none() {
                    return Err("请选择需要修改的运行设置".into());
                }
                if r.with_quic.is_some() {
                    self.configure_component_linked(&r.id, r.enabled, r.auto_start, r.with_quic)
                        .await?;
                } else {
                    self.configure_component(&r.id, r.enabled, r.auto_start)
                        .await?;
                }
            }
            "/api/components/tun" => {
                let tun: TunSettings = serde_json::from_slice(body).map_err(|_| "TUN 参数无效")?;
                validate_tun(&tun)?;
                let mut next = self.components.settings.read().unwrap().clone();
                if next.tun.installed.is_none() {
                    return Err("请先下载 TUN 组件".into());
                }
                next.tun_settings = tun;
                self.apply_component_settings(next).await?;
            }
            _ => return Err("组件操作不存在".into()),
        }
        Ok(self.component_snapshot().await)
    }
    async fn save_components(&self, next: &ComponentSettings) -> Result<(), String> {
        storage::save_json_async(&self.database_path, "component_settings", next).await?;
        *self.components.settings.write().unwrap() = next.clone();
        Ok(())
    }
    async fn install_component(
        &self,
        id: &str,
        directory: &str,
        proxy: bool,
        cache_only: bool,
    ) -> Result<(), String> {
        let item = artifact(id)?;
        let progress = DownloadAttempt::new(&self.components, id, item.size_bytes);
        let result = self
            .install_component_inner(id, directory, proxy, cache_only, item, &progress)
            .await;
        progress.finish(&result);
        result
    }
    async fn install_component_inner(
        &self,
        id: &str,
        directory: &str,
        proxy: bool,
        cache_only: bool,
        item: Artifact,
        progress: &DownloadAttempt<'_>,
    ) -> Result<(), String> {
        let mut config = self.components.settings.read().unwrap().clone();
        if config.get(id).enabled {
            return Err("请先停止此组件，再安装或更换目录".into());
        }
        progress.phase("verifying");
        let requested_directory = directory.to_string();
        let expected_item = item.clone();
        let (guard, version, destination, already) = component_storage_io(move || {
            let guard = DirectoryGuard::open(&requested_directory, true)?;
            let root = component_root(&guard)?;
            let group = owned_dir(&root, &expected_item.id)?;
            let version_name = format!("{}-{}", COMPONENT_VERSION, &expected_item.sha256[..16]);
            let version = owned_dir(&group, &version_name)?;
            let destination = version.join(&expected_item.file);
            let already = cached_component_matches(&guard, &expected_item);
            Ok((guard, version, destination, already))
        })
        .await?;
        self.remember_component_storage_unlocked(&guard).await?;
        let real_binary = component_binary_path(&guard.path, &item);
        let temp = version.join(format!(".download-{}.part", random_hex()?));
        // A complete, hash-verified cache is already the final artifact. Reuse
        // it even when the storage no longer has room for another download;
        // only a real download needs the artifact size plus the safety reserve.
        if !component_storage_sufficient(guard.free, item.size_bytes, already) {
            let required = item.size_bytes.saturating_add(RESERVE_BYTES);
            return Err(format!(
                "存储空间不足，至少需要 {} MiB 可用空间",
                required.div_ceil(1024 * 1024)
            ));
        }
        if !already {
            if cache_only {
                return Err("已校验的本地组件缓存不存在或校验不符，未连接下载服务".into());
            }
            if destination.exists() {
                return Err("组件目标文件已存在且校验不符，请选择其他目录".into());
            }
            let profile = crate::project::DownloadProfile::from_settings(&self.settings(), proxy)
                .map_err(str::to_string)?;
            let client = profile.component_client().map_err(str::to_string)?;
            let release_client = profile.client(true).map_err(str::to_string)?;
            let (url, release_url) = component_download_urls(&item);
            progress.phase("downloading");
            let response =
                fetch_component_response(&client, &url, &release_client, &release_url).await?;
            if response
                .content_length()
                .is_some_and(|n| n != item.size_bytes)
            {
                return Err("下载文件大小与组件目录不符".into());
            }
            let result = async {
                let mut file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(&temp)
                    .map_err(|_| "无法创建组件临时文件")?;
                let _temporary = DownloadTemp(temp.clone());
                receive_component(response, &mut file, &item, progress, || guard.recheck()).await?;
                progress.phase("saving");
                let staged = temp.clone();
                component_storage_io(move || {
                    file.sync_all().map_err(|_| "无法保存组件文件")?;
                    drop(file);
                    validate_elf(&staged, arch())?;
                    fs::set_permissions(&staged, fs::Permissions::from_mode(0o755))
                        .map_err(|_| "存储不支持组件执行权限".to_string())
                })
                .await?;
                progress.phase("verifying");
                guard.recheck()?;
                let info = tokio::time::timeout(
                    Duration::from_secs(8),
                    Command::new(&temp)
                        .arg("--component-info")
                        .stdin(Stdio::null())
                        .stderr(Stdio::null())
                        .kill_on_drop(true)
                        .output(),
                )
                .await
                .map_err(|_| "组件身份校验超时")?
                .map_err(|_| "组件无法在当前设备运行")?;
                if !info.status.success() || info.stdout.len() > 8192 {
                    return Err("组件身份校验失败".into());
                }
                let info: Value =
                    serde_json::from_slice(&info.stdout).map_err(|_| "组件身份信息无效")?;
                if info["id"] != id || info["version"] != item.core_version {
                    return Err("组件类型或版本不匹配".into());
                }
                progress.phase("installing");
                guard.recheck()?;
                let (staged, final_path, parent) =
                    (temp.clone(), destination.clone(), version.clone());
                component_storage_io(move || {
                    fs::rename(&staged, &final_path).map_err(|_| "无法提交组件文件")?;
                    File::open(&parent)
                        .and_then(|f| f.sync_all())
                        .map_err(|_| "无法同步组件目录".to_string())
                })
                .await?;
                Ok::<(), String>(())
            }
            .await;
            result?;
        }
        progress.phase("installing");
        guard.recheck()?;
        config.get_mut(id).installed = Some(Installed {
            directory: guard.path.to_string_lossy().into_owned(),
            binary_path: real_binary.to_string_lossy().into_owned(),
            size_bytes: item.size_bytes,
            sha256: item.sha256,
            version: COMPONENT_VERSION.into(),
            core_version: item.core_version,
            mount: guard.mount,
        });
        self.save_components(&config).await?;
        self.components.errors.write().unwrap().remove(id);
        Ok(())
    }
    async fn configure_component(
        &self,
        id: &str,
        enabled: Option<bool>,
        auto_start: Option<bool>,
    ) -> Result<(), String> {
        self.configure_component_linked(id, enabled, auto_start, None)
            .await
    }
    async fn configure_component_linked(
        &self,
        id: &str,
        enabled: Option<bool>,
        auto_start: Option<bool>,
        with_quic: Option<bool>,
    ) -> Result<(), String> {
        let mut next = self.components.settings.read().unwrap().clone();
        if let Some(quic) = with_quic {
            if id != "base" || enabled != Some(true) {
                return Err("联动 QUIC 参数仅可用于启用基础代理组".into());
            }
            if quic && next.quic.installed.is_none() {
                return Err("请先下载 QUIC 组".into());
            }
            next.quic.enabled = quic;
        }
        if (enabled == Some(true) || auto_start == Some(true)) && next.get(id).installed.is_none() {
            return Err(format!("请先下载{}", component_info_name(id).0));
        }
        if !next.managed && auto_start == Some(true) {
            return Err("请先启用基础代理组，完成组件模式切换后再设置开机自启".into());
        }
        if let Some(enabled) = enabled {
            next.get_mut(id).enabled = enabled;
        }
        if let Some(auto_start) = auto_start {
            next.get_mut(id).auto_start = auto_start;
        }
        if next.quic.enabled || next.tun.enabled {
            if !next.base.enabled {
                return Err("请先启用基础代理组；停止基础组前须先停止 QUIC 与 TUN 组件".into());
            }
        }
        if (next.quic.auto_start || next.tun.auto_start) && !next.base.auto_start {
            return Err("请先开启基础代理组的开机自启".into());
        }
        if (next.tun.enabled || next.tun.auto_start) && self.settings().redirect_enabled {
            return Err("请先关闭 LAN 重定向接管，再启用 TUN 或其开机自启".into());
        }
        if id == "base" && enabled == Some(true) {
            next.managed = true;
        }
        if !next.managed && id != "base" && (enabled == Some(true) || auto_start == Some(true)) {
            return Err("请先启用基础代理组，进入组件模式".into());
        }
        if next.bridge_secret.is_empty() {
            next.bridge_secret = random_hex()?;
        }
        if enabled == Some(false) && id != "base" && auto_start != Some(true) {
            // Stopping capture must remain possible after its storage disappears.
            // Existing base sockets can safely retain their mark until the next
            // restart; stopped QUIC bridges fail closed in that existing process.
            self.save_components(&next).await?;
            let result = self.stop_helper(id).await;
            if let Err(error) = &result {
                self.components
                    .errors
                    .write()
                    .unwrap()
                    .insert(id.into(), error.clone());
            } else {
                self.components.errors.write().unwrap().remove(id);
            }
            return result;
        }
        if enabled == Some(true) || auto_start == Some(true) {
            for id in IDS {
                if next.get(id).enabled || next.get(id).auto_start {
                    let installed = next
                        .get(id)
                        .installed
                        .clone()
                        .ok_or("请先下载所需组件")?;
                    component_storage_io(move || verify_installed(&installed).map(|_| ())).await?;
                }
            }
        }
        if enabled.is_none() {
            return self.save_components(&next).await;
        }
        self.apply_component_settings(next).await
    }
    async fn apply_component_settings(&self, next: ComponentSettings) -> Result<(), String> {
        let old = self.components.settings.read().unwrap().clone();
        let old_settings = self.settings();
        let mut candidate = old_settings.clone();
        if next.managed {
            let base = next.base.installed.as_ref().ok_or("请先下载基础代理组")?;
            candidate.binary_path = base.binary_path.clone();
            if candidate.data_dir.trim().is_empty() {
                candidate.data_dir = component_data_dir(base).to_string_lossy().into_owned();
            }
            candidate.enabled = next.base.enabled;
            if !candidate.enabled {
                candidate.redirect_enabled = false;
            }
        }
        let runtime_change = old.managed != next.managed
            || old.base.enabled != next.base.enabled
            || old.quic.enabled != next.quic.enabled
            || old.tun.enabled != next.tun.enabled
            || ((old.tun.enabled || next.tun.enabled)
                && serde_json::to_value(&old.tun_settings).unwrap()
                    != serde_json::to_value(&next.tun_settings).unwrap());
        storage::save_json_async(
            &self.database_path,
            "component_transition",
            &Some(ComponentJournal {
                old: old.clone(),
                settings: old_settings.clone(),
                quanx_cache: None,
            }),
        )
        .await?;
        *self.components.settings.write().unwrap() = next.clone();
        let result = self.apply_settings_inner(candidate, runtime_change).await;
        if let Err(error) = result {
            let restore = self.rollback_component_settings(&old, &old_settings).await;
            return Err(operation_recovery_error(error, restore));
        }
        if let Err(error) = self.save_components(&next).await {
            let restore = self.rollback_component_settings(&old, &old_settings).await;
            return Err(operation_recovery_error(error, restore));
        }
        if let Err(error) = storage::save_json_async(
            &self.database_path,
            "component_transition",
            &Option::<ComponentJournal>::None,
        )
        .await
        {
            let restore = self.rollback_component_settings(&old, &old_settings).await;
            return Err(operation_recovery_error(error, restore));
        }
        self.components.errors.write().unwrap().clear();
        Ok(())
    }
    async fn rollback_component_settings(
        &self,
        old: &ComponentSettings,
        settings: &MihomoSettings,
    ) -> Result<(), String> {
        *self.components.settings.write().unwrap() = old.clone();
        self.apply_settings_inner(settings.clone(), true).await?;
        self.save_components(old).await?;
        storage::save_json_async(
            &self.database_path,
            "component_transition",
            &Option::<ComponentJournal>::None,
        )
        .await
    }
    pub(crate) async fn component_boot(&self) -> Result<(), String> {
        let _transition = self.transition.lock().await;
        if self.components.load_error {
            self.settings.write().unwrap().enabled = false;
            return Err("组件配置读取失败，已停止自动启动".into());
        }
        self.recover_tun_state().await?;
        let recovery = storage::load_json::<Option<ComponentJournal>>(
            &self.database_path,
            "component_transition",
            None,
        );
        match recovery {
            Ok(Some(Some(journal))) => {
                let mut values = vec![
                    (
                        "component_settings",
                        serde_json::to_value(&journal.old).map_err(|_| "组件恢复记录无效")?,
                    ),
                    (
                        "mihomo_settings",
                        serde_json::to_value(&journal.settings).map_err(|_| "程序恢复记录无效")?,
                    ),
                    ("component_transition", json!(null)),
                ];
                if let Some(cache) = &journal.quanx_cache {
                    values.push((
                        "quanx_cache",
                        serde_json::to_value(cache).map_err(|_| "订阅恢复记录无效")?,
                    ));
                }
                storage::save_json_batch_async(&self.database_path, &values).await?;
                *self.components.settings.write().unwrap() = journal.old;
                *self.settings.write().unwrap() = journal.settings;
                if let Some(cache) = journal.quanx_cache {
                    self.set_quanx_cache(cache);
                }
            }
            Err(_) => {
                self.settings.write().unwrap().enabled = false;
                return Err("组件切换恢复记录无效，已停止自动启动".into());
            }
            _ => (),
        }
        let mut next = self.components.settings.read().unwrap().clone();
        if !next.managed {
            return Ok(());
        }
        next.base.enabled = next.base.auto_start;
        next.quic.enabled = next.quic.auto_start && next.base.enabled;
        next.tun.enabled = next.tun.auto_start && next.base.enabled;
        // Persist intent before startup. Missing storage is an error, never a fallback location.
        self.save_components(&next).await?;
        let mut settings = self.settings();
        settings.enabled = next.base.enabled;
        if !settings.enabled {
            settings.redirect_enabled = false;
        }
        if let Some(base) = &next.base.installed {
            settings.binary_path = base.binary_path.clone();
            if settings.data_dir.trim().is_empty() {
                settings.data_dir = component_data_dir(base).to_string_lossy().into_owned();
            }
        }
        storage::save_json_async(&self.database_path, "mihomo_settings", &settings).await?;
        *self.settings.write().unwrap() = settings;
        Ok(())
    }
    pub(crate) fn component_abort_boot(&self, error: String) {
        self.settings.write().unwrap().enabled = false;
        self.components
            .errors
            .write()
            .unwrap()
            .insert("base".into(), error);
    }
    pub(crate) async fn component_snapshot(&self) -> Value {
        let config = self.components.settings.read().unwrap().clone();
        let base_status = self.status().await;
        // Opportunistic crash cleanup also covers a status read before the next
        // supervisor tick. Never interrupt a component transition in progress.
        if let Ok(_transition) = self.transition.try_lock() {
            if config.managed && !base_status.running {
                for id in ["tun", "quic"] {
                    if let Err(error) = self.stop_helper(id).await {
                        self.components
                            .errors
                            .write()
                            .unwrap()
                            .insert(id.into(), error);
                    }
                }
            } else {
                let exited = {
                    let mut children = self.components.children.lock().await;
                    match children.get_mut("tun") {
                        Some(child) => matches!(child.try_wait(), Ok(Some(_))),
                        None => self.components.tun_ownership.lock().unwrap().is_some(),
                    }
                };
                if exited {
                    let result = self.stop_helper("tun").await;
                    self.components.errors.write().unwrap().insert(
                        "tun".into(),
                        result
                            .err()
                            .unwrap_or_else(|| "TUN 组件已退出，接管规则已清理，等待恢复".into()),
                    );
                }
            }
        }
        let install_records: Vec<_> = IDS
            .iter()
            .map(|id| (*id, config.get(id).installed.clone()))
            .collect();
        let install_errors = component_storage_io(move || {
            Ok(install_records
                .into_iter()
                .map(|(id, record)| {
                    let error = record.and_then(|record| installed_guard(&record).err());
                    (id, error)
                })
                .collect::<BTreeMap<_, _>>())
        })
        .await
        .unwrap_or_else(|error| IDS.iter().map(|id| (*id, Some(error.clone()))).collect());
        let child_statuses: BTreeMap<_, _> = {
            let mut children = self.components.children.lock().await;
            IDS.iter()
                .filter(|id| **id != "base")
                .map(|id| {
                    let status = match children.get_mut(*id) {
                        Some(child) => match child.try_wait() {
                            Ok(None) => (true, child.id()),
                            _ => (false, None),
                        },
                        None => (false, None),
                    };
                    (*id, status)
                })
                .collect()
        };
        let mut components = Vec::new();
        for id in IDS {
            let cfg = config.get(id);
            let install_error = install_errors.get(id).cloned().flatten();
            let installed = cfg.installed.is_some() && install_error.is_none();
            let (running, pid) = if id == "base" {
                (
                    config.managed && base_status.running,
                    if config.managed {
                        base_status.pid
                    } else {
                        None
                    },
                )
            } else {
                child_statuses.get(id).copied().unwrap_or((false, None))
            };
            let item = artifact(id).ok();
            let (name, description) = component_info_name(id);
            let errors = self.components.errors.read().unwrap();
            let download = self
                .components
                .downloads
                .read()
                .unwrap()
                .get(id)
                .map(|progress| progress.view(Instant::now()));
            components.push(json!({"id":id,"name":name,"description":description,
                "installed":installed,"installation_recorded":cfg.installed.is_some(),"enabled":cfg.enabled,"auto_start":cfg.auto_start,"running":running,"pid":pid,
                "size_bytes":item.as_ref().map(|a| a.size_bytes),"installed_size_bytes":cfg.installed.as_ref().map(|i|i.size_bytes),
                "required_space_bytes":item.as_ref().map(|a|a.size_bytes.saturating_add(RESERVE_BYTES)),
                "version":cfg.installed.as_ref().map(|i|i.version.as_str()).unwrap_or(""),
                "directory":cfg.installed.as_ref().map(|i|i.directory.as_str()).unwrap_or(""),
                "last_error":install_error.or_else(||errors.get(id).cloned()).unwrap_or_default(),
                "download_available":item.is_some(),"download":download,"capabilities":item.map(|a|a.capabilities).unwrap_or_default()}));
        }
        json!({"ok":true,"managed":config.managed,"download_base":DOWNLOAD_BASE,"version":crate::project::version(),
            "components":components,"tun":config.tun_settings,"settings":self.settings_view(),"status":base_status})
    }
    pub(crate) fn component_directory_check(path: &str, id: Option<&str>) -> Value {
        match DirectoryGuard::open(path, true) {
            Ok(guard) => {
                let mut view = serde_json::to_value(guard.view(path)).unwrap();
                let cache_available = id
                    .and_then(|id| artifact(id).ok())
                    .is_some_and(|item| cached_component_matches(&guard, &item));
                view["cache_available"] = json!(cache_available);
                view
            }
            Err(reason) => {
                json!({"ok":false,"requested_path":path,"path":path,"free_bytes":0,"total_bytes":0,"writable":false,"persistent":false,"cache_available":false,"reason":reason,"error":reason})
            }
        }
    }
    pub(crate) fn component_directories(&self) -> Value {
        let mut paths = vec![self.home.parent().unwrap_or(&self.home).to_path_buf()];
        if let Ok(all) = mounts() {
            let sr7410 = crate::platform::sr7410_enabled();
            paths.extend(all.into_iter().map(|m| m.identity.point).filter(|p| {
                p.starts_with("/mnt")
                    || p.starts_with("/media")
                    || (sr7410 && p.starts_with("/Plugin"))
                    || p.starts_with("/opt")
            }));
        }
        paths.extend(
            self.components
                .settings
                .read()
                .unwrap()
                .clone()
                .base
                .installed
                .into_iter()
                .map(|i| PathBuf::from(i.directory)),
        );
        paths.sort();
        paths.dedup();
        let directories: Vec<_> = paths
            .iter()
            .filter_map(|p| DirectoryGuard::open(&p.to_string_lossy(), false).ok())
            .map(|g| g.view(&g.path.to_string_lossy()))
            .collect();
        json!({"ok":true,"directories":directories})
    }
    pub(super) fn component_preflight_settings(
        &self,
        settings: &MihomoSettings,
    ) -> Result<(), String> {
        let config = self.components.settings.read().unwrap().clone();
        if !config.managed {
            return Ok(());
        }
        if settings.enabled != config.base.enabled {
            return Err("请通过组件开关启用或停止基础代理组".into());
        }
        if let Some(base) = config.base.installed.as_ref() {
            if settings.binary_path != base.binary_path {
                return Err("组件模式由系统管理核心路径，请在组件卡片中更换安装目录".into());
            }
        } else if settings.enabled
            || settings.redirect_enabled
            || settings.binary_path != self.settings().binary_path
        {
            return Err("基础代理组尚未安装，请重新安装后启用".into());
        }
        if settings.redirect_enabled && (config.tun.enabled || config.tun.auto_start) {
            return Err("请先关闭 TUN 及其开机自启，再启用 LAN 重定向接管".into());
        }
        for server in settings
            .dns
            .nameserver
            .iter()
            .chain(&settings.dns.default_nameserver)
            .chain(&settings.dns.proxy_server_nameserver)
            .chain(&settings.dns.fallback)
        {
            let value = server.to_ascii_lowercase();
            if value.starts_with("quic://") || value.starts_with("h3://") || value.contains("#h3") {
                return Err(
                    "组件模式暂不提供 DoQ 或 HTTP/3 DNS，请使用 DoH、DoT 或普通 DNS".into(),
                );
            }
        }
        Ok(())
    }
    pub(super) async fn component_check_node(
        &self,
        runtime: &control::MihomoRuntime,
        name: &str,
    ) -> Result<(), String> {
        let cfg = self.components.settings.read().unwrap().clone();
        if !cfg.managed {
            return Ok(());
        }
        let mut selected = name;
        let mut seen = std::collections::HashSet::new();
        for _ in 0..32 {
            if !seen.insert(selected) {
                break;
            }
            if let Some(node) = runtime.nodes.iter().find(|n| n.name == selected) {
                if matches!(
                    node.node_type.to_ascii_lowercase().as_str(),
                    "hysteria2" | "tuic"
                ) {
                    if !cfg.quic.enabled || cfg.quic.installed.is_none() {
                        return Err("此节点需要 QUIC 组，请先下载并启用该组件".into());
                    }
                    let mut children = self.components.children.lock().await;
                    let running = children
                        .get_mut("quic")
                        .is_some_and(|c| matches!(c.try_wait(), Ok(None)));
                    if !running {
                        return Err("QUIC 组件未运行，请在配置页检查运行状态".into());
                    }
                }
                return Ok(());
            }
            if let Some(group) = runtime.groups.iter().find(|g| g.name == selected) {
                selected = &group.selected;
            } else {
                break;
            }
        }
        Ok(())
    }
    pub(super) async fn component_refresh_quic_provider(&self, name: &str) -> Result<(), String> {
        let cfg = self.components.settings.read().unwrap().clone();
        if !cfg.managed || !cfg.quic.enabled {
            return Ok(());
        }
        let socket = self.home.join("quic-controller.sock");
        let client = reqwest::Client::builder()
            .no_proxy()
            .unix_socket(socket.as_path())
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|_| "无法连接 QUIC 组件")?;
        let mut url = reqwest::Url::parse("http://localhost/providers/proxies/").unwrap();
        url.path_segments_mut().unwrap().pop_if_empty().push(name);
        let response = client
            .put(url)
            .bearer_auth(&cfg.bridge_secret)
            .send()
            .await
            .map_err(|_| "QUIC 订阅同步失败，基础组未更新")?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err("QUIC 订阅同步未完成，请稍后重试".into())
        }
    }
    pub(super) fn component_command_env(&self, command: &mut Command) -> Result<(), String> {
        self.component_command_env_for_role(command, "base")
    }
    pub(super) fn component_command_env_for_role(
        &self,
        command: &mut Command,
        role: &str,
    ) -> Result<(), String> {
        command
            .env_remove("MERIDIAN_QUIC_BRIDGE_PORT")
            .env_remove("MERIDIAN_QUIC_BRIDGE_SECRET");
        apply_component_go_runtime_env(command, role);
        let cfg = self.components.settings.read().unwrap().clone();
        if cfg.managed {
            let parent = unsafe { libc::getpid() };
            unsafe {
                command.pre_exec(move || {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::getppid() != parent {
                        return Err(std::io::Error::other("component owner exited"));
                    }
                    Ok(())
                });
            }
        }
        if cfg.managed && cfg.quic.enabled {
            command
                .env(
                    "MERIDIAN_QUIC_BRIDGE_PORT",
                    self.component_bridge_port()?.to_string(),
                )
                .env("MERIDIAN_QUIC_BRIDGE_SECRET", &cfg.bridge_secret);
        }
        Ok(())
    }
    fn component_bridge_port(&self) -> Result<u16, String> {
        let mut port = self.components.bridge_port.lock().unwrap();
        if let Some(port) = *port {
            return Ok(port);
        }
        // Prefer a dedicated loopback port outside Linux's ephemeral range
        // (32768-60999) so helper restarts do not collide with outbound sockets.
        for candidate in 23500..=23599u16 {
            if let Ok(listener) = std::net::TcpListener::bind(("127.0.0.1", candidate)) {
                drop(listener);
                *port = Some(candidate);
                return Ok(candidate);
            }
        }
        let listener =
            std::net::TcpListener::bind(("127.0.0.1", 0)).map_err(|_| "无法分配组件通信端口")?;
        let chosen = listener
            .local_addr()
            .map_err(|_| "无法分配组件通信端口")?
            .port();
        *port = Some(chosen);
        Ok(chosen)
    }
    pub(super) fn component_render(&self, bytes: Vec<u8>) -> Result<Vec<u8>, String> {
        let cfg = self.components.settings.read().unwrap().clone();
        if !cfg.managed || !cfg.tun.enabled {
            return Ok(bytes);
        }
        let mut value: Value = serde_json::from_slice(&bytes).map_err(|_| "组件配置格式无效")?;
        value["routing-mark"] = json!(COMPONENT_MARK);
        serde_json::to_vec_pretty(&value).map_err(|_| "组件配置生成失败".into())
    }
    pub(super) async fn validate_component_candidate(
        &self,
        settings: &MihomoSettings,
        path: &Path,
        timeout: Duration,
    ) -> Result<(), String> {
        let mut command = Command::new(&settings.binary_path);
        self.component_command_env(&mut command)?;
        command
            .arg("-t")
            .arg("-d")
            .arg(&settings.data_dir)
            .arg("-f")
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let status = tokio::time::timeout(timeout, command.status())
            .await
            .map_err(|_| "核心配置校验超时，已保留原配置")?
            .map_err(|_| "核心配置校验无法运行")?;
        if status.success() {
            Ok(())
        } else {
            Err("核心配置校验未通过。请检查订阅、规则及所需组件，原配置已保留".into())
        }
    }
    async fn start_helper(&self, id: &str, settings: &MihomoSettings) -> Result<(), String> {
        let cfg = self.components.settings.read().unwrap().clone();
        let c = cfg.get(id);
        if !cfg.managed || !c.enabled {
            return Ok(());
        }
        let mut children = self.components.children.lock().await;
        if let Some(child) = children.get_mut(id) {
            match child.try_wait() {
                Ok(None) => return Ok(()),
                Ok(Some(_)) => {
                    children.remove(id);
                }
                Err(_) => return Err("无法确认原组件进程状态".into()),
            }
        }
        if id == "tun" {
            self.clear_tun_bypass().await?;
        }
        let installed = c.installed.clone().ok_or("请先下载所需组件")?;
        let installed_check = installed.clone();
        let guard = component_storage_io(move || verify_installed(&installed_check)).await?;
        let root = component_root(&guard)?;
        let group = owned_dir(&root, id)?;
        let data = owned_dir(&group, "data")?;
        fs::set_permissions(&data, fs::Permissions::from_mode(0o700))
            .map_err(|_| "无法保护组件数据目录")?;
        let real_data = component_data_dir(&installed);
        let socket = self.home.join(format!("{id}-controller.sock"));
        if socket.as_os_str().len() > 100 {
            return Err("组件控制目录路径过长".into());
        }
        let mut value = json!({"allow-lan":false,"bind-address":"127.0.0.1","mode":"rule","log-level":"warning","ipv6":false,
            "external-controller-unix":socket,"secret":cfg.bridge_secret,"rules":["MATCH,REJECT"],
            "profile":{"store-selected":false,"store-fake-ip":false},"geo-auto-update":false,
            "geodata-loader":"memconservative"});
        if id == "quic" {
            let base: Value = serde_json::from_slice(&self.render_for_settings(settings)?)
                .map_err(|_| "基础配置格式无效")?;
            // Base already runs provider health checks across the QUIC bridge.
            // Disabling duplicate probes inside the QUIC helper saves sockets and RAM.
            let mut providers = base["proxy-providers"].clone();
            disable_quic_helper_health_checks(&mut providers);
            value["proxy-providers"] = providers;
            value["dns"] = base["dns"].clone();
            value["dns"].as_object_mut().unwrap().remove("listen");
            value["dns"]["enhanced-mode"] = json!("redir-host");
            // The helper has no base policy groups and intentionally rejects
            // unmatched traffic. Its internal DNS must not follow that rule;
            // keep the user's upstreams and leave the base DNS policy intact.
            value["dns"]["respect-rules"] = json!(false);
            if cfg.tun.enabled {
                value["routing-mark"] = json!(COMPONENT_MARK);
            }
        } else {
            validate_tun(&cfg.tun_settings)?;
            if !Path::new("/dev/net/tun").exists() {
                return Err("设备未提供 /dev/net/tun，无法启用 TUN".into());
            }
            if unsafe { libc::geteuid() } != 0 {
                return Err("TUN 接管需要管理员权限".into());
            }
            let existing = Path::new("/sys/class/net").join(&cfg.tun_settings.interface_name);
            if existing.exists() {
                return Err("TUN 接口名称已被占用，请选择其他名称".into());
            }
            value["proxies"] = json!([{"name":"__meridian_base","type":"socks5","server":"127.0.0.1","port":settings.mixed_port,"udp":true}]);
            value["rules"] = json!(["MATCH,__meridian_base"]);
            value["dns"] = json!({"enable":true,"enhanced-mode":"redir-host","nameserver":[format!("udp://127.0.0.1:{}",settings.dns_port)]});
            value["tun"] = json!({"enable":true,"device":cfg.tun_settings.interface_name,"stack":cfg.tun_settings.stack,
                "auto-route":cfg.tun_settings.auto_route,"strict-route":cfg.tun_settings.strict_route,
                "inet4-address":["198.19.0.1/30"],"auto-detect-interface":true,"auto-redirect":false,
                "dns-hijack":["any:53"],"iproute2-table-index":TUN_TABLE,"iproute2-rule-index":TUN_RULE});
        }
        let path = real_data.join("config.json");
        guard.recheck()?;
        write_private_atomic(
            &data.join("config.json"),
            &serde_json::to_vec_pretty(&value).map_err(|_| "组件配置生成失败")?,
        )?;
        let mut command = Command::new(&installed.binary_path);
        self.component_command_env_for_role(&mut command, id)?;
        command
            .arg("-d")
            .arg(&real_data)
            .arg("-f")
            .arg(&path)
            .current_dir(&real_data)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        // Ask the helper to release TUN routes if its owning manager disappears.
        let parent = unsafe { libc::getpid() };
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    return Err(std::io::Error::other("component owner exited"));
                }
                Ok(())
            });
        }
        guard.recheck()?;
        if id == "tun" {
            self.prepare_tun_network(&cfg.tun_settings, &installed, &path)
                .await?;
        }
        let child = match command.spawn() {
            Ok(c) => c,
            Err(_) => {
                if id == "tun" {
                    let _ = self.clear_tun_bypass().await;
                }
                return Err(format!("{}启动失败", component_info_name(id).0));
            }
        };
        children.insert(id.into(), child);
        if id == "tun" {
            let mut ownership = self
                .components
                .tun_ownership
                .lock()
                .unwrap()
                .clone()
                .ok_or("TUN 所有权记录缺失")?;
            ownership.pid = children.get(id).and_then(Child::id);
            ownership.start_time = ownership.pid.and_then(process_start_time);
            if let Err(error) = self.save_tun_ownership(Some(ownership)).await {
                if let Some(child) = children.get_mut(id) {
                    terminate_core(child, CORE_STOP_GRACE, CORE_STOP_KILL_WAIT).await?;
                }
                children.remove(id);
                let _ = self.clear_tun_bypass().await;
                return Err(error);
            }
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .unix_socket(socket.as_path())
            .timeout(Duration::from_millis(500))
            .build()
            .map_err(|_| "无法创建组件状态连接")?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let result = loop {
            if let Some(child) = children.get_mut(id) {
                if child
                    .try_wait()
                    .map_err(|_| "无法读取组件进程状态")?
                    .is_some()
                {
                    break Err("组件启动后退出，请检查配置、权限及所需内核功能".to_string());
                }
            }
            let ready = async {
                let response = client
                    .get("http://localhost/version")
                    .bearer_auth(&cfg.bridge_secret)
                    .send()
                    .await
                    .ok()?;
                if !response.status().is_success() {
                    return None;
                }
                let body = response.bytes().await.ok()?;
                let v: Value = serde_json::from_slice(&body).ok()?;
                if v["component_id"] != id
                    || v["component_ready"] != true
                    || (id == "quic" && v["bridge_ready"] != true)
                {
                    return None;
                }
                Some(())
            }
            .await
            .is_some();
            if ready {
                break Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                break Err("组件启动超时，未启用接管".into());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        if let Err(error) = result {
            if let Some(child) = children.get_mut(id) {
                terminate_core(child, CORE_STOP_GRACE, CORE_STOP_KILL_WAIT).await?;
            }
            children.remove(id);
            if id == "tun" {
                let _ = self.clear_tun_bypass().await;
            }
            return Err(error);
        }
        if id == "tun" {
            if let Err(error) = self.capture_tun_network().await {
                if let Some(child) = children.get_mut(id) {
                    terminate_core(child, CORE_STOP_GRACE, CORE_STOP_KILL_WAIT).await?;
                }
                children.remove(id);
                let _ = self.clear_tun_bypass().await;
                return Err(error);
            }
        }
        self.components.errors.write().unwrap().remove(id);
        Ok(())
    }
    async fn stop_helper(&self, id: &str) -> Result<(), String> {
        let mut children = self.components.children.lock().await;
        if let Some(child) = children.get_mut(id) {
            terminate_core(child, CORE_STOP_GRACE, CORE_STOP_KILL_WAIT).await?;
        }
        children.remove(id);
        if id == "tun" {
            self.clear_tun_bypass().await?;
        }
        Ok(())
    }
    async fn clear_tun_bypass(&self) -> Result<(), String> {
        let ownership = self.components.tun_ownership.lock().unwrap().clone();
        let Some(ownership) = ownership else {
            return Ok(());
        };
        if !tun_same_namespace(&ownership)? {
            return self.save_tun_ownership(None).await;
        }
        let (rules, routes) = tun_network_state().await?;
        let (remove_rules, remove_routes, foreign) = tun_cleanup_plan(&ownership, &rules, &routes);
        for rule in remove_rules {
            let mut args = vec![
                "-4".into(),
                "rule".into(),
                "del".into(),
                "priority".into(),
                rule.priority.to_string(),
            ];
            args.extend(rule.spec);
            tun_ip(&args, false).await?;
        }
        for route in remove_routes {
            let mut args = vec![
                "-4".into(),
                "route".into(),
                "del".into(),
                "table".into(),
                TUN_TABLE.to_string(),
            ];
            args.extend(route.split_whitespace().map(str::to_string));
            tun_ip(&args, false).await?;
        }
        if foreign {
            return Err(
                "TUN 保留规则或路由表中出现其他服务配置，已保留该配置；请解决占用后重试".into(),
            );
        }
        let (remaining_rules, remaining_routes) = tun_network_state().await?;
        if remaining_rules
            .iter()
            .any(|r| r.priority == BYPASS_RULE || (TUN_RULE..=TUN_RULE + 10).contains(&r.priority))
            || !remaining_routes.is_empty()
        {
            return Err("TUN 接管规则尚未清理完成，未继续切换".into());
        }
        self.save_tun_ownership(None).await
    }
    async fn save_tun_ownership(&self, value: Option<TunOwnership>) -> Result<(), String> {
        storage::save_json_async(&self.database_path, "component_tun_ownership", &value).await?;
        *self.components.tun_ownership.lock().unwrap() = value;
        Ok(())
    }
    async fn prepare_tun_network(
        &self,
        tun: &TunSettings,
        installed: &Installed,
        config: &Path,
    ) -> Result<(), String> {
        let (rules, routes) = tun_network_state().await?;
        tun_network_available(&rules, &routes)?;
        let (boot, namespace) = tun_namespace()?;
        let ownership = TunOwnership {
            boot,
            namespace,
            interface: tun.interface_name.clone(),
            auto_route: tun.auto_route,
            binary: installed.binary_path.clone(),
            config: config.to_string_lossy().into_owned(),
            pid: None,
            start_time: None,
            rules: None,
            routes: None,
        };
        self.save_tun_ownership(Some(ownership)).await?;
        if tun.auto_route {
            if let Err(error) = tun_ip(
                &[
                    "-4".into(),
                    "rule".into(),
                    "add".into(),
                    "priority".into(),
                    BYPASS_RULE.to_string(),
                    "fwmark".into(),
                    "0x4d52".into(),
                    "lookup".into(),
                    "main".into(),
                ],
                false,
            )
            .await
            {
                let recovery = self.clear_tun_bypass().await;
                return Err(operation_recovery_error(error, recovery));
            }
        }
        Ok(())
    }
    async fn capture_tun_network(&self) -> Result<(), String> {
        let mut ownership = self
            .components
            .tun_ownership
            .lock()
            .unwrap()
            .clone()
            .ok_or("TUN 所有权记录缺失")?;
        let (rules, routes) = tun_network_state().await?;
        let (_, _, foreign) = tun_cleanup_plan(&ownership, &rules, &routes);
        if foreign {
            return Err("TUN 启动期间出现路由占用，未完成接管".into());
        }
        ownership.rules = Some(
            rules
                .into_iter()
                .filter(|r| (TUN_RULE..=TUN_RULE + 10).contains(&r.priority))
                .collect(),
        );
        ownership.routes = Some(routes);
        self.save_tun_ownership(Some(ownership)).await
    }
    async fn recover_tun_state(&self) -> Result<(), String> {
        let ownership = self.components.tun_ownership.lock().unwrap().clone();
        let Some(ownership) = ownership else {
            return Ok(());
        };
        if !tun_same_namespace(&ownership)? {
            return self.save_tun_ownership(None).await;
        }
        // The parent may have disappeared between spawn and persisting its PID.
        // Match both the exact executable and private configuration before signalling.
        let pids = tun_owned_processes(&ownership)?;
        for (pid, start) in &pids {
            if process_start_time(*pid).as_ref() == Some(start)
                && unsafe { libc::kill(*pid as libc::pid_t, libc::SIGTERM) } != 0
                && std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
            {
                return Err("无法停止上次 TUN 组件进程，未清理其路由".into());
            }
        }
        let deadline = tokio::time::Instant::now() + CORE_STOP_GRACE;
        while pids
            .iter()
            .any(|(pid, start)| process_start_time(*pid).as_ref() == Some(start))
        {
            if tokio::time::Instant::now() >= deadline {
                return Err("上次 TUN 组件尚未退出，未清理其路由".into());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        self.clear_tun_bypass().await
    }
    pub(super) async fn start_process(&self) -> Result<(), String> {
        if self.is_running().await {
            return Ok(());
        }
        let cfg = self.components.settings.read().unwrap().clone();
        if cfg.managed {
            let base = cfg.base.installed.clone().ok_or("请先下载基础代理组")?;
            component_storage_io(move || verify_installed(&base).map(|_| ())).await?;
            if !cfg.base.enabled {
                return Err("基础代理组尚未启用".into());
            }
            fs::create_dir_all(&self.home).map_err(|_| "无法创建组件控制目录")?;
            self.protect_controller_directory()?;
            // Verify storage before the legacy code can create any runtime directory.
            self.start_helper("quic", &self.settings()).await?;
        }
        let result = self.start_process_inner().await;
        if result.is_ok() {
            if let Err(error) = self.start_helper("tun", &self.settings()).await {
                let _ = self.stop_process_inner().await;
                let _ = self.stop_helper("quic").await;
                return Err(error);
            }
        } else {
            let _ = self.stop_helper("quic").await;
        }
        result
    }
    pub(super) async fn stop_process(&self) -> Result<(), String> {
        self.stop_helper("tun").await?;
        self.stop_process_inner().await?;
        self.stop_helper("quic").await
    }
    pub(super) async fn supervise_components(&self) {
        let _transition = self.transition.lock().await;
        let cfg = self.components.settings.read().unwrap().clone();
        if !cfg.managed {
            return;
        }
        if !self.is_running().await {
            let _ = self.stop_helper("tun").await;
            let _ = self.stop_helper("quic").await;
            return;
        }
        for id in ["quic", "tun"] {
            if cfg.get(id).enabled {
                if let Err(error) = self.start_helper(id, &self.settings()).await {
                    self.components
                        .errors
                        .write()
                        .unwrap()
                        .insert(id.into(), error);
                }
            } else if let Err(error) = self.stop_helper(id).await {
                self.components
                    .errors
                    .write()
                    .unwrap()
                    .insert(id.into(), error);
            }
        }
    }
}

const COMPONENT_MARK: u32 = 0x4d52;
const TUN_TABLE: u32 = 18088;
const TUN_RULE: u32 = 19000;
const BYPASS_RULE: u32 = 18990;
async fn tun_ip(args: &[String], missing_table: bool) -> Result<String, String> {
    let output = tokio::time::timeout(
        Duration::from_secs(3),
        Command::new("ip")
            .args(args)
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| "TUN 路由管理超时")?
    .map_err(|_| "设备缺少 ip 路由管理命令")?;
    if output.stdout.len() > 1024 * 1024 || output.stderr.len() > 8192 {
        return Err("TUN 路由管理输出超过限制".into());
    }
    if !output.status.success() {
        let error = String::from_utf8_lossy(&output.stderr);
        if missing_table
            && output.stdout.is_empty()
            && (error.contains("FIB table does not exist") || error.contains("No such process"))
        {
            return Ok(String::new());
        }
        return Err("TUN 路由管理失败，未继续切换".into());
    }
    String::from_utf8(output.stdout).map_err(|_| "TUN 路由管理输出无效".into())
}
fn parse_tun_rules(text: &str) -> Result<Vec<TunRule>, String> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let (priority, spec) = line.split_once(':').ok_or("TUN 路由规则格式无效")?;
            Ok(TunRule {
                priority: priority
                    .trim()
                    .parse()
                    .map_err(|_| "TUN 路由规则优先级无效")?,
                spec: spec
                    .split_whitespace()
                    .filter(|s| *s != "[detached]")
                    .map(str::to_string)
                    .collect(),
            })
        })
        .collect()
}
async fn tun_network_state() -> Result<(Vec<TunRule>, Vec<String>), String> {
    let rules = tun_ip(&["-4".into(), "rule".into(), "show".into()], false).await?;
    let routes = tun_ip(
        &[
            "-4".into(),
            "route".into(),
            "show".into(),
            "table".into(),
            TUN_TABLE.to_string(),
        ],
        true,
    )
    .await?;
    Ok((
        parse_tun_rules(&rules)?,
        routes
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect(),
    ))
}
fn tun_network_available(rules: &[TunRule], routes: &[String]) -> Result<(), String> {
    if !routes.is_empty()
        || rules.iter().any(|r| {
            r.priority == BYPASS_RULE
                || (TUN_RULE..=TUN_RULE + 10).contains(&r.priority)
                || r.spec
                    .windows(2)
                    .any(|w| w[0] == "lookup" && w[1] == TUN_TABLE.to_string())
        })
    {
        return Err("TUN 路由优先级或路由表已被其他服务占用，未启用接管".into());
    }
    Ok(())
}
fn tun_expected_rule(rule: &TunRule, interface: &str) -> bool {
    let spec: Vec<&str> = rule.spec.iter().map(String::as_str).collect();
    if rule.priority == BYPASS_RULE {
        return spec == ["from", "all", "fwmark", "0x4d52", "lookup", "main"];
    }
    if !(TUN_RULE..=TUN_RULE + 10).contains(&rule.priority) {
        return false;
    }
    spec == ["from", "all", "to", "198.18.0.0/30", "lookup", "18088"]
        || spec
            == [
                "not",
                "from",
                "all",
                "dport",
                "53",
                "lookup",
                "main",
                "suppress_prefixlength",
                "0",
            ]
        || spec
            == [
                "not",
                "from",
                "all",
                "dport",
                "53-53",
                "lookup",
                "main",
                "suppress_prefixlength",
                "0",
            ]
        || spec == ["from", "all", "iif", interface, "goto", "19010"]
        || spec == ["not", "from", "all", "iif", "lo", "lookup", "18088"]
        || spec == ["from", "0.0.0.0", "iif", "lo", "lookup", "18088"]
        || spec == ["from", "0.0.0.0/32", "iif", "lo", "lookup", "18088"]
        || spec == ["from", "198.18.0.0/30", "iif", "lo", "lookup", "18088"]
        || (rule.priority == TUN_RULE + 10 && spec == ["from", "all", "nop"])
}
fn tun_cleanup_plan(
    ownership: &TunOwnership,
    rules: &[TunRule],
    routes: &[String],
) -> (Vec<TunRule>, Vec<String>, bool) {
    let mut remove_rules = Vec::new();
    let mut remove_routes = Vec::new();
    let mut foreign = false;
    let mut recorded = ownership.rules.clone();
    for rule in rules
        .iter()
        .filter(|r| r.priority == BYPASS_RULE || (TUN_RULE..=TUN_RULE + 10).contains(&r.priority))
    {
        let owned = ownership.auto_route
            && tun_expected_rule(rule, &ownership.interface)
            && if rule.priority == BYPASS_RULE {
                true
            } else if let Some(recorded) = recorded.as_mut() {
                if let Some(index) = recorded.iter().position(|r| r == rule) {
                    recorded.remove(index);
                    true
                } else {
                    false
                }
            } else {
                true
            };
        if owned {
            remove_rules.push(rule.clone());
        } else {
            foreign = true;
        }
    }
    for route in routes {
        let words: Vec<_> = route.split_whitespace().collect();
        let own_device = words
            .windows(2)
            .any(|w| w[0] == "dev" && w[1] == ownership.interface);
        if ownership.auto_route
            && own_device
            && ownership
                .routes
                .as_ref()
                .is_none_or(|known| known.contains(route))
        {
            remove_routes.push(route.clone());
        } else {
            foreign = true;
        }
    }
    (remove_rules, remove_routes, foreign)
}
fn tun_namespace() -> Result<(String, u64), String> {
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|_| "无法确认 TUN 恢复记录所属启动周期")?;
    let namespace = fs::metadata("/proc/self/ns/net")
        .map_err(|_| "无法确认 TUN 网络命名空间")?
        .ino();
    Ok((boot.trim().to_string(), namespace))
}
fn tun_same_namespace(ownership: &TunOwnership) -> Result<bool, String> {
    let (boot, namespace) = tun_namespace()?;
    Ok(boot == ownership.boot && namespace == ownership.namespace)
}
fn process_start_time(pid: u32) -> Option<String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, tail) = stat.rsplit_once(") ")?;
    // A reaped or zombie process no longer owns a TUN descriptor.
    if tail.starts_with("Z ") {
        return None;
    }
    tail.split_whitespace().nth(19).map(str::to_string)
}
fn tun_owned_processes(ownership: &TunOwnership) -> Result<Vec<(u32, String)>, String> {
    let mut result = Vec::new();
    for entry in fs::read_dir("/proc")
        .map_err(|_| "无法检查上次 TUN 进程")?
        .flatten()
    {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let Some(start) = process_start_time(pid) else {
            continue;
        };
        let Ok(executable) = fs::read_link(entry.path().join("exe")) else {
            continue;
        };
        let Ok(command) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        if tun_process_matches(ownership, pid, &start, &executable, &command) {
            result.push((pid, start));
        }
    }
    Ok(result)
}
fn tun_process_matches(
    ownership: &TunOwnership,
    pid: u32,
    start: &str,
    executable: &Path,
    command: &[u8],
) -> bool {
    let recorded = ownership.pid == Some(pid) && ownership.start_time.as_deref() == Some(start);
    if ownership.pid == Some(pid)
        && ownership
            .start_time
            .as_ref()
            .is_some_and(|saved| saved != start)
    {
        return false;
    }
    let expected = Path::new(&ownership.binary);
    let deleted = executable
        .to_str()
        .and_then(|path| path.strip_suffix(" (deleted)"))
        .map(Path::new);
    if executable != expected && !(recorded && deleted == Some(expected)) {
        return false;
    }
    let args: Vec<_> = command.split(|b| *b == 0).collect();
    args.windows(2)
        .any(|w| w[0] == b"-f" && w[1] == ownership.config.as_bytes())
}
fn component_data_dir(installed: &Installed) -> PathBuf {
    Path::new(&installed.binary_path)
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("data")
}
fn validate_tun(tun: &TunSettings) -> Result<(), String> {
    let name = &tun.interface_name;
    if name.is_empty()
        || name.len() > 15
        || !name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        || name == "lo"
        || !matches!(tun.stack.as_str(), "system" | "gvisor" | "mixed")
    {
        return Err("TUN 接口或网络栈设置无效".into());
    }
    Ok(())
}
fn validate_elf(path: &Path, arch: &str) -> Result<(), String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = File::open(path).map_err(|_| "无法检查组件架构")?;
    let mut h = [0; 64];
    f.read_exact(&mut h).map_err(|_| "组件 ELF 文件不完整")?;
    let expected = match arch {
        "arm64" => 183u16,
        "amd64" => 62u16,
        _ => return Err("设备架构不支持".into()),
    };
    if &h[..4] != b"\x7fELF"
        || h[4] != 2
        || h[5] != 1
        || h[6] != 1
        || u16::from_le_bytes([h[16], h[17]]) != 2
        || u16::from_le_bytes([h[18], h[19]]) != expected
        || u32::from_le_bytes(h[20..24].try_into().unwrap()) != 1
    {
        return Err("组件架构与设备不符".into());
    }
    let phoff = u64::from_le_bytes(h[32..40].try_into().unwrap());
    let size = u16::from_le_bytes([h[54], h[55]]) as u64;
    let count = u16::from_le_bytes([h[56], h[57]]) as u64;
    let file_len = f.metadata().map_err(|_| "无法检查组件架构")?.len();
    let table_len = size.checked_mul(count).ok_or("组件 ELF 结构无效")?;
    if size < 56
        || count == 0
        || count > 128
        || phoff
            .checked_add(table_len)
            .is_none_or(|end| end > file_len)
    {
        return Err("组件 ELF 结构无效".into());
    }
    for i in 0..count {
        f.seek(SeekFrom::Start(phoff + i * size))
            .map_err(|_| "组件 ELF 结构无效")?;
        let mut p = [0; 56];
        f.read_exact(&mut p).map_err(|_| "组件 ELF 结构无效")?;
        let kind = u32::from_le_bytes(p[..4].try_into().unwrap());
        if kind == 3 {
            return Err("组件必须使用静态可执行文件".into());
        }
        if kind == 1 {
            let offset = u64::from_le_bytes(p[8..16].try_into().unwrap());
            let virtual_address = u64::from_le_bytes(p[16..24].try_into().unwrap());
            let file_size = u64::from_le_bytes(p[32..40].try_into().unwrap());
            let memory_size = u64::from_le_bytes(p[40..48].try_into().unwrap());
            if offset
                .checked_add(file_size)
                .is_none_or(|end| end > file_len)
                || virtual_address.checked_add(memory_size).is_none()
            {
                return Err("组件 ELF 段范围无效".into());
            }
        }
    }
    Ok(())
}

fn component_go_runtime_defaults(role: &str) -> (&'static str, &'static str, &'static str) {
    // Tune Go GC and soft heap limits for embedded routers (e.g. dual-core
    // Cortex-A53 with ~512 MiB RAM) so idle RSS stays low without GC thrashing.
    match role {
        "quic" | "tun" => ("40", "28MiB", "2"),
        _ => ("40", "64MiB", "2"),
    }
}

fn apply_component_go_runtime_env(command: &mut Command, role: &str) {
    let (gogc, gomemlimit, gomaxprocs) = component_go_runtime_defaults(role);
    let max_procs = std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 2).to_string())
        .unwrap_or_else(|_| gomaxprocs.to_string());
    if std::env::var_os("GOGC").is_none() {
        command.env("GOGC", gogc);
    }
    if std::env::var_os("GOMEMLIMIT").is_none() {
        command.env("GOMEMLIMIT", gomemlimit);
    }
    if std::env::var_os("GOMAXPROCS").is_none() {
        command.env("GOMAXPROCS", max_procs);
    }
}

fn disable_quic_helper_health_checks(providers: &mut Value) {
    let Some(map) = providers.as_object_mut() else {
        return;
    };
    for provider in map.values_mut() {
        if let Some(object) = provider.as_object_mut() {
            object.insert("health-check".into(), json!({ "enable": false }));
        }
    }
}

#[cfg(test)]
mod runtime_tuning_tests {
    use super::*;

    #[test]
    fn go_runtime_defaults_match_component_roles() {
        assert_eq!(component_go_runtime_defaults("base"), ("40", "64MiB", "2"));
        assert_eq!(component_go_runtime_defaults("quic"), ("40", "28MiB", "2"));
        assert_eq!(component_go_runtime_defaults("tun"), ("40", "28MiB", "2"));
    }

    #[test]
    fn quic_helper_disables_duplicate_provider_health_checks() {
        let mut providers = json!({
            "sub_a": {
                "type": "http",
                "url": "https://example.com/sub",
                "path": "./proxy_providers/sub_a.yaml",
                "interval": 3600,
                "health-check": {
                    "enable": true,
                    "url": "http://www.gstatic.com/generate_204",
                    "interval": 300
                }
            },
            "sub_b": {
                "type": "http",
                "url": "https://example.com/sub2"
            }
        });
        disable_quic_helper_health_checks(&mut providers);
        assert_eq!(providers["sub_a"]["health-check"], json!({"enable": false}));
        assert_eq!(providers["sub_b"]["health-check"], json!({"enable": false}));
        assert_eq!(providers["sub_a"]["url"], "https://example.com/sub");
    }
}

#[cfg(test)]
#[path = "component_mount_tests.rs"]
mod mount_tests;
