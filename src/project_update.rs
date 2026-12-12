//! Bounded single-file updates. Uploads never choose a filesystem destination.
//! A detached copy of the installed program owns stop/replace/start/rollback.
use base64::Engine;
use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

// Keep update-format=1 so previously released web updaters can validate this
// executable. The numeric release version is independent of the update format.
pub const RELEASE_MARKER: &str = concat!(
    "Meridian release ",
    env!("CARGO_PKG_VERSION"),
    "; update-format=1"
);
pub const MAX_BYTES: u64 = 32 * 1024 * 1024;
const CHUNK: usize = 192 * 1024;
const TTL: u64 = 30 * 60;
const DIRECTORY: &str = ".meridian-update";
type Result<T> = std::result::Result<T, String>;

#[derive(Clone)]
struct Paths {
    target: PathBuf,
    service: PathBuf,
    core: Option<PathBuf>,
    dir: PathBuf,
    database: Option<PathBuf>,
    global_lock: PathBuf,
}
impl Paths {
    fn discover(state: Option<&str>, core_path: &str) -> Result<Self> {
        let target = std::env::current_exe()
            .and_then(fs::canonicalize)
            .map_err(|_| "无法确定程序位置")?;
        let service = std::env::var_os("MERIDIAN_SERVICE_SCRIPT")
            .map(PathBuf::from)
            .ok_or("当前服务尚未启用网页更新")?;
        if !service.is_absolute() {
            return Err("更新服务路径无效".into());
        }
        let service = fs::canonicalize(service).map_err(|_| "更新服务不可用")?;
        trusted_file(&service)?;
        let parent = target.parent().ok_or("程序目录无效")?;
        let dir = parent.join(DIRECTORY);
        private_dir(&dir)?;
        let database = state
            .map(Path::new)
            .and_then(Path::parent)
            .map(crate::storage::application_db_path);
        let global_lock = std::env::var_os("MERIDIAN_DEPLOYMENT_LOCK")
            .map(PathBuf::from)
            .unwrap_or_else(|| parent.join(".meridian-deployment.lock"));
        if !global_lock.is_absolute() {
            return Err("维护锁路径无效".into());
        }
        Ok(Self {
            target,
            service,
            core: configured_core_path(core_path)?,
            dir,
            database,
            global_lock,
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Upload {
    id: String,
    owner: String,
    name: String,
    size: u64,
    sha256: String,
    created: u64,
    #[serde(default)]
    validated: bool,
    #[serde(default)]
    source_version: Option<String>,
    #[serde(default)]
    source_file: Option<String>,
}
impl Upload {
    fn view(&self) -> Value {
        json!({"id":self.id,"name":self.name,"size":self.size,"sha256":self.sha256,"architecture":std::env::consts::ARCH,"version":self.source_version,"validated":self.validated})
    }
}
#[derive(Clone, Serialize, Deserialize, Default)]
struct Transaction {
    id: String,
    action: String,
    phase: String,
    error: String,
    created: u64,
    target: PathBuf,
    service: PathBuf,
    #[serde(default)]
    core: Option<PathBuf>,
    database: Option<PathBuf>,
    old_sha256: String,
    new_sha256: String,
    #[serde(default)]
    boot_id: String,
    #[serde(default)]
    global_lock: PathBuf,
    #[serde(default)]
    backup_complete: bool,
    #[serde(default)]
    database_existed: bool,
    #[serde(default)]
    database_sha256: Option<String>,
    #[serde(default)]
    activation_started: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Begin {
    name: String,
    size: u64,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Chunk {
    id: String,
    offset: u64,
    data_base64: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Id {
    id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DownloadRequest {
    #[serde(default = "proxy_default")]
    proxy: bool,
}
fn proxy_default() -> bool {
    true
}
pub fn download_proxy(body: &[u8]) -> std::result::Result<bool, (u16, String)> {
    if body.len() > 1024 {
        return Err((413, "下载请求超过大小限制".into()));
    }
    if body.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err((400, "下载参数必须为 JSON 对象".into()));
    }
    serde_json::from_slice::<DownloadRequest>(body)
        .map(|request| request.proxy)
        .map_err(|_| (400, "下载参数无效".into()))
}

fn now() -> u64 {
    crate::web_security::now()
}
fn sha_bytes(bytes: &[u8]) -> String {
    crate::web_security::hex(ring::digest::digest(&SHA256, bytes).as_ref())
}
fn sha_file(path: &Path) -> Result<String> {
    let mut file = regular_file(path, false)?;
    let mut digest = Context::new(&SHA256);
    let mut buf = [0; 65536];
    loop {
        let n = file.read(&mut buf).map_err(|_| "无法读取更新文件")?;
        if n == 0 {
            break;
        };
        digest.update(&buf[..n]);
    }
    Ok(crate::web_security::hex(digest.finish().as_ref()))
}
fn token() -> Result<String> {
    let mut bytes = [0; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| "无法创建更新任务")?;
    Ok(crate::web_security::hex(&bytes))
}
fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn valid_sha(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
fn private_dir(path: &Path) -> Result<()> {
    if !path.exists() {
        fs::create_dir(path).map_err(|_| "无法创建更新目录")?;
    }
    let md = fs::symlink_metadata(path).map_err(|_| "更新目录不可用")?;
    if !md.is_dir() || md.file_type().is_symlink() {
        return Err("更新目录不安全".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if md.uid() != unsafe { libc::geteuid() } {
            return Err("更新目录所有者无效".into());
        }
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|_| "无法保护更新目录")?;
    }
    Ok(())
}
fn trusted_file(path: &Path) -> Result<()> {
    let md = fs::symlink_metadata(path).map_err(|_| "服务文件不可用")?;
    if !md.is_file() || md.file_type().is_symlink() {
        return Err("服务文件类型无效".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if md.uid() != unsafe { libc::geteuid() }
            || md.mode() & 0o022 != 0
            || md.mode() & 0o111 == 0
        {
            return Err("服务文件权限不安全".into());
        }
    }
    Ok(())
}
fn regular_file(path: &Path, write: bool) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(write);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path).map_err(|_| "更新文件不可用")?;
    if !file.metadata().map_err(|_| "无法检查更新文件")?.is_file() {
        return Err("更新文件类型无效".into());
    }
    Ok(file)
}
fn create_private(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path).map_err(|_| "无法创建更新文件".into())
}
fn sync_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        File::open(parent)
            .and_then(|f| f.sync_all())
            .map_err(|_| "更新目录同步失败")?;
    }
    Ok(())
}
fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let tmp = path.with_extension("next");
    if tmp.exists() {
        fs::remove_file(&tmp).map_err(|_| "无法清理更新状态")?;
    }
    let mut f = create_private(&tmp)?;
    serde_json::to_writer(&mut f, value).map_err(|_| "更新状态编码失败")?;
    f.sync_all().map_err(|_| "更新状态同步失败")?;
    fs::rename(tmp, path).map_err(|_| "无法保存更新状态")?;
    sync_parent(path)
}
fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let f = regular_file(path, false)?;
    if f.metadata().map_err(|_| "状态文件不可用")?.len() > 16384 {
        return Err("状态文件过大".into());
    }
    serde_json::from_reader(f).map_err(|_| "更新状态无效".into())
}
fn upload(paths: &Paths, owner: &str, id: &str) -> Result<Upload> {
    if !valid_id(id) {
        return Err("更新标识无效".into());
    }
    let u: Upload = read_json(&paths.dir.join("upload.json"))?;
    if u.id != id || u.owner != sha_bytes(owner.as_bytes()) {
        return Err("更新任务不存在或不属于当前会话".into());
    }
    if now().saturating_sub(u.created) > TTL {
        return Err("上传已过期，请重新选择文件".into());
    }
    Ok(u)
}
fn no_transaction(paths: &Paths) -> Result<()> {
    if paths.dir.join("transaction.lock").exists() || paths.global_lock.exists() {
        Err("更新事务尚未完成，请查看当前状态".into())
    } else {
        Ok(())
    }
}

fn validate_binary(path: &Path, expected_size: u64, expected_sha: &str) -> Result<String> {
    let mut f = regular_file(path, false)?;
    let size = f.metadata().map_err(|_| "无法读取程序大小")?.len();
    if size != expected_size || !(65536..=MAX_BYTES).contains(&size) {
        return Err("程序大小无效或上传不完整".into());
    }
    let mut h = [0u8; 64];
    f.read_exact(&mut h).map_err(|_| "程序文件不完整")?;
    let machine = u16::from_le_bytes([h[18], h[19]]);
    let expected = match std::env::consts::ARCH {
        "aarch64" => 183,
        "x86_64" => 62,
        _ => return Err("当前架构暂不支持网页更新".into()),
    };
    if &h[..4] != b"\x7fELF"
        || h[4] != 2
        || h[5] != 1
        || h[6] != 1
        || u32::from_le_bytes(h[20..24].try_into().unwrap()) != 1
        || u16::from_le_bytes([h[52], h[53]]) != 64
        || machine != expected
        || !matches!(u16::from_le_bytes([h[16], h[17]]), 2 | 3)
    {
        return Err("请选择与本机架构一致的 Linux ELF 程序".into());
    }
    let off = u64::from_le_bytes(h[32..40].try_into().unwrap());
    let entsize = u16::from_le_bytes([h[54], h[55]]) as u64;
    let count = u16::from_le_bytes([h[56], h[57]]) as u64;
    if entsize != 56
        || count == 0
        || count > 128
        || off
            .checked_add(entsize * count)
            .is_none_or(|end| end > size)
    {
        return Err("ELF 程序头无效".into());
    }
    f.seek(SeekFrom::Start(off))
        .map_err(|_| "ELF 程序头不可读")?;
    let mut executable = false;
    for _ in 0..count {
        let mut p = [0u8; 56];
        f.read_exact(&mut p).map_err(|_| "ELF 程序头不完整")?;
        let kind = u32::from_le_bytes(p[..4].try_into().unwrap());
        if kind == 3 {
            return Err("网页更新仅接受静态链接程序".into());
        }
        if kind == 1 {
            let offset = u64::from_le_bytes(p[8..16].try_into().unwrap());
            let filesz = u64::from_le_bytes(p[32..40].try_into().unwrap());
            let memsz = u64::from_le_bytes(p[40..48].try_into().unwrap());
            if filesz > memsz || offset.checked_add(filesz).is_none_or(|end| end > size) {
                return Err("ELF 数据段超出文件范围".into());
            }
        }
        if kind == 1 && u32::from_le_bytes(p[4..8].try_into().unwrap()) & 1 != 0 {
            executable = true;
        }
    }
    if !executable {
        return Err("程序缺少可执行段".into());
    }
    f.seek(SeekFrom::Start(0)).map_err(|_| "程序不可读")?;
    const MAX_MARKER: usize = 128;
    let mut bytes = Vec::with_capacity(65536 + MAX_MARKER);
    let mut buf = [0; 65536];
    let found = loop {
        let n = f.read(&mut buf).map_err(|_| "程序校验失败")?;
        if n == 0 {
            break release_marker_version(&bytes, true);
        }
        bytes.extend_from_slice(&buf[..n]);
        if let Some(version) = release_marker_version(&bytes, false) {
            break Some(version);
        }
        let retain = MAX_MARKER.min(bytes.len());
        bytes.drain(..bytes.len() - retain);
    };
    let version = found.ok_or("文件不包含兼容的 Meridian 更新标识")?;
    if sha_file(path)? != expected_sha.to_ascii_lowercase() {
        return Err("SHA-256 校验不一致，请重新上传".into());
    }
    Ok(version)
}

fn release_marker_version(bytes: &[u8], eof: bool) -> Option<String> {
    const PREFIX: &[u8] = b"Meridian release ";
    const SUFFIX: &[u8] = b"; update-format=1";
    for (offset, _) in bytes
        .windows(PREFIX.len())
        .enumerate()
        .filter(|(_, window)| *window == PREFIX)
    {
        let remainder = &bytes[offset + PREFIX.len()..];
        for length in 3..=64.min(remainder.len().saturating_sub(SUFFIX.len())) {
            if remainder.get(length..length + SUFFIX.len()) != Some(SUFFIX) {
                continue;
            }
            // Defer a marker ending exactly at a read boundary until the next
            // byte (or real EOF) proves this is format 1 rather than 10, etc.
            if !match remainder.get(length + SUFFIX.len()) {
                Some(byte) => !byte.is_ascii_alphanumeric(),
                None => eof,
            } {
                continue;
            }
            let version = std::str::from_utf8(&remainder[..length]).ok()?;
            if crate::project::numeric_version(version).is_some() {
                return Some(version.trim_start_matches(['v', 'V']).into());
            }
        }
    }
    None
}

fn update_gate() -> &'static Arc<tokio::sync::Mutex<()>> {
    static GATE: OnceLock<Arc<tokio::sync::Mutex<()>>> = OnceLock::new();
    GATE.get_or_init(|| Arc::new(tokio::sync::Mutex::new(())))
}
static DOWNLOADING: AtomicBool = AtomicBool::new(false);
fn request_guard() -> &'static Mutex<()> {
    static GUARD: OnceLock<Mutex<()>> = OnceLock::new();
    GUARD.get_or_init(|| Mutex::new(()))
}
fn upload_path(paths: &Paths, upload: &Upload) -> Result<PathBuf> {
    match upload.source_file.as_deref() {
        None => Ok(paths.dir.join("candidate.bin")),
        Some(name) if valid_id(&upload.id) && name == format!("download-{}.bin", upload.id) => {
            Ok(paths.dir.join(name))
        }
        _ => Err("候选程序位置无效".into()),
    }
}
fn prepare_install_candidate(paths: &Paths, upload: &mut Upload) -> Result<()> {
    let source = upload_path(paths, upload)?;
    let actual_version = validate_binary(&source, upload.size, &upload.sha256)?;
    upload.source_version.get_or_insert(actual_version);
    if upload.source_file.is_some() {
        // Keep the verified download until both the fixed worker input and its
        // metadata are durable. A failed schedule can then be safely retried.
        replace_synced(&source, &paths.dir.join("candidate.bin"))?;
        upload.source_file = None;
        write_json(&paths.dir.join("upload.json"), upload)?;
        let _ = remove_existing(&source);
    }
    Ok(())
}

struct DownloadLease {
    _guard: tokio::sync::OwnedMutexGuard<()>,
    advertised: bool,
}
impl Drop for DownloadLease {
    fn drop(&mut self) {
        if self.advertised {
            DOWNLOADING.store(false, Ordering::Release);
        }
    }
}
struct DownloadWork {
    paths: Paths,
    part: PathBuf,
    id: String,
    owner: String,
    file: Mutex<Option<File>>,
    _lease: Arc<DownloadLease>,
}
impl Drop for DownloadWork {
    fn drop(&mut self) {
        let file = self
            .file
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        drop(file.take());
        let _ = fs::remove_file(&self.part);
    }
}
struct DownloadSpec {
    name: String,
    size: u64,
    version: String,
    sha256: String,
}
fn prepare_download_at(
    paths: Paths,
    owner: &str,
    lease: Arc<DownloadLease>,
) -> Result<Arc<DownloadWork>> {
    no_transaction(&paths)?;
    if read_json::<Upload>(&paths.dir.join("upload.json"))
        .ok()
        .is_some_and(|upload| {
            upload.owner != sha_bytes(owner.as_bytes())
                && now().saturating_sub(upload.created) <= TTL
        })
    {
        return Err("其他会话正在准备更新，请稍后重试".into());
    }
    let id = token()?;
    let part = paths.dir.join(format!("candidate-download-{id}.part"));
    let file = create_private(&part)?;
    Ok(Arc::new(DownloadWork {
        paths,
        part,
        id,
        owner: sha_bytes(owner.as_bytes()),
        file: Mutex::new(Some(file)),
        _lease: lease,
    }))
}

pub async fn download_candidate(
    state: Option<String>,
    owner: String,
    core_path: String,
    profile: crate::project::DownloadProfile,
) -> std::result::Result<Value, (u16, String)> {
    let guard = Arc::clone(update_gate())
        .try_lock_owned()
        .map_err(|_| (409, "候选更新正在处理，请稍后重试".into()))?;
    DOWNLOADING.store(true, Ordering::Release);
    let lease = Arc::new(DownloadLease {
        _guard: guard,
        advertised: true,
    });
    let work = tokio::task::spawn_blocking(move || {
        let _guard = request_guard().lock().map_err(|_| "更新服务繁忙")?;
        prepare_download_at(
            Paths::discover(state.as_deref(), &core_path)?,
            &owner,
            lease,
        )
    })
    .await
    .map_err(|_| (503, "无法准备候选下载".into()))?
    .map_err(|error| (400, error))?;
    let asset = crate::project::release_checker()
        .candidate(&profile)
        .await
        .map_err(|error| (502, error.into()))?;
    let client = profile.client(true).map_err(|error| (400, error.into()))?;
    let sha256 = crate::project::verified_asset_sha(&client, &asset)
        .await
        .map_err(|error| (502, error.into()))?;
    let response = client
        .get(&asset.url)
        .header(reqwest::header::ACCEPT_ENCODING, "identity")
        .send()
        .await
        .map_err(|_| (502, "程序下载失败，请检查连接设置".into()))?;
    receive_candidate(
        work,
        response,
        DownloadSpec {
            name: asset.name,
            size: asset.size,
            version: asset.version,
            sha256,
        },
    )
    .await
    .map(|upload| json!({"ok":true,"candidate":upload.view()}))
    .map_err(|error| (400, error))
}

async fn receive_candidate(
    work: Arc<DownloadWork>,
    mut response: reqwest::Response,
    spec: DownloadSpec,
) -> Result<Upload> {
    if response.status() != reqwest::StatusCode::OK {
        return Err("官方程序下载不可用".into());
    }
    if !(65536..=MAX_BYTES).contains(&spec.size)
        || response
            .content_length()
            .is_some_and(|length| length != spec.size)
    {
        return Err("官方下载文件大小不一致".into());
    }
    let mut received = 0u64;
    while let Some(chunk) = response.chunk().await.map_err(|_| "官方程序下载中断")? {
        received = received
            .checked_add(chunk.len() as u64)
            .ok_or("官方下载文件超过大小限制")?;
        if received > spec.size || received > MAX_BYTES {
            return Err("官方下载文件超过大小限制".into());
        }
        let writer = Arc::clone(&work);
        tokio::task::spawn_blocking(move || {
            let mut file = writer.file.lock().map_err(|_| "候选下载文件不可用")?;
            file.as_mut()
                .ok_or("候选下载文件已关闭")?
                .write_all(&chunk)
                .map_err(|_| "写入官方下载文件失败，请检查可用空间")
        })
        .await
        .map_err(|_| "写入官方下载文件失败")??;
    }
    if received != spec.size {
        return Err("官方程序下载不完整".into());
    }
    tokio::task::spawn_blocking(move || publish_download(&work, &spec))
        .await
        .map_err(|_| "候选校验任务不可用")?
}

fn publish_download(work: &DownloadWork, spec: &DownloadSpec) -> Result<Upload> {
    let _guard = request_guard().lock().map_err(|_| "更新服务繁忙")?;
    no_transaction(&work.paths)?;
    let file = work
        .file
        .lock()
        .map_err(|_| "候选下载文件不可用")?
        .take()
        .ok_or("候选下载文件已关闭")?;
    file.sync_all().map_err(|_| "候选下载文件同步失败")?;
    drop(file);
    let actual = validate_binary(&work.part, spec.size, &spec.sha256)?;
    if crate::project::numeric_version(&actual) != crate::project::numeric_version(&spec.version) {
        return Err("官方文件版本与发布版本不一致".into());
    }
    let previous = read_json::<Upload>(&work.paths.dir.join("upload.json")).ok();
    let upload = Upload {
        id: work.id.clone(),
        owner: work.owner.clone(),
        name: spec.name.clone(),
        size: spec.size,
        sha256: spec.sha256.clone(),
        created: now(),
        validated: true,
        source_version: Some(spec.version.clone()),
        source_file: Some(format!("download-{}.bin", work.id)),
    };
    let destination = upload_path(&work.paths, &upload)?;
    fs::rename(&work.part, &destination).map_err(|_| "无法发布已验证候选程序")?;
    if let Err(error) = sync_parent(&destination) {
        let _ = remove_existing(&destination);
        return Err(error);
    }
    if let Err(error) = write_json(&work.paths.dir.join("upload.json"), &upload) {
        // write_json can fail after the atomic rename. Never delete a candidate
        // which the durable metadata may already identify as verified.
        if read_json::<Upload>(&work.paths.dir.join("upload.json"))
            .ok()
            .is_none_or(|saved| saved.id != upload.id)
        {
            let _ = remove_existing(&destination);
        }
        return Err(error);
    }
    if let Some(previous) = previous {
        if let Ok(path) = upload_path(&work.paths, &previous) {
            if path != destination {
                let _ = remove_existing(&path);
            }
        }
    }
    Ok(upload)
}

pub async fn request(
    state: Option<String>,
    owner: String,
    action: String,
    body: Vec<u8>,
    core_path: String,
) -> std::result::Result<Value, (u16, String)> {
    let mutation = if action == "status" {
        None
    } else {
        Some(
            Arc::clone(update_gate())
                .try_lock_owned()
                .map_err(|_| (409, "候选更新正在处理，请稍后重试".into()))?,
        )
    };
    // One bounded blocking job handles an upload chunk; no unbounded task queue.
    static SLOT: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    let slots = Arc::clone(SLOT.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(2))));
    let result = bounded_request_work(slots, move || {
        let _mutation = mutation;
        request_sync(state.as_deref(), &owner, &action, &body, &core_path)
    })
    .await?;
    result.map_err(|e| (400, e))
}

async fn bounded_request_work<T, F>(
    slots: Arc<tokio::sync::Semaphore>,
    work: F,
) -> std::result::Result<T, (u16, String)>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let permit = slots
        .try_acquire_owned()
        .map_err(|_| (429, "更新请求繁忙，请稍后重试".into()))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(|_| (503, "更新任务不可用".into()))
}
fn request_sync(
    state: Option<&str>,
    owner: &str,
    action: &str,
    body: &[u8],
    core_path: &str,
) -> Result<Value> {
    let _guard = request_guard().lock().map_err(|_| "更新服务繁忙")?;
    let paths = match Paths::discover(state, core_path) {
        Ok(p) => p,
        Err(reason) if action == "status" => {
            return Ok(
                json!({"ok":true,"supported":false,"reason":reason,"phase":"unavailable","can_rollback":false}),
            )
        }
        Err(e) => return Err(e),
    };
    request_at(&paths, owner, action, body)
}
fn request_at(paths: &Paths, owner: &str, action: &str, body: &[u8]) -> Result<Value> {
    if action == "status" {
        let t = read_json::<Transaction>(&paths.dir.join("transaction.json")).ok();
        let u = read_json::<Upload>(&paths.dir.join("upload.json"))
            .ok()
            .filter(|u| {
                u.owner == sha_bytes(owner.as_bytes())
                    && now().saturating_sub(u.created) <= TTL
                    && u.validated
            });
        return Ok(
            json!({"ok":true,"supported":true,"phase":t.as_ref().map(|t|t.phase.as_str()).unwrap_or("idle"),"error":t.as_ref().map(|t|t.error.as_str()).unwrap_or(""),"candidate":u.map(|u|u.view()),"can_rollback":!paths.dir.join("transaction.lock").exists() && paths.dir.join("previous.bin").is_file(),"downloading":DOWNLOADING.load(Ordering::Acquire),"max_size":MAX_BYTES,"architecture":std::env::consts::ARCH}),
        );
    }
    no_transaction(&paths)?;
    match action {
        "begin" => {
            let b: Begin = serde_json::from_slice(body).map_err(|_| "上传参数无效")?;
            if !(65536..=MAX_BYTES).contains(&b.size)
                || !valid_sha(&b.sha256)
                || b.name.is_empty()
                || b.name.len() > 96
                || !b
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            {
                return Err("文件名、大小或 SHA-256 无效".into());
            }
            let prior = read_json::<Upload>(&paths.dir.join("upload.json")).ok();
            if prior.as_ref().is_some_and(|u| {
                u.owner != sha_bytes(owner.as_bytes()) && now().saturating_sub(u.created) <= TTL
            }) {
                return Err("另一管理会话正在上传，请稍后再试".into());
            }
            if let Some(previous) = &prior {
                if previous.source_file.is_some() {
                    remove_existing(&upload_path(paths, previous)?)?;
                }
            }
            for name in ["candidate.bin", "upload.json"] {
                let p = paths.dir.join(name);
                if p.exists() {
                    fs::remove_file(p).map_err(|_| "无法清理上次上传")?;
                }
            }
            create_private(&paths.dir.join("candidate.bin"))?;
            let u = Upload {
                id: token()?,
                owner: sha_bytes(owner.as_bytes()),
                name: b.name,
                size: b.size,
                sha256: b.sha256.to_ascii_lowercase(),
                created: now(),
                validated: false,
                source_version: None,
                source_file: None,
            };
            write_json(&paths.dir.join("upload.json"), &u)?;
            Ok(json!({"ok":true,"id":u.id,"offset":0,"chunk_size":CHUNK}))
        }
        "chunk" => {
            let b: Chunk = serde_json::from_slice(body).map_err(|_| "上传分块参数无效")?;
            let u = upload(&paths, owner, &b.id)?;
            if u.validated || b.data_base64.len() > 4 * (CHUNK + 2) / 3 {
                return Err("上传分块过大或文件已校验".into());
            }
            let data = base64::engine::general_purpose::STANDARD
                .decode(b.data_base64)
                .map_err(|_| "上传分块编码无效")?;
            if data.is_empty()
                || data.len() > CHUNK
                || b.offset
                    .checked_add(data.len() as u64)
                    .is_none_or(|end| end > u.size)
            {
                return Err("上传分块范围无效".into());
            }
            let mut f = regular_file(&upload_path(paths, &u)?, true)?;
            if f.metadata().map_err(|_| "上传文件不可用")?.len() != b.offset {
                return Err("上传位置不一致，请重新上传".into());
            }
            f.seek(SeekFrom::End(0))
                .and_then(|_| f.write_all(&data))
                .map_err(|_| "写入上传文件失败，请检查可用空间")?;
            Ok(json!({"ok":true,"offset":b.offset+data.len() as u64}))
        }
        "validate" => {
            let b: Id = serde_json::from_slice(body).map_err(|_| "更新标识无效")?;
            let mut u = upload(&paths, owner, &b.id)?;
            regular_file(&upload_path(paths, &u)?, true)?
                .sync_all()
                .map_err(|_| "上传文件同步失败")?;
            u.source_version = Some(validate_binary(
                &upload_path(paths, &u)?,
                u.size,
                &u.sha256,
            )?);
            u.validated = true;
            write_json(&paths.dir.join("upload.json"), &u)?;
            Ok(json!({"ok":true,"candidate":u.view()}))
        }
        "install" => {
            let b: Id = serde_json::from_slice(body).map_err(|_| "更新标识无效")?;
            let mut u = upload(&paths, owner, &b.id)?;
            if !u.validated {
                return Err("请先完成文件校验".into());
            }
            prepare_install_candidate(paths, &mut u)?;
            schedule(&paths, "install", u.sha256)
        }
        "rollback" => {
            let request: std::collections::BTreeMap<String, Value> =
                serde_json::from_slice(body).map_err(|_| "回退参数无效")?;
            if !request.is_empty() {
                return Err("回退参数必须为空对象".into());
            }
            let p = paths.dir.join("previous.bin");
            let sha = sha_file(&p)?;
            let size = fs::metadata(&p).map_err(|_| "没有可用备份")?.len();
            validate_binary(&p, size, &sha)?;
            schedule(&paths, "rollback", sha)
        }
        _ => Err("更新操作不存在".into()),
    }
}

fn copy_synced(from: &Path, to: &Path, executable: bool) -> Result<()> {
    let mut source = regular_file(from, false)?;
    let mut dest = create_private(to)?;
    std::io::copy(&mut source, &mut dest).map_err(|_| "更新文件复制失败")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if executable {
            dest.set_permissions(fs::Permissions::from_mode(0o700))
                .map_err(|_| "无法设置程序权限")?;
        }
    }
    #[cfg(not(unix))]
    let _ = executable;
    dest.sync_all().map_err(|_| "更新文件同步失败")?;
    sync_parent(to)
}
fn replace_synced(from: &Path, to: &Path) -> Result<()> {
    let tmp = to.with_file_name(".meridian-program-next");
    if tmp.exists() {
        fs::remove_file(&tmp).map_err(|_| "无法清理更新暂存文件")?;
    }
    copy_synced(from, &tmp, true)?;
    fs::rename(tmp, to).map_err(|_| "替换程序失败")?;
    sync_parent(to)
}
fn schedule(paths: &Paths, action: &str, new_sha256: String) -> Result<Value> {
    let id = token()?;
    let lock = paths.dir.join("transaction.lock");
    let mut f = create_private(&lock)?;
    f.write_all(id.as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|_| "无法锁定更新事务")?;
    let result = (|| {
        fs::create_dir(&paths.global_lock).map_err(|_| "设备正在执行其他维护操作")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&paths.global_lock, fs::Permissions::from_mode(0o700))
                .map_err(|_| "无法保护维护锁")?;
        }
        let mut owner = create_private(&paths.global_lock.join("owner"))?;
        owner
            .write_all(id.as_bytes())
            .and_then(|_| owner.sync_all())
            .map_err(|_| "无法写入维护锁")?;
        let t = Transaction {
            id: id.clone(),
            action: action.into(),
            phase: "scheduled".into(),
            error: String::new(),
            created: now(),
            target: paths.target.clone(),
            service: paths.service.clone(),
            core: paths.core.clone(),
            database: paths.database.clone(),
            old_sha256: sha_file(&paths.target)?,
            new_sha256,
            boot_id: boot_id(),
            global_lock: paths.global_lock.clone(),
            backup_complete: false,
            database_existed: false,
            database_sha256: None,
            activation_started: false,
        };
        let helper = paths.dir.join("worker");
        if helper.exists() {
            fs::remove_file(&helper).map_err(|_| "无法准备更新进程")?;
        }
        copy_synced(&paths.target, &helper, true)?;
        if sha_file(&helper)? != t.old_sha256 {
            return Err("更新进程校验失败".into());
        }
        write_json(&paths.dir.join("transaction.json"), &t)?;
        let mut command = Command::new(helper);
        command
            .args(["--meridian-update-worker"])
            .arg(&paths.dir)
            .arg(&id)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            unsafe {
                command.pre_exec(|| {
                    if libc::setsid() < 0 {
                        return Err(std::io::Error::last_os_error());
                    };
                    Ok(())
                });
            }
        }
        let mut child = command.spawn().map_err(|_| "无法启动独立更新进程")?;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(json!({"ok":true,"phase":"scheduled","id":id}))
    })();
    if result.is_err() {
        let _ = fs::remove_file(lock);
        let _ = release_global_lock(&paths.global_lock, &id);
    }
    result
}
fn boot_id() -> String {
    static CACHED: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    CACHED
        .get_or_init(|| {
            fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .unwrap_or_default()
                .trim()
                .to_owned()
        })
        .clone()
}
fn release_global_lock(path: &Path, id: &str) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    let released = path.with_file_name(format!(".meridian-maintenance-released-{id}"));
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return cleanup_released_lock(&released, id)
        }
        Err(_) => return Err("无法检查维护锁，保留现场".into()),
        Ok(metadata) if !metadata.is_dir() || metadata.file_type().is_symlink() => {
            return Err("维护锁类型无效，保留现场".into())
        }
        Ok(_) => {}
    }
    if fs::read_to_string(path.join("owner")).ok().as_deref() != Some(id) {
        return Err("维护锁所有者不符，保留现场".into());
    }
    cleanup_released_lock(&released, id)?;
    // Retire the owned directory atomically. A power loss must not leave an
    // ownerless live lock between unlink(owner) and rmdir(lock).
    fs::rename(path, &released).map_err(|_| "无法释放维护锁")?;
    sync_parent(path)?;
    cleanup_released_lock(&released, id)
}
fn cleanup_released_lock(path: &Path, id: &str) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err("无法检查已释放维护锁".into()),
        Ok(metadata) => metadata,
    };
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err("已释放维护锁类型无效".into());
    }
    let entries = fs::read_dir(path).map_err(|_| "无法读取已释放维护锁")?;
    for entry in entries {
        if entry.map_err(|_| "无法读取已释放维护锁")?.file_name() != "owner" {
            return Err("已释放维护锁包含未知文件".into());
        }
    }
    match fs::read_to_string(path.join("owner")) {
        Ok(owner) if owner == id => remove_existing(&path.join("owner"))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Err("已释放维护锁所有者不符".into()),
    }
    fs::remove_dir(path).map_err(|_| "无法清理已释放维护锁")?;
    sync_parent(path)
}
fn ensure_recovery_lock(path: &Path, id: &str) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    match fs::create_dir(path) {
        Ok(()) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                    .map_err(|_| "无法保护恢复维护锁")?;
            }
            let mut owner = create_private(&path.join("owner"))?;
            owner
                .write_all(id.as_bytes())
                .and_then(|_| owner.sync_all())
                .map_err(|_| "无法写入恢复维护锁")?;
            sync_parent(&path.join("owner"))?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let metadata = fs::symlink_metadata(path).map_err(|_| "无法检查恢复维护锁")?;
            if !metadata.is_dir()
                || metadata.file_type().is_symlink()
                || fs::read_to_string(path.join("owner")).ok().as_deref() != Some(id)
            {
                return Err("维护锁不属于当前更新，未执行恢复".into());
            }
        }
        Err(_) => return Err("无法获取恢复维护锁".into()),
    }
    Ok(())
}
fn phase(dir: &Path, t: &mut Transaction, p: &str) -> Result<()> {
    t.phase = p.into();
    write_json(&dir.join("transaction.json"), t)
}
trait WorkerIo {
    fn service(&self, action: &str, id: &str) -> Result<()>;
    fn stopped(&self) -> bool;
    fn healthy(&self, id: &str, sha: &str) -> bool;
}
struct RealWorker {
    dir: PathBuf,
    target: PathBuf,
    service: PathBuf,
    core: Option<PathBuf>,
    database: Option<PathBuf>,
}
impl RealWorker {
    fn service_with_timeout(&self, action: &str, id: &str, timeout: Duration) -> Result<()> {
        let mut c = Command::new(&self.service);
        c.arg(action)
            .env("MERIDIAN_UPDATE_ID", id)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            c.process_group(0);
        }
        let mut child = c.spawn().map_err(|_| "无法执行服务管理")?;
        let start = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(s)) => {
                    return if s.success() {
                        Ok(())
                    } else {
                        Err("服务操作失败".into())
                    }
                }
                Ok(None) => {}
                Err(_) => {
                    terminate_service(child);
                    return Err("无法确认服务退出状态".into());
                }
            };
            if start.elapsed() > timeout {
                terminate_service(child);
                return Err("服务操作超时".into());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

fn terminate_service(mut child: std::process::Child) {
    #[cfg(unix)]
    unsafe {
        libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL);
    }
    let _ = child.kill();
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                // Never turn a command deadline into an unbounded wait.
                // Process proof remains mandatory before any file changes.
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
                return;
            }
        }
    }
}

impl WorkerIo for RealWorker {
    fn service(&self, action: &str, id: &str) -> Result<()> {
        self.service_with_timeout(action, id, Duration::from_secs(240))
    }
    fn stopped(&self) -> bool {
        self.stopped_at(Path::new("/proc"))
    }
    fn healthy(&self, id: &str, sha: &str) -> bool {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(90) {
            if let Ok(v) = read_json::<Value>(&self.dir.join(format!("ready-{id}.json"))) {
                if v["id"] == id && v["sha256"] == sha {
                    if let Some(pid) = v["pid"].as_u64() {
                        if fs::read_link(format!("/proc/{pid}/exe")).ok().as_ref()
                            == Some(&self.target)
                        {
                            return true;
                        }
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        false
    }
}

impl RealWorker {
    fn stopped_at(&self, proc_root: &Path) -> bool {
        // Read the final persisted configuration after service stop as well as
        // the scheduling snapshot: a draining settings operation may have
        // changed the core path before the main process exited.
        if !self.processes_stopped_at(proc_root, None) {
            return false;
        }
        let latest_core = match database_core_path(self.database.as_deref()) {
            Ok(core) => core,
            Err(_) => return false,
        };
        self.processes_stopped_at(proc_root, latest_core.as_deref())
    }

    fn processes_stopped_at(&self, proc_root: &Path, latest_core: Option<&Path>) -> bool {
        let Ok(entries) = fs::read_dir(proc_root) else {
            return false;
        };
        for e in entries {
            let Ok(e) = e else { return false };
            if !e
                .file_name()
                .to_string_lossy()
                .bytes()
                .all(|b| b.is_ascii_digit())
            {
                continue;
            }
            let command = match fs::read(e.path().join("cmdline")) {
                Ok(command) if command.is_empty() => continue, // kernel threads / zombies
                Ok(command) => command,
                Err(error)
                    if error.kind() == std::io::ErrorKind::NotFound && !e.path().exists() =>
                {
                    continue
                }
                Err(_) => return false,
            };
            if managing_service(&command, &self.service) {
                return false;
            }
            let exe = match fs::read_link(e.path().join("exe")) {
                Ok(exe) => exe,
                Err(error)
                    if error.kind() == std::io::ErrorKind::NotFound && !e.path().exists() =>
                {
                    continue
                }
                Err(_) => return false,
            };
            if executable_matches(&exe, &self.target)
                || self
                    .core
                    .as_deref()
                    .is_some_and(|core| executable_matches(&exe, core))
                || latest_core.is_some_and(|core| executable_matches(&exe, core))
            {
                return false;
            }
        }
        true
    }
}

fn executable_matches(actual: &Path, expected: &Path) -> bool {
    actual == expected || actual.to_string_lossy() == format!("{} (deleted)", expected.display())
}

fn configured_core_path(configured: &str) -> Result<Option<PathBuf>> {
    if configured.is_empty() {
        return Ok(None);
    }
    if configured.chars().any(char::is_control) {
        return Err("核心程序路径无效".into());
    }
    let mut path = PathBuf::from(configured);
    if !path.is_absolute() {
        path = std::env::current_dir()
            .map_err(|_| "无法确定核心程序目录")?
            .join(path);
    }
    // Keep an absolute identity even for an absent/deleted core. Canonicalize
    // the existing ancestor so symlink aliases cannot evade /proc proof.
    let mut missing = Vec::new();
    loop {
        match fs::canonicalize(&path) {
            Ok(mut canonical) => {
                for name in missing.into_iter().rev() {
                    canonical.push(name);
                }
                return Ok(Some(canonical));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                missing.push(path.file_name().ok_or("核心程序路径无效")?.to_owned());
                if !path.pop() {
                    return Err("核心程序路径无效".into());
                }
            }
            Err(_) => return Err("无法确认核心程序路径".into()),
        }
    }
}

fn database_core_path(database: Option<&Path>) -> Result<Option<PathBuf>> {
    let Some(database) = database else {
        return Ok(None);
    };
    match fs::symlink_metadata(database) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {}
        _ => return Err("无法检查停止后的核心配置".into()),
    }
    let connection =
        rusqlite::Connection::open_with_flags(database, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|_| "无法读取停止后的核心配置")?;
    connection
        .busy_timeout(Duration::from_secs(1))
        .map_err(|_| "无法读取停止后的核心配置")?;
    let bytes: Vec<u8> = match connection.query_row(
        "SELECT json_value FROM app_config WHERE config_key = 'mihomo_settings'",
        [],
        |row| row.get(0),
    ) {
        Ok(bytes) => bytes,
        Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(None),
        Err(_) => return Err("无法读取停止后的核心配置".into()),
    };
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| "停止后的核心配置无效")?;
    configured_core_path(
        value
            .get("binary_path")
            .and_then(Value::as_str)
            .ok_or("停止后的核心配置无效")?,
    )
}

fn managing_service(command: &[u8], service: &Path) -> bool {
    let arguments: Vec<_> = command.split(|byte| *byte == 0).collect();
    arguments.windows(2).any(|pair| {
        pair[0] == service.to_string_lossy().as_bytes()
            && matches!(pair[1], b"_watchdog" | b"start" | b"stop" | b"restart")
    })
}
fn remove_existing(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("无法轮换更新备份".into()),
    }
}
fn database_copy(source: &Path, destination: &Path) -> Result<()> {
    remove_existing(destination)?;
    copy_synced(source, destination, false)?;
    let c = rusqlite::Connection::open_with_flags(
        destination,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map_err(|_| "数据库备份不可读")?;
    let result: String = c
        .query_row("PRAGMA quick_check", [], |r| r.get(0))
        .map_err(|_| "数据库备份检查失败")?;
    if result != "ok" {
        return Err("数据库备份检查失败".into());
    }
    Ok(())
}

fn restore_database(dir: &Path, t: &Transaction) -> Result<()> {
    let Some(database) = t.database.as_ref() else {
        return if t.database_existed {
            Err("数据库恢复状态不完整".into())
        } else {
            Ok(())
        };
    };
    let temporary = database.with_extension("update-restore");
    if t.database_existed {
        let backup = dir.join("recovery.sqlite3");
        let expected = t.database_sha256.as_deref().ok_or("数据库备份摘要缺失")?;
        if sha_file(&backup)? != expected {
            return Err("数据库备份摘要不一致".into());
        }
        // Validate and sync the replacement before touching the live store.
        database_copy(&backup, &temporary)?;
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        remove_existing(&PathBuf::from(format!("{}{suffix}", database.display())))?;
    }
    if t.database_existed {
        fs::rename(temporary, database).map_err(|_| "数据库恢复失败")?;
    } else {
        // A failed candidate can create a database on its first startup.
        // Restoring an originally absent store means removing that new file.
        remove_existing(database)?;
    }
    sync_parent(database)
}

fn restore_snapshot(dir: &Path, t: &Transaction) -> Result<()> {
    if !t.backup_complete {
        return Err("更新没有完整备份，保留现场".into());
    }
    let recovery = [dir.join("recovery.bin"), dir.join("previous.bin")]
        .into_iter()
        .find(|path| sha_file(path).ok().as_deref() == Some(t.old_sha256.as_str()))
        .ok_or("回退备份校验失败")?;
    restore_database(dir, t)?;
    if sha_file(&t.target)? != t.old_sha256 {
        replace_synced(&recovery, &t.target)?;
    }
    Ok(())
}

fn recovery_failure(original: &str, error: String) -> String {
    format!("{original}；恢复未完成：{error}")
}

fn start_original(dir: &Path, t: &mut Transaction, io: &impl WorkerIo) -> Result<()> {
    if !io.stopped() || sha_file(&t.target)? != t.old_sha256 {
        return Err("无法确认原程序的停止状态或摘要，未自动重启".into());
    }
    let recovery_id = format!("{}r", t.id);
    io.service("start", &recovery_id)?;
    if !io.healthy(&recovery_id, &t.old_sha256) {
        return Err("原程序重启后未通过检查".into());
    }
    phase(dir, t, "recovered")
}

fn run_transaction(dir: &Path, t: &mut Transaction, io: &impl WorkerIo) -> Result<()> {
    let source = dir.join(if t.action == "rollback" {
        "previous.bin"
    } else {
        "candidate.bin"
    });
    if sha_file(&source)? != t.new_sha256 || sha_file(&t.target)? != t.old_sha256 {
        return Err("程序在更新前发生变化，已停止操作".into());
    }
    phase(dir, t, "stopping")?;
    if let Err(error) = io.service("stop", &t.id) {
        // A service script may fail after it has already stopped the app.
        // Restart only after positive process proof and unchanged old bytes.
        t.error = error.clone();
        return start_original(dir, t, io).map_err(|recovery| recovery_failure(&error, recovery));
    }
    if !io.stopped() {
        return Err("无法确认原程序已停止，未替换文件".into());
    }
    let recovery = dir.join("recovery.bin");
    let db_backup = dir.join("recovery.sqlite3");
    let backup: Result<()> = (|| {
        phase(dir, t, "backing_up")?;
        remove_existing(&recovery)?;
        copy_synced(&t.target, &recovery, true)?;
        t.database_existed = false;
        t.database_sha256 = None;
        if let Some(db) = t.database.as_ref() {
            match fs::symlink_metadata(db) {
                Ok(_) => {
                    database_copy(db, &db_backup)?;
                    t.database_existed = true;
                    t.database_sha256 = Some(sha_file(&db_backup)?);
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    remove_existing(&db_backup)?;
                }
                Err(_) => return Err("无法检查原数据库".into()),
            }
        } else {
            remove_existing(&db_backup)?;
        }
        t.backup_complete = true;
        phase(dir, t, "backed_up")?;
        Ok(())
    })();
    if let Err(error) = backup {
        t.error = error.clone();
        return start_original(dir, t, io).map_err(|recovery| recovery_failure(&error, recovery));
    }
    let activation: Result<()> = (|| {
        // Persist intent before the first replace/start. The executable hash
        // cannot tell whether a same-build candidate already changed SQLite.
        t.activation_started = true;
        phase(dir, t, "installing")?;
        replace_synced(&source, &t.target)?;
        if sha_file(&t.target)? != t.new_sha256 {
            return Err("已安装文件校验失败".into());
        }
        phase(dir, t, "starting")?;
        io.service("start", &t.id)?;
        if !io.healthy(&t.id, &t.new_sha256) {
            return Err("新程序未通过启动检查".into());
        }
        Ok(())
    })();
    if let Err(error) = activation {
        t.error = error.clone();
        let recovered: Result<()> = (|| {
            phase(dir, t, "recovering")?;
            let stop_error = io.service("stop", &t.id).err();
            if !io.stopped() {
                return Err(stop_error.unwrap_or_else(|| "回退前无法确认程序已停止".into()));
            }
            if let Some(stop_error) = stop_error {
                t.error = format!("{}；停止检查：{stop_error}", t.error);
            }
            restore_snapshot(dir, t)?;
            start_original(dir, t, io)
        })();
        return recovered.map_err(|recovery| recovery_failure(&error, recovery));
    }
    let previous = dir.join("previous.bin");
    remove_existing(&previous)?;
    fs::rename(recovery, &previous).map_err(|_| "无法保留原程序备份")?;
    sync_parent(&previous)?;
    remove_existing(&dir.join("upload.json"))?;
    remove_existing(&dir.join("candidate.bin"))?;
    let _ = remove_existing(&dir.join("recovery.sqlite3"));
    phase(
        dir,
        t,
        if t.action == "rollback" {
            "rolled_back"
        } else {
            "committed"
        },
    )
}

pub fn maybe_worker(args: &[String]) -> Option<Result<()>> {
    if args.get(1).map(String::as_str) == Some("--meridian-update-recover") {
        return Some((|| {
            let target = fs::canonicalize(args.get(2).ok_or("恢复程序位置缺失")?)
                .map_err(|_| "恢复程序不可用")?;
            let helper = target
                .parent()
                .ok_or("恢复目录无效")?
                .join(DIRECTORY)
                .join("worker");
            let current = std::env::current_exe()
                .and_then(fs::canonicalize)
                .map_err(|_| "恢复进程不可用")?;
            if current != helper {
                return Err("恢复进程位置不符".into());
            }
            trusted_file(&helper)?;
            let dir = helper.parent().unwrap();
            if dir.join("transaction.lock").is_file() {
                let t: Transaction = read_json(&dir.join("transaction.json"))?;
                if sha_file(&current)? != t.old_sha256 {
                    return Err("恢复进程摘要不符".into());
                }
            }
            recover_target_after_reboot(target, args, false)
        })());
    }
    if args.get(1).map(String::as_str) != Some("--meridian-update-worker") {
        return None;
    }
    Some((|| {
        let dir = PathBuf::from(args.get(2).ok_or("更新目录缺失")?);
        let id = args.get(3).ok_or("更新标识缺失")?;
        if !valid_id(id) {
            return Err("更新标识无效".into());
        }
        private_dir(&dir)?;
        let current = std::env::current_exe().map_err(|_| "更新进程不可用")?;
        if fs::canonicalize(&current).ok() != fs::canonicalize(dir.join("worker")).ok() {
            return Err("更新进程位置不符".into());
        }
        let mut t: Transaction = read_json(&dir.join("transaction.json"))?;
        if t.id != *id
            || fs::read_to_string(dir.join("transaction.lock"))
                .ok()
                .as_deref()
                != Some(id)
            || t.target.parent().map(|p| p.join(DIRECTORY)) != Some(dir.clone())
            || !matches!(t.action.as_str(), "install" | "rollback")
        {
            return Err("更新事务校验失败".into());
        }
        trusted_file(&t.service)?;
        if sha_file(&current)? != t.old_sha256 {
            return Err("更新进程摘要不符".into());
        }
        // Give the authenticated caller time to receive the scheduled response.
        std::thread::sleep(Duration::from_millis(1800));
        let io = RealWorker {
            dir: dir.clone(),
            target: t.target.clone(),
            service: t.service.clone(),
            core: t.core.clone(),
            database: t.database.clone(),
        };
        ensure_recovery_lock(&t.global_lock, &t.id)?;
        match run_transaction(&dir, &mut t, &io) {
            Ok(()) => {
                release_global_lock(&t.global_lock, &t.id)?;
                remove_existing(&dir.join("transaction.lock"))?;
                let _ = remove_existing(&dir.join(format!("ready-{}.json", t.id)));
                let _ = remove_existing(&dir.join(format!("ready-{}r.json", t.id)));
                sync_parent(&dir.join("transaction.lock"))?;
                Ok(())
            }
            Err(e) => {
                t.error = e.clone();
                let _ = phase(&dir, &mut t, "failed");
                Err(e)
            }
        }
    })())
}

/// A power loss cannot leave a partly activated executable as the next boot's
/// unverified baseline. Recovery happens before opening configuration stores.
pub fn recover_after_reboot(args: &[String]) -> Result<()> {
    let target = std::env::current_exe()
        .and_then(fs::canonicalize)
        .map_err(|_| "无法确定启动程序")?;
    recover_target_after_reboot(target, args, true)
}
fn recover_target_after_reboot(target: PathBuf, args: &[String], exec_restore: bool) -> Result<()> {
    let Some(parent) = target.parent() else {
        return Ok(());
    };
    let dir = parent.join(DIRECTORY);
    if !dir.join("transaction.lock").is_file() {
        if dir.is_dir() {
            let _ = remove_existing(&dir.join("worker"));
            let _ = remove_existing(&dir.join("recovery.sqlite3"));
        }
        return Ok(());
    }
    private_dir(&dir)?;
    let mut t: Transaction = read_json(&dir.join("transaction.json"))?;
    let current_boot = boot_id();
    if t.boot_id.is_empty() || current_boot.is_empty() {
        return Err("无法确认更新所在的启动周期，保留现场".into());
    }
    if t.target != target
        || !valid_id(&t.id)
        || fs::read_to_string(dir.join("transaction.lock"))
            .ok()
            .as_deref()
            != Some(t.id.as_str())
    {
        return Err("中断更新状态不一致，未自动恢复".into());
    }
    if t.boot_id == current_boot {
        return if t.phase == "failed" {
            Err("上次更新尚未恢复，未自动重启；请检查更新状态".into())
        } else {
            Ok(())
        };
    }
    let current_sha = sha_file(&target)?;
    if matches!(t.phase.as_str(), "committed" | "rolled_back" | "recovered") {
        let expected = if t.phase == "recovered" {
            &t.old_sha256
        } else {
            &t.new_sha256
        };
        if &current_sha != expected {
            return Err("完成状态与程序摘要不符，保留现场".into());
        }
        release_global_lock(&t.global_lock, &t.id)?;
        remove_existing(&dir.join("transaction.lock"))?;
        return sync_parent(&dir.join("transaction.lock"));
    }
    if current_sha != t.old_sha256 && current_sha != t.new_sha256 {
        return Err("中断更新的程序摘要不一致，未自动恢复".into());
    }
    // Hashes alone are insufficient: the candidate can be the same build, or
    // a previous rollback may have restored the executable before SQLite.
    if !t.activation_started
        && (current_sha != t.old_sha256
            || matches!(t.phase.as_str(), "installing" | "starting" | "recovering"))
    {
        return Err("中断更新缺少激活状态，保留现场".into());
    }
    ensure_recovery_lock(&t.global_lock, &t.id)?;
    let replaced_program = current_sha != t.old_sha256;
    if t.activation_started {
        restore_snapshot(&dir, &t)?;
    }
    t.error = "上次更新因设备重启中断，已恢复原程序".into();
    phase(&dir, &mut t, "recovered")?;
    release_global_lock(&t.global_lock, &t.id)?;
    remove_existing(&dir.join("transaction.lock"))?;
    sync_parent(&dir.join("transaction.lock"))?;
    // The service's verified helper restores files and returns; the service
    // then starts the restored target with its normal startup arguments.
    if replaced_program && exec_restore {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            let error = Command::new(&target).args(&args[1..]).exec();
            return Err(format!("恢复程序无法启动：{}", error.kind()));
        }
        #[cfg(not(unix))]
        {
            return Err("原程序已恢复，请重新启动服务".into());
        }
    }
    Ok(())
}

/// Called only after both Web listeners and the configured core have started.
pub async fn mark_ready(mihomo: &crate::mihomo::MihomoManager, https_ready: bool) {
    let Ok(id) = std::env::var("MERIDIAN_UPDATE_ID") else {
        return;
    };
    let base = id.strip_suffix('r').unwrap_or(&id);
    if !valid_id(base) || !https_ready {
        return;
    }
    let status = mihomo.status().await;
    let settings = mihomo.settings();
    if settings.enabled && !status.running
        || (settings.enabled && settings.redirect_enabled && !status.redirect_enabled)
    {
        return;
    }
    let _ = tokio::task::spawn_blocking(move || {
        let target = std::env::current_exe().ok()?;
        let dir = target.parent()?.join(DIRECTORY);
        if !dir.is_dir() {
            return None;
        }
        let sha = sha_file(&target).ok()?;
        write_json(
            &dir.join(format!("ready-{id}.json")),
            &json!({"id":id,"sha256":sha,"pid":std::process::id()}),
        )
        .ok()
    })
    .await;
}

#[cfg(test)]
#[path = "project_update_recovery_tests.rs"]
mod recovery_tests;

#[cfg(test)]
mod tests {
    use super::*;
    fn temp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("meridian-update-test-{}", token().unwrap()));
        fs::create_dir(&d).unwrap();
        d
    }
    pub(super) fn elf() -> Vec<u8> {
        let mut b = vec![0; 131072];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[6] = 1;
        b[16] = 2;
        let machine: u16 = if std::env::consts::ARCH == "aarch64" {
            183
        } else {
            62
        };
        b[18..20].copy_from_slice(&machine.to_le_bytes());
        b[20] = 1;
        b[32..40].copy_from_slice(&64u64.to_le_bytes());
        b[52] = 64;
        b[54] = 56;
        b[56] = 1;
        b[64] = 1;
        b[68] = 5;
        let size = b.len() as u64;
        b[96..104].copy_from_slice(&size.to_le_bytes());
        b[104..112].copy_from_slice(&size.to_le_bytes());
        b[65520..65520 + RELEASE_MARKER.len()].copy_from_slice(RELEASE_MARKER.as_bytes());
        b
    }
    #[test]
    fn validation_accepts_static_program_and_rejects_dynamic_or_bad_hash() {
        let d = temp();
        let p = d.join("program");
        let mut bytes = elf();
        fs::write(&p, &bytes).unwrap();
        let actual = validate_binary(&p, bytes.len() as u64, &sha_bytes(&bytes)).unwrap();
        assert_eq!(actual, env!("CARGO_PKG_VERSION"));
        assert_eq!(
            crate::project::numeric_version(&actual),
            crate::project::numeric_version(crate::project::version())
        );
        assert!(validate_binary(&p, bytes.len() as u64, &"0".repeat(64)).is_err());
        bytes[64] = 3;
        fs::write(&p, &bytes).unwrap();
        assert!(validate_binary(&p, bytes.len() as u64, &sha_bytes(&bytes))
            .unwrap_err()
            .contains("静态"));
        fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn chunk_upload_checks_owner_offsets_and_final_integrity() {
        let d = temp();
        let paths = Paths {
            target: d.join("app"),
            service: d.join("service"),
            core: None,
            dir: d.clone(),
            database: None,
            global_lock: d.join("global.lock"),
        };
        let bytes = elf();
        let begin = json!({"name":"meridian","size":bytes.len(),"sha256":sha_bytes(&bytes)});
        let response = request_at(
            &paths,
            "fixture-session",
            "begin",
            &serde_json::to_vec(&begin).unwrap(),
        )
        .unwrap();
        let id = response["id"].as_str().unwrap();
        let body=serde_json::to_vec(&json!({"id":id,"offset":0,"data_base64":base64::engine::general_purpose::STANDARD.encode(&bytes)})).unwrap();
        assert!(request_at(&paths, "other-fixture-session", "chunk", &body).is_err());
        assert!(request_at(&paths, "fixture-session", "chunk", &body).is_ok());
        assert!(request_at(&paths, "fixture-session", "chunk", &body).is_err());
        let id_body = serde_json::to_vec(&json!({"id":id})).unwrap();
        let validated = request_at(&paths, "fixture-session", "validate", &id_body).unwrap();
        assert_eq!(validated["candidate"]["validated"], true);
        assert!(request_at(&paths, "fixture-session", "chunk", &body).is_err());
        fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn ids_and_hashes_reject_paths() {
        for id in [
            "../candidate",
            "a/b",
            "",
            "ABCDEFABCDEFABCDEFABCDEFABCDEFAB",
        ] {
            assert!(!valid_id(id));
        }
        assert!(valid_id(&"a".repeat(32)));
        assert!(!valid_sha("../../"));
    }
    #[test]
    fn validation_rejects_plain_data_and_wrong_architecture() {
        let d = temp();
        let p = d.join("program");
        let mut bytes = vec![0; 65536];
        fs::write(&p, &bytes).unwrap();
        assert!(validate_binary(&p, 65536, &sha_bytes(&bytes)).is_err());
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[16] = 2;
        bytes[18] = 255;
        fs::write(&p, &bytes).unwrap();
        assert!(validate_binary(&p, 65536, &sha_bytes(&bytes))
            .unwrap_err()
            .contains("架构"));
        fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn upload_owner_and_expiry_are_enforced() {
        let d = temp();
        let paths = Paths {
            target: d.join("app"),
            service: d.join("service"),
            core: None,
            dir: d.clone(),
            database: None,
            global_lock: d.join("global.lock"),
        };
        let u = Upload {
            id: "a".repeat(32),
            owner: sha_bytes(b"fixture-session"),
            name: "meridian".into(),
            size: 65536,
            sha256: "b".repeat(64),
            created: now(),
            validated: false,
            source_version: None,
            source_file: None,
        };
        write_json(&d.join("upload.json"), &u).unwrap();
        assert!(upload(&paths, "other-fixture", &u.id).is_err());
        assert!(upload(&paths, "fixture-session", &u.id).is_ok());
        fs::remove_dir_all(d).unwrap();
    }
    struct FakeIo {
        fail_new: bool,
        starts: std::cell::Cell<u8>,
    }
    impl WorkerIo for FakeIo {
        fn service(&self, action: &str, _: &str) -> Result<()> {
            if action == "start" {
                self.starts.set(self.starts.get() + 1)
            }
            Ok(())
        }
        fn stopped(&self) -> bool {
            true
        }
        fn healthy(&self, _: &str, _: &str) -> bool {
            !self.fail_new || self.starts.get() > 1
        }
    }
    #[test]
    fn failed_activation_restores_program_and_database() {
        let d = temp();
        let target = d.join("app");
        fs::write(&target, b"old fixture program").unwrap();
        fs::write(d.join("candidate.bin"), b"new fixture program").unwrap();
        let database = d.join("live.sqlite3");
        let c = rusqlite::Connection::open(&database).unwrap();
        c.execute_batch("CREATE TABLE fixture(value);INSERT INTO fixture VALUES(7);")
            .unwrap();
        drop(c);
        let mut t = Transaction {
            id: "a".repeat(32),
            action: "install".into(),
            phase: String::new(),
            error: String::new(),
            created: now(),
            service: d.join("service"),
            database: Some(database),
            target: target.clone(),
            old_sha256: sha_file(&target).unwrap(),
            new_sha256: sha_file(&d.join("candidate.bin")).unwrap(),
            boot_id: boot_id(),
            global_lock: PathBuf::new(),
            ..Transaction::default()
        };
        run_transaction(
            &d,
            &mut t,
            &FakeIo {
                fail_new: true,
                starts: std::cell::Cell::new(0),
            },
        )
        .unwrap();
        assert_eq!(t.phase, "recovered");
        assert_eq!(fs::read(target).unwrap(), b"old fixture program");
        fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn successful_activation_retains_previous_program() {
        let d = temp();
        let target = d.join("app");
        fs::write(&target, b"old fixture").unwrap();
        fs::write(d.join("candidate.bin"), b"new fixture").unwrap();
        let mut t = Transaction {
            id: "a".repeat(32),
            action: "install".into(),
            phase: String::new(),
            error: String::new(),
            created: now(),
            service: d.join("service"),
            database: None,
            target: target.clone(),
            old_sha256: sha_file(&target).unwrap(),
            new_sha256: sha_file(&d.join("candidate.bin")).unwrap(),
            boot_id: boot_id(),
            global_lock: PathBuf::new(),
            ..Transaction::default()
        };
        run_transaction(
            &d,
            &mut t,
            &FakeIo {
                fail_new: false,
                starts: std::cell::Cell::new(0),
            },
        )
        .unwrap();
        assert_eq!(t.phase, "committed");
        assert_eq!(fs::read(d.join("previous.bin")).unwrap(), b"old fixture");
        assert_eq!(fs::read(target).unwrap(), b"new fixture");
        fs::remove_dir_all(d).unwrap();
    }
}
