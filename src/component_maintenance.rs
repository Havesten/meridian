//! Local root-only, offline first migration. The deployment transaction owns
//! the service stop, offline database backup, restart, acceptance and rollback.
use super::*;

const FLAG: &str = "--component-maintenance";
const GLOBAL_LOCK: &str = "/var/meridian-deployment.lock";
const SERVICE: &str = "/Plugin/zxproxy/zxproxy.sh";

struct Options {
    home: PathBuf,
    directory: String,
    deployment: String,
    parent: u32,
    quic: bool,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut values = BTreeMap::new();
        let mut quic = false;
        let mut flag = false;
        let mut index = 1;
        while index < args.len() {
            let name = args[index].as_str();
            match name {
                FLAG if !flag => {
                    flag = true;
                    index += 1;
                    continue;
                }
                "--enable-quic" if !quic => {
                    quic = true;
                    index += 1;
                    continue;
                }
                "--mihomo-dir"
                | "--component-directory"
                | "--deployment-id"
                | "--lock-owner-pid" => (),
                _ => return Err("组件维护参数无效或重复".into()),
            }
            let value = args
                .get(index + 1)
                .filter(|s| !s.is_empty() && !s.starts_with("--"))
                .ok_or("组件维护参数不完整")?;
            if values.insert(name, value.as_str()).is_some() {
                return Err("组件维护参数重复".into());
            }
            index += 2;
        }
        let get = |key| {
            values
                .get(key)
                .copied()
                .ok_or_else(|| "组件维护参数不完整".to_string())
        };
        let home = PathBuf::from(get("--mihomo-dir")?);
        let directory = get("--component-directory")?.to_string();
        let deployment = get("--deployment-id")?.to_string();
        let parent: u32 = get("--lock-owner-pid")?
            .parse()
            .map_err(|_| "事务父进程无效")?;
        if !flag
            || !home.is_absolute()
            || !Path::new(&directory).is_absolute()
            || home
                .to_string_lossy()
                .chars()
                .chain(directory.chars())
                .any(char::is_control)
            || deployment.len() < 8
            || deployment.len() > 128
            || !deployment
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
            || parent <= 1
        {
            return Err("组件维护参数无效".into());
        }
        Ok(Self {
            home,
            directory,
            deployment,
            parent,
            quic,
        })
    }
}

fn secure_open(path: &Path, directory: bool, uid: u32) -> Result<File, String> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(
            libc::O_NOFOLLOW | libc::O_CLOEXEC | if directory { libc::O_DIRECTORY } else { 0 },
        )
        .open(path)
        .map_err(|_| "维护锁或缓存不可访问")?;
    let meta = file.metadata().map_err(|_| "无法校验维护文件")?;
    if meta.uid() != uid
        || meta.mode() & 0o022 != 0
        || if directory {
            !meta.is_dir()
        } else {
            !meta.is_file()
        }
    {
        return Err("维护文件必须由 root 持有且不可被其他用户写入".into());
    }
    Ok(file)
}

fn secure_text(path: &Path, uid: u32) -> Result<String, String> {
    use std::io::Read;
    let mut file = secure_open(path, false, uid)?;
    if file.metadata().map_err(|_| "维护文件不可访问")?.len() > 256 {
        return Err("维护锁记录无效".into());
    }
    let mut text = String::new();
    file.read_to_string(&mut text)
        .map_err(|_| "维护锁记录无效")?;
    Ok(text)
}

struct TransactionGuard {
    path: PathBuf,
    global: File,
    action: File,
    deployment: String,
    parent: u32,
    start: String,
    uid: u32,
}
impl TransactionGuard {
    fn open_at(path: &Path, options: &Options, uid: u32) -> Result<Self, String> {
        if unsafe { libc::getppid() } as u32 != options.parent {
            return Err("维护命令必须由持锁事务直接调用".into());
        }
        let global = secure_open(path, true, uid)?;
        let action = secure_open(&path.join("action.lock"), true, uid)?;
        if unsafe { libc::flock(global.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
            || unsafe { libc::flock(action.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
        {
            return Err("另一个组件维护操作正在运行".into());
        }
        let start = process_start_time(options.parent).ok_or("事务父进程已退出")?;
        let guard = Self {
            path: path.into(),
            global,
            action,
            deployment: options.deployment.clone(),
            parent: options.parent,
            start,
            uid,
        };
        guard.check()?;
        Ok(guard)
    }
    fn check(&self) -> Result<(), String> {
        if unsafe { libc::getppid() } as u32 != self.parent
            || process_start_time(self.parent).as_ref() != Some(&self.start)
            || secure_text(&self.path.join("owner"), self.uid)? != format!("{}\n", self.deployment)
            || secure_text(&self.path.join("action.lock/owner"), self.uid)?
                != format!("{}\n", self.parent)
        {
            return Err("组件维护事务已失去锁所有权".into());
        }
        for (path, file) in [
            (&self.path, &self.global),
            (&self.path.join("action.lock"), &self.action),
        ] {
            let current = secure_open(path, true, self.uid)?
                .metadata()
                .map_err(|_| "维护锁已变化")?;
            let held = file.metadata().map_err(|_| "维护锁已变化")?;
            if (current.dev(), current.ino()) != (held.dev(), held.ino()) {
                return Err("维护锁已被替换".into());
            }
        }
        Ok(())
    }
}

fn matching_service_command(bytes: &[u8]) -> bool {
    bytes
        .split(|c| *c == 0)
        .collect::<Vec<_>>()
        .windows(2)
        .any(|pair| {
            pair[0] == SERVICE.as_bytes()
                && [b"_watchdog".as_slice(), b"start", b"stop", b"restart"].contains(&pair[1])
        })
}

fn require_stopped(executables: &[PathBuf]) -> Result<(), String> {
    let me = unsafe { libc::getpid() } as u32;
    for entry in fs::read_dir("/proc").map_err(|_| "无法确认服务已停止")? {
        let entry = entry.map_err(|_| "无法确认服务已停止")?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == me {
            continue;
        }
        match fs::read_link(entry.path().join("exe")) {
            Ok(exe) => {
                let text = exe.to_string_lossy();
                let text = text.strip_suffix(" (deleted)").unwrap_or(&text);
                let path = Path::new(text);
                let known = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|name| {
                        [
                            "meridian",
                            "mihomo",
                            "meridian-base-linux-arm64",
                            "meridian-quic-linux-arm64",
                            "meridian-tun-linux-arm64",
                            "meridian-base-linux-amd64",
                            "meridian-quic-linux-amd64",
                            "meridian-tun-linux-amd64",
                        ]
                        .contains(&name)
                    });
                if known || executables.iter().any(|p| path == p) {
                    return Err("管理服务或代理组件仍在运行，未进行维护".into());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return Err("无法确认代理进程已停止".into()),
        }
        match fs::read(entry.path().join("cmdline")) {
            Ok(command) if matching_service_command(&command) => {
                return Err("服务 watchdog 或启停操作仍在运行".into())
            }
            Ok(_) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return Err("无法确认服务进程已停止".into()),
        }
    }
    Ok(())
}

fn cache_path(directory: &Path, item: &Artifact) -> PathBuf {
    component_binary_path(directory, item)
}

fn verify_cache_file(path: &Path, item: &Artifact, uid: u32) -> Result<(), String> {
    let file = secure_open(path, false, uid)?;
    let meta = file.metadata().map_err(|_| "无法校验组件缓存")?;
    if meta.len() != item.size_bytes
        || meta.mode() & 0o111 == 0
        || file_digest(path)? != item.sha256
    {
        return Err("组件缓存大小、SHA-256 或执行权限校验失败".into());
    }
    validate_elf(path, arch())
}

async fn verified_cache(directory: &str) -> Result<(DirectoryGuard, Vec<PathBuf>), String> {
    let guard = DirectoryGuard::open(directory, false)?;
    let root = guard.path.join("meridian-components");
    secure_open(&root, true, 0)?;
    if secure_text(&root.join(".meridian-owner"), 0)? != OWNER {
        return Err("组件缓存所有权标记无效".into());
    }
    let mut paths = Vec::new();
    for id in IDS {
        let item = artifact(id)?;
        let path = cache_path(&guard.path, &item);
        secure_open(&root.join(id), true, 0)?;
        secure_open(path.parent().ok_or("组件缓存路径无效")?, true, 0)?;
        if fs::canonicalize(&path).ok().as_ref() != Some(&path) {
            return Err("组件缓存路径不能包含链接".into());
        }
        verify_cache_file(&path, &item, 0)?;
        let info = tokio::time::timeout(
            Duration::from_secs(8),
            Command::new(&path)
                .arg("--component-info")
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .map_err(|_| "组件缓存身份检查超时")?
        .map_err(|_| "组件缓存无法执行")?;
        if !info.status.success() || info.stdout.len() > 8192 {
            return Err("组件缓存身份检查失败".into());
        }
        let info: Value = serde_json::from_slice(&info.stdout).map_err(|_| "组件缓存身份无效")?;
        if info["id"] != id || info["version"] != item.core_version {
            return Err("组件缓存类型或版本不匹配".into());
        }
        guard.recheck()?;
        paths.push(path);
    }
    Ok((guard, paths))
}

fn protected_database_state(database: &Path) -> Result<Vec<(String, Vec<u8>)>, String> {
    let connection =
        rusqlite::Connection::open_with_flags(database, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|_| "无法读取现有数据库")?;
    let mut query=connection.prepare("SELECT config_key,CAST(json_value AS BLOB) FROM app_config WHERE config_key NOT IN ('component_settings','component_transition','component_tun_ownership','component_cache_storage_roots','mihomo_settings') ORDER BY config_key")
        .map_err(|_|"现有数据库结构无效")?;
    let rows = query
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })
        .map_err(|_| "无法校验现有账号和安全设置")?;
    rows.map(|row| {
        row.map(|(key, value)| {
            (
                key,
                ring::digest::digest(&ring::digest::SHA256, &value)
                    .as_ref()
                    .to_vec(),
            )
        })
        .map_err(|_| "无法校验现有账号和安全设置".to_string())
    })
    .collect()
}

fn preserved_settings(settings: &MihomoSettings) -> Result<Value, String> {
    let mut value = serde_json::to_value(settings).map_err(|_| "无法校验现有网络设置")?;
    value
        .as_object_mut()
        .ok_or("现有网络设置无效")?
        .remove("binary_path");
    Ok(value)
}

async fn request(
    manager: &MihomoManager,
    guard: &TransactionGuard,
    path: &str,
    body: Value,
) -> Result<(), String> {
    guard.check()?;
    let body = serde_json::to_vec(&body).map_err(|_| "组件维护请求无效")?;
    manager
        .component_request(path, &body)
        .await
        .map(|_| ())
        .map_err(|_| "正式组件操作失败，请由持锁事务恢复停服备份".into())
}

async fn migrate(options: Options, guard: TransactionGuard) -> Result<(), String> {
    let executable = std::env::current_exe().map_err(|_| "无法确认维护程序路径")?;
    require_stopped(std::slice::from_ref(&executable))?;
    let database = storage::application_db_path(options.home.parent().ok_or("维护目录无效")?);
    if !database.is_file() || !options.home.is_dir() {
        return Err("只允许维护已有安装".into());
    }
    let stored: MihomoSettings = storage::load_json(&database, "mihomo_settings", None)?
        .ok_or("现有代理配置不存在，未使用默认设置")?;
    if !stored.enabled || !stored.redirect_enabled {
        return Err("此维护命令只支持保留已启用的 LAN REDIRECT 配置".into());
    }
    let (cache, mut executables) = verified_cache(&options.directory).await?;
    executables.push(PathBuf::from(&stored.binary_path));
    executables.push(executable);
    require_stopped(&executables)?;
    guard.check()?;
    // Match the normal router service's startup interface for legacy records
    // that predate lan_interface. A saved nonempty interface still takes priority.
    let manager = MihomoManager::new(options.home, "br0".into());
    let settings = manager.components.settings.read().unwrap().clone();
    if manager.components.load_error
        || settings.managed
        || IDS
            .iter()
            .any(|id| settings.get(id).enabled || settings.get(id).auto_start)
        || manager.components.tun_ownership.lock().unwrap().is_some()
        || storage::load_json::<Option<ComponentJournal>>(&database, "component_transition", None)?
            .flatten()
            .is_some()
    {
        return Err("组件模式已启用或存在待恢复事务，未开始首次迁移".into());
    }
    let protected = protected_database_state(&database)?;
    let network = preserved_settings(&manager.settings())?;
    let result = async {
        for id in IDS {
            cache.recheck()?;
            require_stopped(&executables)?;
            request(
                &manager,
                &guard,
                "/api/components/install",
                json!({"id":id,"directory":cache.path,"proxy":false,"cache_only":true}),
            )
            .await?;
        }
        require_stopped(&executables)?;
        request(
            &manager,
            &guard,
            "/api/components/config",
            json!({"id":"base","enabled":true,"with_quic":options.quic}),
        )
        .await?;
        request(
            &manager,
            &guard,
            "/api/components/config",
            json!({"id":"base","auto_start":true}),
        )
        .await?;
        request(
            &manager,
            &guard,
            "/api/components/config",
            json!({"id":"quic","enabled":options.quic,"auto_start":options.quic}),
        )
        .await?;
        request(
            &manager,
            &guard,
            "/api/components/config",
            json!({"id":"tun","enabled":false,"auto_start":false}),
        )
        .await?;
        if preserved_settings(&manager.settings())? != network
            || protected_database_state(&database)? != protected
        {
            return Err("账号、安全或网络配置校验不一致，必须恢复事务备份".into());
        }
        let status = manager.component_snapshot().await;
        for id in IDS {
            let item = status["components"]
                .as_array()
                .and_then(|a| a.iter().find(|c| c["id"] == id))
                .ok_or("组件状态缺失")?;
            let enabled = id == "base" || (id == "quic" && options.quic);
            if item["installed"] != true
                || item["enabled"] != enabled
                || item["auto_start"] != enabled
                || item["running"] != enabled
            {
                return Err("组件安装、运行或自启状态不符合迁移目标".into());
            }
        }
        Ok::<(), String>(())
    }
    .await;
    // Keep the persisted startup intent. The normal service is the permanent
    // process owner; this helper never leaves a detached proxy behind.
    manager.shutdown().await;
    let stopped = require_stopped(&executables);
    guard.check()?;
    stopped?;
    result?;
    println!("component-maintenance: ready; base=enabled; quic={}; tun=installed-disabled; redirect=preserved; offline-cache=verified; service=stopped",if options.quic {"enabled"}else{"disabled"});
    Ok(())
}

impl MihomoManager {
    /// Called immediately after collecting argv, before all normal startup,
    /// update recovery, network cleanup, password helpers or web initialization.
    pub(crate) fn maybe_component_maintenance(args: &[String]) -> Option<Result<(), String>> {
        if !args.iter().any(|arg| arg == FLAG) {
            return None;
        }
        Some((|| {
            if unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0 {
                return Err("组件维护仅允许 root 直接运行".into());
            }
            let options = Options::parse(args)?;
            let guard = TransactionGuard::open_at(Path::new(GLOBAL_LOCK), &options, 0)?;
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .map_err(|_| "无法创建组件维护运行环境")?;
            runtime.block_on(migrate(options, guard))
        })())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn arguments() -> Vec<String> {
        [
            "meridian",
            FLAG,
            "--mihomo-dir",
            "/Plugin/zxproxy/mihomo",
            "--component-directory",
            "/mnt/usb1_1/zxproxy",
            "--deployment-id",
            "test-maintenance-123",
            "--lock-owner-pid",
            "1234",
        ]
        .into_iter()
        .map(String::from)
        .collect()
    }
    fn root() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "meridian-maintenance-{}-{}",
            std::process::id(),
            random_hex().unwrap()
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    }
    #[test]
    fn strict_cli_requires_explicit_inputs_and_rejects_other_operations() {
        let mut args = arguments();
        assert!(Options::parse(&args).is_ok());
        args.push("--reset-password".into());
        assert!(Options::parse(&args).is_err());
        for (index, value) in [(3, "relative"), (7, "../wrong-token"), (9, "1")] {
            let mut args = arguments();
            args[index] = value.into();
            assert!(Options::parse(&args).is_err());
        }
        let mut args = arguments();
        args.extend(["--deployment-id".into(), "second-token".into()]);
        assert!(Options::parse(&args).is_err());
        let mut args = arguments();
        args.push("--enable-quic".into());
        assert!(Options::parse(&args).unwrap().quic);
    }
    #[test]
    fn ordinary_launch_does_not_enter_maintenance() {
        assert!(MihomoManager::maybe_component_maintenance(&[
            "meridian".into(),
            "--version".into()
        ])
        .is_none());
    }
    #[test]
    fn manager_update_uses_the_existing_component_cache_version() {
        for id in IDS {
            let item = artifact(id).unwrap();
            let directory = Path::new("/mnt/component-fixture");
            assert_eq!(
                cache_path(directory, &item),
                directory
                    .join("meridian-components")
                    .join(id)
                    .join(format!("1.2-{}", &item.sha256[..16]))
                    .join(&item.file)
            );
        }
    }
    #[test]
    fn service_detection_matches_exact_script_argument_pairs() {
        assert!(matching_service_command(
            b"/bin/sh\0/Plugin/zxproxy/zxproxy.sh\0_watchdog\0"
        ));
        assert!(!matching_service_command(
            b"sh\0-c\0echo /Plugin/zxproxy/zxproxy.sh _watchdog\0"
        ));
        assert!(!matching_service_command(
            b"/bin/sh\0/Plugin/zxproxy/zxproxy.sh\0status\0"
        ));
    }
    #[test]
    fn lock_requires_live_parent_ownership_and_detects_replacement() {
        let path = root();
        let uid = unsafe { libc::getuid() };
        let mut options = Options::parse(&arguments()).unwrap();
        options.parent = unsafe { libc::getppid() } as u32;
        fs::write(path.join("owner"), format!("{}\n", options.deployment)).unwrap();
        fs::create_dir(path.join("action.lock")).unwrap();
        fs::write(
            path.join("action.lock/owner"),
            format!("{}\n", options.parent),
        )
        .unwrap();
        let guard = TransactionGuard::open_at(&path, &options, uid).unwrap();
        assert!(TransactionGuard::open_at(&path, &options, uid).is_err());
        fs::write(path.join("owner"), "another-deployment\n").unwrap();
        assert!(guard.check().is_err());
        fs::write(path.join("owner"), format!("{}\n", options.deployment)).unwrap();
        fs::rename(path.join("action.lock"), path.join("old-action")).unwrap();
        fs::create_dir(path.join("action.lock")).unwrap();
        fs::write(
            path.join("action.lock/owner"),
            format!("{}\n", options.parent),
        )
        .unwrap();
        assert!(guard.check().is_err());
        drop(guard);
        fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn maintenance_files_reject_symlinks_and_other_user_writes() {
        let path = root();
        let uid = unsafe { libc::getuid() };
        let file = path.join("owner");
        fs::write(&file, b"token\n").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(secure_text(&file, uid).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&file, path.join("symlink")).unwrap();
        assert!(secure_text(&path.join("symlink"), uid).is_err());
        fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn network_comparison_allows_only_binary_path_change() {
        let original = MihomoSettings::default();
        let mut changed = original.clone();
        changed.binary_path = "/new/base".into();
        assert_eq!(
            preserved_settings(&original).unwrap(),
            preserved_settings(&changed).unwrap()
        );
        changed.redirect_enabled = !changed.redirect_enabled;
        assert_ne!(
            preserved_settings(&original).unwrap(),
            preserved_settings(&changed).unwrap()
        );
    }
    #[tokio::test]
    async fn public_requests_reject_invalid_linked_activation_and_cache_options_without_mutation() {
        let path = root();
        let manager = MihomoManager::new(path.join("home"), "br0".into());
        let before =
            serde_json::to_value(manager.components.settings.read().unwrap().clone()).unwrap();
        for (route, body) in [
            (
                "/api/components/config",
                json!({"id":"quic","enabled":true,"with_quic":true}),
            ),
            (
                "/api/components/config",
                json!({"id":"base","enabled":false,"with_quic":false}),
            ),
            (
                "/api/components/config",
                json!({"id":"base","enabled":true,"with_quic":true}),
            ),
            (
                "/api/components/config",
                json!({"id":"base","enabled":true,"with_quic":"true"}),
            ),
            (
                "/api/components/install",
                json!({"id":"base","directory":"/tmp","cache_only":"true"}),
            ),
            (
                "/api/components/install",
                json!({"id":"base","directory":"/tmp","cache_only":true,"unexpected":true}),
            ),
        ] {
            assert!(manager
                .component_request(route, &serde_json::to_vec(&body).unwrap())
                .await
                .is_err());
            assert_eq!(
                serde_json::to_value(manager.components.settings.read().unwrap().clone()).unwrap(),
                before
            );
            assert!(!manager.is_running().await);
        }
        drop(manager);
        fs::remove_dir_all(path).unwrap();
    }
}
