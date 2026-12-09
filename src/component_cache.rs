//! Cache maintenance only visits the component namespace marked by Meridian.
//! Directory handles and no-follow opens keep each removal anchored to that
//! namespace; unknown entries and every installed or running binary are kept.
use super::*;
use std::collections::BTreeSet;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;

const STORAGE_ROOTS_KEY: &str = "component_cache_storage_roots";
const MAX_STORAGE_ROOTS: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheStorageRoot {
    path: String,
    mount: MountIdentity,
    directory_identity: (u64, u64),
    namespace_identity: (u64, u64),
    marker_identity: (u64, u64),
}

fn cache_name(name: &std::ffi::OsStr) -> Option<CString> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return None;
    }
    CString::new(bytes).ok()
}
fn open_child(parent: &File, name: &std::ffi::OsStr, directory: bool) -> Result<File, String> {
    let name = cache_name(name).ok_or("组件缓存路径无效")?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY
                | libc::O_CLOEXEC
                | libc::O_NOFOLLOW
                | libc::O_NONBLOCK
                | if directory { libc::O_DIRECTORY } else { 0 },
        )
    };
    if fd < 0 {
        return Err("组件缓存不可访问或包含链接".into());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata().map_err(|_| "组件缓存状态不可读取")?;
    if meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o022 != 0
        || if directory {
            !meta.is_dir()
        } else {
            !meta.is_file()
        }
    {
        return Err("组件缓存所有权或权限无效".into());
    }
    Ok(file)
}
fn anchored(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}
fn identity(file: &File) -> Result<(u64, u64), String> {
    let m = file.metadata().map_err(|_| "组件缓存状态不可读取")?;
    Ok((m.dev(), m.ino()))
}
fn child_is_same(parent: &File, name: &std::ffi::OsStr, file: &File, directory: bool) -> bool {
    open_child(parent, name, directory)
        .ok()
        .and_then(|current| identity(&current).ok())
        == identity(file).ok()
}
fn same_storage(guard: &DirectoryGuard, path: &Path, file: &File) -> bool {
    fs::canonicalize(path).ok().as_deref() == Some(path)
        && fs::metadata(path).ok().map(|m| (m.dev(), m.ino())) == identity(file).ok()
        && mounts()
            .ok()
            .and_then(|all| mount_for(path, &all).ok().map(|m| m.identity.clone()))
            == Some(guard.mount.clone())
}
fn owned_namespace(guard: &DirectoryGuard) -> Result<(File, File), String> {
    let root = open_child(
        &guard.file,
        std::ffi::OsStr::new("meridian-components"),
        true,
    )?;
    let mut marker = open_child(&root, std::ffi::OsStr::new(".meridian-owner"), false)?;
    if !same_storage(guard, &guard.path.join("meridian-components"), &root)
        || !same_storage(
            guard,
            &guard.path.join("meridian-components/.meridian-owner"),
            &marker,
        )
    {
        return Err("组件缓存存储已变化，停止清理".into());
    }
    if marker.metadata().map_err(|_| "组件缓存标记不可读取")?.len() != OWNER.len() as u64
    {
        return Err("组件缓存所有权标记无效".into());
    }
    let mut owner = String::new();
    marker
        .read_to_string(&mut owner)
        .map_err(|_| "组件缓存所有权标记无效")?;
    if owner != OWNER {
        return Err("组件缓存所有权标记无效".into());
    }
    Ok((root, marker))
}
fn storage_root(guard: &DirectoryGuard) -> Result<CacheStorageRoot, String> {
    if fs::canonicalize(&guard.path).ok().as_ref() != Some(&guard.path)
        || fs::metadata(&guard.path).ok().map(|m| (m.dev(), m.ino()))
            != Some(identity(&guard.file)?)
    {
        return Err("组件缓存存储路径已变化".into());
    }
    let (root, marker) = owned_namespace(guard)?;
    Ok(CacheStorageRoot {
        path: guard
            .path
            .to_str()
            .ok_or("组件缓存目录编码无效")?
            .to_string(),
        mount: guard.mount.clone(),
        directory_identity: identity(&guard.file)?,
        namespace_identity: identity(&root)?,
        marker_identity: identity(&marker)?,
    })
}
fn load_storage_roots(database: &Path) -> Result<Vec<CacheStorageRoot>, String> {
    let roots = storage::load_json::<Vec<CacheStorageRoot>>(database, STORAGE_ROOTS_KEY, None)
        .map_err(|_| "组件缓存目录记录不可读取，未清理任何目录")?
        .unwrap_or_default();
    let mut paths = BTreeSet::new();
    if roots.len() > MAX_STORAGE_ROOTS
        || roots.iter().any(|root| {
            let path = Path::new(&root.path);
            root.path.is_empty()
                || root.path.len() > 4096
                || root.path.chars().any(char::is_control)
                || !path.is_absolute()
                || path == Path::new("/")
                || path.components().any(|c| {
                    matches!(
                        c,
                        std::path::Component::ParentDir | std::path::Component::CurDir
                    )
                })
                || !root.mount.point.is_absolute()
                || !path.starts_with(&root.mount.point)
                || root.directory_identity.1 == 0
                || root.namespace_identity.1 == 0
                || root.marker_identity.1 == 0
                || !paths.insert(root.path.clone())
        })
    {
        return Err("组件缓存目录记录无效，未清理任何目录".into());
    }
    Ok(roots)
}
fn remember_storage_root(
    database: &Path,
    guard: &DirectoryGuard,
    recheck: impl Fn() -> Result<(), String>,
) -> Result<(), String> {
    recheck()?;
    let next = storage_root(guard)?;
    let mut roots = load_storage_roots(database)?;
    if let Some(previous) = roots.iter().find(|root| root.path == next.path) {
        if previous != &next {
            return Err("组件存储或归属标记已变化，未覆盖原缓存目录记录，请选择其他目录".into());
        }
        recheck()?;
        if storage_root(guard)? != next {
            return Err("组件缓存目录登记期间身份发生变化".into());
        }
        return Ok(());
    }
    if roots.len() >= MAX_STORAGE_ROOTS {
        return Err("组件缓存目录记录已满，请使用已登记目录".into());
    }
    recheck()?;
    if storage_root(guard)? != next {
        return Err("组件缓存目录登记期间身份发生变化".into());
    }
    roots.push(next);
    storage::save_json(database, STORAGE_ROOTS_KEY, &roots)
        .map_err(|_| "无法保存组件缓存目录记录".to_string())
}
fn clear_registered_cache(
    roots: &[CacheStorageRoot],
    installed: &BTreeSet<PathBuf>,
    active: &BTreeSet<(u64, u64)>,
    open: impl Fn(&str) -> Result<DirectoryGuard, String>,
    recheck: impl Fn(&DirectoryGuard) -> Result<(), String>,
) -> Result<(u64, u64), String> {
    let mut removed = (0u64, 0u64);
    for record in roots {
        // Historical paths may be detached or reused. An old record must not
        // authorize a replacement directory, marker, or another mounted disk.
        let Ok(guard) = open(&record.path) else {
            continue;
        };
        if recheck(&guard).is_err() || storage_root(&guard).ok().as_ref() != Some(record) {
            continue;
        }
        let amount = clear_owned_cache(&guard, installed, active, || {
            recheck(&guard)?;
            if storage_root(&guard)? != *record {
                return Err("组件缓存目录身份已变化，停止清理".into());
            }
            Ok(())
        })?;
        removed.0 = removed.0.saturating_add(amount.0);
        removed.1 = removed.1.saturating_add(amount.1);
    }
    Ok(removed)
}
fn remove_file(parent: &File, name: &std::ffi::OsStr, file: &File) -> Result<u64, String> {
    if !child_is_same(parent, name, file, false) {
        return Err("组件缓存文件已变化，停止清理".into());
    }
    let size = file.metadata().map_err(|_| "组件缓存状态不可读取")?.len();
    let name = cache_name(name).ok_or("组件缓存路径无效")?;
    if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err("组件缓存清理失败".into());
    }
    Ok(size)
}
fn partial_name(name: &str) -> bool {
    name.strip_prefix(".download-")
        .and_then(|n| n.strip_suffix(".part"))
        .is_some_and(|n| {
            n.len() == 64
                && n.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}
fn version_hash(name: &str) -> Option<&str> {
    let (version, hash) = name.rsplit_once('-')?;
    if hash.len() != 16
        || !hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let numbers: Vec<_> = version.split('.').collect();
    (numbers.len() >= 2
        && numbers.len() <= 3
        && numbers
            .iter()
            .all(|n| !n.is_empty() && n.len() <= 6 && n.bytes().all(|b| b.is_ascii_digit())))
    .then_some(hash)
}
fn file_hash(file: &mut File) -> Result<String, String> {
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    let mut bytes = [0; 16 * 1024];
    loop {
        let size = file.read(&mut bytes).map_err(|_| "组件缓存不可读取")?;
        if size == 0 {
            break;
        }
        digest.update(&bytes[..size]);
    }
    Ok(crate::web_security::hex(digest.finish().as_ref()))
}
fn active_executables() -> Result<BTreeSet<(u64, u64)>, String> {
    let mut active = BTreeSet::new();
    for entry in fs::read_dir("/proc").map_err(|_| "无法确认正在运行的程序，未清理组件缓存")?
    {
        let entry = entry.map_err(|_| "无法确认正在运行的程序，未清理组件缓存")?;
        if entry
            .file_name()
            .to_str()
            .is_none_or(|s| s.parse::<u32>().is_err())
        {
            continue;
        }
        match fs::metadata(entry.path().join("exe")) {
            Ok(meta) => {
                active.insert((meta.dev(), meta.ino()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return Err("无法确认正在运行的程序，未清理组件缓存".into()),
        }
    }
    Ok(active)
}

fn clear_owned_cache(
    guard: &DirectoryGuard,
    installed: &BTreeSet<PathBuf>,
    active: &BTreeSet<(u64, u64)>,
    recheck: impl Fn() -> Result<(), String>,
) -> Result<(u64, u64), String> {
    let catalog = IDS
        .iter()
        .map(|id| artifact(id))
        .collect::<Result<Vec<_>, _>>()?;
    clear_owned_cache_with_catalog(guard, installed, active, recheck, &catalog)
}

fn clear_owned_cache_with_catalog(
    guard: &DirectoryGuard,
    installed: &BTreeSet<PathBuf>,
    active: &BTreeSet<(u64, u64)>,
    recheck: impl Fn() -> Result<(), String>,
    catalog: &[Artifact],
) -> Result<(u64, u64), String> {
    recheck()?;
    let root = match owned_namespace(guard) {
        Ok((root, _marker)) => root,
        Err(_) if !guard.anchored().join("meridian-components").exists() => return Ok((0, 0)),
        Err(error) => return Err(error),
    };
    let mut removed = (0u64, 0u64);
    for item in catalog {
        let id = item.id.as_str();
        let group = match open_child(&root, std::ffi::OsStr::new(id), true) {
            Ok(file) => file,
            Err(_) => continue,
        };
        if !same_storage(
            guard,
            &guard.path.join("meridian-components").join(id),
            &group,
        ) {
            continue;
        }
        let current = format!("{}-{}", COMPONENT_VERSION, &item.sha256[..16]);
        for entry in fs::read_dir(anchored(&group)).map_err(|_| "组件缓存目录不可读取")? {
            let entry = entry.map_err(|_| "组件缓存目录不可读取")?;
            let version_name = entry.file_name();
            let Some(version_text) = version_name.to_str() else {
                continue;
            };
            let Some(hash) = version_hash(version_text) else {
                continue;
            };
            let version = match open_child(&group, &version_name, true) {
                Ok(file) => file,
                Err(_) => continue,
            };
            let version_path = guard
                .path
                .join("meridian-components")
                .join(id)
                .join(&version_name);
            if !same_storage(guard, &version_path, &version) {
                continue;
            }
            for entry in fs::read_dir(anchored(&version)).map_err(|_| "组件缓存目录不可读取")?
            {
                let entry = entry.map_err(|_| "组件缓存目录不可读取")?;
                let name = entry.file_name();
                let Some(text) = name.to_str() else { continue };
                let partial = partial_name(text);
                if !partial && text != item.file {
                    continue;
                }
                let real_path = guard
                    .path
                    .join("meridian-components")
                    .join(id)
                    .join(&version_name)
                    .join(&name);
                if installed.contains(&real_path) {
                    continue;
                }
                let mut file = match open_child(&version, &name, false) {
                    Ok(file) => file,
                    Err(_) => continue,
                };
                if active.contains(&identity(&file)?) || !same_storage(guard, &real_path, &file) {
                    continue;
                }
                if !partial {
                    let digest = file_hash(&mut file)?;
                    if if version_text == current {
                        digest != item.sha256
                    } else {
                        !digest.starts_with(hash)
                    } {
                        continue;
                    }
                }
                recheck()?;
                if !same_storage(guard, &version_path, &version)
                    || !same_storage(guard, &real_path, &file)
                    || !child_is_same(
                        &guard.file,
                        std::ffi::OsStr::new("meridian-components"),
                        &root,
                        true,
                    )
                    || !child_is_same(&root, std::ffi::OsStr::new(id), &group, true)
                    || !child_is_same(&group, &version_name, &version, true)
                {
                    return Err("组件缓存目录已变化，停止清理".into());
                }
                removed.1 = removed
                    .1
                    .saturating_add(remove_file(&version, &name, &file)?);
                removed.0 = removed.0.saturating_add(1);
            }
            // Keep current-version storage and any directory containing data or
            // unknown files. Removing an empty stale directory is never recursive.
            if version_text != current
                && fs::read_dir(anchored(&version))
                    .map_err(|_| "组件缓存目录不可读取")?
                    .next()
                    .is_none()
            {
                recheck()?;
                if !same_storage(guard, &version_path, &version)
                    || !child_is_same(
                        &guard.file,
                        std::ffi::OsStr::new("meridian-components"),
                        &root,
                        true,
                    )
                    || !child_is_same(&root, std::ffi::OsStr::new(id), &group, true)
                    || !child_is_same(&group, &version_name, &version, true)
                {
                    return Err("组件缓存目录已变化，停止清理".into());
                }
                let name = cache_name(&version_name).ok_or("组件缓存路径无效")?;
                if unsafe { libc::unlinkat(group.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) }
                    != 0
                {
                    return Err("旧组件缓存目录清理失败".into());
                }
            }
        }
    }
    recheck()?;
    Ok(removed)
}

impl MihomoManager {
    /// The caller holds transition. Register after creating the owned marker,
    /// before a download or removal can leave files without an installed record.
    pub(super) async fn remember_component_storage_unlocked(
        &self,
        guard: &DirectoryGuard,
    ) -> Result<(), String> {
        let directory = DirectoryGuard {
            path: guard.path.clone(),
            mount: guard.mount.clone(),
            file: guard.file.try_clone().map_err(|_| "组件缓存目录不可访问")?,
            free: guard.free,
            total: guard.total,
        };
        let database = self.database_path.clone();
        tokio::task::spawn_blocking(move || {
            remember_storage_root(&database, &directory, || directory.recheck())
        })
        .await
        .map_err(|_| "组件缓存目录登记任务失败".to_string())?
    }

    pub(in crate::mihomo) async fn clear_component_cache_unlocked(
        &self,
    ) -> Result<(u64, u64), String> {
        let config = self.components.settings.read().unwrap().clone();
        let installed: Vec<_> = IDS
            .iter()
            .filter_map(|id| config.get(id).installed.clone())
            .collect();
        let database = self.database_path.clone();
        tokio::task::spawn_blocking(move || {
            let mut roots = load_storage_roots(&database)?;
            let mut pinned = BTreeSet::new();
            let mut installed_roots = BTreeMap::new();
            for record in &installed {
                let path = installed_record_path(record)?;
                pinned.insert(path);
                match installed_roots.get(&record.directory) {
                    Some(mount) if mount != &record.mount => {
                        return Err("组件安装记录的存储身份不一致".into())
                    }
                    _ => {
                        installed_roots.insert(record.directory.clone(), record.mount.clone());
                    }
                }
            }
            // Safely migrate installations created before directory history
            // existed. Detached storage and changed historical paths are kept.
            for (directory, expected_mount) in installed_roots {
                if roots.iter().any(|root| root.path == directory) {
                    continue;
                }
                let Ok(guard) = DirectoryGuard::open(&directory, false) else {
                    continue;
                };
                if guard.mount != expected_mount || guard.path != Path::new(&directory) {
                    continue;
                }
                remember_storage_root(&database, &guard, || guard.recheck())?;
                roots = load_storage_roots(&database)?;
            }
            if roots.is_empty() {
                return Ok((0, 0));
            }
            let active = active_executables()?;
            clear_registered_cache(
                &roots,
                &pinned,
                &active,
                |path| DirectoryGuard::open(path, false),
                |guard| guard.recheck(),
            )
        })
        .await
        .map_err(|_| "组件缓存清理任务失败".to_string())?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fixture {
        path: PathBuf,
        guard: DirectoryGuard,
    }
    impl Fixture {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("meridian-cache-test-{}", random_hex().unwrap()));
            fs::create_dir(&path).unwrap();
            let file = File::open(&path).unwrap();
            let mount = mount_for(&path, &mounts().unwrap())
                .unwrap()
                .identity
                .clone();
            let guard = DirectoryGuard {
                path: path.clone(),
                file,
                mount,
                free: 0,
                total: 0,
            };
            fs::create_dir(path.join("meridian-components")).unwrap();
            fs::write(path.join("meridian-components/.meridian-owner"), OWNER).unwrap();
            Self { path, guard }
        }
        fn version(&self, id: &str, version: &str) -> PathBuf {
            let path = self.path.join("meridian-components").join(id).join(version);
            fs::create_dir_all(&path).unwrap();
            path
        }
        fn reopen(&self) -> DirectoryGuard {
            DirectoryGuard {
                path: self.path.clone(),
                file: File::open(&self.path).unwrap(),
                mount: self.guard.mount.clone(),
                free: 0,
                total: 0,
            }
        }
        fn obsolete_binary(&self, id: &str, content: &[u8]) -> PathBuf {
            let hash = crate::web_security::hex(
                ring::digest::digest(&ring::digest::SHA256, content).as_ref(),
            );
            let version = self.version(id, &format!("1.1-{}", &hash[..16]));
            let binary = version.join(artifact(id).unwrap().file);
            fs::write(&binary, content).unwrap();
            binary
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
    #[test]
    fn cleanup_names_are_strict() {
        assert!(partial_name(&format!(".download-{}.part", "a".repeat(64))));
        for name in [".download-any.part", ".download-../.part", "file.part"] {
            assert!(!partial_name(name));
        }
        assert_eq!(
            version_hash("1.2.1-0123456789abcdef"),
            Some("0123456789abcdef")
        );
        for name in [
            "data",
            "1-0123456789abcdef",
            "../1.2-0123456789abcdef",
            "1.2-0123456789ABCDEF",
        ] {
            assert!(version_hash(name).is_none());
        }
    }
    #[test]
    fn cleanup_preserves_installed_running_current_and_unknown_files() {
        let fixture = Fixture::new();
        let item = artifact("base").unwrap();
        let content = b"old component fixture";
        let hash =
            crate::web_security::hex(ring::digest::digest(&ring::digest::SHA256, content).as_ref());
        let old = fixture.version("base", &format!("1.1-{}", &hash[..16]));
        let old_binary = old.join(&item.file);
        fs::write(&old_binary, content).unwrap();
        let partial = old.join(format!(".download-{}.part", "a".repeat(64)));
        fs::write(&partial, b"partial").unwrap();
        fs::write(old.join("unrelated"), b"keep").unwrap();
        let current = fixture.version(
            "base",
            &format!("{}-{}", COMPONENT_VERSION, &item.sha256[..16]),
        );
        fs::write(current.join(&item.file), b"current fixture").unwrap();
        let installed = BTreeSet::from([old_binary.clone()]);
        assert_eq!(
            clear_owned_cache(&fixture.guard, &installed, &BTreeSet::new(), || Ok(())).unwrap(),
            (1, 7)
        );
        assert!(old_binary.exists());
        assert!(old.join("unrelated").exists());
        assert!(current.join(&item.file).exists());
        assert!(!partial.exists());
        let active_file = File::open(&old_binary).unwrap();
        assert_eq!(
            clear_owned_cache(
                &fixture.guard,
                &BTreeSet::new(),
                &BTreeSet::from([identity(&active_file).unwrap()]),
                || Ok(())
            )
            .unwrap(),
            (0, 0)
        );
        assert_eq!(
            clear_owned_cache(
                &fixture.guard,
                &BTreeSet::new(),
                &BTreeSet::new(),
                || Ok(())
            )
            .unwrap(),
            (1, content.len() as u64)
        );
        assert!(!old_binary.exists());
        assert!(old.join("unrelated").exists());
    }
    #[test]
    fn cleanup_rejects_foreign_marker_and_ignores_symlinks_and_digest_mismatches() {
        use std::os::unix::fs::symlink;
        let fixture = Fixture::new();
        let version = fixture.version("base", "1.1-0000000000000000");
        let item = artifact("base").unwrap();
        fs::write(version.join(&item.file), b"unknown").unwrap();
        let foreign = fixture.path.join("foreign");
        fs::write(&foreign, b"foreign").unwrap();
        let partial = version.join(format!(".download-{}.part", "b".repeat(64)));
        symlink(&foreign, &partial).unwrap();
        assert_eq!(
            clear_owned_cache(
                &fixture.guard,
                &BTreeSet::new(),
                &BTreeSet::new(),
                || Ok(())
            )
            .unwrap(),
            (0, 0)
        );
        assert_eq!(fs::read(&foreign).unwrap(), b"foreign");
        assert!(partial.is_symlink());
        fs::write(
            fixture.path.join("meridian-components/.meridian-owner"),
            "foreign",
        )
        .unwrap();
        assert!(clear_owned_cache(
            &fixture.guard,
            &BTreeSet::new(),
            &BTreeSet::new(),
            || Ok(())
        )
        .is_err());
        assert!(version.join(&item.file).exists());
    }
    #[test]
    fn cleanup_mount_failure_prevents_first_removal() {
        let fixture = Fixture::new();
        let version = fixture.version("base", "1.1-0000000000000000");
        let partial = version.join(format!(".download-{}.part", "c".repeat(64)));
        fs::write(&partial, b"keep").unwrap();
        assert!(
            clear_owned_cache(&fixture.guard, &BTreeSet::new(), &BTreeSet::new(), || Err(
                "detached".into()
            ))
            .is_err()
        );
        assert!(partial.exists());
    }
    #[test]
    fn registered_failed_download_remains_discoverable_without_installation() {
        let fixture = Fixture::new();
        let database = fixture.path.join("program.sqlite3");
        remember_storage_root(&database, &fixture.guard, || Ok(())).unwrap();
        // Simulate a crash after starting the first download, before an
        // installation record could ever be committed.
        let version = fixture.version("base", "1.1-0000000000000000");
        let partial = version.join(format!(".download-{}.part", "d".repeat(64)));
        fs::write(&partial, b"failed download").unwrap();
        let roots = load_storage_roots(&database).unwrap();
        assert_eq!(roots.len(), 1);
        assert_eq!(
            clear_registered_cache(
                &roots,
                &BTreeSet::new(),
                &BTreeSet::new(),
                |path| {
                    assert_eq!(Path::new(path), fixture.path);
                    Ok(fixture.reopen())
                },
                |_| Ok(())
            )
            .unwrap(),
            (1, 15)
        );
        assert!(!partial.exists());
        assert!(!version.exists());
        assert_eq!(load_storage_roots(&database).unwrap(), roots);
    }
    #[test]
    fn verified_current_orphan_is_cleaned_but_installed_or_unknown_files_are_kept() {
        let fixture = Fixture::new();
        let content = b"verified current fixture";
        let mut item = artifact("base").unwrap();
        item.sha256 =
            crate::web_security::hex(ring::digest::digest(&ring::digest::SHA256, content).as_ref());
        item.size_bytes = content.len() as u64;
        let version = fixture.version(
            "base",
            &format!("{}-{}", COMPONENT_VERSION, &item.sha256[..16]),
        );
        let binary = version.join(&item.file);
        fs::write(&binary, content).unwrap();
        let unknown = version.join("user-data");
        fs::write(&unknown, b"keep").unwrap();
        let catalog = [item];
        assert_eq!(
            clear_owned_cache_with_catalog(
                &fixture.guard,
                &BTreeSet::from([binary.clone()]),
                &BTreeSet::new(),
                || Ok(()),
                &catalog
            )
            .unwrap(),
            (0, 0)
        );
        assert!(binary.exists());
        assert_eq!(
            clear_owned_cache_with_catalog(
                &fixture.guard,
                &BTreeSet::new(),
                &BTreeSet::new(),
                || Ok(()),
                &catalog
            )
            .unwrap(),
            (1, content.len() as u64)
        );
        assert!(!binary.exists());
        assert!(unknown.exists());
        // Same catalog filename alone cannot authorize removal of unrelated
        // bytes, even inside a previously registered current-version directory.
        fs::write(&binary, b"unknown content").unwrap();
        assert_eq!(
            clear_owned_cache_with_catalog(
                &fixture.guard,
                &BTreeSet::new(),
                &BTreeSet::new(),
                || Ok(()),
                &catalog
            )
            .unwrap(),
            (0, 0)
        );
        assert_eq!(fs::read(&binary).unwrap(), b"unknown content");
    }
    #[test]
    fn registered_old_paths_are_cleaned_after_all_components_are_uninstalled() {
        let first = Fixture::new();
        let second = Fixture::new();
        let database = first.path.join("program.sqlite3");
        remember_storage_root(&database, &first.guard, || Ok(())).unwrap();
        remember_storage_root(&database, &second.guard, || Ok(())).unwrap();
        let first_binary = first.obsolete_binary("base", b"first cache");
        let second_binary = second.obsolete_binary("quic", b"second cache");
        let roots = load_storage_roots(&database).unwrap();
        let open = |path: &str| {
            if Path::new(path) == first.path {
                Ok(first.reopen())
            } else if Path::new(path) == second.path {
                Ok(second.reopen())
            } else {
                Err("unknown".into())
            }
        };
        assert_eq!(
            clear_registered_cache(
                &roots,
                &BTreeSet::from([first_binary.clone()]),
                &BTreeSet::new(),
                open,
                |_| Ok(())
            )
            .unwrap(),
            (1, 12)
        );
        assert!(first_binary.exists());
        assert!(!second_binary.exists());
        // Uninstallation clears the last installation record; historical
        // directory registration continues to authorize only this exact root.
        assert_eq!(
            clear_registered_cache(
                &load_storage_roots(&database).unwrap(),
                &BTreeSet::new(),
                &BTreeSet::new(),
                open,
                |_| Ok(())
            )
            .unwrap(),
            (1, 11)
        );
        assert!(!first_binary.exists());
        assert_eq!(load_storage_roots(&database).unwrap().len(), 2);
    }
    #[test]
    fn registered_mount_marker_and_namespace_changes_never_authorize_deletion() {
        let fixture = Fixture::new();
        let database = fixture.path.join("program.sqlite3");
        remember_storage_root(&database, &fixture.guard, || Ok(())).unwrap();
        let binary = fixture.obsolete_binary("base", b"owned fixture");
        let roots = load_storage_roots(&database).unwrap();
        let mut changed_mount = roots.clone();
        changed_mount[0].mount.source.push_str("-another-device");
        assert_eq!(
            clear_registered_cache(
                &changed_mount,
                &BTreeSet::new(),
                &BTreeSet::new(),
                |_| Ok(fixture.reopen()),
                |_| Ok(())
            )
            .unwrap(),
            (0, 0)
        );
        assert!(binary.exists());
        let marker = fixture.path.join("meridian-components/.meridian-owner");
        fs::rename(&marker, fixture.path.join("old-marker")).unwrap();
        fs::write(&marker, OWNER).unwrap();
        assert_eq!(
            clear_registered_cache(
                &roots,
                &BTreeSet::new(),
                &BTreeSet::new(),
                |_| Ok(fixture.reopen()),
                |_| Ok(())
            )
            .unwrap(),
            (0, 0)
        );
        assert!(remember_storage_root(&database, &fixture.guard, || Ok(())).is_err());
        assert_eq!(load_storage_roots(&database).unwrap(), roots);
        assert!(binary.exists());
        fs::remove_file(&marker).unwrap();
        fs::rename(fixture.path.join("old-marker"), &marker).unwrap();
        let namespace = fixture.path.join("meridian-components");
        let moved = fixture.path.join("old-namespace");
        fs::rename(&namespace, &moved).unwrap();
        fs::create_dir(&namespace).unwrap();
        fs::write(namespace.join(".meridian-owner"), OWNER).unwrap();
        let replacement = fixture.obsolete_binary("base", b"replacement fixture");
        assert_eq!(
            clear_registered_cache(
                &roots,
                &BTreeSet::new(),
                &BTreeSet::new(),
                |_| Ok(fixture.reopen()),
                |_| Ok(())
            )
            .unwrap(),
            (0, 0)
        );
        assert!(replacement.exists());
        assert!(moved.join("base").exists());
        assert!(remember_storage_root(&database, &fixture.guard, || Ok(())).is_err());
    }
    #[test]
    fn registration_rejects_foreign_marker_and_invalid_or_unbounded_history() {
        let fixture = Fixture::new();
        let database = fixture.path.join("program.sqlite3");
        let marker = fixture.path.join("meridian-components/.meridian-owner");
        fs::write(&marker, "foreign").unwrap();
        assert!(remember_storage_root(&database, &fixture.guard, || Ok(())).is_err());
        assert!(load_storage_roots(&database).unwrap().is_empty());
        fs::write(&marker, OWNER).unwrap();
        remember_storage_root(&database, &fixture.guard, || Ok(())).unwrap();
        let roots = load_storage_roots(&database).unwrap();
        storage::save_json(
            &database,
            STORAGE_ROOTS_KEY,
            &vec![roots[0].clone(); MAX_STORAGE_ROOTS + 1],
        )
        .unwrap();
        assert!(load_storage_roots(&database).is_err());
        let mut invalid = roots;
        invalid[0].path = "/tmp/../foreign".into();
        storage::save_json(&database, STORAGE_ROOTS_KEY, &invalid).unwrap();
        assert!(load_storage_roots(&database).is_err());
    }
}
