//! Remove only a stopped component's pinned binary; shared data stays intact.
use super::*;
use std::io::{Read, Seek};

fn open_entry(parent: &File, name: &str, directory: bool) -> Result<Option<File>, String> {
    let name = CString::new(name).map_err(|_| "组件路径无效")?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY
                | libc::O_NOFOLLOW
                | libc::O_NONBLOCK
                | libc::O_CLOEXEC
                | if directory { libc::O_DIRECTORY } else { 0 },
        )
    };
    if fd < 0 {
        return if std::io::Error::last_os_error().kind() == std::io::ErrorKind::NotFound {
            Ok(None)
        } else {
            Err("组件文件或目录不可访问，未删除任何文件".into())
        };
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata().map_err(|_| "无法核对组件文件")?;
    if if directory {
        !meta.is_dir()
    } else {
        !meta.is_file()
    } {
        return Err("组件文件或目录类型无效，未删除任何文件".into());
    }
    Ok(Some(file))
}

fn file_identity(file: &File) -> Result<(u64, u64), String> {
    let meta = file.metadata().map_err(|_| "无法核对组件文件或目录")?;
    Ok((meta.dev(), meta.ino()))
}

fn same_storage(path: &Path, file: &File, mount: &MountIdentity, all: &[Mount]) -> bool {
    fs::canonicalize(path).ok().as_deref() == Some(path)
        && fs::metadata(path).ok().map(|meta| (meta.dev(), meta.ino())) == file_identity(file).ok()
        && mount_for(path, all).ok().map(|current| &current.identity) == Some(mount)
}

fn same_entry(parent: &File, name: &CString, original: &File, directory: bool) -> bool {
    let mut current = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            current.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return false;
    }
    let current = unsafe { current.assume_init() };
    Some((current.st_dev, current.st_ino)) == file_identity(original).ok()
        && current.st_mode & libc::S_IFMT
            == if directory {
                libc::S_IFDIR
            } else {
                libc::S_IFREG
            }
}

fn check_owner(marker: &File) -> Result<(), String> {
    if marker.metadata().map_err(|_| "组件目录标记不可读")?.len() != OWNER.len() as u64 {
        return Err("组件目录归属标记不符，未删除任何文件".into());
    }
    let mut marker = marker.try_clone().map_err(|_| "组件目录标记不可读")?;
    marker.rewind().map_err(|_| "组件目录标记不可读")?;
    let mut owner = String::new();
    marker
        .read_to_string(&mut owner)
        .map_err(|_| "组件目录标记不可读")?;
    if owner != OWNER {
        return Err("组件目录归属标记不符，未删除任何文件".into());
    }
    Ok(())
}

fn ensure_binary_stopped(binary: &File) -> Result<(), String> {
    let original = file_identity(binary)?;
    for entry in fs::read_dir("/proc").map_err(|_| "无法确认正在运行的程序，未删除组件文件")?
    {
        let entry = entry.map_err(|_| "无法确认正在运行的程序，未删除组件文件")?;
        if entry
            .file_name()
            .to_str()
            .is_none_or(|name| name.parse::<u32>().is_err())
        {
            continue;
        }
        let metadata = fs::metadata(entry.path().join("exe"));
        #[cfg(test)]
        if metadata
            .as_ref()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied)
        {
            // Restricted test sandboxes may hide unrelated processes. Keep
            // the explicit production policy covered by the unit test below.
            continue;
        }
        match executable_matches(metadata, original)? {
            true => {
                return Err("组件文件仍被运行中的程序使用，请先停止后再卸载".into());
            }
            false => (),
        }
    }
    Ok(())
}

fn executable_matches(
    metadata: std::io::Result<fs::Metadata>,
    original: (u64, u64),
) -> Result<bool, String> {
    match metadata {
        Ok(meta) => Ok((meta.dev(), meta.ino()) == original),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err("无法确认正在运行的程序，未删除组件文件".into()),
    }
}

struct ComponentRemoval {
    path: PathBuf,
    mount: MountIdentity,
    storage: File,
    root: File,
    marker: File,
    group: File,
    directory: File,
    binary: File,
    group_name: CString,
    version_name: CString,
    name: CString,
}
impl ComponentRemoval {
    fn recheck(&self, all: &[Mount]) -> Result<(), String> {
        let root_path = self.path.join("meridian-components");
        let group_path = root_path.join(self.group_name.to_str().map_err(|_| "组件目录名称无效")?);
        let version_path =
            group_path.join(self.version_name.to_str().map_err(|_| "组件目录名称无效")?);
        for (path, file) in [
            (self.path.clone(), &self.storage),
            (root_path.clone(), &self.root),
            (root_path.join(".meridian-owner"), &self.marker),
            (group_path, &self.group),
            (version_path.clone(), &self.directory),
            (
                version_path.join(self.name.to_str().map_err(|_| "组件文件名无效")?),
                &self.binary,
            ),
        ] {
            if !same_storage(&path, file, &self.mount, all) {
                return Err("组件存储或目录已变化，未删除任何文件".into());
            }
        }
        if !same_entry(
            &self.storage,
            &CString::new("meridian-components").unwrap(),
            &self.root,
            true,
        ) || !same_entry(
            &self.root,
            &CString::new(".meridian-owner").unwrap(),
            &self.marker,
            false,
        ) || !same_entry(&self.root, &self.group_name, &self.group, true)
            || !same_entry(&self.group, &self.version_name, &self.directory, true)
            || !same_entry(&self.directory, &self.name, &self.binary, false)
        {
            return Err("组件文件或目录已变化，未删除任何文件".into());
        }
        check_owner(&self.marker)
    }

    fn remove(self) -> Result<(), String> {
        self.remove_with_mounts(mounts)
    }

    fn remove_with_mounts(
        self,
        read_mounts: impl FnOnce() -> Result<Vec<Mount>, String>,
    ) -> Result<(), String> {
        // A component can have been started through an external hard link after
        // preparation. Compare executable inodes again before the final checks.
        ensure_binary_stopped(&self.binary)?;
        self.recheck(&read_mounts()?)?;
        if unsafe { libc::unlinkat(self.directory.as_raw_fd(), self.name.as_ptr(), 0) } != 0 {
            return Err("无法删除组件文件；安装记录已保留".into());
        }
        // The stopped installation record is already durable. If directory
        // syncing fails, a reboot can at most retain an unused cache; never
        // restore an active installation record after its binary was unlinked.
        let _ = self.directory.sync_all();
        Ok(())
    }
}

fn prepare_component_removal(
    guard: &DirectoryGuard,
    item: &Artifact,
) -> Result<Option<ComponentRemoval>, String> {
    prepare_component_removal_with_mounts(guard, item, mounts)
}

fn prepare_component_removal_with_mounts(
    guard: &DirectoryGuard,
    item: &Artifact,
    read_mounts: impl Fn() -> Result<Vec<Mount>, String>,
) -> Result<Option<ComponentRemoval>, String> {
    let all = read_mounts()?;
    if !same_storage(&guard.path, &guard.file, &guard.mount, &all) {
        return Err("组件存储已变化，未删除任何文件".into());
    }
    let root_path = guard.path.join("meridian-components");
    let Some(root) = open_entry(&guard.file, "meridian-components", true)? else {
        return Ok(None);
    };
    let check = |path: &Path, file: &File| {
        if same_storage(path, file, &guard.mount, &all) {
            Ok(())
        } else {
            Err("组件存储或目录已变化，未删除任何文件".to_string())
        }
    };
    check(&root_path, &root)?;
    let marker = open_entry(&root, ".meridian-owner", false)?
        .ok_or("组件目录缺少归属标记，未删除任何文件")?;
    check(&root_path.join(".meridian-owner"), &marker)?;
    check_owner(&marker)?;
    let group_path = root_path.join(&item.id);
    let Some(group) = open_entry(&root, &item.id, true)? else {
        return Ok(None);
    };
    check(&group_path, &group)?;
    let version_name = format!("{}-{}", COMPONENT_VERSION, &item.sha256[..16]);
    let version_path = group_path.join(&version_name);
    let Some(version) = open_entry(&group, &version_name, true)? else {
        return Ok(None);
    };
    check(&version_path, &version)?;
    let Some(binary) = open_entry(&version, &item.file, false)? else {
        return Ok(None);
    };
    check(&version_path.join(&item.file), &binary)?;
    ensure_binary_stopped(&binary)?;
    let removal = ComponentRemoval {
        path: guard.path.clone(),
        mount: guard.mount.clone(),
        storage: guard.file.try_clone().map_err(|_| "组件存储不可访问")?,
        root,
        marker,
        group,
        directory: version,
        binary,
        group_name: CString::new(item.id.as_str()).map_err(|_| "组件目录名称无效")?,
        version_name: CString::new(version_name).map_err(|_| "组件目录名称无效")?,
        name: CString::new(item.file.as_str()).map_err(|_| "组件文件名无效")?,
    };
    removal.recheck(&read_mounts()?)?;
    Ok(Some(removal))
}

fn uninstall_settings(previous: &ComponentSettings, id: &str) -> Result<ComponentSettings, String> {
    valid_id(id)?;
    if previous.get(id).enabled {
        return Err("请先停止此组件，再卸载".into());
    }
    if id == "base"
        && ["quic", "tun"].iter().any(|id| {
            let item = previous.get(id);
            item.enabled || item.auto_start
        })
    {
        return Err("请先停止 QUIC 与 TUN 组并关闭其开机自启，再卸载基础代理组".into());
    }
    if previous.get(id).installed.is_none() {
        return Err("此组件尚未安装".into());
    }
    let mut next = previous.clone();
    *next.get_mut(id) = ComponentConfig::default();
    // Keep component mode after base removal. A missing base must never select
    // the legacy executable or start another proxy without an explicit action.
    Ok(next)
}

impl MihomoManager {
    /// The component request handler holds the shared transition mutex.
    pub(super) async fn uninstall_component(&self, id: &str) -> Result<(), String> {
        let old = self.components.settings.read().unwrap().clone();
        let next = uninstall_settings(&old, id)?;
        let installed = old.get(id).installed.as_ref().ok_or("此组件尚未安装")?;
        let settings = self.settings();
        if id == "base" {
            if (old.managed || settings.binary_path == installed.binary_path)
                && (settings.enabled || settings.redirect_enabled || self.is_running().await)
            {
                return Err("请先停止基础代理组和 LAN 透明接管，再卸载".into());
            }
            for dependent in ["quic", "tun"] {
                let mut children = self.components.children.lock().await;
                if children
                    .get_mut(dependent)
                    .is_some_and(|child| !matches!(child.try_wait(), Ok(Some(_))))
                {
                    return Err("请先停止 QUIC 与 TUN 组，再卸载基础代理组".into());
                }
            }
        } else {
            let mut children = self.components.children.lock().await;
            if children
                .get_mut(id)
                .is_some_and(|child| !matches!(child.try_wait(), Ok(Some(_))))
            {
                return Err("请先停止此组件，再卸载".into());
            }
            drop(children);
            // A stopped TUN can retain crash-recovery ownership; checked cleanup
            // removes only this program's recorded network objects.
            self.stop_helper(id).await?;
        }
        let item = artifact(id)?;
        let installed = installed.clone();
        let (guard, removal) = component_storage_io(move || {
            installed_record_path(&installed)?;
            let guard = DirectoryGuard::open(&installed.directory, false)?;
            if guard.mount != installed.mount {
                return Err("原组件存储未挂载，未删除其他存储上的文件".into());
            }
            let removal = prepare_component_removal(&guard, &item)?;
            guard.recheck()?;
            Ok((guard, removal))
        })
        .await?;
        // Register the exact storage root before clearing the installation
        // record. This preserves discoverability of stale downloads from
        // installations created before storage history was introduced.
        if removal.is_some() {
            self.remember_component_storage_unlocked(&guard).await?;
        }
        // Persist stopped/no-autostart intent before unlinking. A power loss
        // after this point can leave only an unused cache, never a live record
        // that starts a binary we have already removed.
        self.save_components(&next).await?;
        if let Some(removal) = removal {
            if let Err(error) = component_storage_io(move || {
                guard.recheck()?;
                removal.remove()
            })
            .await
            {
                let restored = self.save_components(&old).await;
                return Err(operation_recovery_error(error, restored));
            }
        }
        self.components.errors.write().unwrap().remove(id);
        self.components.downloads.write().unwrap().remove(id);
        self.invalidate_runtime_cache();
        Ok(())
    }

    /// Apply defaults while the program maintenance handler holds transition.
    pub(in crate::mihomo) async fn restore_program_defaults_unlocked(
        &self,
        next: MihomoSettings,
    ) -> Result<(), String> {
        let old = self.components.settings.read().unwrap().clone();
        let old_settings = self.settings();
        let old_cache = self.quanx_cache();
        let mut staged = old.clone();
        for id in IDS {
            let cfg = staged.get_mut(id);
            cfg.enabled = false;
            cfg.auto_start = false;
        }
        staged.tun_settings = TunSettings::default();
        storage::save_json_async(
            &self.database_path,
            "component_transition",
            &Some(ComponentJournal {
                old: old.clone(),
                settings: old_settings.clone(),
                quanx_cache: Some(old_cache.clone()),
            }),
        )
        .await?;
        *self.components.settings.write().unwrap() = staged.clone();
        let result = async {
            self.apply_settings_inner(next, true).await?;
            storage::save_json_batch_async(
                &self.database_path,
                &[
                    (
                        "component_settings",
                        serde_json::to_value(&staged).map_err(|_| "组件默认设置无效")?,
                    ),
                    (
                        "mihomo_settings",
                        serde_json::to_value(self.settings()).map_err(|_| "程序默认设置无效")?,
                    ),
                    (
                        "quanx_cache",
                        serde_json::to_value(QuanxCache::default())
                            .map_err(|_| "缓存默认设置无效")?,
                    ),
                    ("component_transition", json!(null)),
                ],
            )
            .await?;
            Ok::<(), String>(())
        }
        .await;
        if let Err(error) = result {
            // Rendering the previous settings requires their imported rules
            // before rollback begins; finish_settings_update clears this cache.
            self.set_quanx_cache(old_cache);
            let restore = self.rollback_component_settings(&old, &old_settings).await;
            return Err(operation_recovery_error(error, restore));
        }
        self.components.errors.write().unwrap().clear();
        self.components.downloads.write().unwrap().clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, FileTypeExt, PermissionsExt};

    struct Fixture {
        root: PathBuf,
        guard: DirectoryGuard,
        item: Artifact,
        version: PathBuf,
    }
    impl Fixture {
        fn new() -> Self {
            let root =
                std::env::temp_dir().join(format!("meridian-uninstall-{}", random_hex().unwrap()));
            let item = artifact("base").unwrap();
            let version = root.join("meridian-components/base").join(format!(
                "{}-{}",
                COMPONENT_VERSION,
                &item.sha256[..16]
            ));
            fs::create_dir_all(&version).unwrap();
            fs::write(root.join("meridian-components/.meridian-owner"), OWNER).unwrap();
            fs::write(version.join(&item.file), b"component fixture").unwrap();
            let guard = DirectoryGuard {
                path: root.clone(),
                file: File::open(&root).unwrap(),
                mount: mount_for(&root, &mounts().unwrap())
                    .unwrap()
                    .identity
                    .clone(),
                free: 0,
                total: 0,
            };
            Self {
                root,
                guard,
                item,
                version,
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn uninstall_deletes_only_pinned_binary_and_keeps_data_and_unrelated_files() {
        let f = Fixture::new();
        fs::write(f.root.join("unrelated"), b"keep").unwrap();
        fs::write(f.version.join("other-file"), b"keep").unwrap();
        let data = f.root.join("meridian-components/base/data");
        fs::create_dir(&data).unwrap();
        fs::write(data.join("cache.db"), b"keep").unwrap();
        prepare_component_removal(&f.guard, &f.item)
            .unwrap()
            .unwrap()
            .remove()
            .unwrap();
        assert!(!f.version.join(&f.item.file).exists());
        for file in [
            f.root.join("unrelated"),
            f.version.join("other-file"),
            data.join("cache.db"),
        ] {
            assert_eq!(fs::read(file).unwrap(), b"keep");
        }
        assert!(prepare_component_removal(&f.guard, &f.item)
            .unwrap()
            .is_none());
    }

    #[test]
    fn uninstall_rejects_wrong_owner_and_symlinked_binary_or_directory() {
        let f = Fixture::new();
        let marker = f.root.join("meridian-components/.meridian-owner");
        fs::write(&marker, b"foreign owner").unwrap();
        assert!(prepare_component_removal(&f.guard, &f.item).is_err());
        fs::write(&marker, OWNER).unwrap();
        let outside = f.root.join("outside");
        fs::write(&outside, b"keep").unwrap();
        let binary = f.version.join(&f.item.file);
        fs::remove_file(&binary).unwrap();
        symlink(&outside, &binary).unwrap();
        assert!(prepare_component_removal(&f.guard, &f.item).is_err());
        assert_eq!(fs::read(&outside).unwrap(), b"keep");
        fs::remove_file(&binary).unwrap();
        fs::remove_dir(&f.version).unwrap();
        symlink(&f.root, &f.version).unwrap();
        assert!(prepare_component_removal(&f.guard, &f.item).is_err());
    }

    #[test]
    fn uninstall_detects_binary_replacement_before_removal() {
        let f = Fixture::new();
        let removal = prepare_component_removal(&f.guard, &f.item)
            .unwrap()
            .unwrap();
        let binary = f.version.join(&f.item.file);
        fs::rename(&binary, f.version.join("original")).unwrap();
        fs::write(&binary, b"replacement").unwrap();
        assert!(removal.remove().is_err());
        assert_eq!(fs::read(binary).unwrap(), b"replacement");
    }

    #[test]
    fn uninstall_rejects_fifo_without_waiting_for_a_writer() {
        let f = Fixture::new();
        let binary = f.version.join(&f.item.file);
        fs::remove_file(&binary).unwrap();
        let name = CString::new(binary.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(prepare_component_removal(&f.guard, &f.item).is_err());
        assert!(fs::symlink_metadata(&binary).unwrap().file_type().is_fifo());
    }

    #[test]
    fn uninstall_rejects_each_nested_mount_before_prepare_or_removal() {
        let f = Fixture::new();
        let root = f.root.join("meridian-components");
        for path in [
            root.clone(),
            root.join(".meridian-owner"),
            root.join("base"),
            f.version.clone(),
            f.version.join(&f.item.file),
        ] {
            let nested_mounts = || {
                let mut all = mounts()?;
                let mut nested = mount_for(&f.root, &all)?.clone();
                // A bind mount can retain the device/source and inode. Its
                // distinct mount point must still prevent authorization.
                nested.identity.point = path.clone();
                all.push(nested);
                Ok(all)
            };
            assert!(
                prepare_component_removal_with_mounts(&f.guard, &f.item, nested_mounts).is_err(),
                "{}",
                path.display()
            );
            let removal = prepare_component_removal(&f.guard, &f.item)
                .unwrap()
                .unwrap();
            assert!(
                removal.remove_with_mounts(nested_mounts).is_err(),
                "{}",
                path.display()
            );
            assert_eq!(
                fs::read(f.version.join(&f.item.file)).unwrap(),
                b"component fixture"
            );
        }
    }

    #[test]
    fn uninstall_rechecks_every_directory_ancestor_before_unlink() {
        for level in 0..4 {
            let f = Fixture::new();
            let binary = f.version.join(&f.item.file);
            let removal = prepare_component_removal(&f.guard, &f.item)
                .unwrap()
                .unwrap();
            let target = match level {
                0 => f.root.clone(),
                1 => f.root.join("meridian-components"),
                2 => f.root.join("meridian-components/base"),
                _ => f.version.clone(),
            };
            let moved = f.root.with_extension("moved");
            let original = moved.join(binary.strip_prefix(&target).unwrap());
            fs::rename(&target, &moved).unwrap();
            fs::create_dir(&target).unwrap();
            fs::write(target.join("replacement"), b"keep").unwrap();
            assert!(removal.remove().is_err(), "ancestor {level}");
            assert_eq!(fs::read(original).unwrap(), b"component fixture");
            assert_eq!(fs::read(target.join("replacement")).unwrap(), b"keep");
            fs::remove_dir_all(moved).unwrap();
        }
    }

    #[test]
    fn uninstall_rechecks_owner_marker_identity_and_contents() {
        let f = Fixture::new();
        let marker = f.root.join("meridian-components/.meridian-owner");
        let removal = prepare_component_removal(&f.guard, &f.item)
            .unwrap()
            .unwrap();
        fs::rename(&marker, f.root.join("original-marker")).unwrap();
        fs::write(&marker, OWNER).unwrap();
        assert!(removal.remove().is_err());
        assert!(f.version.join(&f.item.file).exists());
        let removal = prepare_component_removal(&f.guard, &f.item)
            .unwrap()
            .unwrap();
        fs::write(&marker, vec![b'x'; OWNER.len()]).unwrap();
        assert!(removal.remove().is_err());
        assert!(f.version.join(&f.item.file).exists());
    }

    struct ExternalProcess(std::process::Child);
    impl Drop for ExternalProcess {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn uninstall_preserves_binary_running_through_an_external_hard_link() {
        let f = Fixture::new();
        let binary = f.version.join(&f.item.file);
        fs::copy("/bin/sleep", &binary).unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
        let external = f.root.join("external-running-binary");
        fs::hard_link(&binary, &external).unwrap();
        let removal = prepare_component_removal(&f.guard, &f.item)
            .unwrap()
            .unwrap();
        let mut child = ExternalProcess(
            std::process::Command::new(&external)
                .arg("30")
                .spawn()
                .unwrap(),
        );
        assert!(child.0.try_wait().unwrap().is_none());
        assert!(prepare_component_removal(&f.guard, &f.item)
            .err()
            .unwrap()
            .contains("运行"));
        assert!(removal.remove().unwrap_err().contains("运行"));
        assert!(binary.exists());
        assert!(external.exists());
    }

    #[tokio::test]
    async fn uninstall_missing_base_cannot_restart_a_retained_program_path() {
        let f = Fixture::new();
        let manager = MihomoManager::new(f.root.join("home"), "br0".into());
        let mut settings = manager.settings();
        settings.binary_path = f.root.join("never-run").to_string_lossy().into_owned();
        *manager.settings.write().unwrap() = settings.clone();
        manager.components.settings.write().unwrap().managed = true;
        assert!(manager.component_preflight_settings(&settings).is_ok());
        assert!(manager.start_process().await.is_err());
        settings.enabled = true;
        assert!(manager.component_preflight_settings(&settings).is_err());
        settings.enabled = false;
        settings.redirect_enabled = true;
        assert!(manager.component_preflight_settings(&settings).is_err());
        settings.redirect_enabled = false;
        settings.binary_path = f.root.join("other").to_string_lossy().into_owned();
        assert!(manager.component_preflight_settings(&settings).is_err());
    }

    #[test]
    fn uninstall_intent_preserves_mode_data_and_disabled_dependents() {
        let f = Fixture::new();
        let mut old = ComponentSettings::default();
        old.managed = true;
        old.bridge_secret = "fixture-preserved-secret".into();
        let all = mounts().unwrap();
        let mount = mount_for(&f.root, &all).unwrap().identity.clone();
        old.base.installed = Some(Installed {
            directory: f.root.to_string_lossy().into_owned(),
            binary_path: component_binary_path(&f.root, &f.item)
                .to_string_lossy()
                .into_owned(),
            size_bytes: f.item.size_bytes,
            sha256: f.item.sha256.clone(),
            version: COMPONENT_VERSION.into(),
            core_version: f.item.core_version.clone(),
            mount,
        });
        old.base.auto_start = true;
        let next = uninstall_settings(&old, "base").unwrap();
        assert!(next.managed);
        assert!(next.base.installed.is_none());
        assert!(!next.base.auto_start);
        assert_eq!(next.bridge_secret, old.bridge_secret);
        old.quic.auto_start = true;
        assert!(uninstall_settings(&old, "base").is_err());
        old.quic.auto_start = false;
        old.tun.enabled = true;
        assert!(uninstall_settings(&old, "base").is_err());
        old.tun.enabled = false;
        old.base.enabled = true;
        assert!(uninstall_settings(&old, "base").is_err());
    }
}
