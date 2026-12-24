use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use chrono::Utc;
use uuid::Uuid;

use crate::types::{SnapshotMeta, ToolKind, is_safe_id};

/// Minimal pre-mutation restore snapshots, stored as `<id>.bak`/`<id>.yaml`
/// plus `<id>.json` metadata, all mode 0600 on Unix.
pub struct SnapshotStore {
    dir: PathBuf,
    /// Optional second location every snapshot is mirrored to (e.g. an NFS
    /// mount). Write-only: the local store stays the rollback source.
    remote_dir: Option<PathBuf>,
}

impl SnapshotStore {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            remote_dir: None,
        }
    }

    /// Like [`SnapshotStore::new`] but also mirrors every saved snapshot to
    /// `remote_dir` on a best-effort basis: failures are logged to stderr and
    /// never propagate, so an unreachable remote can never block execution.
    pub fn with_remote(dir: PathBuf, remote_dir: Option<PathBuf>) -> Self {
        Self { dir, remote_dir }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn new_id() -> String {
        Uuid::new_v4().simple().to_string()
    }

    /// Writes `bytes` to `path`, forcing mode 0600 on Unix (umask cannot
    /// weaken `set_permissions`).
    fn write_private(&self, path: &Path, bytes: &[u8]) -> Result<()> {
        let mut options = fs::OpenOptions::new();
        options.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(path)
            .with_context(|| format!("failed to create {}", path.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("failed to write {}", path.display()))?;
        file.flush().context("failed to flush snapshot file")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                .with_context(|| format!("failed to set 0600 permissions on {}", path.display()))?;
        }
        Ok(())
    }

    fn write_meta(&self, meta: &SnapshotMeta) -> Result<()> {
        let bytes =
            serde_json::to_vec_pretty(meta).context("failed to serialize snapshot metadata")?;
        let meta_path = self.dir.join(format!("{}.json", meta.id));
        self.write_private(&meta_path, &bytes)
    }

    /// Copies the backup file and metadata JSON of a saved snapshot to the
    /// remote dir. Best effort: logs failures to stderr, never returns `Err`.
    fn mirror_to_remote(&self, meta: &SnapshotMeta) {
        let Some(remote) = &self.remote_dir else {
            return;
        };
        if let Err(err) = self.mirror_files(meta, remote) {
            eprintln!(
                "tfguard-mcp: snapshot mirror to {} skipped (best effort): {err:#}",
                remote.display()
            );
        }
    }

    fn mirror_files(&self, meta: &SnapshotMeta, remote: &Path) -> Result<()> {
        fs::create_dir_all(remote)
            .with_context(|| format!("failed to create remote snapshot dir {}", remote.display()))?;
        let sources = [
            meta.backup_file.clone(),
            self.dir.join(format!("{}.json", meta.id)),
        ];
        for src in sources {
            let name = src
                .file_name()
                .with_context(|| format!("snapshot file {} has no name", src.display()))?;
            let dst = remote.join(name);
            if src == dst {
                // Remote resolves to the local dir (rejected by config
                // validation, but never truncate a file onto itself).
                continue;
            }
            fs::copy(&src, &dst)
                .with_context(|| format!("failed to mirror {} to {}", src.display(), dst.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&dst, fs::Permissions::from_mode(0o600)).with_context(
                    || {
                        format!(
                            "failed to set 0600 permissions on {}",
                            dst.display()
                        )
                    },
                )?;
            }
        }
        Ok(())
    }

    /// Copies `target_file` bytes to `<id>.bak` and stores metadata.
    pub fn save_file_backup(
        &self,
        tool: ToolKind,
        target_file: &Path,
        description: &str,
    ) -> Result<SnapshotMeta> {
        fs::create_dir_all(&self.dir).with_context(|| {
            format!("failed to create snapshot directory {}", self.dir.display())
        })?;
        let id = Self::new_id();
        let backup_file = self.dir.join(format!("{id}.bak"));
        fs::copy(target_file, &backup_file).with_context(|| {
            format!(
                "failed to backup {} to {}",
                target_file.display(),
                backup_file.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&backup_file, fs::Permissions::from_mode(0o600)).with_context(
                || {
                    format!(
                        "failed to set 0600 permissions on {}",
                        backup_file.display()
                    )
                },
            )?;
        }
        let meta = SnapshotMeta {
            id,
            tool,
            created_at: Utc::now(),
            target_description: description.to_string(),
            kind: "file_backup".to_string(),
            restore_target: target_file.to_path_buf(),
            backup_file,
        };
        self.write_meta(&meta)?;
        self.mirror_to_remote(&meta);
        Ok(meta)
    }

    /// Saves captured `kubectl get ... -o yaml` content to `<id>.yaml` plus
    /// metadata JSON.
    pub fn save_k8s_yaml(
        &self,
        description: &str,
        restore_target: &Path,
        yaml_content: &str,
    ) -> Result<SnapshotMeta> {
        fs::create_dir_all(&self.dir).with_context(|| {
            format!("failed to create snapshot directory {}", self.dir.display())
        })?;
        let id = Self::new_id();
        let backup_file = self.dir.join(format!("{id}.yaml"));
        self.write_private(&backup_file, yaml_content.as_bytes())?;
        let meta = SnapshotMeta {
            id,
            tool: ToolKind::Kubectl,
            created_at: Utc::now(),
            target_description: description.to_string(),
            kind: "k8s_yaml".to_string(),
            restore_target: restore_target.to_path_buf(),
            backup_file,
        };
        self.write_meta(&meta)?;
        self.mirror_to_remote(&meta);
        Ok(meta)
    }

    /// All snapshot metadata in `dir`, newest first. Missing dir is empty.
    pub fn list(&self) -> Result<Vec<SnapshotMeta>> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(anyhow::Error::new(err).context(format!(
                    "failed to read snapshot dir {}",
                    self.dir.display()
                )));
            }
        };
        let mut metas: Vec<SnapshotMeta> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let is_json = path
                .extension()
                .is_some_and(|ext| ext.to_str() == Some("json"));
            if !is_json || !path.is_file() {
                continue;
            }
            if let Ok(text) = fs::read_to_string(&path)
                && let Ok(meta) = serde_json::from_str::<SnapshotMeta>(&text)
            {
                metas.push(meta);
            }
        }
        metas.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.id.cmp(&a.id))
        });
        Ok(metas)
    }

    /// Loads metadata for `id`. Validates `is_safe_id` first, rejecting
    /// traversal and malformed ids before any path is constructed.
    pub fn get(&self, id: &str) -> Result<SnapshotMeta> {
        if !is_safe_id(id) {
            bail!("invalid snapshot id '{id}': expected 8-64 chars of [a-zA-Z0-9_-]");
        }
        let path = self.dir.join(format!("{id}.json"));
        let text = fs::read_to_string(&path)
            .with_context(|| format!("snapshot '{id}' not found at {}", path.display()))?;
        let meta: SnapshotMeta = serde_json::from_str(&text)
            .with_context(|| format!("snapshot metadata '{id}' is corrupt"))?;
        if meta.id != id {
            bail!("snapshot metadata '{id}' does not match its stored id");
        }
        Ok(meta)
    }

    /// Atomically copies a file backup back to its `restore_target`.
    /// k8s_yaml snapshots are rejected with guidance to re-apply through the
    /// gateway instead.
    pub fn restore_file(&self, id: &str) -> Result<SnapshotMeta> {
        let meta = self.get(id)?;
        if meta.kind == "k8s_yaml" {
            bail!(
                "k8s_yaml snapshots cannot be auto-restored: invoke `kubectl apply -f {}` through the gateway instead",
                meta.backup_file.display()
            );
        }

        // Security: the backup must canonicalize inside the snapshot dir.
        let dir = fs::canonicalize(&self.dir)
            .with_context(|| format!("failed to canonicalize {}", self.dir.display()))?;
        let backup = fs::canonicalize(&meta.backup_file).with_context(|| {
            format!("backup file {} does not exist", meta.backup_file.display())
        })?;
        if !backup.starts_with(&dir) {
            bail!(
                "snapshot backup file {} escapes snapshot directory {}",
                backup.display(),
                dir.display()
            );
        }

        let target = &meta.restore_target;
        let parent = target.parent().filter(|p| !p.as_os_str().is_empty());
        if let Some(parent) = parent {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create restore directory {}", parent.display())
            })?;
        }
        let parent = parent.unwrap_or_else(|| Path::new("."));
        let name = target
            .file_name()
            .unwrap_or_else(|| std::ffi::OsStr::new("snapshot"));
        let tmp_path = parent.join(format!(
            ".{}.restore-{}.tmp",
            name.to_string_lossy(),
            Self::new_id()
        ));

        fs::copy(&backup, &tmp_path)
            .with_context(|| format!("failed to stage restore copy at {}", tmp_path.display()))?;
        // Preserve the original target's permission bits when it exists.
        #[cfg(unix)]
        {
            if let Ok(orig) = fs::metadata(target) {
                let _ = fs::set_permissions(&tmp_path, orig.permissions());
            }
        }
        fs::rename(&tmp_path, target)
            .with_context(|| format!("failed to move staged restore onto {}", target.display()))?;
        Ok(meta)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_and_restore_file_backup_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let store = SnapshotStore::new(tmp.path().join("snapshots"));
        let target = tmp.path().join("main.tf");
        fs::write(&target, "original = true\n").unwrap();

        let meta = store
            .save_file_backup(ToolKind::Terraform, &target, "before change")
            .unwrap();
        assert_eq!(meta.kind, "file_backup");
        assert_eq!(meta.tool, ToolKind::Terraform);
        assert_eq!(meta.target_description, "before change");
        assert_eq!(meta.restore_target, target);
        assert!(meta.backup_file.starts_with(store.dir()));

        // Mutate the target, then restore.
        fs::write(&target, "mutated = true\n").unwrap();
        let restored = store.restore_file(&meta.id).unwrap();
        assert_eq!(restored.id, meta.id);
        assert_eq!(fs::read_to_string(&target).unwrap(), "original = true\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let bak_mode = fs::metadata(&meta.backup_file)
                .unwrap()
                .permissions()
                .mode();
            let json_mode = fs::metadata(store.dir().join(format!("{}.json", meta.id)))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(bak_mode & 0o777, 0o600);
            assert_eq!(json_mode & 0o777, 0o600);
        }
    }

    #[test]
    fn mirror_copies_backup_and_meta_to_remote_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("snapshots");
        let remote = tmp.path().join("remote");
        let store = SnapshotStore::with_remote(dir.clone(), Some(remote.clone()));
        let target = tmp.path().join("manifest.yaml");
        fs::write(&target, "kind: ConfigMap\n").unwrap();

        let meta = store
            .save_file_backup(ToolKind::Kubectl, &target, "mirror test")
            .unwrap();

        let backup_name = meta.backup_file.file_name().unwrap();
        assert!(dir.join(backup_name).is_file(), "local backup stays");
        assert!(remote.join(backup_name).is_file(), "remote backup mirrored");
        assert!(
            remote.join(format!("{}.json", meta.id)).is_file(),
            "remote metadata mirrored"
        );
        // k8s yaml snapshots mirror too.
        let yaml_target = tmp.path().join("other.yaml");
        let yaml_meta = store
            .save_k8s_yaml("yaml mirror", &yaml_target, "kind: Pod\n")
            .unwrap();
        let yaml_name = yaml_meta.backup_file.file_name().unwrap();
        assert!(remote.join(yaml_name).is_file());
        assert!(remote.join(format!("{}.json", yaml_meta.id)).is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(remote.join(backup_name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "mirror keeps 0600");
        }
    }

    #[test]
    fn mirror_failure_never_blocks_save() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("snapshots");
        // Remote sits *under a regular file*: create_dir_all must fail, but
        // the local save still succeeds (best effort).
        let blocker = tmp.path().join("blocker");
        fs::write(&blocker, "not a directory").unwrap();
        let store = SnapshotStore::with_remote(dir.clone(), Some(blocker.join("remote")));
        let target = tmp.path().join("manifest.yaml");
        fs::write(&target, "kind: ConfigMap\n").unwrap();

        let meta = store
            .save_file_backup(ToolKind::Kubectl, &target, "mirror fails")
            .unwrap();
        assert!(dir.join(format!("{}.json", meta.id)).is_file());
        assert!(meta.backup_file.is_file());
    }

    #[test]
    fn list_returns_newest_first() {
        let tmp = tempfile::tempdir().unwrap();
        let store = SnapshotStore::new(tmp.path().join("snapshots"));

        // Missing dir -> empty vec.
        let missing = SnapshotStore::new(tmp.path().join("does-not-exist"));
        assert!(missing.list().unwrap().is_empty());

        let first_target = tmp.path().join("a.tf");
        fs::write(&first_target, "a\n").unwrap();
        let first = store
            .save_file_backup(ToolKind::Terraform, &first_target, "first")
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let second_target = tmp.path().join("b.tf");
        fs::write(&second_target, "b\n").unwrap();
        let second = store
            .save_file_backup(ToolKind::Terraform, &second_target, "second")
            .unwrap();

        let listed = store.list().unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].id, second.id);
        assert_eq!(listed[1].id, first.id);
    }

    #[test]
    fn get_rejects_path_traversal_id() {
        let tmp = tempfile::tempdir().unwrap();
        let store = SnapshotStore::new(tmp.path().join("snapshots"));

        assert!(store.get("../../etc/passwd").is_err());
        assert!(store.get("../abc12345").is_err());
        assert!(store.get("abc/def").is_err());
        assert!(store.get("short").is_err()); // < 8 chars
        assert!(store.get("").is_err());
        // Valid id but nonexistent snapshot -> error, no panic.
        assert!(store.get("abcd1234").is_err());
    }

    #[test]
    fn restore_k8s_yaml_returns_guided_error() {
        let tmp = tempfile::tempdir().unwrap();
        let store = SnapshotStore::new(tmp.path().join("snapshots"));
        let restore_target = tmp.path().join("manifest.yaml");
        let yaml = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo\n";

        let meta = store
            .save_k8s_yaml("demo configmap", &restore_target, yaml)
            .unwrap();
        assert_eq!(meta.kind, "k8s_yaml");
        assert_eq!(fs::read_to_string(&meta.backup_file).unwrap(), yaml);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&meta.backup_file)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let err = store.restore_file(&meta.id).unwrap_err();
        let message = err.to_string();
        assert!(message.contains("kubectl apply -f"), "got: {message}");
        assert!(message.contains(&meta.backup_file.display().to_string()));
    }
}
