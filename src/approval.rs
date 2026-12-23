use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use chrono::{Duration as ChronoDuration, Utc};
use uuid::Uuid;

use crate::types::{
    ApprovalRecord, ApprovalStatus, RiskLevel, ToolKind, compute_command_digest, is_safe_id,
};

/// Human-in-the-loop approval gate. Pending/approved/denied/expired records
/// are stored as `dir/<id>.json` (mode 0600), consumed records are renamed to
/// `dir/<id>.consumed.json` so one approval can never be replayed.
pub struct ApprovalStore {
    dir: PathBuf,
    ttl_secs: u64,
}

impl ApprovalStore {
    pub fn new(dir: PathBuf, ttl_secs: u64) -> Self {
        Self { dir, ttl_secs }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Serialize + atomic write (temp file + rename) with mode 0600 on Unix.
    fn save_atomic(&self, record: &ApprovalRecord) -> Result<()> {
        fs::create_dir_all(&self.dir)
            .with_context(|| format!("failed to create approvals dir {}", self.dir.display()))?;
        let bytes =
            serde_json::to_vec_pretty(record).context("failed to serialize approval record")?;
        let tmp_path = self
            .dir
            .join(format!(".{}.tmp-{}", record.id, Uuid::new_v4().simple()));
        {
            let mut options = fs::OpenOptions::new();
            options.create(true).write(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options
                .open(&tmp_path)
                .with_context(|| format!("failed to create {}", tmp_path.display()))?;
            file.write_all(&bytes)
                .with_context(|| format!("failed to write {}", tmp_path.display()))?;
            file.flush().context("failed to flush approval temp file")?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)).with_context(
                    || format!("failed to set 0600 permissions on {}", tmp_path.display()),
                )?;
            }
        }
        let final_path = self.dir.join(format!("{}.json", record.id));
        fs::rename(&tmp_path, &final_path).with_context(|| {
            format!(
                "failed to move approval record into place at {}",
                final_path.display()
            )
        })?;
        Ok(())
    }

    /// Creates a Pending approval record; `expires_at = created_at + ttl_secs`.
    pub fn create_pending(
        &self,
        tool: ToolKind,
        args: Vec<String>,
        cwd: PathBuf,
        risk: RiskLevel,
        reasons: Vec<String>,
    ) -> Result<ApprovalRecord> {
        let id = Uuid::new_v4().simple().to_string();
        let created_at = Utc::now();
        let ttl = ChronoDuration::seconds(i64::try_from(self.ttl_secs).unwrap_or(i64::MAX));
        let command_digest = compute_command_digest(tool, &args, &cwd);
        let record = ApprovalRecord {
            id,
            tool,
            args,
            cwd,
            risk,
            reasons,
            status: ApprovalStatus::Pending,
            created_at,
            expires_at: created_at + ttl,
            decided_at: None,
            decision_reason: None,
            command_digest,
        };
        self.save_atomic(&record)?;
        Ok(record)
    }

    /// Loads a record by id. Validates `is_safe_id` first. A Pending record
    /// past `expires_at` is auto-marked Expired and persisted.
    pub fn load(&self, id: &str) -> Result<ApprovalRecord> {
        if !is_safe_id(id) {
            bail!("invalid approval id '{id}': expected 8-64 chars of [a-zA-Z0-9_-]");
        }
        let path = self.dir.join(format!("{id}.json"));
        let text = fs::read_to_string(&path)
            .with_context(|| format!("approval record '{id}' not found at {}", path.display()))?;
        let mut record: ApprovalRecord = serde_json::from_str(&text)
            .with_context(|| format!("approval record '{id}' is corrupt"))?;
        if record.status == ApprovalStatus::Pending && Utc::now() > record.expires_at {
            record.status = ApprovalStatus::Expired;
            self.save_atomic(&record)?;
        }
        Ok(record)
    }

    /// All records, newest first. Overdue Pending entries are auto-expired
    /// (and persisted). Consumed records are excluded.
    pub fn list(&self) -> Result<Vec<ApprovalRecord>> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(anyhow::Error::new(err).context(format!(
                    "failed to read approvals dir {}",
                    self.dir.display()
                )));
            }
        };
        let mut records: Vec<ApprovalRecord> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.ends_with(".json") || name.ends_with(".consumed.json") {
                continue;
            }
            if let Ok(text) = fs::read_to_string(&path)
                && let Ok(mut record) = serde_json::from_str::<ApprovalRecord>(&text)
            {
                if record.status == ApprovalStatus::Pending && Utc::now() > record.expires_at {
                    record.status = ApprovalStatus::Expired;
                    let _ = self.save_atomic(&record);
                }
                records.push(record);
            }
        }
        records.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.id.cmp(&a.id))
        });
        Ok(records)
    }

    /// Approves or denies a Pending record. Fails if already decided/expired.
    pub fn decide(
        &self,
        id: &str,
        approve: bool,
        reason: Option<String>,
    ) -> Result<ApprovalRecord> {
        let mut record = self.load(id)?;
        if record.status != ApprovalStatus::Pending {
            bail!(
                "approval '{id}' is already {:?}, cannot decide again",
                record.status
            );
        }
        record.status = if approve {
            ApprovalStatus::Approved
        } else {
            ApprovalStatus::Denied
        };
        record.decided_at = Some(Utc::now());
        record.decision_reason = reason;
        self.save_atomic(&record)?;
        Ok(record)
    }

    /// Verifies an approval is Approved AND that the command digest matches
    /// the exact tool/args/cwd being executed. Prevents bait-and-switch.
    pub fn verify_approved_for(
        &self,
        id: &str,
        tool: ToolKind,
        args: &[String],
        cwd: &Path,
    ) -> Result<ApprovalRecord> {
        let record = self.load(id)?;
        if record.status != ApprovalStatus::Approved {
            bail!(
                "approval '{id}' is {:?}, not approved; refusing execution",
                record.status
            );
        }
        let expected = compute_command_digest(tool, args, cwd);
        if record.command_digest != expected {
            bail!(
                "command digest mismatch for approval '{id}': approved digest {} does not match the requested command (bait-and-switch blocked)",
                record.command_digest
            );
        }
        Ok(record)
    }

    /// Renames `<id>.json` to `<id>.consumed.json`: one approval = one
    /// execution. A second consume or execute fails.
    pub fn consume(&self, id: &str) -> Result<()> {
        if !is_safe_id(id) {
            bail!("invalid approval id '{id}': expected 8-64 chars of [a-zA-Z0-9_-]");
        }
        let from = self.dir.join(format!("{id}.json"));
        let to = self.dir.join(format!("{id}.consumed.json"));
        fs::rename(&from, &to).with_context(|| {
            format!("approval '{id}' not found or already consumed (replay blocked)")
        })?;
        Ok(())
    }
}

/// Writes the approval summary to **stderr** (stdout carries MCP JSON-RPC)
/// and reads one line from `/dev/tty`. Returns true only for `y`/`yes`.
pub fn prompt_tty_approval(
    tool: ToolKind,
    args: &[String],
    risk: RiskLevel,
    reasons: &[String],
) -> Result<bool> {
    use std::io::{BufRead, BufReader};

    eprintln!("tfguard-mcp: approval required");
    eprintln!("  tool: {}", tool.as_str());
    eprintln!("  args: {}", args.join(" "));
    eprintln!("  risk: {risk:?}");
    for reason in reasons {
        eprintln!("  reason: {reason}");
    }
    eprint!("approve? [y/N] ");
    std::io::stderr().flush().ok();

    let tty = fs::OpenOptions::new()
        .read(true)
        .open("/dev/tty")
        .context("no TTY available; cannot prompt for approval (failing closed)")?;
    let mut line = String::new();
    BufReader::new(tty)
        .read_line(&mut line)
        .context("failed to read approval answer from /dev/tty")?;
    let answer = line.trim().to_lowercase();
    Ok(answer == "y" || answer == "yes")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_args() -> Vec<String> {
        vec!["apply".to_string(), "-auto-approve".to_string()]
    }

    #[test]
    fn create_approve_verify_and_consume_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ApprovalStore::new(tmp.path().join("approvals"), 300);
        let cwd = tmp.path().to_path_buf();
        let args = sample_args();

        let record = store
            .create_pending(
                ToolKind::Terraform,
                args.clone(),
                cwd.clone(),
                RiskLevel::High,
                vec!["mutating change".to_string()],
            )
            .unwrap();
        assert_eq!(record.status, ApprovalStatus::Pending);
        assert_eq!(
            record.command_digest,
            compute_command_digest(ToolKind::Terraform, &args, &cwd)
        );
        assert!(record.decided_at.is_none());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(store.dir().join(format!("{}.json", record.id)))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let decided = store
            .decide(&record.id, true, Some("lgtm".to_string()))
            .unwrap();
        assert_eq!(decided.status, ApprovalStatus::Approved);
        assert!(decided.decided_at.is_some());

        let verified = store
            .verify_approved_for(&record.id, ToolKind::Terraform, &args, &cwd)
            .unwrap();
        assert_eq!(verified.id, record.id);

        store.consume(&record.id).unwrap();
        assert!(store.load(&record.id).is_err());
        assert!(
            store
                .dir()
                .join(format!("{}.consumed.json", record.id))
                .exists()
        );
    }

    #[test]
    fn verify_rejects_mismatched_args_digest() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ApprovalStore::new(tmp.path().join("approvals"), 300);
        let cwd = tmp.path().to_path_buf();
        let approved_args = vec!["apply".to_string()];
        let record = store
            .create_pending(
                ToolKind::Terraform,
                approved_args.clone(),
                cwd.clone(),
                RiskLevel::High,
                Vec::new(),
            )
            .unwrap();
        store.decide(&record.id, true, None).unwrap();

        // Same id, different args -> digest mismatch.
        let evil_args = vec!["destroy".to_string()];
        let err = store
            .verify_approved_for(&record.id, ToolKind::Terraform, &evil_args, &cwd)
            .unwrap_err();
        assert!(err.to_string().contains("digest mismatch"), "got: {err}");

        // Same args, different tool -> digest mismatch.
        let err = store
            .verify_approved_for(&record.id, ToolKind::Docker, &approved_args, &cwd)
            .unwrap_err();
        assert!(err.to_string().contains("digest mismatch"), "got: {err}");
    }

    #[test]
    fn verify_rejects_expired_approval() {
        let tmp = tempfile::tempdir().unwrap();
        // ttl 0 -> expires_at == created_at.
        let store = ApprovalStore::new(tmp.path().join("approvals"), 0);
        let cwd = tmp.path().to_path_buf();
        let record = store
            .create_pending(
                ToolKind::Kubectl,
                vec!["delete".to_string(), "pod".to_string()],
                cwd.clone(),
                RiskLevel::High,
                Vec::new(),
            )
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(10));

        let err = store
            .verify_approved_for(
                &record.id,
                ToolKind::Kubectl,
                &["delete".to_string(), "pod".to_string()],
                &cwd,
            )
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("Expired") || msg.contains("expired"),
            "got: {msg}"
        );

        // Expiration persisted: reload shows Expired.
        let reloaded = store.load(&record.id).unwrap();
        assert_eq!(reloaded.status, ApprovalStatus::Expired);
    }

    #[test]
    fn decide_twice_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ApprovalStore::new(tmp.path().join("approvals"), 300);
        let cwd = tmp.path().to_path_buf();
        let record = store
            .create_pending(
                ToolKind::Docker,
                vec!["run".to_string()],
                cwd,
                RiskLevel::Medium,
                Vec::new(),
            )
            .unwrap();

        store.decide(&record.id, true, None).unwrap();
        let err = store.decide(&record.id, false, None).unwrap_err();
        assert!(
            err.to_string().contains("cannot decide again"),
            "got: {err}"
        );
        assert_eq!(
            store.load(&record.id).unwrap().status,
            ApprovalStatus::Approved
        );
    }

    #[test]
    fn consume_prevents_replay() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ApprovalStore::new(tmp.path().join("approvals"), 300);
        let cwd = tmp.path().to_path_buf();
        let args = vec!["apply".to_string()];
        let record = store
            .create_pending(
                ToolKind::Terraform,
                args.clone(),
                cwd.clone(),
                RiskLevel::High,
                Vec::new(),
            )
            .unwrap();
        store.decide(&record.id, true, None).unwrap();

        store.consume(&record.id).unwrap();
        // Second consume fails.
        assert!(store.consume(&record.id).is_err());
        // Execution path fails after consumption.
        let err = store
            .verify_approved_for(&record.id, ToolKind::Terraform, &args, &cwd)
            .unwrap_err();
        assert!(err.to_string().contains("not found"), "got: {err}");
        // Consumed record excluded from list.
        assert!(store.list().unwrap().is_empty());
    }

    #[test]
    fn load_rejects_unsafe_id() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ApprovalStore::new(tmp.path().join("approvals"), 300);
        assert!(store.load("../abc12345").is_err());
        assert!(store.load("abc/def").is_err());
        assert!(store.load("short").is_err());
        assert!(store.load("").is_err());
        // Valid id, missing record -> error, no panic.
        assert!(store.load("abcd1234").is_err());
    }
}
