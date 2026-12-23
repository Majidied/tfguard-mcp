use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::types::AuditEvent;

/// Genesis `prev_hash` for the first line of the log.
fn genesis_hash() -> String {
    "0".repeat(64)
}

/// Append-only JSONL audit log with SHA-256 hash chaining.
pub struct AuditLog {
    path: PathBuf,
}

/// Canonical serialization of an event with `hash` blanked, hashed with SHA-256.
fn hash_event(event: &AuditEvent) -> Result<String> {
    let mut clone = event.clone();
    clone.hash = String::new();
    let text =
        serde_json::to_string(&clone).context("failed to serialize audit event for hashing")?;
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    Ok(hex::encode(hasher.finalize()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditVerifyReport {
    pub valid: bool,
    pub entries: usize,
    /// 1-indexed line number of the first corrupt line, if any.
    pub first_corrupt_line: Option<usize>,
    pub reason: Option<String>,
}

impl AuditLog {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn path(&self) -> &PathBuf {
        &self.path
    }

    /// Reads the `hash` of the last non-empty line, or the genesis hash when the
    /// file is missing or empty. Fails closed on corrupt content.
    fn read_last_hash(&self) -> Result<String> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(genesis_hash());
            }
            Err(err) => {
                return Err(anyhow::Error::new(err)
                    .context(format!("failed to read audit log {}", self.path.display())));
            }
        };
        let mut last: Option<AuditEvent> = None;
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let event: AuditEvent = serde_json::from_str(line)
                .with_context(|| format!("corrupt audit line in {}", self.path.display()))?;
            last = Some(event);
        }
        Ok(last.map(|event| event.hash).unwrap_or_else(genesis_hash))
    }

    /// Appends one event to the log, chaining `prev_hash` -> `hash`.
    /// Returns the completed event.
    pub fn append(&self, mut event: AuditEvent) -> Result<AuditEvent> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("failed to create audit directory {}", parent.display())
            })?;
        }

        event.prev_hash = self.read_last_hash()?;
        event.hash = hash_event(&event)?;

        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&self.path)
            .with_context(|| format!("failed to open audit log {}", self.path.display()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600))
                .with_context(|| {
                    format!("failed to set 0600 permissions on {}", self.path.display())
                })?;
        }

        let line = serde_json::to_string(&event).context("failed to serialize audit event")?;
        writeln!(file, "{line}").context("failed to write audit line")?;
        file.flush().context("failed to flush audit log")?;
        Ok(event)
    }

    /// Verifies the whole chain: JSON validity, `prev_hash` linkage, and the
    /// recomputed SHA-256 `hash` of every line. Missing or empty file is valid.
    pub fn verify(&self) -> Result<AuditVerifyReport> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(AuditVerifyReport {
                    valid: true,
                    entries: 0,
                    first_corrupt_line: None,
                    reason: None,
                });
            }
            Err(err) => {
                return Err(anyhow::Error::new(err)
                    .context(format!("failed to read audit log {}", self.path.display())));
            }
        };

        let mut expected_prev = genesis_hash();
        let mut entries = 0usize;
        let mut line_no = 0usize;

        for line in text.lines() {
            line_no += 1;
            if line.trim().is_empty() {
                continue;
            }
            let event: AuditEvent = match serde_json::from_str(line) {
                Ok(event) => event,
                Err(err) => {
                    return Ok(AuditVerifyReport {
                        valid: false,
                        entries,
                        first_corrupt_line: Some(line_no),
                        reason: Some(format!("invalid JSON on line {line_no}: {err}")),
                    });
                }
            };
            entries += 1;

            if event.prev_hash != expected_prev {
                return Ok(AuditVerifyReport {
                    valid: false,
                    entries,
                    first_corrupt_line: Some(line_no),
                    reason: Some(format!(
                        "prev_hash mismatch on line {line_no}: expected {expected_prev}, got {}",
                        event.prev_hash
                    )),
                });
            }

            let recomputed = hash_event(&event)?;
            if event.hash != recomputed {
                return Ok(AuditVerifyReport {
                    valid: false,
                    entries,
                    first_corrupt_line: Some(line_no),
                    reason: Some(format!(
                        "hash mismatch on line {line_no}: stored {}, recomputed {recomputed}",
                        event.hash
                    )),
                });
            }

            expected_prev = event.hash;
        }

        Ok(AuditVerifyReport {
            valid: true,
            entries,
            first_corrupt_line: None,
            reason: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{PolicyAction, RiskLevel};
    use chrono::Utc;

    fn make_event(index: u32) -> AuditEvent {
        AuditEvent {
            timestamp: Utc::now(),
            request_id: format!("req-{index:08}"),
            event_type: "executed".to_string(),
            tool: "kubectl".to_string(),
            args: vec!["get".to_string(), "pods".to_string()],
            cwd: "/tmp".to_string(),
            decision: PolicyAction::Allow,
            risk: RiskLevel::Low,
            rule_ids: vec![],
            approval_id: None,
            snapshot_id: None,
            exit_code: Some(0),
            prev_hash: String::new(),
            hash: String::new(),
        }
    }

    #[test]
    fn append_creates_valid_hash_chain_of_3_events() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("nested").join("audit.jsonl");
        let log = AuditLog::new(log_path.clone());

        let mut previous_hash: Option<String> = None;
        for index in 1..=3u32 {
            let completed = log.append(make_event(index)).unwrap();
            let expected_prev = previous_hash.clone().unwrap_or_else(|| "0".repeat(64));
            assert_eq!(
                completed.prev_hash, expected_prev,
                "event {index} prev_hash"
            );
            assert_eq!(completed.hash.len(), 64);
            previous_hash = Some(completed.hash);
        }

        let report = log.verify().unwrap();
        assert!(report.valid);
        assert_eq!(report.entries, 3);
        assert_eq!(report.first_corrupt_line, None);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&log_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "audit log must be mode 0600");
        }
    }

    #[test]
    fn verify_empty_or_missing_file_is_valid() {
        let tmp = tempfile::tempdir().unwrap();

        let missing = AuditLog::new(tmp.path().join("missing.jsonl"));
        let report = missing.verify().unwrap();
        assert!(report.valid);
        assert_eq!(report.entries, 0);

        let empty_path = tmp.path().join("empty.jsonl");
        std::fs::write(&empty_path, "").unwrap();
        let empty = AuditLog::new(empty_path);
        let report = empty.verify().unwrap();
        assert!(report.valid);
        assert_eq!(report.entries, 0);
    }

    #[test]
    fn tampering_middle_line_detected() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("audit.jsonl");
        let log = AuditLog::new(log_path.clone());
        for index in 1..=3u32 {
            log.append(make_event(index)).unwrap();
        }

        // Tamper with the middle line: change a field without rehashing.
        let content = std::fs::read_to_string(&log_path).unwrap();
        let mut lines: Vec<String> = content.lines().map(String::from).collect();
        let mut tampered: serde_json::Value = serde_json::from_str(&lines[1]).unwrap();
        tampered["risk"] = serde_json::Value::String("critical".to_string());
        lines[1] = serde_json::to_string(&tampered).unwrap();
        std::fs::write(&log_path, lines.join("\n") + "\n").unwrap();

        let report = log.verify().unwrap();
        assert!(!report.valid);
        assert_eq!(report.first_corrupt_line, Some(2));
        assert!(report.reason.as_deref().unwrap().contains("hash mismatch"));
    }

    #[test]
    fn deleting_first_line_breaks_chain() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("audit.jsonl");
        let log = AuditLog::new(log_path.clone());
        for index in 1..=3u32 {
            log.append(make_event(index)).unwrap();
        }

        // Delete the first line so the new first line's prev_hash is orphaned.
        let content = std::fs::read_to_string(&log_path).unwrap();
        let mut lines: Vec<String> = content.lines().map(String::from).collect();
        assert_eq!(lines.len(), 3);
        lines.remove(0);
        std::fs::write(&log_path, lines.join("\n") + "\n").unwrap();

        let report = log.verify().unwrap();
        assert!(!report.valid);
        assert_eq!(report.first_corrupt_line, Some(1));
        assert!(
            report
                .reason
                .as_deref()
                .unwrap()
                .contains("prev_hash mismatch")
        );
    }
}
