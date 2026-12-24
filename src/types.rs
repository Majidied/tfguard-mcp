use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolKind {
    Kubectl,
    Terraform,
    Docker,
    Helm,
    Kustomize,
}

impl ToolKind {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "kubectl" => Ok(Self::Kubectl),
            "terraform" => Ok(Self::Terraform),
            "docker" => Ok(Self::Docker),
            "helm" => Ok(Self::Helm),
            "kustomize" => Ok(Self::Kustomize),
            other => bail!(
                "unknown tool '{other}': expected kubectl, terraform, docker, helm, or kustomize"
            ),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Kubectl => "kubectl",
            Self::Terraform => "terraform",
            Self::Docker => "docker",
            Self::Helm => "helm",
            Self::Kustomize => "kustomize",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    Allow,
    RequireApproval,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolRequest {
    pub tool: ToolKind,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub approval_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyDecision {
    pub action: PolicyAction,
    pub risk: RiskLevel,
    pub read_only: bool,
    pub rule_ids: Vec<String>,
    pub reasons: Vec<String>,
    pub suggested_fix: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub id: String,
    pub tool: ToolKind,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub risk: RiskLevel,
    pub reasons: Vec<String>,
    pub status: ApprovalStatus,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
    pub decision_reason: Option<String>,
    /// SHA-256 hex of tool + "\0" + args joined by "\0" + "\0" + cwd.
    pub command_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub id: String,
    pub tool: ToolKind,
    pub created_at: DateTime<Utc>,
    pub target_description: String,
    /// "k8s_yaml" | "file_backup"
    pub kind: String,
    pub restore_target: PathBuf,
    pub backup_file: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp: DateTime<Utc>,
    pub request_id: String,
    /// "check" | "denied" | "approval_requested" | "approval_decided" | "executed" | "rollback" | "error"
    pub event_type: String,
    pub tool: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub decision: PolicyAction,
    pub risk: RiskLevel,
    pub rule_ids: Vec<String>,
    pub approval_id: Option<String>,
    pub snapshot_id: Option<String>,
    pub exit_code: Option<i32>,
    pub prev_hash: String,
    pub hash: String,
}

/// IDs must be 8..=64 chars of ASCII alphanumeric, `-`, or `_` (path-traversal safe).
pub fn is_safe_id(id: &str) -> bool {
    (8..=64).contains(&id.len())
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// SHA-256 hex digest of `tool + "\0" + args.join("\0") + "\0" + cwd`.
/// NUL separators prevent argument-boundary ambiguity (never space-join).
pub fn compute_command_digest(tool: ToolKind, args: &[String], cwd: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(tool.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(args.join("\0").as_bytes());
    hasher.update(b"\0");
    hasher.update(cwd.display().to_string().as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_kind_parse_valid_and_invalid() {
        assert_eq!(ToolKind::parse("kubectl").unwrap(), ToolKind::Kubectl);
        assert_eq!(ToolKind::parse("terraform").unwrap(), ToolKind::Terraform);
        assert_eq!(ToolKind::parse("docker").unwrap(), ToolKind::Docker);
        assert_eq!(ToolKind::parse("helm").unwrap(), ToolKind::Helm);
        assert_eq!(ToolKind::parse("kustomize").unwrap(), ToolKind::Kustomize);
        assert!(ToolKind::parse("").is_err());
        assert!(ToolKind::parse("KUBECTL").is_err());
        assert!(ToolKind::parse("Helm").is_err());
        assert_eq!(ToolKind::Kubectl.as_str(), "kubectl");
        assert_eq!(ToolKind::Terraform.as_str(), "terraform");
        assert_eq!(ToolKind::Docker.as_str(), "docker");
        assert_eq!(ToolKind::Helm.as_str(), "helm");
        assert_eq!(ToolKind::Kustomize.as_str(), "kustomize");
    }

    #[test]
    fn is_safe_id_rejects_traversal_and_short() {
        assert!(is_safe_id("abcdefgh"));
        assert!(is_safe_id("abc_def-123"));
        assert!(is_safe_id(&"x".repeat(64)));
        assert!(!is_safe_id("abcdefg")); // 7 chars: too short
        assert!(!is_safe_id(""));
        assert!(!is_safe_id("../../etc/passwd")); // traversal + separators
        assert!(!is_safe_id("abc..def")); // dots not allowed
        assert!(!is_safe_id("abc def")); // space not allowed
        assert!(!is_safe_id(&"x".repeat(65))); // too long
    }

    #[test]
    fn command_digest_distinguishes_arg_boundaries() {
        let cwd = Path::new("/tmp");
        let one = compute_command_digest(ToolKind::Kubectl, &["a b".to_string()], cwd);
        let two =
            compute_command_digest(ToolKind::Kubectl, &["a".to_string(), "b".to_string()], cwd);
        assert_ne!(one, two);
        // Deterministic.
        let one_again = compute_command_digest(ToolKind::Kubectl, &["a b".to_string()], cwd);
        assert_eq!(one, one_again);
        // Different tool changes digest.
        let docker = compute_command_digest(ToolKind::Docker, &["a b".to_string()], cwd);
        assert_ne!(one, docker);
        // Different cwd changes digest.
        let other_cwd =
            compute_command_digest(ToolKind::Kubectl, &["a b".to_string()], Path::new("/var"));
        assert_ne!(one, other_cwd);
    }

    #[test]
    fn risk_level_ordering() {
        assert!(RiskLevel::Low < RiskLevel::Medium);
        assert!(RiskLevel::Medium < RiskLevel::High);
        assert!(RiskLevel::High < RiskLevel::Critical);
        assert!(RiskLevel::Low < RiskLevel::Critical);
    }
}
