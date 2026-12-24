use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayMode {
    Enforce,
    ReadOnlyOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    FileQueue,
    AutoDeny,
    Tty,
}

impl ApprovalMode {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "file_queue" => Ok(Self::FileQueue),
            "auto_deny" => Ok(Self::AutoDeny),
            "tty" => Ok(Self::Tty),
            other => bail!(
                "invalid TFGUARD_APPROVAL_MODE value '{other}' (expected file_queue, auto_deny, or tty)"
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub mode: GatewayMode,
    pub approval_mode: ApprovalMode,
    pub approval_ttl_secs: u64,
    pub command_timeout_secs: u64,
    pub max_output_bytes: usize,
    pub allowed_tools: Vec<String>,
    pub policy_path: PathBuf,
    pub state_dir: PathBuf,
    pub opa_enabled: bool,
    pub allowed_cwds: Vec<PathBuf>,
    /// Second location snapshot backups are mirrored to (NFS/mount). Empty
    /// means disabled. Mirroring is best effort: failures are logged, never
    /// block execution, and the local snapshot stays the rollback source.
    pub snapshot_remote_dir: PathBuf,
    /// Opt-in: restore the pre-execution snapshot automatically when a
    /// `kubectl apply -f FILE` fails. Never applies to terraform (state
    /// drift risk). Disabled by default.
    pub auto_rollback: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mode: GatewayMode::Enforce,
            approval_mode: ApprovalMode::FileQueue,
            approval_ttl_secs: 300,
            command_timeout_secs: 30,
            max_output_bytes: 65536,
            allowed_tools: vec![
                "kubectl".to_string(),
                "terraform".to_string(),
                "docker".to_string(),
                "helm".to_string(),
                "kustomize".to_string(),
            ],
            policy_path: PathBuf::from("policies/default.toml"),
            state_dir: expand_tilde(Path::new("~/.local/state/tfguard-mcp")),
            opa_enabled: false,
            allowed_cwds: Vec::new(),
            snapshot_remote_dir: PathBuf::new(),
            auto_rollback: false,
        }
    }
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        if self.approval_ttl_secs == 0 {
            bail!("approval_ttl_secs must be greater than 0");
        }
        if self.command_timeout_secs == 0 {
            bail!("command_timeout_secs must be greater than 0");
        }
        if self.max_output_bytes < 1024 {
            bail!("max_output_bytes must be at least 1024");
        }
        for tool in &self.allowed_tools {
            if tool.contains('/') || tool.contains('\\') || tool.contains("..") {
                bail!("invalid allowed tool '{tool}': path separators and '..' are not allowed");
            }
            if !matches!(
                tool.as_str(),
                "kubectl" | "terraform" | "docker" | "helm" | "kustomize"
            ) {
                bail!(
                    "unsupported tool '{tool}': only kubectl, terraform, docker, helm, and kustomize are allowed"
                );
            }
        }
        if !self.snapshot_remote_dir.as_os_str().is_empty() {
            if !self.snapshot_remote_dir.is_absolute() {
                bail!("snapshot_remote_dir must be an absolute path");
            }
            if self.snapshot_remote_dir == self.snapshots_dir() {
                bail!("snapshot_remote_dir must differ from the local snapshots directory");
            }
        }
        Ok(())
    }

    pub fn audit_log_path(&self) -> PathBuf {
        self.state_dir.join("audit.jsonl")
    }

    pub fn approvals_dir(&self) -> PathBuf {
        self.state_dir.join("approvals")
    }

    pub fn snapshots_dir(&self) -> PathBuf {
        self.state_dir.join("snapshots")
    }
}

/// Expands a leading `~/` (or bare `~`) using the `HOME` env var.
pub fn expand_tilde(path: &Path) -> PathBuf {
    if path == Path::new("~") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home);
        }
        return path.to_path_buf();
    }
    if let Ok(rest) = path.strip_prefix("~/")
        && let Ok(home) = std::env::var("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    path.to_path_buf()
}

/// Loads configuration with priority: explicit `path` -> `TFGUARD_CONFIG` env ->
/// `~/.config/tfguard-mcp/config.toml` (only if it exists) -> defaults.
/// Env overrides (`TFGUARD_STATE_DIR`, `TFGUARD_POLICY_PATH`, `TFGUARD_APPROVAL_MODE`)
/// are applied on top, then `~/` is expanded and the result is validated.
pub fn load_config(path: Option<&Path>) -> Result<Config> {
    let mut config = match path {
        Some(p) => load_from_file(&expand_tilde(p))?,
        None => {
            if let Ok(env_path) = std::env::var("TFGUARD_CONFIG") {
                if !env_path.is_empty() {
                    load_from_file(&expand_tilde(Path::new(&env_path)))?
                } else {
                    Config::default()
                }
            } else {
                let default_path = expand_tilde(Path::new("~/.config/tfguard-mcp/config.toml"));
                if default_path.exists() {
                    load_from_file(&default_path)?
                } else {
                    Config::default()
                }
            }
        }
    };

    if let Ok(dir) = std::env::var("TFGUARD_STATE_DIR")
        && !dir.is_empty()
    {
        config.state_dir = PathBuf::from(dir);
    }
    if let Ok(policy) = std::env::var("TFGUARD_POLICY_PATH")
        && !policy.is_empty()
    {
        config.policy_path = PathBuf::from(policy);
    }
    if let Ok(mode) = std::env::var("TFGUARD_APPROVAL_MODE")
        && !mode.is_empty()
    {
        config.approval_mode = ApprovalMode::parse(&mode)?;
    }

    config.policy_path = expand_tilde(&config.policy_path);
    config.state_dir = expand_tilde(&config.state_dir);
    config.allowed_cwds = config
        .allowed_cwds
        .iter()
        .map(|p| expand_tilde(p))
        .collect();

    config.validate()?;
    Ok(config)
}

fn load_from_file(path: &Path) -> Result<Config> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read config file {}", path.display()))?;
    let config: Config = toml::from_str(&text)
        .with_context(|| format!("failed to parse config file {}", path.display()))?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, MutexGuard};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn lock_env() -> MutexGuard<'static, ()> {
        match ENV_LOCK.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn clear_tfguard_env() {
        for key in [
            "TFGUARD_CONFIG",
            "TFGUARD_STATE_DIR",
            "TFGUARD_POLICY_PATH",
            "TFGUARD_APPROVAL_MODE",
        ] {
            // SAFETY: tests hold ENV_LOCK, so no other thread reads env concurrently.
            unsafe { std::env::remove_var(key) };
        }
    }

    #[test]
    fn default_config_is_valid() {
        let _lock = lock_env();
        let cfg = Config::default();
        assert_eq!(cfg.mode, GatewayMode::Enforce);
        assert_eq!(cfg.approval_mode, ApprovalMode::FileQueue);
        assert_eq!(cfg.approval_ttl_secs, 300);
        assert_eq!(cfg.command_timeout_secs, 30);
        assert_eq!(cfg.max_output_bytes, 65536);
        assert_eq!(
            cfg.allowed_tools,
            vec!["kubectl", "terraform", "docker", "helm", "kustomize"]
                .into_iter()
                .map(String::from)
                .collect::<Vec<_>>()
        );
        assert_eq!(cfg.policy_path, PathBuf::from("policies/default.toml"));
        assert!(!cfg.opa_enabled);
        assert!(cfg.allowed_cwds.is_empty());
        cfg.validate().unwrap();
        assert_eq!(cfg.audit_log_path(), cfg.state_dir.join("audit.jsonl"));
        assert_eq!(cfg.approvals_dir(), cfg.state_dir.join("approvals"));
        assert_eq!(cfg.snapshots_dir(), cfg.state_dir.join("snapshots"));
    }

    #[test]
    fn load_missing_default_returns_defaults() {
        let _lock = lock_env();
        let tmp = tempfile::tempdir().unwrap();
        let prev_home = std::env::var("HOME").ok();
        // SAFETY: tests hold ENV_LOCK.
        unsafe {
            std::env::set_var("HOME", tmp.path());
        }
        clear_tfguard_env();

        let cfg = load_config(None).unwrap();
        assert_eq!(cfg.mode, GatewayMode::Enforce);
        assert_eq!(cfg.approval_mode, ApprovalMode::FileQueue);
        assert_eq!(cfg.approval_ttl_secs, 300);
        assert_eq!(cfg.command_timeout_secs, 30);
        assert_eq!(cfg.max_output_bytes, 65536);
        assert_eq!(cfg.policy_path, PathBuf::from("policies/default.toml"));
        assert_eq!(cfg.state_dir, tmp.path().join(".local/state/tfguard-mcp"));
        assert!(!cfg.opa_enabled);
        assert!(cfg.allowed_cwds.is_empty());

        match prev_home {
            Some(home) => unsafe { std::env::set_var("HOME", home) },
            None => unsafe { std::env::remove_var("HOME") },
        }
    }

    #[test]
    fn load_from_toml_file_and_validate() {
        let _lock = lock_env();
        let tmp = tempfile::tempdir().unwrap();
        let prev_home = std::env::var("HOME").ok();
        // SAFETY: tests hold ENV_LOCK.
        unsafe {
            std::env::set_var("HOME", tmp.path());
        }
        clear_tfguard_env();

        let cfg_path = tmp.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            r#"
mode = "read_only_only"
approval_mode = "tty"
approval_ttl_secs = 60
command_timeout_secs = 10
max_output_bytes = 2048
allowed_tools = ["kubectl"]
policy_path = "~/my-policies.toml"
state_dir = "~/tfstate-dir"
opa_enabled = true
allowed_cwds = ["~/work", "/srv/app"]
snapshot_remote_dir = "/mnt/nfs/tfguard-snapshots"
auto_rollback = true
"#,
        )
        .unwrap();

        let cfg = load_config(Some(&cfg_path)).unwrap();
        assert_eq!(cfg.mode, GatewayMode::ReadOnlyOnly);
        assert_eq!(cfg.approval_mode, ApprovalMode::Tty);
        assert_eq!(cfg.approval_ttl_secs, 60);
        assert_eq!(cfg.command_timeout_secs, 10);
        assert_eq!(cfg.max_output_bytes, 2048);
        assert_eq!(cfg.allowed_tools, vec!["kubectl".to_string()]);
        assert!(cfg.opa_enabled);
        assert_eq!(cfg.policy_path, tmp.path().join("my-policies.toml"));
        assert_eq!(cfg.state_dir, tmp.path().join("tfstate-dir"));
        assert_eq!(
            cfg.allowed_cwds,
            vec![tmp.path().join("work"), PathBuf::from("/srv/app")]
        );
        assert_eq!(
            cfg.snapshot_remote_dir,
            PathBuf::from("/mnt/nfs/tfguard-snapshots")
        );
        assert!(cfg.auto_rollback);
        cfg.validate().unwrap();

        match prev_home {
            Some(home) => unsafe { std::env::set_var("HOME", home) },
            None => unsafe { std::env::remove_var("HOME") },
        }
    }

    #[test]
    fn reject_invalid_tool_name_with_slash() {
        let cfg = Config {
            allowed_tools: vec!["kubectl/../../bin/sh".to_string()],
            ..Default::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("invalid allowed tool"));

        let cfg2 = Config {
            allowed_tools: vec!["evil".to_string()],
            ..Default::default()
        };
        assert!(cfg2.validate().is_err());
    }

    #[test]
    fn reject_zero_timeout() {
        let cfg = Config {
            command_timeout_secs: 0,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());

        let cfg2 = Config {
            approval_ttl_secs: 0,
            ..Default::default()
        };
        assert!(cfg2.validate().is_err());

        let cfg3 = Config {
            max_output_bytes: 512,
            ..Default::default()
        };
        assert!(cfg3.validate().is_err());
    }

    #[test]
    fn snapshot_remote_dir_validation_rules() {
        // An absolute dir distinct from the local snapshots dir is valid,
        // with auto-rollback opt-in alongside it.
        let cfg = Config {
            snapshot_remote_dir: PathBuf::from("/mnt/nfs/tfguard-snapshots"),
            auto_rollback: true,
            ..Default::default()
        };
        cfg.validate().unwrap();

        // Relative remote dirs are rejected (ambiguous mount semantics).
        let cfg = Config {
            snapshot_remote_dir: PathBuf::from("relative/mirror"),
            ..Default::default()
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("absolute path"));

        // Mirroring onto the local snapshots dir itself is rejected: the
        // self-copy guard would silently no-op and mislead operators.
        let base = Config::default();
        let cfg = Config {
            snapshot_remote_dir: base.snapshots_dir(),
            ..base
        };
        let err = cfg.validate().unwrap_err();
        assert!(err.to_string().contains("must differ"));

        // Empty (default) means mirroring disabled and always validates.
        let cfg = Config::default();
        assert!(cfg.snapshot_remote_dir.as_os_str().is_empty());
        assert!(!cfg.auto_rollback);
        cfg.validate().unwrap();
    }

    #[test]
    fn env_override_approval_mode_invalid_fails() {
        let _lock = lock_env();
        let tmp = tempfile::tempdir().unwrap();
        let prev_home = std::env::var("HOME").ok();
        // SAFETY: tests hold ENV_LOCK.
        unsafe {
            std::env::set_var("HOME", tmp.path());
        }
        clear_tfguard_env();

        // SAFETY: tests hold ENV_LOCK.
        unsafe {
            std::env::set_var("TFGUARD_APPROVAL_MODE", "tty");
        }
        let cfg = load_config(None).unwrap();
        assert_eq!(cfg.approval_mode, ApprovalMode::Tty);

        // SAFETY: tests hold ENV_LOCK.
        unsafe {
            std::env::set_var("TFGUARD_APPROVAL_MODE", "bogus");
        }
        let err = load_config(None).unwrap_err();
        assert!(err.to_string().contains("TFGUARD_APPROVAL_MODE"));

        // SAFETY: tests hold ENV_LOCK.
        unsafe {
            std::env::remove_var("TFGUARD_APPROVAL_MODE");
        }
        match prev_home {
            Some(home) => unsafe { std::env::set_var("HOME", home) },
            None => unsafe { std::env::remove_var("HOME") },
        }
    }
}
