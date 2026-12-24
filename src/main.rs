//! `tfguard-mcp` CLI: MCP server, policy dry-run, approvals, audit, snapshots.
//!
//! Structured outputs go to stdout as JSON; diagnostics and errors go to stderr.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use chrono::Utc;
use clap::{Parser, Subcommand};
use uuid::Uuid;

use tfguard_mcp::approval::ApprovalStore;
use tfguard_mcp::audit::AuditLog;
use tfguard_mcp::config::load_config;
use tfguard_mcp::executors::Runner;
use tfguard_mcp::mcp::Gateway;
use tfguard_mcp::metrics::Metrics;
use tfguard_mcp::policy::PolicyEngine;
use tfguard_mcp::snapshot::SnapshotStore;
use tfguard_mcp::types::{AuditEvent, PolicyAction, RiskLevel, ToolKind, ToolRequest};

#[derive(Parser)]
#[command(
    name = "tfguard-mcp",
    version,
    about = "Safe MCP gateway for kubectl, terraform, docker, helm, and kustomize",
    propagate_version = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the MCP JSON-RPC 2.0 server on stdio.
    Mcp {
        /// Config file path (default: TFGUARD_CONFIG or ~/.config/tfguard-mcp/config.toml).
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
        /// Opt-in Prometheus scrape endpoint (e.g. 127.0.0.1:9189). stdout
        /// stays JSON-RPC exclusive, so metrics are served over HTTP only when
        /// this flag is set.
        #[arg(long, value_name = "ADDR")]
        metrics_addr: Option<String>,
    },
    /// Dry-run policy + risk classification for a tool command.
    ///
    /// Exit code: 0 = allow, 1 = require approval, 2 = deny.
    Check {
        /// Tool to evaluate: kubectl, terraform, docker, helm, or kustomize.
        #[arg(long, value_name = "TOOL")]
        tool: String,
        /// Working directory for the command.
        #[arg(long, value_name = "PATH")]
        cwd: Option<PathBuf>,
        /// Config file path.
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
        /// Command arguments (pass through `--` for flags like `-f`).
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        args: Vec<String>,
    },
    /// List pending approval requests or decide one.
    Approve {
        /// Config file path.
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
        /// List all approval records as JSON.
        #[arg(long)]
        list: bool,
        /// Decide the approval with this id.
        #[arg(long, value_name = "ID", conflicts_with = "list")]
        id: Option<String>,
        /// Deny instead of approve.
        #[arg(long)]
        deny: bool,
        /// Reason recorded with the decision.
        #[arg(long, value_name = "TEXT")]
        reason: Option<String>,
    },
    /// Verify the SHA-256 audit hash chain. Exit 1 if invalid.
    AuditVerify {
        /// Config file path.
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
        /// Audit log path (default: from config).
        #[arg(long, value_name = "PATH")]
        log: Option<PathBuf>,
    },
    /// List saved rollback snapshots as JSON.
    Snapshots {
        /// Config file path.
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
        /// Snapshot directory override (default: from config).
        #[arg(long, value_name = "PATH")]
        dir: Option<PathBuf>,
    },
    /// Restore a file-backup snapshot.
    Rollback {
        /// Snapshot id to restore.
        #[arg(long, value_name = "ID")]
        id: String,
        /// Config file path.
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
    },
    /// Check binaries, policy syntax, state dir, and audit chain.
    Doctor {
        /// Config file path.
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Mcp {
            config,
            metrics_addr,
        } => cmd_mcp(config.as_deref(), metrics_addr.as_deref()).await,
        Command::Check {
            tool,
            cwd,
            config,
            args,
        } => cmd_check(&tool, cwd.as_deref(), config.as_deref(), args),
        Command::Approve {
            config,
            list,
            id,
            deny,
            reason,
        } => cmd_approve(config.as_deref(), list, id, deny, reason),
        Command::AuditVerify { config, log } => cmd_audit_verify(config.as_deref(), log.as_deref()),
        Command::Snapshots { config, dir } => cmd_snapshots(config.as_deref(), dir.as_deref()),
        Command::Rollback { id, config } => cmd_rollback(config.as_deref(), &id),
        Command::Doctor { config } => cmd_doctor(config.as_deref()),
    };
    if let Err(err) = result {
        eprintln!("tfguard-mcp: {err:#}");
        std::process::exit(1);
    }
}

async fn cmd_mcp(config_path: Option<&Path>, metrics_addr: Option<&str>) -> Result<()> {
    let config = load_config(config_path)?;
    let metrics = Metrics::new();
    if let Some(addr) = metrics_addr {
        let addr: SocketAddr = addr
            .parse()
            .with_context(|| format!("invalid --metrics-addr '{addr}' (expected IP:PORT)"))?;
        let server_metrics = metrics.clone();
        std::thread::Builder::new()
            .name("metrics-http".to_string())
            .spawn(move || {
                if let Err(err) = tfguard_mcp::metrics::serve(server_metrics, addr) {
                    eprintln!("tfguard-mcp: metrics server stopped: {err}");
                }
            })
            .context("failed to spawn metrics server thread")?;
    }
    let gateway = Gateway::with_metrics(config, Runner::Real, metrics)?;
    gateway.serve_stdio().await
}

fn cmd_check(
    tool: &str,
    cwd: Option<&Path>,
    config_path: Option<&Path>,
    args: Vec<String>,
) -> Result<()> {
    let config = load_config(config_path)?;
    let tool_kind = ToolKind::parse(tool)?;
    // `check` is an advisory dry-run and never executes anything, so it may
    // evaluate any existing directory. The gateway execution path still
    // enforces `allowed_cwds` (see mcp.rs / executors.rs).
    let resolved_cwd = match cwd {
        Some(p) => p
            .canonicalize()
            .with_context(|| format!("cwd {} does not exist", p.display()))?,
        None => std::env::current_dir().context("failed to determine current directory")?,
    };

    let policy = PolicyEngine::load(
        &config.policy_path,
        config.mode == tfguard_mcp::config::GatewayMode::ReadOnlyOnly,
        config.opa_enabled,
    )?;
    let req = ToolRequest {
        tool: tool_kind,
        args: args.clone(),
        cwd: Some(resolved_cwd.clone()),
        approval_id: None,
    };

    let decision = if config
        .allowed_tools
        .iter()
        .any(|allowed| allowed == tool_kind.as_str())
    {
        policy.evaluate(&req, &resolved_cwd)
    } else {
        tfguard_mcp::types::PolicyDecision {
            action: PolicyAction::Deny,
            risk: RiskLevel::Critical,
            read_only: false,
            rule_ids: vec!["tool-not-allowlisted".to_string()],
            reasons: vec![format!("tool '{tool}' is not in config.allowed_tools")],
            suggested_fix: None,
        }
    };

    let pretty = serde_json::to_string_pretty(&decision)?;
    println!("{pretty}");

    let code = match decision.action {
        PolicyAction::Allow => 0,
        PolicyAction::RequireApproval => 1,
        PolicyAction::Deny => 2,
    };
    std::process::exit(code);
}

fn cmd_approve(
    config_path: Option<&Path>,
    list: bool,
    id: Option<String>,
    deny: bool,
    reason: Option<String>,
) -> Result<()> {
    let config = load_config(config_path)?;
    let approvals = ApprovalStore::new(config.approvals_dir(), config.approval_ttl_secs);

    match (list, id) {
        (true, None) => {
            let records = approvals.list()?;
            let pretty = serde_json::to_string_pretty(&records)?;
            println!("{pretty}");
        }
        (false, Some(id)) => {
            let record = approvals.decide(&id, !deny, reason.clone())?;
            let audit = AuditLog::new(config.audit_log_path());
            let event = AuditEvent {
                timestamp: Utc::now(),
                request_id: Uuid::new_v4().simple().to_string(),
                event_type: "approval_decided".to_string(),
                tool: record.tool.as_str().to_string(),
                args: record.args.clone(),
                cwd: record.cwd.display().to_string(),
                decision: if deny {
                    PolicyAction::Deny
                } else {
                    PolicyAction::Allow
                },
                risk: record.risk,
                rule_ids: Vec::new(),
                approval_id: Some(record.id.clone()),
                snapshot_id: None,
                exit_code: None,
                prev_hash: String::new(),
                hash: String::new(),
            };
            audit.append(event)?;
            let pretty = serde_json::to_string_pretty(&record)?;
            println!("{pretty}");
        }
        _ => bail!("specify --list or --id <ID>"),
    }
    Ok(())
}

fn cmd_audit_verify(config_path: Option<&Path>, log_path: Option<&Path>) -> Result<()> {
    let config = load_config(config_path)?;
    let path = log_path
        .map(PathBuf::from)
        .unwrap_or_else(|| config.audit_log_path());
    let report = AuditLog::new(path).verify()?;
    let pretty = serde_json::to_string_pretty(&report)?;
    println!("{pretty}");
    if !report.valid {
        std::process::exit(1);
    }
    Ok(())
}

fn cmd_snapshots(config_path: Option<&Path>, dir_override: Option<&Path>) -> Result<()> {
    let config = load_config(config_path)?;
    let dir = match dir_override {
        Some(path) => path.to_path_buf(),
        None => config.snapshots_dir(),
    };
    let metas = SnapshotStore::new(dir).list()?;
    let pretty = serde_json::to_string_pretty(&metas)?;
    println!("{pretty}");
    Ok(())
}

fn cmd_rollback(config_path: Option<&Path>, id: &str) -> Result<()> {
    let config = load_config(config_path)?;
    let snapshots = SnapshotStore::new(config.snapshots_dir());
    let meta = snapshots.restore_file(id)?;

    let cwd = meta
        .restore_target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| ".".to_string());
    let audit = AuditLog::new(config.audit_log_path());
    let event = AuditEvent {
        timestamp: Utc::now(),
        request_id: Uuid::new_v4().simple().to_string(),
        event_type: "rollback".to_string(),
        tool: meta.tool.as_str().to_string(),
        args: Vec::new(),
        cwd,
        decision: PolicyAction::Allow,
        risk: RiskLevel::Low,
        rule_ids: Vec::new(),
        approval_id: None,
        snapshot_id: Some(meta.id.clone()),
        exit_code: None,
        prev_hash: String::new(),
        hash: String::new(),
    };
    audit.append(event)?;

    let pretty = serde_json::to_string_pretty(&meta)?;
    println!("{pretty}");
    Ok(())
}

fn cmd_doctor(config_path: Option<&Path>) -> Result<()> {
    println!("tfguard-mcp {} doctor", tfguard_mcp::VERSION);
    let config = load_config(config_path)?;
    let mut failed = false;

    for tool in ["kubectl", "terraform", "docker"] {
        match find_binary(tool) {
            Some(path) => println!("  [ok]      {tool:<10} -> {}", path.display()),
            None => {
                println!("  [MISSING] {tool:<10} -> not found in PATH");
                failed = true;
            }
        }
    }

    // helm and kustomize are allowlisted but optional: warn, never fail.
    for tool in ["helm", "kustomize"] {
        match find_binary(tool) {
            Some(path) => println!("  [ok]      {tool:<10} -> {}", path.display()),
            None => println!(
                "  [warn]    {tool:<10} -> not found in PATH (optional, allowlisted when present)"
            ),
        }
    }

    match find_binary("opa") {
        Some(path) => println!("  [ok]      {:<10} -> {}", "opa", path.display()),
        None if config.opa_enabled => {
            println!(
                "  [MISSING] {:<10} -> not found in PATH (config.opa_enabled = true)",
                "opa"
            );
            failed = true;
        }
        None => println!(
            "  [warn]    {:<10} -> not found in PATH (optional, config.opa_enabled = false)",
            "opa"
        ),
    }

    match PolicyEngine::load(&config.policy_path, false, false) {
        Ok(_) => println!(
            "  [ok]      {:<10} -> {}",
            "policy",
            config.policy_path.display()
        ),
        Err(err) => {
            println!(
                "  [FAIL]    {:<10} -> {}: {err:#}",
                "policy",
                config.policy_path.display()
            );
            failed = true;
        }
    }

    match check_state_dir_writable(&config.state_dir) {
        Ok(()) => println!(
            "  [ok]      {:<10} -> {}",
            "state dir",
            config.state_dir.display()
        ),
        Err(err) => {
            println!(
                "  [FAIL]    {:<10} -> {}: {err:#}",
                "state dir",
                config.state_dir.display()
            );
            failed = true;
        }
    }

    // Remote snapshot mirroring is best effort: an unreachable remote degrades
    // redundancy, it never blocks execution, so this only warns.
    if !config.snapshot_remote_dir.as_os_str().is_empty() {
        match check_state_dir_writable(&config.snapshot_remote_dir) {
            Ok(()) => println!(
                "  [ok]      {:<10} -> {}",
                "snap remote",
                config.snapshot_remote_dir.display()
            ),
            Err(err) => println!(
                "  [warn]    {:<10} -> {}: {err:#}",
                "snap remote",
                config.snapshot_remote_dir.display()
            ),
        }
    }

    match AuditLog::new(config.audit_log_path()).verify() {
        Ok(report) if report.valid => println!(
            "  [ok]      {:<10} -> valid chain ({} entries)",
            "audit", report.entries
        ),
        Ok(report) => {
            println!(
                "  [FAIL]    {:<10} -> invalid at line {:?}: {:?}",
                "audit", report.first_corrupt_line, report.reason
            );
            failed = true;
        }
        Err(err) => {
            println!("  [FAIL]    {:<10} -> {err:#}", "audit");
            failed = true;
        }
    }

    if failed {
        std::process::exit(1);
    }
    Ok(())
}

/// Locates an executable in `PATH` (no external `which` dependency).
fn find_binary(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if !candidate.is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&candidate).ok()?.permissions().mode();
            if mode & 0o111 == 0 {
                continue;
            }
        }
        return Some(candidate);
    }
    None
}

fn check_state_dir_writable(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("failed to create state dir {}", dir.display()))?;
    let probe = dir.join(".doctor-write-probe");
    std::fs::write(&probe, b"ok")
        .with_context(|| format!("state dir {} is not writable", dir.display()))?;
    let _ = std::fs::remove_file(&probe);
    Ok(())
}
