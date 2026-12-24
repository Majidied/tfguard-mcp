use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, BufWriter};
use uuid::Uuid;

use crate::approval::{ApprovalStore, prompt_tty_approval};
use crate::audit::AuditLog;
use crate::config::{ApprovalMode, Config, GatewayMode};
use crate::executors::{Runner, resolve_and_check_cwd};
use crate::metrics::Metrics;
use crate::policy::PolicyEngine;
use crate::snapshot::SnapshotStore;
use crate::types::{
    AuditEvent, ExecOutput, PolicyAction, PolicyDecision, RiskLevel, ToolKind, ToolRequest,
};

/// The gateway core: policy + approval + snapshot + audit + execution, exposed
/// as four MCP tools over a newline-delimited JSON-RPC 2.0 stdio server.
pub struct Gateway {
    config: Config,
    policy: PolicyEngine,
    approvals: ApprovalStore,
    snapshots: SnapshotStore,
    audit: AuditLog,
    runner: Runner,
    metrics: Metrics,
}

/// Optional per-event fields for [`Gateway::append_audit`], grouped into a
/// struct to keep the argument count within clippy's limit.
#[derive(Default)]
struct AuditExtras {
    approval_id: Option<String>,
    snapshot_id: Option<String>,
    exit_code: Option<i32>,
}

impl Gateway {
    pub fn new(config: Config, runner: Runner) -> Result<Self> {
        Self::with_metrics(config, runner, Metrics::default())
    }

    /// Like [`Gateway::new`] but with an explicit metrics registry, so the
    /// opt-in `--metrics-addr` HTTP server can share the same counters.
    pub fn with_metrics(config: Config, runner: Runner, metrics: Metrics) -> Result<Self> {
        let policy = PolicyEngine::load(
            &config.policy_path,
            config.mode == GatewayMode::ReadOnlyOnly,
            config.opa_enabled,
        )?;
        let remote_dir = (!config.snapshot_remote_dir.as_os_str().is_empty())
            .then(|| config.snapshot_remote_dir.clone());
        Ok(Self {
            approvals: ApprovalStore::new(config.approvals_dir(), config.approval_ttl_secs),
            snapshots: SnapshotStore::with_remote(config.snapshots_dir(), remote_dir),
            audit: AuditLog::new(config.audit_log_path()),
            config,
            policy,
            runner,
            metrics,
        })
    }

    /// Reads one JSON-RPC line and returns the response line, or `None` when
    /// the request is a notification (no response allowed).
    pub async fn handle_jsonrpc_line(&self, line: &str) -> Option<String> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(value) => value,
            Err(err) => {
                eprintln!("tfguard-mcp: parse error: {err}");
                return Some(line_of(&jsonrpc_error(Value::Null, -32700, "Parse error")));
            }
        };
        if !req.is_object() {
            return Some(line_of(&jsonrpc_error(
                Value::Null,
                -32600,
                "Invalid Request",
            )));
        }
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = match req.get("method").and_then(|m| m.as_str()) {
            Some(method) => method.to_string(),
            None => {
                return Some(line_of(&jsonrpc_error(id, -32600, "Invalid Request")));
            }
        };
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        // Notifications (e.g. notifications/initialized) never get a response.
        if method.starts_with("notifications/") {
            return None;
        }

        let response = match method.as_str() {
            "initialize" => ok(
                id,
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "tfguard-mcp", "version": env!("CARGO_PKG_VERSION") },
                }),
            ),
            "ping" => ok(id, json!({})),
            "tools/list" => ok(id, json!({ "tools": tool_definitions() })),
            "tools/call" => {
                let name = match params.get("name").and_then(|v| v.as_str()) {
                    Some(name) => name.to_string(),
                    None => {
                        return Some(line_of(&jsonrpc_error(
                            id,
                            -32602,
                            "Invalid params: missing tool name",
                        )));
                    }
                };
                let arguments = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match self.call_tool(&name, arguments).await {
                    Ok(payload) => ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": payload.to_string() }],
                            "isError": false,
                        }),
                    ),
                    Err(err) => {
                        eprintln!("tfguard-mcp: tool '{name}' failed: {err}");
                        ok(
                            id,
                            json!({
                                "content": [{ "type": "text", "text": format!("error: {err}") }],
                                "isError": true,
                            }),
                        )
                    }
                }
            }
            _other => line_of(&jsonrpc_error(id, -32601, "Method not found")),
        };
        Some(response)
    }

    /// Serves JSON-RPC over stdin/stdout until EOF. Diagnostics go to stderr
    /// only; stdout carries JSON lines exclusively.
    pub async fn serve_stdio(&self) -> Result<()> {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        let mut out = BufWriter::new(tokio::io::stdout());
        while let Some(line) = lines.next_line().await? {
            if let Some(response) = self.handle_jsonrpc_line(&line).await {
                out.write_all(response.as_bytes()).await?;
                out.write_all(b"\n").await?;
                out.flush().await?;
            }
        }
        Ok(())
    }

    /// Dispatches a `tools/call` by name. Returns the tool payload as JSON.
    pub async fn call_tool(&self, name: &str, arguments: Value) -> Result<Value> {
        match name {
            "infra_exec" => self.infra_exec(&arguments).await,
            "infra_check" => self.infra_check(&arguments),
            "infra_list_approvals" => self.infra_list_approvals(),
            "infra_list_snapshots" => self.infra_list_snapshots(),
            other => bail!("unknown tool '{other}'"),
        }
    }

    // -- Tool implementations -------------------------------------------------

    fn infra_check(&self, arguments: &Value) -> Result<Value> {
        let req = parse_tool_request(arguments)?;
        let cwd = resolve_and_check_cwd(req.cwd.as_deref(), &self.config.allowed_cwds)?;
        let decision = self.decide_for(&req, &cwd);
        Ok(json!({
            "risk": decision.risk,
            "read_only": decision.read_only,
            "decision": decision,
        }))
    }

    async fn infra_exec(&self, arguments: &Value) -> Result<Value> {
        let req = parse_tool_request(arguments)?;
        let cwd = resolve_and_check_cwd(req.cwd.as_deref(), &self.config.allowed_cwds)?;
        let decision = self.decide_for(&req, &cwd);

        // Approval gate.
        let verb = first_verb(&req.args).unwrap_or("_");
        match decision.action {
            PolicyAction::Deny => {
                self.metrics.record_denial(req.tool.as_str(), verb);
                let audit_hash = self.append_audit(
                    "denied",
                    &req,
                    &cwd,
                    &decision,
                    AuditExtras {
                        approval_id: req.approval_id.clone(),
                        ..Default::default()
                    },
                )?;
                return Ok(denied_payload(
                    &decision,
                    audit_hash,
                    req.approval_id.clone(),
                    None,
                ));
            }
            PolicyAction::RequireApproval => {
                if let Some(id) = req.approval_id.as_deref() {
                    // Bait-and-switch guard: the approval must match this exact
                    // tool/args/cwd digest.
                    if let Err(err) = self
                        .approvals
                        .verify_approved_for(id, req.tool, &req.args, &cwd)
                    {
                        self.metrics.record_denial(req.tool.as_str(), verb);
                        let audit_hash = self.append_audit(
                            "denied",
                            &req,
                            &cwd,
                            &decision,
                            AuditExtras {
                                approval_id: Some(id.to_string()),
                                ..Default::default()
                            },
                        )?;
                        return Ok(denied_payload(
                            &decision,
                            audit_hash,
                            Some(id.to_string()),
                            Some(err.to_string()),
                        ));
                    }
                } else {
                    match self.config.approval_mode {
                        ApprovalMode::AutoDeny => {
                            self.metrics.record_denial(req.tool.as_str(), verb);
                            let audit_hash = self.append_audit(
                                "denied",
                                &req,
                                &cwd,
                                &decision,
                                AuditExtras::default(),
                            )?;
                            return Ok(denied_payload(&decision, audit_hash, None, None));
                        }
                        ApprovalMode::FileQueue => {
                            self.metrics.record_approval_requested();
                            let record = self.approvals.create_pending(
                                req.tool,
                                req.args.clone(),
                                cwd.clone(),
                                decision.risk,
                                decision.reasons.clone(),
                            )?;
                            let audit_hash = self.append_audit(
                                "approval_requested",
                                &req,
                                &cwd,
                                &decision,
                                AuditExtras {
                                    approval_id: Some(record.id.clone()),
                                    ..Default::default()
                                },
                            )?;
                            return Ok(json!({
                                "status": "pending_approval",
                                "risk": decision.risk,
                                "decision": decision,
                                "approval_id": record.id,
                                "hint": format!("tfguard-mcp approve --id {}", record.id),
                                "audit_hash": audit_hash,
                            }));
                        }
                        ApprovalMode::Tty => {
                            let granted = prompt_tty_approval(
                                req.tool,
                                &req.args,
                                decision.risk,
                                &decision.reasons,
                            )?;
                            if !granted {
                                self.metrics.record_denial(req.tool.as_str(), verb);
                                let audit_hash = self.append_audit(
                                    "denied",
                                    &req,
                                    &cwd,
                                    &decision,
                                    AuditExtras::default(),
                                )?;
                                return Ok(denied_payload(&decision, audit_hash, None, None));
                            }
                        }
                    }
                }
            }
            PolicyAction::Allow => {}
        }

        // Snapshot before any mutating execution (best effort only).
        let snapshot_id = if !decision.read_only {
            self.capture_snapshot(&req, &cwd)
        } else {
            None
        };

        // One approval = one execution: consume before running.
        if let Some(id) = req.approval_id.as_deref() {
            self.approvals
                .consume(id)
                .with_context(|| format!("failed to consume approval '{id}' after verification"))?;
            self.metrics.record_approval_consumed();
        }

        // Execute through the runner (argv only, no shell).
        let timeout = Duration::from_secs(self.config.command_timeout_secs);
        let started = Instant::now();
        let run_result = self
            .runner
            .run(
                req.tool.as_str(),
                &req.args,
                &cwd,
                timeout,
                self.config.max_output_bytes,
            )
            .await;
        self.metrics
            .observe_exec(req.tool.as_str(), started.elapsed());
        let outcome = match &run_result {
            Ok(out) if out.exit_code == 0 => "success",
            Ok(_) => "failed",
            Err(_) => "error",
        };
        self.metrics.record_exec(req.tool.as_str(), outcome);

        // Opt-in auto-rollback: when a `kubectl apply -f FILE` fails (non-zero
        // exit, spawn error, or timeout) and a pre-execution snapshot exists,
        // restore it. Never applies to terraform (state drift risk); helm and
        // kustomize mutations capture no snapshot, so they never roll back.
        let mut auto_rollback = None;
        let failed = match &run_result {
            Ok(out) => out.exit_code != 0,
            Err(_) => true,
        };
        if failed
            && self.config.auto_rollback
            && snapshot_id.is_some()
            && req.tool == ToolKind::Kubectl
            && first_verb(&req.args) == Some("apply")
        {
            let id = snapshot_id
                .as_deref()
                .expect("snapshot_id checked just above");
            auto_rollback =
                Some(self.auto_rollback_restore(id, &req, &cwd, &decision, &run_result)?);
        }

        match run_result {
            Ok(out) => {
                let audit_hash = self.append_audit(
                    "executed",
                    &req,
                    &cwd,
                    &decision,
                    AuditExtras {
                        approval_id: req.approval_id.clone(),
                        snapshot_id: snapshot_id.clone(),
                        exit_code: Some(out.exit_code),
                    },
                )?;
                let mut payload = json!({
                    "status": "executed",
                    "risk": decision.risk,
                    "decision": decision,
                    "approval_id": req.approval_id,
                    "snapshot_id": snapshot_id,
                    "exit_code": out.exit_code,
                    "stdout": out.stdout,
                    "stderr": out.stderr,
                    "truncated": out.truncated,
                    "audit_hash": audit_hash,
                });
                if let Some(rollback) = auto_rollback {
                    payload["auto_rollback"] = rollback;
                }
                Ok(payload)
            }
            Err(err) => {
                let audit_hash = self.append_audit(
                    "error",
                    &req,
                    &cwd,
                    &decision,
                    AuditExtras {
                        approval_id: req.approval_id.clone(),
                        snapshot_id: snapshot_id.clone(),
                        ..Default::default()
                    },
                )?;
                let mut payload = json!({
                    "status": "error",
                    "risk": decision.risk,
                    "decision": decision,
                    "approval_id": req.approval_id,
                    "snapshot_id": snapshot_id,
                    "error": err.to_string(),
                    "audit_hash": audit_hash,
                });
                if let Some(rollback) = auto_rollback {
                    payload["auto_rollback"] = rollback;
                }
                Ok(payload)
            }
        }
    }

    /// Restores `snapshot_id` after a failed `kubectl apply` and audits the
    /// outcome. Returns the `auto_rollback` payload fragment.
    fn auto_rollback_restore(
        &self,
        snapshot_id: &str,
        req: &ToolRequest,
        cwd: &Path,
        decision: &PolicyDecision,
        run_result: &Result<ExecOutput>,
    ) -> Result<Value> {
        let exit_code = run_result.as_ref().ok().map(|out| out.exit_code);
        match self.snapshots.restore_file(snapshot_id) {
            Ok(meta) => {
                self.metrics.record_auto_rollback("restored");
                let audit_hash = self.append_audit(
                    "auto_rollback",
                    req,
                    cwd,
                    decision,
                    AuditExtras {
                        approval_id: req.approval_id.clone(),
                        snapshot_id: Some(snapshot_id.to_string()),
                        exit_code,
                    },
                )?;
                eprintln!(
                    "tfguard-mcp: auto-rollback restored {} from snapshot {snapshot_id}",
                    meta.restore_target.display()
                );
                Ok(json!({
                    "status": "restored",
                    "snapshot_id": snapshot_id,
                    "restore_target": meta.restore_target.display().to_string(),
                    "audit_hash": audit_hash,
                }))
            }
            Err(err) => {
                self.metrics.record_auto_rollback("failed");
                eprintln!("tfguard-mcp: auto-rollback failed (best effort): {err:#}");
                let audit_hash = self.append_audit(
                    "auto_rollback_error",
                    req,
                    cwd,
                    decision,
                    AuditExtras {
                        approval_id: req.approval_id.clone(),
                        snapshot_id: Some(snapshot_id.to_string()),
                        exit_code,
                    },
                )?;
                Ok(json!({
                    "status": "failed",
                    "snapshot_id": snapshot_id,
                    "error": err.to_string(),
                    "audit_hash": audit_hash,
                }))
            }
        }
    }

    fn infra_list_approvals(&self) -> Result<Value> {
        Ok(json!({ "approvals": self.approvals.list()? }))
    }

    fn infra_list_snapshots(&self) -> Result<Value> {
        Ok(json!({ "snapshots": self.snapshots.list()? }))
    }

    // -- Internal helpers ----------------------------------------------------

    /// Allowlist check + policy evaluation. `cwd` must already be resolved and
    /// checked by `resolve_and_check_cwd`; the policy engine uses it only to
    /// locate content-rule targets referenced by the command.
    fn decide_for(&self, req: &ToolRequest, cwd: &Path) -> PolicyDecision {
        if !self
            .config
            .allowed_tools
            .iter()
            .any(|tool| tool == req.tool.as_str())
        {
            return PolicyDecision {
                action: PolicyAction::Deny,
                risk: RiskLevel::Critical,
                read_only: false,
                rule_ids: vec!["tool-not-allowlisted".to_string()],
                reasons: vec![format!(
                    "tool '{}' is not in config.allowed_tools",
                    req.tool.as_str()
                )],
                suggested_fix: None,
            };
        }
        self.policy.evaluate(req, cwd)
    }

    /// Best-effort rollback capture before mutating commands.
    fn capture_snapshot(&self, req: &ToolRequest, cwd: &Path) -> Option<String> {
        let verb = first_verb(&req.args)?;
        match req.tool {
            ToolKind::Kubectl if verb == "apply" => {
                let file = flag_value(&req.args, &["-f", "--file", "--filename"])?;
                let path = resolve_referenced_path(&file, cwd);
                if !path.is_file() {
                    return None;
                }
                match self.snapshots.save_file_backup(
                    ToolKind::Kubectl,
                    &path,
                    &format!("kubectl apply -f {file}"),
                ) {
                    Ok(meta) => {
                        self.metrics.record_snapshot_save("file");
                        Some(meta.id)
                    }
                    Err(err) => {
                        eprintln!("tfguard-mcp: snapshot skipped (best effort): {err}");
                        None
                    }
                }
            }
            ToolKind::Terraform if verb == "apply" => {
                let tfstate = cwd.join("terraform.tfstate");
                if !tfstate.is_file() {
                    return None;
                }
                match self.snapshots.save_file_backup(
                    ToolKind::Terraform,
                    &tfstate,
                    "terraform.tfstate before apply",
                ) {
                    Ok(meta) => {
                        self.metrics.record_snapshot_save("file");
                        Some(meta.id)
                    }
                    Err(err) => {
                        eprintln!("tfguard-mcp: snapshot skipped (best effort): {err}");
                        None
                    }
                }
            }
            _ => None,
        }
    }

    /// Appends one hash-chained audit event and returns its hash.
    fn append_audit(
        &self,
        event_type: &str,
        req: &ToolRequest,
        cwd: &Path,
        decision: &PolicyDecision,
        extras: AuditExtras,
    ) -> Result<String> {
        let event = AuditEvent {
            timestamp: Utc::now(),
            request_id: Uuid::new_v4().simple().to_string(),
            event_type: event_type.to_string(),
            tool: req.tool.as_str().to_string(),
            args: req.args.clone(),
            cwd: cwd.display().to_string(),
            decision: decision.action,
            risk: decision.risk,
            rule_ids: decision.rule_ids.clone(),
            approval_id: extras.approval_id,
            snapshot_id: extras.snapshot_id,
            exit_code: extras.exit_code,
            prev_hash: String::new(),
            hash: String::new(),
        };
        let sealed = self.audit.append(event)?;
        Ok(sealed.hash)
    }
}

/// Parses the shared `{tool, args, cwd?, approval_id?}` argument shape.
fn parse_tool_request(arguments: &Value) -> Result<ToolRequest> {
    let tool_str = arguments
        .get("tool")
        .and_then(|v| v.as_str())
        .context("missing 'tool' argument")?;
    let tool = ToolKind::parse(tool_str)?;
    let args = arguments
        .get("args")
        .and_then(|v| v.as_array())
        .context("missing 'args' array argument")?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_string)
                .context("args entries must be strings")
        })
        .collect::<Result<Vec<String>>>()?;
    let cwd = match arguments.get("cwd") {
        None | Some(Value::Null) => None,
        Some(value) => Some(PathBuf::from(
            value.as_str().context("cwd must be a string")?,
        )),
    };
    let approval_id = match arguments.get("approval_id") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_str()
                .context("approval_id must be a string")?
                .to_string(),
        ),
    };
    Ok(ToolRequest {
        tool,
        args,
        cwd,
        approval_id,
    })
}

fn first_verb(args: &[String]) -> Option<&str> {
    args.iter()
        .find(|arg| !arg.starts_with('-'))
        .map(String::as_str)
}

fn flag_value(args: &[String], flags: &[&str]) -> Option<String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if flags.contains(&arg.as_str())
            && let Some(value) = iter.next()
        {
            return Some(value.clone());
        }
    }
    None
}

fn resolve_referenced_path(file: &str, cwd: &Path) -> PathBuf {
    if file.starts_with('/') {
        PathBuf::from(file)
    } else {
        cwd.join(file)
    }
}

fn denied_payload(
    decision: &PolicyDecision,
    audit_hash: String,
    approval_id: Option<String>,
    reason: Option<String>,
) -> Value {
    let mut payload = json!({
        "status": "denied",
        "risk": decision.risk,
        "decision": decision,
        "approval_id": approval_id,
        "audit_hash": audit_hash,
    });
    if let Some(reason) = reason {
        payload["reason"] = json!(reason);
    }
    payload
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "infra_exec",
            "description": "Execute an allowlisted kubectl/terraform/docker/helm/kustomize command through policy, approval, snapshot and audit gates.",
            "inputSchema": {
                "type": "object",
                "required": ["tool", "args"],
                "properties": {
                    "tool": { "type": "string", "enum": ["kubectl", "terraform", "docker", "helm", "kustomize"] },
                    "args": { "type": "array", "items": { "type": "string" } },
                    "cwd": { "type": "string", "description": "Working directory (optional; defaults to the current directory)" },
                    "approval_id": { "type": "string", "description": "Pre-approved approval id for a command that requires approval" }
                }
            }
        },
        {
            "name": "infra_check",
            "description": "Evaluate policy and risk for a proposed command without executing it.",
            "inputSchema": {
                "type": "object",
                "required": ["tool", "args"],
                "properties": {
                    "tool": { "type": "string", "enum": ["kubectl", "terraform", "docker", "helm", "kustomize"] },
                    "args": { "type": "array", "items": { "type": "string" } },
                    "cwd": { "type": "string", "description": "Working directory (optional)" }
                }
            }
        },
        {
            "name": "infra_list_approvals",
            "description": "Return pending and resolved approval requests.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "infra_list_snapshots",
            "description": "Return saved rollback snapshots.",
            "inputSchema": { "type": "object", "properties": {} }
        }
    ])
}

fn ok(id: Value, result: Value) -> String {
    line_of(&json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

fn jsonrpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

fn line_of(value: &Value) -> String {
    serde_json::to_string(value).expect("JSON-RPC message must serialize")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executors::MockOutcome;

    /// Gateway backed by a temp state dir and a copy of the default policy.
    /// `allowed_cwds` is pinned to the temp dir so content scans never depend
    /// on repository contents; requests must pass `cwd` explicitly.
    fn test_gateway(runner: Runner) -> (tempfile::TempDir, Gateway) {
        let tmp = tempfile::tempdir().unwrap();
        let policy_path = tmp.path().join("policy.toml");
        std::fs::copy("policies/default.toml", &policy_path).expect("copy default policy");
        let config = Config {
            policy_path,
            state_dir: tmp.path().join("state"),
            allowed_cwds: vec![tmp.path().to_path_buf()],
            ..Config::default()
        };
        let gateway = Gateway::new(config, runner).unwrap();
        (tmp, gateway)
    }

    /// Builds a tools/call request line with `cwd` pinned to `tmp`.
    fn call_line(id: i64, name: &str, mut arguments: Value, tmp: &Path) -> String {
        arguments["cwd"] = json!(tmp.display().to_string());
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments },
        })
        .to_string()
    }

    #[tokio::test]
    async fn initialize_returns_protocol_and_tools_capability() {
        let (_tmp, gateway) = test_gateway(Runner::mock(vec![]));
        let resp = gateway
            .handle_jsonrpc_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
            .await
            .unwrap();
        let value: Value = serde_json::from_str(&resp).unwrap();
        assert_eq!(value["jsonrpc"], "2.0");
        assert_eq!(value["id"], 1);
        assert_eq!(value["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(value["result"]["capabilities"]["tools"], json!({}));
        assert_eq!(value["result"]["serverInfo"]["name"], "tfguard-mcp");
        assert_eq!(value["result"]["serverInfo"]["version"], "0.1.0");
    }

    #[tokio::test]
    async fn notification_returns_none() {
        let (_tmp, gateway) = test_gateway(Runner::mock(vec![]));
        let resp = gateway
            .handle_jsonrpc_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .await;
        assert!(resp.is_none());
    }

    #[tokio::test]
    async fn tools_list_exposes_4_tools() {
        let (_tmp, gateway) = test_gateway(Runner::mock(vec![]));
        let resp = gateway
            .handle_jsonrpc_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
            .await
            .unwrap();
        let value: Value = serde_json::from_str(&resp).unwrap();
        let tools = value["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 4);
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            vec![
                "infra_exec",
                "infra_check",
                "infra_list_approvals",
                "infra_list_snapshots"
            ]
        );
        for tool in tools {
            assert_eq!(tool["inputSchema"]["type"], "object");
        }
    }

    #[tokio::test]
    async fn unknown_method_returns_32601() {
        let (_tmp, gateway) = test_gateway(Runner::mock(vec![]));
        let resp = gateway
            .handle_jsonrpc_line(r#"{"jsonrpc":"2.0","id":9,"method":"bogus/method"}"#)
            .await
            .unwrap();
        let value: Value = serde_json::from_str(&resp).unwrap();
        assert_eq!(value["error"]["code"], -32601);
        assert_eq!(value["error"]["message"], "Method not found");
        assert_eq!(value["id"], 9);
    }

    #[tokio::test]
    async fn infra_check_returns_decision_without_running() {
        // Mock runner holds one outcome; if the gateway ran anything it would
        // be consumed.
        let runner = Runner::mock(vec![MockOutcome {
            stdout: "SHOULD_NOT_RUN".to_string(),
            stderr: String::new(),
            exit_code: 0,
        }]);
        let (tmp, gateway) = test_gateway(runner);
        let line = call_line(
            3,
            "infra_check",
            json!({ "tool": "kubectl", "args": ["get", "pods"] }),
            tmp.path(),
        );
        let resp = gateway.handle_jsonrpc_line(&line).await.unwrap();
        let value: Value = serde_json::from_str(&resp).unwrap();
        assert_eq!(value["result"]["isError"], false);
        let text = value["result"]["content"][0]["text"].as_str().unwrap();
        let payload: Value = serde_json::from_str(text).unwrap();
        assert_eq!(payload["risk"], "low");
        assert_eq!(payload["read_only"], true);
        assert_eq!(payload["decision"]["action"], "allow");

        // Runner untouched: canned outcome still queued.
        if let Runner::Mock(queue) = &gateway.runner {
            assert_eq!(queue.lock().unwrap().len(), 1);
        } else {
            panic!("expected mock runner");
        }
    }

    #[tokio::test]
    async fn infra_exec_denied_writes_audit_log() {
        let (tmp, gateway) = test_gateway(Runner::mock(vec![]));
        let line = call_line(
            4,
            "infra_exec",
            json!({ "tool": "kubectl", "args": ["delete", "namespace", "prod"] }),
            tmp.path(),
        );
        let resp = gateway.handle_jsonrpc_line(&line).await.unwrap();
        let value: Value = serde_json::from_str(&resp).unwrap();
        assert_eq!(value["result"]["isError"], false);
        let text = value["result"]["content"][0]["text"].as_str().unwrap();
        let payload: Value = serde_json::from_str(text).unwrap();
        assert_eq!(payload["status"], "denied");
        assert_eq!(payload["risk"], "critical");
        assert_eq!(payload["audit_hash"].as_str().unwrap().len(), 64);

        // Audit log exists, has exactly one chained "denied" event.
        let audit_path = gateway.config.audit_log_path();
        assert!(audit_path.is_file());
        let report = AuditLog::new(audit_path.clone()).verify().unwrap();
        assert!(report.valid, "audit chain invalid: {:?}", report.reason);
        assert_eq!(report.entries, 1);
        let text = std::fs::read_to_string(&audit_path).unwrap();
        let event: Value = serde_json::from_str(text.trim()).unwrap();
        assert_eq!(event["event_type"], "denied");
        assert_eq!(event["decision"], "deny");
        assert_eq!(event["tool"], "kubectl");
    }
}
