use std::collections::HashSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::types::{PolicyAction, PolicyDecision, RiskLevel, ToolKind, ToolRequest};

/// Per-file cap for content inspection (256 KB).
const FILE_SCAN_CAP: u64 = 256 * 1024;
/// Cap on `*.tf` files scanned directly inside cwd for terraform plan/apply.
const TF_FILE_CAP: usize = 20;

#[derive(Debug, Clone, Deserialize)]
pub struct CommandRule {
    pub id: String,
    pub tool: ToolKind,
    pub action: PolicyAction,
    pub risk: RiskLevel,
    #[serde(default)]
    pub match_subcommand: Option<Vec<String>>,
    #[serde(default)]
    pub match_any_arg: Option<Vec<String>>,
    pub reason: String,
    #[serde(default)]
    pub suggested_fix: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ContentRule {
    pub id: String,
    pub tool: ToolKind,
    pub action: PolicyAction,
    pub risk: RiskLevel,
    pub pattern: String,
    pub reason: String,
    #[serde(default)]
    pub suggested_fix: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PolicyFile {
    pub version: u32,
    #[serde(default)]
    pub rules: Vec<CommandRule>,
    #[serde(default)]
    pub content_rules: Vec<ContentRule>,
}

/// One matched rule (command or content), normalized for strictest-wins merging.
#[derive(Debug, Clone)]
struct RuleHit {
    id: String,
    action: PolicyAction,
    risk: RiskLevel,
    reason: String,
    suggested_fix: Option<String>,
}

fn action_rank(action: PolicyAction) -> u8 {
    match action {
        PolicyAction::Allow => 0,
        PolicyAction::RequireApproval => 1,
        PolicyAction::Deny => 2,
    }
}

/// True when `name` resolves to an executable file on `PATH`.
fn binary_in_path(name: &str) -> bool {
    let Ok(path_var) = std::env::var("PATH") else {
        return false;
    };
    path_var.split(':').any(|dir| {
        !dir.is_empty() && {
            let candidate = Path::new(dir).join(name);
            candidate.is_file() && is_executable(&candidate)
        }
    })
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|meta| meta.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(_path: &Path) -> bool {
    true
}

/// Read at most `FILE_SCAN_CAP` bytes; lossy UTF-8 conversion.
fn read_file_capped(path: &Path) -> std::io::Result<String> {
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(FILE_SCAN_CAP).read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

pub struct PolicyEngine {
    policy: PolicyFile,
    read_only_only: bool,
    opa_enabled: bool,
    /// Loaded policy file path; used only by the optional OPA hook to locate
    /// a sibling `policy.rego`.
    policy_path: PathBuf,
}

impl PolicyEngine {
    /// Loads and parses the policy file. Fails if the file is missing or the
    /// TOML is invalid (fail closed).
    pub fn load(path: &Path, read_only_only: bool, opa_enabled: bool) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read policy file {}", path.display()))?;
        let policy: PolicyFile = toml::from_str(&text)
            .with_context(|| format!("failed to parse policy file {}", path.display()))?;
        Ok(Self {
            policy,
            read_only_only,
            opa_enabled,
            policy_path: path.to_path_buf(),
        })
    }

    /// Built-in read-only classification per tool.
    pub fn classify_read_only(tool: ToolKind, args: &[String]) -> bool {
        let non_flags: Vec<&str> = args
            .iter()
            .map(String::as_str)
            .filter(|arg| !arg.starts_with('-'))
            .collect();
        let Some(first) = non_flags.first() else {
            return false;
        };
        match tool {
            ToolKind::Kubectl => matches!(
                *first,
                "get"
                    | "describe"
                    | "logs"
                    | "explain"
                    | "api-resources"
                    | "api-versions"
                    | "version"
                    | "cluster-info"
                    | "top"
                    | "diff"
            ),
            ToolKind::Terraform => match *first {
                // `fmt` is read-only only with `-check`; bare `fmt` rewrites files.
                "fmt" => args.iter().any(|arg| arg == "-check" || arg == "--check"),
                "version" | "validate" | "show" | "output" | "providers" | "graph" | "plan" => true,
                _ => false,
            },
            ToolKind::Docker => match *first {
                "ps" | "images" | "inspect" | "logs" | "stats" | "info" | "version" => true,
                "network" | "volume" => matches!(
                    non_flags.get(1),
                    Some(second) if matches!(*second, "ls" | "inspect")
                ),
                _ => false,
            },
            ToolKind::Helm => matches!(
                *first,
                "list" | "status" | "get" | "history" | "template" | "show" | "lint" | "search"
            ),
            // Only `build` is read-only; everything else (cfg subcommands,
            // create) can rewrite files or state and stays a mutation.
            ToolKind::Kustomize => *first == "build",
        }
    }

    /// Classifies a request into a [`PolicyDecision`]: strictest wins across
    /// command rules + content rules, default-deny for unknown mutations,
    /// `read_only_only` override, and terraform `-auto-approve` elevation.
    pub fn evaluate(&self, req: &ToolRequest, cwd: &Path) -> PolicyDecision {
        let read_only = Self::classify_read_only(req.tool, &req.args);
        let subcommand = req
            .args
            .iter()
            .find(|arg| !arg.starts_with('-'))
            .map(|arg| arg.to_lowercase());

        let mut hits: Vec<RuleHit> = Vec::new();

        // 1. Command rules.
        for rule in &self.policy.rules {
            if rule.tool != req.tool {
                continue;
            }
            if let Some(subcommands) = &rule.match_subcommand {
                let matched = subcommand
                    .as_deref()
                    .is_some_and(|sc| subcommands.iter().any(|candidate| candidate == sc));
                if !matched {
                    continue;
                }
            }
            if let Some(patterns) = &rule.match_any_arg {
                let matched = req.args.iter().any(|arg| {
                    patterns
                        .iter()
                        .any(|pattern| arg.contains(pattern.as_str()))
                });
                if !matched {
                    continue;
                }
            }
            hits.push(RuleHit {
                id: rule.id.clone(),
                action: rule.action,
                risk: rule.risk,
                reason: rule.reason.clone(),
                suggested_fix: rule.suggested_fix.clone(),
            });
        }

        // 2. Content rules: scan files referenced by the command.
        for path in self.files_to_scan(req, &subcommand, cwd) {
            match read_file_capped(&path) {
                Ok(content) => {
                    for rule in &self.policy.content_rules {
                        if rule.tool != req.tool {
                            continue;
                        }
                        if content.contains(rule.pattern.as_str()) {
                            hits.push(RuleHit {
                                id: rule.id.clone(),
                                action: rule.action,
                                risk: rule.risk,
                                reason: format!("{} (found in {})", rule.reason, path.display()),
                                suggested_fix: rule.suggested_fix.clone(),
                            });
                        }
                    }
                }
                Err(err) => {
                    // Fail closed: referenced file exists in the request but cannot be inspected.
                    hits.push(RuleHit {
                        id: "content-file-unreadable".to_string(),
                        action: PolicyAction::Deny,
                        risk: RiskLevel::Critical,
                        reason: format!(
                            "cannot read referenced file {} for content inspection: {err}",
                            path.display()
                        ),
                        suggested_fix: None,
                    });
                }
            }
        }

        // 3. Merge by strictest wins: Deny > RequireApproval > Allow, highest risk.
        let mut action = PolicyAction::Allow;
        let mut risk = RiskLevel::Low;
        let mut rule_ids: Vec<String> = Vec::new();
        let mut reasons: Vec<String> = Vec::new();
        let mut suggested_fix: Option<String> = None;

        for hit in &hits {
            if action_rank(hit.action) > action_rank(action) {
                action = hit.action;
            }
            if hit.risk > risk {
                risk = hit.risk;
            }
            if suggested_fix.is_none() {
                suggested_fix = hit.suggested_fix.clone();
            }
            rule_ids.push(hit.id.clone());
            reasons.push(hit.reason.clone());
        }

        // 4. No rule matched: read-only allowed, otherwise default deny.
        if hits.is_empty() {
            if read_only {
                // Allow / Low with no rule ids.
            } else {
                action = PolicyAction::Deny;
                risk = RiskLevel::Critical;
                rule_ids.push("default-deny-unknown-mutation".to_string());
                reasons.push(
                    "no policy rule matched this request; unknown mutations are denied by default"
                        .to_string(),
                );
                suggested_fix = Some(
                    "Add an explicit rule in the policy file, or run a read-only command."
                        .to_string(),
                );
            }
        }

        // 5. read_only_only mode blocks every mutating command.
        if self.read_only_only && !read_only {
            action = PolicyAction::Deny;
            if !rule_ids.iter().any(|id| id == "mode-read-only-only") {
                rule_ids.push("mode-read-only-only".to_string());
                reasons.push("read_only_only mode blocks all mutating commands".to_string());
            }
        }

        // 6. terraform -auto-approve is always denied.
        if req.tool == ToolKind::Terraform
            && req.args.iter().any(|arg| arg == "-auto-approve")
            && action != PolicyAction::Deny
        {
            action = PolicyAction::Deny;
            risk = RiskLevel::Critical;
            rule_ids.push("deny-tf-auto-approve".to_string());
            reasons.push(
                "terraform -auto-approve is never allowed; review plan output manually".to_string(),
            );
            suggested_fix =
                Some("Run `terraform plan` without -auto-approve and review it.".to_string());
        }

        let mut seen = HashSet::new();
        rule_ids.retain(|id| seen.insert(id.clone()));

        let mut decision = PolicyDecision {
            action,
            risk,
            read_only,
            rule_ids,
            reasons,
            suggested_fix,
        };
        decision = self.check_opa_optional(req, cwd, decision);
        decision
    }

    /// Files referenced by the request that content rules should scan.
    fn files_to_scan(
        &self,
        req: &ToolRequest,
        subcommand: &Option<String>,
        cwd: &Path,
    ) -> Vec<PathBuf> {
        match req.tool {
            ToolKind::Kubectl => {
                let mut files = Vec::new();
                let mut index = 0;
                while index < req.args.len() {
                    let arg = &req.args[index];
                    let mut referenced: Option<&str> = None;
                    if arg == "-f" || arg == "--filename" {
                        referenced = req.args.get(index + 1).map(String::as_str);
                        index += 1;
                    } else if let Some(rest) = arg.strip_prefix("--filename=") {
                        referenced = Some(rest);
                    } else if arg.starts_with("-f") && arg.len() > 2 && !arg.starts_with("--") {
                        referenced = Some(&arg[2..]);
                    }
                    if let Some(file) = referenced {
                        // Skip stdin and URLs; they are not local files to inspect.
                        if file != "-"
                            && !file.starts_with("http://")
                            && !file.starts_with("https://")
                        {
                            let path = if file.starts_with('/') {
                                PathBuf::from(file)
                            } else {
                                cwd.join(file)
                            };
                            files.push(path);
                        }
                    }
                    index += 1;
                }
                files
            }
            ToolKind::Helm => {
                // Content rules may scan values files referenced by install/upgrade.
                let mut files = Vec::new();
                let mut index = 0;
                while index < req.args.len() {
                    let arg = &req.args[index];
                    let mut referenced: Option<&str> = None;
                    if arg == "-f" || arg == "--values" {
                        referenced = req.args.get(index + 1).map(String::as_str);
                        index += 1;
                    } else if let Some(rest) = arg.strip_prefix("--values=") {
                        referenced = Some(rest);
                    } else if arg.starts_with("-f") && arg.len() > 2 && !arg.starts_with("--") {
                        referenced = Some(&arg[2..]);
                    }
                    if let Some(file) = referenced {
                        // Skip stdin and URLs; they are not local files to inspect.
                        if file != "-"
                            && !file.starts_with("http://")
                            && !file.starts_with("https://")
                        {
                            let path = if file.starts_with('/') {
                                PathBuf::from(file)
                            } else {
                                cwd.join(file)
                            };
                            files.push(path);
                        }
                    }
                    index += 1;
                }
                files
            }
            ToolKind::Terraform
                if matches!(subcommand.as_deref(), Some("plan") | Some("apply")) =>
            {
                let mut tf_files: Vec<PathBuf> = Vec::new();
                if let Ok(entries) = std::fs::read_dir(cwd) {
                    let mut paths: Vec<PathBuf> = entries
                        .flatten()
                        .map(|entry| entry.path())
                        .filter(|path| {
                            path.is_file()
                                && path
                                    .extension()
                                    .is_some_and(|ext| ext.to_str() == Some("tf"))
                        })
                        .collect();
                    paths.sort();
                    tf_files = paths.into_iter().take(TF_FILE_CAP).collect();
                }
                tf_files
            }
            _ => Vec::new(),
        }
    }

    /// Optional OPA hook (default off: zero external dependency). Runs
    /// `opa eval` only when enabled, `opa` exists in `PATH`, and `policy.rego`
    /// sits next to the loaded policy file. Fails closed on eval errors.
    fn check_opa_optional(
        &self,
        req: &ToolRequest,
        cwd: &Path,
        mut decision: PolicyDecision,
    ) -> PolicyDecision {
        if !self.opa_enabled {
            return decision;
        }
        let Some(rego_path) = self.policy_path.parent().map(|dir| dir.join("policy.rego")) else {
            return decision;
        };
        if !rego_path.is_file() || !binary_in_path("opa") {
            return decision;
        }

        let input = serde_json::json!({
            "tool": req.tool,
            "args": req.args,
            "cwd": cwd.display().to_string(),
        });
        match Self::run_opa_eval(&rego_path, &input) {
            Ok(verdict) if verdict == "true" => {
                decision.action = PolicyAction::Deny;
                decision.risk = RiskLevel::Critical;
                decision.rule_ids.push("opa-eval-deny".to_string());
                decision
                    .reasons
                    .push("OPA policy evaluation denied this request".to_string());
            }
            Ok(_) => {}
            Err(err) => {
                decision.action = PolicyAction::Deny;
                decision.risk = RiskLevel::Critical;
                decision.rule_ids.push("opa-eval-failed".to_string());
                decision
                    .reasons
                    .push(format!("OPA evaluation failed; failing closed: {err}"));
            }
        }
        decision
    }

    /// Runs `opa eval` with the request as JSON input on stdin.
    fn run_opa_eval(rego_path: &Path, input: &serde_json::Value) -> Result<String> {
        let mut child = Command::new("opa")
            .args(["eval", "--format", "raw", "-d"])
            .arg(rego_path)
            .args(["-i", "-", "data.tfguard.deny"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("failed to spawn opa")?;
        {
            let mut stdin = child.stdin.take().context("failed to open opa stdin")?;
            stdin
                .write_all(input.to_string().as_bytes())
                .context("failed to write opa input")?;
        }
        let output = child.wait_with_output().context("failed to run opa eval")?;
        if !output.status.success() {
            bail!(
                "opa eval failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ToolRequest;

    fn default_engine() -> PolicyEngine {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/default.toml");
        PolicyEngine::load(&path, false, false).unwrap()
    }

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| item.to_string()).collect()
    }

    fn req(tool: ToolKind, items: &[&str]) -> ToolRequest {
        ToolRequest {
            tool,
            args: args(items),
            cwd: None,
            approval_id: None,
        }
    }

    #[test]
    fn kubectl_get_pods_allowed_readonly() {
        let engine = default_engine();
        let tmp = tempfile::tempdir().unwrap();
        let decision = engine.evaluate(&req(ToolKind::Kubectl, &["get", "pods"]), tmp.path());
        assert_eq!(decision.action, PolicyAction::Allow);
        assert_eq!(decision.risk, RiskLevel::Low);
        assert!(decision.read_only);
        assert!(PolicyEngine::classify_read_only(
            ToolKind::Kubectl,
            &args(&["get", "pods"])
        ));
    }

    #[test]
    fn kubectl_delete_namespace_denied() {
        let engine = default_engine();
        let tmp = tempfile::tempdir().unwrap();
        let decision = engine.evaluate(
            &req(ToolKind::Kubectl, &["delete", "namespace", "prod"]),
            tmp.path(),
        );
        assert_eq!(decision.action, PolicyAction::Deny);
        assert_eq!(decision.risk, RiskLevel::Critical);
        assert!(
            decision
                .rule_ids
                .contains(&"deny-kubectl-delete-namespace".to_string())
        );
    }

    #[test]
    fn terraform_destroy_denied() {
        let engine = default_engine();
        let tmp = tempfile::tempdir().unwrap();
        let decision = engine.evaluate(&req(ToolKind::Terraform, &["destroy"]), tmp.path());
        assert_eq!(decision.action, PolicyAction::Deny);
        assert_eq!(decision.risk, RiskLevel::Critical);
        assert!(
            decision
                .rule_ids
                .contains(&"deny-tf-destroy-auto".to_string())
        );
    }

    #[test]
    fn terraform_apply_requires_approval() {
        let engine = default_engine();
        let tmp = tempfile::tempdir().unwrap();
        let decision = engine.evaluate(&req(ToolKind::Terraform, &["apply"]), tmp.path());
        assert_eq!(decision.action, PolicyAction::RequireApproval);
        assert_eq!(decision.risk, RiskLevel::High);
        assert!(decision.rule_ids.contains(&"approve-tf-apply".to_string()));
        assert!(!decision.read_only);
    }

    #[test]
    fn terraform_apply_auto_approve_denied() {
        let engine = default_engine();
        let tmp = tempfile::tempdir().unwrap();
        let decision = engine.evaluate(
            &req(ToolKind::Terraform, &["apply", "-auto-approve"]),
            tmp.path(),
        );
        assert_eq!(decision.action, PolicyAction::Deny);
        assert!(
            decision
                .rule_ids
                .contains(&"deny-tf-auto-approve".to_string())
        );
    }

    #[test]
    fn terraform_open_cidr_content_rule_denied() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("main.tf"),
            "resource \"aws_security_group\" \"open\" {\n  ingress {\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n",
        )
        .unwrap();
        let engine = default_engine();
        // `plan` is read-only at the command level, but the content rule denies.
        let decision = engine.evaluate(&req(ToolKind::Terraform, &["plan"]), tmp.path());
        assert_eq!(decision.action, PolicyAction::Deny);
        assert_eq!(decision.risk, RiskLevel::Critical);
        assert!(
            decision
                .rule_ids
                .contains(&"deny-open-ssh-cidr".to_string())
        );
    }

    #[test]
    fn docker_privileged_denied() {
        let engine = default_engine();
        let tmp = tempfile::tempdir().unwrap();
        let decision = engine.evaluate(
            &req(ToolKind::Docker, &["run", "--privileged", "nginx"]),
            tmp.path(),
        );
        assert_eq!(decision.action, PolicyAction::Deny);
        assert_eq!(decision.risk, RiskLevel::Critical);
        assert!(
            decision
                .rule_ids
                .contains(&"deny-docker-privileged".to_string())
        );
    }

    #[test]
    fn unknown_subcommand_defaults_to_deny() {
        let engine = default_engine();
        let tmp = tempfile::tempdir().unwrap();
        let decision = engine.evaluate(
            &req(ToolKind::Kubectl, &["frobnicate", "things"]),
            tmp.path(),
        );
        assert_eq!(decision.action, PolicyAction::Deny);
        assert_eq!(decision.risk, RiskLevel::Critical);
        assert!(
            decision
                .rule_ids
                .contains(&"default-deny-unknown-mutation".to_string())
        );
    }

    #[test]
    fn read_only_only_mode_blocks_mutations() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/default.toml");
        let engine = PolicyEngine::load(&path, true, false).unwrap();
        let tmp = tempfile::tempdir().unwrap();

        // Read-only commands still allowed.
        let read = engine.evaluate(&req(ToolKind::Kubectl, &["get", "pods"]), tmp.path());
        assert_eq!(read.action, PolicyAction::Allow);

        // Mutations blocked by the mode override.
        let mutate = engine.evaluate(&req(ToolKind::Terraform, &["apply"]), tmp.path());
        assert_eq!(mutate.action, PolicyAction::Deny);
        assert!(mutate.rule_ids.contains(&"mode-read-only-only".to_string()));
    }

    #[test]
    fn helm_readonly_commands_allowed() {
        let engine = default_engine();
        let tmp = tempfile::tempdir().unwrap();
        for args in [
            vec!["list"],
            vec!["status", "my-release"],
            vec!["get", "values", "my-release"],
            vec!["history", "my-release"],
            vec!["template", "my-release", "./chart"],
            vec!["show", "values", "./chart"],
            vec!["lint", "./chart"],
            vec!["search", "repo", "nginx"],
        ] {
            let decision = engine.evaluate(&req(ToolKind::Helm, &args), tmp.path());
            assert_eq!(
                decision.action,
                PolicyAction::Allow,
                "helm {} must be allowed",
                args.join(" ")
            );
            assert!(
                decision.read_only,
                "helm {} must be read-only",
                args.join(" ")
            );
        }
    }

    #[test]
    fn helm_install_and_upgrade_require_approval() {
        let engine = default_engine();
        let tmp = tempfile::tempdir().unwrap();
        for args in [
            vec!["install", "my-release", "./chart"],
            vec!["upgrade", "--install", "my-release", "./chart"],
        ] {
            let decision = engine.evaluate(&req(ToolKind::Helm, &args), tmp.path());
            assert_eq!(decision.action, PolicyAction::RequireApproval);
            assert_eq!(decision.risk, RiskLevel::High);
            assert!(
                decision
                    .rule_ids
                    .contains(&"approve-helm-install".to_string())
            );
            assert!(!decision.read_only);
        }
    }

    #[test]
    fn helm_uninstall_requires_approval() {
        let engine = default_engine();
        let tmp = tempfile::tempdir().unwrap();
        let decision = engine.evaluate(
            &req(ToolKind::Helm, &["uninstall", "my-release"]),
            tmp.path(),
        );
        assert_eq!(decision.action, PolicyAction::RequireApproval);
        assert_eq!(decision.risk, RiskLevel::High);
        assert!(
            decision
                .rule_ids
                .contains(&"approve-helm-uninstall".to_string())
        );
    }

    #[test]
    fn helm_values_secret_pattern_requires_approval() {
        let engine = default_engine();
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("values.yaml"),
            "replicaCount: 1\nauth:\n  password: hunter2\n  token: abc123\n",
        )
        .unwrap();
        // A values file with plaintext secrets escalates the install to approval.
        let decision = engine.evaluate(
            &req(
                ToolKind::Helm,
                &["install", "my-release", "./chart", "-f", "values.yaml"],
            ),
            tmp.path(),
        );
        assert_eq!(decision.action, PolicyAction::RequireApproval);
        assert!(
            decision
                .rule_ids
                .contains(&"approve-helm-install".to_string())
        );
        assert!(
            decision
                .rule_ids
                .contains(&"approve-helm-values-password".to_string())
        );
        assert!(
            decision
                .rule_ids
                .contains(&"approve-helm-values-token".to_string())
        );
    }

    #[test]
    fn helm_values_without_secrets_stay_on_command_rules() {
        let engine = default_engine();
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("values.yaml"), "replicaCount: 3\n").unwrap();
        // Clean values file: no content rule fires, install stays a plain approval.
        let decision = engine.evaluate(
            &req(
                ToolKind::Helm,
                &["install", "my-release", "./chart", "-f", "values.yaml"],
            ),
            tmp.path(),
        );
        assert_eq!(decision.action, PolicyAction::RequireApproval);
        assert!(
            decision
                .rule_ids
                .contains(&"approve-helm-install".to_string())
        );
        assert!(
            !decision
                .rule_ids
                .iter()
                .any(|id| id.starts_with("approve-helm-values-"))
        );
    }

    #[test]
    fn helm_unknown_mutation_defaults_to_deny() {
        let engine = default_engine();
        let tmp = tempfile::tempdir().unwrap();
        // `helm repo add` mutates local helm config; no rule covers it.
        let decision = engine.evaluate(
            &req(
                ToolKind::Helm,
                &[
                    "repo",
                    "add",
                    "bitnami",
                    "https://charts.bitnami.com/bitnami",
                ],
            ),
            tmp.path(),
        );
        assert_eq!(decision.action, PolicyAction::Deny);
        assert_eq!(decision.risk, RiskLevel::Critical);
        assert!(
            decision
                .rule_ids
                .contains(&"default-deny-unknown-mutation".to_string())
        );
    }

    #[test]
    fn helm_values_file_unreadable_denied() {
        let engine = default_engine();
        let tmp = tempfile::tempdir().unwrap();
        // Fail closed: referenced values file cannot be inspected.
        let decision = engine.evaluate(
            &req(
                ToolKind::Helm,
                &["install", "my-release", "./chart", "-f", "missing.yaml"],
            ),
            tmp.path(),
        );
        assert_eq!(decision.action, PolicyAction::Deny);
        assert!(
            decision
                .rule_ids
                .contains(&"content-file-unreadable".to_string())
        );
    }

    #[test]
    fn kustomize_build_allowed_readonly() {
        let engine = default_engine();
        let tmp = tempfile::tempdir().unwrap();
        let decision = engine.evaluate(
            &req(ToolKind::Kustomize, &["build", "./overlays/prod"]),
            tmp.path(),
        );
        assert_eq!(decision.action, PolicyAction::Allow);
        assert_eq!(decision.risk, RiskLevel::Low);
        assert!(decision.read_only);
        assert!(
            decision
                .rule_ids
                .contains(&"allow-kustomize-build".to_string())
        );
        assert!(PolicyEngine::classify_read_only(
            ToolKind::Kustomize,
            &args(&["build", "./overlays/prod"])
        ));
    }

    #[test]
    fn kustomize_cfg_defaults_to_deny() {
        let engine = default_engine();
        let tmp = tempfile::tempdir().unwrap();
        // `kustomize cfg` subcommands can rewrite files; no rule covers them.
        let decision = engine.evaluate(
            &req(ToolKind::Kustomize, &["cfg", "sort", "./base"]),
            tmp.path(),
        );
        assert_eq!(decision.action, PolicyAction::Deny);
        assert_eq!(decision.risk, RiskLevel::Critical);
        assert!(
            decision
                .rule_ids
                .contains(&"default-deny-unknown-mutation".to_string())
        );
    }
}
