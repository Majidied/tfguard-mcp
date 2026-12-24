//! End-to-end gateway tests: full policy -> approval -> snapshot -> execute ->
//! audit flows against `Runner::Mock`. No live clusters, no real mutations.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use tfguard_mcp::approval::ApprovalStore;
use tfguard_mcp::audit::AuditLog;
use tfguard_mcp::config::Config;
use tfguard_mcp::executors::{MockOutcome, Runner};
use tfguard_mcp::mcp::Gateway;
use tfguard_mcp::metrics::Metrics;
use tfguard_mcp::types::ApprovalStatus;

/// Gateway plus the knobs tests need: temp dir, config, shared mock outcome
/// queue (its length doubles as the mock call counter), and the metrics
/// registry the gateway increments.
struct Harness {
    tmp: tempfile::TempDir,
    config: Config,
    queue: Arc<Mutex<VecDeque<MockOutcome>>>,
    metrics: Metrics,
    gateway: Gateway,
}

fn harness(outcomes: Vec<MockOutcome>) -> Harness {
    harness_with(outcomes, Config::default())
}

/// Like [`harness`] but layered on top of a `Config` override (used to flip
/// opt-in knobs such as `auto_rollback` while keeping the temp-dir plumbing).
fn harness_with(outcomes: Vec<MockOutcome>, overrides: Config) -> Harness {
    let tmp = tempfile::tempdir().unwrap();
    let policy_path = tmp.path().join("policy.toml");
    std::fs::copy("policies/default.toml", &policy_path).expect("copy default policy");
    let config = Config {
        policy_path,
        state_dir: tmp.path().join("state"),
        allowed_cwds: vec![tmp.path().to_path_buf()],
        ..overrides
    };
    let queue: Arc<Mutex<VecDeque<MockOutcome>>> = Arc::new(Mutex::new(outcomes.into()));
    let metrics = Metrics::default();
    let gateway = Gateway::with_metrics(
        config.clone(),
        Runner::Mock(Arc::clone(&queue)),
        metrics.clone(),
    )
    .unwrap();
    Harness {
        tmp,
        config,
        queue,
        metrics,
        gateway,
    }
}

impl Harness {
    fn cwd(&self) -> &Path {
        self.tmp.path()
    }

    fn queued(&self) -> usize {
        self.queue.lock().unwrap().len()
    }

    fn verify_audit(&self) -> tfguard_mcp::audit::AuditVerifyReport {
        AuditLog::new(self.config.audit_log_path())
            .verify()
            .unwrap()
    }
}

fn outcome(stdout: &str) -> MockOutcome {
    MockOutcome {
        stdout: stdout.to_string(),
        stderr: String::new(),
        exit_code: 0,
    }
}

fn failing_outcome(stderr: &str) -> MockOutcome {
    MockOutcome {
        stdout: String::new(),
        stderr: stderr.to_string(),
        exit_code: 1,
    }
}

fn exec_args(tool: &str, args: &[&str], cwd: &Path) -> Value {
    json!({
        "tool": tool,
        "args": args,
        "cwd": cwd.display().to_string(),
    })
}

async fn exec(gateway: &Gateway, arguments: Value) -> Value {
    gateway
        .call_tool("infra_exec", arguments)
        .await
        .expect("infra_exec must not error")
}

async fn approve(harness: &Harness, id: &str) -> ApprovalStatus {
    let approvals = ApprovalStore::new(
        harness.config.approvals_dir(),
        harness.config.approval_ttl_secs,
    );
    let record = approvals.decide(id, true, None).unwrap();
    record.status
}

#[tokio::test]
async fn e2e_readonly_command_executes_and_audits() {
    let h = harness(vec![outcome(
        "NAME   READY   STATUS\nnginx  1/1     Running\n",
    )]);

    let payload = exec(&h.gateway, exec_args("kubectl", &["get", "pods"], h.cwd())).await;
    assert_eq!(payload["status"], "executed");
    assert_eq!(payload["risk"], "low");
    assert_eq!(payload["exit_code"], 0);
    assert_eq!(
        payload["stdout"],
        "NAME   READY   STATUS\nnginx  1/1     Running\n"
    );
    assert_eq!(payload["audit_hash"].as_str().unwrap().len(), 64);
    assert_eq!(h.queued(), 0, "mock outcome must be consumed exactly once");

    let report = h.verify_audit();
    assert!(report.valid, "audit chain invalid: {:?}", report.reason);
    assert_eq!(report.entries, 1);
}

#[tokio::test]
async fn e2e_destroy_blocked_never_runs_runner() {
    let h = harness(vec![outcome("this must never run")]);

    let payload = exec(&h.gateway, exec_args("terraform", &["destroy"], h.cwd())).await;
    assert_eq!(payload["status"], "denied");
    assert_eq!(payload["risk"], "critical");
    assert!(
        payload["decision"]["rule_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|id| id == "deny-tf-destroy-auto")
    );
    assert_eq!(
        h.queued(),
        1,
        "runner must never be reached for denied commands"
    );

    let report = h.verify_audit();
    assert!(report.valid, "audit chain invalid: {:?}", report.reason);
    assert_eq!(report.entries, 1, "denial must be audited");
}

#[tokio::test]
async fn e2e_mutation_approval_flow_and_replay_protection() {
    let h = harness(vec![outcome("Apply complete! Resources: 1 added.")]);

    // 1. Unapproved mutation queues an approval instead of running.
    let first = exec(&h.gateway, exec_args("terraform", &["apply"], h.cwd())).await;
    assert_eq!(first["status"], "pending_approval");
    let id = first["approval_id"]
        .as_str()
        .expect("approval_id")
        .to_string();
    assert_eq!(h.queued(), 1, "runner untouched while pending");

    // 2. Human approves out-of-band.
    assert_eq!(approve(&h, &id).await, ApprovalStatus::Approved);

    // 3. Re-run with the approval id executes exactly once.
    let mut approved_req = exec_args("terraform", &["apply"], h.cwd());
    approved_req["approval_id"] = json!(id);
    let second = exec(&h.gateway, approved_req).await;
    assert_eq!(second["status"], "executed");
    assert_eq!(second["approval_id"], id);
    assert_eq!(second["stdout"], "Apply complete! Resources: 1 added.");
    assert_eq!(h.queued(), 0, "mock must have been called exactly once");

    // 4. Replay with the SAME approval id is rejected (one approval = one run).
    let mut replay = exec_args("terraform", &["apply"], h.cwd());
    replay["approval_id"] = json!(id);
    let third = exec(&h.gateway, replay).await;
    assert_eq!(third["status"], "denied");
    assert!(
        third["reason"].is_string(),
        "denial must explain the replay block"
    );
    assert_eq!(h.queued(), 0, "replay must never reach the runner");

    let report = h.verify_audit();
    assert!(report.valid, "audit chain invalid: {:?}", report.reason);
}

#[tokio::test]
async fn e2e_approval_digest_mismatch_blocked() {
    let h = harness(vec![outcome("scaled")]);

    // Approval requested for --replicas=2 ...
    let first = exec(
        &h.gateway,
        exec_args(
            "kubectl",
            &["scale", "deployment", "api", "--replicas=2"],
            h.cwd(),
        ),
    )
    .await;
    assert_eq!(first["status"], "pending_approval");
    let id = first["approval_id"]
        .as_str()
        .expect("approval_id")
        .to_string();
    approve(&h, &id).await;

    // ... but executed with --replicas=99 under the same id: bait-and-switch.
    let mut bait = exec_args(
        "kubectl",
        &["scale", "deployment", "api", "--replicas=99"],
        h.cwd(),
    );
    bait["approval_id"] = json!(id);
    let payload = exec(&h.gateway, bait).await;
    assert_eq!(payload["status"], "denied");
    assert!(
        payload["reason"].is_string(),
        "digest mismatch must be reported"
    );
    assert_eq!(
        h.queued(),
        1,
        "mismatched command must never reach the runner"
    );
}

#[tokio::test]
async fn e2e_file_snapshot_captured_before_apply() {
    let h = harness(vec![outcome("Apply complete!")]);

    let tfstate = h.cwd().join("terraform.tfstate");
    let original = b"{\"version\": 4, \"terraform_version\": \"1.9.0\", \"marker\": \"original\"}";
    std::fs::write(&tfstate, original).unwrap();

    let first = exec(&h.gateway, exec_args("terraform", &["apply"], h.cwd())).await;
    assert_eq!(first["status"], "pending_approval");
    let id = first["approval_id"]
        .as_str()
        .expect("approval_id")
        .to_string();
    approve(&h, &id).await;

    let mut approved_req = exec_args("terraform", &["apply"], h.cwd());
    approved_req["approval_id"] = json!(id);
    let payload = exec(&h.gateway, approved_req).await;
    assert_eq!(payload["status"], "executed");

    let snapshot_id = payload["snapshot_id"]
        .as_str()
        .expect("snapshot_id must be present for mutating apply");
    let snapshots_dir = h.config.snapshots_dir();
    let backup = snapshots_dir.join(format!("{snapshot_id}.bak"));
    assert!(backup.is_file(), "backup file {} missing", backup.display());
    assert_eq!(
        std::fs::read(&backup).unwrap(),
        original,
        "backup must match the original state bytes"
    );
    assert!(
        snapshots_dir.join(format!("{snapshot_id}.json")).is_file(),
        "snapshot metadata sidecar must exist"
    );
}

#[tokio::test]
async fn e2e_auto_rollback_restores_file_after_failed_kubectl_apply() {
    let config = Config {
        auto_rollback: true,
        ..Config::default()
    };
    let h = harness_with(
        vec![failing_outcome("error: unable to apply manifest")],
        config,
    );

    let deploy = h.cwd().join("deploy.yaml");
    let original = b"kind: ConfigMap\nmetadata:\n  name: app\n".to_vec();
    std::fs::write(&deploy, &original).unwrap();

    // 1. Mutation queues an approval.
    let first = exec(
        &h.gateway,
        exec_args("kubectl", &["apply", "-f", "deploy.yaml"], h.cwd()),
    )
    .await;
    assert_eq!(first["status"], "pending_approval");
    let id = first["approval_id"]
        .as_str()
        .expect("approval_id")
        .to_string();
    approve(&h, &id).await;

    // 2. Approved run fails (exit 1): auto-rollback must fire and restore the
    //    pre-execution snapshot of the manifest. The mock runner cannot mutate
    //    the file mid-run, so this verifies the wiring (trigger, payload,
    //    audit); byte-level restore correctness is covered by the
    //    snapshot.rs roundtrip test.
    let mut approved_req = exec_args("kubectl", &["apply", "-f", "deploy.yaml"], h.cwd());
    approved_req["approval_id"] = json!(id);
    let payload = exec(&h.gateway, approved_req).await;

    assert_eq!(payload["status"], "executed");
    assert_eq!(payload["exit_code"], 1);
    assert_eq!(payload["auto_rollback"]["status"], "restored");
    assert!(
        payload["auto_rollback"]["restore_target"]
            .as_str()
            .unwrap()
            .ends_with("deploy.yaml"),
        "restore target must be the applied manifest"
    );
    assert_eq!(
        std::fs::read(&deploy).unwrap(),
        original,
        "manifest must hold the snapshot bytes after rollback"
    );

    let report = h.verify_audit();
    assert!(report.valid, "audit chain invalid: {:?}", report.reason);
    // approval_requested + auto_rollback + executed
    assert_eq!(report.entries, 3);
}

#[tokio::test]
async fn e2e_auto_rollback_never_touches_terraform() {
    let config = Config {
        auto_rollback: true,
        ..Config::default()
    };
    let h = harness_with(vec![failing_outcome("Error: state lock conflict")], config);

    let tfstate = h.cwd().join("terraform.tfstate");
    std::fs::write(&tfstate, b"{\"version\": 4}").unwrap();

    let first = exec(&h.gateway, exec_args("terraform", &["apply"], h.cwd())).await;
    assert_eq!(first["status"], "pending_approval");
    let id = first["approval_id"]
        .as_str()
        .expect("approval_id")
        .to_string();
    approve(&h, &id).await;

    let broken = b"{\"version\": 4, \"corrupted\": true}".to_vec();
    std::fs::write(&tfstate, &broken).unwrap();

    let mut approved_req = exec_args("terraform", &["apply"], h.cwd());
    approved_req["approval_id"] = json!(id);
    let payload = exec(&h.gateway, approved_req).await;

    assert_eq!(payload["status"], "executed");
    assert_eq!(payload["exit_code"], 1);
    assert!(
        payload.get("auto_rollback").is_none(),
        "terraform must never auto-rollback (state drift risk)"
    );
    assert_eq!(
        std::fs::read(&tfstate).unwrap(),
        broken,
        "terraform state must not be restored"
    );
}

#[tokio::test]
async fn e2e_auto_rollback_off_by_default() {
    let h = harness(vec![failing_outcome("error: unable to apply manifest")]);

    let deploy = h.cwd().join("deploy.yaml");
    std::fs::write(&deploy, b"kind: ConfigMap\n").unwrap();

    let first = exec(
        &h.gateway,
        exec_args("kubectl", &["apply", "-f", "deploy.yaml"], h.cwd()),
    )
    .await;
    assert_eq!(first["status"], "pending_approval");
    let id = first["approval_id"]
        .as_str()
        .expect("approval_id")
        .to_string();
    approve(&h, &id).await;

    let broken = b"kind: ConfigMap\nmetadata:\n  name: BROKEN\n".to_vec();
    std::fs::write(&deploy, &broken).unwrap();

    let mut approved_req = exec_args("kubectl", &["apply", "-f", "deploy.yaml"], h.cwd());
    approved_req["approval_id"] = json!(id);
    let payload = exec(&h.gateway, approved_req).await;

    assert_eq!(payload["status"], "executed");
    assert_eq!(payload["exit_code"], 1);
    assert!(
        payload.get("auto_rollback").is_none(),
        "auto-rollback must stay off unless opted in"
    );
    assert_eq!(
        std::fs::read(&deploy).unwrap(),
        broken,
        "file must stay as the failed apply left it"
    );
}

#[tokio::test]
async fn e2e_mcp_stdio_jsonrpc_sequence() {
    let h = harness(vec![]);

    // initialize
    let resp = h
        .gateway
        .handle_jsonrpc_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
        .await
        .unwrap();
    let value: Value = serde_json::from_str(&resp).unwrap();
    assert_eq!(value["jsonrpc"], "2.0");
    assert_eq!(value["id"], 1);
    assert_eq!(value["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(value["result"]["serverInfo"]["name"], "tfguard-mcp");

    // notifications/initialized: no response allowed
    let resp = h
        .gateway
        .handle_jsonrpc_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
        .await;
    assert!(resp.is_none());

    // tools/list
    let resp = h
        .gateway
        .handle_jsonrpc_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        .await
        .unwrap();
    let value: Value = serde_json::from_str(&resp).unwrap();
    let tools = value["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 4);

    // tools/call infra_check: dry-run decision, nothing executed
    let line = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "infra_check",
            "arguments": {
                "tool": "kubectl",
                "args": ["get", "pods"],
                "cwd": h.cwd().display().to_string(),
            }
        }
    })
    .to_string();
    let resp = h.gateway.handle_jsonrpc_line(&line).await.unwrap();
    let value: Value = serde_json::from_str(&resp).unwrap();
    assert_eq!(value["id"], 3);
    assert_eq!(value["result"]["isError"], false);
    let text = value["result"]["content"][0]["text"].as_str().unwrap();
    let payload: Value = serde_json::from_str(text).unwrap();
    assert_eq!(payload["risk"], "low");
    assert_eq!(payload["read_only"], true);
    assert_eq!(payload["decision"]["action"], "allow");
    assert_eq!(h.queued(), 0, "infra_check must not run anything");
}

#[tokio::test]
async fn e2e_helm_install_requires_approval_then_executes() {
    let h = harness(vec![outcome("NAME: my-release\nSTATUS: deployed\n")]);

    // 1. helm install queues an approval instead of running.
    let first = exec(
        &h.gateway,
        exec_args("helm", &["install", "my-release", "./chart"], h.cwd()),
    )
    .await;
    assert_eq!(first["status"], "pending_approval");
    assert_eq!(first["risk"], "high");
    assert!(
        first["decision"]["rule_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|id| id == "approve-helm-install")
    );
    assert_eq!(h.queued(), 1, "runner untouched while pending");

    // 2. Human approves, then the same command runs exactly once.
    let id = first["approval_id"]
        .as_str()
        .expect("approval_id")
        .to_string();
    assert_eq!(approve(&h, &id).await, ApprovalStatus::Approved);
    let mut approved_req = exec_args("helm", &["install", "my-release", "./chart"], h.cwd());
    approved_req["approval_id"] = json!(id);
    let second = exec(&h.gateway, approved_req).await;
    assert_eq!(second["status"], "executed");
    assert_eq!(h.queued(), 0, "mock must have been called exactly once");

    let report = h.verify_audit();
    assert!(report.valid, "audit chain invalid: {:?}", report.reason);
}

#[tokio::test]
async fn e2e_helm_uninstall_requires_approval_then_executes() {
    let h = harness(vec![outcome("uninstall complete\n")]);

    // 1. helm uninstall queues an approval instead of running.
    let first = exec(
        &h.gateway,
        exec_args("helm", &["uninstall", "my-release"], h.cwd()),
    )
    .await;
    assert_eq!(first["status"], "pending_approval");
    assert_eq!(first["risk"], "high");
    assert!(
        first["decision"]["rule_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|id| id == "approve-helm-uninstall")
    );
    assert_eq!(h.queued(), 1, "runner untouched while pending");

    // 2. Human approves, then the same command runs exactly once.
    let id = first["approval_id"]
        .as_str()
        .expect("approval_id")
        .to_string();
    assert_eq!(approve(&h, &id).await, ApprovalStatus::Approved);
    let mut approved_req = exec_args("helm", &["uninstall", "my-release"], h.cwd());
    approved_req["approval_id"] = json!(id);
    let second = exec(&h.gateway, approved_req).await;
    assert_eq!(second["status"], "executed");
    assert_eq!(h.queued(), 0, "mock must have been called exactly once");

    let report = h.verify_audit();
    assert!(report.valid, "audit chain invalid: {:?}", report.reason);
}

#[tokio::test]
async fn e2e_kustomize_build_executes_readonly() {
    let h = harness(vec![outcome("apiVersion: v1\nkind: ConfigMap\n")]);

    let payload = exec(
        &h.gateway,
        exec_args("kustomize", &["build", "./overlays/prod"], h.cwd()),
    )
    .await;
    assert_eq!(payload["status"], "executed");
    assert_eq!(payload["risk"], "low");
    assert_eq!(payload["exit_code"], 0);
    assert_eq!(h.queued(), 0, "read-only command runs without approval");

    let report = h.verify_audit();
    assert!(report.valid, "audit chain invalid: {:?}", report.reason);
    assert_eq!(report.entries, 1);
}

#[tokio::test]
async fn e2e_gateway_metrics_track_exec_denial_and_approvals() {
    let h = harness(vec![
        outcome("NAME   READY   STATUS\nnginx  1/1     Running\n"),
        outcome("this must never run"),
        outcome("Apply complete!"),
    ]);

    // Read-only exec: success counter + duration observation.
    let payload = exec(&h.gateway, exec_args("kubectl", &["get", "pods"], h.cwd())).await;
    assert_eq!(payload["status"], "executed");

    // Denied mutation: denial counter with tool + verb labels.
    let payload = exec(&h.gateway, exec_args("terraform", &["destroy"], h.cwd())).await;
    assert_eq!(payload["status"], "denied");

    // Approved mutation: approval requested + consumed counters.
    let tfstate = h.cwd().join("terraform.tfstate");
    std::fs::write(&tfstate, b"{\"version\": 4}").unwrap();
    let first = exec(&h.gateway, exec_args("terraform", &["apply"], h.cwd())).await;
    assert_eq!(first["status"], "pending_approval");
    let id = first["approval_id"]
        .as_str()
        .expect("approval_id")
        .to_string();
    approve(&h, &id).await;
    let mut approved_req = exec_args("terraform", &["apply"], h.cwd());
    approved_req["approval_id"] = json!(id);
    let payload = exec(&h.gateway, approved_req).await;
    assert_eq!(payload["status"], "executed");

    let body = h.metrics.render();
    // Labels are encoded in insertion order (tool first).
    assert!(
        body.contains("tfguard_exec_total{tool=\"kubectl\",outcome=\"success\"} 1"),
        "{body}"
    );
    assert!(
        body.contains("tfguard_exec_total{tool=\"terraform\",outcome=\"success\"} 1"),
        "{body}"
    );
    assert!(
        body.contains("tfguard_denied_total{tool=\"terraform\",verb=\"destroy\"} 1"),
        "{body}"
    );
    assert!(
        body.contains("tfguard_approvals_requested_total 1"),
        "{body}"
    );
    assert!(
        body.contains("tfguard_approvals_consumed_total 1"),
        "{body}"
    );
    assert!(
        body.contains("tfguard_snapshot_saves_total{kind=\"file\"} 1"),
        "{body}"
    );
    assert!(
        body.contains("tfguard_exec_duration_seconds_count{tool=\"kubectl\"} 1"),
        "{body}"
    );
}
