# tfguard-mcp

Safe MCP gateway for kubectl, terraform, docker, helm, and kustomize. An AI agent proposes a command; policy decides, a human approves mutations, and every step lands in a tamper-evident audit log.

## Problem

An AI agent with shell access can run `terraform destroy` or `kubectl delete namespace prod` with nothing in between. tfguard-mcp sits between the agent and the CLI and applies six gates to every call:

1. **Allowlist** — only `kubectl`, `terraform`, `docker`, `helm`, `kustomize` (plus optional `opa`) can run. Everything else is denied. Helm read-only verbs (`list`, `status`, `get`, `history`, `template`, `show`, `lint`, `search`) execute without approval; `helm install` and `helm uninstall` queue for approval. Kustomize is read-only for `build` only.
2. **Policy** — declarative rules (`policies/default.toml`) plus content scans of referenced files (`.tf`, manifests, helm `values` files — plaintext-secret patterns such as `password` or `api_key` escalate to approval). Unknown mutations default to deny.
3. **Approval** — mutating commands queue for human approval. One approval authorizes exactly one execution, bound to the command digest, so replay and bait-and-switch are blocked.
4. **Snapshot** — `terraform.tfstate` and `-f` manifests are backed up (mode 0600) before any mutating run, so `rollback --id` can restore them. Backups can be mirrored to a remote directory (NFS/mount) and, opt-in, a failed `kubectl apply -f` triggers an automatic restore from the snapshot.
5. **Execution** — argv-only subprocesses. No shell, timeout enforced, output capped at `max_output_bytes`.
6. **Audit** — every decision is appended to a SHA-256 hash chain. `audit-verify` detects any tampering.

Fail closed everywhere: unreadable policy or content files, missing approvals, unknown tools, all resolve to deny.

## Architecture

```
+---------------------------+
| AI client (MCP)           |  Claude Code, OpenCode, any MCP client
+-------------+-------------+
              | JSON-RPC 2.0 over stdio
              v
+---------------------------+
| tfguard-mcp gateway       |
|                           |
|  allowlist -> policy ->   |
|  approval -> snapshot ->  |
|  execute -> audit         |
+------+------+-------------+
              | argv-only, no shell
              v
   kubectl | terraform | docker | helm | kustomize | (opa)
```

## Build and doctor

```bash
cargo build --release
./target/release/tfguard-mcp doctor
```

`doctor` checks binary availability, policy parseability, state dir writability, and audit chain status. `kubectl`, `terraform`, and `docker` are hard requirements; missing `helm`, `kustomize`, or `opa` is a warning only (they are allowlisted when present). An unreachable `snapshot_remote_dir` is also a warning, never a failure.

## Three-command demo

Run from the repo root.

```bash
# 1. A blocked command never reaches the runner.
./target/release/tfguard-mcp check --tool terraform -- destroy
# exit code 2, rule deny-tf-destroy-auto

# 2. Approval flow: request, approve out-of-band, re-run with the id.
echo '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"infra_exec","arguments":{"tool":"terraform","args":["apply"]}}}' \
  | ./target/release/tfguard-mcp mcp
# -> {"status":"pending_approval","approval_id":"...","hint":"tfguard-mcp approve --id ..."}

./target/release/tfguard-mcp approve --id <ID>
# re-send the same tools/call with "approval_id":"<ID>" -> executed once.
# Re-using the same id afterwards is rejected: one approval, one execution.

# 3. The audit chain verifies clean.
./target/release/tfguard-mcp audit-verify
# {"valid": true, "entries": N, ...}   (exit 1 if any hash was tampered with)
```

The bundled demo files trigger the content rules:

```bash
./target/release/tfguard-mcp check --tool kubectl -- apply -f examples/demo_bad_k8s.yaml
# exit 2, rule deny-k8s-privileged-container

./target/release/tfguard-mcp check --tool terraform --cwd examples/demo_bad_tf -- plan
# exit 2, rule deny-open-ssh-cidr
```

## MCP client config

Claude Code (`.mcp.json` or `claude mcp add`):

```json
{
  "mcpServers": {
    "tfguard": {
      "command": "tfguard-mcp",
      "args": ["mcp"]
    }
  }
}
```

OpenCode (`opencode.json`): same shape under `"mcp"`.

Tools exposed: `infra_exec`, `infra_check`, `infra_list_approvals`, `infra_list_snapshots`.

## Configuration

`~/.config/tfguard-mcp/config.toml`, all fields optional:

```toml
mode = "enforce"                 # "enforce" | "read_only_only"
approval_mode = "file_queue"     # "file_queue" | "auto_deny" | "tty"
approval_ttl_secs = 300
command_timeout_secs = 30
max_output_bytes = 65536
allowed_tools = ["kubectl", "terraform", "docker", "helm", "kustomize"]
policy_path = "policies/default.toml"
state_dir = "~/.local/state/tfguard-mcp"
opa_enabled = false
allowed_cwds = []                # empty = gateway executions stay in the launch dir
snapshot_remote_dir = ""         # absolute path (NFS/mount); empty = mirroring disabled
auto_rollback = false            # opt-in: restore file snapshot after failed `kubectl apply -f`
```

`allowed_cwds` empty means the gateway only executes commands from the directory it was launched in. Set it to pin a project root or a list of roots. The `check` dry-run accepts `--cwd` for any existing directory, so you can evaluate a project before launching the server there.

Env overrides: `TFGUARD_CONFIG`, `TFGUARD_STATE_DIR`, `TFGUARD_POLICY_PATH`, `TFGUARD_APPROVAL_MODE`.

## Prometheus metrics (opt-in)

stdout stays JSON-RPC exclusive, so metrics are served over HTTP only when explicitly enabled:

```bash
./target/release/tfguard-mcp mcp --metrics-addr 127.0.0.1:9189
# scrape with: curl http://127.0.0.1:9189/metrics
```

Only in-process gateway events are counted. Approvals and restores decided through the CLI happen in another process, so the audit log stays the source of truth for those.

| Metric | Type | Labels |
|---|---|---|
| `tfguard_exec_total` | counter | `tool`, `outcome` (`success`/`failed`/`error`) |
| `tfguard_denied_total` | counter | `tool`, `verb` |
| `tfguard_approvals_requested_total` | counter | — |
| `tfguard_approvals_consumed_total` | counter | — |
| `tfguard_exec_duration_seconds` | histogram | `tool` |
| `tfguard_snapshot_saves_total` | counter | `kind` (`file`/`k8s`) |
| `tfguard_auto_rollback_total` | counter | `status` (`restored`/`failed`) |

Counter names are registered without the `_total` suffix: prometheus-client infers it from the metric type and appends it at render time (Open Metrics convention).

## Tests

```bash
cargo test
```

58 unit tests plus 13 end-to-end gateway tests (mock runner, temp state dirs; no live clusters touched).