# tfguard-mcp Specification

`tfguard-mcp` is a Rust gateway that sits between an AI agent (any MCP client over stdio) and the `kubectl`, `terraform`, `docker`, `helm`, and `kustomize` CLIs. Every call passes through an allowlist, a deterministic policy engine, an approval gate when the command mutates state, a rollback snapshot where one is possible, and a hash-chained audit log. Reads run immediately; mutations need a human decision; denials and approvals are all recorded.

## Why it exists

Agents with shell access can run `terraform destroy` or `kubectl delete namespace prod` with nothing in between. One hallucinated `apply` or `0.0.0.0/0` security group is enough to take down production. Wiring raw CLIs into an agent gives it no reason to stop. tfguard-mcp gives it a gate it cannot argue with: the policy engine is deterministic, approvals expire, and every decision lands in a tamper-evident log.

## Non-goals

- No web UI, Slack bot, or OAuth server. The approval queue is plain JSON files, which is what external integrations need.
- No shell. Commands run as `Command::new(bin).args(&argv)`; `sh -c` and string-concatenated commands are never used.
- No cloud SDKs (`aws-sdk`, `kube-rs`). The local CLIs are the interface, with strict argv validation.
- No external MCP crate. JSON-RPC 2.0 over stdio is implemented directly with `serde_json` and `tokio::io`.

## Security invariants

1. No shell spawning of any kind.
2. Binary allowlist: only `kubectl`, `terraform`, `docker`, `helm`, `kustomize` (plus optional `opa` for policy eval). Path separators and `..` in a binary name are rejected.
3. Unknown mutations default to `critical` risk and `deny`.
4. Fail closed: a policy file that will not parse, or an audit write that fails, refuses execution.
5. Output is truncated at `max_output_bytes` (default 65536) on a UTF-8 boundary, protecting both agent context and memory.
6. Audit log, approval files, and snapshots are created with mode `0600` on Unix.
7. Approval and snapshot IDs must match `^[a-zA-Z0-9_-]{8,64}$` before being joined onto any directory.

## Request flow

A `tools/call` for `infra_exec` goes through, in order:

1. Parse `{tool, args, cwd?, approval_id?}` into a `ToolRequest`. `tool` must be in `allowed_tools`.
2. Resolve `cwd` (canonicalized; see Configuration for the `allowed_cwds` rule).
3. Evaluate policy: command rules, then content rules, then built-in rules. Strictest outcome wins.
4. `deny` → append a `denied` audit event, return the decision with a suggested fix.
5. `require_approval` → create (or verify) an approval record, append an `approval_requested` audit event, return `pending_approval`. When the client comes back with the same `approval_id`, the record is re-verified against the exact tool/args/cwd digest before anything runs (a bait-and-switch guard), consumed, and the command proceeds.
6. Before a mutating command that can be snapshotted, save a snapshot (best effort: a snapshot failure logs to stderr and does not block execution). If `snapshot_remote_dir` is set, the backup is also mirrored there; mirroring failures log to stderr and never block execution — the local snapshot remains the rollback source.
7. Run the command with a timeout and output cap. If `auto_rollback = true` and a `kubectl apply -f` fails (non-zero exit, spawn error, or timeout), the manifest is restored from the snapshot and an `auto_rollback` audit event is appended.
8. Append an `executed` (or `error`) audit event with the exit code, snapshot ID, and approval ID. Return the result.

`infra_check` runs steps 1–3 only and never executes anything.

## CLI

```text
tfguard-mcp mcp [--config PATH] [--metrics-addr ADDR]             # MCP JSON-RPC 2.0 server on stdio (+ opt-in Prometheus HTTP scrape)
tfguard-mcp check --tool TOOL [--cwd PATH] [--config PATH] -- ARGS...  # Dry-run policy check
tfguard-mcp approve --list                                       # List approval records as JSON
tfguard-mcp approve --id ID [--deny] [--reason TEXT]             # Decide a pending request
tfguard-mcp audit-verify [--log PATH]                            # Verify the hash chain; exit 1 if invalid
tfguard-mcp snapshots [--dir PATH]                               # List snapshots as JSON
tfguard-mcp rollback --id ID [--config PATH]                     # Restore a file-backup snapshot
tfguard-mcp doctor [--config PATH]                               # Check binaries, policy syntax, state dir, audit chain
```

`check` exits 0 for allow, 1 for require-approval, 2 for deny. It is advisory: it evaluates any existing directory, while the execution path still enforces `allowed_cwds`.

## MCP surface

Server on stdio, JSON-RPC 2.0, one message per line. stdout carries JSON exclusively; diagnostics go to stderr. Methods: `initialize`, `ping`, `tools/list`, `tools/call`.

| Tool | Input | Output |
|------|-------|--------|
| `infra_exec` | `{tool, args, cwd?, approval_id?}` | `{status, risk, decision, approval_id?, snapshot_id?, exit_code?, stdout?, stderr?, audit_hash}` with `status` in `executed` / `denied` / `pending_approval` / `error` |
| `infra_check` | `{tool, args, cwd?}` | `{risk, read_only, decision}` |
| `infra_list_approvals` | `{}` | Approval records (pending and resolved) |
| `infra_list_snapshots` | `{}` | Saved snapshots |

## Configuration

Loaded in this order: explicit `--config` path, then `TFGUARD_CONFIG`, then `~/.config/tfguard-mcp/config.toml` if it exists, then defaults. Env overrides `TFGUARD_STATE_DIR`, `TFGUARD_POLICY_PATH`, and `TFGUARD_APPROVAL_MODE` apply on top. `~/` is expanded and the result is validated.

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
allowed_cwds = []                # empty = current working directory only
snapshot_remote_dir = ""         # absolute path (NFS/mount); empty = mirroring disabled
auto_rollback = false            # opt-in: restore file snapshot after failed `kubectl apply -f`
```

`read_only_only` mode refuses anything that is not classified read-only. `allowed_cwds` empty means commands may only run in the current working directory; a non-empty list allows subdirectories of the listed roots.

## Policy engine

Policies are TOML (same format as the config, so one parser covers both). Two rule kinds:

- `[[rules]]` match the command: `id`, `tool`, `action` (`allow` / `require_approval` / `deny`), `risk`, `match_subcommand`, `match_any_arg`, `reason`, `suggested_fix`.
- `[[content_rules]]` scan file content: when args reference a local file (`-f FILE`) or the cwd contains `*.tf` for apply/plan, the rule's `pattern` (substring match) is checked against the file text. Matching is a case-sensitive substring test, so patterns must reflect the exact vocabulary used in manifests and values files; extend the shipped patterns with your organization's secret vocabulary.

Built-in rules, applied after the file rules: unknown mutations default to deny (`default-deny-unknown-mutation`), `read_only_only` mode adds `mode-read-only-only`, and `terraform -auto-approve` is elevated to deny (`deny-tf-auto-approve`). Read-only classification is per tool: kubectl `get`, `describe`, `logs`, `explain`, `api-resources`, `api-versions`, `version`, `cluster-info`, `top`, `diff`; terraform `plan`, `validate`, `show`, `output`, `providers`, `graph`, `version`, and `fmt -check` (bare `fmt` rewrites files); docker `ps`, `images`, `inspect`, `logs`, `stats`, `info`, `version`, and `network ls` / `volume ls|inspect`; helm `list`, `status`, `get`, `history`, `template`, `show`, `lint`, `search`; kustomize `build`.

OPA is optional. When `opa_enabled = true`, the `opa` binary is in `PATH`, and a `policy.rego` exists, the engine runs `opa eval` and folds a denial into the decision (`opa-eval-deny`). Without OPA installed, the pure-Rust engine handles everything.

The shipped `policies/default.toml` denies `terraform destroy`, namespace deletion, `kubectl exec`, and privileged containers or host-root mounts; requires approval for terraform apply/import/state, kubectl mutations, `helm install`, `helm uninstall`, and docker mutations; allows `kustomize build`; and denies `0.0.0.0/0` and `privileged: true` in scanned file content. Helm values files (`-f` / `--values`) are scanned by the content rules on any helm subcommand; the shipped plaintext-secret patterns (`password`, `secret:`, `token:`, `api_key`, `private_key`) escalate such commands to approval so a human reviews credentials before they reach the cluster.

## Approvals

`file_queue` (default): each pending request is a JSON file under `<state_dir>/approvals/`, written atomically (temp file + rename) with mode 0600. Records expire after `approval_ttl_secs` (default 300). `auto_deny` refuses without prompting; `tty` prompts on a terminal. A decision is recorded against the ID, and an approved record is single-use: it is consumed on execution, and re-verification checks the tool/args/cwd digest so an approved command cannot be reused for different arguments.

## Snapshots

Before `kubectl apply -f FILE`, the manifest file is backed up. Before `terraform apply`, `terraform.tfstate` is backed up if present. Snapshot IDs follow the same `^[a-zA-Z0-9_-]{8,64}$` rule. `rollback --id` restores a file backup; `snapshots` lists everything with its metadata. When `snapshot_remote_dir` is set, each backup is also copied there (best effort, mode 0600); when `auto_rollback = true`, a failed `kubectl apply -f` triggers an automatic restore from the local snapshot (kubectl only — terraform is never auto-restored, to avoid drift).

## Audit log

Append-only JSONL at `<state_dir>/audit.jsonl`, mode 0600. Each event carries a timestamp, request ID, event type, tool, args, cwd, decision, risk, matched rule IDs, approval/snapshot IDs, exit code, `prev_hash`, and `hash` (SHA-256 over the event, chained to the previous event's hash). `audit-verify` walks the chain and reports `{valid, entries, first_corrupt_line, reason}`; any break in the chain or a mismatched hash fails verification.

## State directory

```text
~/.local/state/tfguard-mcp/
├── audit.jsonl      # hash-chained event log
├── approvals/       # <id>.json pending/decided requests
└── snapshots/       # file backups with metadata
```

## Metrics

Opt-in Prometheus scrape endpoint. stdout carries JSON-RPC exclusively, so metrics are served over HTTP only when `mcp --metrics-addr ADDR` is passed (e.g. `127.0.0.1:9189`); a minimal std TCP server answers `GET /metrics` (text format) and 404s everything else. Counters are registered without the `_total` suffix — prometheus-client infers it from the metric type and appends it at render time.

Metrics cover in-process gateway events only. Approvals and restores decided through the CLI (`approve`, `rollback`) run in another process, so the audit log remains the source of truth for those.

| Metric | Type | Labels |
|--------|------|--------|
| `tfguard_exec_total` | counter | `tool`, `outcome` (`success`/`failed`/`error`) |
| `tfguard_denied_total` | counter | `tool`, `verb` |
| `tfguard_approvals_requested` | counter | — |
| `tfguard_approvals_consumed` | counter | — |
| `tfguard_exec_duration_seconds` | histogram | `tool` (exponential buckets, 0.01s base 2) |
| `tfguard_snapshot_saves_total` | counter | `kind` (`file`/`k8s`) |
| `tfguard_auto_rollback_total` | counter | `status` (`restored`/`failed`) |

## Code layout

```text
src/
├── lib.rs        # module exports, VERSION
├── main.rs       # clap CLI, subcommand wiring
├── config.rs     # load/validate config, env overrides
├── types.rs      # ToolRequest, PolicyDecision, RiskLevel, PolicyAction
├── policy.rs     # rule evaluation, read-only classification, optional OPA
├── approval.rs   # file queue, TTL, digest verification, TTY prompt
├── snapshot.rs   # backups, list/get/restore
├── audit.rs      # JSONL append, hash chain, verify
├── executors.rs  # process runner (real + mock), cwd check, output cap
├── metrics.rs    # prometheus families, HTTP scrape endpoint
└── mcp.rs        # JSON-RPC server, tool implementations
tests/
└── gateway_e2e.rs
```

## Toolchain

Rust edition 2024 (rustc/cargo 1.100.0). Dependencies: `anyhow`, `chrono` (serde), `clap` 4.5 (derive), `hex`, `prometheus-client` 0.26 (derive-encode), `serde`, `serde_json`, `sha2`, `tokio` 1.45 (rt-multi-thread, macros, io-std, io-util, process, time, sync), `toml` 0.8, `uuid` 1.10 (v4, serde); `tempfile` as a dev-dependency. No YAML crate: config and policies are both TOML.

Tested against kubectl v1.34.2, terraform v1.17.3, docker 29.9.1. The test suite (58 unit tests plus 13 end-to-end gateway tests) uses a mock runner and temp state directories; it never touches a live cluster.