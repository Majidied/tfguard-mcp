# tfguard-mcp Plan

Build order for the gateway, phase by phase. Each phase lands one module (or one surface), with its own tests, and is only done when its verify command passes. All sixteen phases are complete; the suite stands at 58 unit tests plus 13 end-to-end gateway tests.

| # | Phase | Scope | Verify | Status |
|---|-------|-------|--------|--------|
| 01 | Scaffold | `Cargo.toml`, `src/lib.rs`, `src/main.rs` | `cargo check` | done |
| 02 | Config | `src/config.rs`: load, defaults, env overrides, validation | `cargo test config` | done |
| 03 | Types | `src/types.rs`: `ToolRequest`, `PolicyDecision`, `RiskLevel`, `PolicyAction` | `cargo test types` | done |
| 04 | Audit log | `src/audit.rs`: JSONL append, SHA-256 hash chain, verify | `cargo test audit` | done |
| 05 | Policy engine | `src/policy.rs`, `policies/default.toml`: rules, content rules, read-only classification, optional OPA | `cargo test policy` | done |
| 06 | Snapshots | `src/snapshot.rs`: file backups, list/get/restore | `cargo test snapshot` | done |
| 07 | Approval gate | `src/approval.rs`: file queue, TTL, digest verification, TTY prompt | `cargo test approval` | done |
| 08 | Executors | `src/executors.rs`: process runner (real + mock), cwd check, output cap | `cargo test executors` | done |
| 09 | MCP server | `src/mcp.rs`: JSON-RPC 2.0 stdio, four tools, gate wiring | `cargo test mcp` | done |
| 10 | CLI | `src/main.rs`: clap subcommands, exit codes | `cargo build --release` | done |
| 11 | E2E tests | `tests/gateway_e2e.rs`: mock runner, temp state dirs | `cargo test` | done |
| 12 | Docs and demo | `README.md`, `examples/` | `cargo run -- doctor` | done |
| 13 | Tool expansion | `helm` + `kustomize` allowlist, read-only verbs, helm values content scan, 3 policy rules, doctor warnings | `cargo test policy` | done |
| 14 | Remote snapshots + auto-rollback | `snapshot_remote_dir` mirroring (best effort), opt-in restore after failed `kubectl apply -f` | `cargo test e2e_auto_rollback` | done |
| 15 | Metrics | `src/metrics.rs`: 7 families, opt-in `--metrics-addr` HTTP scrape, stdout stays JSON-exclusive | `cargo test metrics` | done |
| 16 | Docs sync | README, SPEC, PLAN updated for phases 13–15 | `cargo run -- doctor` | done |

Ordering rationale: types and config come first because everything else depends on them; audit and policy next, since the gates need them; approval and snapshot before the executor wiring; the MCP server last among the library pieces because it composes all of the above; CLI, tests, and docs on top. Phases 13–16 extend the gateway outward only after the core was locked down: new tools reuse the existing policy engine, mirroring stays best-effort so the rollback path never depends on the network, and metrics wrap the existing gates without changing their semantics.

## Re-verify

```bash
cargo clippy --all-targets -- -D warnings   # must stay warning-free
cargo test --all-targets                    # 58 unit + 13 e2e, all passing
cargo run -- doctor                         # binaries, policy syntax, state dir, audit chain
```