//! `tfguard-mcp` — safe MCP gateway for kubectl, terraform, docker, helm, and kustomize.
//!
//! Policy checks, approvals, rollback snapshots, and hash-chained audit logs.

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod approval;
pub mod audit;
pub mod config;
pub mod executors;
pub mod mcp;
pub mod metrics;
pub mod policy;
pub mod snapshot;
pub mod types;
