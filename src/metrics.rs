//! Prometheus metrics: opt-in HTTP scrape endpoint (`mcp --metrics-addr`).
//!
//! The MCP server keeps stdout strictly JSON-RPC (SPEC invariant), so metrics
//! are exposed over a separate HTTP port only when explicitly enabled. Only
//! in-process gateway events are counted: approvals and snapshot restores
//! requested through the CLI are decided in another process, so the audit log
//! stays the source of truth for those.
//!
//! Uses `prometheus-client` 0.26 (Open Metrics text format).

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use prometheus_client::encoding::text::encode;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::histogram::{exponential_buckets, Histogram};
use prometheus_client::registry::Registry;

/// Prometheus label set: ordered `(name, value)` pairs.
pub type Labels = Vec<(String, String)>;

fn labels(pairs: &[(&str, &str)]) -> Labels {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
        .collect()
}

/// All gateway counters and histograms. Cheap to clone (every metric is
/// internally an `Arc`), so the HTTP server thread can own a copy.
#[derive(Clone)]
pub struct Metrics {
    execs: Family<Labels, Counter>,
    denied: Family<Labels, Counter>,
    approvals_requested: Counter,
    approvals_consumed: Counter,
    exec_duration: Family<Labels, Histogram>,
    snapshot_saves: Family<Labels, Counter>,
    auto_rollbacks: Family<Labels, Counter>,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            execs: Family::default(),
            denied: Family::default(),
            approvals_requested: Counter::default(),
            approvals_consumed: Counter::default(),
            exec_duration: Family::new_with_constructor(|| {
                Histogram::new(exponential_buckets(0.01, 2.0, 12))
            }),
            snapshot_saves: Family::default(),
            auto_rollbacks: Family::default(),
        }
    }

    /// One execution attempt that reached the runner. `outcome` is `success`
    /// (exit code 0), `failed` (non-zero exit), or `error` (spawn error or
    /// timeout).
    pub fn record_exec(&self, tool: &str, outcome: &str) {
        self.execs
            .get_or_create(&labels(&[("tool", tool), ("outcome", outcome)]))
            .inc();
    }

    /// One denied request. `verb` is the command's first argument (e.g.
    /// `destroy`, `apply`) or `_` when no verb could be parsed.
    pub fn record_denial(&self, tool: &str, verb: &str) {
        self.denied
            .get_or_create(&labels(&[("tool", tool), ("verb", verb)]))
            .inc();
    }

    /// One approval queued for out-of-band decision (`file_queue` mode).
    pub fn record_approval_requested(&self) {
        self.approvals_requested.inc();
    }

    /// One approval consumed by an execution (single-use, replay blocked).
    pub fn record_approval_consumed(&self) {
        self.approvals_consumed.inc();
    }

    /// One command execution duration. Always observed, success or failure.
    pub fn observe_exec(&self, tool: &str, elapsed: Duration) {
        self.exec_duration
            .get_or_create(&labels(&[("tool", tool)]))
            .observe(elapsed.as_secs_f64());
    }

    /// One rollback snapshot saved. `kind` is `file` or `k8s`.
    pub fn record_snapshot_save(&self, kind: &str) {
        self.snapshot_saves
            .get_or_create(&labels(&[("kind", kind)]))
            .inc();
    }

    /// One auto-rollback attempt after a failed apply. `status` is
    /// `restored` or `failed`.
    pub fn record_auto_rollback(&self, status: &str) {
        self.auto_rollbacks
            .get_or_create(&labels(&[("status", status)]))
            .inc();
    }

    /// Renders every metric in the Prometheus text exposition format.
    /// The registry is rebuilt per scrape (families are cheap to register),
    /// which keeps [`Metrics`] cloneable without locking a shared registry.
    pub fn render(&self) -> String {
        let mut registry = Registry::default();
        // Counter names must NOT end in `_total`: prometheus-client infers the
        // suffix from the metric type and appends it during encoding (the
        // registry even debug-asserts against manual `_total` names).
        registry.register(
            "tfguard_exec",
            "Execution attempts by tool and outcome",
            self.execs.clone(),
        );
        registry.register(
            "tfguard_denied",
            "Denied requests by tool and command verb",
            self.denied.clone(),
        );
        registry.register(
            "tfguard_approvals_requested",
            "Approval requests queued for out-of-band decision",
            self.approvals_requested.clone(),
        );
        registry.register(
            "tfguard_approvals_consumed",
            "Approvals consumed by an execution",
            self.approvals_consumed.clone(),
        );
        registry.register(
            "tfguard_exec_duration_seconds",
            "Command execution duration in seconds, by tool",
            self.exec_duration.clone(),
        );
        registry.register(
            "tfguard_snapshot_saves",
            "Rollback snapshots saved, by kind (file or k8s)",
            self.snapshot_saves.clone(),
        );
        registry.register(
            "tfguard_auto_rollback",
            "Auto-rollback attempts after a failed apply, by status",
            self.auto_rollbacks.clone(),
        );
        let mut out = String::new();
        encode(&mut out, &registry).expect("encoding to a String cannot fail");
        out
    }
}

/// Binds `addr` and serves `/metrics` until the process exits. Diagnostics go
/// to stderr (stdout is reserved for JSON-RPC by the SPEC).
pub fn serve(metrics: Metrics, addr: SocketAddr) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    eprintln!("tfguard-mcp: metrics listening on http://{addr}/metrics");
    serve_on(listener, metrics)
}

/// Accept loop over an already-bound listener (tests bind port 0 first).
pub fn serve_on(listener: TcpListener, metrics: Metrics) -> std::io::Result<()> {
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let conn_metrics = metrics.clone();
                if let Err(err) = std::thread::Builder::new()
                    .name("metrics-http".to_string())
                    .spawn(move || handle_connection(conn_metrics, stream))
                {
                    eprintln!("tfguard-mcp: metrics connection thread failed: {err}");
                }
            }
            Err(err) => eprintln!("tfguard-mcp: metrics accept error: {err}"),
        }
    }
    Ok(())
}

/// Minimal HTTP/1.1 responder: `GET /metrics` returns the exposition body,
/// anything else returns 404. No keep-alive, no parsing beyond the request
/// line — enough for Prometheus scrapes and `curl`.
fn handle_connection(metrics: Metrics, mut stream: TcpStream) {
    let mut buf = [0u8; 4096];
    let _ = stream.read(&mut buf);
    let request = String::from_utf8_lossy(&buf);
    let path = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("");
    let (status, body) = if path == "/metrics" {
        ("200 OK", metrics.render())
    } else {
        ("404 Not Found", String::new())
    };
    let head = format!(
        "HTTP/1.1 {status}\r\ncontent-type: text/plain; version=0.0.4; charset=utf-8\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_exposes_all_metric_families() {
        let m = Metrics::new();
        m.record_exec("kubectl", "success");
        m.record_denial("terraform", "destroy");
        m.record_approval_requested();
        m.record_approval_consumed();
        m.observe_exec("kubectl", Duration::from_millis(12));
        m.record_snapshot_save("file");
        m.record_auto_rollback("failed");

        let body = m.render();
        for name in [
            "tfguard_exec_total",
            "tfguard_denied_total",
            "tfguard_approvals_requested_total",
            "tfguard_approvals_consumed_total",
            "tfguard_exec_duration_seconds",
            "tfguard_snapshot_saves_total",
            "tfguard_auto_rollback_total",
        ] {
            assert!(body.contains(name), "missing metric {name} in render");
        }
        // Labels are encoded in insertion order; counters reflect every call.
        assert!(
            body.contains(
                "tfguard_exec_total{tool=\"kubectl\",outcome=\"success\"} 1",
            ),
            "{body}"
        );
        assert!(
            body.contains("tfguard_denied_total{tool=\"terraform\",verb=\"destroy\"} 1"),
            "{body}"
        );
        assert!(body.contains("tfguard_auto_rollback_total{status=\"failed\"} 1"), "{body}");
    }

    #[test]
    fn counters_accumulate_across_calls() {
        let m = Metrics::new();
        m.record_denial("kubectl", "delete");
        m.record_denial("kubectl", "delete");
        m.record_approval_requested();
        m.record_approval_requested();
        m.record_approval_requested();
        let body = m.render();
        assert!(
            body.contains("tfguard_denied_total{tool=\"kubectl\",verb=\"delete\"} 2"),
            "{body}"
        );
        assert!(
            body.contains("tfguard_approvals_requested_total 3"),
            "{body}"
        );
    }

    #[test]
    fn http_server_serves_metrics_and_404s_other_paths() {
        let metrics = Metrics::new();
        metrics.record_exec("docker", "failed");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let _ = serve_on(listener, metrics);
        });

        // Retry-connect: the server thread may not have entered accept yet.
        let mut stream = loop {
            match TcpStream::connect(addr) {
                Ok(stream) => break stream,
                Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => panic!("connect failed: {err}"),
            }
        };
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nhost: localhost\r\n\r\n")
            .unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).unwrap();
        let response = String::from_utf8_lossy(&buf).to_string();
        assert!(response.contains("HTTP/1.1 200 OK"), "{response}");
        assert!(
            response.contains("tfguard_exec_total"),
            "{response}"
        );

        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nhost: localhost\r\n\r\n")
            .unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).unwrap();
        let response = String::from_utf8_lossy(&buf).to_string();
        assert!(response.contains("HTTP/1.1 404 Not Found"), "{response}");
    }
}