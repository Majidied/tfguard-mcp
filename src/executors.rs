use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

use crate::types::ExecOutput;

/// Runs an allowlisted binary with argv only — no shell, no interpolation.
///
/// Safety checks, in order:
/// 1. `bin` must not contain `/`, `\`, or `..` (nor be empty).
/// 2. `cwd` must exist and be a directory.
/// 3. stdin is nulled, `kill_on_drop(true)`.
/// 4. The whole run is wrapped in `tokio::time::timeout`.
/// 5. stdout/stderr are truncated at char boundaries, never mid-codepoint.
/// 6. Wall-clock duration is recorded.
/// 7. Exit code is `status.code().unwrap_or(-1)`.
pub async fn run_process(
    bin: &str,
    args: &[String],
    cwd: &Path,
    timeout: Duration,
    max_output_bytes: usize,
) -> Result<ExecOutput> {
    // 1. Reject path-like or traversal binary names.
    if bin.is_empty() || bin.contains('/') || bin.contains('\\') || bin.contains("..") {
        bail!("refusing to execute binary '{bin}': path separators and '..' are forbidden");
    }
    // 2. cwd must exist and be a directory.
    if !cwd.is_dir() {
        bail!("cwd {} does not exist or is not a directory", cwd.display());
    }

    // 3. argv-only spawn, no shell, null stdin, kill on drop.
    let mut command = tokio::process::Command::new(bin);
    command
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .kill_on_drop(true);

    let started = Instant::now();
    // 4. Hard timeout; dropping the future kills the child (kill_on_drop).
    let output = tokio::time::timeout(timeout, command.output())
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "command '{bin}' timed out after {} ms and was killed",
                timeout.as_millis()
            )
        })?
        .with_context(|| format!("failed to spawn '{bin}'"))?;
    let duration_ms = started.elapsed().as_millis() as u64;

    // 5. Truncate safely at UTF-8 char boundaries.
    let (stdout, stdout_truncated) = truncate_utf8(&output.stdout, max_output_bytes);
    let (stderr, stderr_truncated) = truncate_utf8(&output.stderr, max_output_bytes);

    Ok(ExecOutput {
        // 7. Signal-terminated runs report -1.
        exit_code: output.status.code().unwrap_or(-1),
        stdout,
        stderr,
        truncated: stdout_truncated || stderr_truncated,
        duration_ms,
    })
}

/// Cuts `bytes` to at most `max_output_bytes` without splitting a UTF-8
/// codepoint. Returns `(text, truncated)`.
pub fn truncate_utf8(bytes: &[u8], max_output_bytes: usize) -> (String, bool) {
    if bytes.len() <= max_output_bytes {
        return (String::from_utf8_lossy(bytes).into_owned(), false);
    }
    let mut end = max_output_bytes;
    // Back off until `end` lands on a char boundary: a continuation byte has
    // the form 0b10xxxxxxxxxx; a boundary position never starts with one.
    while end > 0 && end < bytes.len() && (bytes[end] & 0xC0) == 0x80 {
        end -= 1;
    }
    (String::from_utf8_lossy(&bytes[..end]).into_owned(), true)
}

/// Resolves the working directory for a request and enforces the allowed-cwd
/// policy:
/// - `None` requested -> current dir.
/// - Empty `allowed_cwds` -> requested must equal the canonicalized current dir.
/// - Non-empty `allowed_cwds` -> requested must start with at least one
///   canonicalized allowed entry.
pub fn resolve_and_check_cwd(
    requested: Option<&Path>,
    allowed_cwds: &[PathBuf],
) -> Result<PathBuf> {
    let current = std::env::current_dir().context("failed to determine current directory")?;
    let current_canonical = current.canonicalize().unwrap_or_else(|_| current.clone());

    let requested = match requested {
        Some(path) => path.to_path_buf(),
        None => current.clone(),
    };
    let canonical = requested
        .canonicalize()
        .with_context(|| format!("cwd {} does not exist", requested.display()))?;

    if allowed_cwds.is_empty() {
        if canonical != current_canonical {
            bail!(
                "cwd {} is outside the current directory {} (no cwds are allowed)",
                canonical.display(),
                current_canonical.display()
            );
        }
        return Ok(canonical);
    }

    for allowed in allowed_cwds {
        let allowed_canonical = allowed
            .canonicalize()
            .with_context(|| format!("allowed cwd {} does not exist", allowed.display()))?;
        if canonical.starts_with(&allowed_canonical) {
            return Ok(canonical);
        }
    }
    bail!("cwd {} is not within any allowed cwd", canonical.display())
}

/// Canned result for tests that must not touch real clusters.
#[derive(Debug, Clone)]
pub struct MockOutcome {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

/// `Real` spawns processes; `Mock` pops queued outcomes. Chosen over a trait
/// to avoid lifetime gymnastics: zero generics, trivially cloneable.
#[derive(Debug, Clone)]
pub enum Runner {
    Real,
    Mock(Arc<Mutex<VecDeque<MockOutcome>>>),
}

impl Runner {
    pub fn real() -> Self {
        Self::Real
    }

    pub fn mock(outcomes: Vec<MockOutcome>) -> Self {
        Self::Mock(Arc::new(Mutex::new(outcomes.into())))
    }

    pub async fn run(
        &self,
        bin: &str,
        args: &[String],
        cwd: &Path,
        timeout: Duration,
        max_output_bytes: usize,
    ) -> Result<ExecOutput> {
        match self {
            Self::Real => run_process(bin, args, cwd, timeout, max_output_bytes).await,
            Self::Mock(queue) => {
                let outcome = queue
                    .lock()
                    .map_err(|_| anyhow::anyhow!("mock runner lock poisoned"))?
                    .pop_front()
                    .context("mock runner exhausted: no canned outcome queued")?;
                Ok(ExecOutput {
                    exit_code: outcome.exit_code,
                    stdout: outcome.stdout,
                    stderr: outcome.stderr,
                    truncated: false,
                    duration_ms: 0,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_utf8_respects_multibyte_boundaries() {
        // 'a' (1 byte) + '😀' (4 bytes) + 'b' (1 byte) = 6 bytes.
        let data = "a😀b".as_bytes();
        assert_eq!(data.len(), 6);

        // Cut lands inside the emoji -> back off to the last safe boundary.
        let (text, truncated) = truncate_utf8(data, 2);
        assert_eq!(text, "a");
        assert!(truncated);

        // Exact boundary after the emoji -> keeps it whole.
        let (text, truncated) = truncate_utf8(data, 5);
        assert_eq!(text, "a😀");
        assert!(truncated);

        // Fits entirely -> untouched, not truncated.
        let (text, truncated) = truncate_utf8(data, 10);
        assert_eq!(text, "a😀b");
        assert!(!truncated);

        // Two-byte accent: "héllo" = h(1) + é(2) + llo(3).
        let accented = "héllo".as_bytes();
        let (text, truncated) = truncate_utf8(accented, 2);
        assert_eq!(text, "h");
        assert!(truncated);
        let (text, truncated) = truncate_utf8(accented, 3);
        assert_eq!(text, "hé");
        assert!(truncated);
    }

    #[tokio::test]
    async fn run_process_rejects_binary_with_slash() {
        let tmp = tempfile::tempdir().unwrap();
        for bad in ["kubectl/evil", "sub\\dir", "../terraform", "evil..bin", ""] {
            let err = run_process(bad, &[], tmp.path(), Duration::from_secs(1), 1024)
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("refusing to execute"),
                "for '{bad}' got: {err}"
            );
        }
        // cwd must be an existing directory.
        let not_a_dir = tmp.path().join("file.txt");
        std::fs::write(&not_a_dir, "x").unwrap();
        let err = run_process("echo", &[], &not_a_dir, Duration::from_secs(1), 1024)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not a directory"), "got: {err}");
    }

    #[tokio::test]
    async fn run_process_captures_stdout_and_exit_code() {
        let tmp = tempfile::tempdir().unwrap();
        let out = run_process(
            "echo",
            &["hello".to_string(), "world".to_string()],
            tmp.path(),
            Duration::from_secs(5),
            65536,
        )
        .await
        .expect("echo should run");
        assert_eq!(out.exit_code, 0);
        assert!(out.stdout.contains("hello world"), "got: {}", out.stdout);
        assert!(out.stderr.is_empty());
        assert!(!out.truncated);
        assert!(out.duration_ms < 5000);

        // Output cap is enforced.
        let out = run_process(
            "echo",
            &["x".repeat(5000)],
            tmp.path(),
            Duration::from_secs(5),
            100,
        )
        .await
        .expect("echo should run");
        assert!(out.truncated);
        assert!(out.stdout.len() <= 100);
    }

    #[test]
    fn resolve_and_check_cwd_enforces_allowed_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let current = std::env::current_dir().unwrap();

        // None -> current dir, allowed empty -> must equal current dir.
        let resolved = resolve_and_check_cwd(None, &[]).unwrap();
        assert_eq!(resolved, current.canonicalize().unwrap());

        // Explicit current dir is fine.
        let resolved = resolve_and_check_cwd(Some(&current), &[]).unwrap();
        assert_eq!(resolved, current.canonicalize().unwrap());

        // Non-current dir rejected when allowed list is empty.
        let err = resolve_and_check_cwd(Some(tmp.path()), &[]).unwrap_err();
        assert!(
            err.to_string().contains("outside the current directory"),
            "got: {err}"
        );

        // Non-empty allowed list: subdir of allowed root passes.
        let allowed = tmp.path().canonicalize().unwrap();
        let subdir = allowed.join("deep");
        std::fs::create_dir_all(&subdir).unwrap();
        let resolved =
            resolve_and_check_cwd(Some(&subdir), std::slice::from_ref(&allowed)).unwrap();
        assert_eq!(resolved, subdir);

        // Outside the allowed root is rejected.
        let err =
            resolve_and_check_cwd(Some(&current), std::slice::from_ref(&allowed)).unwrap_err();
        assert!(
            err.to_string().contains("not within any allowed cwd"),
            "got: {err}"
        );

        // Missing requested cwd -> descriptive error.
        let err = resolve_and_check_cwd(Some(&allowed.join("ghost")), &[allowed]).unwrap_err();
        assert!(err.to_string().contains("does not exist"), "got: {err}");
    }
}
