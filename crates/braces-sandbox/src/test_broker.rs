use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use braces_ir::{BracesManifest, SandboxRole, is_polyglot_test_path, normalize_workspace_rel};
use globset::GlobSet;
use serde::{Deserialize, Serialize};

use crate::SandboxError;
use crate::watchdog::run_supervised;
use crate::witness::build_glob_set;

const FORBIDDEN_TEST_FLAGS: &[&str] = &[
    "-c",
    "--pdb",
    "--showlocals",
    "-l",
    "--tb=long",
    "--tb=native",
    "--capture=no",
    "-s",
];

/// Structured result emitted by the whitelisted out-of-sandbox [`run_test_broker`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestBrokerReport {
    pub runner: String,
    pub exit_code: i32,
    pub redacted_frames: usize,
    pub stdout: String,
    pub stderr: String,
}

/// Executes a manifest-whitelisted test runner outside blind-tdd file-read confinement
/// (enabling interpreted Python/TS imports) while stripping private `ProdImpl` stack-frame source lines.
pub fn run_test_broker(
    repo_root: &Path,
    manifest: &BracesManifest,
    runner_id: &str,
    extra_args: &[String],
) -> Result<TestBrokerReport, SandboxError> {
    let Some(base_argv) = manifest.sandbox.test_runners.get(runner_id) else {
        let known: Vec<&str> = manifest.sandbox.test_runners.keys().map(String::as_str).collect();
        return Err(SandboxError::Execution(format!(
            "unknown test runner `{runner_id}` (allowed: {})",
            known.join(", ")
        )));
    };
    let Some((program, prefix_args)) = base_argv.split_first() else {
        return Err(SandboxError::EmptyCommand);
    };
    validate_extra_test_args(extra_args)?;

    let mut cmd = Command::new(program);
    cmd.args(prefix_args)
        .args(extra_args)
        .current_dir(repo_root)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("BRACES_TEST_BROKER", "1");

    let idle = Duration::from_secs(manifest.sandbox.idle_timeout_secs);
    let wall = Duration::from_secs(manifest.sandbox.wall_timeout_secs);
    let out = run_supervised(&mut cmd, idle, wall)?;

    let blind_pol = manifest.sandbox.policy_for_role(SandboxRole::BlindTdd);
    let mut public_globs = blind_pol.allow_read;
    public_globs.extend(manifest.architecture.dag.effective_public_roots());
    let public_set = build_glob_set(&public_globs)?;

    let (stdout, r1) = redact_private_impl_frames(&out.stdout, repo_root, &public_set);
    let (stderr, r2) = redact_private_impl_frames(&out.stderr, repo_root, &public_set);
    Ok(TestBrokerReport {
        runner: runner_id.to_string(),
        exit_code: out.exit_code,
        redacted_frames: r1.saturating_add(r2),
        stdout,
        stderr,
    })
}

fn validate_extra_test_args(args: &[String]) -> Result<(), SandboxError> {
    for arg in args {
        if FORBIDDEN_TEST_FLAGS.contains(&arg.as_str())
            || arg.starts_with("--tb=long")
            || arg.starts_with("--tb=native")
            || arg.starts_with("-o=")
        {
            return Err(SandboxError::Execution(format!(
                "test-broker rejected unsafe runner flag `{arg}`"
            )));
        }
    }
    Ok(())
}

/// Projection operator `O_Broker`: folds source code lines from `ProdSource \ PublicSurface`
/// stack frames while preserving `TestSource`, `PublicSurface`, and contract value diffs.
#[must_use]
pub fn redact_private_impl_frames(
    raw: &str,
    repo_root: &Path,
    public_set: &GlobSet,
) -> (String, usize) {
    let root_prefix = format!("{}/", repo_root.to_string_lossy().trim_end_matches('/'));
    let mut out = String::with_capacity(raw.len());
    let mut in_private_frame = false;
    let mut redacted = 0usize;

    for line in raw.lines() {
        if let Some(frame_path) = extract_frame_path(line, &root_prefix) {
            if is_private_prod_frame(&frame_path, public_set) {
                in_private_frame = true;
                redacted += 1;
                let _ = writeln!(out, "[REDACTED ProdImpl frame: {frame_path}]");
                continue;
            }
            in_private_frame = false;
        } else if in_private_frame {
            if is_indented_source_excerpt(line) {
                continue;
            }
            in_private_frame = false;
        }
        out.push_str(line);
        out.push('\n');
    }
    (out, redacted)
}

fn extract_frame_path(line: &str, root_prefix: &str) -> Option<String> {
    let trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix("File \"")
        && let Some((raw_p, _)) = rest.split_once('"')
    {
        return Some(strip_root_prefix(raw_p, root_prefix));
    }
    if let Some((raw_p, rest)) = trimmed.split_once(':')
        && rest.chars().next().is_some_and(|c| c.is_ascii_digit())
        && looks_like_source_file(raw_p)
    {
        return Some(strip_root_prefix(raw_p, root_prefix));
    }
    None
}

fn strip_root_prefix(raw: &str, root_prefix: &str) -> String {
    let stripped = raw.strip_prefix(root_prefix).unwrap_or(raw);
    normalize_workspace_rel(stripped)
}

fn looks_like_source_file(path: &str) -> bool {
    Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| {
            matches!(
                e.to_ascii_lowercase().as_str(),
                "py" | "rs" | "go" | "ts" | "tsx" | "js" | "java" | "kt"
            )
        })
}

fn is_private_prod_frame(rel_path: &str, public_set: &GlobSet) -> bool {
    if !looks_like_source_file(rel_path)
        || is_polyglot_test_path(rel_path)
        || public_set.is_match(rel_path)
    {
        return false;
    }
    !rel_path.starts_with('/') && !rel_path.starts_with("site-packages/")
}

fn is_indented_source_excerpt(line: &str) -> bool {
    line.starts_with("    ") || line.starts_with('\t') || line.trim().starts_with('^')
}
