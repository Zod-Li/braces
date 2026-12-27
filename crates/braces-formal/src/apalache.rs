use std::path::Path;
use std::process::Command;
use std::time::Duration;

use braces_ir::read_bounded_regular_file;
use braces_sandbox::run_supervised;
use serde::{Deserialize, Serialize};

use crate::FormalError;
use crate::cfg_parser::is_tla_ident;
use crate::provers::common::{discover_and_verify_tool, sanitize_prover_env};
use crate::scanner::{FormalToolStatus, parse_tla_tree};

const MAX_SPEC_BYTES: u64 = 4 * 1024 * 1024;

/// Configuration for an Apalache inductive invariant check (`ADR-0010`).
pub struct ApalacheCheckSpec<'a> {
    pub spec_path: &'a Path,
    pub init: &'a str,
    pub next: &'a str,
    pub ind_inv: &'a str,
    pub expected_sha256: Option<&'a str>,
    pub timeout_secs: u64,
}

/// Honest result from [`run_apalache_inductive_check`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApalacheCheckReport {
    pub module_path: String,
    pub status: FormalToolStatus,
    pub has_type_annotations: bool,
    pub init_step_passed: bool,
    pub inductive_step_passed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_sha256: Option<String>,
    pub diagnostics: Vec<String>,
}

/// Returns `true` when `tla_source` declares a non-empty Apalache Snowcat `@type: <expr>`
/// annotation inside a real `tree-sitter-tlaplus` comment node (never inside string literals).
#[must_use]
pub fn check_apalache_type_annotations(tla_source: &str) -> bool {
    let Ok(tree) = parse_tla_tree(tla_source) else {
        return false;
    };
    let bytes = tla_source.as_bytes();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if matches!(node.kind(), "comment" | "block_comment")
            && node.utf8_text(bytes).is_ok_and(comment_has_non_empty_type_expr)
        {
            return true;
        }
        let mut cur = node.walk();
        for child in node.children(&mut cur) {
            stack.push(child);
        }
    }
    false
}

fn comment_has_non_empty_type_expr(comment_text: &str) -> bool {
    let cleaned = comment_text
        .trim()
        .trim_start_matches("(*")
        .trim_end_matches("*)")
        .trim_start_matches("\\*");
    let Some(pos) = cleaned.as_bytes().windows(6).position(|w| w == b"@type:") else {
        return false;
    };
    cleaned
        .get(pos + 6..)
        .is_some_and(|rest| {
            rest.trim()
                .bytes()
                .any(|b| b.is_ascii_alphanumeric() || matches!(b, b'[' | b'(' | b'{' | b'<'))
        })
}

/// Executes a two-step Apalache inductive invariant proof (`--length=0` base + `--length=1` inductive step),
/// honestly returning [`FormalToolStatus::Unavailable`] when `apalache-mc` is not installed.
pub fn run_apalache_inductive_check(
    spec: &ApalacheCheckSpec<'_>,
) -> Result<ApalacheCheckReport, FormalError> {
    let module_path = spec.spec_path.to_string_lossy().to_string();
    for (label, ident) in [
        ("init", spec.init),
        ("next", spec.next),
        ("ind_inv", spec.ind_inv),
    ] {
        if !is_tla_ident(ident) {
            return Err(FormalError::ConfigPragma(format!(
                "invalid Apalache `{label}` identifier `{ident}` (refusing CLI flag injection)"
            )));
        }
    }
    let src = read_bounded_regular_file(spec.spec_path, MAX_SPEC_BYTES, "TLA+ spec")
        .map_err(|e| FormalError::SpecSyntax(e.to_string()))?;
    if !check_apalache_type_annotations(&src) {
        return Ok(ApalacheCheckReport {
            module_path,
            status: FormalToolStatus::Failed,
            has_type_annotations: false,
            init_step_passed: false,
            inductive_step_passed: false,
            binary_sha256: None,
            diagnostics: vec![
                "Apalache requires non-empty `@type: <expr>` Snowcat annotations inside TLA+ comments".into(),
            ],
        });
    }
    let Some((bin, bin_sha)) =
        discover_and_verify_tool("apalache-mc", "APALACHE_BIN", spec.expected_sha256)?
    else {
        return Ok(ApalacheCheckReport {
            module_path,
            status: FormalToolStatus::Unavailable,
            has_type_annotations: true,
            init_step_passed: false,
            inductive_step_passed: false,
            binary_sha256: None,
            diagnostics: vec!["`apalache-mc` not found on PATH; inductive proof unavailable".into()],
        });
    };
    execute_two_step_inductive(&bin, &bin_sha, spec, module_path)
}

fn execute_two_step_inductive(
    bin: &Path,
    bin_sha: &str,
    spec: &ApalacheCheckSpec<'_>,
    module_path: String,
) -> Result<ApalacheCheckReport, FormalError> {
    let dur = Duration::from_secs(spec.timeout_secs.max(10));
    let out_dir = tempfile::TempDir::new()?;
    let out_arg = format!("--out-dir={}", out_dir.path().display());
    let mut diags = Vec::new();
    let base_args = [
        "check".into(),
        out_arg.clone(),
        format!("--init={}", spec.init),
        format!("--inv={}", spec.ind_inv),
        "--length=0".into(),
        "--".into(),
        module_path.clone(),
    ];
    let init_ok = run_apalache_step(bin, &base_args, dur, &mut diags)?;
    let ind_args = [
        "check".into(),
        out_arg,
        format!("--init={}", spec.ind_inv),
        format!("--next={}", spec.next),
        format!("--inv={}", spec.ind_inv),
        "--length=1".into(),
        "--".into(),
        module_path.clone(),
    ];
    let ind_ok = if init_ok {
        run_apalache_step(bin, &ind_args, dur, &mut diags)?
    } else {
        false
    };
    Ok(ApalacheCheckReport {
        module_path,
        status: if init_ok && ind_ok { FormalToolStatus::Passed } else { FormalToolStatus::Failed },
        has_type_annotations: true,
        init_step_passed: init_ok,
        inductive_step_passed: ind_ok,
        binary_sha256: Some(bin_sha.to_string()),
        diagnostics: diags,
    })
}

fn run_apalache_step(
    bin: &Path,
    args: &[String],
    timeout: Duration,
    diags: &mut Vec<String>,
) -> Result<bool, FormalError> {
    let mut cmd = Command::new(bin);
    sanitize_prover_env(&mut cmd);
    cmd.args(args);
    let out = run_supervised(&mut cmd, timeout, timeout)?;
    let combined = format!("{}\n{}", out.stdout, out.stderr);
    let confirmed_ok = combined.contains("The outcome is: NoError")
        || combined.contains("Checker reports no error");
    if out.exit_code == 0 && confirmed_ok {
        return Ok(true);
    }
    let summary: String = combined
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(5)
        .collect::<Vec<_>>()
        .join(" | ");
    if out.exit_code == 0 {
        diags.push(format!(
            "apalache-mc exited 0 without `NoError` confirmation: {summary}"
        ));
    } else {
        diags.push(format!(
            "apalache-mc failed (exit {}): {summary}",
            out.exit_code
        ));
    }
    Ok(false)
}
