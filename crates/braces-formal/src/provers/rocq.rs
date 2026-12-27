use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use braces_ir::{AssuranceLevel, FormalProofReceipt};
use braces_sandbox::run_supervised;

use crate::FormalError;
use crate::provers::ProverExecCtx;
use crate::provers::common::{
    MAX_PROOF_SOURCE_BYTES, ReceiptOutcome, discover_and_verify_tool, make_receipt,
    read_contained_source, rel_display, sanitize_prover_env,
};

const ROCQ_FORBIDDEN_WORDS: &[&str] = &[
    "Admitted",
    "admit",
    "Axiom",
    "Axioms",
    "Parameter",
    "Parameters",
    "Conjecture",
    "Conjectures",
    "Hypothesis",
    "Hypotheses",
    "Variable",
    "Variables",
    "Give_up",
    "bypass_check",
    "Redirect",
    "Primitive",
    "Register",
    "Drop",
    "Cd",
];
const ROCQ_FORBIDDEN_PHRASES: &[(&str, &str)] = &[
    ("Admit", "Obligations"),
    ("Extract", "Constant"),
    ("Extract", "Inductive"),
    ("Declare", "ML"),
    ("Unset", "Guard"),
    ("Unset", "Positivity"),
    ("Unset", "Universe"),
];
const ROCQ_UNCLOSED_MARKERS: &[&str] = &[
    "Axioms:",
    "Axiom:",
    "Section Variables:",
    "Parameters:",
    "Hypothesis:",
    "Conjectures:",
];

/// Audits Rocq/Coq `.v` source after stripping nested `(* ... *)` comments and `"..."` strings;
/// fails closed on unclosed comments/strings and rejects `Admitted`/`admit`/`Axiom`/`Parameter`/`Conjecture`/`Hypothesis`/`Variable`/`Give_up`/`Extract`.
#[must_use]
pub fn audit_rocq_source(source: &str) -> Vec<String> {
    let stripped = match strip_rocq_comments_and_strings(source) {
        Ok(s) => s,
        Err(err) => return vec![err],
    };
    let tokens: Vec<&str> = stripped
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .collect();
    let mut reasons = Vec::new();
    for &tok in &tokens {
        if ROCQ_FORBIDDEN_WORDS.contains(&tok) {
            reasons.push(format!("forbidden Rocq/Coq declaration `{tok}` detected in proof"));
        }
    }
    for win in tokens.windows(2) {
        if let [a, b] = win
            && ROCQ_FORBIDDEN_PHRASES.contains(&(*a, *b))
        {
            reasons.push(format!("forbidden Rocq/Coq command `{a} {b}` detected in proof"));
        }
    }
    if stripped.contains("-type-in-type") || stripped.contains("-impredicative-set") {
        reasons.push("forbidden unsound Rocq/Coq flag (`-type-in-type`/`-impredicative-set`) detected".into());
    }
    reasons.sort();
    reasons.dedup();
    reasons
}

/// Validates `Print Assumptions` output is non-empty, contains at least one
/// `Closed under the global context` line, and contains zero residual axiom/section-variable lines.
#[must_use]
pub fn validate_rocq_assumptions(output: &str) -> Vec<String> {
    let non_empty: Vec<&str> = output.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if non_empty.is_empty() {
        return vec!["missing Rocq `Print Assumptions` output (`Closed under the global context` required)".into()];
    }
    let mut closed_count = 0usize;
    for &line in &non_empty {
        if line == "Closed under the global context" {
            closed_count += 1;
            continue;
        }
        if ROCQ_UNCLOSED_MARKERS.iter().any(|m| line.contains(m)) {
            return vec![format!("Rocq `Print Assumptions` is not closed under global context: {line}")];
        }
    }
    if closed_count == 0 {
        return vec![format!(
            "Rocq `Print Assumptions` missing `Closed under the global context`: {}",
            non_empty[0]
        )];
    }
    Vec::new()
}

/// Runs the `RocqDriver`: static cheat audit first, then `coqc`/`rocq` + `coqchk -silent -o <mod>`.
pub fn verify_rocq(ctx: &ProverExecCtx<'_>) -> Result<FormalProofReceipt, FormalError> {
    let proof_target = ctx.proof_path.unwrap_or(ctx.target_path);
    let (target_abs, src, sha) =
        read_contained_source(ctx.repo_root, proof_target, "Rocq proof")?;
    let rel_target = rel_display(ctx.repo_root, &target_abs);
    let mut reasons = audit_rocq_source(&src);
    let mut visited = std::collections::BTreeSet::new();
    visited.insert(target_abs.clone());
    let mut imp_ctx = RocqImportAuditCtx {
        repo_root: ctx.repo_root,
        visited: &mut visited,
        reasons: &mut reasons,
    };
    audit_rocq_local_imports(&mut imp_ctx, &target_abs, &src, 0);
    if !reasons.is_empty() {
        return Ok(make_receipt(
            "rocq",
            rel_target,
            sha,
            None,
            ReceiptOutcome {
                status: "invalid_proof_artifact",
                assurance: AssuranceLevel::Unverified,
                reasons,
            },
        ));
    }
    run_rocq_and_checker(ctx, &target_abs, rel_target, sha)
}

struct RocqImportAuditCtx<'a> {
    repo_root: &'a Path,
    visited: &'a mut std::collections::BTreeSet<PathBuf>,
    reasons: &'a mut Vec<String>,
}

fn resolve_rocq_local_file(
    repo_root: &Path,
    repo_canon: &Path,
    parent: &Path,
    mod_name: &str,
) -> Option<PathBuf> {
    if mod_name.starts_with('.') || mod_name.contains("..") {
        return None;
    }
    let rel_file = format!("{}.v", mod_name.replace('.', "/"));
    let p = [parent.join(&rel_file), repo_root.join(&rel_file)]
        .into_iter()
        .find(|cand| cand.is_file())?;
    let canon = std::fs::canonicalize(&p).ok()?;
    canon.starts_with(repo_canon).then_some(canon)
}

fn audit_rocq_local_imports(
    ctx: &mut RocqImportAuditCtx<'_>,
    current_path: &Path,
    source: &str,
    depth: usize,
) {
    if depth >= 8 {
        ctx.reasons
            .push("Rocq local import recursion exceeded depth limit (8)".into());
        return;
    }
    let parent = current_path.parent().unwrap_or(ctx.repo_root);
    let Ok(repo_canon) = std::fs::canonicalize(ctx.repo_root) else {
        return;
    };
    for mod_name in extract_rocq_local_refs(source) {
        let Some(canon) = resolve_rocq_local_file(ctx.repo_root, &repo_canon, parent, &mod_name)
        else {
            continue;
        };
        if !ctx.visited.insert(canon.clone()) {
            continue;
        }
        let Ok(imp_src) =
            braces_ir::read_bounded_regular_file(&canon, MAX_PROOF_SOURCE_BYTES, "Rocq import")
        else {
            continue;
        };
        for r in audit_rocq_source(&imp_src) {
            ctx.reasons
                .push(format!("imported Rocq module `{mod_name}`: {r}"));
        }
        audit_rocq_local_imports(ctx, &canon, &imp_src, depth + 1);
    }
}

fn extract_rocq_local_refs(source: &str) -> Vec<String> {
    let Ok(stripped) = strip_rocq_comments_and_strings(source) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in stripped.lines() {
        let t = line.trim();
        let rest = t
            .strip_prefix("Require Import ")
            .or_else(|| t.strip_prefix("Require Export "))
            .or_else(|| t.strip_prefix("Require "))
            .or_else(|| t.strip_prefix("Load "));
        if let Some(after) = rest {
            for tok in after.trim_end_matches('.').split_whitespace() {
                if !tok.is_empty()
                    && tok
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
                {
                    out.push(tok.to_string());
                }
            }
        }
    }
    out
}

fn run_rocq_and_checker(
    ctx: &ProverExecCtx<'_>,
    target_abs: &Path,
    rel_target: String,
    sha: String,
) -> Result<FormalProofReceipt, FormalError> {
    let rocq_pin = ctx.formal_cfg.toolchains.get("rocq").map(String::as_str);
    let chk_pin = ctx.formal_cfg.toolchains.get("coqchk").map(String::as_str);
    let compiler = match discover_and_verify_tool("coqc", "ROCQ_BIN", rocq_pin)? {
        Some(found) => Some(found),
        None => discover_and_verify_tool("rocq", "ROCQ_BIN", rocq_pin)?,
    };
    let Some((comp_bin, comp_sha)) = compiler else {
        return Ok(make_receipt(
            "rocq",
            rel_target,
            sha,
            None,
            ReceiptOutcome {
                status: "unavailable",
                assurance: AssuranceLevel::Unverified,
                reasons: vec!["`coqc`/`rocq` not found on PATH".into()],
            },
        ));
    };
    let Some((checker_bin, _)) = discover_and_verify_tool("coqchk", "COQCHK_BIN", chk_pin)? else {
        return Ok(make_receipt(
            "rocq",
            rel_target,
            sha,
            Some(comp_sha),
            ReceiptOutcome {
                status: "unavailable",
                assurance: AssuranceLevel::Unverified,
                reasons: vec!["`coqchk` not found on PATH; independent kernel check unavailable".into()],
            },
        ));
    };
    let errs = invoke_rocq_pipeline(ctx, &comp_bin, &checker_bin, target_abs)?;
    let outcome = if errs.is_empty() {
        ReceiptOutcome {
            status: "passed",
            assurance: AssuranceLevel::CodeProved,
            reasons: Vec::new(),
        }
    } else {
        ReceiptOutcome {
            status: "failed",
            assurance: AssuranceLevel::Unverified,
            reasons: errs,
        }
    };
    Ok(make_receipt("rocq", rel_target, sha, Some(comp_sha), outcome))
}

fn invoke_rocq_pipeline(
    ctx: &ProverExecCtx<'_>,
    comp_bin: &Path,
    checker_bin: &Path,
    target_abs: &Path,
) -> Result<Vec<String>, FormalError> {
    let dur = Duration::from_secs(ctx.formal_cfg.timeout_secs.max(15));
    let stage = tempfile::TempDir::new()?;
    let mod_name = target_abs
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Main");
    let staged_v = stage.path().join(format!("{mod_name}.v"));
    let src = braces_ir::read_bounded_regular_file(target_abs, MAX_PROOF_SOURCE_BYTES, "Rocq proof")
        .map_err(|e| FormalError::SpecSyntax(e.to_string()))?;
    std::fs::write(&staged_v, src)?;

    let mut cmd = Command::new(comp_bin);
    sanitize_prover_env(&mut cmd);
    cmd.arg(&staged_v).current_dir(stage.path());
    let out = run_supervised(&mut cmd, dur, dur)?;
    let combined = format!("{}\n{}", out.stdout, out.stderr);
    let mut errs = validate_rocq_assumptions(&combined);
    if out.exit_code != 0 {
        errs.push(format!("`coqc` failed with exit code {}", out.exit_code));
    }
    if errs.is_empty() {
        let mut chk_cmd = Command::new(checker_bin);
        sanitize_prover_env(&mut chk_cmd);
        chk_cmd.args(["-silent", "-o", mod_name]).current_dir(stage.path());
        let chk_out = run_supervised(&mut chk_cmd, dur, dur)?;
        if chk_out.exit_code != 0 {
            errs.push(format!(
                "`coqchk -silent -o` failed (exit {})",
                chk_out.exit_code
            ));
        }
    }
    Ok(errs)
}

#[derive(Default)]
struct RocqStrip {
    depth: usize,
    in_str: bool,
    out: Vec<u8>,
}

impl RocqStrip {
    fn step(&mut self, b: &[u8], i: usize) -> usize {
        if self.depth > 0 {
            return self.step_block(b, i);
        }
        if self.in_str {
            return self.step_str(b, i);
        }
        self.step_normal(b, i)
    }

    fn step_block(&mut self, b: &[u8], i: usize) -> usize {
        let next = b.get(i + 1).copied();
        if b[i] == b'(' && next == Some(b'*') {
            self.depth += 1;
            return i + 2;
        }
        if b[i] == b'*' && next == Some(b')') {
            self.depth -= 1;
            return i + 2;
        }
        if b[i] == b'\n' {
            self.out.push(b'\n');
        }
        i + 1
    }

    fn step_str(&mut self, b: &[u8], i: usize) -> usize {
        if b[i] == b'"' && b.get(i + 1) == Some(&b'"') {
            return i + 2;
        }
        if b[i] == b'"' {
            self.in_str = false;
        }
        i + 1
    }

    fn step_normal(&mut self, b: &[u8], i: usize) -> usize {
        let next = b.get(i + 1).copied();
        if b[i] == b'(' && next == Some(b'*') {
            self.depth = 1;
            self.out.push(b' ');
            return i + 2;
        }
        if b[i] == b'"' {
            self.in_str = true;
            self.out.push(b' ');
            return i + 1;
        }
        self.out.push(b[i]);
        i + 1
    }
}

fn strip_rocq_comments_and_strings(src: &str) -> Result<String, String> {
    let b = src.as_bytes();
    let mut st = RocqStrip {
        out: Vec::with_capacity(b.len()),
        ..RocqStrip::default()
    };
    let mut i = 0;
    while i < b.len() {
        i = st.step(b, i);
    }
    if st.depth != 0 {
        return Err("unterminated `(* ... *)` block comment in Rocq proof".into());
    }
    if st.in_str {
        return Err("unterminated string literal in Rocq proof".into());
    }
    Ok(String::from_utf8_lossy(&st.out).to_string())
}
