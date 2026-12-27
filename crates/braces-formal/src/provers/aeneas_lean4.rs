use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::PathBuf;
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

const LEAN_FORBIDDEN_WORDS: &[&str] = &[
    "sorry",
    "admit",
    "axiom",
    "constant",
    "partial",
    "unsafe",
    "native_decide",
    "bv_decide",
    "sorryAx",
    "opaque",
    "eval",
    "elab",
    "macro",
    "syntax",
    "initialize",
    "builtin_initialize",
    "run_cmd",
    "run_elab",
    "meta",
    "addDecl",
    "axiomDecl",
    "ofReduceBool",
    "trustCompiler",
    "mkSorry",
    "export",
];
const LEAN_FORBIDDEN_ATTR_NAMES: &[&str] = &["extern", "implemented_by", "csimp"];
const LEAN_ALLOWED_AXIOMS: &[&str] = &["propext", "Classical.choice", "Quot.sound"];

/// Audits Lean 4 source after stripping `--` line comments, nested `/- ... -/` block comments,
/// character literals (`'"'`), and string literals; fails closed on unclosed comments/strings and
/// rejects `sorry`/`admit`/`axiom`/`constant`/`partial`/`unsafe` and `@[...]`/`attribute [...]` cheats.
#[must_use]
pub fn audit_lean4_source(source: &str) -> Vec<String> {
    let stripped = match strip_lean4_comments_and_strings(source) {
        Ok(s) => s,
        Err(err) => return vec![err],
    };
    let mut reasons = Vec::new();
    scan_lean4_attribute_blocks(&stripped, &mut reasons);
    for tok in split_ident_tokens(&stripped) {
        if LEAN_FORBIDDEN_WORDS.contains(&tok) {
            reasons.push(format!("forbidden Lean 4 keyword `{tok}` detected in proof"));
        }
    }
    reasons.sort();
    reasons.dedup();
    reasons
}

fn scan_lean4_attribute_blocks(stripped: &str, reasons: &mut Vec<String>) {
    let bytes = stripped.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let open_bracket = if bytes[i] == b'@' && bytes.get(i + 1) == Some(&b'[') {
            Some(i + 2)
        } else if bytes.get(i..).is_some_and(|s| s.starts_with(b"attribute"))
            && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'))
        {
            find_attr_command_bracket(stripped, i + "attribute".len())
        } else {
            None
        };
        let Some(start) = open_bracket else {
            i += 1;
            continue;
        };
        let Some(tail) = bytes.get(start..).and_then(|s| std::str::from_utf8(s).ok()) else {
            i += 1;
            continue;
        };
        let Some(close_rel) = find_matching_bracket(tail) else {
            reasons.push("unterminated Lean 4 attribute list `[`".into());
            return;
        };
        if let Some(inner) = tail.get(..close_rel) {
            check_attr_list_tokens(inner, reasons);
        }
        i = start + close_rel + 1;
    }
}

fn find_attr_command_bracket(src: &str, after_kw: usize) -> Option<usize> {
    let rest = src.as_bytes().get(after_kw..)?;
    let first_non_ws = rest.iter().position(|b| !b.is_ascii_whitespace())?;
    if first_non_ws == 0 {
        return None;
    }
    let idx = after_kw + first_non_ws;
    (src.as_bytes().get(idx) == Some(&b'[')).then_some(idx + 1)
}

fn find_matching_bracket(tail: &str) -> Option<usize> {
    let mut depth = 1usize;
    for (idx, b) in tail.bytes().enumerate() {
        if b == b'[' {
            depth += 1;
        } else if b == b']' {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

fn check_attr_list_tokens(inner: &str, reasons: &mut Vec<String>) {
    for entry in inner.split(',') {
        let head = entry
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .filter(|t| !t.is_empty())
            .find(|t| !matches!(*t, "local" | "scoped" | "noncomputable"))
            .unwrap_or("");
        if LEAN_FORBIDDEN_ATTR_NAMES.contains(&head) {
            reasons.push(format!("forbidden Lean 4 attribute `{head}` detected in proof"));
        }
    }
}

struct LeanAxiomScan {
    reasons: Vec<String>,
    matched_lines: usize,
    rest_buf: String,
    in_bracket: bool,
}

impl LeanAxiomScan {
    fn feed(&mut self, line: &str) {
        if self.in_bracket {
            self.rest_buf.push(' ');
            self.rest_buf.push_str(line.trim());
            if line.contains(']') {
                self.in_bracket = false;
                check_lean_axiom_list(&self.rest_buf, &mut self.reasons);
                self.rest_buf.clear();
            }
            return;
        }
        if line.contains("does not depend on any axioms") {
            self.matched_lines += 1;
            return;
        }
        let Some(rest) = line
            .find("depends on axioms:")
            .and_then(|pos| line.get(pos + "depends on axioms:".len()..))
            .map(str::trim)
        else {
            return;
        };
        self.matched_lines += 1;
        if rest.contains('[') && !rest.contains(']') {
            self.in_bracket = true;
            self.rest_buf.push_str(rest);
        } else {
            check_lean_axiom_list(rest, &mut self.reasons);
        }
    }
}

/// Validates `#print axioms` output strictly restricts axioms to `{propext, Classical.choice, Quot.sound}`
/// and accepts pure constructive theorems (`does not depend on any axioms`).
#[must_use]
pub fn validate_lean4_print_axioms(output: &str) -> Vec<String> {
    let mut scan = LeanAxiomScan {
        reasons: Vec::new(),
        matched_lines: 0,
        rest_buf: String::new(),
        in_bracket: false,
    };
    for line in output.lines() {
        scan.feed(line);
    }
    if scan.in_bracket {
        scan.reasons
            .push("unterminated `depends on axioms: [...]` output".into());
    }
    if scan.matched_lines == 0 {
        scan.reasons
            .push("missing `#print axioms` output (`depends on axioms: [...]` required)".into());
    }
    scan.reasons
}

fn check_lean_axiom_list(rest: &str, reasons: &mut Vec<String>) {
    let inner = rest.trim().trim_start_matches('[').trim_end_matches(']');
    for ax in inner.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if !LEAN_ALLOWED_AXIOMS.contains(&ax) {
            reasons.push(format!("forbidden Lean 4 axiom `{ax}` in `#print axioms` output"));
        }
    }
}

/// Extracts a unique `source_sha256` cryptographic binding from a Lean 4 file (`source_sha256: <64-hex>`).
/// Returns `None` if absent or if conflicting `source_sha256:` values exist.
#[must_use]
pub fn extract_lean4_source_sha256(lean_source: &str) -> Option<String> {
    extract_unique_lean4_sha(lean_source).ok().flatten()
}

fn extract_unique_lean4_sha(lean_source: &str) -> Result<Option<String>, String> {
    let mut found = BTreeSet::new();
    for line in lean_source.lines() {
        let mut cursor = line;
        while let Some(pos) = cursor.find("source_sha256:") {
            let Some(after) = cursor.get(pos + "source_sha256:".len()..) else {
                break;
            };
            let tok: String = after
                .trim()
                .chars()
                .take_while(char::is_ascii_hexdigit)
                .collect();
            if tok.len() == 64 {
                found.insert(tok.to_ascii_lowercase());
            }
            cursor = after;
        }
    }
    if found.len() > 1 {
        return Err("conflicting multiple `source_sha256` bindings in Lean 4 proof".into());
    }
    Ok(found.into_iter().next())
}

/// Runs the `AeneasLean4Driver`: enforces cryptographic `source_sha256` binding to production Rust,
/// runs static Lean 4 cheat audit, then invokes `lean` + `lean4checker --fresh <module>`.
pub fn verify_aeneas_lean4(ctx: &ProverExecCtx<'_>) -> Result<FormalProofReceipt, FormalError> {
    let (target_abs, _, target_sha) =
        read_contained_source(ctx.repo_root, ctx.target_path, "Rust target")?;
    let rel_target = rel_display(ctx.repo_root, &target_abs);

    let proof_path = resolve_lean_proof_path(ctx, &target_abs)?;
    let (proof_abs, lean_src, _) =
        read_contained_source(ctx.repo_root, &proof_path, "Aeneas Lean 4 proof")?;

    let mut reasons = Vec::new();
    match extract_unique_lean4_sha(&lean_src) {
        Ok(_) => match extract_lean4_source_sha256(&lean_src) {
            Some(bound) if bound == target_sha => {}
            Some(bound) => reasons.push(format!(
                "cryptographic source_sha256 mismatch: Rust target is `{target_sha}`, Lean proof binds `{bound}`"
            )),
            None => reasons.push(
                "missing cryptographic `source_sha256: <64-hex>` binding in Lean 4 proof (refusing toy model)".into(),
            ),
        },
        Err(conflict) => reasons.push(conflict),
    }
    reasons.extend(audit_lean4_source(&lean_src));
    let mut visited = BTreeSet::new();
    visited.insert(proof_abs.clone());
    let mut imp_ctx = ImportAuditCtx {
        repo_root: ctx.repo_root,
        visited: &mut visited,
        reasons: &mut reasons,
    };
    audit_lean4_local_imports(&mut imp_ctx, &proof_abs, &lean_src, 0);
    if !reasons.is_empty() {
        return Ok(make_receipt(
            "aeneas-lean4",
            rel_target,
            target_sha,
            None,
            ReceiptOutcome {
                status: "invalid_proof_artifact",
                assurance: AssuranceLevel::Unverified,
                reasons,
            },
        ));
    }

    run_lean4_and_checker(ctx, &proof_abs, rel_target, target_sha)
}

fn resolve_lean_proof_path(
    ctx: &ProverExecCtx<'_>,
    target_abs: &std::path::Path,
) -> Result<PathBuf, FormalError> {
    if let Some(p) = ctx.proof_path {
        return Ok(p.to_path_buf());
    }
    let sibling = target_abs.with_extension("lean");
    if sibling.exists() {
        return Ok(sibling);
    }
    Err(FormalError::SpecSyntax(format!(
        "Aeneas Lean 4 proof artifact not found for `{}`; pass `--proof <file.lean>`",
        target_abs.display()
    )))
}

fn run_lean4_and_checker(
    ctx: &ProverExecCtx<'_>,
    proof_abs: &std::path::Path,
    rel_target: String,
    target_sha: String,
) -> Result<FormalProofReceipt, FormalError> {
    let lean_sha_pin = ctx.formal_cfg.toolchains.get("lean4").map(String::as_str);
    let chk_sha_pin = ctx.formal_cfg.toolchains.get("lean4checker").map(String::as_str);
    let Some((lean_bin, lean_sha)) = discover_and_verify_tool("lean", "LEAN_BIN", lean_sha_pin)?
    else {
        return Ok(make_receipt(
            "aeneas-lean4",
            rel_target,
            target_sha,
            None,
            ReceiptOutcome {
                status: "unavailable",
                assurance: AssuranceLevel::Unverified,
                reasons: vec!["`lean` not found on PATH".into()],
            },
        ));
    };
    let Some((chk_bin, _)) =
        discover_and_verify_tool("lean4checker", "LEAN4CHECKER_BIN", chk_sha_pin)?
    else {
        return Ok(make_receipt(
            "aeneas-lean4",
            rel_target,
            target_sha,
            Some(lean_sha),
            ReceiptOutcome {
                status: "unavailable",
                assurance: AssuranceLevel::Unverified,
                reasons: vec!["`lean4checker` not found on PATH; independent kernel check unavailable".into()],
            },
        ));
    };

    let errs = invoke_lean4_pipeline(ctx, &lean_bin, &chk_bin, proof_abs)?;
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
    Ok(make_receipt("aeneas-lean4", rel_target, target_sha, Some(lean_sha), outcome))
}

struct ImportAuditCtx<'a> {
    repo_root: &'a std::path::Path,
    visited: &'a mut BTreeSet<PathBuf>,
    reasons: &'a mut Vec<String>,
}

fn audit_lean4_local_imports(
    ctx: &mut ImportAuditCtx<'_>,
    current_path: &std::path::Path,
    source: &str,
    depth: usize,
) {
    if depth >= 8 {
        ctx.reasons
            .push("Lean 4 local import recursion exceeded depth limit (8)".into());
        return;
    }
    let parent = current_path.parent().unwrap_or(ctx.repo_root);
    let Ok(repo_canon) = std::fs::canonicalize(ctx.repo_root) else {
        return;
    };
    for mod_name in extract_lean4_imports(source) {
        let rel_file = format!("{}.lean", mod_name.replace('.', "/"));
        let Some(p) = [parent.join(&rel_file), ctx.repo_root.join(&rel_file)]
            .into_iter()
            .find(|p| p.is_file())
        else {
            continue;
        };
        let Ok(canon) = std::fs::canonicalize(&p) else {
            continue;
        };
        if !canon.starts_with(&repo_canon) || !ctx.visited.insert(canon.clone()) {
            continue;
        }
        if let Ok(imp_src) =
            braces_ir::read_bounded_regular_file(&canon, MAX_PROOF_SOURCE_BYTES, "Lean import")
        {
            for r in audit_lean4_source(&imp_src) {
                ctx.reasons
                    .push(format!("imported Lean module `{mod_name}`: {r}"));
            }
            audit_lean4_local_imports(ctx, &canon, &imp_src, depth + 1);
        }
    }
}

fn extract_lean4_imports(source: &str) -> Vec<String> {
    let Ok(stripped) = strip_lean4_comments_and_strings(source) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in stripped.lines() {
        if let Some(rest) = line.trim().strip_prefix("import ") {
            for tok in rest.split_whitespace() {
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

fn update_lean_ns_stack(line: &str, ns_stack: &mut Vec<String>) -> bool {
    if let Some(tok) = line
        .strip_prefix("namespace ")
        .and_then(|ns| ns.split_whitespace().next())
    {
        ns_stack.push(tok.to_string());
        return true;
    }
    if line
        .strip_prefix("end")
        .is_some_and(|r| r.is_empty() || r.starts_with(char::is_whitespace))
    {
        ns_stack.pop();
        return true;
    }
    false
}

fn extract_lean4_theorems(source: &str) -> Vec<String> {
    let Ok(stripped) = strip_lean4_comments_and_strings(source) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut ns_stack: Vec<String> = Vec::new();
    for line in stripped.lines().map(str::trim) {
        if update_lean_ns_stack(line, &mut ns_stack) {
            continue;
        }
        if let Some(name) = extract_lean_decl_name(line) {
            let full = if ns_stack.is_empty() {
                name
            } else {
                format!("{}.{name}", ns_stack.join("."))
            };
            out.push(full);
        }
    }
    out
}

fn extract_lean_decl_name(line: &str) -> Option<String> {
    let mut rest = line.trim();
    loop {
        if let Some(after) = rest.strip_prefix("@[")
            && let Some((_, tail)) = after.split_once(']')
        {
            rest = tail.trim();
            continue;
        }
        let next = ["private", "protected", "noncomputable"]
            .into_iter()
            .find_map(|kw| rest.strip_prefix(kw).filter(|r| r.starts_with(char::is_whitespace)));
        if let Some(after) = next {
            rest = after.trim();
        } else {
            break;
        }
    }
    let after = rest
        .strip_prefix("theorem")
        .or_else(|| rest.strip_prefix("lemma"))
        .filter(|r| r.starts_with(char::is_whitespace))?;
    after
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.')
        .find(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn invoke_lean4_pipeline(
    ctx: &ProverExecCtx<'_>,
    lean_bin: &std::path::Path,
    chk_bin: &std::path::Path,
    proof_abs: &std::path::Path,
) -> Result<Vec<String>, FormalError> {
    let dur = Duration::from_secs(ctx.formal_cfg.timeout_secs.max(15));
    let stage = tempfile::TempDir::new()?;
    let mod_name = proof_abs
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Main");
    let olean_path = stage.path().join(format!("{mod_name}.olean"));
    let mut cmd = Command::new(lean_bin);
    sanitize_prover_env(&mut cmd);
    cmd.arg("-o")
        .arg(&olean_path)
        .arg(proof_abs)
        .current_dir(ctx.repo_root);
    let lean_out = run_supervised(&mut cmd, dur, dur)?;
    if lean_out.exit_code != 0 {
        return Ok(vec![format!(
            "`lean -o` failed with exit code {}",
            lean_out.exit_code
        )]);
    }
    let lean_path_env = stage.path().display().to_string();
    let mut axiom_output = String::new();
    let mut errs = append_lean4_theorem_axioms(
        &LeanAxiomCheckArgs {
            lean_bin,
            stage_dir: stage.path(),
            mod_name,
            proof_abs,
            lean_path_env: &lean_path_env,
            dur,
        },
        &mut axiom_output,
    )?;
    if errs.is_empty() {
        errs = validate_lean4_print_axioms(&axiom_output);
    }
    if errs.is_empty() {
        let mut chk_cmd = Command::new(chk_bin);
        sanitize_prover_env(&mut chk_cmd);
        chk_cmd
            .args(["--fresh", mod_name])
            .env("LEAN_PATH", &lean_path_env)
            .current_dir(stage.path());
        let chk_out = run_supervised(&mut chk_cmd, dur, dur)?;
        if chk_out.exit_code != 0 {
            errs.push(format!(
                "`lean4checker --fresh` failed (exit {})",
                chk_out.exit_code
            ));
        }
    }
    Ok(errs)
}

struct LeanAxiomCheckArgs<'a> {
    lean_bin: &'a std::path::Path,
    stage_dir: &'a std::path::Path,
    mod_name: &'a str,
    proof_abs: &'a std::path::Path,
    lean_path_env: &'a str,
    dur: Duration,
}

fn append_lean4_theorem_axioms(
    args: &LeanAxiomCheckArgs<'_>,
    axiom_output: &mut String,
) -> Result<Vec<String>, FormalError> {
    if !args
        .mod_name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Ok(vec![format!("unsafe Lean module name `{}`", args.mod_name)]);
    }
    let src = braces_ir::read_bounded_regular_file(
        args.proof_abs,
        MAX_PROOF_SOURCE_BYTES,
        "Lean 4 proof",
    )
    .map_err(|e| FormalError::SpecSyntax(e.to_string()))?;
    let theorems = extract_lean4_theorems(&src);
    if theorems.is_empty() {
        return Ok(vec![
            "Lean 4 proof declares 0 checkable `theorem`/`lemma` items".to_string(),
        ]);
    }
    let wrapper = args.stage_dir.join("BracesAxiomCheck.lean");
    let mut body = format!("import {}\n", args.mod_name);
    for thm in &theorems {
        let _ = writeln!(body, "#print axioms {thm}");
    }
    std::fs::write(&wrapper, body)?;
    let mut ax_cmd = Command::new(args.lean_bin);
    sanitize_prover_env(&mut ax_cmd);
    ax_cmd
        .arg(&wrapper)
        .env("LEAN_PATH", args.lean_path_env)
        .current_dir(args.stage_dir);
    let ax_out = run_supervised(&mut ax_cmd, args.dur, args.dur)?;
    if ax_out.exit_code != 0 {
        return Ok(vec![format!(
            "`#print axioms` wrapper failed with exit code {}",
            ax_out.exit_code
        )]);
    }
    axiom_output.push_str(&ax_out.stdout);
    axiom_output.push('\n');
    axiom_output.push_str(&ax_out.stderr);
    Ok(Vec::new())
}

#[derive(Default)]
struct LeanStrip {
    depth: usize,
    in_line: bool,
    in_str: bool,
    out: Vec<u8>,
}

impl LeanStrip {
    fn step(&mut self, b: &[u8], i: usize) -> usize {
        if self.in_line {
            if b[i] == b'\n' {
                self.in_line = false;
                self.out.push(b'\n');
            }
            return i + 1;
        }
        if self.depth > 0 {
            return self.step_block(b, i);
        }
        if self.in_str {
            if b[i] == b'\\' && i + 1 < b.len() {
                return i + 2;
            }
            if b[i] == b'"' {
                self.in_str = false;
            }
            return i + 1;
        }
        self.step_normal(b, i)
    }

    fn step_block(&mut self, b: &[u8], i: usize) -> usize {
        let next = b.get(i + 1).copied();
        if b[i] == b'/' && next == Some(b'-') {
            self.depth += 1;
            return i + 2;
        }
        if b[i] == b'-' && next == Some(b'/') {
            self.depth -= 1;
            return i + 2;
        }
        if b[i] == b'\n' {
            self.out.push(b'\n');
        }
        i + 1
    }

    fn step_normal(&mut self, b: &[u8], i: usize) -> usize {
        let next = b.get(i + 1).copied();
        if b[i] == b'/' && next == Some(b'-') {
            self.depth = 1;
            self.out.push(b' ');
            return i + 2;
        }
        if b[i] == b'-' && next == Some(b'-') {
            self.in_line = true;
            return i + 2;
        }
        if b[i] == b'\'' && let Some(after_char) = skip_lean_char_literal(b, i) {
            self.out.push(b' ');
            return after_char;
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

fn skip_lean_char_literal(b: &[u8], i: usize) -> Option<usize> {
    if b.get(i + 1) == Some(&b'\\') && b.get(i + 3) == Some(&b'\'') {
        return Some(i + 4);
    }
    if b.get(i + 1).is_some_and(|&c| c != b'\n' && c != b'\'') && b.get(i + 2) == Some(&b'\'') {
        return Some(i + 3);
    }
    None
}

fn strip_lean4_comments_and_strings(src: &str) -> Result<String, String> {
    let b = src.as_bytes();
    let mut st = LeanStrip {
        out: Vec::with_capacity(b.len()),
        ..LeanStrip::default()
    };
    let mut i = 0;
    while i < b.len() {
        i = st.step(b, i);
    }
    if st.depth != 0 {
        return Err("unterminated `/- ... -/` block comment in Lean 4 proof".into());
    }
    if st.in_str {
        return Err("unterminated string literal in Lean 4 proof".into());
    }
    Ok(String::from_utf8_lossy(&st.out).to_string())
}

fn split_ident_tokens(src: &str) -> Vec<&str> {
    src.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .collect()
}
