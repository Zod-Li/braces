use std::process::Command;
use std::time::Duration;

use braces_ir::{AssuranceLevel, FormalProofReceipt};
use braces_sandbox::run_supervised;
use tree_sitter::Node;

use crate::FormalError;
use crate::provers::ProverExecCtx;
use crate::provers::common::{
    ReceiptOutcome, discover_and_verify_tool, make_receipt, parse_rust_tree,
    read_contained_source, rel_display, sanitize_prover_env,
};

#[derive(Default)]
struct KaniImports {
    assume_imported: bool,
    stub_imported: bool,
}

/// Audits Rust/Kani target or harness source via Tree-sitter AST, rejecting
/// `kani::assume(false)` (including `use kani::assume` aliases and constant-false expressions),
/// unwaived `#[kani::stub]` / `#[stub]` aliases, and `--no-unwinding-assertions`.
#[must_use]
pub fn audit_kani_rust_source(source: &str) -> Vec<String> {
    let tree = match parse_rust_tree(source) {
        Ok(t) => t,
        Err(e) => return vec![e],
    };
    let bytes = source.as_bytes();
    let imports = collect_kani_imports(tree.root_node(), bytes);
    let mut reasons = Vec::new();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        inspect_kani_node(node, bytes, &imports, &mut reasons);
        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            stack.push(child);
        }
    }
    reasons
}

fn collect_kani_imports(root: Node<'_>, bytes: &[u8]) -> KaniImports {
    let mut imp = KaniImports::default();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "use_declaration"
            && let Ok(txt) = node.utf8_text(bytes)
        {
            record_kani_use_decl(txt, &mut imp);
        }
        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            stack.push(child);
        }
    }
    imp
}

fn record_kani_use_decl(txt: &str, imp: &mut KaniImports) {
    let compact: String = txt.chars().filter(|c| !c.is_whitespace()).collect();
    if !compact.contains("kani::") {
        return;
    }
    if compact.contains("assume") || compact.contains("kani::*") {
        imp.assume_imported = true;
    }
    if compact.contains("stub") || compact.contains("kani::*") {
        imp.stub_imported = true;
    }
}

fn inspect_kani_node(
    node: Node<'_>,
    bytes: &[u8],
    imports: &KaniImports,
    reasons: &mut Vec<String>,
) {
    match node.kind() {
        "call_expression" => check_kani_assume_false(node, bytes, imports, reasons),
        "unsafe_block" => reasons.push("forbidden `unsafe` block detected in Kani harness".into()),
        "attribute_item" | "inner_attribute_item" => {
            check_kani_attribute(node, bytes, imports, reasons);
        }
        _ => {}
    }
}

fn check_kani_forbidden_call(clean_fn: &str, reasons: &mut Vec<String>) -> bool {
    let forbidden = if clean_fn == "kani::any_raw" || clean_fn.ends_with("::kani::any_raw") {
        Some("forbidden `kani::any_raw` detected in Kani harness".into())
    } else if clean_fn == "transmute" || clean_fn.ends_with("::transmute") {
        Some("forbidden `transmute` call detected in Kani harness".into())
    } else if clean_fn.ends_with("unreachable_unchecked") || clean_fn.ends_with("assume_init") {
        Some(format!("forbidden `{clean_fn}` call detected in Kani harness"))
    } else {
        None
    };
    if let Some(msg) = forbidden {
        reasons.push(msg);
        return true;
    }
    false
}

fn check_kani_assume_false(
    node: Node<'_>,
    bytes: &[u8],
    imports: &KaniImports,
    reasons: &mut Vec<String>,
) {
    let Some(func_txt) = node
        .child_by_field_name("function")
        .and_then(|f| f.utf8_text(bytes).ok())
    else {
        return;
    };
    let clean_fn: String = func_txt.chars().filter(|c| !c.is_whitespace()).collect();
    if check_kani_forbidden_call(&clean_fn, reasons) {
        return;
    }
    let is_kani_assume = clean_fn == "kani::assume"
        || clean_fn.ends_with("::kani::assume")
        || (imports.assume_imported && clean_fn == "assume");
    if !is_kani_assume {
        return;
    }
    let Some(args_txt) = node
        .child_by_field_name("arguments")
        .and_then(|a| a.utf8_text(bytes).ok())
    else {
        return;
    };
    let inner = args_txt
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')')
        .trim();
    if is_constant_false_expr(inner) {
        reasons.push(format!(
            "forbidden vacuous `{clean_fn}({inner})` detected in Kani harness"
        ));
    }
}

fn is_constant_false_expr(raw: &str) -> bool {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if matches!(compact.as_str(), "false" | "!true" | "true==false" | "false==true") {
        return true;
    }
    if let Some((lhs, rhs)) = compact.split_once("==")
        && let (Ok(a), Ok(b)) = (lhs.parse::<i128>(), rhs.parse::<i128>())
    {
        return a != b;
    }
    if let Some((lhs, rhs)) = compact.split_once("!=")
        && let (Ok(a), Ok(b)) = (lhs.parse::<i128>(), rhs.parse::<i128>())
    {
        return a == b;
    }
    false
}

fn check_kani_attribute(
    node: Node<'_>,
    bytes: &[u8],
    imports: &KaniImports,
    reasons: &mut Vec<String>,
) {
    let Ok(txt) = node.utf8_text(bytes) else {
        return;
    };
    let compact: String = txt.chars().filter(|c| !c.is_whitespace()).collect();
    let is_stub = compact.contains("kani::stub(")
        || compact.contains("kani::stub_verified(")
        || (imports.stub_imported
            && (compact.contains("#[stub(") || compact.contains("#[stub_verified(")));
    if is_stub {
        reasons.push("unapproved `#[kani::stub]` detected in Kani harness".into());
    }
    if compact.contains("kani::unwind(0") || compact.contains("#[unwind(0") {
        reasons.push("forbidden vacuous `#[kani::unwind(0)]` detected in Kani harness".into());
    }
    if compact.contains("no-unwinding-assertions") || compact.contains("no_unwinding_assertions") {
        reasons.push("forbidden `--no-unwinding-assertions` directive detected".into());
    }
}

/// Runs the `KaniDriver`: static AST cheat audit first, then `cargo-kani --unwinding-assertions`
/// when installed (honestly returning `unavailable` + `Unverified` when missing).
pub fn verify_kani(ctx: &ProverExecCtx<'_>) -> Result<FormalProofReceipt, FormalError> {
    let (target_abs, target_src, target_sha) =
        read_contained_source(ctx.repo_root, ctx.target_path, "Kani target")?;
    let rel_target = rel_display(ctx.repo_root, &target_abs);
    let mut reasons = audit_kani_rust_source(&target_src);

    if let Some(proof_p) = ctx.proof_path {
        let (_, proof_src, _) = read_contained_source(ctx.repo_root, proof_p, "Kani harness")?;
        reasons.extend(audit_kani_rust_source(&proof_src));
    }
    if !reasons.is_empty() {
        return Ok(make_receipt(
            "kani",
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

    let expected_sha = ctx.formal_cfg.toolchains.get("kani").map(String::as_str);
    let Some((bin, bin_sha)) = discover_and_verify_tool("cargo-kani", "KANI_BIN", expected_sha)?
    else {
        return Ok(make_receipt(
            "kani",
            rel_target,
            target_sha,
            None,
            ReceiptOutcome {
                status: "unavailable",
                assurance: AssuranceLevel::Unverified,
                reasons: vec!["`cargo-kani` not found on PATH; bounded code verification unavailable".into()],
            },
        ));
    };

    let dur = Duration::from_secs(ctx.formal_cfg.timeout_secs.max(15));
    let mut cmd = Command::new(&bin);
    sanitize_prover_env(&mut cmd);
    cmd.args(["--unwinding-assertions", "--no-default-checks=false"])
        .arg(&target_abs)
        .current_dir(ctx.repo_root);
    let out = run_supervised(&mut cmd, dur, dur)?;
    let combined = format!("{}\n{}", out.stdout, out.stderr);
    let outcome = evaluate_kani_output(out.exit_code, &combined);
    Ok(make_receipt("kani", rel_target, target_sha, Some(bin_sha), outcome))
}

fn is_zero_failed_summary_line(low: &str) -> bool {
    let Some(after_of) = low
        .strip_prefix("summary:")
        .map(str::trim_start)
        .and_then(|s| s.strip_prefix("**"))
        .map(str::trim_start)
        .and_then(|s| s.strip_prefix("0 of "))
        .map(str::trim_start)
    else {
        return false;
    };
    let after_digits = after_of.trim_start_matches(|c: char| c.is_ascii_digit());
    if after_digits.len() == after_of.len() {
        return false;
    }
    let Some(after_failed) = after_digits.trim_start().strip_prefix("failed") else {
        return false;
    };
    let valid_boundary = after_failed.is_empty()
        || after_failed.starts_with(char::is_whitespace)
        || after_failed.starts_with('(');
    valid_boundary
        && !after_failed.contains("failed")
        && !after_failed.contains("failure")
        && !after_failed.contains("error")
}

fn has_kani_failure_line(combined: &str) -> bool {
    combined.lines().any(|line| {
        let low = line.trim().to_ascii_lowercase();
        low.contains("failed") && !is_zero_failed_summary_line(&low)
    })
}

fn evaluate_kani_output(exit_code: i32, combined: &str) -> ReceiptOutcome<'static> {
    if exit_code != 0
        || !combined.contains("VERIFICATION:- SUCCESSFUL")
        || has_kani_failure_line(combined)
    {
        let msg = combined
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("Kani verification failed")
            .to_string();
        return ReceiptOutcome {
            status: "failed",
            assurance: AssuranceLevel::Unverified,
            reasons: vec![msg],
        };
    }
    if combined.contains("UNREACHABLE") {
        return ReceiptOutcome {
            status: "invalid_proof_artifact",
            assurance: AssuranceLevel::Unverified,
            reasons: vec!["Kani harness contains vacuous `UNREACHABLE` check".into()],
        };
    }
    if !has_positive_kani_evidence(combined) {
        return ReceiptOutcome {
            status: "invalid_proof_artifact",
            assurance: AssuranceLevel::Unverified,
            reasons: vec!["Kani output missing non-zero verified checks".into()],
        };
    }
    ReceiptOutcome {
        status: "passed",
        assurance: AssuranceLevel::CodeBoundedChecked,
        reasons: Vec::new(),
    }
}

fn has_positive_kani_evidence(combined: &str) -> bool {
    for line in combined.lines() {
        if let Some(pos) = line.find("Complete -")
            && let Some(rest) = line.get(pos + "Complete -".len()..)
        {
            let num: String = rest
                .trim_start()
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            if num.parse::<usize>().is_ok_and(|n| n > 0) {
                return true;
            }
        }
        if let Some(pos) = line.find("SUMMARY: ** 0 of ")
            && let Some(rest) = line.get(pos + "SUMMARY: ** 0 of ".len()..)
        {
            let trimmed = rest.trim_start();
            let num: String = trimmed
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            let after = trimmed
                .trim_start_matches(|c: char| c.is_ascii_digit())
                .trim_start();
            if num.parse::<usize>().is_ok_and(|n| n > 0) && after.starts_with("failed") {
                return true;
            }
        }
    }
    false
}
