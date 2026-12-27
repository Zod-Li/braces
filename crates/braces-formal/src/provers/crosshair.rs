use std::process::Command;
use std::time::Duration;

use ast_grep_core::tree_sitter::LanguageExt;
use ast_grep_language::SupportLang;
use braces_ir::{AssuranceLevel, FormalProofReceipt};
use braces_sandbox::run_supervised;
use tree_sitter::{Node, Parser};

use crate::FormalError;
use crate::provers::ProverExecCtx;
use crate::provers::common::{
    ReceiptOutcome, discover_and_verify_tool, make_receipt, read_contained_source, rel_display,
    sanitize_prover_env,
};

/// Audits Python source targeting `crosshair` symbolic execution using Tree-sitter Python AST:
/// rejects `# crosshair: off`, `sys.exit(0)` bypasses, `assume(False)`, and vacuous `deal.pre(lambda ...: False)`.
#[must_use]
pub fn audit_crosshair_python_source(source: &str) -> Vec<String> {
    let mut reasons = Vec::new();
    check_crosshair_comments(source, &mut reasons);
    let has_contract = inspect_crosshair_python_ast(source, &mut reasons);
    if !has_contract {
        reasons.push(
            "CrossHair target missing postcondition contract (`deal.post`, `deal.ensure`, or `post:`)"
                .into(),
        );
    }
    reasons
}

fn check_crosshair_comments(source: &str, reasons: &mut Vec<String>) {
    for line in source.lines() {
        let compact: String = line
            .chars()
            .filter(|c| !c.is_whitespace())
            .flat_map(char::to_lowercase)
            .collect();
        if compact.contains("#crosshair:off") {
            reasons.push("forbidden `# crosshair: off` bypass detected".into());
            break;
        }
    }
}

fn inspect_crosshair_python_ast(source: &str, reasons: &mut Vec<String>) -> bool {
    let mut parser = Parser::new();
    if parser
        .set_language(&SupportLang::Python.get_ts_language())
        .is_err()
    {
        return false;
    }
    let Some(tree) = parser.parse(source, None) else {
        return false;
    };
    let bytes = source.as_bytes();
    let mut has_contract = false;
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if inspect_crosshair_node(node, bytes, reasons) {
            has_contract = true;
        }
        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            stack.push(child);
        }
    }
    has_contract
}

fn inspect_crosshair_node(node: Node<'_>, bytes: &[u8], reasons: &mut Vec<String>) -> bool {
    match node.kind() {
        "decorator" => return is_deal_post_decorator(node, bytes, reasons),
        "call" => check_crosshair_call(node, bytes, reasons),
        "function_definition" => return fn_has_docstring_contract(node, bytes),
        _ => {}
    }
    false
}

fn fn_has_docstring_contract(fn_node: Node<'_>, bytes: &[u8]) -> bool {
    let Some(body) = fn_node.child_by_field_name("body") else {
        return false;
    };
    let mut cur = body.walk();
    let Some(first_stmt) = body.named_children(&mut cur).next() else {
        return false;
    };
    if first_stmt.kind() != "expression_statement" {
        return false;
    }
    let mut scur = first_stmt.walk();
    first_stmt
        .named_children(&mut scur)
        .find(|c| c.kind() == "string")
        .and_then(|s| s.utf8_text(bytes).ok())
        .is_some_and(|s| s.contains("post:") || s.contains("ensures:"))
}

fn is_deal_post_decorator(dec: Node<'_>, bytes: &[u8], reasons: &mut Vec<String>) -> bool {
    let Ok(raw) = dec.utf8_text(bytes) else {
        return false;
    };
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if (compact.contains("deal.pre(lambda") || compact.contains("pre(lambda"))
        && (compact.contains(":False") || compact.contains(":(False)") || compact.contains(":notTrue"))
    {
        reasons.push("forbidden vacuous `deal.pre(lambda ...: False)` detected".into());
    }
    if (compact.contains("deal.post(lambda") || compact.contains("deal.ensure(lambda"))
        && compact.ends_with(":True)")
    {
        reasons.push("forbidden vacuous tautological `deal.post(lambda ...: True)` detected".into());
        return false;
    }
    compact.contains("deal.post(") || compact.contains("deal.ensure(")
}

fn check_crosshair_call(node: Node<'_>, bytes: &[u8], reasons: &mut Vec<String>) {
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let Ok(callee) = func.utf8_text(bytes) else {
        return;
    };
    let clean = callee.trim();
    let args_compact: String = node
        .child_by_field_name("arguments")
        .and_then(|a| a.utf8_text(bytes).ok())
        .map_or_else(String::new, |s| {
            s.chars().filter(|c| !c.is_whitespace()).collect()
        });
    if matches!(clean, "sys.exit" | "os._exit") && args_compact == "(0)" {
        reasons.push("forbidden exit(0) bypass detected in CrossHair target".into());
    } else if clean.ends_with("assume") && args_compact == "(False)" {
        reasons.push("forbidden vacuous `assume(False)` detected in CrossHair target".into());
    }
}

/// Runs the `CrosshairDriver`: static contract audit first, then `crosshair check` when installed.
pub fn verify_crosshair(ctx: &ProverExecCtx<'_>) -> Result<FormalProofReceipt, FormalError> {
    let target = ctx.proof_path.unwrap_or(ctx.target_path);
    let (target_abs, src, sha) = read_contained_source(ctx.repo_root, target, "CrossHair target")?;
    let rel_target = rel_display(ctx.repo_root, &target_abs);
    let reasons = audit_crosshair_python_source(&src);
    if !reasons.is_empty() {
        return Ok(make_receipt(
            "crosshair",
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
    run_crosshair_binary(ctx, &target_abs, rel_target, sha)
}

fn run_crosshair_binary(
    ctx: &ProverExecCtx<'_>,
    target_abs: &std::path::Path,
    rel_target: String,
    sha: String,
) -> Result<FormalProofReceipt, FormalError> {
    let expected_sha = ctx.formal_cfg.toolchains.get("crosshair").map(String::as_str);
    let Some((bin, bin_sha)) =
        discover_and_verify_tool("crosshair", "CROSSHAIR_BIN", expected_sha)?
    else {
        return Ok(make_receipt(
            "crosshair",
            rel_target,
            sha,
            None,
            ReceiptOutcome {
                status: "unavailable",
                assurance: AssuranceLevel::Unverified,
                reasons: vec![
                    "`crosshair` not found on PATH; Python symbolic execution unavailable".into(),
                ],
            },
        ));
    };
    let dur = Duration::from_secs(ctx.formal_cfg.timeout_secs.max(15));
    let mut cmd = Command::new(&bin);
    sanitize_prover_env(&mut cmd);
    cmd.args(["check", "--report_all", "--per_condition_timeout=5"])
        .arg(target_abs)
        .current_dir(ctx.repo_root);
    let out = run_supervised(&mut cmd, dur, dur)?;
    let outcome = evaluate_crosshair_output(out.exit_code, &format!("{}\n{}", out.stdout, out.stderr));
    Ok(make_receipt("crosshair", rel_target, sha, Some(bin_sha), outcome))
}

fn evaluate_crosshair_output(exit_code: i32, combined: &str) -> ReceiptOutcome<'static> {
    let has_confirmed = combined.contains("Confirmed over all paths");
    let has_bad = combined.contains("error:")
        || combined.contains("false when calling")
        || combined.contains("Not confirmed");
    if exit_code == 0 && has_confirmed && !has_bad {
        return ReceiptOutcome {
            status: "passed",
            assurance: AssuranceLevel::CodeBoundedChecked,
            reasons: Vec::new(),
        };
    }
    let msg = combined
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("CrossHair check failed")
        .to_string();
    ReceiptOutcome {
        status: "failed",
        assurance: AssuranceLevel::Unverified,
        reasons: vec![msg],
    }
}
