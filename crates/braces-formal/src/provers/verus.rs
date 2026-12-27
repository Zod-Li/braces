use std::process::Command;
use std::time::Duration;

use braces_ir::{ApprovedExternalBody, AssuranceLevel, FormalProofReceipt, WaiverFile};
use braces_sandbox::run_supervised;
use tree_sitter::Node;

use crate::FormalError;
use crate::provers::ProverExecCtx;
use crate::provers::common::{
    ReceiptOutcome, discover_and_verify_tool, is_waiver_active, load_repo_waivers_opt,
    make_receipt, parse_rust_tree, read_contained_source, rel_display, sanitize_prover_env,
    today_iso_utc,
};

const EXTERNAL_VERUS_ATTRS: &[&str] = &[
    "verifier::external_body",
    "verifier::external",
    "verifier::external_fn_specification",
    "verifier::external_type_specification",
    "verifier::external_trait_specification",
    "verifier::assume_specification",
    "verifier::exec_allows_no_decreases_clause",
    "verifier::no_verify",
    "verifier(external_body)",
    "verifier(external)",
    "verifier(external_fn_specification)",
    "verifier(external_type_specification)",
];

/// Audits Rust/Verus source (including inside `verus! { ... }` macro bodies) via Tree-sitter AST,
/// rejecting `admit()`, `assume(...)`, and unapproved `#[verifier::external*]` attributes.
#[must_use]
pub fn audit_verus_source(
    source: &str,
    target_rel: &str,
    approved: &[ApprovedExternalBody],
    waivers: Option<&WaiverFile>,
    today_iso: &str,
) -> Vec<String> {
    let policy = VerusAuditPolicy {
        target_rel,
        approved,
        waivers,
        today_iso,
    };
    let mut reasons = Vec::new();
    audit_rust_tree_recursive(source, &policy, &mut reasons, 0);
    reasons.sort();
    reasons.dedup();
    reasons
}

struct VerusAuditPolicy<'a> {
    target_rel: &'a str,
    approved: &'a [ApprovedExternalBody],
    waivers: Option<&'a WaiverFile>,
    today_iso: &'a str,
}

fn audit_rust_tree_recursive(
    source: &str,
    policy: &VerusAuditPolicy<'_>,
    reasons: &mut Vec<String>,
    depth: usize,
) {
    if depth > 4 {
        return;
    }
    let tree = match parse_rust_tree(source) {
        Ok(t) => t,
        Err(e) => {
            reasons.push(e);
            return;
        }
    };
    let bytes = source.as_bytes();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        inspect_verus_node(node, bytes, policy, reasons, depth);
        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            stack.push(child);
        }
    }
}

fn inspect_verus_node(
    node: Node<'_>,
    bytes: &[u8],
    policy: &VerusAuditPolicy<'_>,
    reasons: &mut Vec<String>,
    depth: usize,
) {
    match node.kind() {
        "call_expression" => check_verus_call(node, bytes, reasons),
        "unsafe_block" => reasons.push("forbidden `unsafe` block detected in Verus proof".into()),
        "foreign_mod_item" => reasons.push("forbidden `extern` block detected in Verus proof".into()),
        "attribute_item" | "inner_attribute_item" => {
            check_verus_attr(node, bytes, policy, reasons);
        }
        "macro_invocation" => inspect_verus_macro(node, bytes, policy, reasons, depth),
        _ => {}
    }
}

fn inspect_verus_macro(
    node: Node<'_>,
    bytes: &[u8],
    policy: &VerusAuditPolicy<'_>,
    reasons: &mut Vec<String>,
    depth: usize,
) {
    let Some(mac) = node.child_by_field_name("macro") else {
        return;
    };
    let Ok(mac_name) = mac.utf8_text(bytes) else {
        return;
    };
    let leaf = mac_name.trim().rsplit("::").next().unwrap_or("");
    if !matches!(leaf, "verus" | "verus_") {
        return;
    }
    let mut cur = node.walk();
    let Some(tt) = node.named_children(&mut cur).find(|c| c.kind() == "token_tree") else {
        return;
    };
    let Ok(raw_tt) = tt.utf8_text(bytes) else {
        return;
    };
    let inner = raw_tt
        .trim()
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(raw_tt);
    audit_rust_tree_recursive(inner, policy, reasons, depth + 1);
}

fn check_verus_call(node: Node<'_>, bytes: &[u8], reasons: &mut Vec<String>) {
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let Ok(raw) = func.utf8_text(bytes) else {
        return;
    };
    let leaf = raw.trim().rsplit("::").next().unwrap_or("").trim();
    if leaf == "admit" {
        reasons.push("forbidden `admit()` call detected in Verus proof".into());
    } else if leaf == "assume" {
        reasons.push("forbidden `assume(...)` call detected in Verus proof".into());
    }
}

fn check_verus_attr(
    node: Node<'_>,
    bytes: &[u8],
    policy: &VerusAuditPolicy<'_>,
    reasons: &mut Vec<String>,
) {
    let Ok(txt) = node.utf8_text(bytes) else {
        return;
    };
    let compact: String = txt.chars().filter(|c| !c.is_whitespace()).collect();
    let Some(matched_attr) = EXTERNAL_VERUS_ATTRS.iter().find(|a| compact.contains(*a)) else {
        return;
    };
    let symbol = find_annotated_symbol_name(node, bytes).unwrap_or_default();
    let is_approved = !symbol.is_empty()
        && policy.approved.iter().any(|a| {
            a.symbol == symbol
                && is_waiver_active(policy.waivers, &a.waiver_id, policy.today_iso, policy.target_rel)
        });
    if !is_approved {
        reasons.push(format!(
            "unapproved `#[{matched_attr}]` on symbol `{symbol}` (requires approved_external_bodies + matching active formal waiver)"
        ));
    }
}

fn find_annotated_symbol_name(attr_node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let mut sib = attr_node.next_named_sibling();
    while let Some(n) = sib {
        if matches!(n.kind(), "attribute_item" | "line_comment" | "block_comment") {
            sib = n.next_named_sibling();
            continue;
        }
        return n
            .child_by_field_name("name")
            .and_then(|name| name.utf8_text(bytes).ok())
            .map(|s| s.trim().to_string());
    }
    None
}

/// Runs the `VerusDriver`: static cheat audit first, then `verus` when installed.
pub fn verify_verus(ctx: &ProverExecCtx<'_>) -> Result<FormalProofReceipt, FormalError> {
    let (target_abs, src, sha) =
        read_contained_source(ctx.repo_root, ctx.target_path, "Verus target")?;
    let rel_target = rel_display(ctx.repo_root, &target_abs);
    let waivers = load_repo_waivers_opt(ctx.repo_root)?;
    let today = today_iso_utc();
    let reasons = audit_verus_source(
        &src,
        &rel_target,
        &ctx.formal_cfg.approved_external_bodies,
        waivers.as_ref(),
        &today,
    );
    if !reasons.is_empty() {
        return Ok(make_receipt(
            "verus",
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
    run_verus_binary(ctx, &target_abs, rel_target, sha)
}

fn run_verus_binary(
    ctx: &ProverExecCtx<'_>,
    target_abs: &std::path::Path,
    rel_target: String,
    sha: String,
) -> Result<FormalProofReceipt, FormalError> {
    let expected_sha = ctx.formal_cfg.toolchains.get("verus").map(String::as_str);
    let Some((bin, bin_sha)) = discover_and_verify_tool("verus", "VERUS_BIN", expected_sha)? else {
        return Ok(make_receipt(
            "verus",
            rel_target,
            sha,
            None,
            ReceiptOutcome {
                status: "unavailable",
                assurance: AssuranceLevel::Unverified,
                reasons: vec!["`verus` not found on PATH; Verus deductive verification unavailable".into()],
            },
        ));
    };
    let dur = Duration::from_secs(ctx.formal_cfg.timeout_secs.max(15));
    let mut cmd = Command::new(&bin);
    sanitize_prover_env(&mut cmd);
    cmd.arg(target_abs).current_dir(ctx.repo_root);
    let out = run_supervised(&mut cmd, dur, dur)?;
    let combined = format!("{}\n{}", out.stdout, out.stderr);
    let outcome = if out.exit_code == 0 && has_positive_verus_evidence(&combined) {
        ReceiptOutcome {
            status: "passed",
            assurance: AssuranceLevel::CodeProved,
            reasons: Vec::new(),
        }
    } else {
        let msg = combined
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("Verus verification failed")
            .to_string();
        ReceiptOutcome {
            status: "failed",
            assurance: AssuranceLevel::Unverified,
            reasons: vec![msg],
        }
    };
    Ok(make_receipt("verus", rel_target, sha, Some(bin_sha), outcome))
}

fn has_positive_verus_evidence(combined: &str) -> bool {
    let Some(pos) = combined.find("verification results::") else {
        return false;
    };
    let Some(rest) = combined.get(pos + "verification results::".len()..) else {
        return false;
    };
    let verified_num: String = rest
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    verified_num.parse::<usize>().is_ok_and(|n| n > 0) && rest.contains("0 errors")
}
