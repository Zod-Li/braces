use std::collections::BTreeMap;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_syntax::{BracesLang, is_non_comment_named};

use crate::hooks::HookOutcome;
use crate::hooks::shell_lex::decode_bash_word_node;

/// Extracted write/read targets from direct redirection children of an AST node.
#[derive(Default)]
pub(super) struct RedirectTargets {
    pub writes: Vec<String>,
    pub reads: Vec<String>,
}

/// Extracts a single `file_redirect`, `herestring_redirect`, or `heredoc_redirect` AST node.
pub(super) fn extract_single_redirect(
    node: &Node<'_, StrDoc<BracesLang>>,
    vars: &BTreeMap<String, String>,
    mutating_cmd: bool,
    has_read_restrictions: bool,
) -> Result<RedirectTargets, (HookOutcome, String)> {
    let mut out = RedirectTargets::default();
    collect_redirect_node(node, vars, mutating_cmd, has_read_restrictions, &mut out)?;
    Ok(out)
}

/// Extracts all direct `file_redirect`, `herestring_redirect`, and nested `heredoc_redirect`
/// children of `container`, returning `Err((Block, reason))` on unresolved dynamic write/read targets.
pub(super) fn extract_direct_redirections(
    container: &Node<'_, StrDoc<BracesLang>>,
    vars: &BTreeMap<String, String>,
    mutating_cmd: bool,
    has_read_restrictions: bool,
) -> Result<RedirectTargets, (HookOutcome, String)> {
    let mut out = RedirectTargets::default();
    for child in container.children() {
        collect_redirect_node(&child, vars, mutating_cmd, has_read_restrictions, &mut out)?;
    }
    Ok(out)
}

fn collect_redirect_node(
    node: &Node<'_, StrDoc<BracesLang>>,
    vars: &BTreeMap<String, String>,
    mutating_cmd: bool,
    has_read_restrictions: bool,
    out: &mut RedirectTargets,
) -> Result<(), (HookOutcome, String)> {
    match node.kind().as_ref() {
        "file_redirect" => collect_file_redirect(node, vars, has_read_restrictions, out),
        "herestring_redirect" => collect_herestring_redirect(node, vars, mutating_cmd, out),
        "heredoc_redirect" => {
            for sub in node.children() {
                collect_redirect_node(&sub, vars, mutating_cmd, has_read_restrictions, out)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Collects heredoc bodies and here-string payloads attached to `cmd_node` or any enclosing
/// `redirected_statement` through transparent grouping wrappers (`{ ...; }`, `(...)`, etc.).
pub(super) fn collect_attached_stdin_payloads(
    cmd_node: &Node<'_, StrDoc<BracesLang>>,
    vars: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut payloads = Vec::new();
    collect_stdin_children(cmd_node, vars, &mut payloads);
    let mut cur = cmd_node.parent();
    while let Some(p) = cur {
        let kind = p.kind();
        if kind == "redirected_statement" {
            collect_stdin_children(&p, vars, &mut payloads);
            cur = p.parent();
            continue;
        }
        if matches!(
            kind.as_ref(),
            "compound_statement" | "subshell" | "list" | "if_statement" | "while_statement" | "for_statement"
        ) {
            cur = p.parent();
            continue;
        }
        break;
    }
    payloads
}

fn collect_stdin_children(
    container: &Node<'_, StrDoc<BracesLang>>,
    vars: &BTreeMap<String, String>,
    out: &mut Vec<String>,
) {
    for child in container.children() {
        match child.kind().as_ref() {
            "heredoc_body" => out.push(child.text().to_string()),
            "herestring_redirect" => {
                if let Some(target) = child.children().find(is_non_comment_named) {
                    out.push(decode_bash_word_node(&target, vars).decoded);
                }
            }
            "heredoc_redirect" => collect_stdin_children(&child, vars, out),
            _ => {}
        }
    }
}

fn collect_file_redirect(
    node: &Node<'_, StrDoc<BracesLang>>,
    vars: &BTreeMap<String, String>,
    has_read_restrictions: bool,
    out: &mut RedirectTargets,
) -> Result<(), (HookOutcome, String)> {
    let Some(dest_node) = find_redirect_destination(node) else {
        return Ok(());
    };
    let Some(op) = extract_redirect_operator(node, &dest_node) else {
        return Ok(());
    };
    let dest = decode_bash_word_node(&dest_node, vars);
    if is_fd_duplication_or_close(&op, &dest.decoded) {
        return Ok(());
    }
    if op.contains('>') {
        return collect_write_file_redirect(&op, dest, out);
    }
    if op.contains('<') {
        return collect_read_file_redirect(dest, has_read_restrictions, out);
    }
    Ok(())
}

fn collect_write_file_redirect(
    op: &str,
    dest: crate::hooks::shell_lex::BashWord,
    out: &mut RedirectTargets,
) -> Result<(), (HookOutcome, String)> {
    if dest.decoded == "/dev/null" {
        return Ok(());
    }
    if dest.has_dynamic {
        return Err((
            HookOutcome::Block,
            "dynamic expansion in shell write redirection target cannot be statically verified"
                .to_string(),
        ));
    }
    out.writes.push(dest.decoded.clone());
    if op == "<>" {
        out.reads.push(dest.decoded);
    }
    Ok(())
}

fn collect_read_file_redirect(
    dest: crate::hooks::shell_lex::BashWord,
    has_read_restrictions: bool,
    out: &mut RedirectTargets,
) -> Result<(), (HookOutcome, String)> {
    if dest.has_dynamic && has_read_restrictions {
        return Err((
            HookOutcome::Block,
            "dynamic expansion in shell read redirection target cannot be statically verified under blind isolation"
                .to_string(),
        ));
    }
    if !dest.decoded.is_empty() {
        out.reads.push(dest.decoded);
    }
    Ok(())
}

fn collect_herestring_redirect(
    node: &Node<'_, StrDoc<BracesLang>>,
    vars: &BTreeMap<String, String>,
    mutating_cmd: bool,
    out: &mut RedirectTargets,
) -> Result<(), (HookOutcome, String)> {
    let Some(target) = node.children().find(is_non_comment_named) else {
        return Ok(());
    };
    let word = decode_bash_word_node(&target, vars);
    if word.decoded.is_empty() {
        return Ok(());
    }
    if mutating_cmd {
        if word.has_dynamic {
            return Err((
                HookOutcome::Block,
                "dynamic expansion in here-string passed to mutating command cannot be statically verified"
                    .to_string(),
            ));
        }
        out.writes.push(word.decoded.clone());
    }
    out.reads.push(word.decoded);
    Ok(())
}

fn extract_redirect_operator(
    node: &Node<'_, StrDoc<BracesLang>>,
    dest_node: &Node<'_, StrDoc<BracesLang>>,
) -> Option<String> {
    let raw = node.text();
    let prefix_len = dest_node
        .range()
        .start
        .saturating_sub(node.range().start)
        .min(raw.len());
    let prefix = raw
        .get(..prefix_len)?
        .trim()
        .trim_start_matches(|c: char| c.is_ascii_digit())
        .trim();
    (prefix.contains(['>', '<'])).then(|| prefix.to_string())
}

fn find_redirect_destination<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
) -> Option<Node<'a, StrDoc<BracesLang>>> {
    node.field("destination").or_else(|| {
        node.children()
            .filter(|c| is_non_comment_named(c) && c.kind() != "file_descriptor")
            .last()
    })
}

fn is_fd_duplication_or_close(op: &str, dest: &str) -> bool {
    matches!(op, ">&" | "<&")
        && (dest == "-" || (!dest.is_empty() && dest.chars().all(|c| c.is_ascii_digit())))
}
