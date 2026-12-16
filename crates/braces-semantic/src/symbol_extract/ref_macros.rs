use std::collections::BTreeSet;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_syntax::BracesLang;

use super::refs::RefSink;

const RUST_MACRO_KEYWORDS: &[&str] = &[
    "let", "fn", "pub", "mut", "if", "else", "match", "for", "in", "while", "loop", "return",
    "true", "false", "self", "Self", "crate", "super", "use", "mod", "struct", "enum", "impl",
    "trait", "where", "type", "const", "static", "as", "ref", "move", "async", "await", "unsafe",
    "extern", "break", "continue", "dyn", "Some", "None", "Ok", "Err",
];

/// Extracts identifier, `Owner::Member`, and `.method` references inside a Rust `macro_invocation` token tree.
pub(super) fn collect_rust_macro_refs(
    node: &Node<'_, StrDoc<BracesLang>>,
    scopes: &[BTreeSet<String>],
    sink: &mut RefSink<'_>,
) {
    for child in node.children() {
        if child.kind() == "token_tree" {
            scan_token_tree(&child, scopes, sink);
        }
    }
}

/// Extracts uppercase JSX component references (`<UserCard />`, `<Icons.Star />`).
pub(super) fn collect_jsx_component_refs(
    node: &Node<'_, StrDoc<BracesLang>>,
    sink: &mut RefSink<'_>,
) {
    let Some(name_node) = node.field("name") else {
        return;
    };
    let text = name_node.text();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Some((head, member)) = trimmed.split_once('.') {
        let h = head.trim();
        let m = member.trim();
        if !h.is_empty() && h.chars().next().is_some_and(char::is_uppercase) {
            sink.record_ident(h);
        }
        if !h.is_empty() && !m.is_empty() {
            sink.record_qualified(&format!("{h}.{m}"));
        }
        return;
    }
    if trimmed.chars().next().is_some_and(char::is_uppercase) {
        sink.record_ident(trimmed);
    }
}

/// Extracts Rust `#[serde(default = "fn_name", ...)]` callback references.
pub(super) fn record_rust_serde_attr_refs(attr_text: &str, sink: &mut RefSink<'_>) {
    if !attr_text.contains("serde(") {
        return;
    }
    for key in [
        "default",
        "skip_serializing_if",
        "serialize_with",
        "deserialize_with",
        "with",
    ] {
        extract_quoted_attr_callback(attr_text, key, sink);
    }
}

fn scan_token_tree(
    tree: &Node<'_, StrDoc<BracesLang>>,
    scopes: &[BTreeSet<String>],
    sink: &mut RefSink<'_>,
) {
    let mut prev_ident: Option<String> = None;
    let mut prev_sep: Option<&'static str> = None;
    for child in tree.children() {
        let kind = child.kind();
        if kind == "token_tree" {
            scan_token_tree(&child, scopes, sink);
            prev_ident = None;
            prev_sep = None;
            continue;
        }
        let txt = child.text();
        let trimmed = txt.trim();
        if trimmed == "::" {
            prev_sep = Some("::");
            continue;
        }
        if trimmed == "." {
            prev_sep = Some(".");
            continue;
        }
        if is_macro_ident_token(kind.as_ref(), trimmed) {
            record_macro_ident(trimmed, prev_ident.as_deref(), prev_sep, scopes, sink);
            prev_ident = Some(trimmed.to_string());
            prev_sep = None;
        } else {
            prev_ident = None;
            prev_sep = None;
        }
    }
}

fn is_macro_ident_token(kind: &str, txt: &str) -> bool {
    matches!(
        kind,
        "identifier" | "type_identifier" | "field_identifier" | "metavariable"
    ) && txt.len() >= 2
        && !txt.starts_with('$')
        && !RUST_MACRO_KEYWORDS.contains(&txt)
}

fn record_macro_ident(
    ident: &str,
    prev_ident: Option<&str>,
    prev_sep: Option<&'static str>,
    scopes: &[BTreeSet<String>],
    sink: &mut RefSink<'_>,
) {
    match prev_sep {
        Some("::") => {
            if let Some(owner) = prev_ident {
                sink.record_qualified(&format!("{owner}::{ident}"));
                if owner.chars().next().is_some_and(char::is_uppercase) {
                    return;
                }
            }
            if !scopes.iter().any(|s| s.contains(ident)) {
                sink.record_ident(ident);
            }
        }
        Some(".") => {
            sink.record_unresolved_method(ident);
        }
        _ => {
            if !scopes.iter().any(|s| s.contains(ident)) {
                sink.record_ident(ident);
            }
        }
    }
}

fn extract_quoted_attr_callback(raw: &str, key: &str, sink: &mut RefSink<'_>) {
    let mut rest = raw;
    while let Some(pos) = rest.find(key) {
        rest = &rest[pos + key.len()..];
        let Some(after_eq) = rest.trim_start().strip_prefix('=') else {
            continue;
        };
        let Some(after_quote) = after_eq.trim_start().strip_prefix('"') else {
            continue;
        };
        let Some((path_str, tail)) = after_quote.split_once('"') else {
            break;
        };
        if let Some(leaf) = path_str.rsplit("::").next().map(str::trim)
            && leaf.len() >= 2
            && leaf.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            sink.record_ident(leaf);
        }
        rest = tail;
    }
}
