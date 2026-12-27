//! Single-source comment-filtering AST child predicate for Tree-sitter named nodes.

use ast_grep_core::{Doc, Node};

/// Returns `true` when `node` is a named syntax node and NOT a Tree-sitter comment extra node
/// (`comment`, `line_comment`, `block_comment`, `doc_comment`, `multiline_comment`).
#[must_use]
pub fn is_non_comment_named<D: Doc>(node: &Node<'_, D>) -> bool {
    node.is_named() && !node.kind().contains("comment")
}

/// Peels enclosing Python `parenthesized_expression` wrappers (including comments) from a call
/// callee node and returns `(optional_object_path, member_or_ident_name)`.
#[must_use]
pub fn extract_python_callee_parts<D: Doc>(node: &Node<'_, D>) -> Option<(Option<String>, String)> {
    let cur = peel_python_parens(node);
    match cur.kind().as_ref() {
        "identifier" => Some((None, cur.text().trim().to_string())),
        "attribute" => {
            let obj = cur.field("object")?;
            let attr = cur.field("attribute")?.text().trim().to_string();
            let obj_path = collect_python_dotted_expr(&obj)?;
            (!attr.is_empty()).then_some((Some(obj_path), attr))
        }
        _ => None,
    }
}

fn peel_python_parens<'a, D: Doc>(node: &Node<'a, D>) -> Node<'a, D> {
    let mut cur = node.clone();
    for _ in 0..16 {
        if cur.kind() != "parenthesized_expression" {
            break;
        }
        let Some(inner) = cur.children().find(is_non_comment_named) else {
            break;
        };
        cur = inner;
    }
    cur
}

fn collect_python_dotted_expr<D: Doc>(node: &Node<'_, D>) -> Option<String> {
    let cur = peel_python_parens(node);
    match cur.kind().as_ref() {
        "identifier" => Some(cur.text().trim().to_string()),
        "attribute" => {
            let lhs = collect_python_dotted_expr(&cur.field("object")?)?;
            let rhs = cur.field("attribute")?.text().trim().to_string();
            Some(format!("{lhs}.{rhs}"))
        }
        _ => None,
    }
}

pub(crate) fn skip_line_comment_bytes(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

pub(crate) fn skip_block_comment_bytes(
    bytes: &[u8],
    mut i: usize,
    nested: bool,
) -> Option<usize> {
    let mut depth = 1usize;
    while i + 1 < bytes.len() {
        if nested && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
            depth -= 1;
            i += 2;
            if depth == 0 {
                return Some(i);
            }
        } else {
            i += 1;
        }
    }
    None
}
