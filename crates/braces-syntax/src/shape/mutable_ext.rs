use std::collections::BTreeMap;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::peel_receiver_base_type;

use crate::BracesLang;

/// Counts non-constructor Go receiver methods per struct type name in a file AST.
pub(super) fn collect_go_method_counts(
    root: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    if lang != BracesLang::Go {
        return counts;
    }
    for node in root.dfs().filter(|n| n.kind() == "method_declaration") {
        let Some(receiver) = node.field("receiver") else {
            continue;
        };
        let Some(ty_node) = receiver
            .children()
            .filter(|c| c.kind() == "parameter_declaration")
            .find_map(|p| p.field("type"))
        else {
            continue;
        };
        let owner = peel_receiver_base_type(ty_node.text().trim());
        if !owner.is_empty() {
            *counts.entry(owner).or_insert(0) += 1;
        }
    }
    counts
}

/// Counts non-dunder business methods defined directly on a Python `class_definition`.
pub(super) fn count_python_business_methods(node: &Node<'_, StrDoc<BracesLang>>) -> usize {
    let Some(body) = node.field("body") else {
        return 0;
    };
    body.children()
        .filter_map(|child| {
            let fn_node = if child.kind() == "decorated_definition" {
                child.children().find(|c| c.kind() == "function_definition")?
            } else if child.kind() == "function_definition" {
                child
            } else {
                return None;
            };
            let name = fn_node.field("name")?.text().trim().to_string();
            (!(name.starts_with("__") && name.ends_with("__"))).then_some(())
        })
        .count()
}

/// Returns public mutable attributes exposed on a non-frozen Python class.
pub(super) fn python_public_mutable_fields(node: &Node<'_, StrDoc<BracesLang>>) -> Vec<String> {
    if is_python_frozen_class(node) {
        return Vec::new();
    }
    let Some(body) = node.field("body") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    collect_python_class_body_fields(&body, &mut out);
    collect_python_init_self_fields(&body, &mut out);
    out.sort();
    out.dedup();
    out
}

fn is_python_frozen_class(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    if parent.kind() != "decorated_definition" {
        return false;
    }
    parent.children().any(|c| {
        if c.kind() != "decorator" {
            return false;
        }
        let txt = c.text();
        txt.contains("frozen=True") || txt.contains("frozen = True")
    })
}

fn collect_python_class_body_fields(body: &Node<'_, StrDoc<BracesLang>>, out: &mut Vec<String>) {
    for stmt in body.children().filter(|c| c.kind() == "expression_statement") {
        let Some(assign) = stmt.children().find(|c| c.kind() == "assignment") else {
            continue;
        };
        let Some(left) = assign.field("left") else {
            continue;
        };
        let name = left.text().trim().to_string();
        if is_public_py_attr_name(&name) && !is_py_class_constant(&name) {
            out.push(name);
        }
    }
}

fn collect_python_init_self_fields(body: &Node<'_, StrDoc<BracesLang>>, out: &mut Vec<String>) {
    for child in body.children() {
        let fn_node = if child.kind() == "function_definition" {
            child
        } else {
            continue;
        };
        if fn_node.field("name").map(|n| n.text().trim().to_string()).as_deref() != Some("__init__")
        {
            continue;
        }
        let Some(fn_body) = fn_node.field("body") else {
            continue;
        };
        for assign in fn_body.dfs().filter(|n| n.kind() == "assignment") {
            let Some(left) = assign.field("left") else {
                continue;
            };
            let raw = left.text();
            if let Some(attr) = raw.trim().strip_prefix("self.")
                && !attr.contains('.')
                && is_public_py_attr_name(attr)
            {
                out.push(attr.to_string());
            }
        }
    }
}

fn is_public_py_attr_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_py_class_constant(name: &str) -> bool {
    name.chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// Returns exported (uppercase) mutable fields on a Go `type_spec` struct declaration.
pub(super) fn go_public_mutable_fields(node: &Node<'_, StrDoc<BracesLang>>) -> Vec<String> {
    let Some(ty) = node.field("type").filter(|t| t.kind() == "struct_type") else {
        return Vec::new();
    };
    let Some(list) = ty.children().find(|c| c.kind() == "field_declaration_list") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for decl in list.children().filter(|c| c.kind() == "field_declaration") {
        for ident in decl.children().filter(|c| c.kind() == "field_identifier") {
            let name = ident.text().trim().to_string();
            if name.chars().next().is_some_and(char::is_uppercase) {
                out.push(name);
            }
        }
    }
    out
}
