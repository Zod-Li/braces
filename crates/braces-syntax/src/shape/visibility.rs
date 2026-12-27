use std::collections::BTreeSet;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;
use crate::jvm_modifiers::{has_jvm_annotation_any, has_jvm_modifier_any};

/// Collects local declaration names exported via separated `export { Foo, bar as baz }` or `export default Ident`.
pub(crate) fn collect_ts_file_exported_names(
    root: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if !matches!(
        lang,
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript
    ) {
        return out;
    }
    for stmt in root.children().filter(|c| c.kind() == "export_statement") {
        if stmt.field("source").is_none() {
            collect_ts_export_stmt_names(&stmt, &mut out);
        }
    }
    out
}

fn collect_ts_export_stmt_names(stmt: &Node<'_, StrDoc<BracesLang>>, out: &mut BTreeSet<String>) {
    for spec in stmt.dfs().filter(|n| n.kind() == "export_specifier") {
        if let Some(local) = spec.field("name") {
            let clean = local.text().trim().to_string();
            if !clean.is_empty() {
                out.insert(clean);
            }
        }
    }
    if stmt.text().trim_start().starts_with("export default ")
        && let Some(val) = stmt.field("value")
        && val.kind() == "identifier"
    {
        out.insert(val.text().trim().to_string());
    }
}

pub(super) fn is_public_callable_node(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    ts_exported: &BTreeSet<String>,
) -> bool {
    let kind = node.kind();
    match lang {
        BracesLang::Rust => is_pub_rust_fn(node, kind.as_ref()),
        BracesLang::Java => is_pub_java_callable(node, kind.as_ref()),
        BracesLang::Kotlin => is_pub_kotlin_callable(node, kind.as_ref()),
        BracesLang::Go => is_pub_go_callable(node, kind.as_ref()),
        BracesLang::Python => is_pub_py_fn(node, kind.as_ref()),
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => {
            is_pub_ts_callable(node, kind.as_ref(), ts_exported)
        }
        _ => false,
    }
}

pub(super) fn is_public_type_record(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    ts_exported: &BTreeSet<String>,
) -> bool {
    match lang {
        BracesLang::Rust => node
            .children()
            .find(|c| c.kind() == "visibility_modifier")
            .is_some_and(|v| v.text().trim() == "pub"),
        BracesLang::Java => has_jvm_modifier_any(node, &["public"]),
        BracesLang::Kotlin => !has_jvm_modifier_any(node, &["private", "protected", "internal"]),
        BracesLang::Go => node.field("name").is_some_and(|n| {
            n.text()
                .trim()
                .chars()
                .next()
                .is_some_and(char::is_uppercase)
        }),
        BracesLang::Python => node
            .field("name")
            .is_some_and(|n| !n.text().trim().starts_with('_')),
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => {
            node.ancestors().any(|a| a.kind() == "export_statement")
                || node
                    .field("name")
                    .is_some_and(|n| ts_exported.contains(n.text().trim()))
        }
        _ => false,
    }
}

pub(super) fn has_partial_default_marker(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> bool {
    match lang {
        BracesLang::Rust => has_rust_serde_default(node),
        BracesLang::Java | BracesLang::Kotlin => {
            has_jvm_annotation_any(node, &["Builder", "JsonInclude"])
        }
        BracesLang::Python => node
            .field("superclasses")
            .is_some_and(|s| s.text().contains("total=False")),
        _ => false,
    }
}

fn has_rust_serde_default(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let mut prev = node.prev();
    while let Some(sib) = prev {
        if sib.kind() == "attribute_item" {
            let compact: String = sib.text().chars().filter(|c| !c.is_whitespace()).collect();
            if serde_attr_contains_default(&compact) {
                return true;
            }
        } else if !sib.kind().contains("comment") {
            break;
        }
        prev = sib.prev();
    }
    false
}

fn serde_attr_contains_default(compact: &str) -> bool {
    let Some(idx) = compact.find("serde(") else {
        return false;
    };
    let Some(rest) = compact.get(idx + 6..) else {
        return false;
    };
    let inner = rest.split(')').next().unwrap_or(rest);
    inner
        .split(',')
        .any(|item| item == "default" || item.starts_with("default="))
}

/// Returns `true` when a Rust type declaration carries `#[derive(..., Default, ...)]`.
pub(super) fn has_rust_derive_default(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> bool {
    if lang != BracesLang::Rust {
        return false;
    }
    let mut prev = node.prev();
    while let Some(sib) = prev {
        if sib.kind() == "attribute_item" {
            let compact: String = sib.text().chars().filter(|c| !c.is_whitespace()).collect();
            if derive_attr_contains_default(&compact) {
                return true;
            }
        } else if !sib.kind().contains("comment") {
            break;
        }
        prev = sib.prev();
    }
    false
}

fn derive_attr_contains_default(compact: &str) -> bool {
    let Some(idx) = compact.find("derive(") else {
        return false;
    };
    let Some(rest) = compact.get(idx + 7..) else {
        return false;
    };
    let inner = rest.split(')').next().unwrap_or(rest);
    inner
        .split(',')
        .any(|item| item == "Default" || item.ends_with("::Default"))
}

fn is_pub_rust_fn(node: &Node<'_, StrDoc<BracesLang>>, kind: &str) -> bool {
    if !matches!(kind, "function_item" | "function_signature_item") {
        return false;
    }
    if node
        .children()
        .find(|c| c.kind() == "visibility_modifier")
        .is_some_and(|v| v.text().trim() == "pub")
    {
        return true;
    }
    node.parent()
        .filter(|p| p.kind() == "declaration_list")
        .and_then(|p| p.parent())
        .filter(|t| t.kind() == "trait_item")
        .is_some_and(|t| {
            t.children()
                .find(|c| c.kind() == "visibility_modifier")
                .is_some_and(|v| v.text().trim() == "pub")
        })
}

fn is_pub_java_callable(node: &Node<'_, StrDoc<BracesLang>>, kind: &str) -> bool {
    if !matches!(kind, "method_declaration" | "constructor_declaration") {
        return false;
    }
    if has_jvm_modifier_any(node, &["public"]) {
        return true;
    }
    kind == "method_declaration"
        && !has_jvm_modifier_any(node, &["private"])
        && node
            .parent()
            .filter(|p| p.kind() == "interface_body")
            .and_then(|p| p.parent())
            .filter(|i| i.kind() == "interface_declaration")
            .is_some_and(|i| has_jvm_modifier_any(&i, &["public"]))
}

fn is_pub_kotlin_callable(node: &Node<'_, StrDoc<BracesLang>>, kind: &str) -> bool {
    matches!(kind, "function_declaration" | "secondary_constructor")
        && !has_jvm_modifier_any(node, &["private", "protected", "internal"])
}

fn is_pub_go_callable(node: &Node<'_, StrDoc<BracesLang>>, kind: &str) -> bool {
    if !matches!(
        kind,
        "function_declaration" | "method_declaration" | "method_elem" | "method_spec"
    ) {
        return false;
    }
    let exported_name = node
        .field("name")
        .is_some_and(|n| n.text().trim().chars().next().is_some_and(char::is_uppercase));
    if !exported_name {
        return false;
    }
    if matches!(kind, "method_elem" | "method_spec") {
        return node
            .ancestors()
            .find(|a| a.kind() == "type_spec")
            .and_then(|ts| ts.field("name"))
            .is_some_and(|n| n.text().trim().chars().next().is_some_and(char::is_uppercase));
    }
    true
}

fn is_pub_py_fn(node: &Node<'_, StrDoc<BracesLang>>, kind: &str) -> bool {
    kind == "function_definition"
        && node
            .field("name")
            .is_some_and(|n| !n.text().trim().starts_with('_'))
}

fn is_pub_ts_callable(
    node: &Node<'_, StrDoc<BracesLang>>,
    kind: &str,
    ts_exported: &BTreeSet<String>,
) -> bool {
    let direct = matches!(
        kind,
        "function_declaration"
            | "method_definition"
            | "abstract_method_signature"
            | "method_signature"
    );
    let bound_arrow = matches!(kind, "arrow_function" | "function_expression")
        && node
            .parent()
            .is_some_and(|p| p.kind() == "variable_declarator");
    if !(direct || bound_arrow) {
        return false;
    }
    if node.children().any(|c| {
        c.kind() == "accessibility_modifier" && matches!(c.text().trim(), "private" | "protected")
    }) {
        return false;
    }
    if node.ancestors().any(|a| a.kind() == "export_statement") {
        return true;
    }
    ts_callable_exported_by_name(node, kind, ts_exported)
}

fn ts_callable_exported_by_name(
    node: &Node<'_, StrDoc<BracesLang>>,
    kind: &str,
    ts_exported: &BTreeSet<String>,
) -> bool {
    if kind == "function_declaration" {
        return node
            .field("name")
            .is_some_and(|n| ts_exported.contains(n.text().trim()));
    }
    if matches!(kind, "arrow_function" | "function_expression") {
        return node
            .parent()
            .and_then(|p| p.field("name"))
            .is_some_and(|n| ts_exported.contains(n.text().trim()));
    }
    if matches!(
        kind,
        "method_definition" | "abstract_method_signature" | "method_signature"
    ) {
        return node.ancestors().any(|a| {
            matches!(
                a.kind().as_ref(),
                "class_declaration"
                    | "abstract_class_declaration"
                    | "interface_declaration"
                    | "type_alias_declaration"
            ) && a
                .field("name")
                .is_some_and(|n| ts_exported.contains(n.text().trim()))
        });
    }
    false
}
