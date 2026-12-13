use ast_grep_core::Doc;
use ast_grep_core::Node;

use crate::BracesLang;

/// Extracts a path-independent logical symbol qualname (`Type.method` or `fn_name`) for an AST node.
#[must_use]
pub fn enclosing_symbol_qualname<D: Doc>(node: &Node<'_, D>, lang: BracesLang) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut cursor = Some(node.clone());
    while let Some(cur) = cursor {
        if let Some(name) = scope_name_for_node(&cur, lang) {
            parts.push(name);
        }
        cursor = cur.parent();
    }
    if parts.is_empty() {
        return "<top>".to_string();
    }
    parts.reverse();
    parts.join(".")
}

/// Computes a comment- and whitespace-independent `BLAKE3` digest of a subtree's structural skeleton.
#[must_use]
pub fn normalized_subtree_blake3<D: Doc>(node: &Node<'_, D>) -> String {
    let mut hasher = blake3::Hasher::new();
    hash_subtree_recursive(node, &mut hasher);
    hasher.finalize().to_hex().to_string()
}

fn hash_subtree_recursive<D: Doc>(node: &Node<'_, D>, hasher: &mut blake3::Hasher) {
    let kind = node.kind();
    if kind.contains("comment") {
        return;
    }
    hasher.update(b"(");
    hasher.update(kind.as_bytes());
    let children: Vec<_> = node.children().collect();
    if children.is_empty() {
        let leaf = node.text();
        let trimmed = leaf.trim();
        if !trimmed.is_empty() {
            hasher.update(b":");
            hasher.update(trimmed.as_bytes());
        }
    } else {
        for child in children {
            hash_subtree_recursive(&child, hasher);
        }
    }
    hasher.update(b")");
}

fn scope_name_for_node<D: Doc>(node: &Node<'_, D>, lang: BracesLang) -> Option<String> {
    let kind = node.kind();
    if is_callable_or_type_kind(kind.as_ref(), lang) {
        return extract_name_child(node);
    }
    if lang == BracesLang::Rust && kind == "impl_item" {
        return node
            .field("type")
            .map(|ty| ty.text().trim().to_string())
            .filter(|s| !s.is_empty());
    }
    None
}

fn extract_name_child<D: Doc>(node: &Node<'_, D>) -> Option<String> {
    let candidate = node
        .field("name")
        .or_else(|| node.field("declarator").and_then(|d| d.field("declarator")));
    let raw = candidate.map(|c| c.text().trim().to_string())?;
    let clean = raw.split('(').next().unwrap_or(&raw).trim().to_string();
    if clean.is_empty() { None } else { Some(clean) }
}

fn is_callable_or_type_kind(kind: &str, lang: BracesLang) -> bool {
    match lang {
        BracesLang::Python => matches!(kind, "function_definition" | "class_definition"),
        BracesLang::Rust => matches!(kind, "function_item" | "struct_item" | "enum_item" | "trait_item"),
        BracesLang::Java => matches!(
            kind,
            "method_declaration"
                | "constructor_declaration"
                | "class_declaration"
                | "interface_declaration"
                | "enum_declaration"
                | "record_declaration"
        ),
        BracesLang::Kotlin => matches!(kind, "function_declaration" | "class_declaration" | "object_declaration"),
        BracesLang::Go => matches!(
            kind,
            "function_declaration" | "method_declaration" | "type_spec"
        ),
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => matches!(
            kind,
            "function_declaration" | "method_definition" | "class_declaration"
        ),
        _ => false,
    }
}
