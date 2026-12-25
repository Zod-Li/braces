use std::collections::BTreeMap;

use ast_grep_core::Doc;
use ast_grep_core::Node;

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;
use crate::kotlin_ast::{
    collect_kotlin_local_binding_idents, is_kotlin_callable_root, kotlin_scope_segment,
};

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

/// Per-file memoization cache of enclosing-callable local bindings for `normalized_subtree_blake3_cached`.
#[derive(Debug, Default)]
pub struct AlphaBindingCache {
    by_scope: BTreeMap<(usize, usize), BTreeMap<String, usize>>,
}

/// Computes a comment-, whitespace-, and local-variable-rename-independent `BLAKE3` digest of a subtree.
#[must_use]
pub fn normalized_subtree_blake3<D: Doc>(node: &Node<'_, D>) -> String {
    alpha_normalized_subtree_blake3(node)
}

/// Computes the exact same alpha-normalized `BLAKE3` digest as [`normalized_subtree_blake3`],
/// memoizing enclosing-callable local binding scans across multiple findings in the same file.
#[must_use]
pub fn normalized_subtree_blake3_cached<D: Doc>(
    node: &Node<'_, D>,
    cache: &mut AlphaBindingCache,
) -> String {
    let scope_root = find_enclosing_callable_root(node).unwrap_or_else(|| node.clone());
    let range = scope_root.range();
    let bindings = cache
        .by_scope
        .entry((range.start, range.end))
        .or_insert_with(|| collect_scope_root_locals(&scope_root));
    hash_with_bindings(node, bindings)
}

/// Computes a scope-local alpha-normalized `BLAKE3` digest (`local_var -> $0, $1, ...`) while preserving callees, fields, types, literals, and operators.
#[must_use]
pub fn alpha_normalized_subtree_blake3<D: Doc>(node: &Node<'_, D>) -> String {
    let bindings = collect_enclosing_local_bindings(node);
    hash_with_bindings(node, &bindings)
}

fn hash_with_bindings<D: Doc>(
    node: &Node<'_, D>,
    bindings: &BTreeMap<String, usize>,
) -> String {
    let mut hasher = blake3::Hasher::new();
    let mut alpha_map: BTreeMap<String, usize> = BTreeMap::new();
    hash_subtree_alpha(node, bindings, &mut alpha_map, &mut hasher);
    hasher.finalize().to_hex().to_string()
}

/// Computes a comment-, whitespace-, and outer-parenthesis-independent structural `BLAKE3` digest WITHOUT alpha-renaming identifiers.
#[must_use]
pub fn structural_subtree_blake3<D: Doc>(node: &Node<'_, D>) -> String {
    let mut hasher = blake3::Hasher::new();
    hash_subtree_exact(node, &mut hasher);
    hasher.finalize().to_hex().to_string()
}

fn hash_subtree_exact<D: Doc>(node: &Node<'_, D>, hasher: &mut blake3::Hasher) {
    let kind = node.kind();
    if kind.contains("comment") {
        return;
    }
    if kind == "parenthesized_expression" {
        let mut named = node.children().filter(is_non_comment_named);
        if let (Some(inner), None) = (named.next(), named.next()) {
            hash_subtree_exact(&inner, hasher);
            return;
        }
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
            hash_subtree_exact(&child, hasher);
        }
    }
    hasher.update(b")");
}

fn collect_enclosing_local_bindings<D: Doc>(node: &Node<'_, D>) -> BTreeMap<String, usize> {
    let scope_root = find_enclosing_callable_root(node).unwrap_or_else(|| node.clone());
    collect_scope_root_locals(&scope_root)
}

fn collect_scope_root_locals<D: Doc>(scope_root: &Node<'_, D>) -> BTreeMap<String, usize> {
    let mut declared = BTreeMap::new();
    for cur in scope_root.dfs() {
        collect_declared_locals(&cur, &mut declared);
    }
    declared
}

fn find_enclosing_callable_root<'a, D: Doc>(node: &Node<'a, D>) -> Option<Node<'a, D>> {
    let mut cur = Some(node.clone());
    while let Some(n) = cur {
        let k = n.kind();
        if is_kotlin_callable_root(k.as_ref())
            || matches!(
                k.as_ref(),
                "function_item"
                    | "function_signature_item"
                    | "function_definition"
                    | "method_declaration"
                    | "method_definition"
                    | "method_elem"
                    | "method_spec"
                    | "abstract_method_signature"
                    | "method_signature"
                    | "constructor_declaration"
                    | "compact_constructor_declaration"
                    | "arrow_function"
                    | "function_expression"
                    | "closure_expression"
                    | "lambda_expression"
            )
        {
            return Some(n);
        }
        cur = n.parent();
    }
    None
}

fn collect_declared_locals<D: Doc>(node: &Node<'_, D>, declared: &mut BTreeMap<String, usize>) {
    let kind = node.kind();
    let mut kt_idents = Vec::new();
    collect_kotlin_local_binding_idents(node, &mut kt_idents);
    for id in kt_idents {
        record_binding_idents(&id, declared);
    }
    let target = match kind.as_ref() {
        "parameter" if node.parent().is_some_and(|p| p.kind() == "function_type_parameters") => {
            None
        }
        "let_declaration"
        | "parameter"
        | "required_parameter"
        | "optional_parameter"
        | "for_expression"
        | "typed_parameter"
        | "typed_default_parameter" => node.field("pattern").or_else(|| {
            node.children()
                .find(|c| c.kind() == "identifier")
        }),
        "variable_declarator"
        | "formal_parameter"
        | "parameter_declaration"
        | "var_spec"
        | "catch_formal_parameter"
        | "enhanced_for_statement" => node.field("name"),
        "short_var_declaration" | "assignment" | "for_statement" => node.field("left"),
        _ => None,
    };
    if let Some(lhs) = target {
        record_binding_idents(&lhs, declared);
    }
}

fn record_binding_idents<D: Doc>(node: &Node<'_, D>, declared: &mut BTreeMap<String, usize>) {
    if matches!(node.kind().as_ref(), "identifier" | "simple_identifier") {
        let name = node.text().trim().to_string();
        if is_alpha_bindable_name(&name) && !declared.contains_key(&name) {
            let slot = declared.len();
            declared.insert(name, slot);
        }
        return;
    }
    if matches!(
        node.kind().as_ref(),
        "attribute" | "member_expression" | "field_expression" | "subscript" | "scoped_identifier"
    ) {
        return;
    }
    for child in node.children() {
        record_binding_idents(&child, declared);
    }
}

fn is_alpha_bindable_name(name: &str) -> bool {
    !name.is_empty()
        && !matches!(name, "_" | "self" | "this" | "cls" | "super" | "crate")
        && name.chars().next().is_some_and(|c| c.is_ascii_lowercase() || c == '_')
}

fn hash_subtree_alpha<D: Doc>(
    node: &Node<'_, D>,
    declared: &BTreeMap<String, usize>,
    alpha_map: &mut BTreeMap<String, usize>,
    hasher: &mut blake3::Hasher,
) {
    let kind = node.kind();
    if kind.contains("comment") {
        return;
    }
    hasher.update(b"(");
    hasher.update(kind.as_bytes());
    let children: Vec<_> = node.children().collect();
    if children.is_empty() {
        hash_leaf_token(node, kind.as_ref(), declared, alpha_map, hasher);
    } else {
        for child in children {
            hash_subtree_alpha(&child, declared, alpha_map, hasher);
        }
    }
    hasher.update(b")");
}

fn hash_leaf_token<D: Doc>(
    node: &Node<'_, D>,
    kind: &str,
    declared: &BTreeMap<String, usize>,
    alpha_map: &mut BTreeMap<String, usize>,
    hasher: &mut blake3::Hasher,
) {
    let leaf = node.text();
    let trimmed = leaf.trim();
    if trimmed.is_empty() {
        return;
    }
    hasher.update(b":");
    if matches!(kind, "identifier" | "simple_identifier")
        && declared.contains_key(trimmed)
        && !is_non_local_member_or_callee(node)
    {
        let next_id = alpha_map.len();
        let slot = *alpha_map.entry(trimmed.to_string()).or_insert(next_id);
        hasher.update(format!("${slot}").as_bytes());
        return;
    }
    hasher.update(trimmed.as_bytes());
}

fn is_non_local_member_or_callee<D: Doc>(node: &Node<'_, D>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    let pk = parent.kind();
    if pk == "navigation_suffix" {
        return true;
    }
    if matches!(
        pk.as_ref(),
        "field_expression" | "member_expression" | "attribute" | "selector_expression"
    ) && parent
        .field("field")
        .or_else(|| parent.field("property"))
        .or_else(|| parent.field("attribute"))
        .is_some_and(|f| f.range() == node.range())
    {
        return true;
    }
    if matches!(pk.as_ref(), "call_expression" | "call" | "method_invocation")
        && parent
            .field("function")
            .or_else(|| parent.field("name"))
            .or_else(|| {
                (pk == "call_expression")
                    .then(|| parent.children().find(|c| is_non_comment_named(c) && c.kind() != "call_suffix"))
                    .flatten()
            })
            .is_some_and(|f| f.range() == node.range())
    {
        return true;
    }
    pk == "scoped_identifier" && parent.field("name").is_some_and(|n| n.range() == node.range())
}

fn scope_name_for_node<D: Doc>(node: &Node<'_, D>, lang: BracesLang) -> Option<String> {
    let kind = node.kind();
    if lang == BracesLang::Kotlin {
        return kotlin_scope_segment(node);
    }
    if is_callable_or_type_kind(kind.as_ref(), lang) {
        return extract_name_child(node);
    }
    if matches!(
        lang,
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript
    ) && matches!(kind.as_ref(), "arrow_function" | "function_expression")
    {
        return extract_js_bound_fn_name(node);
    }
    if lang == BracesLang::Rust && kind == "impl_item" {
        return node
            .field("type")
            .map(|ty| ty.text().trim().to_string())
            .filter(|s| !s.is_empty());
    }
    None
}

fn extract_js_bound_fn_name<D: Doc>(node: &Node<'_, D>) -> Option<String> {
    let parent = node.parent()?;
    match parent.kind().as_ref() {
        "variable_declarator" | "public_field_definition" | "field_definition" => {
            parent.field("name").map(|n| n.text().trim().to_string())
        }
        "pair" => parent
            .field("key")
            .map(|k| k.text().trim().trim_matches(['"', '\'']).to_string()),
        "assignment_expression" => parent
            .field("left")
            .map(|l| l.text().trim().rsplit('.').next().unwrap_or_default().to_string()),
        _ => None,
    }
    .filter(|s| !s.is_empty())
}

fn extract_name_child<D: Doc>(node: &Node<'_, D>) -> Option<String> {
    let candidate = node
        .field("name")
        .or_else(|| node.field("declarator").and_then(|d| d.field("declarator")))
        .or_else(|| {
            node.children()
                .take_while(|c| {
                    !matches!(
                        c.kind().as_ref(),
                        "function_value_parameters"
                            | "primary_constructor"
                            | "class_body"
                            | "enum_class_body"
                    )
                })
                .filter(|c| matches!(c.kind().as_ref(), "simple_identifier" | "type_identifier"))
                .last()
        });
    let raw = candidate.map(|c| c.text().trim().to_string())?;
    let clean = raw.split('(').next().unwrap_or(&raw).trim().to_string();
    if clean.is_empty() { None } else { Some(clean) }
}

fn is_callable_or_type_kind(kind: &str, lang: BracesLang) -> bool {
    match lang {
        BracesLang::Python => matches!(kind, "function_definition" | "class_definition"),
        BracesLang::Rust => matches!(
            kind,
            "function_item" | "function_signature_item" | "struct_item" | "enum_item" | "trait_item"
        ),
        BracesLang::Java => matches!(
            kind,
            "method_declaration"
                | "constructor_declaration"
                | "class_declaration"
                | "interface_declaration"
                | "annotation_type_declaration"
                | "enum_declaration"
                | "record_declaration"
        ),
        BracesLang::Kotlin => matches!(
            kind,
            "function_declaration"
                | "secondary_constructor"
                | "class_declaration"
                | "object_declaration"
        ),
        BracesLang::Go => matches!(
            kind,
            "function_declaration"
                | "method_declaration"
                | "method_elem"
                | "method_spec"
                | "type_spec"
        ),
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => matches!(
            kind,
            "function_declaration"
                | "method_definition"
                | "abstract_method_signature"
                | "method_signature"
                | "class_declaration"
                | "abstract_class_declaration"
                | "interface_declaration"
                | "type_alias_declaration"
        ),
        _ => false,
    }
}
