use std::collections::BTreeSet;
use std::ops::Range;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{CallerOwnerKind, peel_receiver_base_type};
use braces_syntax::{
    BracesLang, collect_kotlin_local_binding_idents, has_jvm_annotation_any, has_jvm_modifier_any,
};

use super::lang_classify::extract_kotlin_receiver_owner;

pub(super) fn classify_caller_owner(
    node: &Node<'_, StrDoc<BracesLang>>,
    kind: &str,
    lang: BracesLang,
    enclosing_owner: Option<&str>,
    in_trait_impl: bool,
) -> Option<CallerOwnerKind> {
    if lang == BracesLang::Rust && kind == "impl_item" {
        return classify_rust_impl_caller(node);
    }
    if in_trait_impl && matches!(kind, "function_item" | "method_declaration" | "method_definition") {
        return None;
    }
    if lang == BracesLang::Rust && kind == "function_item" {
        return classify_rust_fn_caller(node, enclosing_owner);
    }
    classify_non_rust_caller_owner(node, kind, lang, enclosing_owner)
}

fn classify_rust_impl_caller(node: &Node<'_, StrDoc<BracesLang>>) -> Option<CallerOwnerKind> {
    let owner = peel_receiver_base_type(&node.field("type")?.text());
    if owner.is_empty() {
        return None;
    }
    Some(match node.field("trait") {
        Some(tr) => CallerOwnerKind::TraitImpl {
            owner_type: owner,
            trait_name: peel_receiver_base_type(&tr.text()),
        },
        None => CallerOwnerKind::InherentType(owner),
    })
}

fn classify_rust_fn_caller(
    node: &Node<'_, StrDoc<BracesLang>>,
    enclosing_owner: Option<&str>,
) -> Option<CallerOwnerKind> {
    if node
        .parent()
        .and_then(|p| p.parent())
        .is_some_and(|gp| gp.kind() == "trait_item")
    {
        return None;
    }
    let name = node.field("name")?.text().trim().to_string();
    Some(CallerOwnerKind::Symbol(match enclosing_owner {
        Some(own) => format!("{own}.{name}"),
        None => name,
    }))
}

fn classify_non_rust_caller_owner(
    node: &Node<'_, StrDoc<BracesLang>>,
    kind: &str,
    lang: BracesLang,
    enclosing_owner: Option<&str>,
) -> Option<CallerOwnerKind> {
    match kind {
        "function_definition" if lang == BracesLang::Python => {
            classify_py_fn_caller(node, enclosing_owner)
        }
        "method_declaration" if lang == BracesLang::Go => classify_go_method_caller(node),
        "method_declaration" | "function_declaration"
            if matches!(lang, BracesLang::Java | BracesLang::Kotlin) =>
        {
            classify_jvm_fn_caller(node, lang, enclosing_owner)
        }
        "method_definition" => classify_ts_method_caller(node, enclosing_owner),
        "variable_declarator" => classify_ts_var_caller(node, lang, enclosing_owner),
        "struct_item" | "enum_item" | "trait_item" | "type_item" | "const_item" | "static_item"
        | "function_declaration" | "class_definition" | "class_declaration"
        | "abstract_class_declaration" | "record_declaration" | "interface_declaration"
        | "type_alias_declaration" | "enum_declaration" | "annotation_type_declaration"
        | "object_declaration" | "type_spec" => {
            extract_named_symbol_caller(node)
        }
        _ => None,
    }
}

fn classify_go_method_caller(node: &Node<'_, StrDoc<BracesLang>>) -> Option<CallerOwnerKind> {
    let name = node.field("name")?.text().trim().to_string();
    Some(CallerOwnerKind::Symbol(match extract_go_recv_type(node) {
        Some(r) => format!("{r}.{name}"),
        None => name,
    }))
}

fn classify_ts_var_caller(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    enclosing_owner: Option<&str>,
) -> Option<CallerOwnerKind> {
    let is_js_ts = matches!(
        lang,
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript
    );
    if !is_js_ts || enclosing_owner.is_some() || !is_module_level_js_ts_var_declarator(node) {
        return None;
    }
    extract_named_symbol_caller(node)
}

fn is_module_level_js_ts_var_declarator(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(decl) = node.parent() else {
        return false;
    };
    if !matches!(decl.kind().as_ref(), "lexical_declaration" | "variable_declaration") {
        return false;
    }
    let Some(container) = decl.parent() else {
        return false;
    };
    match container.kind().as_ref() {
        "program" => true,
        "export_statement" => container.parent().is_some_and(|p| p.kind() == "program"),
        _ => false,
    }
}

fn classify_py_fn_caller(
    node: &Node<'_, StrDoc<BracesLang>>,
    enclosing_owner: Option<&str>,
) -> Option<CallerOwnerKind> {
    let name = node.field("name")?.text().trim().to_string();
    if let Some(own) = enclosing_owner {
        if name.starts_with("__") && name.ends_with("__") {
            return Some(CallerOwnerKind::TraitImpl {
                owner_type: own.to_string(),
                trait_name: name,
            });
        }
        return Some(CallerOwnerKind::Symbol(format!("{own}.{name}")));
    }
    Some(CallerOwnerKind::Symbol(name))
}

fn classify_jvm_fn_caller(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    enclosing_owner: Option<&str>,
) -> Option<CallerOwnerKind> {
    let name = extract_decl_ident_node(node)?.text().trim().to_string();
    if name.is_empty() { return None; }
    let ext_owner = extract_kotlin_receiver_owner(node, lang);
    let eff_owner = ext_owner.as_deref().or(enclosing_owner);
    if let Some(own) = eff_owner {
        if has_jvm_override_marker(node) {
            return Some(CallerOwnerKind::TraitImpl {
                owner_type: own.to_string(),
                trait_name: format!("@Override:{name}"),
            });
        }
        return Some(CallerOwnerKind::Symbol(format!("{own}.{name}")));
    }
    Some(CallerOwnerKind::Symbol(name))
}

fn classify_ts_method_caller(
    node: &Node<'_, StrDoc<BracesLang>>,
    enclosing_owner: Option<&str>,
) -> Option<CallerOwnerKind> {
    let name = node.field("name")?.text().trim().to_string();
    if let Some(own) = enclosing_owner {
        if name == "constructor" {
            return Some(CallerOwnerKind::TraitImpl {
                owner_type: own.to_string(),
                trait_name: "constructor".to_string(),
            });
        }
        return Some(CallerOwnerKind::Symbol(format!("{own}.{name}")));
    }
    Some(CallerOwnerKind::Symbol(name))
}

fn extract_decl_ident_node<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
) -> Option<Node<'a, StrDoc<BracesLang>>> {
    node.field("name").or_else(|| {
        node.children()
            .find(|c| matches!(c.kind().as_ref(), "simple_identifier" | "type_identifier"))
    })
}

fn extract_named_symbol_caller(node: &Node<'_, StrDoc<BracesLang>>) -> Option<CallerOwnerKind> {
    let name = extract_decl_ident_node(node)?.text().trim().to_string();
    (!name.is_empty()).then_some(CallerOwnerKind::Symbol(name))
}

fn has_jvm_override_marker(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    has_jvm_annotation_any(node, &["Override"]) || has_jvm_modifier_any(node, &["override"])
}

fn extract_go_recv_type(node: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    let recv = node.field("receiver")?;
    for param in recv.children().filter(|c| c.kind() == "parameter_declaration") {
        if let Some(ty) = param.field("type") {
            let clean = peel_receiver_base_type(&ty.text());
            if !clean.is_empty() { return Some(clean); }
        }
    }
    None
}

pub(super) fn rust_impl_self_type_range(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Option<Range<usize>> {
    if lang != BracesLang::Rust || node.kind() != "impl_item" { return None; }
    let ty_node = node.field("type")?;
    if ty_node.kind() == "generic_type" {
        ty_node.field("type").map(|t| t.range())
    } else {
        Some(ty_node.range())
    }
}

pub(super) fn extract_enclosing_owner(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Option<String> {
    if lang == BracesLang::Rust && node.kind() == "impl_item" {
        return node
            .field("type")
            .map(|t| peel_receiver_base_type(&t.text()))
            .filter(|s| !s.is_empty());
    }
    if lang == BracesLang::Rust && node.kind() == "trait_item" {
        return extract_decl_ident_node(node)
            .map(|n| n.text().trim().to_string())
            .filter(|s| !s.is_empty());
    }
    if lang == BracesLang::Kotlin && node.kind() == "function_declaration" {
        return extract_kotlin_receiver_owner(node, lang);
    }
    if matches!(
        node.kind().as_ref(),
        "class_declaration" | "abstract_class_declaration" | "interface_declaration"
            | "annotation_type_declaration" | "enum_declaration" | "class_definition"
            | "record_declaration" | "object_declaration"
    ) {
        return extract_decl_ident_node(node)
            .map(|n| n.text().trim().to_string())
            .filter(|s| !s.is_empty());
    }
    None
}

pub(super) fn record_local_binding(node: &Node<'_, StrDoc<BracesLang>>, scope: &mut BTreeSet<String>) {
    if record_kotlin_or_param_binding(node, scope) {
        return;
    }
    let target = match node.kind().as_ref() {
        "let_declaration" | "required_parameter" | "optional_parameter" => node.field("pattern"),
        "variable_declarator"
        | "formal_parameter"
        | "parameter_declaration"
        | "var_spec"
        | "enhanced_for_statement" => node.field("name"),
        "short_var_declaration" | "assignment" => node.field("left"),
        _ => None,
    };
    if let Some(lhs) = target {
        collect_pattern_idents(&lhs, scope);
    }
}

fn record_kotlin_or_param_binding(
    node: &Node<'_, StrDoc<BracesLang>>,
    scope: &mut BTreeSet<String>,
) -> bool {
    if node.kind() == "parameter"
        && let Some(pat) = node.field("pattern")
    {
        collect_pattern_idents(&pat, scope);
        return true;
    }
    if !matches!(
        node.kind().as_ref(),
        "parameter" | "variable_declaration" | "parameter_with_optional_type" | "catch_block"
    ) {
        return false;
    }
    let mut kt_idents = Vec::new();
    collect_kotlin_local_binding_idents(node, &mut kt_idents);
    for id in kt_idents {
        collect_pattern_idents(&id, scope);
    }
    true
}

fn collect_pattern_idents(node: &Node<'_, StrDoc<BracesLang>>, scope: &mut BTreeSet<String>) {
    if matches!(node.kind().as_ref(), "identifier" | "simple_identifier") {
        let name = node.text().trim().to_string();
        if name.len() >= 2 && name != "self" {
            scope.insert(name);
        }
        return;
    }
    if matches!(
        node.kind().as_ref(),
        "attribute" | "member_expression" | "field_expression" | "subscript"
    ) {
        return;
    }
    for child in node.children() {
        collect_pattern_idents(&child, scope);
    }
}

pub(super) fn is_definition_or_binding_site(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    let pk = parent.kind();
    let is_decl_parent = matches!(
        pk.as_ref(),
        "function_definition" | "function_item" | "function_declaration" | "method_declaration"
            | "method_definition" | "abstract_method_signature" | "class_definition"
            | "class_declaration" | "abstract_class_declaration" | "struct_item"
            | "enum_item" | "enum_variant" | "trait_item" | "type_item" | "const_item"
            | "static_item" | "interface_declaration" | "type_alias_declaration" | "enum_declaration"
            | "record_declaration" | "object_declaration" | "type_spec" | "variable_declarator"
            | "variable_declaration" | "class_parameter" | "type_alias" | "formal_parameter"
            | "property_signature" | "parameter_declaration" | "mod_item"
    );
    if pk == "field_declaration" {
        return parent.field("name").is_some_and(|n| n.range() == node.range());
    }
    if is_decl_parent && extract_decl_ident_node(&parent).is_some_and(|n| n.range() == node.range()) {
        return true;
    }
    if matches!(
        pk.as_ref(),
        "let_declaration" | "parameter" | "required_parameter" | "optional_parameter"
    ) && parent
        .field("pattern")
        .or_else(|| parent.children().find(|c| c.kind() == "simple_identifier"))
        .is_some_and(|p| p.range() == node.range())
    {
        return true;
    }
    pk == "mut_pattern"
}

pub(super) fn is_ref_scope_node(kind: &str) -> bool {
    matches!(
        kind,
        "block" | "statement_block" | "compound_statement" | "function_item"
            | "function_definition" | "function_declaration" | "method_declaration"
            | "method_definition" | "arrow_function" | "function_expression"
            | "closure_expression" | "for_expression" | "for_statement" | "match_arm"
            | "function_body" | "lambda_literal" | "control_structure_body"
    )
}

pub(super) fn is_shadowed_local_read(
    node: &Node<'_, StrDoc<BracesLang>>,
    ident: &str,
    scopes: &[BTreeSet<String>],
) -> bool {
    if matches!(
        node.kind().as_ref(),
        "type_identifier" | "field_identifier" | "property_identifier"
    ) {
        return false;
    }
    if let Some(parent) = node.parent() {
        if parent.kind() == "navigation_suffix" {
            return false;
        }
        if matches!(
            parent.kind().as_ref(),
            "scoped_identifier" | "scoped_type_identifier" | "field_expression" | "member_expression"
        ) && parent
            .field("name")
            .or_else(|| parent.field("property"))
            .is_some_and(|n| n.range() == node.range())
        {
            return false;
        }
    }
    scopes.iter().any(|s| s.contains(ident))
}

pub(super) fn is_member_access_name_site(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    let pk = parent.kind();
    if pk == "navigation_suffix" {
        return parent
            .children()
            .find(|c| c.kind() == "simple_identifier")
            .is_some_and(|n| n.range() == node.range());
    }
    if matches!(
        pk.as_ref(),
        "field_expression" | "member_expression" | "attribute" | "selector_expression"
    ) {
        return parent
            .field("field")
            .or_else(|| parent.field("property"))
            .or_else(|| parent.field("attribute"))
            .is_some_and(|n| n.range() == node.range());
    }
    if pk == "method_invocation" {
        return parent.field("object").is_some()
            && parent.field("name").is_some_and(|n| n.range() == node.range());
    }
    if matches!(pk.as_ref(), "scoped_identifier" | "scoped_type_identifier")
        && parent.field("name").is_some_and(|n| n.range() == node.range())
        && let Some(path_node) = parent.field("path")
    {
        let raw = path_node.text();
        let tail = raw
            .trim()
            .rsplit("::")
            .next()
            .unwrap_or_default()
            .split('<')
            .next()
            .unwrap_or_default()
            .trim();
        return tail.chars().next().is_some_and(char::is_uppercase);
    }
    false
}
