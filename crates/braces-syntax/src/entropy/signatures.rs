use std::collections::BTreeSet;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;
use crate::jvm_modifiers::has_jvm_modifier_any;
use crate::shape::tuple_params::extract_tuple_type_elements;

pub(crate) use super::shallow::check_shallow_wrapper;

pub(crate) struct ParamInfo {
    pub names: Vec<String>,
    pub bool_count: usize,
    pub effective_count: usize,
}

pub(crate) fn is_measured_function_node(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> bool {
    let kind = node.kind();
    if is_direct_function_kind(kind.as_ref(), lang) {
        return true;
    }
    matches!(
        lang,
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript
    ) && matches!(kind.as_ref(), "arrow_function" | "function_expression")
        && is_bound_js_function(node)
}

fn is_direct_function_kind(kind: &str, lang: BracesLang) -> bool {
    match lang {
        BracesLang::Python => kind == "function_definition",
        BracesLang::Rust => matches!(kind, "function_item" | "function_signature_item"),
        BracesLang::Java => matches!(kind, "method_declaration" | "constructor_declaration"),
        BracesLang::Kotlin => kind == "function_declaration",
        BracesLang::Go => matches!(
            kind,
            "function_declaration" | "method_declaration" | "method_elem" | "method_spec"
        ),
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => matches!(
            kind,
            "function_declaration"
                | "method_definition"
                | "abstract_method_signature"
                | "method_signature"
        ),
        _ => false,
    }
}

fn is_bound_js_function(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    node.parent().is_some_and(|p| {
        matches!(
            p.kind().as_ref(),
            "variable_declarator"
                | "public_field_definition"
                | "field_definition"
                | "pair"
                | "assignment_expression"
        )
    })
}

pub(crate) fn extract_param_info(
    fn_node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> ParamInfo {
    let mut info = ParamInfo {
        names: Vec::new(),
        bool_count: 0,
        effective_count: 0,
    };
    if let Some(single) = fn_node.field("parameter") {
        let text = single.text().trim().to_string();
        if !text.is_empty() {
            info.names.push(text);
            info.effective_count = 1;
        }
        return info;
    }
    let Some(container) = fn_node
        .field("parameters")
        .or_else(|| fn_node.children().find(|c| c.kind().contains("parameter")))
    else {
        return info;
    };
    for child in container.children() {
        collect_param_child(&child, lang, &mut info);
    }
    info
}

fn collect_param_child(
    child: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    info: &mut ParamInfo,
) {
    if !crate::ast_utils::is_non_comment_named(child) {
        return;
    }
    if lang == BracesLang::Go && child.kind() == "parameter_declaration" {
        collect_go_param_decl(child, info);
        return;
    }
    if lang == BracesLang::Kotlin
        && !matches!(child.kind().as_ref(), "parameter" | "class_parameter")
    {
        return;
    }
    if let Some(name) = parse_param_name(child, lang) {
        if matches!(name.as_str(), "self" | "cls" | "this") {
            return;
        }
        record_typed_param_count(child, info);
        info.names.push(name);
    }
}

fn record_typed_param_count(child: &Node<'_, StrDoc<BracesLang>>, info: &mut ParamInfo) {
    if let Some(raw_ty) = param_type_text(child)
        && let Some(tuple_elems) = extract_tuple_type_elements(&raw_ty)
    {
        info.effective_count += tuple_elems.len();
        info.bool_count += tuple_elems.iter().filter(|el| is_bool_type_text(el)).count();
        return;
    }
    info.effective_count += 1;
    if param_has_bool_type(child) {
        info.bool_count += 1;
    }
}

fn param_type_text(param: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    if let Some(ty_node) = param.field("type") {
        return Some(ty_node.text().trim().trim_start_matches(':').trim().to_string());
    }
    param
        .children()
        .find(|c| matches!(c.kind().as_ref(), "user_type" | "nullable_type"))
        .map(|kt| kt.text().trim().to_string())
}

fn collect_go_param_decl(param: &Node<'_, StrDoc<BracesLang>>, info: &mut ParamInfo) {
    let is_bool = param
        .field("type")
        .is_some_and(|t| is_bool_type_text(&t.text()));
    let idents: Vec<String> = param
        .children()
        .filter(|c| c.kind() == "identifier")
        .map(|c| c.text().trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if idents.is_empty() {
        info.names.push("_".to_string());
        info.effective_count += 1;
        if is_bool {
            info.bool_count += 1;
        }
        return;
    }
    if is_bool {
        info.bool_count += idents.len();
    }
    info.effective_count += idents.len();
    info.names.extend(idents);
}

fn parse_param_name(param: &Node<'_, StrDoc<BracesLang>>, lang: BracesLang) -> Option<String> {
    let kind = param.kind();
    if matches!(
        kind.as_ref(),
        "self_parameter" | "positional_separator" | "keyword_separator"
    ) {
        return None;
    }
    if lang == BracesLang::Python && kind == "identifier" {
        return Some(param.text().trim().to_string());
    }
    let name_node = param
        .field("name")
        .or_else(|| param.field("pattern"))
        .or_else(|| {
            param
                .children()
                .find(|c| matches!(c.kind().as_ref(), "identifier" | "simple_identifier"))
        });
    name_node
        .map(|n| n.text().trim().trim_start_matches('*').to_string())
        .filter(|s| !s.is_empty())
}

fn param_has_bool_type(param: &Node<'_, StrDoc<BracesLang>>) -> bool {
    if let Some(ty_node) = param.field("type") {
        return is_bool_type_text(&ty_node.text());
    }
    if let Some(kt_ty) = param
        .children()
        .find(|c| matches!(c.kind().as_ref(), "user_type" | "nullable_type"))
    {
        return is_bool_type_text(&kt_ty.text());
    }
    param.text().split(':').nth(1).is_some_and(is_bool_type_text)
}

fn is_bool_type_text(raw: &str) -> bool {
    crate::shape::helpers::is_bool_type(raw.trim().trim_start_matches(':').trim())
}

pub(crate) fn is_public_callable(
    fn_node: &Node<'_, StrDoc<BracesLang>>,
    qualname: &str,
    lang: BracesLang,
    ts_exported: &BTreeSet<String>,
) -> bool {
    let leaf = qualname.rsplit('.').next().unwrap_or(qualname);
    match lang {
        BracesLang::Python => !leaf.starts_with('_'),
        BracesLang::Go => {
            leaf.chars().next().is_some_and(char::is_uppercase)
                && is_go_enclosing_iface_exported(fn_node)
        }
        BracesLang::Rust => is_pub_rust_callable(fn_node),
        BracesLang::Java => is_pub_java_callable(fn_node),
        BracesLang::Kotlin => !has_jvm_modifier_any(fn_node, &["private", "protected", "internal"]),
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => {
            is_js_ts_exported_or_public(fn_node, qualname, leaf, ts_exported)
        }
        _ => false,
    }
}

fn is_go_enclosing_iface_exported(fn_node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    if !matches!(fn_node.kind().as_ref(), "method_elem" | "method_spec") {
        return true;
    }
    fn_node
        .ancestors()
        .find(|a| a.kind() == "type_spec")
        .and_then(|ts| ts.field("name"))
        .is_some_and(|n| n.text().trim().chars().next().is_some_and(char::is_uppercase))
}

fn is_pub_rust_callable(fn_node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let own_pub = fn_node
        .children()
        .find(|c| c.kind() == "visibility_modifier")
        .is_some_and(|v| v.text().trim() == "pub");
    if own_pub {
        return true;
    }
    fn_node
        .parent()
        .filter(|p| p.kind() == "declaration_list")
        .and_then(|p| p.parent())
        .filter(|t| t.kind() == "trait_item")
        .is_some_and(|t| {
            t.children()
                .find(|c| c.kind() == "visibility_modifier")
                .is_some_and(|v| v.text().trim() == "pub")
        })
}

fn is_pub_java_callable(fn_node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    if has_jvm_modifier_any(fn_node, &["public"]) {
        return true;
    }
    !has_jvm_modifier_any(fn_node, &["private"])
        && fn_node
            .parent()
            .filter(|p| p.kind() == "interface_body")
            .and_then(|p| p.parent())
            .filter(|i| i.kind() == "interface_declaration")
            .is_some_and(|i| has_jvm_modifier_any(&i, &["public"]))
}

fn is_js_ts_exported_or_public(
    fn_node: &Node<'_, StrDoc<BracesLang>>,
    qualname: &str,
    leaf: &str,
    ts_exported: &BTreeSet<String>,
) -> bool {
    if leaf.starts_with('_') || leaf.starts_with('#') {
        return false;
    }
    if fn_node.children().any(|c| {
        c.kind() == "accessibility_modifier" && matches!(c.text().trim(), "private" | "protected")
    }) {
        return false;
    }
    if fn_node.ancestors().any(|a| a.kind() == "export_statement") {
        return true;
    }
    let owner = qualname.split('.').next().unwrap_or(leaf);
    ts_exported.contains(leaf) || ts_exported.contains(owner)
}
