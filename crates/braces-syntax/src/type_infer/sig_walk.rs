use std::collections::BTreeMap;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;
use crate::expr_infer::{
    extract_go_result_type, extract_kotlin_ext_receiver, extract_kotlin_fn_return,
};

use super::WorkspaceTypeIndex;
use super::sig_newtypes::{collect_declared_type, collect_newtype_facts, extract_type_decl_name};

struct FnReturnSig {
    name: String,
    return_type: String,
}

pub(crate) fn walk_signatures(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    owner: Option<&str>,
    index: &mut WorkspaceTypeIndex,
) {
    let next_owner = extract_owner_type_name(node, lang);
    let active_owner = next_owner.as_deref().or(owner);

    collect_declared_type(node, lang, &mut index.declared_types);
    collect_type_fields(node, lang, &mut index.type_fields);
    collect_newtype_facts(node, lang, &mut index.newtypes, &mut index.type_aliases);
    if let Some((fn_name, ret_ty)) = extract_fn_return_type(node, lang) {
        let sig = FnReturnSig {
            name: fn_name,
            return_type: ret_ty,
        };
        record_fn_return(node, lang, active_owner, sig, index);
    }

    for child in node.children() {
        walk_signatures(&child, lang, active_owner, index);
    }
}

fn record_fn_return(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    active_owner: Option<&str>,
    sig: FnReturnSig,
    index: &mut WorkspaceTypeIndex,
) {
    let owner = extract_kotlin_ext_receiver(node, lang)
        .or_else(|| active_owner.map(ToString::to_string))
        .or_else(|| extract_go_method_receiver_type(node, lang));
    if let Some(resolved) = owner.filter(|s| !s.is_empty()) {
        index
            .method_returns
            .insert((resolved, sig.name), sig.return_type);
    } else {
        index.fn_returns.insert(sig.name, sig.return_type);
    }
}

pub(crate) fn extract_owner_type_name(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Option<String> {
    let kind = node.kind();
    if lang == BracesLang::Rust && kind == "impl_item" {
        return node
            .field("type")
            .and_then(|t| braces_ir::ShortTypeName::from_type_expr(t.text().trim()))
            .map(|s| s.as_str().to_string());
    }
    let is_ts_obj_alias = matches!(lang, BracesLang::TypeScript | BracesLang::Tsx)
        && kind == "type_alias_declaration"
        && node
            .field("value")
            .is_some_and(|v| matches!(v.kind().as_ref(), "object_type" | "intersection_type"));
    if is_ts_obj_alias
        || matches!(
            kind.as_ref(),
            "class_declaration" | "abstract_class_declaration" | "class_definition"
                | "record_declaration" | "interface_declaration" | "enum_declaration"
                | "object_declaration" | "trait_item" | "type_spec"
        )
    {
        return extract_type_decl_name(node);
    }
    None
}

fn extract_go_method_receiver_type(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Option<String> {
    if lang != BracesLang::Go || node.kind() != "method_declaration" {
        return None;
    }
    let receiver = node.field("receiver")?;
    for param in receiver
        .children()
        .filter(|c| c.kind() == "parameter_declaration")
    {
        if let Some(ty) = param.field("type")
            && let Some(short) = braces_ir::ShortTypeName::from_type_expr(ty.text().trim())
        {
            return Some(short.as_str().to_string());
        }
    }
    None
}

fn collect_type_fields(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    out: &mut BTreeMap<String, BTreeMap<String, String>>,
) {
    let is_ts_obj_alias = matches!(lang, BracesLang::TypeScript | BracesLang::Tsx)
        && node.kind() == "type_alias_declaration"
        && node
            .field("value")
            .is_some_and(|v| matches!(v.kind().as_ref(), "object_type" | "intersection_type"));
    if !is_field_bearing_type_kind(node.kind().as_ref()) && !is_ts_obj_alias {
        return;
    }
    let Some(name) = extract_type_decl_name(node) else {
        return;
    };
    let entry = out.entry(name).or_default();
    walk_direct_type_members(node, lang, true, entry);
}

fn is_field_bearing_type_kind(kind: &str) -> bool {
    matches!(
        kind,
        "struct_item" | "enum_item" | "enum_declaration" | "class_declaration"
            | "abstract_class_declaration" | "record_declaration" | "class_definition"
            | "interface_declaration" | "object_declaration" | "type_spec"
    )
}

fn is_nested_boundary_kind(kind: &str) -> bool {
    is_field_bearing_type_kind(kind)
        || matches!(
            kind,
            "function_item" | "function_definition" | "function_declaration"
                | "method_declaration" | "method_definition" | "constructor_declaration"
                | "secondary_constructor" | "companion_object" | "anonymous_initializer"
                | "mod_item" | "trait_item"
        )
}

fn walk_direct_type_members(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    is_root: bool,
    fields: &mut BTreeMap<String, String>,
) {
    if !is_root && is_nested_boundary_kind(node.kind().as_ref()) {
        if matches!(lang, BracesLang::TypeScript | BracesLang::Tsx)
            && node.kind() == "method_definition"
            && node.field("name").is_some_and(|n| n.text().trim() == "constructor")
        {
            collect_ts_ctor_param_fields(node, fields);
        }
        return;
    }
    if !is_root {
        collect_field_member(node, lang, fields);
    }
    for child in node.children() {
        walk_direct_type_members(&child, lang, false, fields);
    }
}

fn collect_ts_ctor_param_fields(
    ctor: &Node<'_, StrDoc<BracesLang>>,
    fields: &mut BTreeMap<String, String>,
) {
    let Some(params) = ctor.field("parameters") else { return };
    for param in params
        .children()
        .filter(|c| matches!(c.kind().as_ref(), "required_parameter" | "optional_parameter"))
    {
        let is_prop = param.children().any(|c| {
            matches!(c.kind().as_ref(), "accessibility_modifier" | "override_modifier")
                || c.text().trim() == "readonly"
        });
        if !is_prop { continue; }
        let (Some(pat), Some(t)) = (param.field("pattern"), param.field("type")) else { continue };
        let optional_q = param.kind() == "optional_parameter"
            || param.children().any(|c| c.text() == "?");
        let t_text = t.text();
        let clean = t_text.trim().trim_start_matches(':').trim();
        let eff = if optional_q && !clean.ends_with('?') { format!("{clean}?") } else { clean.to_string() };
        insert_field(fields, &pat.text(), &eff);
    }
}

fn collect_field_member(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    fields: &mut BTreeMap<String, String>,
) {
    let kind = node.kind();
    match lang {
        BracesLang::Rust if kind == "field_declaration" => extract_rust_field_into(node, fields),
        BracesLang::Go if kind == "field_declaration" => extract_go_field_into(node, fields),
        BracesLang::Java if matches!(kind.as_ref(), "field_declaration" | "formal_parameter") => {
            extract_java_field_into(node, fields);
        }
        BracesLang::TypeScript | BracesLang::Tsx => extract_ts_field_into(node, kind.as_ref(), fields),
        BracesLang::Python if kind == "assignment" => extract_py_field_into(node, fields),
        BracesLang::Kotlin if matches!(kind.as_ref(), "class_parameter" | "property_declaration") => {
            extract_kotlin_field_into(node, fields);
        }
        _ => {}
    }
}

fn extract_rust_field_into(
    node: &Node<'_, StrDoc<BracesLang>>,
    fields: &mut BTreeMap<String, String>,
) {
    if let (Some(n), Some(t)) = (node.field("name"), node.field("type")) {
        insert_field(fields, &n.text(), &t.text());
    }
}

fn extract_ts_field_into(
    node: &Node<'_, StrDoc<BracesLang>>,
    kind: &str,
    fields: &mut BTreeMap<String, String>,
) {
    if matches!(kind, "property_signature" | "public_field_definition")
        && let (Some(n), Some(t)) = (node.field("name"), node.field("type"))
    {
        let optional_q = node.children().any(|c| c.text() == "?");
        let t_text = t.text();
        let clean = t_text.trim().trim_start_matches(':').trim();
        if optional_q && !clean.ends_with('?') {
            insert_field(fields, &n.text(), &format!("{clean}?"));
        } else {
            insert_field(fields, &n.text(), clean);
        }
    }
}

fn extract_py_field_into(
    node: &Node<'_, StrDoc<BracesLang>>,
    fields: &mut BTreeMap<String, String>,
) {
    if let (Some(l), Some(t)) = (node.field("left"), node.field("type")) {
        insert_field(fields, &l.text(), &t.text());
    }
}

fn extract_go_field_into(
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut BTreeMap<String, String>,
) {
    let Some(t) = node.field("type") else {
        return;
    };
    if let Some(n) = node.field("name") {
        insert_field(out, &n.text(), &t.text());
        return;
    }
    for child in node.children().filter(|c| c.kind() == "field_identifier") {
        insert_field(out, &child.text(), &t.text());
    }
}

fn extract_kotlin_field_into(
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut BTreeMap<String, String>,
) {
    let holder = node
        .children()
        .find(|c| c.kind() == "variable_declaration")
        .unwrap_or_else(|| node.clone());
    let n = holder.children().find(|c| c.kind() == "simple_identifier");
    let t = holder.children().find(|c| {
        matches!(
            c.kind().as_ref(),
            "user_type" | "nullable_type" | "parenthesized_type" | "not_nullable_type"
        )
    });
    if let (Some(name), Some(ty)) = (n, t) {
        let clean = crate::jvm_modifiers::clean_jvm_type_text(&ty);
        let eff = if node.kind() == "class_parameter" {
            crate::kotlin_ast::kotlin_effective_param_type(node, &clean)
        } else {
            clean
        };
        insert_field(out, &name.text(), &eff);
    }
}

fn extract_java_field_into(
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut BTreeMap<String, String>,
) {
    let Some(ty) = node.field("type") else {
        return;
    };
    let clean = crate::jvm_modifiers::clean_jvm_type_text(&ty);
    if node.kind() == "formal_parameter"
        && let Some(n) = node.field("name")
    {
        insert_field(out, &n.text(), &clean);
        return;
    }
    for child in node.children() {
        if child.kind() == "variable_declarator"
            && let Some(n) = child.field("name")
        {
            insert_field(out, &n.text(), &clean);
        }
    }
}

fn extract_fn_return_type(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Option<(String, String)> {
    let kind = node.kind();
    if lang == BracesLang::Kotlin && kind == "function_declaration" {
        return extract_kotlin_fn_return(node);
    }
    if matches!(lang, BracesLang::TypeScript | BracesLang::Tsx) && kind == "variable_declarator" {
        return extract_ts_arrow_fn_return(node);
    }
    let (name_node, ret_node) = extract_lang_fn_sig_nodes(node, lang, kind.as_ref())?;
    let name = name_node.text().trim().to_string();
    let ty = if lang == BracesLang::Go {
        extract_go_result_type(&ret_node)?
    } else if lang == BracesLang::Java {
        crate::jvm_modifiers::clean_jvm_type_text(&ret_node)
    } else {
        ret_node
            .text()
            .trim()
            .trim_start_matches("->")
            .trim_start_matches(':')
            .trim()
            .to_string()
    };
    (!name.is_empty() && !ty.is_empty()).then_some((name, ty))
}

type FnSigNodes<'a> = (Node<'a, StrDoc<BracesLang>>, Node<'a, StrDoc<BracesLang>>);

fn extract_lang_fn_sig_nodes<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
    lang: BracesLang,
    kind: &str,
) -> Option<FnSigNodes<'a>> {
    match lang {
        BracesLang::Rust if matches!(kind, "function_item" | "function_signature_item") => {
            Some((node.field("name")?, node.field("return_type")?))
        }
        BracesLang::Java if kind == "method_declaration" => {
            Some((node.field("name")?, node.field("type")?))
        }
        BracesLang::Python if kind == "function_definition" => {
            Some((node.field("name")?, node.field("return_type")?))
        }
        BracesLang::Go
            if matches!(kind, "function_declaration" | "method_declaration" | "method_elem" | "method_spec") =>
        {
            Some((node.field("name")?, node.field("result")?))
        }
        BracesLang::TypeScript | BracesLang::Tsx
            if matches!(
                kind,
                "function_declaration" | "method_definition" | "method_signature" | "abstract_method_signature"
            ) =>
        {
            Some((node.field("name")?, node.field("return_type")?))
        }
        _ => None,
    }
}

fn extract_ts_arrow_fn_return(node: &Node<'_, StrDoc<BracesLang>>) -> Option<(String, String)> {
    let name = node.field("name")?.text().trim().to_string();
    if name.is_empty() {
        return None;
    }
    if let Some(val) = node.field("value")
        && matches!(val.kind().as_ref(), "arrow_function" | "function_expression")
        && let Some(ret) = val.field("return_type")
    {
        let ty = ret.text().trim().trim_start_matches(':').trim().to_string();
        if !ty.is_empty() {
            return Some((name, ty));
        }
    }
    if let Some(ann) = node.field("type")
        && let Some(fn_ty) = ann.dfs().find(|n| n.kind() == "function_type")
        && let Some(ret) = fn_ty.field("return_type")
    {
        let ty = ret
            .text()
            .trim()
            .trim_start_matches("=>")
            .trim_start_matches(':')
            .trim()
            .to_string();
        if !ty.is_empty() {
            return Some((name, ty));
        }
    }
    None
}

fn insert_field(out: &mut BTreeMap<String, String>, raw_name: &str, raw_ty: &str) {
    let n = raw_name.trim();
    let t = raw_ty.trim();
    if !n.is_empty() && !t.is_empty() {
        out.insert(n.to_string(), t.to_string());
    }
}
