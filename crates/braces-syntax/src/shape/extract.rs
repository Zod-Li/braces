use std::collections::BTreeSet;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;
use crate::normalize::enclosing_symbol_qualname;
use crate::type_infer::{ScopedTypeEnv, is_rust_phantom_data_type};

use super::helpers::is_public_type_record;
use super::sum_types::{
    extract_rust_enum_variant_records, extract_ts_type_alias_records,
};
use super::ts_inherit::collect_ts_extends_clause_fields;
use super::tuple_params::extract_tuple_type_elements;

pub(crate) struct TypeFieldMeta {
    pub name: String,
    pub raw_type: String,
}

pub(crate) struct ExtractedRecord {
    pub name: String,
    pub fields: Vec<TypeFieldMeta>,
    pub is_public: bool,
}

pub(crate) fn is_type_record_node(kind: &str, lang: BracesLang) -> bool {
    match lang {
        BracesLang::Rust => matches!(kind, "struct_item" | "enum_item"),
        BracesLang::Java => matches!(kind, "class_declaration" | "record_declaration"),
        BracesLang::Kotlin => kind == "class_declaration",
        BracesLang::Python => kind == "class_definition",
        BracesLang::Go => kind == "type_spec",
        BracesLang::TypeScript | BracesLang::Tsx => matches!(
            kind,
            "interface_declaration"
                | "class_declaration"
                | "abstract_class_declaration"
                | "type_alias_declaration"
        ),
        _ => false,
    }
}

/// Extracts one or more independent field records for a type declaration (per-variant for sum types).
pub(crate) fn extract_type_records(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    type_env: &ScopedTypeEnv,
    ts_exported: &BTreeSet<String>,
) -> Vec<ExtractedRecord> {
    let is_public = is_public_type_record(node, lang, ts_exported);
    let base_name = node
        .field("name")
        .or_else(|| {
            node.children()
                .find(|c| matches!(c.kind().as_ref(), "type_identifier" | "simple_identifier"))
        })
        .map_or_else(
            || enclosing_symbol_qualname(node, lang),
            |n| n.text().trim().to_string(),
        );
    match lang {
        BracesLang::Rust if node.kind() == "enum_item" => {
            extract_rust_enum_variant_records(node, &base_name, is_public)
        }
        BracesLang::TypeScript | BracesLang::Tsx if node.kind() == "type_alias_declaration" => {
            extract_ts_type_alias_records(node, &base_name, is_public, type_env)
        }
        _ => {
            let fields = extract_record_fields(node, lang, type_env);
            if fields.is_empty() {
                Vec::new()
            } else {
                vec![ExtractedRecord {
                    name: base_name,
                    fields,
                    is_public,
                }]
            }
        }
    }
}

pub(crate) fn extract_record_fields(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    type_env: &ScopedTypeEnv,
) -> Vec<TypeFieldMeta> {
    let mut fields = Vec::new();
    match lang {
        BracesLang::Rust => collect_rust_fields(node, &mut fields),
        BracesLang::Java => collect_java_fields(node, &mut fields),
        BracesLang::Python => collect_python_fields(node, &mut fields),
        BracesLang::Go => collect_go_fields(node, &mut fields),
        BracesLang::TypeScript | BracesLang::Tsx => {
            collect_ts_body_fields(node, type_env, &mut fields);
        }
        BracesLang::Kotlin => collect_kotlin_direct_fields(node, &mut fields),
        _ => {}
    }
    fields
}

pub(crate) fn extract_callable_param_types(
    fn_node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Vec<String> {
    let Some(container) = fn_node
        .field("parameters")
        .or_else(|| fn_node.children().find(|c| c.kind().contains("parameter")))
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for child in container.children() {
        if !crate::ast_utils::is_non_comment_named(&child) || child.kind() == "self_parameter" {
            continue;
        }
        push_callable_param_type(&child, lang, &mut out);
    }
    out
}

fn push_callable_param_type(
    child: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    out: &mut Vec<String>,
) {
    if lang == BracesLang::Go && child.kind() == "parameter_declaration" {
        if let Some(ty) = child.field("type") {
            let count = child
                .children()
                .filter(|c| c.kind() == "identifier")
                .count()
                .max(1);
            let clean = ty.text().trim().to_string();
            for _ in 0..count {
                out.push(clean.clone());
            }
        }
        return;
    }
    if let Some(ty) = extract_single_param_type(child) {
        if let Some(tuple_elems) = extract_tuple_type_elements(&ty) {
            out.extend(tuple_elems);
        } else {
            out.push(ty);
        }
    }
}

fn extract_single_param_type(param: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    if let Some(ty) = param.field("type") {
        let clean = ty.text().trim().trim_start_matches(':').trim().to_string();
        return (!clean.is_empty()).then_some(clean);
    }
    param
        .children()
        .find(|c| matches!(c.kind().as_ref(), "user_type" | "nullable_type"))
        .map(|kt| kt.text().trim().to_string())
        .filter(|s| !s.is_empty())
}

fn collect_rust_fields(node: &Node<'_, StrDoc<BracesLang>>, out: &mut Vec<TypeFieldMeta>) {
    let Some(body) = node.field("body") else {
        return;
    };
    if body.kind() == "ordered_field_declaration_list" {
        collect_rust_tuple_fields(&body, out);
        return;
    }
    for child in body.children().filter(|c| c.kind() == "field_declaration") {
        if let (Some(n), Some(t)) = (child.field("name"), child.field("type")) {
            let raw_type = t.text().trim().to_string();
            if !is_rust_phantom_data_type(&raw_type) {
                out.push(TypeFieldMeta {
                    name: n.text().trim().to_string(),
                    raw_type,
                });
            }
        }
    }
}

fn collect_rust_tuple_fields(body: &Node<'_, StrDoc<BracesLang>>, out: &mut Vec<TypeFieldMeta>) {
    let mut idx = 0usize;
    for child in body.children() {
        let kind = child.kind();
        if !crate::ast_utils::is_non_comment_named(&child)
            || matches!(kind.as_ref(), "visibility_modifier" | "attribute_item")
        {
            continue;
        }
        let raw_type = child.text().trim().to_string();
        if !raw_type.is_empty() && !is_rust_phantom_data_type(&raw_type) {
            out.push(TypeFieldMeta {
                name: format!("_{idx}"),
                raw_type,
            });
            idx += 1;
        }
    }
}

fn collect_java_fields(node: &Node<'_, StrDoc<BracesLang>>, out: &mut Vec<TypeFieldMeta>) {
    if let Some(params) = node.field("parameters") {
        collect_java_record_params(&params, out);
    }
    if let Some(body) = node.field("body") {
        collect_java_body_fields(&body, out);
    }
}

fn collect_java_record_params(
    params: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<TypeFieldMeta>,
) {
    for p in params.children().filter(|c| c.kind() == "formal_parameter") {
        if let (Some(n), Some(t)) = (p.field("name"), p.field("type")) {
            out.push(TypeFieldMeta {
                name: n.text().trim().to_string(),
                raw_type: format_java_nullable(&p, &t),
            });
        }
    }
}

fn collect_java_body_fields(body: &Node<'_, StrDoc<BracesLang>>, out: &mut Vec<TypeFieldMeta>) {
    for child in body.children().filter(|c| c.kind() == "field_declaration") {
        let Some(t) = child.field("type") else {
            continue;
        };
        let raw_type = format_java_nullable(&child, &t);
        for decl in child.children().filter(|c| c.kind() == "variable_declarator") {
            if let Some(n) = decl.field("name") {
                out.push(TypeFieldMeta {
                    name: n.text().trim().to_string(),
                    raw_type: raw_type.clone(),
                });
            }
        }
    }
}

fn format_java_nullable(
    field: &Node<'_, StrDoc<BracesLang>>,
    ty_node: &Node<'_, StrDoc<BracesLang>>,
) -> String {
    let clean = crate::jvm_modifiers::clean_jvm_type_text(ty_node);
    let anns = crate::jvm_modifiers::extract_jvm_field_annotations(field, Some(ty_node));
    if !clean.ends_with('?') && anns.iter().any(|a| a.short_name == "Nullable") {
        format!("{clean}?")
    } else {
        clean
    }
}

fn collect_python_fields(node: &Node<'_, StrDoc<BracesLang>>, out: &mut Vec<TypeFieldMeta>) {
    let Some(body) = node.field("body") else {
        return;
    };
    for stmt in body.children().filter(|c| c.kind() == "expression_statement") {
        if let Some(assign) = stmt.children().find(|c| c.kind() == "assignment")
            && let (Some(left), Some(ty)) = (assign.field("left"), assign.field("type"))
        {
            out.push(TypeFieldMeta {
                name: left.text().trim().to_string(),
                raw_type: ty.text().trim().to_string(),
            });
        }
    }
}

fn collect_go_fields(node: &Node<'_, StrDoc<BracesLang>>, out: &mut Vec<TypeFieldMeta>) {
    let Some(ty) = node.field("type").filter(|t| t.kind() == "struct_type") else {
        return;
    };
    let Some(list) = ty.children().find(|c| c.kind() == "field_declaration_list") else {
        return;
    };
    for decl in list.children().filter(|c| c.kind() == "field_declaration") {
        if let Some(ft) = decl.field("type") {
            for child in decl.children().filter(|c| c.kind() == "field_identifier") {
                out.push(TypeFieldMeta {
                    name: child.text().trim().to_string(),
                    raw_type: ft.text().trim().to_string(),
                });
            }
        }
    }
}

fn collect_ts_body_fields(
    node: &Node<'_, StrDoc<BracesLang>>,
    type_env: &ScopedTypeEnv,
    out: &mut Vec<TypeFieldMeta>,
) {
    if let Some(body) = node.field("body") {
        collect_ts_properties_from_container(&body, out);
    }
    if node.kind() == "interface_declaration" {
        for clause in node.children().filter(|c| c.kind() == "extends_type_clause") {
            collect_ts_extends_clause_fields(&clause, type_env, out);
        }
    }
}

pub(super) fn collect_ts_properties_from_container(
    container: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<TypeFieldMeta>,
) {
    for prop in container.children() {
        if !matches!(
            prop.kind().as_ref(),
            "property_signature" | "public_field_definition"
        ) {
            continue;
        }
        let (Some(n), Some(t)) = (prop.field("name"), prop.field("type")) else {
            continue;
        };
        let optional = prop.children().any(|c| c.text() == "?");
        let raw = t.text().trim().trim_start_matches(':').trim().to_string();
        let eff = if optional && !raw.ends_with('?') {
            format!("{raw}?")
        } else {
            raw
        };
        out.push(TypeFieldMeta {
            name: n.text().trim().to_string(),
            raw_type: eff,
        });
    }
    collect_ts_ctor_param_properties(container, out);
}

fn collect_ts_ctor_param_properties(
    container: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<TypeFieldMeta>,
) {
    for ctor in container.children().filter(|c| {
        c.kind() == "method_definition"
            && c.field("name")
                .is_some_and(|n| n.text().trim() == "constructor")
    }) {
        let Some(params) = ctor.field("parameters") else {
            continue;
        };
        for param in params
            .children()
            .filter(|c| matches!(c.kind().as_ref(), "required_parameter" | "optional_parameter"))
        {
            push_ts_ctor_param_prop(&param, out);
        }
    }
}

fn push_ts_ctor_param_prop(param: &Node<'_, StrDoc<BracesLang>>, out: &mut Vec<TypeFieldMeta>) {
    let is_param_prop = param.children().any(|c| {
        matches!(c.kind().as_ref(), "accessibility_modifier" | "override_modifier")
            || c.text().trim() == "readonly"
    });
    if !is_param_prop {
        return;
    }
    let (Some(pat), Some(t)) = (param.field("pattern"), param.field("type")) else {
        return;
    };
    let name = pat.text().trim().to_string();
    if name.is_empty() {
        return;
    }
    let optional = param.kind() == "optional_parameter"
        || param.children().any(|c| c.text() == "?");
    let raw = t.text().trim().trim_start_matches(':').trim().to_string();
    let eff = if optional && !raw.ends_with('?') {
        format!("{raw}?")
    } else {
        raw
    };
    out.push(TypeFieldMeta { name, raw_type: eff });
}

fn collect_kotlin_direct_fields(node: &Node<'_, StrDoc<BracesLang>>, out: &mut Vec<TypeFieldMeta>) {
    if let Some(ctor) = node.children().find(|c| c.kind() == "primary_constructor") {
        for param in ctor.children().filter(|c| c.kind() == "class_parameter") {
            push_kotlin_member(&param, out);
        }
    }
    if let Some(body) = node.children().find(|c| c.kind() == "class_body") {
        for prop in body.children().filter(|c| c.kind() == "property_declaration") {
            push_kotlin_member(&prop, out);
        }
    }
}

fn push_kotlin_member(member: &Node<'_, StrDoc<BracesLang>>, out: &mut Vec<TypeFieldMeta>) {
    let holder = member
        .children()
        .find(|c| c.kind() == "variable_declaration")
        .unwrap_or_else(|| member.clone());
    let name = holder.children().find(|c| c.kind() == "simple_identifier");
    let ty = holder.children().find(|c| {
        matches!(
            c.kind().as_ref(),
            "user_type" | "nullable_type" | "parenthesized_type" | "not_nullable_type"
        )
    });
    if let (Some(n), Some(t)) = (name, ty) {
        let clean = crate::jvm_modifiers::clean_jvm_type_text(&t);
        let raw_type = if member.kind() == "class_parameter" {
            crate::kotlin_ast::kotlin_effective_param_type(member, &clean)
        } else {
            clean
        };
        out.push(TypeFieldMeta {
            name: n.text().trim().to_string(),
            raw_type,
        });
    }
}
