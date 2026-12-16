use std::collections::{BTreeMap, BTreeSet};

use ast_grep_core::{AstGrep, Node};
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{NewtypeFacts, NewtypeKind};

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;
use crate::jvm_modifiers::{clean_jvm_type_text, has_jvm_annotation_any, has_jvm_modifier_any};
use crate::kotlin_ast::{KotlinBindingKind, inspect_kotlin_member, is_kotlin_stored_property};

use super::sig_ctors::annotate_unvalidated_constructors;
use super::sig_newtypes_ext::{
    collect_java_newtype_ext, collect_python_newtype_ext, collect_ts_newtype_ext,
    kotlin_value_class_facts,
};

/// Single-source polyglot extractor returning `(newtypes, transparent_type_aliases)` for one AST.
#[must_use]
pub fn extract_file_newtypes_and_aliases(
    lang: BracesLang,
    root: &AstGrep<StrDoc<BracesLang>>,
) -> (BTreeMap<String, NewtypeFacts>, BTreeMap<String, String>) {
    let mut newtypes = BTreeMap::new();
    let mut aliases = BTreeMap::new();
    let root_node = root.root();
    for node in root_node.dfs() {
        collect_newtype_facts(&node, lang, &mut newtypes, &mut aliases);
    }
    annotate_unvalidated_constructors(&root_node, lang, &mut newtypes);
    (newtypes, aliases)
}

pub(crate) fn collect_declared_type(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    out: &mut BTreeSet<String>,
) {
    if is_declared_type_kind(node.kind().as_ref(), lang)
        && let Some(name) = extract_type_decl_name(node)
    {
        out.insert(name);
    }
}

pub(crate) fn collect_newtype_facts(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    newtypes: &mut BTreeMap<String, NewtypeFacts>,
    aliases: &mut BTreeMap<String, String>,
) {
    match lang {
        BracesLang::Rust => collect_rust_newtype(node, newtypes, aliases),
        BracesLang::Go => collect_go_newtype(node, newtypes, aliases),
        BracesLang::Kotlin => collect_kotlin_newtype(node, newtypes, aliases),
        BracesLang::TypeScript | BracesLang::Tsx => collect_ts_newtype_ext(node, newtypes, aliases),
        BracesLang::Java => collect_java_newtype_ext(node, newtypes),
        BracesLang::Python => collect_python_newtype_ext(node, newtypes, aliases),
        _ => {}
    }
}

fn alias_facts(inner_type: String) -> NewtypeFacts {
    NewtypeFacts {
        inner_type,
        kind: NewtypeKind::Alias,
        has_pub_field: false,
        has_unvalidated_deserialize: false,
        has_unvalidated_constructor: false,
    }
}

fn defined_facts(
    inner_type: String,
    has_pub_field: bool,
    has_unvalidated_deserialize: bool,
) -> NewtypeFacts {
    NewtypeFacts {
        inner_type,
        kind: NewtypeKind::Wrapper,
        has_pub_field,
        has_unvalidated_deserialize,
        has_unvalidated_constructor: false,
    }
}

fn is_declared_type_kind(kind: &str, lang: BracesLang) -> bool {
    match lang {
        BracesLang::Rust => matches!(
            kind,
            "struct_item" | "enum_item" | "trait_item" | "type_item" | "union_item"
        ),
        BracesLang::Java => matches!(
            kind,
            "class_declaration"
                | "enum_declaration"
                | "record_declaration"
                | "interface_declaration"
                | "annotation_type_declaration"
        ),
        BracesLang::Kotlin => matches!(kind, "class_declaration" | "object_declaration" | "type_alias"),
        BracesLang::Python => kind == "class_definition",
        BracesLang::Go => matches!(kind, "type_spec" | "type_alias"),
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => matches!(
            kind,
            "class_declaration"
                | "abstract_class_declaration"
                | "interface_declaration"
                | "type_alias_declaration"
                | "enum_declaration"
        ),
        _ => false,
    }
}

pub(crate) fn extract_type_decl_name(node: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    node.field("name")
        .or_else(|| {
            node.children()
                .find(|c| matches!(c.kind().as_ref(), "type_identifier" | "simple_identifier"))
        })
        .map(|n| n.text().trim().to_string())
        .filter(|s| !s.is_empty())
}

pub(super) fn extract_decl_type_params_with_defaults(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Vec<(String, Option<String>)> {
    let Some(params_node) = node
        .field("type_parameters")
        .or_else(|| node.children().find(|c| c.kind() == "type_parameters"))
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for child in params_node.children().filter(is_non_comment_named) {
        collect_type_param_entries(&child, lang, &mut out);
    }
    out
}

fn collect_type_param_entries(
    child: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    out: &mut Vec<(String, Option<String>)>,
) {
    let kind = child.kind();
    if kind == "lifetime_parameter" || kind == "const_parameter" {
        return;
    }
    if lang == BracesLang::Go && kind == "type_parameter_declaration" {
        for id in child.children().filter(|c| c.kind() == "identifier") {
            let name = id.text().trim().to_string();
            if !name.is_empty() {
                out.push((name, None));
            }
        }
        return;
    }
    if let Some(name) = extract_single_type_param_name(child) {
        let default_ty = extract_type_param_default(child);
        out.push((name, default_ty));
    }
}

fn extract_single_type_param_name(child: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    let kind = child.kind();
    if matches!(kind.as_ref(), "type_identifier" | "simple_identifier") {
        return Some(child.text().trim().to_string()).filter(|s| !s.is_empty());
    }
    child
        .field("name")
        .or_else(|| {
            child
                .children()
                .find(|c| matches!(c.kind().as_ref(), "type_identifier" | "simple_identifier"))
        })
        .map(|n| n.text().trim().to_string())
        .filter(|s| !s.is_empty())
}

fn extract_type_param_default(child: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    child
        .field("value")
        .or_else(|| child.field("default_type"))
        .or_else(|| child.children().find(|c| c.kind() == "default_type"))
        .map(|d| d.text().trim().trim_start_matches('=').trim().to_string())
        .filter(|s| !s.is_empty())
}

fn collect_rust_newtype(
    node: &Node<'_, StrDoc<BracesLang>>,
    newtypes: &mut BTreeMap<String, NewtypeFacts>,
    aliases: &mut BTreeMap<String, String>,
) {
    match node.kind().as_ref() {
        "type_item" => {
            if let (Some(n), Some(t)) = (node.field("name"), node.field("type")) {
                let name = n.text().trim().to_string();
                let params = extract_decl_type_params_with_defaults(node, BracesLang::Rust);
                let inner = braces_ir::templatize_type_params_with_defaults(t.text().trim(), &params);
                if !name.is_empty() && !inner.is_empty() {
                    aliases.insert(name.clone(), inner.clone());
                    newtypes.insert(name, alias_facts(inner));
                }
            }
        }
        "struct_item" => {
            if let Some((name, facts)) = parse_rust_struct_newtype(node) {
                newtypes.insert(name, facts);
            }
        }
        _ => {}
    }
}

fn parse_rust_struct_newtype(node: &Node<'_, StrDoc<BracesLang>>) -> Option<(String, NewtypeFacts)> {
    let name = node.field("name")?.text().trim().to_string();
    let body = node.field("body")?;
    let (raw_inner, has_pub, field_validated) = match body.kind().as_ref() {
        "ordered_field_declaration_list" => parse_rust_tuple_body(&body)?,
        "field_declaration_list" => parse_rust_named_single_body(&body)?,
        _ => return None,
    };
    let params = extract_decl_type_params_with_defaults(node, BracesLang::Rust);
    let inner = braces_ir::templatize_type_params_with_defaults(&raw_inner, &params);
    let unval = has_rust_unvalidated_deserialize(node, field_validated);
    Some((name, defined_facts(inner, has_pub, unval)))
}

fn parse_rust_tuple_body(body: &Node<'_, StrDoc<BracesLang>>) -> Option<(String, bool, bool)> {
    let mut pending_pub = false;
    let mut pending_validated = false;
    let mut real_fields: Vec<(String, bool, bool)> = Vec::new();
    for child in body.children() {
        let kind = child.kind();
        if kind == "visibility_modifier" {
            pending_pub |= child.text().trim() == "pub";
        } else if kind == "attribute_item" {
            pending_validated |= attr_has_serde_validation(&child.text());
        } else if is_non_comment_named(&child) {
            let ty = child.text().trim().to_string();
            if !is_rust_phantom_data_type(&ty) {
                real_fields.push((ty, pending_pub, pending_validated));
            }
            pending_pub = false;
            pending_validated = false;
        }
    }
    (real_fields.len() == 1 && !real_fields[0].0.is_empty()).then(|| real_fields.remove(0))
}

fn parse_rust_named_single_body(body: &Node<'_, StrDoc<BracesLang>>) -> Option<(String, bool, bool)> {
    let fields: Vec<_> = body
        .children()
        .filter(|c| c.kind() == "field_declaration")
        .filter(|c| {
            c.field("type")
                .is_none_or(|t| !is_rust_phantom_data_type(t.text().trim()))
        })
        .collect();
    if fields.len() != 1 {
        return None;
    }
    let field = &fields[0];
    let inner = field.field("type")?.text().trim().to_string();
    if inner.is_empty() {
        return None;
    }
    let has_pub = field
        .children()
        .any(|c| c.kind() == "visibility_modifier" && c.text().trim() == "pub");
    let (_, validated) = scan_preceding_attrs(field);
    Some((inner, has_pub, validated))
}

pub(crate) fn is_rust_phantom_data_type(raw_ty: &str) -> bool {
    let base = raw_ty.split('<').next().unwrap_or(raw_ty).trim();
    base.rsplit("::").next().unwrap_or(base).trim() == "PhantomData"
}

fn has_rust_unvalidated_deserialize(
    struct_node: &Node<'_, StrDoc<BracesLang>>,
    field_serde_validated: bool,
) -> bool {
    let (derives_de, struct_validated) = scan_preceding_attrs(struct_node);
    derives_de && !(field_serde_validated || struct_validated)
}

fn scan_preceding_attrs(node: &Node<'_, StrDoc<BracesLang>>) -> (bool, bool) {
    let mut derives_de = false;
    let mut validated = false;
    let mut prev = node.prev();
    while let Some(sib) = prev {
        if sib.kind() == "attribute_item" {
            let txt = sib.text();
            derives_de |= attr_derives_deserialize(&txt);
            validated |= attr_has_serde_validation(&txt);
        } else if !sib.kind().contains("comment") {
            break;
        }
        prev = sib.prev();
    }
    (derives_de, validated)
}

fn attr_derives_deserialize(raw: &str) -> bool {
    raw.contains("derive")
        && raw
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|tok| tok == "Deserialize")
}

fn attr_has_serde_validation(raw: &str) -> bool {
    raw.contains("serde(") && (raw.contains("try_from") || raw.contains("deserialize_with"))
}

fn collect_go_newtype(
    node: &Node<'_, StrDoc<BracesLang>>,
    newtypes: &mut BTreeMap<String, NewtypeFacts>,
    aliases: &mut BTreeMap<String, String>,
) {
    let kind = node.kind();
    if !matches!(kind.as_ref(), "type_alias" | "type_spec") {
        return;
    }
    let (Some(n), Some(t)) = (node.field("name"), node.field("type")) else {
        return;
    };
    let name = n.text().trim().to_string();
    let params = extract_decl_type_params_with_defaults(node, BracesLang::Go);
    let inner = braces_ir::templatize_type_params_with_defaults(t.text().trim(), &params);
    if name.is_empty() || inner.is_empty() {
        return;
    }
    if kind == "type_alias" || node.children().any(|c| c.text().trim() == "=") {
        aliases.insert(name.clone(), inner.clone());
        newtypes.insert(name, alias_facts(inner));
    } else if t.kind() == "struct_type" {
        if let Some((single_ty, is_pub)) = parse_go_single_struct_field(&t) {
            let templ = braces_ir::templatize_type_params_with_defaults(&single_ty, &params);
            newtypes.insert(name, defined_facts(templ, is_pub, false));
        }
    } else if t.kind() != "interface_type" {
        newtypes.insert(
            name,
            NewtypeFacts {
                inner_type: inner,
                kind: NewtypeKind::Wrapper,
                has_pub_field: false,
                has_unvalidated_deserialize: false,
                has_unvalidated_constructor: true,
            },
        );
    }
}

fn parse_go_single_struct_field(struct_ty: &Node<'_, StrDoc<BracesLang>>) -> Option<(String, bool)> {
    let list = struct_ty.children().find(|c| c.kind() == "field_declaration_list")?;
    let decls: Vec<_> = list.children().filter(|c| c.kind() == "field_declaration").collect();
    if decls.len() != 1 {
        return None;
    }
    let ft = decls[0].field("type")?.text().trim().to_string();
    let names: Vec<_> = decls[0]
        .children()
        .filter(|c| c.kind() == "field_identifier")
        .map(|c| c.text().trim().to_string())
        .collect();
    (names.len() == 1 && !ft.is_empty())
        .then(|| (ft, names[0].chars().next().is_some_and(char::is_uppercase)))
}

fn collect_kotlin_newtype(
    node: &Node<'_, StrDoc<BracesLang>>,
    newtypes: &mut BTreeMap<String, NewtypeFacts>,
    aliases: &mut BTreeMap<String, String>,
) {
    match node.kind().as_ref() {
        "type_alias" => {
            let name = extract_type_decl_name(node);
            let params = extract_decl_type_params_with_defaults(node, BracesLang::Kotlin);
            let ty = node
                .children()
                .filter(|c| {
                    matches!(
                        c.kind().as_ref(),
                        "user_type" | "nullable_type" | "parenthesized_type"
                    )
                })
                .last()
                .map(|c| braces_ir::templatize_type_params_with_defaults(c.text().trim(), &params));
            if let (Some(n), Some(inner)) = (name, ty)
                && !inner.is_empty()
            {
                aliases.insert(n.clone(), inner.clone());
                newtypes.insert(n, alias_facts(inner));
            }
        }
        "class_declaration" => collect_kotlin_class_newtype(node, newtypes),
        _ => {}
    }
}

fn collect_kotlin_class_newtype(
    node: &Node<'_, StrDoc<BracesLang>>,
    newtypes: &mut BTreeMap<String, NewtypeFacts>,
) {
    if is_kotlin_non_newtype_class(node) {
        return;
    }
    let Some(name) = extract_type_decl_name(node) else {
        return;
    };
    let Some(ctor) = node.children().find(|c| c.kind() == "primary_constructor") else {
        collect_kotlin_body_single_prop_newtype(node, name, newtypes);
        return;
    };
    let is_value_cls = has_jvm_modifier_any(node, &["value", "inline"])
        || has_jvm_annotation_any(node, &["JvmInline"]);
    let has_extra_props = !is_value_cls
        && node
            .children()
            .find(|c| c.kind() == "class_body")
            .is_some_and(|b| b.children().any(|c| is_kotlin_stored_property(&c)));
    if has_extra_props {
        return;
    }
    let params: Vec<String> = ctor
        .children()
        .filter(|c| c.kind() == "class_parameter")
        .filter_map(|p| {
            p.children()
                .find(|c| matches!(c.kind().as_ref(), "user_type" | "nullable_type"))
                .map(|t| clean_jvm_type_text(&t))
        })
        .collect();
    if params.len() == 1 && !params[0].is_empty() {
        let tparams = extract_decl_type_params_with_defaults(node, BracesLang::Kotlin);
        let templ = braces_ir::templatize_type_params_with_defaults(&params[0], &tparams);
        newtypes.insert(name, kotlin_value_class_facts(node, Some(&ctor), templ));
    }
}

fn collect_kotlin_body_single_prop_newtype(
    node: &Node<'_, StrDoc<BracesLang>>,
    name: String,
    newtypes: &mut BTreeMap<String, NewtypeFacts>,
) {
    let Some(body) = node.children().find(|c| c.kind() == "class_body") else {
        return;
    };
    let stored: Vec<_> = body
        .children()
        .filter(|c| is_kotlin_stored_property(c) && !has_jvm_modifier_any(c, &["const"]))
        .collect();
    if stored.len() != 1 {
        return;
    }
    let Some(decl) = inspect_kotlin_member(&stored[0]) else {
        return;
    };
    let Some(ty_node) = decl.type_node else {
        return;
    };
    let raw_inner = clean_jvm_type_text(&ty_node);
    if raw_inner.is_empty() {
        return;
    }
    let tparams = extract_decl_type_params_with_defaults(node, BracesLang::Kotlin);
    let inner = braces_ir::templatize_type_params_with_defaults(&raw_inner, &tparams);
    let has_pub_var = decl.binding == KotlinBindingKind::Var
        && !has_jvm_modifier_any(&stored[0], &["private", "internal", "protected"]);
    let mut facts = kotlin_value_class_facts(node, None, inner);
    facts.has_pub_field = has_pub_var;
    newtypes.insert(name, facts);
}

fn is_kotlin_non_newtype_class(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    has_jvm_modifier_any(node, &["interface", "enum", "abstract", "sealed", "annotation"])
        || has_jvm_annotation_any(
            node,
            &["Service", "Component", "Controller", "RestController", "Repository", "Configuration"],
        )
}
