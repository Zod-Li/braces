use std::collections::BTreeMap;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::NewtypeFacts;
use braces_syntax::{BracesLang, is_non_comment_named};

use crate::decl_extract::node_line;
use crate::ts_decl::{RawTsRecord, TsFieldAcc, unwrap_ts_parens};
use crate::ts_decl_inherit::{TsBaseSpec, parse_ts_base_spec};

/// Extracts a TypeScript `class_declaration` or `abstract_class_declaration` as a contract Record,
/// including public instance fields, public constructor parameter properties, and `extends` bases.
pub(crate) fn parse_ts_class_record(
    node: &Node<'_, StrDoc<BracesLang>>,
    ts_newtypes: &BTreeMap<String, NewtypeFacts>,
) -> Option<RawTsRecord> {
    let (name_node, body) = (node.field("name")?, node.field("body")?);
    let name = name_node.text().trim().to_string();
    if name.is_empty() {
        return None;
    }
    let mut acc = TsFieldAcc::default();
    collect_ts_class_fields(&body, ts_newtypes, &mut acc);
    collect_ts_ctor_fields(&body, ts_newtypes, &mut acc);
    let bases = collect_ts_class_extends(node, ts_newtypes);
    Some(RawTsRecord {
        name,
        line: node_line(node),
        own_fields: acc.fields,
        own_null_fields: acc.null_fields,
        bases,
    })
}

/// Extracts string wire value from `enum_assignment` when assigned a string literal, else member name.
pub(crate) fn extract_ts_enum_variant_wire_name(
    member: &Node<'_, StrDoc<BracesLang>>,
) -> Option<String> {
    if member.kind() == "enum_assignment"
        && let Some(val) = member.field("value")
    {
        let unwrapped = unwrap_ts_parens(&val);
        if unwrapped.is_named() && unwrapped.kind() == "string" {
            let lit = unwrapped
                .text()
                .trim()
                .trim_matches(['"', '\'', '`'])
                .trim()
                .to_string();
            if !lit.is_empty() {
                return Some(lit);
            }
        }
    }
    let fallback = member
        .field("name")
        .map_or_else(|| member.text().trim().to_string(), |n| n.text().trim().to_string());
    (!fallback.is_empty()).then_some(fallback)
}

/// Extracts variants ONLY from pure string-literal unions (rejecting discriminated object unions & `string`).
pub(crate) fn extract_ts_string_union(union_node: &Node<'_, StrDoc<BracesLang>>) -> Vec<String> {
    let mut arms = Vec::new();
    if collect_pure_ts_string_union_arms(union_node, &mut arms) {
        arms
    } else {
        Vec::new()
    }
}

fn collect_pure_ts_string_union_arms(
    node: &Node<'_, StrDoc<BracesLang>>,
    arms: &mut Vec<String>,
) -> bool {
    let clean = unwrap_ts_parens(node);
    match clean.kind().as_ref() {
        "union_type" => {
            let mut saw_child = false;
            for child in clean.children().filter(is_non_comment_named) {
                saw_child = true;
                if !collect_pure_ts_string_union_arms(&child, arms) {
                    return false;
                }
            }
            saw_child
        }
        "literal_type" => {
            let Some(lit) = clean.children().find(|c| c.is_named() && c.kind() == "string") else {
                return false;
            };
            let val = lit.text().trim().trim_matches(['"', '\'', '`']).trim().to_string();
            if val.is_empty() {
                return false;
            }
            arms.push(val);
            true
        }
        _ => false,
    }
}

fn collect_ts_class_fields(
    body: &Node<'_, StrDoc<BracesLang>>,
    ts_newtypes: &BTreeMap<String, NewtypeFacts>,
    acc: &mut TsFieldAcc,
) {
    for prop in body.children() {
        if !matches!(prop.kind().as_ref(), "public_field_definition" | "property_signature")
            || is_static_or_restricted_member(&prop)
        {
            continue;
        }
        let (Some(n), Some(ty)) = (prop.field("name"), prop.field("type")) else {
            continue;
        };
        let orig = n.text().trim().to_string();
        if orig.is_empty() || orig.starts_with('#') {
            continue;
        }
        let optional_q = prop.children().any(|c| c.text() == "?");
        acc.push_field(&orig, &ty.text(), optional_q, ts_newtypes);
    }
}

fn collect_ts_ctor_fields(
    body: &Node<'_, StrDoc<BracesLang>>,
    ts_newtypes: &BTreeMap<String, NewtypeFacts>,
    acc: &mut TsFieldAcc,
) {
    for ctor in body.children().filter(|c| {
        c.kind() == "method_definition"
            && c.field("name").is_some_and(|n| n.text().trim() == "constructor")
    }) {
        let Some(params) = ctor.field("parameters") else {
            continue;
        };
        for param in params
            .children()
            .filter(|c| matches!(c.kind().as_ref(), "required_parameter" | "optional_parameter"))
        {
            if !is_public_ctor_param_prop(&param) {
                continue;
            }
            let (Some(pat), Some(ty)) = (param.field("pattern"), param.field("type")) else {
                continue;
            };
            let orig = pat.text().trim().to_string();
            if orig.is_empty() || orig.starts_with('#') {
                continue;
            }
            let optional_q = param.kind() == "optional_parameter"
                || param.children().any(|c| c.text() == "?");
            acc.push_field(&orig, &ty.text(), optional_q, ts_newtypes);
        }
    }
}

fn is_static_or_restricted_member(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    node.children().any(|c| {
        (!c.is_named() && c.text().trim() == "static")
            || (c.kind() == "accessibility_modifier"
                && matches!(c.text().trim(), "private" | "protected"))
    })
}

fn is_public_ctor_param_prop(param: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let has_public = param
        .children()
        .any(|c| c.kind() == "accessibility_modifier" && c.text().trim() == "public");
    let has_restricted = param.children().any(|c| {
        c.kind() == "accessibility_modifier" && matches!(c.text().trim(), "private" | "protected")
    });
    let has_readonly = param.children().any(|c| c.text().trim() == "readonly");
    has_public || (has_readonly && !has_restricted)
}

fn collect_ts_class_extends(
    node: &Node<'_, StrDoc<BracesLang>>,
    ts_newtypes: &BTreeMap<String, NewtypeFacts>,
) -> Vec<TsBaseSpec> {
    let mut bases = Vec::new();
    for heritage in node.children().filter(|c| c.kind() == "class_heritage") {
        for clause in heritage.children().filter(|c| c.kind() == "extends_clause") {
            let target = clause
                .field("value")
                .or_else(|| clause.children().find(is_non_comment_named));
            if let Some(t) = target
                && let Some(spec) = parse_ts_base_spec(&t, ts_newtypes)
                && !bases.contains(&spec)
            {
                bases.push(spec);
            }
        }
    }
    bases
}
