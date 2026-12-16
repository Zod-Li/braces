use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;
use crate::type_infer::ScopedTypeEnv;

use super::extract::{ExtractedRecord, TypeFieldMeta, collect_ts_properties_from_container};
use super::ts_inherit::{collect_ts_type_expr_fields, is_ts_utility_generic};

pub(super) fn extract_rust_enum_variant_records(
    node: &Node<'_, StrDoc<BracesLang>>,
    enum_name: &str,
    is_public: bool,
) -> Vec<ExtractedRecord> {
    let Some(body) = node.field("body") else {
        return Vec::new();
    };
    let mut records = Vec::new();
    for variant in body.children().filter(|c| c.kind() == "enum_variant") {
        let Some(vname) = variant.field("name").map(|n| n.text().trim().to_string()) else {
            continue;
        };
        let Some(vbody) = variant.field("body") else {
            continue;
        };
        let fields = extract_rust_variant_fields(&vbody);
        if !fields.is_empty() {
            records.push(ExtractedRecord {
                name: format!("{enum_name}::{vname}"),
                fields,
                is_public,
            });
        }
    }
    records
}

fn extract_rust_variant_fields(vbody: &Node<'_, StrDoc<BracesLang>>) -> Vec<TypeFieldMeta> {
    let mut fields = Vec::new();
    if vbody.kind() == "field_declaration_list" {
        for child in vbody.children().filter(|c| c.kind() == "field_declaration") {
            if let (Some(n), Some(t)) = (child.field("name"), child.field("type")) {
                fields.push(TypeFieldMeta {
                    name: n.text().trim().to_string(),
                    raw_type: t.text().trim().to_string(),
                });
            }
        }
    } else if vbody.kind() == "ordered_field_declaration_list" {
        for (idx, child) in vbody
            .children()
            .filter(|c| {
                crate::ast_utils::is_non_comment_named(c)
                    && !matches!(c.kind().as_ref(), "visibility_modifier" | "attribute_item")
            })
            .enumerate()
        {
            fields.push(TypeFieldMeta {
                name: format!("_{idx}"),
                raw_type: child.text().trim().to_string(),
            });
        }
    }
    fields
}

pub(super) fn extract_ts_type_alias_records(
    node: &Node<'_, StrDoc<BracesLang>>,
    alias_name: &str,
    is_public: bool,
    type_env: &ScopedTypeEnv,
) -> Vec<ExtractedRecord> {
    let Some(val) = node.field("value") else {
        return Vec::new();
    };
    let unwrapped = unwrap_ts_parens(&val);
    match unwrapped.kind().as_ref() {
        "object_type" => {
            let mut fields = Vec::new();
            collect_ts_properties_from_container(&unwrapped, &mut fields);
            single_record_if_non_empty(alias_name, fields, is_public)
        }
        "intersection_type" => {
            let mut fields = Vec::new();
            collect_ts_type_expr_fields(&unwrapped, type_env, &mut fields);
            single_record_if_non_empty(alias_name, fields, is_public)
        }
        "generic_type" if is_ts_utility_generic(&unwrapped) => {
            let mut fields = Vec::new();
            collect_ts_type_expr_fields(&unwrapped, type_env, &mut fields);
            single_record_if_non_empty(alias_name, fields, is_public)
        }
        "union_type" => {
            let mut branches = Vec::new();
            collect_ts_union_branches(&unwrapped, &mut branches);
            branches
                .into_iter()
                .enumerate()
                .filter_map(|(idx, branch)| {
                    let fields = extract_ts_branch_fields(&branch, type_env);
                    (!fields.is_empty()).then(|| ExtractedRecord {
                        name: format!("{alias_name}::branch_{idx}"),
                        fields,
                        is_public,
                    })
                })
                .collect()
        }
        _ => Vec::new(),
    }
}

fn single_record_if_non_empty(
    name: &str,
    fields: Vec<TypeFieldMeta>,
    is_public: bool,
) -> Vec<ExtractedRecord> {
    if fields.is_empty() {
        Vec::new()
    } else {
        vec![ExtractedRecord {
            name: name.to_string(),
            fields,
            is_public,
        }]
    }
}

fn unwrap_ts_parens<'a>(node: &Node<'a, StrDoc<BracesLang>>) -> Node<'a, StrDoc<BracesLang>> {
    let mut cur = node.clone();
    while cur.kind() == "parenthesized_type" {
        let Some(next) = cur.children().find(is_non_comment_named) else {
            break;
        };
        cur = next;
    }
    cur
}

fn collect_ts_union_branches<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
    out: &mut Vec<Node<'a, StrDoc<BracesLang>>>,
) {
    for child in node.children().filter(is_non_comment_named) {
        let clean = unwrap_ts_parens(&child);
        if clean.kind() == "union_type" {
            collect_ts_union_branches(&clean, out);
        } else {
            out.push(clean);
        }
    }
}

fn extract_ts_branch_fields(
    branch: &Node<'_, StrDoc<BracesLang>>,
    type_env: &ScopedTypeEnv,
) -> Vec<TypeFieldMeta> {
    let mut fields = Vec::new();
    collect_ts_type_expr_fields(branch, type_env, &mut fields);
    fields
}

pub(super) fn append_named_type_fields(
    raw_name: &str,
    type_env: &ScopedTypeEnv,
    out: &mut Vec<TypeFieldMeta>,
) {
    let Some(fields) = type_env.lookup_type_fields_map(raw_name) else {
        return;
    };
    for (name, raw_type) in fields {
        if !out.iter().any(|existing| existing.name == *name) {
            out.push(TypeFieldMeta {
                name: name.clone(),
                raw_type: raw_type.clone(),
            });
        }
    }
}
