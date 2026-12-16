use std::collections::BTreeSet;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;
use crate::type_infer::ScopedTypeEnv;

use super::extract::{TypeFieldMeta, collect_ts_properties_from_container};
use super::helpers::{is_nullable_type, peel_non_tuple_parens, unwrap_nullable_type};
use super::sum_types::append_named_type_fields;

/// Evaluates a TypeScript `extends_type_clause` using direct supertype children (never `.dfs()`).
pub(super) fn collect_ts_extends_clause_fields(
    clause: &Node<'_, StrDoc<BracesLang>>,
    type_env: &ScopedTypeEnv,
    out: &mut Vec<TypeFieldMeta>,
) {
    for child in clause.children().filter(is_non_comment_named) {
        collect_ts_type_expr_fields(&child, type_env, out);
    }
}

/// Evaluates a TypeScript type expression (`object_type`, `intersection_type`, `generic_type`, or named base).
pub(super) fn collect_ts_type_expr_fields(
    node: &Node<'_, StrDoc<BracesLang>>,
    type_env: &ScopedTypeEnv,
    out: &mut Vec<TypeFieldMeta>,
) {
    let clean = unwrap_parens(node);
    match clean.kind().as_ref() {
        "object_type" => collect_ts_properties_from_container(&clean, out),
        "intersection_type" => {
            for arm in clean.children().filter(is_non_comment_named) {
                collect_ts_type_expr_fields(&arm, type_env, out);
            }
        }
        "type_identifier" | "nested_type_identifier" => {
            append_named_type_fields(&clean.text(), type_env, out);
        }
        "generic_type" => collect_ts_generic_type_fields(&clean, type_env, out),
        _ => {}
    }
}

/// Returns `true` when `node` is a TS utility type (`Omit`, `Pick`, `Partial`, `Required`, `Readonly`).
pub(super) fn is_ts_utility_generic(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    if node.kind() != "generic_type" {
        return false;
    }
    extract_generic_head_name(node).is_some_and(|name| {
        matches!(
            name.as_str(),
            "Omit" | "Pick" | "Partial" | "Required" | "Readonly"
        )
    })
}

fn collect_ts_generic_type_fields(
    node: &Node<'_, StrDoc<BracesLang>>,
    type_env: &ScopedTypeEnv,
    out: &mut Vec<TypeFieldMeta>,
) {
    let Some(head) = extract_generic_head_name(node) else {
        return;
    };
    let args = collect_generic_type_args(node);
    match head.as_str() {
        "Omit" if args.len() >= 2 => apply_omit(&args[0], &args[1], type_env, out),
        "Pick" if args.len() >= 2 => apply_pick(&args[0], &args[1], type_env, out),
        "Partial" if !args.is_empty() => apply_optionality(&args[0], true, type_env, out),
        "Required" if !args.is_empty() => apply_optionality(&args[0], false, type_env, out),
        "Readonly" if !args.is_empty() => collect_ts_type_expr_fields(&args[0], type_env, out),
        _ => append_named_type_fields(&head, type_env, out),
    }
}

fn apply_omit(
    base_node: &Node<'_, StrDoc<BracesLang>>,
    keys_node: &Node<'_, StrDoc<BracesLang>>,
    type_env: &ScopedTypeEnv,
    out: &mut Vec<TypeFieldMeta>,
) {
    let keys = collect_ts_key_set(keys_node, type_env);
    if keys.is_empty() {
        return;
    }
    let mut base_fields = Vec::new();
    collect_ts_type_expr_fields(base_node, type_env, &mut base_fields);
    for field in base_fields {
        if !keys.contains(&field.name) && !out.iter().any(|e| e.name == field.name) {
            out.push(field);
        }
    }
}

fn apply_pick(
    base_node: &Node<'_, StrDoc<BracesLang>>,
    keys_node: &Node<'_, StrDoc<BracesLang>>,
    type_env: &ScopedTypeEnv,
    out: &mut Vec<TypeFieldMeta>,
) {
    let keys = collect_ts_key_set(keys_node, type_env);
    if keys.is_empty() {
        return;
    }
    let mut base_fields = Vec::new();
    collect_ts_type_expr_fields(base_node, type_env, &mut base_fields);
    for field in base_fields {
        if keys.contains(&field.name) && !out.iter().any(|e| e.name == field.name) {
            out.push(field);
        }
    }
}

fn apply_optionality(
    base_node: &Node<'_, StrDoc<BracesLang>>,
    make_optional: bool,
    type_env: &ScopedTypeEnv,
    out: &mut Vec<TypeFieldMeta>,
) {
    let mut base_fields = Vec::new();
    collect_ts_type_expr_fields(base_node, type_env, &mut base_fields);
    for mut field in base_fields {
        if make_optional && !is_nullable_type(&field.raw_type) {
            field.raw_type = format!("{}?", field.raw_type);
        } else if !make_optional {
            let expanded = type_env.resolve_type_alias_chain(&field.raw_type);
            if has_explicit_ts_null_arm(&field.raw_type) || has_explicit_ts_null_arm(&expanded) {
                field.raw_type = field.raw_type.trim().trim_end_matches('?').trim().to_string();
            } else {
                field.raw_type = unwrap_nullable_type(&field.raw_type);
            }
        }
        if !out.iter().any(|e| e.name == field.name) {
            out.push(field);
        }
    }
}

fn has_explicit_ts_null_arm(raw_type: &str) -> bool {
    let base = peel_non_tuple_parens(raw_type.trim().trim_end_matches('?').trim());
    if base.starts_with("Nullable<") {
        return true;
    }
    braces_ir::split_top_level_type_union(base)
        .into_iter()
        .any(|arm| peel_non_tuple_parens(arm) == "null")
}

fn collect_ts_key_set(
    node: &Node<'_, StrDoc<BracesLang>>,
    type_env: &ScopedTypeEnv,
) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    collect_keys_rec(node, type_env, &mut keys);
    keys
}

fn collect_keys_rec(
    node: &Node<'_, StrDoc<BracesLang>>,
    type_env: &ScopedTypeEnv,
    out: &mut BTreeSet<String>,
) {
    let clean = unwrap_parens(node);
    match clean.kind().as_ref() {
        "union_type" => {
            for arm in clean.children().filter(is_non_comment_named) {
                collect_keys_rec(&arm, type_env, out);
            }
        }
        "literal_type" | "string" => {
            let trimmed = clean.text().trim().trim_matches(['"', '\'', '`']).to_string();
            if !trimmed.is_empty() {
                out.insert(trimmed);
            }
        }
        "index_type_query" => {
            if let Some(target) = clean
                .children()
                .find(|c| matches!(c.kind().as_ref(), "type_identifier" | "nested_type_identifier"))
            {
                let raw = target.text();
                if let Some(fields) = type_env.lookup_type_fields_map(raw.trim()) {
                    out.extend(fields.keys().cloned());
                }
            }
        }
        _ => {}
    }
}

fn extract_generic_head_name(node: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    let head = node.field("name").or_else(|| {
        node.children().find(|c| {
            matches!(
                c.kind().as_ref(),
                "type_identifier" | "nested_type_identifier"
            )
        })
    })?;
    let raw = head.text();
    let short = raw.trim().rsplit('.').next().unwrap_or(raw.trim()).trim();
    (!short.is_empty()).then(|| short.to_string())
}

fn collect_generic_type_args<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
) -> Vec<Node<'a, StrDoc<BracesLang>>> {
    let Some(ta) = node
        .field("type_arguments")
        .or_else(|| node.children().find(|c| c.kind() == "type_arguments"))
    else {
        return Vec::new();
    };
    ta.children().filter(is_non_comment_named).collect()
}

fn unwrap_parens<'a>(node: &Node<'a, StrDoc<BracesLang>>) -> Node<'a, StrDoc<BracesLang>> {
    let mut cur = node.clone();
    while cur.kind() == "parenthesized_type" {
        let Some(next) = cur.children().find(is_non_comment_named) else {
            break;
        };
        cur = next;
    }
    cur
}
