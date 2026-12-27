use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{DiagnosticFinding, Severity, unwrap_nullability_preserving_wrapper};

use crate::BracesLang;
use crate::type_infer::ScopedTypeEnv;

use super::ShapeCtx;
use super::ts_fields::TypeFieldMeta;
use super::helpers::{
    ShapeFindingDetails, ShapeRuleMeta, has_partial_default_marker, is_bool_type, is_nullable_type,
    is_public_type_record, make_shape_finding, make_shape_finding_with_metric,
    matches_configured_field, unwrap_nullable_type,
};
use super::newtype::resolve_field_base_type;
use super::visibility::has_rust_derive_default;

const PAYLOAD_FIELD_NAMES: &[&str] = &[
    "data", "result", "value", "val", "payload", "response", "resp", "output", "body", "ok",
    "reply", "content", "item", "artifact", "success", "res", "ret",
];
const ERROR_FIELD_NAMES: &[&str] = &[
    "error", "err", "fail", "failure", "failed", "exception", "exc", "fault", "reason", "cause",
    "reject", "rejection", "problem", "violation", "panic",
];
const LIFECYCLE_TAG_NAMES: &[&str] = &["status", "state", "lifecycle", "outcome", "stage"];

pub(super) fn check_boolean_explosion(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &ShapeCtx<'_>,
    type_name: &str,
    fields: &[TypeFieldMeta],
    out: &mut Vec<DiagnosticFinding>,
) {
    let bool_count = u32::try_from(
        fields
            .iter()
            .filter(|f| is_bool_type(&resolve_field_base_type(&f.raw_type, ctx.type_env)))
            .count(),
    )
    .unwrap_or(u32::MAX);
    if bool_count >= ctx.policy.max_bool_fields_per_type {
        let threshold = ctx.policy.max_bool_fields_per_type;
        let max_allowed = threshold.saturating_sub(1);
        let msg = format!(
            "type `{type_name}` has {bool_count} boolean fields (threshold >= {threshold}, max allowed {max_allowed}); replace boolean state combinations with an explicit sum type / enum"
        );
        out.push(make_shape_finding_with_metric(
            ctx.rel_path,
            node,
            type_name,
            ShapeRuleMeta {
                rule_id: "shape-boolean-state-explosion",
                severity: Severity::Warning,
            },
            ShapeFindingDetails {
                message: msg,
                shape_metric: Some(bool_count),
            },
        ));
    }
}

pub(super) fn check_parallel_option_result(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &ShapeCtx<'_>,
    type_name: &str,
    fields: &[TypeFieldMeta],
    out: &mut Vec<DiagnosticFinding>,
) {
    if has_partial_default_marker(node, ctx.lang) {
        return;
    }
    let is_semantic_pair = has_semantic_outcome_error_pair(fields, ctx);
    let is_disjoint_pair = is_disjoint_binary_nullable_pair(node, ctx, type_name, fields);
    if is_disjoint_pair || is_semantic_pair {
        let msg = format!(
            "type `{type_name}` models mutually-exclusive outcomes with paired nullable fields; replace with `Result<T, E>` or an algebraic sum type / enum so (None, None) and (Some, Some) are unrepresentable"
        );
        out.push(make_shape_finding(
            ctx.rel_path,
            node,
            type_name,
            ShapeRuleMeta {
                rule_id: "shape-parallel-option-result",
                severity: Severity::Error,
            },
            msg,
        ));
    }
}

pub(super) fn check_nullable_product_explosion(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &ShapeCtx<'_>,
    type_name: &str,
    fields: &[TypeFieldMeta],
    out: &mut Vec<DiagnosticFinding>,
) {
    if !is_public_type_record(node, ctx.lang, &ctx.ts_exported)
        || has_partial_default_marker(node, ctx.lang)
    {
        return;
    }
    let nullable_count = fields
        .iter()
        .filter(|f| is_resolved_nullable_field(&f.raw_type, ctx.type_env))
        .count();
    let nullable_u32 = u32::try_from(nullable_count).unwrap_or(u32::MAX);
    if nullable_u32 >= ctx.policy.max_nullable_fields_per_type
        && nullable_count.saturating_mul(2) >= fields.len()
    {
        let threshold = ctx.policy.max_nullable_fields_per_type;
        let max_allowed = threshold.saturating_sub(1);
        let msg = format!(
            "exported type `{type_name}` has {nullable_count}/{} nullable fields (threshold >= {threshold}, max allowed {max_allowed}); sparse Option bags create 2^{nullable_count} combinations — model mutually-exclusive modes as an algebraic enum",
            fields.len(),
        );
        out.push(make_shape_finding_with_metric(
            ctx.rel_path,
            node,
            type_name,
            ShapeRuleMeta {
                rule_id: "shape-nullable-product-explosion",
                severity: Severity::Warning,
            },
            ShapeFindingDetails {
                message: msg,
                shape_metric: Some(nullable_u32),
            },
        ));
    }
}

pub(super) fn check_sparse_tag_payload(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &ShapeCtx<'_>,
    type_name: &str,
    fields: &[TypeFieldMeta],
    out: &mut Vec<DiagnosticFinding>,
) {
    let nullable_count = fields
        .iter()
        .filter(|f| is_resolved_nullable_field(&f.raw_type, ctx.type_env))
        .count();
    if nullable_count < 2 {
        return;
    }
    let tag_field = fields.iter().find(|f| {
        let low = f.name.to_ascii_lowercase();
        LIFECYCLE_TAG_NAMES.contains(&low.as_str())
            || (ctx.in_seam && matches_configured_field(&low, &ctx.policy.discriminant_fields))
    });
    if let Some(tag) = tag_field {
        let msg = format!(
            "type `{type_name}` pairs discriminant `{}` with {nullable_count} nullable fields; replace sparse tag+Option product with an algebraic enum / tagged union carrying variant payloads",
            tag.name
        );
        out.push(make_shape_finding_with_metric(
            ctx.rel_path,
            node,
            type_name,
            ShapeRuleMeta {
                rule_id: "shape-sparse-tag-payload",
                severity: Severity::Warning,
            },
            ShapeFindingDetails {
                message: msg,
                shape_metric: Some(u32::try_from(nullable_count).unwrap_or(u32::MAX)),
            },
        ));
    }
}

fn has_semantic_outcome_error_pair(fields: &[TypeFieldMeta], ctx: &ShapeCtx<'_>) -> bool {
    let mut payload_idx = None;
    let mut error_idx = None;
    for (idx, field) in fields.iter().enumerate() {
        if !is_resolved_nullable_field(&field.raw_type, ctx.type_env) {
            continue;
        }
        if field_has_token(&field.name, ERROR_FIELD_NAMES)
            || is_error_like_nullable_type(&field.raw_type, ctx.type_env)
        {
            error_idx = Some(idx);
        } else if field_has_token(&field.name, PAYLOAD_FIELD_NAMES) {
            payload_idx = Some(idx);
        }
    }
    matches!((payload_idx, error_idx), (Some(p), Some(e)) if p != e)
}

fn is_disjoint_binary_nullable_pair(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &ShapeCtx<'_>,
    type_name: &str,
    fields: &[TypeFieldMeta],
) -> bool {
    if fields.len() != 2 || has_rust_derive_default(node, ctx.lang) {
        return false;
    }
    if !fields
        .iter()
        .all(|f| is_resolved_nullable_field(&f.raw_type, ctx.type_env))
    {
        return false;
    }
    if fields.iter().any(|f| {
        field_has_token(&f.name, ERROR_FIELD_NAMES)
            || is_error_like_nullable_type(&f.raw_type, ctx.type_env)
    }) {
        return true;
    }
    if is_non_recursive_either_pair(&fields[0], &fields[1], type_name) {
        return true;
    }
    has_outcome_type_name(type_name)
}

fn is_non_recursive_either_pair(a: &TypeFieldMeta, b: &TypeFieldMeta, type_name: &str) -> bool {
    let n0 = a.name.to_ascii_lowercase();
    let n1 = b.name.to_ascii_lowercase();
    let is_lr = matches!(
        (n0.as_str(), n1.as_str()),
        ("left", "right") | ("right", "left") | ("lhs", "rhs") | ("rhs", "lhs")
    );
    if !is_lr {
        return false;
    }
    let self_ref = !type_name.is_empty()
        && (a.raw_type.contains(type_name) || b.raw_type.contains(type_name));
    !self_ref
}

fn has_outcome_type_name(type_name: &str) -> bool {
    split_ident_tokens(type_name)
        .iter()
        .any(|tok| matches!(tok.as_str(), "result" | "outcome" | "either"))
}

fn is_error_like_nullable_type(raw_type: &str, type_env: &ScopedTypeEnv) -> bool {
    let inner = unwrap_nullable_type(&resolve_field_base_type(raw_type, type_env));
    let leaf = braces_ir::strip_type_wrappers_to_leaf(&inner);
    leaf == "error"
        || leaf.ends_with("Error")
        || leaf.ends_with("Err")
        || leaf.ends_with("Exception")
        || leaf.ends_with("Fault")
        || leaf.ends_with("Failure")
}

fn field_has_token(name: &str, dict: &[&str]) -> bool {
    split_ident_tokens(name)
        .iter()
        .any(|tok| dict.contains(&tok.as_str()))
}

fn split_ident_tokens(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for ch in raw.chars() {
        if !ch.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
            continue;
        }
        if ch.is_ascii_uppercase() && prev_lower && !cur.is_empty() {
            tokens.push(std::mem::take(&mut cur));
        }
        prev_lower = ch.is_ascii_lowercase();
        cur.push(ch.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn is_resolved_nullable_field(raw_type: &str, type_env: &ScopedTypeEnv) -> bool {
    let mut cur = raw_type.trim().to_string();
    for _ in 0..6 {
        if is_nullable_type(&cur) {
            return true;
        }
        let unwrapped = unwrap_nullability_preserving_wrapper(&cur)
            .map_or_else(|| cur.clone(), ToString::to_string);
        let next = type_env.resolve_type_alias_chain(&unwrapped);
        if next == cur {
            break;
        }
        cur = next;
    }
    is_nullable_type(&cur)
}
