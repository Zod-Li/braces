use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{DiagnosticFinding, Severity, unwrap_nullability_preserving_wrapper};

use crate::BracesLang;
use crate::type_infer::ScopedTypeEnv;

use super::ShapeCtx;
use super::extract::TypeFieldMeta;
use super::helpers::{
    ShapeFindingDetails, ShapeRuleMeta, has_partial_default_marker, is_bool_type, is_nullable_type,
    is_public_type_record, make_shape_finding, make_shape_finding_with_metric,
    matches_configured_field,
};
use super::newtype::resolve_field_base_type;

const PAYLOAD_FIELD_NAMES: &[&str] = &[
    "data", "result", "value", "payload", "response", "output", "body", "ok", "reply", "content",
    "item", "artifact", "success",
];
const ERROR_FIELD_NAMES: &[&str] = &[
    "error", "err", "failure", "exception", "fault", "reason", "cause", "reject", "rejection",
    "problem", "violation",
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
    let nullable_count = fields
        .iter()
        .filter(|f| is_resolved_nullable_field(&f.raw_type, ctx.type_env))
        .count();
    let is_pure_binary_nullable = fields.len() == 2 && nullable_count == 2;
    let is_semantic_pair = has_semantic_outcome_error_pair(fields, ctx);
    if is_pure_binary_nullable || is_semantic_pair {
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
    let has_opt_payload = fields.iter().any(|f| {
        let low = f.name.to_ascii_lowercase();
        is_resolved_nullable_field(&f.raw_type, ctx.type_env)
            && PAYLOAD_FIELD_NAMES.contains(&low.as_str())
    });
    let has_opt_err = fields.iter().any(|f| {
        let low = f.name.to_ascii_lowercase();
        is_resolved_nullable_field(&f.raw_type, ctx.type_env)
            && ERROR_FIELD_NAMES.contains(&low.as_str())
    });
    has_opt_payload && has_opt_err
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
