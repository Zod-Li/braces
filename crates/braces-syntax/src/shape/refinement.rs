use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{DiagnosticFinding, RefinementDomainKind, Severity, to_canonical_snake_case};

use crate::BracesLang;

use super::ShapeCtx;
use super::extract::TypeFieldMeta;
use super::helpers::{
    ShapeRuleMeta, is_raw_string_type, make_shape_finding, matches_configured_field,
};
use super::newtype::{NewtypeDiagnostic, diagnose_refined_field_type, resolve_field_base_type};

const NON_NEGATIVE_MONETARY_STEMS: &[&str] =
    &["price", "fee", "cost", "loan_principal", "debt_principal", "notional"];
const SIGNED_MONETARY_STEMS: &[&str] = &["amount", "balance", "pnl"];
const MONETARY_VALUE_TAILS: &[&str] = &[
    "cents", "micros", "millis", "nanos", "bps", "ticks", "pips", "sats", "wei", "gwei",
    "lamports", "usd", "eur", "gbp", "jpy", "cny", "cad", "aud", "chf", "hkd", "sgd",
    "btc", "eth", "usdt", "usdc", "min", "max", "cap", "floor", "ceiling", "limit",
    "delta", "diff", "total", "sum", "net", "gross", "val", "value", "in_cents", "in_usd",
    "per_unit", "per_share",
];

pub(super) fn check_stringly_typed_discriminants(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &ShapeCtx<'_>,
    type_name: &str,
    fields: &[TypeFieldMeta],
    out: &mut Vec<DiagnosticFinding>,
) {
    for f in fields {
        let low = to_canonical_snake_case(&f.name);
        let resolved = resolve_field_base_type(&f.raw_type, ctx.type_env);
        if matches_configured_field(&low, &ctx.policy.discriminant_fields)
            && is_raw_string_type(&resolved)
        {
            let msg = format!(
                "public seam type `{type_name}` discriminant field `{}` uses unconstrained string `{}`; replace with a finite enum / literal union",
                f.name, f.raw_type
            );
            out.push(make_shape_finding(
                ctx.rel_path,
                node,
                &format!("{type_name}.{}", f.name),
                ShapeRuleMeta {
                    rule_id: "shape-stringly-typed-discriminant",
                    severity: Severity::Warning,
                },
                msg,
            ));
        }
    }
}

pub(super) fn check_unrefined_seam_primitives(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &ShapeCtx<'_>,
    type_name: &str,
    fields: &[TypeFieldMeta],
    out: &mut Vec<DiagnosticFinding>,
) {
    for f in fields {
        for diag in diagnose_field_refinement(f, ctx, !ctx.in_seam) {
            let scope_label = if ctx.in_seam {
                "public seam type"
            } else {
                "public type"
            };
            let msg = format!(
                "{scope_label} `{type_name}` field `{}` uses unrefined type `{}`: {}",
                f.name, f.raw_type, diag.reason
            );
            out.push(make_shape_finding(
                ctx.rel_path,
                node,
                &format!("{type_name}.{}", f.name),
                ShapeRuleMeta {
                    rule_id: diag.rule_id,
                    severity: diag.severity,
                },
                msg,
            ));
        }
    }
}

fn diagnose_field_refinement(
    f: &TypeFieldMeta,
    ctx: &ShapeCtx<'_>,
    explicit_rules_only: bool,
) -> Vec<NewtypeDiagnostic> {
    let low_name = to_canonical_snake_case(&f.name);
    if let Some(rule) = ctx
        .policy
        .refinement_rules
        .iter()
        .find(|r| to_canonical_snake_case(r.field.trim()) == low_name)
    {
        return diagnose_refined_field_type(&f.raw_type, rule.domain, ctx.type_env);
    }
    if explicit_rules_only {
        return Vec::new();
    }
    if matches_configured_field(&low_name, &ctx.policy.refined_seam_fields) {
        return diagnose_refined_field_type(
            &f.raw_type,
            RefinementDomainKind::DomainNewtype,
            ctx.type_env,
        );
    }
    if !ctx.policy.seam_guards.enforce_monetary_seam_refinement {
        return Vec::new();
    }
    if matches_stem_list(&low_name, NON_NEGATIVE_MONETARY_STEMS) {
        return diagnose_refined_field_type(
            &f.raw_type,
            RefinementDomainKind::NonNegativeMonetary,
            ctx.type_env,
        );
    }
    if matches_stem_list(&low_name, SIGNED_MONETARY_STEMS) {
        return diagnose_refined_field_type(
            &f.raw_type,
            RefinementDomainKind::SignedMonetary,
            ctx.type_env,
        );
    }
    Vec::new()
}

fn matches_stem_list(low_name: &str, stems: &[&str]) -> bool {
    stems.iter().any(|stem| {
        low_name == *stem
            || low_name.ends_with(&format!("_{stem}"))
            || low_name
                .strip_prefix(&format!("{stem}_"))
                .is_some_and(|tail| MONETARY_VALUE_TAILS.contains(&tail))
    })
}
