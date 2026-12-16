mod cardinality;
mod extract;
pub(crate) mod helpers;
mod mutable;
mod mutable_ext;
mod newtype;
mod refinement;
mod sum_types;
mod ts_inherit;
pub(crate) mod tuple_params;
mod visibility;

use std::collections::{BTreeMap, BTreeSet};

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{DiagnosticFinding, Severity, ShapePolicy};

use crate::BracesLang;
use crate::entropy::is_measured_function_node;
use crate::escape_hatches::{is_rust_cfg_test_item, is_test_path};
use crate::normalize::enclosing_symbol_qualname;
use crate::scanner::ParsedSourceUnit;
use crate::type_infer::ScopedTypeEnv;

use self::cardinality::{
    check_boolean_explosion, check_nullable_product_explosion, check_parallel_option_result,
    check_sparse_tag_payload,
};
use self::extract::{
    ExtractedRecord, extract_callable_param_types, extract_type_records, is_type_record_node,
};
use self::helpers::{
    RAW_PRIMITIVE_TYPES, ShapeRuleMeta, collect_ts_file_exported_names, is_public_callable_node,
    is_seam_path, make_shape_finding, normalize_primitive_type,
};
use self::mutable::{check_leaky_mutable_state, collect_rust_method_counts};
use self::mutable_ext::collect_go_method_counts;
use self::newtype::resolve_field_base_type;
use self::refinement::{check_stringly_typed_discriminants, check_unrefined_seam_primitives};
use self::tuple_params::check_anonymous_tuple_params;

pub(super) struct ShapeCtx<'a> {
    pub rel_path: &'a str,
    pub lang: BracesLang,
    pub policy: &'a ShapePolicy,
    pub in_seam: bool,
    pub type_env: &'a ScopedTypeEnv,
    pub rust_method_counts: BTreeMap<String, usize>,
    pub go_method_counts: BTreeMap<String, usize>,
    pub ts_exported: BTreeSet<String>,
}

/// Scans production type and public-seam callable declarations using a pre-built workspace-aware [`ParsedSourceUnit`].
#[must_use]
pub fn scan_codebase_shape_with_env(
    unit: &ParsedSourceUnit<'_>,
    policy: &ShapePolicy,
    seam_segments: &[String],
) -> Vec<DiagnosticFinding> {
    if !unit.lang.supports_entropy() || is_test_path(unit.rel_path) {
        return Vec::new();
    }
    let root_node = unit.root.root();
    let ctx = ShapeCtx {
        rel_path: unit.rel_path,
        lang: unit.lang,
        policy,
        in_seam: is_seam_path(unit.rel_path, seam_segments),
        type_env: unit.type_env,
        rust_method_counts: collect_rust_method_counts(&root_node, unit.lang),
        go_method_counts: collect_go_method_counts(&root_node, unit.lang),
        ts_exported: collect_ts_file_exported_names(&root_node, unit.lang),
    };
    let mut findings = Vec::new();
    walk_shape_nodes(&root_node, &ctx, &mut findings);
    findings
}

fn walk_shape_nodes(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &ShapeCtx<'_>,
    out: &mut Vec<DiagnosticFinding>,
) {
    if ctx.lang == BracesLang::Rust && is_rust_cfg_test_item(node) {
        return;
    }
    if is_type_record_node(node.kind().as_ref(), ctx.lang) {
        inspect_type_node(node, ctx, out);
    }
    if ctx.in_seam && is_public_callable_node(node, ctx.lang, &ctx.ts_exported) {
        check_positional_primitive_clump(node, ctx, out);
    }
    if ctx.policy.callable_guards.enforce_anonymous_tuple_params
        && is_measured_function_node(node, ctx.lang)
    {
        check_anonymous_tuple_params(node, ctx, out);
    }
    for child in node.children() {
        walk_shape_nodes(&child, ctx, out);
    }
}

fn inspect_type_node(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &ShapeCtx<'_>,
    out: &mut Vec<DiagnosticFinding>,
) {
    let records = extract_type_records(node, ctx.lang, ctx.type_env, &ctx.ts_exported);
    for rec in &records {
        inspect_single_record(node, ctx, rec, out);
    }
    if let Some(first) = records.first() {
        check_leaky_mutable_state(node, ctx, &first.name, out);
    } else if !ctx.in_seam {
        let name = node
            .field("name")
            .map_or_else(|| enclosing_symbol_qualname(node, ctx.lang), |n| n.text().trim().to_string());
        check_leaky_mutable_state(node, ctx, &name, out);
    }
}

fn inspect_single_record(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &ShapeCtx<'_>,
    rec: &ExtractedRecord,
    out: &mut Vec<DiagnosticFinding>,
) {
    run_cardinality_checks(node, ctx, &rec.name, &rec.fields, out);
    run_seam_and_refinement_checks(node, ctx, rec, out);
}

fn run_cardinality_checks(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &ShapeCtx<'_>,
    type_name: &str,
    fields: &[self::extract::TypeFieldMeta],
    out: &mut Vec<DiagnosticFinding>,
) {
    if ctx.policy.enforce_boolean_state_explosion {
        check_boolean_explosion(node, ctx, type_name, fields, out);
    }
    if ctx.policy.enforce_parallel_option_result {
        check_parallel_option_result(node, ctx, type_name, fields, out);
    }
    if ctx.policy.enforce_nullable_product_explosion {
        check_nullable_product_explosion(node, ctx, type_name, fields, out);
    }
    if ctx.policy.seam_guards.enforce_sparse_tag_payload {
        check_sparse_tag_payload(node, ctx, type_name, fields, out);
    }
}

fn run_seam_and_refinement_checks(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &ShapeCtx<'_>,
    rec: &ExtractedRecord,
    out: &mut Vec<DiagnosticFinding>,
) {
    if ctx.in_seam && ctx.policy.seam_guards.enforce_stringly_typed_discriminants {
        check_stringly_typed_discriminants(node, ctx, &rec.name, &rec.fields, out);
    }
    let check_refinements = (ctx.in_seam && should_check_seam_refinements(ctx))
        || (rec.is_public && !ctx.policy.refinement_rules.is_empty());
    if check_refinements {
        check_unrefined_seam_primitives(node, ctx, &rec.name, &rec.fields, out);
    }
}

fn should_check_seam_refinements(ctx: &ShapeCtx<'_>) -> bool {
    !ctx.policy.refined_seam_fields.is_empty()
        || !ctx.policy.refinement_rules.is_empty()
        || ctx.policy.seam_guards.enforce_monetary_seam_refinement
}

fn check_positional_primitive_clump(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &ShapeCtx<'_>,
    out: &mut Vec<DiagnosticFinding>,
) {
    let param_types = extract_callable_param_types(node, ctx.lang);
    let max_run = ctx.policy.max_positional_primitive_run;
    let mut cur_ty: Option<&str> = None;
    let mut run = 0u32;
    let mut worst_ty = "";
    let mut worst_run = 0u32;

    let normalized: Vec<String> = param_types
        .iter()
        .map(|raw_ty| normalize_primitive_type(&resolve_field_base_type(raw_ty, ctx.type_env)))
        .collect();
    for clean in &normalized {
        let clean = clean.as_str();
        if RAW_PRIMITIVE_TYPES.contains(&clean) {
            if cur_ty == Some(clean) {
                run = run.saturating_add(1);
            } else {
                cur_ty = Some(clean);
                run = 1;
            }
            if run > worst_run {
                worst_run = run;
                worst_ty = clean;
            }
        } else {
            cur_ty = None;
            run = 0;
        }
    }
    if worst_run >= max_run {
        let qual = enclosing_symbol_qualname(node, ctx.lang);
        let max_allowed = max_run.saturating_sub(1);
        let msg = format!(
            "public seam callable `{qual}` has {worst_run} consecutive `{worst_ty}` primitive parameters (threshold >= {max_run}, max allowed {max_allowed}); introduce domain newtypes or a named request struct"
        );
        out.push(make_shape_finding(
            ctx.rel_path,
            node,
            &qual,
            ShapeRuleMeta {
                rule_id: "shape-positional-primitive-clump",
                severity: Severity::Warning,
            },
            msg,
        ));
    }
}
