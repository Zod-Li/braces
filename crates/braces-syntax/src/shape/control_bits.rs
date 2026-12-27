use std::collections::{BTreeMap, BTreeSet};

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{DiagnosticFinding, Severity};

use crate::BracesLang;
use super::ts_fields::TypeFieldMeta;
use crate::shape::helpers::{
    ShapeRuleMeta, has_partial_default_marker, make_shape_finding,
};

/// Computed discrete control-state entropy $B(T)$ (in bits) for a nominal type.
#[derive(Debug, Clone, PartialEq)]
pub struct TypeStateBits {
    pub type_name: String,
    pub bits: f64,
    pub has_nested_control_state: bool,
}

/// Single-pass collected type records + declaration AST nodes for nested control-state checks.
#[derive(Default)]
pub(super) struct CollectedTypeGraph<'a> {
    pub records: BTreeMap<String, Vec<TypeFieldMeta>>,
    pub decl_nodes: BTreeMap<String, Node<'a, StrDoc<BracesLang>>>,
}

pub(super) fn is_ts_declaration_file(rel_path: &str) -> bool {
    rel_path.ends_with(".d.ts") || rel_path.ends_with(".d.cts") || rel_path.ends_with(".d.mts")
}

/// Computes discrete control-state bits for a product type (`sum_i B(F_i)`).
#[must_use]
pub fn compute_product_bits(field_bits: &[f64]) -> f64 {
    field_bits
        .iter()
        .copied()
        .filter(|b| b.is_finite() && *b > 0.0)
        .sum()
}

/// Computes discrete control-state bits for a sum type (`log2(sum_k 2^B(V_k))`).
#[must_use]
pub fn compute_sum_bits(variant_bits: &[f64]) -> f64 {
    if variant_bits.is_empty() {
        return 0.0;
    }
    let max_b = variant_bits
        .iter()
        .copied()
        .filter(|b| b.is_finite() && *b >= 0.0)
        .fold(0.0_f64, f64::max);
    let sum_exp: f64 = variant_bits
        .iter()
        .copied()
        .filter(|b| b.is_finite() && *b >= 0.0)
        .map(|b| (b - max_b).exp2())
        .sum();
    if sum_exp <= 0.0 {
        0.0
    } else {
        max_b + sum_exp.log2()
    }
}

fn compute_records_state_bits(records: &BTreeMap<String, Vec<TypeFieldMeta>>) -> Vec<TypeStateBits> {
    let mut out = Vec::with_capacity(records.len());
    for name in records.keys() {
        let mut visiting = BTreeSet::new();
        let (bits, has_nested) = eval_type_bits(name, records, &mut visiting);
        out.push(TypeStateBits {
            type_name: name.clone(),
            bits,
            has_nested_control_state: has_nested,
        });
    }
    out
}

pub(super) fn check_nested_control_state_bits(
    graph: &CollectedTypeGraph<'_>,
    ctx: &crate::shape::ShapeCtx<'_>,
    out: &mut Vec<DiagnosticFinding>,
) {
    if graph.records.is_empty() || is_ts_declaration_file(ctx.rel_path) {
        return;
    }
    let max_bools = ctx.policy.max_bool_fields_per_type.max(4);
    let threshold = f64::from(max_bools);
    for entry in compute_records_state_bits(&graph.records) {
        if !entry.has_nested_control_state || entry.bits <= threshold {
            continue;
        }
        let direct_bools = graph
            .records
            .get(&entry.type_name)
            .map_or(0u32, |fields| count_direct_bools(fields));
        if direct_bools > max_bools {
            continue;
        }
        let Some(node) = graph.decl_nodes.get(&entry.type_name) else {
            continue;
        };
        if is_config_manifest_type(&entry.type_name) || has_partial_default_marker(node, ctx.lang) {
            continue;
        }
        let msg = format!(
            "type `{}` has transitive control-state entropy B(T)={:.2} bits (> {threshold:.1}) across nested sub-structs; collapse orthogonal flags into a closed sum type (enum)",
            entry.type_name, entry.bits
        );
        out.push(make_shape_finding(
            ctx.rel_path,
            node,
            &entry.type_name,
            ShapeRuleMeta {
                rule_id: "shape-control-state-bits",
                severity: Severity::Warning,
            },
            msg,
        ));
    }
}

fn is_config_manifest_type(name: &str) -> bool {
    const CONFIG_SUFFIXES: &[&str] = &["Config", "Manifest", "Policy", "Options", "Settings"];
    CONFIG_SUFFIXES.iter().any(|sfx| name.ends_with(sfx))
}

fn count_direct_bools(fields: &[TypeFieldMeta]) -> u32 {
    let count = fields
        .iter()
        .filter(|f| is_bool_type(f.raw_type.trim()))
        .count();
    u32::try_from(count).unwrap_or(u32::MAX)
}

fn eval_type_bits(
    type_name: &str,
    records: &BTreeMap<String, Vec<TypeFieldMeta>>,
    visiting: &mut BTreeSet<String>,
) -> (f64, bool) {
    if !visiting.insert(type_name.to_string()) {
        return (0.0, false);
    }
    let Some(fields) = records.get(type_name) else {
        visiting.remove(type_name);
        return (0.0, false);
    };
    let mut field_bits = Vec::with_capacity(fields.len());
    let mut has_nested = false;
    for f in fields {
        let (b, nested) = eval_field_bits(&f.raw_type, records, visiting);
        field_bits.push(b);
        has_nested |= nested;
    }
    visiting.remove(type_name);
    (compute_product_bits(&field_bits), has_nested)
}

fn eval_field_bits(
    raw_type: &str,
    records: &BTreeMap<String, Vec<TypeFieldMeta>>,
    visiting: &mut BTreeSet<String>,
) -> (f64, bool) {
    let trimmed = raw_type.trim();
    if is_bool_type(trimmed) {
        return (1.0, false);
    }
    if let Some(inner) = braces_ir::unwrap_strict_nullable_type(trimmed, false) {
        let (inner_b, inner_nested) = eval_field_bits(&inner, records, visiting);
        if inner_b > 0.0 {
            return (compute_sum_bits(&[0.0, inner_b]), inner_nested);
        }
        return (0.0, false);
    }
    let leaf = braces_ir::strip_type_wrappers_to_leaf(trimmed);
    if records.contains_key(leaf) {
        let (sub_b, _) = eval_type_bits(leaf, records, visiting);
        return (sub_b, sub_b > 0.0);
    }
    (0.0, false)
}

fn is_bool_type(raw: &str) -> bool {
    matches!(
        braces_ir::strip_type_wrappers_to_leaf(raw),
        "bool" | "boolean" | "Boolean"
    )
}
