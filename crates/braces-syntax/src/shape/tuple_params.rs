use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{DiagnosticFinding, Severity};

use crate::BracesLang;
use crate::normalize::enclosing_symbol_qualname;

use super::ShapeCtx;
use super::helpers::{
    RAW_PRIMITIVE_TYPES, ShapeRuleMeta, is_bool_type, make_shape_finding, normalize_primitive_type,
};

/// Extracts top-level element types when `raw_ty` is an anonymous tuple parameter (`(A, B)`, `[A, B]`, `tuple[A, B]`).
#[must_use]
pub(crate) fn extract_tuple_type_elements(raw_ty: &str) -> Option<Vec<String>> {
    braces_ir::extract_tuple_element_types(raw_ty)
}

/// Checks production callables for anonymous tuple parameters used to evade parameter limits or boolean traps.
pub(super) fn check_anonymous_tuple_params(
    fn_node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &ShapeCtx<'_>,
    out: &mut Vec<DiagnosticFinding>,
) {
    let Some(container) = fn_node
        .field("parameters")
        .or_else(|| fn_node.children().find(|c| c.kind().contains("parameter")))
    else {
        return;
    };
    for child in container.children() {
        if !crate::ast_utils::is_non_comment_named(&child) || child.kind() == "self_parameter" {
            continue;
        }
        let Some(raw_ty) = child
            .field("type")
            .map(|t| t.text().trim().trim_start_matches(':').trim().to_string())
        else {
            continue;
        };
        let expanded_raw = ctx.type_env.resolve_type_alias_chain(&raw_ty);
        let elems_opt = extract_tuple_type_elements(&expanded_raw)
            .or_else(|| extract_tuple_type_elements(&raw_ty));
        if let Some(elems) = elems_opt {
            let resolved_elems: Vec<String> = elems
                .iter()
                .map(|e| ctx.type_env.resolve_type_alias_chain(e))
                .collect();
            if is_disallowed_anonymous_tuple(&resolved_elems) {
                emit_tuple_param_finding(fn_node, &raw_ty, resolved_elems.len(), ctx, out);
            }
        }
    }
}

fn is_disallowed_anonymous_tuple(elems: &[String]) -> bool {
    if elems.len() >= 3 {
        return true;
    }
    if elems.len() == 2 {
        if elems.iter().all(|e| is_bool_type(e)) {
            return true;
        }
        let norm_a = normalize_primitive_type(&elems[0]);
        let norm_b = normalize_primitive_type(&elems[1]);
        if norm_a == norm_b && (RAW_PRIMITIVE_TYPES.contains(&norm_a.as_str()) || is_slice_ty(&norm_a))
        {
            return true;
        }
    }
    false
}

fn is_slice_ty(ty: &str) -> bool {
    let clean = braces_ir::peel_type_modifiers(ty);
    clean.starts_with('[') && clean.ends_with(']')
}

fn emit_tuple_param_finding(
    fn_node: &Node<'_, StrDoc<BracesLang>>,
    raw_ty: &str,
    arity: usize,
    ctx: &ShapeCtx<'_>,
    out: &mut Vec<DiagnosticFinding>,
) {
    let qual = enclosing_symbol_qualname(fn_node, ctx.lang);
    let msg = format!(
        "callable `{qual}` takes anonymous {arity}-tuple parameter `{raw_ty}`; replace tuple-packed arguments with a named domain struct or explicit typed parameters"
    );
    out.push(make_shape_finding(
        ctx.rel_path,
        fn_node,
        &qual,
        ShapeRuleMeta {
            rule_id: "shape-anonymous-tuple-parameter",
            severity: Severity::Warning,
        },
        msg,
    ));
}
