use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;
use crate::expr_infer::extract_kotlin_property_rhs;
use crate::jvm_modifiers::clean_jvm_type_text;
use crate::kotlin_ast::kotlin_effective_param_type;
use crate::type_infer::ScopedTypeEnv;

use super::bindings::{BindingEntry, infer_rhs_first, resolve_rhs_candidates};
use super::destruct::{
    PatBindCtx, collect_ts_destructure_bindings, collect_ts_type_pattern_bindings,
};
use super::generics::unwrap_container_elem_ext;
use super::span::ActiveSpan;

pub(crate) fn collect_ts_binding(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    out: &mut Vec<BindingEntry>,
) {
    if node.kind() == "for_in_statement" {
        collect_ts_for_of_binding(env, node, lang, out);
        return;
    }
    if !matches!(
        node.kind().as_ref(),
        "required_parameter" | "optional_parameter" | "variable_declarator"
    ) {
        return;
    }
    let Some(name_node) = node.field("pattern").or_else(|| node.field("name")) else {
        return;
    };
    let span = ActiveSpan::from(node.range().end);
    let ctx = PatBindCtx { env, span };
    if let Some(ty) = node.field("type") {
        let clean_ty = ty.text().trim().trim_start_matches(':').trim().to_string();
        if !collect_ts_type_pattern_bindings(ctx, &name_node, &clean_ty, out) {
            out.push(BindingEntry::new(peel_ts_rest_name(&name_node), clean_ty, span));
        }
        return;
    }
    collect_ts_untyped_binding(ctx, node, &name_node, lang, out);
}

fn collect_ts_untyped_binding(
    ctx: PatBindCtx<'_>,
    node: &Node<'_, StrDoc<BracesLang>>,
    name_node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    out: &mut Vec<BindingEntry>,
) {
    if let Some(val) = node.field("value") {
        if collect_ts_destructure_bindings(ctx, name_node, &val, lang, out) {
            return;
        }
        if let Some(first) = infer_rhs_first(ctx.env, &val, lang) {
            out.push(BindingEntry::new(peel_ts_rest_name(name_node), first, ctx.span));
            return;
        }
    }
    if name_node.kind() == "identifier" {
        let unk_span = if node.kind() == "variable_declarator" {
            ctx.span
        } else {
            ActiveSpan::WHOLE_SCOPE
        };
        out.push(BindingEntry::unknown(peel_ts_rest_name(name_node), unk_span));
    }
}

fn peel_ts_rest_name(node: &Node<'_, StrDoc<BracesLang>>) -> String {
    if node.kind() == "rest_pattern"
        && let Some(id) = node.children().find(|c| c.kind() == "identifier")
    {
        return id.text().trim().to_string();
    }
    node.text().trim().to_string()
}

fn collect_ts_for_of_binding(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    out: &mut Vec<BindingEntry>,
) {
    let (Some(left), Some(right)) = (node.field("left"), node.field("right")) else {
        return;
    };
    let span = ActiveSpan::from(right.range().end);
    if !is_ts_for_of_operator(node, &left, &right) {
        if let Some(name) = extract_ts_for_lhs_ident(&left) {
            out.push(BindingEntry::new(name, "string", span));
        }
        return;
    }
    let cands = resolve_rhs_candidates(env, &right, lang);
    let Some(elem_ty) = cands.iter().find_map(|c| unwrap_container_elem_ext(c)) else {
        return;
    };
    let ctx = PatBindCtx { env, span };
    if collect_ts_type_pattern_bindings(ctx, &left, &elem_ty, out) {
        return;
    }
    if let Some(name) = extract_ts_for_lhs_ident(&left) {
        out.push(BindingEntry::new(name, elem_ty, span));
    }
}

fn is_ts_for_of_operator(
    node: &Node<'_, StrDoc<BracesLang>>,
    left: &Node<'_, StrDoc<BracesLang>>,
    right: &Node<'_, StrDoc<BracesLang>>,
) -> bool {
    if let Some(op) = node.field("operator") {
        return op.text().trim() == "of";
    }
    let l_end = left.range().end;
    let r_start = right.range().start;
    node.children().any(|c| {
        !c.is_named()
            && c.range().start >= l_end
            && c.range().end <= r_start
            && c.text().trim() == "of"
    })
}

fn extract_ts_for_lhs_ident(left: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    let raw = left.text();
    let stripped = raw
        .trim()
        .trim_start_matches("const ")
        .trim_start_matches("let ")
        .trim_start_matches("var ")
        .trim();
    let ident = stripped.split(':').next().unwrap_or(stripped).trim();
    (!ident.is_empty()
        && ident
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$')))
    .then(|| ident.to_string())
}

pub(crate) fn collect_kotlin_binding(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<BindingEntry>,
) {
    let end_span = ActiveSpan::from(node.range().end);
    match node.kind().as_ref() {
        "parameter" | "class_parameter" => collect_kotlin_param_binding(node, end_span, out),
        "property_declaration" => collect_kotlin_property_binding(env, node, end_span, out),
        "destructuring_declaration" => collect_kotlin_destructure_binding(env, node, end_span, out),
        "for_statement" => collect_kotlin_for_binding(env, node, out),
        "when_subject" => collect_kotlin_when_subject(env, node, end_span, out),
        "catch_block" => collect_kotlin_catch_binding(node, out),
        "lambda_parameters" => collect_kotlin_lambda_params(node, end_span, out),
        _ => {}
    }
}

fn find_kt_type_node<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
) -> Option<Node<'a, StrDoc<BracesLang>>> {
    node.children().find(|c| {
        matches!(
            c.kind().as_ref(),
            "user_type" | "nullable_type" | "parenthesized_type" | "not_nullable_type"
        )
    })
}

fn collect_kotlin_param_binding(
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<BindingEntry>,
) {
    let name = node.children().find(|c| c.kind() == "simple_identifier");
    let ty = find_kt_type_node(node);
    if let (Some(n), Some(t)) = (name, ty) {
        let raw_ty = clean_jvm_type_text(&t);
        let eff_ty = kotlin_effective_param_type(node, &raw_ty);
        out.push(BindingEntry::new(n.text(), eff_ty, span));
    }
}

fn collect_kotlin_property_binding(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<BindingEntry>,
) {
    let var_decl = node.children().find(|c| c.kind() == "variable_declaration");
    let holder = var_decl.as_ref().unwrap_or(node);
    let Some(name) = holder.children().find(|c| c.kind() == "simple_identifier") else {
        return;
    };
    if let Some(ty) = find_kt_type_node(holder) {
        out.push(BindingEntry::new(name.text(), clean_jvm_type_text(&ty), span));
    } else if let Some(rhs) = extract_kotlin_property_rhs(node)
        && let Some(first) = infer_rhs_first(env, &rhs, BracesLang::Kotlin)
    {
        out.push(BindingEntry::new(name.text(), first, span));
    } else {
        out.push(BindingEntry::unknown(name.text(), span));
    }
}

fn collect_kotlin_destructure_binding(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<BindingEntry>,
) {
    let vars: Vec<_> = node
        .children()
        .filter(|c| c.kind() == "variable_declaration")
        .collect();
    let rhs_parts: Vec<String> = extract_kotlin_property_rhs(node)
        .map(|rhs| {
            resolve_rhs_candidates(env, &rhs, BracesLang::Kotlin)
                .into_iter()
                .find_map(|c| extract_kotlin_pair_or_triple_args(&c))
                .unwrap_or_default()
        })
        .unwrap_or_default();
    for (idx, vd) in vars.iter().enumerate() {
        let Some(name) = vd.children().find(|c| c.kind() == "simple_identifier") else {
            continue;
        };
        let explicit = find_kt_type_node(vd).map(|t| clean_jvm_type_text(&t));
        if let Some(ty) = explicit.or_else(|| rhs_parts.get(idx).cloned()) {
            out.push(BindingEntry::new(name.text(), ty, span));
        }
    }
}

fn extract_kotlin_pair_or_triple_args(raw: &str) -> Option<Vec<String>> {
    let clean = braces_ir::peel_transparent_type(raw);
    let (head, args) = braces_ir::split_outer_generic(clean)?;
    let leaf = braces_ir::strip_type_wrappers_to_leaf(head);
    if matches!(leaf, "Pair" | "Triple") {
        return braces_ir::extract_tuple_element_types(&format!("({args})"));
    }
    None
}

fn collect_kotlin_for_binding(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<BindingEntry>,
) {
    let body_start = node
        .children()
        .find(|c| c.kind() == "control_structure_body")
        .map_or(node.range().end, |b| b.range().start);
    let span = ActiveSpan::from(body_start);
    let iter_node = node
        .children()
        .filter(|c| {
            is_non_comment_named(c)
                && c.range().end <= body_start
                && !matches!(
                    c.kind().as_ref(),
                    "variable_declaration" | "multi_variable_declaration" | "annotation"
                )
        })
        .last();
    let Some(iter_expr) = iter_node else {
        return;
    };
    let elem_ty = resolve_rhs_candidates(env, &iter_expr, BracesLang::Kotlin)
        .into_iter()
        .find_map(|c| unwrap_container_elem_ext(&c));
    if let Some(vd) = node.children().find(|c| c.kind() == "variable_declaration")
        && let Some(name) = vd.children().find(|c| c.kind() == "simple_identifier")
        && let Some(ty) = find_kt_type_node(&vd)
            .map(|t| clean_jvm_type_text(&t))
            .or(elem_ty)
    {
        out.push(BindingEntry::new(name.text(), ty, span));
    }
}

fn collect_kotlin_when_subject(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<BindingEntry>,
) {
    let Some(vd) = node.children().find(|c| c.kind() == "variable_declaration") else {
        return;
    };
    let Some(name) = vd.children().find(|c| c.kind() == "simple_identifier") else {
        return;
    };
    if let Some(ty) = find_kt_type_node(&vd) {
        out.push(BindingEntry::new(name.text(), clean_jvm_type_text(&ty), span));
    } else if let Some(rhs) = extract_kotlin_property_rhs(node)
        && let Some(first) = infer_rhs_first(env, &rhs, BracesLang::Kotlin)
    {
        out.push(BindingEntry::new(name.text(), first, span));
    }
}

fn collect_kotlin_catch_binding(
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<BindingEntry>,
) {
    let name = node.children().find(|c| c.kind() == "simple_identifier");
    let ty = find_kt_type_node(node);
    if let (Some(n), Some(t)) = (name, ty) {
        out.push(BindingEntry::new(
            n.text(),
            clean_jvm_type_text(&t),
            ActiveSpan::WHOLE_SCOPE,
        ));
    }
}

fn collect_kotlin_lambda_params(
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<BindingEntry>,
) {
    for vd in node.children().filter(|c| c.kind() == "variable_declaration") {
        let name = vd.children().find(|c| c.kind() == "simple_identifier");
        let ty = find_kt_type_node(&vd);
        if let (Some(n), Some(t)) = (name, ty) {
            out.push(BindingEntry::new(n.text(), clean_jvm_type_text(&t), span));
        }
    }
}
