use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;

use super::ScopedTypeEnv;
use super::bindings::{BindingEntry, infer_rhs_first, resolve_rhs_candidates};
use super::generics::{
    split_tuple_type_parts, unwrap_container_elem_ext, unwrap_option_or_result_ok_ext,
};
use super::span::ActiveSpan;

#[derive(Clone, Copy)]
pub(crate) struct PatBindCtx<'a> {
    pub env: &'a ScopedTypeEnv,
    pub span: ActiveSpan,
}

/// Destructures Rust patterns (`let (a, b) = ...`, `if let (Some(a), Some(b)) = ...`,
/// `let S { x, y } = ...`, `[a, b]`, `x @ pat`, `A(x) | B(x)`).
pub(crate) fn collect_rust_pattern_bindings(
    ctx: PatBindCtx<'_>,
    pat: &Node<'_, StrDoc<BracesLang>>,
    rhs_expr: Option<&Node<'_, StrDoc<BracesLang>>>,
    rhs_ty: Option<&str>,
    out: &mut Vec<BindingEntry>,
) {
    match pat.kind().as_ref() {
        "identifier" | "mut_pattern" => bind_rust_ident(ctx, pat, rhs_expr, rhs_ty, out),
        "tuple_pattern" => bind_rust_tuple(ctx, pat, rhs_expr, rhs_ty, out),
        "tuple_struct_pattern" => bind_rust_tuple_struct(ctx, pat, rhs_expr, rhs_ty, out),
        "struct_pattern" => bind_rust_struct(ctx, pat, rhs_expr, rhs_ty, out),
        _ => collect_rust_compound_pattern(ctx, pat, rhs_expr, rhs_ty, out),
    }
}

fn collect_rust_compound_pattern(
    ctx: PatBindCtx<'_>,
    pat: &Node<'_, StrDoc<BracesLang>>,
    rhs_expr: Option<&Node<'_, StrDoc<BracesLang>>>,
    rhs_ty: Option<&str>,
    out: &mut Vec<BindingEntry>,
) {
    match pat.kind().as_ref() {
        "slice_pattern" => bind_rust_slice(ctx, pat, rhs_expr, rhs_ty, out),
        "captured_pattern" => bind_rust_captured(ctx, pat, rhs_expr, rhs_ty, out),
        "or_pattern" => {
            for child in named_children(pat) {
                collect_rust_pattern_bindings(ctx, &child, rhs_expr, rhs_ty, out);
            }
        }
        "ref_pattern" | "reference_pattern" => {
            if let Some(inner) = pat.children().find(is_non_comment_named) {
                collect_rust_pattern_bindings(ctx, &inner, rhs_expr, rhs_ty, out);
            }
        }
        _ => {}
    }
}

fn bind_rust_ident(
    ctx: PatBindCtx<'_>,
    pat: &Node<'_, StrDoc<BracesLang>>,
    rhs_expr: Option<&Node<'_, StrDoc<BracesLang>>>,
    rhs_ty: Option<&str>,
    out: &mut Vec<BindingEntry>,
) {
    let raw = pat.text();
    let name = raw
        .trim()
        .trim_start_matches("mut ")
        .trim_start_matches("ref ")
        .trim();
    if name.is_empty() || name == "_" {
        return;
    }
    let ty = rhs_ty
        .map(ToString::to_string)
        .or_else(|| rhs_expr.and_then(|e| infer_rhs_first(ctx.env, e, BracesLang::Rust)));
    match ty {
        Some(resolved) => out.push(BindingEntry::new(name, resolved, ctx.span)),
        None => out.push(BindingEntry::unknown(name, ctx.span)),
    }
}

fn bind_rust_captured(
    ctx: PatBindCtx<'_>,
    pat: &Node<'_, StrDoc<BracesLang>>,
    rhs_expr: Option<&Node<'_, StrDoc<BracesLang>>>,
    rhs_ty: Option<&str>,
    out: &mut Vec<BindingEntry>,
) {
    let kids = named_children(pat);
    if let Some(first) = kids.first() {
        bind_rust_ident(ctx, first, rhs_expr, rhs_ty, out);
    }
    if let Some(inner) = kids.get(1) {
        collect_rust_pattern_bindings(ctx, inner, rhs_expr, rhs_ty, out);
    }
}

fn bind_rust_slice(
    ctx: PatBindCtx<'_>,
    pat: &Node<'_, StrDoc<BracesLang>>,
    rhs_expr: Option<&Node<'_, StrDoc<BracesLang>>>,
    rhs_ty: Option<&str>,
    out: &mut Vec<BindingEntry>,
) {
    let cands = rust_rhs_candidates(ctx.env, rhs_expr, rhs_ty);
    let Some(elem) = cands.iter().find_map(|c| unwrap_container_elem_ext(c)) else {
        return;
    };
    for sub in pattern_slot_children(pat) {
        collect_rust_pattern_bindings(ctx, &sub, None, Some(&elem), out);
    }
}

fn bind_rust_tuple(
    ctx: PatBindCtx<'_>,
    pat: &Node<'_, StrDoc<BracesLang>>,
    rhs_expr: Option<&Node<'_, StrDoc<BracesLang>>>,
    rhs_ty: Option<&str>,
    out: &mut Vec<BindingEntry>,
) {
    let rhs_elems = rhs_expr
        .filter(|e| e.kind() == "tuple_expression")
        .map(named_children)
        .unwrap_or_default();
    let ty_elems = rust_rhs_candidates(ctx.env, rhs_expr, rhs_ty)
        .into_iter()
        .map(|t| split_tuple_type_parts(&t, '(', ')'))
        .find(|v| !v.is_empty())
        .unwrap_or_default();
    for (idx, sub) in pattern_slot_children(pat).iter().enumerate() {
        let sub_ty = ty_elems.get(idx).map(String::as_str);
        collect_rust_pattern_bindings(ctx, sub, rhs_elems.get(idx), sub_ty, out);
    }
}

fn bind_rust_tuple_struct(
    ctx: PatBindCtx<'_>,
    pat: &Node<'_, StrDoc<BracesLang>>,
    rhs_expr: Option<&Node<'_, StrDoc<BracesLang>>>,
    rhs_ty: Option<&str>,
    out: &mut Vec<BindingEntry>,
) {
    let txt = pat.text();
    let t = txt.trim();
    if !["Some(", "Ok(", "Option::Some(", "Result::Ok("]
        .iter()
        .any(|p| t.starts_with(p))
    {
        return;
    }
    let cands = rust_rhs_candidates(ctx.env, rhs_expr, rhs_ty);
    if let Some(inner_ty) = cands.iter().find_map(|c| unwrap_option_or_result_ok_ext(c))
        && let Some(inner_pat) = named_children(pat).last()
    {
        collect_rust_pattern_bindings(ctx, inner_pat, None, Some(&inner_ty), out);
    }
}

fn bind_rust_struct(
    ctx: PatBindCtx<'_>,
    pat: &Node<'_, StrDoc<BracesLang>>,
    rhs_expr: Option<&Node<'_, StrDoc<BracesLang>>>,
    rhs_ty: Option<&str>,
    out: &mut Vec<BindingEntry>,
) {
    let mut owners = Vec::new();
    if let Some(ty_node) = pat.field("type") {
        owners.push(ty_node.text().trim().to_string());
    }
    owners.extend(rust_rhs_candidates(ctx.env, rhs_expr, rhs_ty));
    let Some(owner) = owners.first().map(|s| braces_ir::strip_type_wrappers_keep_path(s)) else {
        return;
    };
    for child in pat.children() {
        if child.kind() == "shorthand_field_identifier"
            && let Some(fty) = ctx.env.lookup_type_field(owner, child.text().trim())
        {
            out.push(BindingEntry::new(child.text().trim(), fty, ctx.span));
        } else if child.kind() == "field_pattern"
            && let (Some(fname), Some(sub)) = (child.field("name"), child.field("pattern"))
            && let Some(fty) = ctx.env.lookup_type_field(owner, fname.text().trim())
        {
            collect_rust_pattern_bindings(ctx, &sub, None, Some(&fty), out);
        }
    }
}

fn rust_rhs_candidates(
    env: &ScopedTypeEnv,
    rhs_expr: Option<&Node<'_, StrDoc<BracesLang>>>,
    rhs_ty: Option<&str>,
) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(ty) = rhs_ty {
        out.push(ty.to_string());
        let resolved = env.resolve_type_alias_chain(ty);
        if resolved != ty && !out.contains(&resolved) {
            out.push(resolved);
        }
    }
    if let Some(expr) = rhs_expr {
        for cand in resolve_rhs_candidates(env, expr, BracesLang::Rust) {
            if !out.contains(&cand) {
                out.push(cand);
            }
        }
    }
    out
}

/// Destructures Python tuple/list assignment targets (`a, b = expr`).
pub(crate) fn collect_python_destructure_bindings(
    ctx: PatBindCtx<'_>,
    left: &Node<'_, StrDoc<BracesLang>>,
    right: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<BindingEntry>,
) -> bool {
    if !matches!(
        left.kind().as_ref(),
        "pattern_list" | "tuple_pattern" | "list_pattern" | "tuple" | "list"
    ) {
        return false;
    }
    let targets = extract_python_seq_targets(left);
    if targets.is_empty() {
        return false;
    }
    if matches!(right.kind().as_ref(), "expression_list" | "tuple" | "list") {
        let seq_ctx = SeqBindCtx {
            lang: BracesLang::Python,
            span: ctx.span,
        };
        bind_seq_exprs(ctx.env, &targets, &named_children(right), seq_ctx, out);
        return true;
    }
    let cands = resolve_rhs_candidates(ctx.env, right, BracesLang::Python);
    bind_python_seq_candidates(&targets, &cands, ctx.span, out);
    true
}

pub(crate) fn bind_python_seq_candidates(
    targets: &[String],
    cands: &[String],
    span: ActiveSpan,
    out: &mut Vec<BindingEntry>,
) {
    if let Some(parts) = cands
        .iter()
        .map(|c| extract_python_tuple_parts(c))
        .find(|p| !p.is_empty())
    {
        for (name, ty) in targets.iter().zip(parts) {
            if name != "_" {
                out.push(BindingEntry::new(name, ty, span));
            }
        }
        return;
    }
    if let Some(elem) = cands.iter().find_map(|c| unwrap_container_elem_ext(c)) {
        for name in targets {
            if name != "_" {
                out.push(BindingEntry::new(name, elem.clone(), span));
            }
        }
    }
}

pub(crate) fn extract_python_seq_targets(left: &Node<'_, StrDoc<BracesLang>>) -> Vec<String> {
    named_children(left)
        .into_iter()
        .map(|n| n.text().trim().trim_start_matches('*').trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Destructures JS/TS object (`const { a, b } = obj`) and array (`const [a, b] = arr`) bindings.
pub(crate) fn collect_ts_destructure_bindings(
    ctx: PatBindCtx<'_>,
    name_node: &Node<'_, StrDoc<BracesLang>>,
    val_node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    out: &mut Vec<BindingEntry>,
) -> bool {
    match name_node.kind().as_ref() {
        "object_pattern" => {
            let resolved = resolve_rhs_candidates(ctx.env, val_node, lang);
            bind_ts_object_pattern_types(ctx, name_node, &resolved, out);
            true
        }
        "array_pattern" => {
            let targets = extract_ts_array_targets(name_node);
            if val_node.kind() == "array" {
                let seq_ctx = SeqBindCtx {
                    lang,
                    span: ctx.span,
                };
                bind_seq_exprs(ctx.env, &targets, &named_children(val_node), seq_ctx, out);
            } else {
                let cands = resolve_rhs_candidates(ctx.env, val_node, lang);
                bind_ts_array_candidates(&targets, &cands, ctx.span, out);
            }
            true
        }
        _ => false,
    }
}

/// Destructures JS/TS patterns (`{ a, b }`, `[x, y]`) directly from a known type string (e.g. typed params / `for..of`).
pub(crate) fn collect_ts_type_pattern_bindings(
    ctx: PatBindCtx<'_>,
    pat_node: &Node<'_, StrDoc<BracesLang>>,
    raw_ty: &str,
    out: &mut Vec<BindingEntry>,
) -> bool {
    let mut cands = vec![raw_ty.trim().to_string()];
    let resolved = ctx.env.resolve_type_alias_chain(raw_ty);
    if resolved != raw_ty.trim() {
        cands.push(resolved);
    }
    match pat_node.kind().as_ref() {
        "object_pattern" => {
            bind_ts_object_pattern_types(ctx, pat_node, &cands, out);
            true
        }
        "array_pattern" => {
            let targets = extract_ts_array_targets(pat_node);
            bind_ts_array_candidates(&targets, &cands, ctx.span, out);
            true
        }
        _ => false,
    }
}

fn bind_ts_object_pattern_types(
    ctx: PatBindCtx<'_>,
    obj_pat: &Node<'_, StrDoc<BracesLang>>,
    resolved: &[String],
    out: &mut Vec<BindingEntry>,
) {
    for child in obj_pat.children() {
        bind_ts_object_prop(ctx, &child, resolved, out);
    }
}

fn bind_ts_object_prop(
    ctx: PatBindCtx<'_>,
    child: &Node<'_, StrDoc<BracesLang>>,
    resolved: &[String],
    out: &mut Vec<BindingEntry>,
) {
    match child.kind().as_ref() {
        "shorthand_property_identifier_pattern" => {
            bind_ts_shorthand_prop(ctx, child.text().trim(), resolved, out);
        }
        "object_assignment_pattern" => {
            if let Some(left) = child.field("left") {
                bind_ts_shorthand_prop(ctx, left.text().trim(), resolved, out);
            }
        }
        "pair_pattern" => bind_ts_pair_prop(ctx, child, resolved, out),
        _ => {}
    }
}

fn bind_ts_shorthand_prop(
    ctx: PatBindCtx<'_>,
    id: &str,
    resolved: &[String],
    out: &mut Vec<BindingEntry>,
) {
    if let Some(fty) = lookup_field_in_candidates(ctx.env, resolved, id) {
        out.push(BindingEntry::new(id, fty, ctx.span));
    }
}

fn bind_ts_pair_prop(
    ctx: PatBindCtx<'_>,
    child: &Node<'_, StrDoc<BracesLang>>,
    resolved: &[String],
    out: &mut Vec<BindingEntry>,
) {
    if let (Some(k), Some(v)) = (child.field("key"), child.field("value")) {
        let prop = k.text().trim().trim_matches(['"', '\'']).to_string();
        if let Some(fty) = lookup_field_in_candidates(ctx.env, resolved, &prop) {
            bind_ts_pair_target(ctx, &v, &fty, out);
        }
    }
}

fn bind_ts_pair_target(
    ctx: PatBindCtx<'_>,
    target: &Node<'_, StrDoc<BracesLang>>,
    field_ty: &str,
    out: &mut Vec<BindingEntry>,
) {
    let eff = if target.kind() == "assignment_pattern" {
        target.field("left").unwrap_or_else(|| target.clone())
    } else {
        target.clone()
    };
    if eff.kind() == "identifier" {
        out.push(BindingEntry::new(eff.text().trim(), field_ty, ctx.span));
    } else {
        let _ = collect_ts_type_pattern_bindings(ctx, &eff, field_ty, out);
    }
}

fn lookup_field_in_candidates(
    env: &ScopedTypeEnv,
    resolved: &[String],
    prop: &str,
) -> Option<String> {
    resolved.iter().find_map(|rty| {
        env.lookup_type_field(braces_ir::strip_type_wrappers_keep_path(rty), prop)
    })
}

fn extract_ts_array_targets(arr_pat: &Node<'_, StrDoc<BracesLang>>) -> Vec<String> {
    named_children(arr_pat)
        .into_iter()
        .map(|n| {
            let eff = if n.kind() == "assignment_pattern" {
                n.field("left").unwrap_or(n)
            } else {
                n
            };
            eff.text().trim().trim_start_matches("...").trim().to_string()
        })
        .filter(|s| !s.is_empty())
        .collect()
}

fn bind_ts_array_candidates(
    targets: &[String],
    cands: &[String],
    span: ActiveSpan,
    out: &mut Vec<BindingEntry>,
) {
    if let Some(parts) = cands
        .iter()
        .map(|c| split_tuple_type_parts(c, '[', ']'))
        .find(|p| !p.is_empty())
    {
        for (name, ty) in targets.iter().zip(parts) {
            out.push(BindingEntry::new(name, ty, span));
        }
        return;
    }
    if let Some(elem) = cands.iter().find_map(|c| unwrap_container_elem_ext(c)) {
        for name in targets {
            out.push(BindingEntry::new(name, elem.clone(), span));
        }
    }
}

#[derive(Clone, Copy)]
struct SeqBindCtx {
    lang: BracesLang,
    span: ActiveSpan,
}

fn bind_seq_exprs(
    env: &ScopedTypeEnv,
    targets: &[String],
    exprs: &[Node<'_, StrDoc<BracesLang>>],
    ctx: SeqBindCtx,
    out: &mut Vec<BindingEntry>,
) {
    for (name, expr) in targets.iter().zip(exprs) {
        if name != "_" && let Some(ty) = infer_rhs_first(env, expr, ctx.lang) {
            out.push(BindingEntry::new(name, ty, ctx.span));
        }
    }
}

pub(crate) fn extract_python_tuple_parts(raw: &str) -> Vec<String> {
    let clean = raw.trim();
    if let Some(inner) = clean
        .strip_prefix("tuple[")
        .or_else(|| clean.strip_prefix("Tuple["))
        .and_then(|r| r.strip_suffix(']'))
    {
        let parts = split_tuple_type_parts(&format!("({inner})"), '(', ')');
        return if parts.iter().any(|p| p == "...") {
            Vec::new()
        } else {
            parts
        };
    }
    split_tuple_type_parts(clean, '(', ')')
}

fn pattern_slot_children<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
) -> Vec<Node<'a, StrDoc<BracesLang>>> {
    node.children()
        .filter(|c| (c.is_named() || c.text().trim() == "_") && !c.kind().contains("comment"))
        .collect()
}

fn named_children<'a>(node: &Node<'a, StrDoc<BracesLang>>) -> Vec<Node<'a, StrDoc<BracesLang>>> {
    node.children()
        .filter(is_non_comment_named)
        .collect()
}
