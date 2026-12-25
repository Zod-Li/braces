use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;
use crate::expr_infer::{
    extract_binary_operands, is_float_candidates, is_java_string_concat, lang_bool_candidates,
    lang_float_candidates, str_vec, unbox_java_numeric_types,
};

use super::ScopedTypeEnv;
use super::async_types::unwrap_async_output_type;
use super::field_lookup::{
    extract_foreign_pkg_root, extract_foreign_subpath_stem, is_local_import_source,
};
use super::generics::{
    resolve_builtin_generic_method, unwrap_index_output_type, unwrap_option_or_result_ok_ext,
    unwrap_smart_pointer_or_ref,
};
use super::intrinsics::{
    StaticMathTarget, resolve_free_math_call, resolve_intrinsic_method_call,
    resolve_static_math_call,
};

#[derive(Clone, Copy)]
pub(super) struct MemberResolveCtx {
    pub scope_id: usize,
    pub use_byte: usize,
    pub depth: u8,
}

#[derive(Clone, Copy)]
struct MethodCallTarget<'a, 't> {
    recv: &'a Node<'t, StrDoc<BracesLang>>,
    method: &'a str,
}

pub(super) fn resolve_compound_expr(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    depth: u8,
) -> Option<Vec<String>> {
    match node.kind().as_ref() {
        "index_expression" | "subscript" | "subscript_expression" | "array_access" | "indexing_expression" => {
            resolve_index_expr(env, node, lang, depth)
        }
        "slice_expression" => resolve_go_slice_expr(env, node, lang, depth),
        "try_expression" | "await_expression" | "await" => resolve_try_or_await_expr(env, node, lang, depth),
        "dereference_expression" => resolve_deref_expr(env, node, lang, depth),
        "unary_expression" | "negative_expression" | "prefix_expression" | "reference_expression"
        | "update_expression" => resolve_unary_expr(env, node, lang, depth),
        "parenthesized_expression" | "value_argument" | "keyword_argument" => {
            let inner = unwrap_wrapped_expr(node)?;
            let tys = env.resolve_expr_types_bounded(&inner, lang, depth + 1);
            (!tys.is_empty()).then_some(tys)
        }
        "binary_expression" | "binary_operator" | "additive_expression" | "multiplicative_expression" => {
            resolve_binary_expr(env, node, lang, depth)
        }
        "comparison_operator" | "boolean_operator" | "comparison_expression" | "conjunction_expression" | "disjunction_expression" => {
            Some(str_vec(lang_bool_candidates(lang)))
        }
        _ => None,
    }
}

fn resolve_index_expr(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    depth: u8,
) -> Option<Vec<String>> {
    let c = node.field("object").or_else(|| node.field("array")).or_else(|| first_operand_node(node))?;
    let base_types = env.resolve_expr_types_bounded(&c, lang, depth + 1);
    if is_range_slice_index(node, lang) {
        return resolve_range_slice_types(&base_types, lang);
    }
    let const_idx = extract_const_index_arg(node, &c);
    let elems: Vec<_> = base_types
        .into_iter()
        .filter_map(|ty| unwrap_index_output_type(&ty, const_idx))
        .collect();
    (!elems.is_empty()).then_some(elems)
}

fn is_range_slice_index(node: &Node<'_, StrDoc<BracesLang>>, lang: BracesLang) -> bool {
    match lang {
        BracesLang::Rust => node.children().any(|c| c.kind().contains("range")),
        BracesLang::Python => node.children().any(|c| c.kind() == "slice"),
        _ => false,
    }
}

fn resolve_range_slice_types(base_types: &[String], lang: BracesLang) -> Option<Vec<String>> {
    let out: Vec<String> = base_types
        .iter()
        .filter_map(|ty| {
            let clean = braces_ir::peel_transparent_type(ty);
            if lang == BracesLang::Rust {
                if matches!(clean, "String" | "str") {
                    return Some("str".to_string());
                }
                return braces_ir::unwrap_sequence_elem_type(clean).map(|e| format!("[{e}]"));
            }
            Some(clean.to_string())
        })
        .collect();
    (!out.is_empty()).then_some(out)
}

fn resolve_go_slice_expr(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    depth: u8,
) -> Option<Vec<String>> {
    let operand = node.field("operand").or_else(|| first_operand_node(node))?;
    let out: Vec<String> = env
        .resolve_expr_types_bounded(&operand, lang, depth + 1)
        .into_iter()
        .filter_map(|ty| {
            let clean = braces_ir::peel_transparent_type(&ty);
            if clean == "string" {
                return Some("string".to_string());
            }
            braces_ir::unwrap_sequence_elem_type(clean).map(|e| format!("[]{e}"))
        })
        .collect();
    (!out.is_empty()).then_some(out)
}

fn extract_const_index_arg(
    node: &Node<'_, StrDoc<BracesLang>>,
    container: &Node<'_, StrDoc<BracesLang>>,
) -> Option<usize> {
    let idx_node = node
        .field("index")
        .or_else(|| node.field("subscript"))
        .or_else(|| {
            node.children().find(|c| {
                is_non_comment_named(c) && c.range() != container.range()
            })
        })?;
    let raw = idx_node
        .text()
        .trim()
        .trim_matches(['[', ']'])
        .trim()
        .replace('_', "");
    raw.parse::<usize>().ok()
}

fn resolve_try_or_await_expr(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    depth: u8,
) -> Option<Vec<String>> {
    let operand = if node.kind() == "try_expression" {
        node.children().find(is_non_comment_named)?
    } else {
        first_operand_node(node)?
    };
    let tys = env.resolve_expr_types_bounded(&operand, lang, depth + 1);
    let out: Vec<_> = if node.kind() == "try_expression" {
        tys.into_iter().filter_map(|ty| unwrap_option_or_result_ok_ext(&ty)).collect()
    } else {
        tys.into_iter().map(|ty| unwrap_async_output_type(&ty)).filter(|ty| !ty.is_empty()).collect()
    };
    (!out.is_empty()).then_some(out)
}

fn unwrap_wrapped_expr<'a>(node: &Node<'a, StrDoc<BracesLang>>) -> Option<Node<'a, StrDoc<BracesLang>>> {
    match node.kind().as_ref() {
        "value_argument" => node.children().filter(is_non_comment_named).last(),
        "keyword_argument" => node.field("value"),
        _ => node.children().find(is_non_comment_named),
    }
}

pub(super) fn resolve_qualified_call(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    depth: u8,
) -> Option<Vec<String>> {
    if !matches!(node.kind().as_ref(), "call_expression" | "call" | "method_invocation") {
        return None;
    }
    let owner = env.enclosing_owner_type(env.innermost_scope(node.range().start));
    if let Some((recv_node, method_name)) = extract_method_call_parts(node) {
        let recv_clean = recv_node.text().trim().trim_start_matches('&').to_string();
        let math_target = StaticMathTarget {
            module: &recv_clean,
            method: &method_name,
        };
        if let Some(ret) = resolve_static_math_call(env, node, math_target, lang, depth) {
            return Some(ret);
        }
        let target = MethodCallTarget {
            recv: &recv_node,
            method: &method_name,
        };
        return resolve_receiver_method_call(env, target, owner, lang, depth);
    }
    let raw_callee = extract_call_callee_node(node)?.text().trim().to_string();
    resolve_free_math_call(env, node, &raw_callee, lang, depth)
        .or_else(|| resolve_free_or_scoped_call(env, &raw_callee, owner))
}

pub(super) fn resolve_member_chain(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    ctx: MemberResolveCtx,
) -> Option<String> {
    let scope_id = ctx.scope_id;
    let use_byte = ctx.use_byte;
    let depth = ctx.depth;
    if let Some((recv_node, field_name)) = extract_member_access_parts(node) {
        let recv_text = recv_node.text();
        if matches!(recv_text.trim().trim_start_matches('&'), "self" | "this") {
            return env.lookup_type_field(env.enclosing_owner_type(scope_id)?, &field_name);
        }
        for recv_ty in env.resolve_expr_types_bounded(&recv_node, lang, depth + 1) {
            if let Some(ft) = env.lookup_type_field(braces_ir::strip_type_wrappers_keep_path(&recv_ty), &field_name) {
                return Some(ft);
            }
            if lang == BracesLang::Rust
                && let Ok(slot) = field_name.parse::<usize>()
                && let Some(slots) = braces_ir::extract_tuple_element_types(&recv_ty)
                && let Some(elem) = slots.get(slot)
            {
                return Some(elem.clone());
            }
        }
    }
    let raw = node.text();
    let (recv, field) = raw.trim().rsplit_once('.')?;
    let recv_clean = recv.trim().trim_start_matches('&');
    if matches!(recv_clean, "self" | "this") {
        return env.lookup_type_field(env.enclosing_owner_type(scope_id)?, field.trim());
    }
    let recv_ty = env.lookup_ident(recv_clean, scope_id, use_byte)?;
    env.lookup_type_field(braces_ir::strip_type_wrappers_keep_path(&recv_ty), field.trim())
}

pub(super) fn extract_method_call_parts<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
) -> Option<(Node<'a, StrDoc<BracesLang>>, String)> {
    if node.kind() == "method_invocation" {
        let name = node.field("name")?.text().trim().to_string();
        return (!name.is_empty()).then_some((node.field("object")?, name));
    }
    extract_member_access_parts(&extract_call_callee_node(node)?)
}

fn extract_call_callee_node<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
) -> Option<Node<'a, StrDoc<BracesLang>>> {
    node.field("function")
        .or_else(|| node.field("name"))
        .or_else(|| {
            (node.kind() == "call_expression")
                .then(|| {
                    node.children().find(|c| {
                        is_non_comment_named(c) && c.kind() != "call_suffix"
                    })
                })
                .flatten()
        })
}

fn resolve_unary_expr(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    depth: u8,
) -> Option<Vec<String>> {
    let raw = node.text();
    let trimmed = raw.trim();
    if trimmed.starts_with('*') {
        return resolve_deref_expr(env, node, lang, depth);
    }
    if lang == BracesLang::Go && trimmed.starts_with("<-") {
        let tys = env.resolve_expr_types_bounded(&first_operand_node(node)?, lang, depth + 1);
        let unwrapped: Vec<String> = tys
            .into_iter()
            .filter_map(|ty| braces_ir::unwrap_go_chan_elem_type(&ty))
            .collect();
        return (!unwrapped.is_empty()).then_some(unwrapped);
    }
    if trimmed.starts_with('!') || trimmed.starts_with("not ") {
        return Some(str_vec(lang_bool_candidates(lang)));
    }
    let tys = env.resolve_expr_types_bounded(&first_operand_node(node)?, lang, depth + 1);
    let eff = if node.kind() == "update_expression" || trimmed.starts_with(['+', '-', '~']) {
        unbox_java_numeric_types(lang, tys)
    } else {
        tys
    };
    (!eff.is_empty()).then_some(eff)
}

fn resolve_binary_expr(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    depth: u8,
) -> Option<Vec<String>> {
    let op_str = node.field("operator").map(|o| o.text().trim().to_string());
    if let Some(op) = op_str.as_deref()
        && matches!(op, "==" | "!=" | "<" | "<=" | ">" | ">=" | "&&" | "||" | "and" | "or")
    {
        return Some(str_vec(lang_bool_candidates(lang)));
    }
    let (lhs_node, rhs_node) = extract_binary_operands(node);
    let lhs = lhs_node.map(|l| env.resolve_expr_types_bounded(&l, lang, depth + 1)).filter(|v| !v.is_empty());
    let rhs = rhs_node.map(|r| env.resolve_expr_types_bounded(&r, lang, depth + 1)).filter(|v| !v.is_empty());
    if is_java_string_concat(lang, op_str.as_deref(), lhs.as_deref(), rhs.as_deref()) {
        return Some(vec!["String".to_string()]);
    }
    match (lhs, rhs) {
        (Some(l), Some(r)) if is_float_candidates(&l) || is_float_candidates(&r) => {
            Some(str_vec(lang_float_candidates(lang)))
        }
        (Some(l), _) | (None, Some(l)) => Some(unbox_java_numeric_types(lang, l)),
        (None, None) => None,
    }
}

fn resolve_deref_expr(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    depth: u8,
) -> Option<Vec<String>> {
    let out: Vec<_> = env.resolve_expr_types_bounded(&first_operand_node(node)?, lang, depth + 1)
        .into_iter().map(|ty| unwrap_smart_pointer_or_ref(&ty).unwrap_or(ty)).collect();
    (!out.is_empty()).then_some(out)
}

fn resolve_free_or_scoped_call(
    env: &ScopedTypeEnv,
    raw_callee: &str,
    enclosing_owner: Option<&str>,
) -> Option<Vec<String>> {
    if let Some(ret) = resolve_explicit_scoped_callee(env, raw_callee, enclosing_owner) {
        return Some(vec![ret]);
    }
    if let Some(ret) = env.local_fn_returns.get(raw_callee) {
        return Some(vec![ret.clone()]);
    }
    let orig = env.dealias_symbol(raw_callee);
    if let Some(src) = env.imported_fn_sources.get(raw_callee)
        && !is_local_import_source(src)
    {
        if let Some(ret) = lookup_foreign_mod_fn(env, src, orig) {
            return Some(vec![ret]);
        }
        return Some(resolve_uppercase_ctor_callee(env, orig).unwrap_or_default());
    }
    if let Some(ret) = resolve_imported_or_own_fn(env, raw_callee, orig, enclosing_owner) {
        return Some(vec![ret]);
    }
    if (env.current_pkg.is_none() || !env.has_pkg_scoped_index())
        && let Some(cands) = env.fn_return_candidates.get(raw_callee).filter(|c| !c.is_empty())
    {
        return Some(cands.iter().cloned().collect());
    }
    resolve_uppercase_ctor_callee(env, orig)
}

fn resolve_explicit_scoped_callee(
    env: &ScopedTypeEnv,
    raw_callee: &str,
    enclosing_owner: Option<&str>,
) -> Option<String> {
    let (owner_raw, method_raw) = raw_callee.rsplit_once("::")?;
    let owner = owner_raw.trim().rsplit("::").next().unwrap_or(owner_raw.trim());
    let eff = if owner == "Self" { enclosing_owner.unwrap_or(owner) } else { owner };
    let method = method_raw.trim();
    env.lookup_method_return(eff, method)
        .or_else(|| {
            env.imported_fn_sources
                .get(eff)
                .and_then(|src| lookup_foreign_mod_fn(env, src, method))
        })
        .or_else(|| lookup_scoped_mod_fn(env, eff, method))
}

fn resolve_imported_or_own_fn(
    env: &ScopedTypeEnv,
    raw_callee: &str,
    orig: &str,
    enclosing_owner: Option<&str>,
) -> Option<String> {
    if let Some(stem) = env.imported_fn_modules.get(raw_callee)
        && let Some(ret) = lookup_scoped_mod_fn(env, stem, orig)
    {
        return Some(ret);
    }
    if let Some(owner) = enclosing_owner
        && let Some(ret) = env.lookup_method_return(owner, raw_callee)
    {
        return Some(ret);
    }
    lookup_own_pkg_plain_fn(env, orig)
}

fn resolve_uppercase_ctor_callee(env: &ScopedTypeEnv, raw_callee: &str) -> Option<Vec<String>> {
    let leaf = raw_callee.rsplit([':', '.']).next().unwrap_or(raw_callee).trim();
    (leaf.chars().next().is_some_and(char::is_uppercase)
        && (env.type_fields.contains_key(leaf) || env.declared_types.contains(leaf)))
    .then(|| vec![leaf.to_string()])
}

fn lookup_mod_fn_norm(env: &ScopedTypeEnv, mod_key: &str, fn_name: &str) -> Option<String> {
    env.module_fn_returns
        .get(&(mod_key.to_string(), fn_name.to_string()))
        .or_else(|| env.module_fn_returns.get(&(mod_key.replace('_', "-"), fn_name.to_string())))
        .cloned()
}

fn lookup_scoped_mod_fn(env: &ScopedTypeEnv, stem: &str, fn_name: &str) -> Option<String> {
    if let Some(own_pkg) = env.current_pkg.as_deref()
        && let Some(ret) = lookup_mod_fn_norm(env, &format!("{own_pkg}::{stem}"), fn_name)
    {
        return Some(ret);
    }
    env.module_fn_returns.get(&(stem.to_string(), fn_name.to_string())).cloned()
}

fn lookup_foreign_mod_fn(env: &ScopedTypeEnv, src: &str, fn_name: &str) -> Option<String> {
    if let Some(ret) = env.module_fn_returns.get(&(src.to_string(), fn_name.to_string())) {
        return Some(ret.clone());
    }
    if let Some((root, sub_stem)) = extract_foreign_subpath_stem(src)
        && let Some(ret) = lookup_mod_fn_norm(env, &format!("{root}::{sub_stem}"), fn_name)
    {
        return Some(ret);
    }
    lookup_mod_fn_norm(env, extract_foreign_pkg_root(src).unwrap_or(src), fn_name)
}

fn lookup_own_pkg_plain_fn(env: &ScopedTypeEnv, fn_name: &str) -> Option<String> {
    lookup_mod_fn_norm(env, env.current_pkg.as_deref()?, fn_name)
}

fn resolve_receiver_method_call(
    env: &ScopedTypeEnv,
    target: MethodCallTarget<'_, '_>,
    enclosing_owner: Option<&str>,
    lang: BracesLang,
    depth: u8,
) -> Option<Vec<String>> {
    let recv_node = target.recv;
    let method_name = target.method;
    let recv_txt = recv_node.text();
    let recv_clean = recv_txt.trim().trim_start_matches('&');
    if matches!(recv_clean, "self" | "this" | "Self")
        && let Some(owner) = enclosing_owner
        && let Some(ret) = env.lookup_method_return(owner, method_name)
    {
        return Some(vec![ret]);
    }
    for rty in env.resolve_expr_types_bounded(recv_node, lang, depth + 1) {
        if let Some(ret) = env.lookup_method_return(braces_ir::strip_type_wrappers_keep_path(&rty), method_name) {
            return Some(vec![ret]);
        }
        if let Some(ret) = resolve_builtin_generic_method(&rty, method_name)
            .or_else(|| resolve_intrinsic_method_call(&rty, method_name))
        {
            return Some(vec![ret]);
        }
    }
    let owner_key = braces_ir::strip_type_wrappers_keep_path(recv_clean);
    env.lookup_method_return(owner_key, method_name)
        .or_else(|| {
            env.imported_fn_sources
                .get(owner_key)
                .and_then(|src| lookup_foreign_mod_fn(env, src, method_name))
        })
        .or_else(|| lookup_scoped_mod_fn(env, owner_key, method_name))
        .map(|r| vec![r])
        .or_else(|| resolve_uppercase_ctor_callee(env, method_name))
}

fn first_operand_node<'a>(node: &Node<'a, StrDoc<BracesLang>>) -> Option<Node<'a, StrDoc<BracesLang>>> {
    node.field("value")
        .or_else(|| node.field("argument"))
        .or_else(|| node.field("operand"))
        .or_else(|| node.children().find(is_non_comment_named))
}

fn extract_member_access_parts<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
) -> Option<(Node<'a, StrDoc<BracesLang>>, String)> {
    if node.kind() == "navigation_expression" {
        let recv = node.children().find(|c| {
            is_non_comment_named(c) && c.kind() != "navigation_suffix"
        })?;
        let suffix = node
            .children()
            .filter(|c| c.kind() == "navigation_suffix")
            .last()?;
        let prop = suffix
            .children()
            .find(|c| c.kind() == "simple_identifier")?
            .text()
            .trim()
            .to_string();
        return (!prop.is_empty()).then_some((recv, prop));
    }
    let (recv_f, prop_f) = match node.kind().as_ref() {
        "field_expression" => ("value", "field"),
        "member_expression" => ("object", "property"),
        "attribute" => ("object", "attribute"),
        "selector_expression" => ("operand", "field"),
        _ => return None,
    };
    let prop = node.field(prop_f)?.text().trim().to_string();
    (!prop.is_empty()).then_some((node.field(recv_f)?, prop))
}
