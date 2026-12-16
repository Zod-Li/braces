use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::EscapeHatchKind;

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;
use crate::type_infer::ScopedTypeEnv;

use super::lang_checks::{is_empty_brace_block_child, peel_text_parens};
use super::{EscapeScanCtx, EscapeSpec, build_escape_finding};

pub(super) fn check_ts_escape(node: &Node<'_, StrDoc<BracesLang>>, ctx: &mut EscapeScanCtx<'_>) {
    let kind = node.kind();
    let spec = if kind == "predefined_type"
        && node.text().trim() == "any"
        && !is_inner_any_of_double_cast(node, ctx.type_env)
    {
        Some(EscapeSpec {
            rule_id: "escape-ts-any-type",
            kind: EscapeHatchKind::DynamicAny,
            message: "Disallow `any` type annotation bypassing TypeScript type constraints",
            reason: None,
        })
    } else if matches!(kind.as_ref(), "as_expression" | "type_assertion")
        && is_ts_double_cast_escape(node, ctx.type_env)
    {
        Some(EscapeSpec {
            rule_id: "escape-ts-double-cast",
            kind: EscapeHatchKind::DynamicAny,
            message: "Disallow double-cast (`as unknown/never/any as T` or `<T><unknown>x`) bypassing TypeScript type safety",
            reason: None,
        })
    } else if kind == "catch_clause" && is_empty_brace_block_child(node) {
        Some(EscapeSpec {
            rule_id: "escape-ts-empty-catch",
            kind: EscapeHatchKind::SilentExceptionSwallow,
            message: "Disallow empty `catch` blocks silently swallowing exceptions",
            reason: None,
        })
    } else {
        None
    };
    if let Some(found) = spec {
        ctx.out
            .push(build_escape_finding(ctx.rel_path, ctx.lang, node, &found));
    }
}

fn is_ts_double_cast_escape(
    node: &Node<'_, StrDoc<BracesLang>>,
    type_env: Option<&ScopedTypeEnv>,
) -> bool {
    let inner_expr = match node.kind().as_ref() {
        "as_expression" => node
            .children()
            .find(is_non_comment_named),
        "type_assertion" => node
            .children()
            .filter(is_non_comment_named)
            .last(),
        _ => None,
    };
    let Some(expr) = inner_expr else {
        return false;
    };
    let inner = peel_ts_parens(expr);
    if !matches!(inner.kind().as_ref(), "as_expression" | "type_assertion") {
        return false;
    }
    is_ts_escape_cast_target(&inner, type_env)
}

fn is_ts_escape_cast_target(
    cast: &Node<'_, StrDoc<BracesLang>>,
    type_env: Option<&ScopedTypeEnv>,
) -> bool {
    let target = match cast.kind().as_ref() {
        "as_expression" => cast
            .children()
            .filter(is_non_comment_named)
            .nth(1),
        "type_assertion" => cast
            .children()
            .find(|c| c.kind() == "type_arguments")
            .and_then(|ta| {
                ta.children()
                    .find(is_non_comment_named)
            })
            .or_else(|| {
                cast.children()
                    .find(is_non_comment_named)
            }),
        _ => None,
    };
    let Some(mut ty) = target else {
        return false;
    };
    while ty.kind() == "parenthesized_type" {
        let Some(inner) = ty
            .children()
            .find(is_non_comment_named)
        else {
            break;
        };
        ty = inner;
    }
    let ty_text = ty.text();
    let raw_ty = peel_text_parens(&ty_text);
    is_escape_type_expr(raw_ty, type_env)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TsEscapeVal {
    Any,
    Unknown,
    Never,
    Other,
}

fn is_escape_type_expr(raw_ty: &str, type_env: Option<&ScopedTypeEnv>) -> bool {
    eval_ts_escape_lattice(raw_ty, type_env, 0) != TsEscapeVal::Other
}

fn eval_ts_escape_lattice(
    raw_ty: &str,
    type_env: Option<&ScopedTypeEnv>,
    depth: u8,
) -> TsEscapeVal {
    if depth > 8 {
        return TsEscapeVal::Other;
    }
    let comment_free = strip_js_comments(raw_ty);
    let clean = braces_ir::strip_outer_parens(comment_free.trim());
    let union_arms = braces_ir::split_top_level_type_union(clean);
    if union_arms.len() > 1 {
        return eval_ts_union_escape(&union_arms, type_env, depth);
    }
    let inter_arms = braces_ir::split_top_level_type_intersection(clean);
    if inter_arms.len() > 1 {
        return eval_ts_intersection_escape(&inter_arms, type_env, depth);
    }
    eval_ts_atom_escape(clean, type_env, depth)
}

fn eval_ts_union_escape(
    arms: &[&str],
    type_env: Option<&ScopedTypeEnv>,
    depth: u8,
) -> TsEscapeVal {
    let mut saw_unknown = false;
    let mut all_never = true;
    for arm in arms {
        match eval_ts_escape_lattice(arm, type_env, depth) {
            TsEscapeVal::Any => return TsEscapeVal::Any,
            TsEscapeVal::Unknown => {
                saw_unknown = true;
                all_never = false;
            }
            TsEscapeVal::Never => {}
            TsEscapeVal::Other => all_never = false,
        }
    }
    if saw_unknown {
        TsEscapeVal::Unknown
    } else if all_never {
        TsEscapeVal::Never
    } else {
        TsEscapeVal::Other
    }
}

fn eval_ts_intersection_escape(
    arms: &[&str],
    type_env: Option<&ScopedTypeEnv>,
    depth: u8,
) -> TsEscapeVal {
    let mut saw_never = false;
    let mut all_unknown = true;
    for arm in arms {
        match eval_ts_escape_lattice(arm, type_env, depth) {
            TsEscapeVal::Any => return TsEscapeVal::Any,
            TsEscapeVal::Never => {
                saw_never = true;
                all_unknown = false;
            }
            TsEscapeVal::Unknown => {}
            TsEscapeVal::Other => all_unknown = false,
        }
    }
    if saw_never {
        TsEscapeVal::Never
    } else if all_unknown {
        TsEscapeVal::Unknown
    } else {
        TsEscapeVal::Other
    }
}

fn eval_ts_atom_escape(
    clean: &str,
    type_env: Option<&ScopedTypeEnv>,
    depth: u8,
) -> TsEscapeVal {
    if clean.starts_with(['"', '\'', '`']) {
        return TsEscapeVal::Other;
    }
    if let Some(atom) = classify_ts_primitive_escape(clean, type_env) {
        return atom;
    }
    if let Some(val) = eval_ts_utility_escape(clean, type_env, depth) {
        return val;
    }
    let Some(env) = type_env else {
        return TsEscapeVal::Other;
    };
    let resolved = env.resolve_type_alias_chain(clean);
    let resolved_clean = peel_text_parens(&resolved);
    if resolved_clean == clean {
        return TsEscapeVal::Other;
    }
    eval_ts_escape_lattice(resolved_clean, type_env, depth + 1)
}

fn classify_ts_primitive_escape(
    clean: &str,
    type_env: Option<&ScopedTypeEnv>,
) -> Option<TsEscapeVal> {
    match clean {
        "any" => Some(TsEscapeVal::Any),
        "unknown" | "{}" | "object" => Some(TsEscapeVal::Unknown),
        "never" => Some(TsEscapeVal::Never),
        "Object" | "globalThis.Object"
            if type_env.is_none_or(|e| {
                !e.local_declared_types.contains("Object")
                    && !e.local_type_aliases.contains_key("Object")
            }) =>
        {
            Some(TsEscapeVal::Unknown)
        }
        _ if is_empty_braces_type(clean) => Some(TsEscapeVal::Unknown),
        _ => None,
    }
}

fn is_empty_braces_type(clean: &str) -> bool {
    clean
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .is_some_and(|inner| inner.trim().is_empty())
}

fn eval_ts_utility_escape(
    clean: &str,
    type_env: Option<&ScopedTypeEnv>,
    depth: u8,
) -> Option<TsEscapeVal> {
    let (head, inner) = braces_ir::split_outer_generic(clean)?;
    let trimmed_inner = inner.trim();
    if trimmed_inner.is_empty() {
        return None;
    }
    match head.trim() {
        "Awaited" | "Readonly" | "Partial" | "Required" | "NonNullable" | "NoInfer" => {
            Some(eval_ts_escape_lattice(trimmed_inner, type_env, depth + 1))
        }
        "ReturnType" | "InstanceType" => Some(eval_ts_any_preserving(trimmed_inner, type_env, depth)),
        other => eval_ts_binary_utility_escape(other, trimmed_inner, type_env, depth),
    }
}

fn eval_ts_any_preserving(
    inner: &str,
    type_env: Option<&ScopedTypeEnv>,
    depth: u8,
) -> TsEscapeVal {
    if eval_ts_escape_lattice(inner, type_env, depth + 1) == TsEscapeVal::Any {
        TsEscapeVal::Any
    } else {
        TsEscapeVal::Other
    }
}

fn eval_ts_binary_utility_escape(
    head: &str,
    inner: &str,
    type_env: Option<&ScopedTypeEnv>,
    depth: u8,
) -> Option<TsEscapeVal> {
    match head {
        "Exclude" => eval_ts_exclude_escape(inner, type_env, depth),
        "Extract" => eval_ts_extract_escape(inner, type_env, depth),
        "Omit" => eval_ts_omit_escape(inner, type_env, depth),
        "Pick" => eval_ts_pick_escape(inner, type_env, depth),
        "Record" => eval_ts_record_escape(inner, type_env, depth),
        _ => None,
    }
}

fn eval_ts_binary_args(
    inner: &str,
    type_env: Option<&ScopedTypeEnv>,
    depth: u8,
) -> Option<(TsEscapeVal, TsEscapeVal)> {
    let args = braces_ir::split_top_level_type_args(inner);
    if args.len() != 2 {
        return None;
    }
    let lhs = eval_ts_escape_lattice(args[0], type_env, depth + 1);
    let rhs = eval_ts_escape_lattice(args[1], type_env, depth + 1);
    Some((lhs, rhs))
}

fn eval_ts_exclude_escape(
    inner: &str,
    type_env: Option<&ScopedTypeEnv>,
    depth: u8,
) -> Option<TsEscapeVal> {
    let (lhs, rhs) = eval_ts_binary_args(inner, type_env, depth)?;
    let val = match lhs {
        TsEscapeVal::Any => TsEscapeVal::Any,
        TsEscapeVal::Never => TsEscapeVal::Never,
        TsEscapeVal::Unknown if matches!(rhs, TsEscapeVal::Unknown | TsEscapeVal::Any) => {
            TsEscapeVal::Never
        }
        TsEscapeVal::Unknown => TsEscapeVal::Unknown,
        TsEscapeVal::Other if matches!(rhs, TsEscapeVal::Unknown | TsEscapeVal::Any) => {
            TsEscapeVal::Never
        }
        TsEscapeVal::Other => TsEscapeVal::Other,
    };
    Some(val)
}

fn eval_ts_extract_escape(
    inner: &str,
    type_env: Option<&ScopedTypeEnv>,
    depth: u8,
) -> Option<TsEscapeVal> {
    let (lhs, rhs) = eval_ts_binary_args(inner, type_env, depth)?;
    let val = if lhs == TsEscapeVal::Never || rhs == TsEscapeVal::Never {
        TsEscapeVal::Never
    } else if lhs == TsEscapeVal::Any {
        TsEscapeVal::Any
    } else if lhs == TsEscapeVal::Unknown && matches!(rhs, TsEscapeVal::Unknown | TsEscapeVal::Any)
    {
        TsEscapeVal::Unknown
    } else {
        TsEscapeVal::Other
    };
    Some(val)
}

fn eval_ts_omit_escape(
    inner: &str,
    type_env: Option<&ScopedTypeEnv>,
    depth: u8,
) -> Option<TsEscapeVal> {
    let (lhs, _) = eval_ts_binary_args(inner, type_env, depth)?;
    let val = if matches!(lhs, TsEscapeVal::Unknown | TsEscapeVal::Any) {
        TsEscapeVal::Unknown
    } else {
        TsEscapeVal::Other
    };
    Some(val)
}

fn eval_ts_pick_escape(
    inner: &str,
    type_env: Option<&ScopedTypeEnv>,
    depth: u8,
) -> Option<TsEscapeVal> {
    let (_, rhs) = eval_ts_binary_args(inner, type_env, depth)?;
    let val = if rhs == TsEscapeVal::Never {
        TsEscapeVal::Unknown
    } else {
        TsEscapeVal::Other
    };
    Some(val)
}

fn eval_ts_record_escape(
    inner: &str,
    type_env: Option<&ScopedTypeEnv>,
    depth: u8,
) -> Option<TsEscapeVal> {
    let (lhs, _) = eval_ts_binary_args(inner, type_env, depth)?;
    let val = if lhs == TsEscapeVal::Never {
        TsEscapeVal::Unknown
    } else {
        TsEscapeVal::Other
    };
    Some(val)
}

fn strip_js_comments(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut chunk_start = 0usize;
    while i < bytes.len() {
        if let Some(next_i) = skip_js_string_lit(bytes, i) {
            i = next_i;
            continue;
        }
        if let Some((next_i, sep)) = match_js_comment(bytes, i) {
            out.push_str(&raw[chunk_start..i]);
            out.push(sep);
            i = next_i;
            chunk_start = i;
            continue;
        }
        i += 1;
    }
    out.push_str(&raw[chunk_start..]);
    out
}

fn skip_js_string_lit(bytes: &[u8], start: usize) -> Option<usize> {
    let quote = bytes[start];
    if !matches!(quote, b'"' | b'\'' | b'`') {
        return None;
    }
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == quote {
            return Some(i + 1);
        }
        i += 1;
    }
    Some(bytes.len())
}

fn match_js_comment(bytes: &[u8], i: usize) -> Option<(usize, char)> {
    if bytes[i] != b'/' {
        return None;
    }
    match bytes.get(i + 1).copied() {
        Some(b'/') => {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j] != b'\n' {
                j += 1;
            }
            Some((j, ' '))
        }
        Some(b'*') => {
            let mut j = i + 2;
            while j + 1 < bytes.len() {
                if bytes[j] == b'*' && bytes[j + 1] == b'/' {
                    return Some((j + 2, ' '));
                }
                j += 1;
            }
            Some((bytes.len(), ' '))
        }
        _ => None,
    }
}

fn peel_ts_parens(mut node: Node<'_, StrDoc<BracesLang>>) -> Node<'_, StrDoc<BracesLang>> {
    while matches!(
        node.kind().as_ref(),
        "parenthesized_expression" | "satisfies_expression" | "non_null_expression"
    ) {
        let Some(inner) = node
            .children()
            .find(is_non_comment_named)
        else {
            break;
        };
        node = inner;
    }
    node
}

fn is_inner_any_of_double_cast(
    node: &Node<'_, StrDoc<BracesLang>>,
    type_env: Option<&ScopedTypeEnv>,
) -> bool {
    let Some(mut cur) = node.parent() else {
        return false;
    };
    while matches!(
        cur.kind().as_ref(),
        "parenthesized_type" | "type_arguments" | "union_type" | "intersection_type" | "generic_type"
    ) {
        let Some(p) = cur.parent() else {
            return false;
        };
        cur = p;
    }
    if !matches!(cur.kind().as_ref(), "as_expression" | "type_assertion") {
        return false;
    }
    let mut anc = cur.parent();
    while let Some(p) = anc {
        if matches!(
            p.kind().as_ref(),
            "parenthesized_expression" | "satisfies_expression" | "non_null_expression"
        ) {
            anc = p.parent();
            continue;
        }
        return matches!(p.kind().as_ref(), "as_expression" | "type_assertion")
            && is_ts_double_cast_escape(&p, type_env);
    }
    false
}
