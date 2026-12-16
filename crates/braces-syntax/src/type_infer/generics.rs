use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;

use super::ScopedTypeEnv;
use super::resolve::extract_method_call_parts;

const HOF_COMBINATORS: &[&str] = &[
    "map",
    "and_then",
    "flat_map",
    "flatMap",
    "filter",
    "filter_map",
    "find",
    "any",
    "all",
    "some",
    "every",
    "forEach",
    "for_each",
    "inspect",
    "is_some_and",
    "is_ok_and",
    "map_or",
    "map_or_else",
    "ifPresent",
];

pub(crate) fn unwrap_container_elem_ext(raw: &str) -> Option<String> {
    braces_ir::unwrap_sequence_elem_type(raw)
}

pub(crate) fn unwrap_index_output_type(raw: &str, const_index: Option<usize>) -> Option<String> {
    braces_ir::unwrap_index_output_type(raw, const_index)
}

pub(crate) fn unwrap_option_or_result_ok_ext(raw: &str) -> Option<String> {
    braces_ir::unwrap_option_or_result_ok_type(raw)
}

pub(crate) fn unwrap_smart_pointer_or_ref(raw: &str) -> Option<String> {
    braces_ir::unwrap_smart_pointer_or_ref(raw)
}

pub(crate) fn resolve_builtin_generic_method(recv_ty: &str, method: &str) -> Option<String> {
    resolve_option_or_result_method(recv_ty, method)
        .or_else(|| resolve_map_method(recv_ty, method))
        .or_else(|| resolve_container_method(recv_ty, method))
        .or_else(|| {
            matches!(method, "as_ref" | "deref" | "clone")
                .then(|| unwrap_smart_pointer_or_ref(recv_ty))
                .flatten()
        })
}

fn resolve_option_or_result_method(recv_ty: &str, method: &str) -> Option<String> {
    let inner = unwrap_option_or_result_ok_ext(recv_ty)?;
    if matches!(
        method,
        "unwrap"
            | "expect"
            | "unwrap_or"
            | "unwrap_or_default"
            | "unwrap_or_else"
            | "orElse"
            | "orElseGet"
            | "orElseThrow"
            | "get"
    ) {
        return Some(inner);
    }
    matches!(method, "as_ref" | "as_mut" | "cloned" | "copied" | "ok")
        .then(|| format!("Option<{inner}>"))
}

fn resolve_map_method(recv_ty: &str, method: &str) -> Option<String> {
    let val = braces_ir::unwrap_map_value_type(recv_ty)?;
    if matches!(method, "get" | "get_mut" | "remove" | "pop") {
        return Some(format!("Option<{val}>"));
    }
    if matches!(method, "values" | "into_values") {
        return Some(format!("Iterator<{val}>"));
    }
    (method == "getOrDefault").then_some(val)
}

fn resolve_container_method(recv_ty: &str, method: &str) -> Option<String> {
    let elem = unwrap_container_elem_ext(recv_ty)?;
    if matches!(
        method,
        "iter"
            | "into_iter"
            | "iter_mut"
            | "par_iter"
            | "into_par_iter"
            | "stream"
            | "values"
            | "copied"
            | "cloned"
            | "filter"
            | "take"
            | "skip"
            | "rev"
            | "inspect"
            | "peekable"
            | "fuse"
    ) {
        return Some(format!("Iterator<{elem}>"));
    }
    matches!(method, "first" | "last" | "pop" | "get").then(|| format!("Option<{elem}>"))
}

pub(crate) fn extract_closure_inferred_binding(
    env: &ScopedTypeEnv,
    closure: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Option<(String, String)> {
    if !matches!(
        closure.kind().as_ref(),
        "closure_expression"
            | "arrow_function"
            | "function_expression"
            | "lambda_expression"
            | "lambda"
            | "lambda_literal"
            | "anonymous_function"
    ) {
        return None;
    }
    let call = find_enclosing_call(closure)?;
    let (recv_node, method_name) = extract_method_call_parts(&call)?;
    if !HOF_COMBINATORS.contains(&method_name.as_str()) {
        return None;
    }
    let param_name = extract_first_unannotated_closure_param(closure, lang)?;
    for rty in env.resolve_expr_types(&recv_node, lang) {
        if let Some(elem) =
            unwrap_option_or_result_ok_ext(&rty).or_else(|| unwrap_container_elem_ext(&rty))
        {
            return Some((param_name, elem));
        }
    }
    None
}

pub(crate) fn unwrap_go_range_first_var(raw: &str) -> Option<String> {
    let clean = braces_ir::peel_transparent_type(raw);
    if let Some(elem) = braces_ir::unwrap_go_chan_elem_type(clean) {
        return Some(elem);
    }
    if let Some((key, _)) = braces_ir::unwrap_map_kv_types(clean) {
        return Some(key);
    }
    if is_go_int_type_name(clean) {
        return Some(clean.to_string());
    }
    if clean == "string" || unwrap_container_elem_ext(clean).is_some() {
        return Some("int".to_string());
    }
    None
}

pub(crate) fn unwrap_go_range_second_var(raw: &str) -> Option<String> {
    let clean = braces_ir::peel_transparent_type(raw);
    if let Some((_, val)) = braces_ir::unwrap_map_kv_types(clean) {
        return Some(val);
    }
    if clean == "string" {
        return Some("rune".to_string());
    }
    unwrap_container_elem_ext(clean)
}

fn is_go_int_type_name(s: &str) -> bool {
    matches!(
        s,
        "int"
            | "int8"
            | "int16"
            | "int32"
            | "int64"
            | "uint"
            | "uint8"
            | "uint16"
            | "uint32"
            | "uint64"
            | "uintptr"
            | "byte"
            | "rune"
    )
}

fn find_enclosing_call<'a>(
    closure: &Node<'a, StrDoc<BracesLang>>,
) -> Option<Node<'a, StrDoc<BracesLang>>> {
    let mut cur = closure.parent()?;
    for _ in 0..4 {
        if matches!(
            cur.kind().as_ref(),
            "call_expression" | "method_invocation" | "call"
        ) {
            return Some(cur);
        }
        cur = cur.parent()?;
    }
    None
}

fn extract_first_unannotated_closure_param(
    closure: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Option<String> {
    if lang == BracesLang::Kotlin && closure.kind() == "lambda_literal" {
        return extract_kotlin_lambda_param(closure);
    }
    if let Some(single) = closure.field("parameter") {
        let name = single.text().trim().to_string();
        return (!name.is_empty() && !name.contains(':')).then_some(name);
    }
    let params = closure.field("parameters").or_else(|| {
        closure
            .children()
            .find(|c| c.kind().contains("parameter"))
    })?;
    extract_first_param_ident(&params)
}

fn extract_first_param_ident(params: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    let first = params
        .children()
        .find(is_non_comment_named)?;
    let txt = first.text();
    let trimmed = txt.trim();
    if trimmed.contains(':') {
        return None;
    }
    let clean = braces_ir::peel_type_modifiers(trimmed);
    (!clean.is_empty() && clean.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .then(|| clean.to_string())
}

fn extract_kotlin_lambda_param(lambda: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    let Some(params) = lambda.children().find(|c| c.kind() == "lambda_parameters") else {
        return Some("it".to_string());
    };
    let first = params
        .children()
        .find(is_non_comment_named)?;
    if first.kind() != "variable_declaration" {
        return None;
    }
    if first
        .children()
        .any(|c| matches!(c.kind().as_ref(), "user_type" | "nullable_type"))
    {
        return None;
    }
    let id = first
        .children()
        .find(|c| c.kind() == "simple_identifier")?
        .text()
        .trim()
        .to_string();
    (!id.is_empty() && id != "_").then_some(id)
}

pub(crate) fn split_tuple_type_parts(raw: &str, _open: char, _close: char) -> Vec<String> {
    braces_ir::extract_tuple_element_types(raw).unwrap_or_default()
}
