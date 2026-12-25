use std::collections::BTreeMap;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;
use crate::type_infer::async_types::unwrap_async_output_type;

const FLOAT_CANDIDATES: &[&str] = &["f64", "f32"];
const INT_CANDIDATES: &[&str] = &["i64", "i32", "usize"];
const STR_CANDIDATES: &[&str] = &["&str", "str", "String"];
const BOOL_CANDIDATES: &[&str] = &["bool"];
const RUST_NUM_SUFFIXES: &[&str] = &["f64", "f32", "i64", "i32", "i16", "i8", "u64", "u32", "u16", "u8", "usize", "isize"];
const PY_BUILTIN_CTORS: &[(&str, &str)] = &[
    ("float", "float"),
    ("int", "int"),
    ("str", "str"),
    ("bool", "bool"),
    ("Decimal", "Decimal"),
    ("decimal.Decimal", "Decimal"),
];
const GO_BUILTIN_CONVS: &[&str] = &["float64", "float32", "int64", "int32", "int", "string", "bool"];

/// Infers candidate static types for an expression AST node from literals, casts, constructors, and local return types.
pub(crate) fn infer_expr_type(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    fn_returns: &BTreeMap<String, String>,
) -> Option<Vec<String>> {
    if let Some(lit) = infer_literal_types(node, lang) {
        return Some(lit);
    }
    infer_compound_expr_type(node, lang, fn_returns)
}

fn infer_compound_expr_type(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    fn_returns: &BTreeMap<String, String>,
) -> Option<Vec<String>> {
    match node.kind().as_ref() {
        "parenthesized_expression" | "unary_expression" | "negative_expression" => node
            .children()
            .find(is_non_comment_named)
            .and_then(|c| infer_expr_type(&c, lang, fn_returns))
            .map(|tys| unbox_java_numeric_types(lang, tys)),
        "update_expression" => node
            .children()
            .find(is_non_comment_named)
            .and_then(|c| infer_expr_type(&c, lang, fn_returns))
            .map(|tys| unbox_java_numeric_types(lang, tys)),
        "binary_expression"
        | "binary_operator"
        | "additive_expression"
        | "multiplicative_expression" => infer_binary_expr_type(node, lang, fn_returns),
        "await_expression" | "await" => infer_await_type(node, lang, fn_returns),
        "boolean_operator" => Some(infer_fallback_or_bool(node, lang, fn_returns)),
        "comparison_operator"
        | "comparison_expression"
        | "conjunction_expression"
        | "disjunction_expression" => Some(str_vec(lang_bool_candidates(lang))),
        other => infer_ctor_or_call_expr(other, node, lang, fn_returns),
    }
}

fn infer_ctor_or_call_expr(
    kind: &str,
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    fn_returns: &BTreeMap<String, String>,
) -> Option<Vec<String>> {
    match kind {
        "type_cast_expression" | "as_expression" | "cast_expression" => infer_cast_type(node),
        "object_creation_expression" | "new_expression" => infer_new_expr_type(node),
        "struct_expression" | "composite_literal" => infer_struct_literal_type(node),
        "call_expression" | "call" | "method_invocation" => infer_call_type(node, lang, fn_returns),
        _ => None,
    }
}

fn infer_fallback_or_bool(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    fn_returns: &BTreeMap<String, String>,
) -> Vec<String> {
    let op = node
        .field("operator")
        .map(|n| n.text().trim().to_string())
        .unwrap_or_default();
    if !matches!(op.as_str(), "or" | "??" | "||") {
        return str_vec(lang_bool_candidates(lang));
    }
    let union = collect_fallback_branch_types(node, lang, fn_returns);
    if union.is_empty() {
        str_vec(lang_bool_candidates(lang))
    } else {
        union
    }
}

fn collect_fallback_branch_types(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    fn_returns: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut union = Vec::new();
    for field in ["left", "right"] {
        let Some(child) = node.field(field) else {
            continue;
        };
        for ty in infer_expr_type(&child, lang, fn_returns).unwrap_or_default() {
            if !union.contains(&ty) {
                union.push(ty);
            }
        }
    }
    union
}

fn infer_await_type(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    fn_returns: &BTreeMap<String, String>,
) -> Option<Vec<String>> {
    let operand = node
        .field("argument")
        .or_else(|| node.field("value"))
        .or_else(|| node.children().find(is_non_comment_named))?;
    let tys = infer_expr_type(&operand, lang, fn_returns)?;
    let out: Vec<String> = tys
        .into_iter()
        .map(|ty| unwrap_async_output_type(&ty))
        .filter(|ty| !ty.is_empty())
        .collect();
    (!out.is_empty()).then_some(out)
}

fn infer_literal_types(node: &Node<'_, StrDoc<BracesLang>>, lang: BracesLang) -> Option<Vec<String>> {
    let raw = node.text();
    let trimmed = raw.trim();
    match node.kind().as_ref() {
        "decimal_floating_point_literal" | "float_literal" | "float" | "real_literal" => {
            Some(numeric_or_suffix(trimmed, lang_float_candidates(lang)))
        }
        "decimal_integer_literal" | "integer_literal" | "integer" | "int_literal" => {
            Some(numeric_or_suffix(trimmed, lang_int_candidates(lang)))
        }
        "number" => Some(str_vec(if trimmed.contains('.') {
            lang_float_candidates(lang)
        } else {
            lang_int_candidates(lang)
        })),
        "string_literal"
        | "line_string_literal"
        | "multi_line_string_literal"
        | "string"
        | "interpreted_string_literal"
        | "raw_string_literal" => Some(str_vec(lang_str_candidates(lang))),
        "true" | "false" | "boolean_literal" => Some(str_vec(lang_bool_candidates(lang))),
        _ => None,
    }
}

pub(crate) fn lang_float_candidates(lang: BracesLang) -> &'static [&'static str] {
    match lang {
        BracesLang::Rust => &["f64", "f32"],
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => &["number"],
        BracesLang::Python => &["float"],
        BracesLang::Go => &["float64", "float32"],
        BracesLang::Java => &["double", "float"],
        BracesLang::Kotlin => &["Double", "Float"],
        _ => FLOAT_CANDIDATES,
    }
}

pub(crate) fn lang_int_candidates(lang: BracesLang) -> &'static [&'static str] {
    match lang {
        BracesLang::Rust => &["i64", "i32", "usize", "u64", "u32"],
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => &["number"],
        BracesLang::Python => &["int"],
        BracesLang::Go => &["int", "int64", "int32"],
        BracesLang::Java => &["int", "long"],
        BracesLang::Kotlin => &["Int", "Long"],
        _ => INT_CANDIDATES,
    }
}

pub(crate) fn lang_str_candidates(lang: BracesLang) -> &'static [&'static str] {
    match lang {
        BracesLang::Rust => &["&str", "str", "String"],
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript | BracesLang::Go => {
            &["string"]
        }
        BracesLang::Python => &["str"],
        BracesLang::Java | BracesLang::Kotlin => &["String"],
        _ => STR_CANDIDATES,
    }
}

pub(crate) fn lang_bool_candidates(lang: BracesLang) -> &'static [&'static str] {
    match lang {
        BracesLang::Rust | BracesLang::Python | BracesLang::Go => &["bool"],
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript | BracesLang::Java => {
            &["boolean"]
        }
        BracesLang::Kotlin => &["Boolean"],
        _ => BOOL_CANDIDATES,
    }
}

/// Maps Java boxed numeric wrapper types to their JLS unboxed primitive equivalents.
pub(crate) fn unbox_java_numeric_types(lang: BracesLang, types: Vec<String>) -> Vec<String> {
    if lang != BracesLang::Java {
        return types;
    }
    let mut out = Vec::with_capacity(types.len());
    for ty in types {
        let mapped = map_java_boxed_numeric(ty.trim()).map_or(ty, ToString::to_string);
        if !out.contains(&mapped) {
            out.push(mapped);
        }
    }
    out
}

fn map_java_boxed_numeric(ty: &str) -> Option<&'static str> {
    match ty {
        "Integer" | "java.lang.Integer" | "Short" | "java.lang.Short" | "Byte"
        | "java.lang.Byte" | "Character" | "java.lang.Character" => Some("int"),
        "Long" | "java.lang.Long" => Some("long"),
        "Double" | "java.lang.Double" => Some("double"),
        "Float" | "java.lang.Float" => Some("float"),
        _ => None,
    }
}

pub(crate) fn is_java_string_concat(
    lang: BracesLang,
    op: Option<&str>,
    lhs: Option<&[String]>,
    rhs: Option<&[String]>,
) -> bool {
    if lang != BracesLang::Java || op != Some("+") {
        return false;
    }
    let has_str = |list: Option<&[String]>| {
        list.is_some_and(|v| v.iter().any(|t| matches!(t.trim(), "String" | "java.lang.String")))
    };
    has_str(lhs) || has_str(rhs)
}

fn numeric_or_suffix(lit: &str, fallback: &[&str]) -> Vec<String> {
    if let Some(&suf) = RUST_NUM_SUFFIXES.iter().find(|suf| lit.ends_with(*suf)) {
        vec![suf.to_string()]
    } else {
        str_vec(fallback)
    }
}

fn infer_binary_expr_type(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    fn_returns: &BTreeMap<String, String>,
) -> Option<Vec<String>> {
    let op_str = node.field("operator").map(|o| o.text().trim().to_string());
    if let Some(op) = op_str.as_deref()
        && matches!(op, "==" | "!=" | "<" | "<=" | ">" | ">=" | "&&" | "||")
    {
        return Some(str_vec(lang_bool_candidates(lang)));
    }
    let (lhs_node, rhs_node) = extract_binary_operands(node);
    let lhs = lhs_node.and_then(|l| infer_expr_type(&l, lang, fn_returns));
    let rhs = rhs_node.and_then(|r| infer_expr_type(&r, lang, fn_returns));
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

type OptAstNode<'a> = Option<Node<'a, StrDoc<BracesLang>>>;

pub(crate) fn extract_binary_operands<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
) -> (OptAstNode<'a>, OptAstNode<'a>) {
    if let (Some(l), Some(r)) = (node.field("left"), node.field("right")) {
        return (Some(l), Some(r));
    }
    let mut named = node.children().filter(is_non_comment_named);
    (named.next(), named.next())
}

fn infer_cast_type(node: &Node<'_, StrDoc<BracesLang>>) -> Option<Vec<String>> {
    let clean = node.field("type")?.text().trim().to_string();
    (!clean.is_empty()).then(|| vec![clean])
}

fn infer_new_expr_type(node: &Node<'_, StrDoc<BracesLang>>) -> Option<Vec<String>> {
    let ty = node.field("type").or_else(|| node.field("constructor"))?;
    let raw = ty.text();
    let trimmed = raw.trim().trim_end_matches("<>").trim();
    let clean = braces_ir::unwrap_smart_pointer_or_ref(trimmed)
        .unwrap_or_else(|| trimmed.to_string());
    let clean = clean.trim().to_string();
    (!clean.is_empty()).then(|| vec![clean])
}

fn infer_struct_literal_type(node: &Node<'_, StrDoc<BracesLang>>) -> Option<Vec<String>> {
    let ty_node = node.field("name").or_else(|| node.field("type"))?;
    let raw = ty_node.text();
    let clean = braces_ir::strip_type_wrappers_keep_path(raw.trim()).trim();
    (!clean.is_empty()).then(|| vec![clean.to_string()])
}

fn infer_call_type(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    fn_returns: &BTreeMap<String, String>,
) -> Option<Vec<String>> {
    let callee = node
        .field("function")
        .or_else(|| node.field("name"))
        .or_else(|| node.children().find(is_non_comment_named))
        .map(|n| n.text().trim().to_string())?;
    if let Some(ret) = fn_returns.get(&callee) {
        return Some(vec![ret.clone()]);
    }
    let leaf = callee.rsplit(['.', ':']).next().unwrap_or(&callee);
    if let Some(ret) = fn_returns.get(leaf) {
        return Some(vec![ret.clone()]);
    }
    infer_builtin_constructor_call(&callee, lang)
}

fn infer_builtin_constructor_call(callee: &str, lang: BracesLang) -> Option<Vec<String>> {
    if let Some((ty_head, method)) = callee.rsplit_once("::")
        && matches!(method, "new" | "from" | "default" | "with_capacity")
    {
        return Some(vec![ty_head.trim().to_string()]);
    }
    if callee.ends_with(".to_string") || callee.ends_with(".to_owned") {
        return Some(vec!["String".to_string()]);
    }
    if callee.starts_with("BigDecimal.") {
        return Some(vec!["BigDecimal".to_string()]);
    }
    infer_lang_builtin_conv(callee, lang)
}

fn infer_lang_builtin_conv(callee: &str, lang: BracesLang) -> Option<Vec<String>> {
    if lang == BracesLang::Python {
        return PY_BUILTIN_CTORS
            .iter()
            .find(|(k, _)| *k == callee)
            .map(|(_, ty)| vec![(*ty).to_string()]);
    }
    if lang == BracesLang::Go && GO_BUILTIN_CONVS.contains(&callee) {
        return Some(vec![callee.to_string()]);
    }
    None
}

pub(crate) fn is_float_candidates(types: &[String]) -> bool {
    types.iter().any(|t| {
        matches!(
            t.as_str(),
            "f64" | "f32" | "double" | "float" | "Double" | "Float" | "float64" | "float32" | "number"
        )
    })
}

pub(crate) fn extract_go_result_type(ret_node: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    if ret_node.kind() != "parameter_list" {
        let raw = ret_node.text().trim().to_string();
        return (!raw.is_empty()).then_some(raw);
    }
    let mut types = Vec::new();
    for param in ret_node.children().filter(|c| c.kind() == "parameter_declaration") {
        let Some(ty_node) = param.field("type") else { continue };
        let ty = ty_node.text().trim().to_string();
        if ty.is_empty() { continue; }
        let count = param.children().filter(|c| c.kind() == "identifier").count().max(1);
        for _ in 0..count {
            types.push(ty.clone());
        }
    }
    match types.len() {
        0 => None,
        1 => types.into_iter().next(),
        _ => Some(format!("({})", types.join(", "))),
    }
}

pub(crate) fn strip_go_named_tuple_part(part: &str) -> &str {
    let trimmed = part.trim();
    if let Some((lhs, rhs)) = trimmed.split_once(char::is_whitespace)
        && !lhs.starts_with(['*', '[', '(', '<'])
        && !matches!(lhs, "map" | "chan" | "func" | "struct" | "interface")
    {
        return rhs.trim();
    }
    trimmed
}

pub(crate) fn extract_kotlin_ext_receiver(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Option<String> {
    if lang != BracesLang::Kotlin || node.kind() != "function_declaration" {
        return None;
    }
    let recv = node.children().find(|c| c.kind() == "receiver_type")?;
    let raw = recv.text();
    let leaf = braces_ir::strip_type_wrappers_to_leaf(raw.trim().trim_end_matches('?'));
    (!leaf.is_empty()).then(|| leaf.to_string())
}

pub(crate) fn str_vec(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

pub(crate) fn extract_kotlin_fn_return(node: &Node<'_, StrDoc<BracesLang>>) -> Option<(String, String)> {
    let name = node
        .children()
        .find(|c| c.kind() == "simple_identifier")?
        .text()
        .trim()
        .to_string();
    let ty_node = node.children().find(|c| {
        matches!(
            c.kind().as_ref(),
            "user_type" | "nullable_type" | "parenthesized_type" | "not_nullable_type"
        )
    })?;
    let ty = crate::jvm_modifiers::clean_jvm_type_text(&ty_node);
    (!name.is_empty() && !ty.is_empty()).then_some((name, ty))
}

pub(crate) fn extract_kotlin_property_rhs<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
) -> Option<Node<'a, StrDoc<BracesLang>>> {
    let mut saw_eq = false;
    for child in node.children() {
        if child.text().trim() == "=" {
            saw_eq = true;
            continue;
        }
        if saw_eq && is_non_comment_named(&child) {
            return Some(child);
        }
    }
    None
}
