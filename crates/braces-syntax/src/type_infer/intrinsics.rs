use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;
use crate::expr_infer::{is_float_candidates, lang_float_candidates, str_vec};

use super::ScopedTypeEnv;
use super::generics::unwrap_container_elem_ext;

const ENDOMORPHIC_NUMERIC_METHODS: &[&str] = &[
    "abs", "round", "floor", "ceil", "trunc", "fract", "clamp", "min", "max", "sqrt", "exp", "ln",
    "log2", "log10", "powi", "powf", "signum", "copysign", "sin", "cos", "tan", "cbrt", "recip",
    "abs_diff", "saturating_add", "saturating_sub", "saturating_mul", "wrapping_add",
    "wrapping_sub", "wrapping_mul",
];

const NUMERIC_RECEIVER_TYPES: &[&str] = &[
    "f32", "f64", "i8", "i16", "i32", "i64", "i128", "isize", "u8", "u16", "u32", "u64", "u128",
    "usize", "Decimal", "BigDecimal", "double", "float", "Double", "Float", "int", "long", "Int",
    "Long", "Integer", "float32", "float64", "int32", "int64", "number",
];

const GO_MATH_FUNCS: &[&str] = &[
    "Abs", "Round", "RoundToEven", "Floor", "Ceil", "Trunc", "Min", "Max", "Sqrt", "Cbrt", "Exp",
    "Exp2", "Log", "Log2", "Log10", "Pow", "Sin", "Cos", "Tan", "Mod", "Hypot", "Copysign", "Dim",
    "FMA", "Remainder",
];

const JVM_JS_MATH_FLOAT_METHODS: &[&str] = &[
    "sqrt", "exp", "log", "log10", "log2", "pow", "sin", "cos", "tan", "floor", "ceil", "trunc",
    "rint", "cbrt", "hypot", "signum", "sign", "fma", "ulp",
];

const JVM_JS_MATH_ARG_PRESERVING: &[&str] = &["abs", "min", "max", "clamp", "round"];

const PYTHON_MATH_FLOAT_FUNCS: &[&str] = &[
    "sqrt", "exp", "log", "log2", "log10", "pow", "sin", "cos", "tan", "fabs", "fsum", "hypot",
    "copysign", "fmod",
];

/// Resolves endomorphic numeric methods and container reduction methods (`Iterator<T>::sum() -> T`).
pub(super) fn resolve_intrinsic_method_call(recv_ty: &str, method: &str) -> Option<String> {
    if matches!(method, "sum" | "product")
        && let Some(elem) = unwrap_container_elem_ext(recv_ty)
    {
        return Some(elem);
    }
    if ENDOMORPHIC_NUMERIC_METHODS.contains(&method) {
        let short = braces_ir::strip_type_wrappers_to_leaf(recv_ty);
        if NUMERIC_RECEIVER_TYPES.contains(&short) {
            return Some(short.to_string());
        }
    }
    if recv_ty.trim().trim_start_matches('*') == "time.Time"
        && matches!(
            method,
            "UTC" | "Local" | "In" | "Add" | "AddDate" | "Round" | "Truncate"
        )
    {
        return Some("time.Time".to_string());
    }
    None
}

/// Module and method name pair for static math call resolution.
#[derive(Clone, Copy)]
pub(super) struct StaticMathTarget<'a> {
    pub module: &'a str,
    pub method: &'a str,
}

/// Resolves static math calls (`Math.*`, Go `math.*`, Python `math.*`).
pub(super) fn resolve_static_math_call(
    env: &ScopedTypeEnv,
    call_node: &Node<'_, StrDoc<BracesLang>>,
    target: StaticMathTarget<'_>,
    lang: BracesLang,
    depth: u8,
) -> Option<Vec<String>> {
    let recv_name = target.module;
    let method = target.method;
    match lang {
        BracesLang::Go if recv_name == "math" => resolve_go_math_call(method),
        BracesLang::Go if recv_name == "time" => resolve_go_time_call(method),
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript
            if recv_name == "Math" =>
        {
            is_js_ts_math_method(method).then(|| str_vec(lang_float_candidates(lang)))
        }
        BracesLang::Java | BracesLang::Kotlin if recv_name == "Math" => {
            resolve_jvm_math_call(env, call_node, method, lang, depth)
        }
        BracesLang::Python if recv_name == "math" => resolve_python_math_module(method),
        _ => None,
    }
}

fn resolve_go_math_call(method: &str) -> Option<Vec<String>> {
    GO_MATH_FUNCS
        .contains(&method)
        .then(|| str_vec(lang_float_candidates(BracesLang::Go)))
}

fn resolve_go_time_call(method: &str) -> Option<Vec<String>> {
    matches!(
        method,
        "Now" | "Date" | "Unix" | "UnixMilli" | "UnixMicro" | "Parse" | "ParseInLocation"
    )
    .then(|| vec!["time.Time".to_string()])
}

fn is_js_ts_math_method(method: &str) -> bool {
    JVM_JS_MATH_FLOAT_METHODS.contains(&method) || JVM_JS_MATH_ARG_PRESERVING.contains(&method)
}

fn resolve_python_math_module(method: &str) -> Option<Vec<String>> {
    if PYTHON_MATH_FLOAT_FUNCS.contains(&method) {
        Some(str_vec(lang_float_candidates(BracesLang::Python)))
    } else if matches!(method, "floor" | "ceil" | "trunc") {
        Some(vec!["int".to_string()])
    } else {
        None
    }
}

/// Resolves Python/Kotlin free math calls (`abs`, `round`, `min`, `max`, `sum`).
pub(super) fn resolve_free_math_call(
    env: &ScopedTypeEnv,
    call_node: &Node<'_, StrDoc<BracesLang>>,
    callee: &str,
    lang: BracesLang,
    depth: u8,
) -> Option<Vec<String>> {
    if lang == BracesLang::Python {
        return resolve_python_builtin_math(env, call_node, callee, depth);
    }
    if lang == BracesLang::Kotlin
        && matches!(
            callee,
            "abs" | "round" | "floor" | "ceil" | "sqrt" | "min" | "max"
        )
    {
        return resolve_jvm_math_call(env, call_node, callee, lang, depth);
    }
    None
}

fn resolve_jvm_math_call(
    env: &ScopedTypeEnv,
    call_node: &Node<'_, StrDoc<BracesLang>>,
    method: &str,
    lang: BracesLang,
    depth: u8,
) -> Option<Vec<String>> {
    if JVM_JS_MATH_ARG_PRESERVING.contains(&method) {
        let args = extract_call_arg_nodes(call_node);
        return resolve_arg_list_numeric(env, &args, lang, depth)
            .or_else(|| Some(str_vec(lang_float_candidates(lang))));
    }
    JVM_JS_MATH_FLOAT_METHODS
        .contains(&method)
        .then(|| str_vec(lang_float_candidates(lang)))
}

fn resolve_python_builtin_math(
    env: &ScopedTypeEnv,
    call_node: &Node<'_, StrDoc<BracesLang>>,
    callee: &str,
    depth: u8,
) -> Option<Vec<String>> {
    let args = extract_call_arg_nodes(call_node);
    match callee {
        "abs" | "round" => {
            let tys = env.resolve_expr_types_bounded(args.first()?, BracesLang::Python, depth + 1);
            (!tys.is_empty()).then_some(tys)
        }
        "min" | "max" if args.len() == 1 => {
            let tys = env.resolve_expr_types_bounded(&args[0], BracesLang::Python, depth + 1);
            let unwrapped: Vec<String> = tys
                .iter()
                .filter_map(|t| unwrap_container_elem_ext(t))
                .collect();
            if unwrapped.is_empty() {
                (!tys.is_empty()).then_some(tys)
            } else {
                Some(unwrapped)
            }
        }
        "min" | "max" => resolve_arg_list_numeric(env, &args, BracesLang::Python, depth),
        "sum" => resolve_python_sum(env, &args, depth),
        _ => None,
    }
}

fn resolve_python_sum(
    env: &ScopedTypeEnv,
    args: &[Node<'_, StrDoc<BracesLang>>],
    depth: u8,
) -> Option<Vec<String>> {
    let container_tys =
        env.resolve_expr_types_bounded(args.first()?, BracesLang::Python, depth + 1);
    let elems: Vec<String> = container_tys
        .iter()
        .filter_map(|t| unwrap_container_elem_ext(t))
        .collect();
    if !elems.is_empty() {
        return Some(elems);
    }
    let start = args.get(1)?;
    let tys = env.resolve_expr_types_bounded(start, BracesLang::Python, depth + 1);
    (!tys.is_empty()).then_some(tys)
}

fn resolve_arg_list_numeric(
    env: &ScopedTypeEnv,
    args: &[Node<'_, StrDoc<BracesLang>>],
    lang: BracesLang,
    depth: u8,
) -> Option<Vec<String>> {
    let mut first_non_empty = None;
    for arg in args {
        let tys = env.resolve_expr_types_bounded(arg, lang, depth + 1);
        if is_float_candidates(&tys) {
            return Some(str_vec(lang_float_candidates(lang)));
        }
        if first_non_empty.is_none() && !tys.is_empty() {
            first_non_empty = Some(tys);
        }
    }
    first_non_empty
}

fn extract_call_arg_nodes<'a>(
    call_node: &Node<'a, StrDoc<BracesLang>>,
) -> Vec<Node<'a, StrDoc<BracesLang>>> {
    let Some(args_node) = call_node
        .field("arguments")
        .or_else(|| {
            call_node
                .children()
                .find(|c| c.kind() == "call_suffix")
                .and_then(|s| s.children().find(|c| c.kind() == "value_arguments"))
        })
        .or_else(|| call_node.children().find(|c| c.kind().contains("argument")))
    else {
        return Vec::new();
    };
    args_node
        .children()
        .filter(is_non_comment_named)
        .map(|c| {
            if c.kind() == "value_argument" {
                let inner = c
                    .children()
                    .filter(is_non_comment_named)
                    .last();
                inner.unwrap_or(c)
            } else {
                c
            }
        })
        .collect()
}
