use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;
use crate::jvm_modifiers::{has_jvm_annotation_any, has_jvm_modifier_any};

use super::shallow_tail::{call_has_closure_or_trailing_lambda, eval_shallow_stmts};

const LOG_MACRO_NAMES: &[&str] = &[
    "trace", "debug", "info", "warn", "error", "println", "eprintln", "print", "eprint",
];

const LOG_RECEIVER_PREFIXES: &[&str] = &[
    "log::",
    "tracing::",
    "tracing::event",
    "logger.",
    "log.",
    "logging.",
    "console.",
    "slog.",
    "zap.",
    "fmt.Print",
    "LOG.",
    "LOGGER.",
];

const LOCK_OR_TX_METHODS: &[&str] = &[
    "lock",
    "try_lock",
    "read",
    "try_read",
    "write",
    "try_write",
    "begin",
    "begin_tx",
    "begin_transaction",
    "transaction",
    "with_transaction",
];

const PANIC_MACRO_NAMES: &[&str] = &[
    "panic",
    "unreachable",
    "unimplemented",
    "todo",
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
];

const EXCLUDED_EFFECT_KINDS: &[&str] = &[
    "try_expression",
    "throw_statement",
    "throw_expression",
    "raise_statement",
    "synchronized_statement",
    "with_statement",
    "try_with_resources_statement",
    "defer_statement",
    "global_statement",
    "nonlocal_statement",
    "compound_assignment_expr",
    "augmented_assignment",
    "update_expression",
    "inc_statement",
    "dec_statement",
    "delete_statement",
];

/// Precise control-flow shallow wrapper detector: `cyclomatic == 1`, `1..=4` effective statements,
/// no error/panic/lock/tx/RAII/mutation side effects, not a trait impl or override, single core
/// downstream call, and single-pass symbolic passthrough arguments meeting `ratio`.
pub(crate) fn check_shallow_wrapper(
    fn_node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    cyclomatic: u32,
    param_names: &[String],
    ratio: f64,
) -> bool {
    if cyclomatic != 1 || param_names.is_empty() || is_trait_or_override_method(fn_node, lang) {
        return false;
    }
    let Some(body) = find_fn_body(fn_node) else {
        return false;
    };
    if body_has_excluded_effect(&body, lang) {
        return false;
    }
    let stmts = collect_effective_stmts(&body);
    if stmts.is_empty() || stmts.len() > 4 {
        return false;
    }
    let core_calls = collect_all_core_calls(&stmts);
    if core_calls.len() != 1 || call_has_closure_or_trailing_lambda(&core_calls[0]) {
        return false;
    }
    let Some(matched_count) = eval_shallow_stmts(&stmts, &core_calls[0], lang, param_names) else {
        return false;
    };
    let total = u32::try_from(param_names.len()).unwrap_or(1);
    let matched = u32::try_from(matched_count).unwrap_or(0);
    (f64::from(matched) / f64::from(total)) >= ratio
}

fn is_block_container_kind(kind: &str) -> bool {
    matches!(
        kind,
        "function_body" | "block" | "statement_block" | "statements" | "statement_list"
    )
}

fn collect_effective_stmts<'a>(
    body: &Node<'a, StrDoc<BracesLang>>,
) -> Vec<Node<'a, StrDoc<BracesLang>>> {
    if !is_block_container_kind(body.kind().as_ref()) {
        return if is_logging_or_tracing_stmt(body) {
            Vec::new()
        } else {
            vec![body.clone()]
        };
    }
    let container = unwrap_nested_block(body);
    container
        .children()
        .filter(|c| is_effective_stmt(c))
        .collect()
}

fn unwrap_nested_block<'a>(body: &Node<'a, StrDoc<BracesLang>>) -> Node<'a, StrDoc<BracesLang>> {
    let mut container = body.clone();
    for _ in 0..4 {
        let next = {
            let mut iter = container
                .children()
                .filter(is_non_comment_named);
            iter.next().filter(|first| {
                iter.next().is_none() && is_block_container_kind(first.kind().as_ref())
            })
        };
        if let Some(inner) = next {
            container = inner;
        } else {
            break;
        }
    }
    container
}

fn is_effective_stmt(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    is_non_comment_named(node)
        && !is_docstring_expr(node)
        && !is_logging_or_tracing_stmt(node)
}

fn collect_all_core_calls<'a>(
    stmts: &[Node<'a, StrDoc<BracesLang>>],
) -> Vec<Node<'a, StrDoc<BracesLang>>> {
    let mut core_calls = Vec::new();
    for stmt in stmts {
        collect_core_calls(stmt, &mut core_calls);
    }
    core_calls
}

fn find_fn_body<'a>(
    fn_node: &Node<'a, StrDoc<BracesLang>>,
) -> Option<Node<'a, StrDoc<BracesLang>>> {
    fn_node
        .field("body")
        .or_else(|| fn_node.children().find(|c| c.kind() == "function_body"))
}

fn is_trait_or_override_method(fn_node: &Node<'_, StrDoc<BracesLang>>, lang: BracesLang) -> bool {
    match lang {
        BracesLang::Rust => fn_node
            .ancestors()
            .find(|a| a.kind() == "impl_item")
            .is_some_and(|imp| imp.field("trait").is_some()),
        BracesLang::Java => has_jvm_annotation_any(fn_node, &["Override"]),
        BracesLang::Kotlin => has_jvm_modifier_any(fn_node, &["override"]),
        _ => false,
    }
}

fn body_has_excluded_effect(body: &Node<'_, StrDoc<BracesLang>>, lang: BracesLang) -> bool {
    for node in body.dfs() {
        let kind = node.kind();
        if EXCLUDED_EFFECT_KINDS.contains(&kind.as_ref())
            || has_lang_specific_effect(&node, kind.as_ref(), lang)
        {
            return true;
        }
        if kind == "macro_invocation" && is_panic_macro(&node) {
            return true;
        }
        if is_call_kind(kind.as_ref()) && is_excluded_call(&node, lang) {
            return true;
        }
    }
    false
}

fn has_lang_specific_effect(
    node: &Node<'_, StrDoc<BracesLang>>,
    kind: &str,
    lang: BracesLang,
) -> bool {
    if kind == "lexical_declaration" {
        let txt = node.text();
        let t = txt.trim_start();
        return t.starts_with("using ") || t.starts_with("await using ");
    }
    if kind == "jump_expression" {
        return node.text().trim_start().starts_with("throw");
    }
    if kind == "unary_expression" {
        return node
            .field("operator")
            .is_some_and(|op| op.text().trim() == "delete");
    }
    if kind == "assignment_statement" && lang == BracesLang::Go {
        return has_compound_assign_op(node);
    }
    if lang == BracesLang::Kotlin && matches!(kind, "assignment" | "postfix_expression" | "prefix_expression") {
        return has_compound_assign_op(node) || has_inc_dec_op(node);
    }
    false
}

fn has_compound_assign_op(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    node.children().any(|c| {
        !c.is_named()
            && matches!(
                c.text().trim(),
                "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | "<<=" | ">>=" | "&^="
            )
    })
}

fn has_inc_dec_op(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    node.children()
        .any(|c| !c.is_named() && matches!(c.text().trim(), "++" | "--"))
}

fn is_panic_macro(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(mac) = node.field("macro") else {
        return false;
    };
    let txt = mac.text();
    let leaf = txt.trim().rsplit("::").next().unwrap_or(txt.trim());
    PANIC_MACRO_NAMES.contains(&leaf)
}

fn is_excluded_call(call: &Node<'_, StrDoc<BracesLang>>, lang: BracesLang) -> bool {
    if lang == BracesLang::Go
        && call
            .field("function")
            .is_some_and(|f| f.text().trim() == "panic")
    {
        return true;
    }
    if lang == BracesLang::Kotlin
        && extract_shallow_callee(call)
            .is_some_and(|f| matches!(f.text().trim(), "error" | "TODO"))
    {
        return true;
    }
    extract_call_method_name(call).is_some_and(|m| LOCK_OR_TX_METHODS.contains(&m.as_str()))
        && (extract_top_level_arg_nodes(call).is_empty()
            || call_has_closure_or_trailing_lambda(call))
}

fn is_docstring_expr(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    node.kind() == "expression_statement"
        && node
            .children()
            .next()
            .is_some_and(|c| c.kind() == "string")
}

fn is_logging_or_tracing_stmt(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let raw = node.text();
    let trimmed = raw.trim();
    if LOG_RECEIVER_PREFIXES.iter().any(|p| trimmed.starts_with(p)) {
        return true;
    }
    if let Some(mac) = find_direct_macro(node)
        && let Some(name_node) = mac.field("macro")
    {
        let txt = name_node.text();
        let leaf = txt.trim().rsplit("::").next().unwrap_or(txt.trim());
        return LOG_MACRO_NAMES.contains(&leaf);
    }
    false
}

fn find_direct_macro<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
) -> Option<Node<'a, StrDoc<BracesLang>>> {
    if node.kind() == "macro_invocation" {
        return Some(node.clone());
    }
    node.children().find(|c| c.kind() == "macro_invocation")
}

fn collect_core_calls<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
    out: &mut Vec<Node<'a, StrDoc<BracesLang>>>,
) {
    if is_call_kind(node.kind().as_ref()) {
        collect_call_node_nested(node, out);
        return;
    }
    for child in node
        .children()
        .filter(is_non_comment_named)
    {
        collect_core_calls(&child, out);
    }
}

fn collect_call_node_nested<'a>(
    call: &Node<'a, StrDoc<BracesLang>>,
    out: &mut Vec<Node<'a, StrDoc<BracesLang>>>,
) {
    if is_simple_arg_transform(call) {
        return;
    }
    if !is_logging_or_tracing_stmt(call) {
        out.push(call.clone());
    }
    if let Some(func) = extract_shallow_callee(call).or_else(|| call.field("object")) {
        collect_core_calls(&func, out);
    }
    for arg in extract_top_level_arg_nodes(call) {
        if !is_simple_arg_transform(&arg) {
            collect_core_calls(&arg, out);
        }
    }
    if let Some(lambda) = call
        .children()
        .find(|c| c.kind() == "call_suffix")
        .and_then(|s| s.children().find(|c| c.kind() == "annotated_lambda"))
    {
        collect_core_calls(&lambda, out);
    }
}

fn is_simple_arg_transform(arg: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let raw = arg.text();
    let mut t = peel_balanced_outer_parens(raw.trim());
    for prefix in ["&mut ", "&", "*"] {
        if let Some(rest) = t.strip_prefix(prefix) {
            t = peel_balanced_outer_parens(rest.trim());
        }
    }
    let base = t
        .strip_suffix(".clone()")
        .or_else(|| t.strip_suffix(".as_str()"));
    base.is_some_and(|b| {
        let clean = peel_balanced_outer_parens(b.trim());
        !clean.is_empty() && clean.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

fn peel_balanced_outer_parens(mut s: &str) -> &str {
    while let Some(inner) = s.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
        s = inner.trim();
    }
    s
}

pub(super) fn extract_top_level_arg_nodes<'a>(
    call_node: &Node<'a, StrDoc<BracesLang>>,
) -> Vec<Node<'a, StrDoc<BracesLang>>> {
    let Some(args) = call_node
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
    args.children()
        .filter(is_non_comment_named)
        .map(unwrap_arg_wrapper)
        .collect()
}

fn unwrap_arg_wrapper(arg: Node<'_, StrDoc<BracesLang>>) -> Node<'_, StrDoc<BracesLang>> {
    match arg.kind().as_ref() {
        "keyword_argument" => {
            let val = arg.field("value");
            val.unwrap_or(arg)
        }
        "value_argument" => {
            let inner = arg
                .children()
                .filter(is_non_comment_named)
                .last();
            inner.unwrap_or(arg)
        }
        _ => arg,
    }
}

pub(super) fn extract_shallow_callee<'a>(
    call: &Node<'a, StrDoc<BracesLang>>,
) -> Option<Node<'a, StrDoc<BracesLang>>> {
    call.field("function").or_else(|| {
        (call.kind() == "call_expression")
            .then(|| {
                call.children().find(|c| {
                    is_non_comment_named(c) && c.kind() != "call_suffix"
                })
            })
            .flatten()
    })
}

pub(super) fn extract_call_receiver_node<'a>(
    call: &Node<'a, StrDoc<BracesLang>>,
) -> Option<Node<'a, StrDoc<BracesLang>>> {
    if call.kind() == "method_invocation" {
        return call.field("object");
    }
    let func = extract_shallow_callee(call)?;
    match func.kind().as_ref() {
        "field_expression" => func.field("value"),
        "member_expression" | "attribute" => func.field("object"),
        "selector_expression" => func.field("operand"),
        "navigation_expression" => func
            .children()
            .find(|c| is_non_comment_named(c) && c.kind() != "navigation_suffix"),
        _ => None,
    }
}

fn extract_call_method_name(call: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    if call.kind() == "method_invocation" {
        return call.field("name").map(|n| n.text().trim().to_string());
    }
    let func = extract_shallow_callee(call)?;
    if func.kind() == "navigation_expression" {
        return func
            .children()
            .filter(|c| c.kind() == "navigation_suffix")
            .last()
            .and_then(|s| s.children().find(|c| c.kind() == "simple_identifier"))
            .map(|n| n.text().trim().to_string());
    }
    let prop = func
        .field("field")
        .or_else(|| func.field("property"))
        .or_else(|| func.field("attribute"))?;
    Some(prop.text().trim().to_string())
}

fn is_call_kind(kind: &str) -> bool {
    matches!(kind, "call" | "call_expression" | "method_invocation")
}
