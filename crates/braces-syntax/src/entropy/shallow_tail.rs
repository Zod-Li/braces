use std::collections::BTreeMap;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;

use super::shallow::extract_top_level_arg_nodes;
use super::shallow_bind::{
    EvalState, SymVal, is_bare_param_callee, is_binding_stmt_kind, peel_await_and_parens,
    step_binding_stmt,
};

pub(super) fn call_has_closure_or_trailing_lambda(call: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let has_kt_lambda = call
        .children()
        .find(|c| c.kind() == "call_suffix")
        .is_some_and(|s| s.children().any(|c| c.kind() == "annotated_lambda"));
    has_kt_lambda
        || extract_top_level_arg_nodes(call).iter().any(|arg| {
            matches!(
                arg.kind().as_ref(),
                "closure_expression"
                    | "arrow_function"
                    | "function_expression"
                    | "lambda_expression"
                    | "lambda"
                    | "func_literal"
                    | "annotated_lambda"
            )
        })
}

/// Evaluates `stmts` through a single-pass symbolic passthrough evaluator (`SymVal`) and returns
/// `Some(forwarded_param_count)` iff `stmts` is a pure passthrough wrapper around `core_call`.
pub(super) fn eval_shallow_stmts(
    stmts: &[Node<'_, StrDoc<BracesLang>>],
    core_call: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    param_names: &[String],
) -> Option<usize> {
    let (last, prefix) = stmts.split_last()?;
    let mut state = EvalState::new(param_names);
    if prefix.is_empty() {
        return eval_single_stmt(last, core_call, &mut state);
    }
    for stmt in prefix {
        if !step_binding_stmt(stmt, core_call, lang, &mut state) {
            return None;
        }
    }
    if state.call_executed {
        let ret_expr = extract_genuine_return_expr(last, lang)?;
        return expr_returns_call_result(&ret_expr, &state.env)
            .then_some(state.forwarded_params.len());
    }
    eval_single_stmt(last, core_call, &mut state)
}

fn eval_single_stmt(
    stmt: &Node<'_, StrDoc<BracesLang>>,
    core_call: &Node<'_, StrDoc<BracesLang>>,
    state: &mut EvalState,
) -> Option<usize> {
    if is_binding_stmt_kind(stmt) || is_bare_param_callee(core_call, &state.env) {
        return None;
    }
    let expr = extract_single_stmt_expr(stmt)?;
    if peel_await_and_parens(&expr).range() != core_call.range() {
        return None;
    }
    state.record_forwarded_from_call(core_call);
    Some(state.forwarded_params.len())
}

fn extract_single_stmt_expr<'a>(
    stmt: &Node<'a, StrDoc<BracesLang>>,
) -> Option<Node<'a, StrDoc<BracesLang>>> {
    match stmt.kind().as_ref() {
        "return_statement" | "return_expression" => extract_return_value(stmt),
        "jump_expression" => is_kotlin_return_jump(stmt)
            .then(|| extract_return_value(stmt))
            .flatten(),
        "expression_statement" => {
            let child = stmt
                .children()
                .find(is_non_comment_named)?;
            if is_binding_stmt_kind(&child) {
                return None;
            }
            extract_single_stmt_expr(&child)
        }
        _ => Some(stmt.clone()),
    }
}

fn extract_genuine_return_expr<'a>(
    last: &Node<'a, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Option<Node<'a, StrDoc<BracesLang>>> {
    match last.kind().as_ref() {
        "return_statement" | "return_expression" => extract_return_value(last),
        "jump_expression" => is_kotlin_return_jump(last)
            .then(|| extract_return_value(last))
            .flatten(),
        "expression_statement" => {
            let child = last
                .children()
                .find(is_non_comment_named)?;
            matches!(child.kind().as_ref(), "return_statement" | "return_expression")
                .then(|| extract_return_value(&child))
                .flatten()
        }
        _ if lang == BracesLang::Rust && !is_binding_stmt_kind(last) => Some(last.clone()),
        _ => None,
    }
}

fn extract_return_value<'a>(
    ret_node: &Node<'a, StrDoc<BracesLang>>,
) -> Option<Node<'a, StrDoc<BracesLang>>> {
    ret_node
        .children()
        .filter(is_non_comment_named)
        .last()
}

fn is_kotlin_return_jump(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    node.text().trim_start().starts_with("return")
}

fn expr_returns_call_result(
    expr: &Node<'_, StrDoc<BracesLang>>,
    env: &BTreeMap<String, SymVal>,
) -> bool {
    let peeled = peel_await_and_parens(expr);
    if matches!(
        peeled.kind().as_ref(),
        "expression_list" | "tuple_expression" | "tuple"
    ) {
        return tuple_returns_all_slots(&peeled, env);
    }
    matches!(peeled.kind().as_ref(), "identifier" | "simple_identifier")
        && matches!(env.get(peeled.text().trim()), Some(SymVal::CallResult))
}

fn tuple_returns_all_slots(
    node: &Node<'_, StrDoc<BracesLang>>,
    env: &BTreeMap<String, SymVal>,
) -> bool {
    let items: Vec<_> = node
        .children()
        .filter(is_non_comment_named)
        .collect();
    if items.len() == 1 {
        return expr_returns_call_result(&items[0], env);
    }
    let arity = items.len();
    if arity < 2 {
        return false;
    }
    items.iter().enumerate().all(|(expected_idx, item)| {
        let p = peel_await_and_parens(item);
        matches!(p.kind().as_ref(), "identifier" | "simple_identifier")
            && matches!(
                env.get(p.text().trim()),
                Some(SymVal::CallResultSlot { index, arity: a })
                    if *index == expected_idx && *a == arity
            )
    })
}
