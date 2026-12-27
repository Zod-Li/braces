use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;
use crate::entropy::signatures::is_measured_function_node;

pub(crate) fn compute_cyclomatic(fn_node: &Node<'_, StrDoc<BracesLang>>, lang: BracesLang) -> u32 {
    let mut edges = 1u32;
    let Some(body) = find_fn_body(fn_node, lang) else {
        return edges;
    };
    count_cyclomatic_recursive(&body, lang, &mut edges);
    edges
}

fn find_fn_body<'a>(
    fn_node: &Node<'a, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Option<Node<'a, StrDoc<BracesLang>>> {
    if let Some(body) = fn_node.field("body") {
        return Some(body);
    }
    if lang == BracesLang::Kotlin {
        return fn_node
            .children()
            .find(|c| matches!(c.kind().as_ref(), "function_body" | "block"));
    }
    None
}

fn is_skipped_nested_function(node: &Node<'_, StrDoc<BracesLang>>, lang: BracesLang) -> bool {
    if !is_measured_function_node(node, lang) {
        return false;
    }
    !matches!(node.kind().as_ref(), "arrow_function" | "function_expression")
}

fn count_cyclomatic_recursive(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    edges: &mut u32,
) {
    for child in node.children() {
        if is_skipped_nested_function(&child, lang) {
            continue;
        }
        if is_branch_node(&child) {
            *edges = edges.saturating_add(1);
        }
        count_cyclomatic_recursive(&child, lang, edges);
    }
}

fn is_branch_node(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let kind = node.kind();
    let direct = matches!(
        kind.as_ref(),
        "if_statement"
            | "if_expression"
            | "elif_clause"
            | "for_statement"
            | "for_expression"
            | "for_in_statement"
            | "enhanced_for_statement"
            | "while_statement"
            | "while_expression"
            | "do_statement"
            | "do_while_statement"
            | "loop_expression"
            | "except_clause"
            | "catch_clause"
            | "catch_block"
            | "match_arm"
            | "case_clause"
            | "switch_case"
            | "when_entry"
            | "expression_case"
            | "type_case"
            | "communication_case"
            | "conditional_expression"
            | "ternary_expression"
            | "elvis_expression"
            | "boolean_operator"
            | "conjunction_expression"
            | "disjunction_expression"
            | "null_coalescing_expression"
    );
    direct || (kind == "binary_expression" && logical_binary_op(node).is_some())
}

fn logical_binary_op(node: &Node<'_, StrDoc<BracesLang>>) -> Option<&'static str> {
    let op = node.field("operator")?;
    match op.text().trim() {
        "&&" => Some("&&"),
        "||" => Some("||"),
        "??" => Some("??"),
        "and" => Some("and"),
        "or" => Some("or"),
        _ => None,
    }
}

pub(crate) fn compute_cognitive(fn_node: &Node<'_, StrDoc<BracesLang>>, lang: BracesLang) -> u32 {
    let Some(body) = find_fn_body(fn_node, lang) else {
        return 0;
    };
    score_cognitive_children(&body, lang, 0, None)
}

fn score_cognitive_children(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    depth: u32,
    prev_logic: Option<&'static str>,
) -> u32 {
    let mut total = 0u32;
    for child in node.children() {
        if is_skipped_nested_function(&child, lang) {
            continue;
        }
        total = total.saturating_add(score_cognitive_node(&child, lang, depth, prev_logic));
    }
    total
}

fn score_cognitive_node(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    depth: u32,
    prev_logic: Option<&'static str>,
) -> u32 {
    let kind = node.kind();
    if is_else_if_clause(node) {
        return score_else_if(node, lang, depth);
    }
    if let Some(op) = extract_logical_op(node) {
        let inc = u32::from(prev_logic != Some(op));
        return inc.saturating_add(score_cognitive_children(node, lang, depth, Some(op)));
    }
    if is_nesting_control_kind(kind.as_ref()) {
        return (1 + depth).saturating_add(score_cognitive_children(node, lang, depth + 1, None));
    }
    if is_flat_branch_kind(kind.as_ref()) || is_labeled_jump(node) {
        let next_depth = if is_flat_branch_kind(kind.as_ref()) {
            depth + 1
        } else {
            depth
        };
        return 1u32.saturating_add(score_cognitive_children(node, lang, next_depth, None));
    }
    score_cognitive_children(node, lang, depth, None)
}

fn score_else_if(node: &Node<'_, StrDoc<BracesLang>>, lang: BracesLang, depth: u32) -> u32 {
    let Some(if_node) = node
        .children()
        .find(|c| matches!(c.kind().as_ref(), "if_expression" | "if_statement"))
    else {
        return 1;
    };
    1u32.saturating_add(score_cognitive_children(&if_node, lang, depth, None))
}

fn extract_logical_op(node: &Node<'_, StrDoc<BracesLang>>) -> Option<&'static str> {
    match node.kind().as_ref() {
        "binary_expression" => logical_binary_op(node),
        "boolean_operator" => logical_binary_op(node).or(Some("bool_op")),
        "conjunction_expression" => Some("&&"),
        "disjunction_expression" => Some("||"),
        "elvis_expression" => Some("?:"),
        "null_coalescing_expression" => Some("??"),
        _ => None,
    }
}

fn is_labeled_jump(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    matches!(
        node.kind().as_ref(),
        "break_expression" | "continue_expression" | "break_statement" | "continue_statement"
    ) && node
        .children()
        .any(|c| matches!(c.kind().as_ref(), "label" | "statement_identifier" | "lifetime"))
}

fn is_else_if_clause(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    node.kind() == "else_clause"
        && node
            .children()
            .any(|c| matches!(c.kind().as_ref(), "if_expression" | "if_statement"))
}

fn is_nesting_control_kind(kind: &str) -> bool {
    matches!(
        kind,
        "if_statement"
            | "if_expression"
            | "for_statement"
            | "for_expression"
            | "for_in_statement"
            | "enhanced_for_statement"
            | "while_statement"
            | "while_expression"
            | "do_statement"
            | "do_while_statement"
            | "loop_expression"
            | "match_statement"
            | "match_expression"
            | "switch_statement"
            | "switch_expression"
            | "when_expression"
            | "expression_switch_statement"
            | "type_switch_statement"
            | "select_statement"
            | "except_clause"
            | "catch_clause"
            | "catch_block"
            | "conditional_expression"
            | "ternary_expression"
    )
}

fn is_flat_branch_kind(kind: &str) -> bool {
    matches!(kind, "elif_clause" | "else_clause")
}
