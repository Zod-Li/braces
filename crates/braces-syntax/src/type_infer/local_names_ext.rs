//! Language-specific local declaration extractors for Python, Go, Java, and Kotlin.

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;

use super::local_names::{DeclaredLocal, LocalNameCtx, outer_decl_span, push_ident_text};
use super::span::{ActiveSpan, go_node_uses_short_decl, java_resource_span};

pub(super) fn collect_python_local_names(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: LocalNameCtx,
    outer: &mut Vec<DeclaredLocal>,
    inner: &mut Vec<DeclaredLocal>,
    hoist_comp: &mut Vec<DeclaredLocal>,
) {
    match node.kind().as_ref() {
        "function_definition" | "class_definition" => {
            if let Some(name) = node.field("name") {
                push_ident_text(&name, outer_decl_span(node, ctx), outer);
            }
        }
        "named_expression" => {
            if let Some(name) = node.field("name") {
                let span = ActiveSpan::from(node.range().end);
                push_ident_text(&name, span, inner);
                push_ident_text(&name, span, hoist_comp);
            }
        }
        _ => collect_python_inner_locals(node, ctx, inner),
    }
}

fn collect_python_inner_locals(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: LocalNameCtx,
    inner: &mut Vec<DeclaredLocal>,
) {
    let stmt_span = if ctx.in_py_fn {
        ActiveSpan::WHOLE_SCOPE
    } else {
        ActiveSpan::from(node.range().end)
    };
    match node.kind().as_ref() {
        "assignment" | "augmented_assignment" | "as_pattern" => {
            collect_python_assign_local(node, stmt_span, inner);
        }
        "for_statement" | "for_in_clause" => collect_python_for_local(node, ctx, inner),
        "except_clause" => collect_python_except_alias(node, inner),
        "case_pattern" => collect_python_case_pattern_idents(node, stmt_span, inner),
        "parameters" | "lambda_parameters" => collect_python_params_list(node, inner),
        _ => {}
    }
}

fn collect_python_assign_local(
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    inner: &mut Vec<DeclaredLocal>,
) {
    let field = if node.kind() == "as_pattern" { "alias" } else { "left" };
    if let Some(target) = node.field(field) {
        collect_python_target_idents(&target, span, inner);
    }
}

fn collect_python_params_list(
    node: &Node<'_, StrDoc<BracesLang>>,
    inner: &mut Vec<DeclaredLocal>,
) {
    for child in node.children() {
        collect_python_param_idents(&child, ActiveSpan::WHOLE_SCOPE, inner);
    }
}

fn collect_python_for_local(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: LocalNameCtx,
    inner: &mut Vec<DeclaredLocal>,
) {
    let Some(left) = node.field("left") else {
        return;
    };
    let span = if node.kind() == "for_in_clause" || ctx.in_py_fn {
        ActiveSpan::WHOLE_SCOPE
    } else {
        let end = node.field("right").map_or(node.range().end, |r| r.range().end);
        ActiveSpan::from(end)
    };
    collect_python_target_idents(&left, span, inner);
}

fn collect_python_except_alias(
    node: &Node<'_, StrDoc<BracesLang>>,
    inner: &mut Vec<DeclaredLocal>,
) {
    if let Some(alias) = node.field("alias") {
        let span = ActiveSpan::between(alias.range().end, node.range().end);
        collect_python_target_idents(&alias, span, inner);
        return;
    }
    let mut seen_as = false;
    for child in node.children() {
        if !child.is_named() && child.text().trim() == "as" {
            seen_as = true;
            continue;
        }
        if seen_as && child.kind() == "identifier" {
            let span = ActiveSpan::between(child.range().end, node.range().end);
            push_ident_text(&child, span, inner);
            return;
        }
    }
}

fn collect_python_target_idents(
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<DeclaredLocal>,
) {
    match node.kind().as_ref() {
        "identifier" => push_ident_text(node, span, out),
        "pattern_list"
        | "tuple_pattern"
        | "list_pattern"
        | "tuple"
        | "list"
        | "list_splat_pattern"
        | "as_pattern_target" => {
            for child in node.children() {
                collect_python_target_idents(&child, span, out);
            }
        }
        _ => {}
    }
}

fn collect_python_case_pattern_idents(
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<DeclaredLocal>,
) {
    match node.kind().as_ref() {
        "case_pattern" | "union_pattern" | "list_pattern" | "tuple_pattern" | "dict_pattern"
        | "splat_pattern" => {
            for child in node.children() {
                collect_python_case_pattern_idents(&child, span, out);
            }
        }
        "as_pattern" => collect_python_as_case_pattern(node, span, out),
        "class_pattern" => collect_python_class_case_pattern(node, span, out),
        _ => collect_python_leaf_case_pattern(node, span, out),
    }
}

fn collect_python_leaf_case_pattern(
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<DeclaredLocal>,
) {
    match node.kind().as_ref() {
        "keyword_pattern" => {
            if let Some(val) = node.children().filter(is_non_comment_named).last() {
                collect_python_case_pattern_idents(&val, span, out);
            }
        }
        "dotted_name" => {
            let idents: Vec<_> = node.children().filter(|c| c.kind() == "identifier").collect();
            if idents.len() == 1 {
                push_ident_text(&idents[0], span, out);
            }
        }
        "identifier" => push_ident_text(node, span, out),
        _ => {}
    }
}

fn collect_python_as_case_pattern(
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<DeclaredLocal>,
) {
    if let Some(alias) = node.field("alias") {
        collect_python_target_idents(&alias, span, out);
    }
    for child in node.children() {
        if child.kind() != "as_pattern_target" {
            collect_python_case_pattern_idents(&child, span, out);
        }
    }
}

fn collect_python_class_case_pattern(
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<DeclaredLocal>,
) {
    for child in node.children().filter(is_non_comment_named).skip(1) {
        collect_python_case_pattern_idents(&child, span, out);
    }
}

fn collect_python_param_idents(
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<DeclaredLocal>,
) {
    match node.kind().as_ref() {
        "identifier" => push_ident_text(node, span, out),
        "default_parameter" | "typed_default_parameter" => {
            if let Some(name) = node.field("name") {
                push_ident_text(&name, span, out);
            }
        }
        "typed_parameter" | "list_splat_pattern" | "dictionary_splat_pattern" => {
            for child in node.children() {
                if matches!(
                    child.kind().as_ref(),
                    "identifier" | "list_splat_pattern" | "dictionary_splat_pattern"
                ) {
                    collect_python_param_idents(&child, span, out);
                }
            }
        }
        _ => {}
    }
}

pub(super) fn collect_go_local_names(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: LocalNameCtx,
    outer: &mut Vec<DeclaredLocal>,
    inner: &mut Vec<DeclaredLocal>,
) {
    let end_span = ActiveSpan::from(node.range().end);
    match node.kind().as_ref() {
        "function_declaration" => {
            if let Some(name) = node.field("name") {
                push_ident_text(&name, outer_decl_span(node, ctx), outer);
            }
        }
        "short_var_declaration" => push_go_field_idents(node, "left", end_span, inner),
        "range_clause" if go_node_uses_short_decl(node) => {
            let start = node.field("right").map_or(node.range().end, |r| r.range().end);
            push_go_field_idents(node, "left", ActiveSpan::from(start), inner);
        }
        "receive_statement" if go_node_uses_short_decl(node) => {
            push_go_field_idents(node, "left", end_span, inner);
        }
        "type_switch_statement" => {
            let start = node.field("value").map_or(node.range().start, |v| v.range().end);
            push_go_field_idents(node, "alias", ActiveSpan::from(start), inner);
        }
        "var_spec" | "const_spec" | "parameter_declaration" | "variadic_parameter_declaration" => {
            for child in node.children().filter(|c| c.kind() == "identifier") {
                push_ident_text(&child, end_span, inner);
            }
        }
        _ => {}
    }
}

fn push_go_field_idents(
    node: &Node<'_, StrDoc<BracesLang>>,
    field_name: &str,
    span: ActiveSpan,
    inner: &mut Vec<DeclaredLocal>,
) {
    let Some(field) = node.field(field_name) else {
        return;
    };
    if field.kind() == "identifier" {
        push_ident_text(&field, span, inner);
        return;
    }
    for child in field.children().filter(|c| c.kind() == "identifier") {
        push_ident_text(&child, span, inner);
    }
}

pub(super) fn collect_java_local_names(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: LocalNameCtx,
    outer: &mut Vec<DeclaredLocal>,
    inner: &mut Vec<DeclaredLocal>,
) {
    match node.kind().as_ref() {
        "method_declaration"
        | "class_declaration"
        | "record_declaration"
        | "enum_declaration"
        | "interface_declaration" => {
            if let Some(name) = node.field("name") {
                push_ident_text(&name, outer_decl_span(node, ctx), outer);
            }
        }
        "lambda_expression" => collect_java_lambda_params(node, inner),
        _ => collect_java_var_local_names(node, inner),
    }
}

fn collect_java_var_local_names(
    node: &Node<'_, StrDoc<BracesLang>>,
    inner: &mut Vec<DeclaredLocal>,
) {
    let end_span = ActiveSpan::from(node.range().end);
    match node.kind().as_ref() {
        "variable_declarator" | "formal_parameter" | "catch_formal_parameter" => {
            if let Some(name) = node.field("name") {
                push_ident_text(&name, end_span, inner);
            }
        }
        "spread_parameter" => collect_java_spread_local_name(node, end_span, inner),
        "enhanced_for_statement" | "resource" => collect_java_scoped_local_name(node, inner),
        "instanceof_expression" | "type_pattern" => {
            if let Some(name) = node
                .field("name")
                .or_else(|| node.children().filter(|c| c.kind() == "identifier").last())
            {
                push_ident_text(&name, end_span, inner);
            }
        }
        _ => {}
    }
}

fn collect_java_spread_local_name(
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    inner: &mut Vec<DeclaredLocal>,
) {
    if let Some(vd) = node.children().find(|c| c.kind() == "variable_declarator")
        && let Some(name) = vd.field("name")
    {
        push_ident_text(&name, span, inner);
    }
}

fn collect_java_scoped_local_name(
    node: &Node<'_, StrDoc<BracesLang>>,
    inner: &mut Vec<DeclaredLocal>,
) {
    let Some(name) = node.field("name") else {
        return;
    };
    let span = if node.kind() == "resource" {
        java_resource_span(node)
    } else {
        ActiveSpan::from(node.field("value").map_or(node.range().end, |v| v.range().end))
    };
    push_ident_text(&name, span, inner);
}

fn collect_java_lambda_params(
    node: &Node<'_, StrDoc<BracesLang>>,
    inner: &mut Vec<DeclaredLocal>,
) {
    let Some(params) = node.field("parameters") else {
        return;
    };
    let span = ActiveSpan::from(params.range().end);
    if params.kind() == "identifier" {
        push_ident_text(&params, span, inner);
    } else if params.kind() == "inferred_parameters" {
        for child in params.children().filter(|c| c.kind() == "identifier") {
            push_ident_text(&child, span, inner);
        }
    }
}

pub(super) fn collect_kotlin_local_names(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: LocalNameCtx,
    outer: &mut Vec<DeclaredLocal>,
    inner: &mut Vec<DeclaredLocal>,
) {
    match node.kind().as_ref() {
        "function_declaration" | "class_declaration" | "object_declaration" => {
            if let Some(id) = node.children().find(|c| c.kind() == "simple_identifier") {
                push_ident_text(&id, outer_decl_span(node, ctx), outer);
            }
        }
        "variable_declaration" => {
            if let Some(id) = node.children().find(|c| c.kind() == "simple_identifier") {
                push_ident_text(&id, kotlin_var_decl_span(node), inner);
            }
        }
        "parameter" | "class_parameter" | "catch_block" => {
            if let Some(id) = node.children().find(|c| c.kind() == "simple_identifier") {
                push_ident_text(&id, ActiveSpan::from(node.range().end), inner);
            }
        }
        "setter" => {
            if let Some(param) = node
                .children()
                .find(|c| c.kind() == "parameter_with_optional_type")
                && let Some(id) = param.children().find(|c| c.kind() == "simple_identifier")
            {
                push_ident_text(&id, ActiveSpan::from(param.range().end), inner);
            }
        }
        _ => {}
    }
}

pub(super) fn kotlin_var_decl_span(var_decl: &Node<'_, StrDoc<BracesLang>>) -> ActiveSpan {
    let Some(parent) = var_decl.parent() else {
        return ActiveSpan::from(var_decl.range().end);
    };
    match parent.kind().as_ref() {
        "property_declaration"
        | "destructuring_declaration"
        | "when_subject"
        | "lambda_parameters" => ActiveSpan::from(parent.range().end),
        "for_statement" => {
            let iter_end = parent
                .children()
                .find(|c| c.kind() == "control_structure_body")
                .map_or(parent.range().end, |b| b.range().start);
            ActiveSpan::from(iter_end)
        }
        _ => ActiveSpan::from(var_decl.range().end),
    }
}
