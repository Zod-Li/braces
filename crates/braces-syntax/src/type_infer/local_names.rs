use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;

use super::local_names_ext::{
    collect_go_local_names, collect_java_local_names, collect_kotlin_local_names,
    collect_python_local_names,
};
use super::span::{ActiveSpan, rust_let_condition_span};

pub(super) struct DeclaredLocal {
    pub name: String,
    pub span: ActiveSpan,
}

pub(super) struct LocalDeclaredNames {
    pub outer: Vec<DeclaredLocal>,
    pub inner: Vec<DeclaredLocal>,
    pub hoist_py_comp: Vec<DeclaredLocal>,
    pub hoist_js_var: Vec<DeclaredLocal>,
}

#[derive(Clone, Copy)]
pub(super) struct LocalNameCtx {
    pub cur_scope: usize,
    pub next_scope: usize,
    pub in_py_fn: bool,
}

/// Collects local declared identifier names and their exact [`ActiveSpan`] timelines across
/// all 8 supported languages so `imported_from` and escape-hatch shadowing stay exact.
pub(super) fn collect_local_declared_names(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    ctx: LocalNameCtx,
) -> LocalDeclaredNames {
    let mut outer = Vec::new();
    let mut inner = Vec::new();
    let mut hoist_py_comp = Vec::new();
    let mut hoist_js_var = Vec::new();
    match lang {
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => {
            collect_ts_local_names(node, ctx, &mut outer, &mut inner, &mut hoist_js_var);
        }
        BracesLang::Rust => collect_rust_local_names(node, ctx, &mut outer, &mut inner),
        BracesLang::Python => {
            collect_python_local_names(node, ctx, &mut outer, &mut inner, &mut hoist_py_comp);
        }
        BracesLang::Go => collect_go_local_names(node, ctx, &mut outer, &mut inner),
        BracesLang::Java => collect_java_local_names(node, ctx, &mut outer, &mut inner),
        BracesLang::Kotlin => collect_kotlin_local_names(node, ctx, &mut outer, &mut inner),
        _ => {}
    }
    LocalDeclaredNames {
        outer,
        inner,
        hoist_py_comp,
        hoist_js_var,
    }
}

pub(super) fn outer_decl_span(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: LocalNameCtx,
) -> ActiveSpan {
    if ctx.cur_scope == 0 {
        ActiveSpan::from(node.range().start)
    } else {
        ActiveSpan::WHOLE_SCOPE
    }
}

fn collect_ts_local_names(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: LocalNameCtx,
    outer: &mut Vec<DeclaredLocal>,
    inner: &mut Vec<DeclaredLocal>,
    hoist_js_var: &mut Vec<DeclaredLocal>,
) {
    match node.kind().as_ref() {
        "function_declaration"
        | "generator_function_declaration"
        | "class_declaration"
        | "abstract_class_declaration" => {
            if let Some(name) = node.field("name") {
                push_ident_text(&name, outer_decl_span(node, ctx), outer);
            }
        }
        "variable_declarator" => collect_ts_var_declarator(node, ctx, inner, hoist_js_var),
        "for_in_statement" => collect_ts_for_in_locals(node, ctx, inner, hoist_js_var),
        _ => collect_ts_param_names(node, inner),
    }
}

fn collect_ts_for_in_locals(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: LocalNameCtx,
    inner: &mut Vec<DeclaredLocal>,
    hoist_js_var: &mut Vec<DeclaredLocal>,
) {
    let Some(left) = node.field("left") else {
        return;
    };
    let is_var = node
        .children()
        .any(|c| !c.is_named() && c.text().trim() == "var");
    if is_var {
        collect_ts_pattern_idents(&left, ActiveSpan::from(node.range().end), hoist_js_var);
    } else {
        let span = if ctx.next_scope > 0 {
            ActiveSpan::WHOLE_SCOPE
        } else {
            ActiveSpan::from(node.range().end)
        };
        collect_ts_pattern_idents(&left, span, inner);
    }
}

fn collect_ts_var_declarator(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: LocalNameCtx,
    inner: &mut Vec<DeclaredLocal>,
    hoist_js_var: &mut Vec<DeclaredLocal>,
) {
    let Some(name) = node.field("name") else {
        return;
    };
    let is_var = node
        .parent()
        .is_some_and(|p| p.kind() == "variable_declaration");
    if is_var {
        collect_ts_pattern_idents(&name, ActiveSpan::from(node.range().end), hoist_js_var);
    } else {
        let span = if ctx.next_scope > 0 {
            ActiveSpan::WHOLE_SCOPE
        } else {
            ActiveSpan::from(node.range().end)
        };
        collect_ts_pattern_idents(&name, span, inner);
    }
}

fn collect_ts_param_names(node: &Node<'_, StrDoc<BracesLang>>, inner: &mut Vec<DeclaredLocal>) {
    let span = ActiveSpan::from(node.range().end);
    match node.kind().as_ref() {
        "required_parameter" | "optional_parameter" => {
            if let Some(pat) = node.field("pattern").or_else(|| node.field("name")) {
                collect_ts_pattern_idents(&pat, span, inner);
            }
        }
        "arrow_function" | "catch_clause" => {
            if let Some(param) = node.field("parameter") {
                collect_ts_pattern_idents(&param, ActiveSpan::from(param.range().end), inner);
            }
        }
        "formal_parameters" => {
            for child in node.children() {
                if !matches!(
                    child.kind().as_ref(),
                    "required_parameter" | "optional_parameter"
                ) {
                    collect_ts_pattern_idents(&child, ActiveSpan::from(child.range().end), inner);
                }
            }
        }
        _ => {}
    }
}

fn collect_ts_pattern_idents(
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<DeclaredLocal>,
) {
    match node.kind().as_ref() {
        "identifier" | "shorthand_property_identifier_pattern" => push_ident_text(node, span, out),
        "pair_pattern" => {
            if let Some(val) = node.field("value") {
                collect_ts_pattern_idents(&val, span, out);
            }
        }
        "assignment_pattern" | "object_assignment_pattern" => {
            if let Some(left) = node.field("left") {
                collect_ts_pattern_idents(&left, span, out);
            }
        }
        "object_pattern" | "array_pattern" | "rest_pattern" => {
            for child in node.children() {
                collect_ts_pattern_idents(&child, span, out);
            }
        }
        _ => {}
    }
}

fn collect_rust_local_names(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: LocalNameCtx,
    outer: &mut Vec<DeclaredLocal>,
    inner: &mut Vec<DeclaredLocal>,
) {
    match node.kind().as_ref() {
        "function_item"
        | "struct_item"
        | "enum_item"
        | "trait_item"
        | "type_item"
        | "const_item"
        | "static_item"
        | "mod_item" => {
            if let Some(name) = node.field("name") {
                push_ident_text(&name, outer_decl_span(node, ctx), outer);
            }
        }
        "match_arm" => collect_rust_match_arm_idents(node, inner),
        _ => collect_rust_inner_local_names(node, inner),
    }
}

fn collect_rust_inner_local_names(
    node: &Node<'_, StrDoc<BracesLang>>,
    inner: &mut Vec<DeclaredLocal>,
) {
    match node.kind().as_ref() {
        "let_declaration" | "parameter" => {
            if let Some(pat) = node.field("pattern") {
                collect_rust_pattern_idents(&pat, ActiveSpan::from(node.range().end), inner);
            }
        }
        "for_expression" | "let_condition" => collect_rust_ctrl_local_names(node, inner),
        "const_parameter" => {
            if let Some(name) = node.field("name") {
                push_ident_text(&name, ActiveSpan::from(node.range().end), inner);
            }
        }
        "closure_parameters" => {
            let span = ActiveSpan::from(node.range().end);
            for child in node.children() {
                collect_rust_pattern_idents(&child, span, inner);
            }
        }
        _ => {}
    }
}

fn collect_rust_ctrl_local_names(
    node: &Node<'_, StrDoc<BracesLang>>,
    inner: &mut Vec<DeclaredLocal>,
) {
    let Some(pat) = node.field("pattern") else {
        return;
    };
    let span = if node.kind() == "let_condition" {
        rust_let_condition_span(node)
    } else {
        ActiveSpan::from(node.field("value").map_or(node.range().end, |v| v.range().end))
    };
    collect_rust_pattern_idents(&pat, span, inner);
}

fn collect_rust_match_arm_idents(
    node: &Node<'_, StrDoc<BracesLang>>,
    inner: &mut Vec<DeclaredLocal>,
) {
    let Some(mp) = node.field("pattern") else {
        return;
    };
    let cond_range = mp.field("condition").map(|c| c.range());
    let pat_end = mp
        .children()
        .filter(|c| is_non_comment_named(c) && cond_range.as_ref() != Some(&c.range()))
        .map(|c| c.range().end)
        .max()
        .unwrap_or(mp.range().end);
    let span = ActiveSpan::from(pat_end);
    for child in mp.children() {
        if cond_range.as_ref() != Some(&child.range()) {
            collect_rust_pattern_idents(&child, span, inner);
        }
    }
}

fn collect_rust_pattern_idents(
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<DeclaredLocal>,
) {
    match node.kind().as_ref() {
        "identifier" => {
            let is_unit_variant = node
                .parent()
                .is_some_and(|p| matches!(p.kind().as_ref(), "match_pattern" | "or_pattern"))
                && node
                    .text()
                    .trim()
                    .chars()
                    .next()
                    .is_some_and(char::is_uppercase);
            if !is_unit_variant {
                push_ident_text(node, span, out);
            }
        }
        "shorthand_field_identifier" => push_ident_text(node, span, out),
        "mut_pattern" | "ref_pattern" | "reference_pattern" | "captured_pattern"
        | "tuple_pattern" | "slice_pattern" | "or_pattern" => {
            for child in node.children() {
                collect_rust_pattern_idents(&child, span, out);
            }
        }
        "struct_pattern" => collect_rust_struct_pattern_idents(node, span, out),
        "tuple_struct_pattern" => collect_rust_tuple_struct_idents(node, span, out),
        _ => {}
    }
}

fn collect_rust_struct_pattern_idents(
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<DeclaredLocal>,
) {
    for child in node.children().filter(|c| c.kind() == "field_pattern") {
        if let Some(pat) = child.field("pattern") {
            collect_rust_pattern_idents(&pat, span, out);
        } else if let Some(sh) = child
            .children()
            .find(|c| c.kind() == "shorthand_field_identifier")
        {
            push_ident_text(&sh, span, out);
        }
    }
}

fn collect_rust_tuple_struct_idents(
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<DeclaredLocal>,
) {
    let type_range = node.field("type").map(|t| t.range());
    for child in node.children() {
        if type_range.as_ref() != Some(&child.range()) {
            collect_rust_pattern_idents(&child, span, out);
        }
    }
}

pub(super) fn push_ident_text(
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<DeclaredLocal>,
) {
    let raw = node.text();
    let clean = raw.trim().trim_matches('`').trim();
    if !clean.is_empty() && clean != "_" {
        out.push(DeclaredLocal {
            name: clean.to_string(),
            span,
        });
    }
}
