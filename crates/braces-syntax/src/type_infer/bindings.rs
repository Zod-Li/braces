use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;
use crate::type_infer::bindings_ext::{collect_kotlin_binding, collect_ts_binding};
use crate::type_infer::destruct::{
    PatBindCtx, bind_python_seq_candidates, collect_python_destructure_bindings,
    collect_rust_pattern_bindings, extract_python_seq_targets,
};
use crate::type_infer::generics::{split_tuple_type_parts, unwrap_container_elem_ext};
use crate::type_infer::span::{ActiveSpan, java_resource_span, rust_let_condition_span};
use crate::type_infer::{LexicalScope, ScopedTypeEnv};

pub(crate) struct BindingEntry {
    pub name: String,
    pub ty: Option<String>,
    pub span: ActiveSpan,
}

impl BindingEntry {
    pub(crate) fn new(name: impl Into<String>, ty: impl Into<String>, span: ActiveSpan) -> Self {
        Self {
            name: name.into(),
            ty: Some(ty.into()),
            span,
        }
    }

    pub(crate) fn unknown(name: impl Into<String>, span: ActiveSpan) -> Self {
        Self {
            name: name.into(),
            ty: None,
            span,
        }
    }
}

pub(crate) fn collect_scope_bindings(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Vec<BindingEntry> {
    let mut found = Vec::new();
    match lang {
        BracesLang::Rust => collect_rust_binding(env, node, &mut found),
        BracesLang::Java => collect_java_binding(env, node, &mut found),
        BracesLang::Python => collect_python_binding(env, node, &mut found),
        BracesLang::Go => collect_go_binding(env, node, &mut found),
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => {
            collect_ts_binding(env, node, lang, &mut found);
        }
        BracesLang::Kotlin => collect_kotlin_binding(env, node, &mut found),
        _ => {}
    }
    found
}

pub(crate) fn apply_bindings(scope: &mut LexicalScope, entries: Vec<BindingEntry>) {
    for entry in entries {
        apply_single_binding(scope, entry);
    }
}

fn apply_single_binding(scope: &mut LexicalScope, entry: BindingEntry) {
    let clean_name = entry
        .name
        .trim()
        .trim_start_matches("mut ")
        .trim()
        .trim_matches('`')
        .trim();
    if clean_name.is_empty() || clean_name == "_" {
        return;
    }
    let list = scope.bindings.entry(clean_name.to_string()).or_default();
    if let Some(raw_ty) = entry.ty {
        let clean_ty = raw_ty.trim();
        if !clean_ty.is_empty() {
            list.push((entry.span, Some(clean_ty.to_string())));
        }
    } else if !list
        .iter()
        .any(|(sp, ty)| sp.start == entry.span.start && ty.is_some())
    {
        list.push((entry.span, None));
    }
}

pub(crate) fn infer_rhs_first(
    env: &ScopedTypeEnv,
    rhs: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Option<String> {
    env.resolve_expr_types(rhs, lang).into_iter().next()
}

pub(crate) fn resolve_rhs_candidates(
    env: &ScopedTypeEnv,
    rhs: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Vec<String> {
    let mut cands = env.resolve_expr_types(rhs, lang);
    if lang == BracesLang::Go {
        let snapshot = cands.clone();
        for cand in snapshot {
            let peeled = braces_ir::peel_type_modifiers(&cand);
            if let Some(nt) = env.lookup_newtype(peeled)
                && let Some(inst) = braces_ir::instantiate_newtype_facts(nt, peeled)
                && !inst.inner_type.is_empty()
                && !cands.contains(&inst.inner_type)
            {
                cands.push(inst.inner_type);
            }
        }
    }
    cands
}

fn collect_rust_binding(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<BindingEntry>,
) {
    let end_span = ActiveSpan::from(node.range().end);
    match node.kind().as_ref() {
        "parameter" | "const_parameter" => collect_rust_param_binding(env, node, end_span, out),
        "let_declaration" => collect_rust_let_binding(env, node, end_span, out),
        "for_expression" => collect_rust_for_binding(env, node, out),
        "let_condition" => collect_rust_if_let_binding(env, node, out),
        "match_arm" => collect_rust_match_arm_binding(env, node, out),
        "closure_parameters" => collect_rust_closure_params(env, node, out),
        _ => {}
    }
}

fn collect_rust_param_binding(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<BindingEntry>,
) {
    if node.kind() == "parameter" {
        if let (Some(pat), Some(ty)) = (node.field("pattern"), node.field("type")) {
            let ctx = PatBindCtx { env, span };
            collect_rust_pattern_bindings(ctx, &pat, None, Some(ty.text().trim()), out);
        }
    } else if let (Some(name), Some(ty)) = (node.field("name"), node.field("type")) {
        out.push(BindingEntry::new(name.text(), ty.text(), span));
    }
}

fn collect_rust_closure_params(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<BindingEntry>,
) {
    let ctx = PatBindCtx {
        env,
        span: ActiveSpan::WHOLE_SCOPE,
    };
    for child in node.children().filter(is_non_comment_named) {
        if child.kind() == "parameter" && child.field("type").is_some() {
            continue;
        }
        let target = child.field("pattern").unwrap_or(child);
        collect_rust_pattern_bindings(ctx, &target, None, None, out);
    }
}

fn collect_rust_let_binding(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<BindingEntry>,
) {
    let Some(pat) = node.field("pattern") else {
        return;
    };
    let ty_text = node.field("type").map(|t| t.text().trim().to_string());
    let val_node = node.field("value");
    let ctx = PatBindCtx { env, span };
    collect_rust_pattern_bindings(ctx, &pat, val_node.as_ref(), ty_text.as_deref(), out);
}

fn collect_rust_for_binding(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<BindingEntry>,
) {
    let (Some(pat), Some(val)) = (node.field("pattern"), node.field("value")) else {
        return;
    };
    let cands = resolve_rhs_candidates(env, &val, BracesLang::Rust);
    let elem_ty = cands.iter().find_map(|c| unwrap_container_elem_ext(c));
    let ctx = PatBindCtx {
        env,
        span: ActiveSpan::from(val.range().end),
    };
    collect_rust_pattern_bindings(ctx, &pat, None, elem_ty.as_deref(), out);
}

fn collect_rust_if_let_binding(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<BindingEntry>,
) {
    let (Some(pat), Some(val)) = (node.field("pattern"), node.field("value")) else {
        return;
    };
    let ctx = PatBindCtx {
        env,
        span: rust_let_condition_span(node),
    };
    collect_rust_pattern_bindings(ctx, &pat, Some(&val), None, out);
}

fn collect_rust_match_arm_binding(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<BindingEntry>,
) {
    let Some(mp) = node.field("pattern") else {
        return;
    };
    let scrutinee = node
        .parent()
        .and_then(|p| p.parent())
        .filter(|m| m.kind() == "match_expression")
        .and_then(|m| m.field("value"));
    let Some(scrut) = scrutinee else {
        return;
    };
    let cond_range = mp.field("condition").map(|c| c.range());
    let pat_end = mp
        .children()
        .filter(|c| is_non_comment_named(c) && cond_range.as_ref() != Some(&c.range()))
        .map(|c| c.range().end)
        .max()
        .unwrap_or(mp.range().end);
    let ctx = PatBindCtx {
        env,
        span: ActiveSpan::from(pat_end),
    };
    for child in mp.children() {
        if is_non_comment_named(&child) && cond_range.as_ref() != Some(&child.range()) {
            collect_rust_pattern_bindings(ctx, &child, Some(&scrut), None, out);
        }
    }
}

fn collect_java_binding(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<BindingEntry>,
) {
    let end_span = ActiveSpan::from(node.range().end);
    match node.kind().as_ref() {
        "formal_parameter" | "instanceof_expression" | "type_pattern" => {
            collect_java_simple_binding(node, end_span, out);
        }
        "spread_parameter" => collect_java_spread_param(node, end_span, out),
        "catch_formal_parameter" => collect_java_catch_param(node, end_span, out),
        "enhanced_for_statement" => collect_java_enhanced_for(env, node, out),
        "resource" => collect_java_resource(env, node, out),
        "local_variable_declaration" | "field_declaration" => {
            collect_java_var_decls(env, node, node.kind() == "field_declaration", out);
        }
        _ => {}
    }
}

fn collect_java_simple_binding(
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<BindingEntry>,
) {
    match node.kind().as_ref() {
        "formal_parameter" => {
            if let (Some(ty), Some(name)) = (node.field("type"), node.field("name")) {
                let clean = crate::jvm_modifiers::clean_jvm_type_text(&ty);
                out.push(BindingEntry::new(name.text(), clean, span));
            }
        }
        "instanceof_expression" => {
            if let (Some(ty), Some(name)) = (node.field("right"), node.field("name")) {
                let clean = crate::jvm_modifiers::clean_jvm_type_text(&ty);
                out.push(BindingEntry::new(name.text(), clean, span));
            }
        }
        "type_pattern" => collect_java_type_pattern(node, span, out),
        _ => {}
    }
}

fn collect_java_spread_param(
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<BindingEntry>,
) {
    let Some(vd) = node.children().find(|c| c.kind() == "variable_declarator") else {
        return;
    };
    let Some(name) = vd.field("name") else {
        return;
    };
    let Some(ty_node) = node.children().find(|c| {
        is_non_comment_named(c)
            && !matches!(c.kind().as_ref(), "modifiers" | "variable_declarator")
    }) else {
        return;
    };
    let clean_ty = crate::jvm_modifiers::clean_jvm_type_text(&ty_node);
    if !clean_ty.is_empty() {
        out.push(BindingEntry::new(name.text(), format!("{clean_ty}[]"), span));
    }
}

fn collect_java_catch_param(
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<BindingEntry>,
) {
    let Some(name) = node.field("name") else {
        return;
    };
    let Some(catch_ty) = node.children().find(|c| c.kind() == "catch_type") else {
        return;
    };
    let types: Vec<_> = catch_ty
        .children()
        .filter(is_non_comment_named)
        .collect();
    if types.len() == 1 {
        let clean = crate::jvm_modifiers::clean_jvm_type_text(&types[0]);
        out.push(BindingEntry::new(name.text(), clean, span));
    }
}

fn collect_java_enhanced_for(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<BindingEntry>,
) {
    let (Some(ty), Some(name)) = (node.field("type"), node.field("name")) else {
        return;
    };
    let span = ActiveSpan::from(node.field("value").map_or(node.range().end, |v| v.range().end));
    let raw_ty = crate::jvm_modifiers::clean_jvm_type_text(&ty);
    let eff_ty = if raw_ty == "var" {
        node.field("value")
            .and_then(|v| {
                resolve_rhs_candidates(env, &v, BracesLang::Java)
                    .into_iter()
                    .find_map(|c| unwrap_container_elem_ext(&c))
            })
            .unwrap_or(raw_ty)
    } else {
        raw_ty
    };
    out.push(BindingEntry::new(name.text(), eff_ty, span));
}

fn collect_java_resource(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<BindingEntry>,
) {
    let (Some(ty), Some(name)) = (node.field("type"), node.field("name")) else {
        return;
    };
    let raw_ty = crate::jvm_modifiers::clean_jvm_type_text(&ty);
    let eff_ty = if raw_ty == "var" {
        node.field("value")
            .and_then(|v| infer_rhs_first(env, &v, BracesLang::Java))
            .unwrap_or(raw_ty)
    } else {
        raw_ty
    };
    out.push(BindingEntry::new(name.text(), eff_ty, java_resource_span(node)));
}

fn collect_java_type_pattern(
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<BindingEntry>,
) {
    let named: Vec<_> = node
        .children()
        .filter(is_non_comment_named)
        .collect();
    if named.len() >= 2
        && let (Some(ty), Some(name)) = (named.first(), named.last())
    {
        let clean = crate::jvm_modifiers::clean_jvm_type_text(ty);
        out.push(BindingEntry::new(name.text(), clean, span));
    }
}

fn collect_java_var_decls(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    is_field: bool,
    out: &mut Vec<BindingEntry>,
) {
    let Some(ty_node) = node.field("type") else {
        return;
    };
    let raw_ty = crate::jvm_modifiers::clean_jvm_type_text(&ty_node);
    for child in node.children().filter(|c| c.kind() == "variable_declarator") {
        let Some(name) = child.field("name") else {
            continue;
        };
        let eff_ty = if raw_ty == "var" {
            child
                .field("value")
                .and_then(|v| infer_rhs_first(env, &v, BracesLang::Java))
                .unwrap_or_else(|| raw_ty.clone())
        } else {
            raw_ty.clone()
        };
        let span = if is_field {
            ActiveSpan::WHOLE_SCOPE
        } else {
            ActiveSpan::from(child.range().end)
        };
        out.push(BindingEntry::new(name.text(), eff_ty, span));
    }
}

fn collect_python_binding(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<BindingEntry>,
) {
    match node.kind().as_ref() {
        "typed_parameter" | "typed_default_parameter" => collect_python_typed_param(node, out),
        "parameters" | "lambda_parameters" => collect_python_untyped_params(node, out),
        "assignment" => collect_python_assignment(env, node, out),
        "for_statement" | "for_in_clause" => collect_python_for_binding(env, node, out),
        "named_expression" => {
            if let (Some(name), Some(val)) = (node.field("name"), node.field("value"))
                && let Some(first) = infer_rhs_first(env, &val, BracesLang::Python)
            {
                out.push(BindingEntry::new(
                    name.text(),
                    first,
                    ActiveSpan::from(node.range().end),
                ));
            }
        }
        "except_clause" => collect_python_except_binding(node, out),
        _ => {}
    }
}

fn collect_python_typed_param(node: &Node<'_, StrDoc<BracesLang>>, out: &mut Vec<BindingEntry>) {
    let Some(ty_node) = node.field("type") else {
        return;
    };
    let raw_ty = crate::jvm_modifiers::clean_jvm_type_text(&ty_node);
    if let Some(id) = node.children().find(|c| c.kind() == "identifier") {
        out.push(BindingEntry::new(id.text(), raw_ty, ActiveSpan::WHOLE_SCOPE));
        return;
    }
    if let Some(splat) = node.children().find(|c| {
        matches!(
            c.kind().as_ref(),
            "list_splat_pattern" | "dictionary_splat_pattern"
        )
    }) && let Some(id) = splat.children().find(|c| c.kind() == "identifier")
    {
        let eff_ty = if splat.kind() == "list_splat_pattern" {
            format!("list[{raw_ty}]")
        } else {
            format!("dict[str, {raw_ty}]")
        };
        out.push(BindingEntry::new(id.text(), eff_ty, ActiveSpan::WHOLE_SCOPE));
    }
}

fn collect_python_untyped_params(
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<BindingEntry>,
) {
    for child in node.children() {
        match child.kind().as_ref() {
            "identifier" => out.push(BindingEntry::unknown(child.text(), ActiveSpan::WHOLE_SCOPE)),
            "default_parameter" => {
                if let Some(name) = child.field("name") {
                    out.push(BindingEntry::unknown(name.text(), ActiveSpan::WHOLE_SCOPE));
                }
            }
            _ => {}
        }
    }
}

fn collect_python_assignment(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<BindingEntry>,
) {
    let Some(left) = node.field("left") else {
        return;
    };
    let span = ActiveSpan::from(node.range().end);
    let ctx = PatBindCtx { env, span };
    if let Some(right) = node.field("right")
        && collect_python_destructure_bindings(ctx, &left, &right, out)
    {
        return;
    }
    if let Some(ty) = node.field("type") {
        out.push(BindingEntry::new(left.text(), ty.text(), span));
    } else if let Some(right) = node.field("right") {
        if let Some(first) = infer_rhs_first(env, &right, BracesLang::Python) {
            out.push(BindingEntry::new(left.text(), first, span));
        } else if left.kind() == "identifier" {
            out.push(BindingEntry::unknown(left.text(), span));
        }
    }
}

fn collect_python_for_binding(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<BindingEntry>,
) {
    let (Some(left), Some(right)) = (node.field("left"), node.field("right")) else {
        return;
    };
    let cands = resolve_rhs_candidates(env, &right, BracesLang::Python);
    let Some(elem_ty) = cands.iter().find_map(|c| unwrap_container_elem_ext(c)) else {
        return;
    };
    let span = if node.kind() == "for_in_clause" {
        ActiveSpan::WHOLE_SCOPE
    } else {
        ActiveSpan::from(right.range().end)
    };
    if matches!(
        left.kind().as_ref(),
        "pattern_list" | "tuple_pattern" | "list_pattern"
    ) {
        let targets = extract_python_seq_targets(&left);
        bind_python_seq_candidates(&targets, &[elem_ty], span, out);
    } else {
        out.push(BindingEntry::new(left.text(), elem_ty, span));
    }
}

fn collect_python_except_binding(
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<BindingEntry>,
) {
    let Some(alias) = node.field("alias") else {
        return;
    };
    let Some(val) = node.field("value") else {
        return;
    };
    if matches!(val.kind().as_ref(), "identifier" | "attribute") {
        let span = ActiveSpan::between(alias.range().end, node.range().end);
        out.push(BindingEntry::new(alias.text(), val.text(), span));
    }
}

fn collect_go_binding(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<BindingEntry>,
) {
    let end_span = ActiveSpan::from(node.range().end);
    match node.kind().as_ref() {
        "parameter_declaration" | "var_spec" | "const_spec" => {
            collect_go_typed_or_inferred_spec(env, node, end_span, out);
        }
        "variadic_parameter_declaration" => collect_go_variadic_param(node, end_span, out),
        "short_var_declaration" => {
            if let (Some(left), Some(right)) = (node.field("left"), node.field("right")) {
                bind_go_lhs_expr_list(env, &collect_go_idents(&left), &right, end_span, out);
            }
        }
        "range_clause" => collect_go_range_binding(env, node, out),
        "receive_statement" => collect_go_receive_binding(env, node, end_span, out),
        "type_case" => collect_go_type_case_binding(node, out),
        _ => {}
    }
}

fn collect_go_variadic_param(
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<BindingEntry>,
) {
    let Some(ty) = node.field("type") else {
        return;
    };
    let slice_ty = format!("[]{}", ty.text().trim());
    for name in collect_go_idents(node).into_iter().filter(|n| n != "_") {
        out.push(BindingEntry::new(name, slice_ty.clone(), span));
    }
}

fn collect_go_typed_or_inferred_spec(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<BindingEntry>,
) {
    let lhs_idents = collect_go_idents(node);
    if let Some(ty) = node.field("type") {
        let ty_str = ty.text().to_string();
        for name in lhs_idents.into_iter().filter(|n| n != "_") {
            out.push(BindingEntry::new(name, ty_str.clone(), span));
        }
    } else if let Some(val_list) = node.field("value") {
        bind_go_lhs_expr_list(env, &lhs_idents, &val_list, span, out);
    }
}

fn collect_go_idents(node: &Node<'_, StrDoc<BracesLang>>) -> Vec<String> {
    node.children()
        .filter(|c| c.kind() == "identifier")
        .map(|c| c.text().trim().to_string())
        .collect()
}

fn bind_go_lhs_expr_list(
    env: &ScopedTypeEnv,
    lhs_idents: &[String],
    expr_list: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<BindingEntry>,
) {
    let rhs_exprs: Vec<_> = expr_list
        .children()
        .filter(is_non_comment_named)
        .collect();
    if rhs_exprs.len() == 1 && lhs_idents.len() > 1 {
        bind_go_tuple_short_var(env, lhs_idents, &rhs_exprs[0], span, out);
        return;
    }
    for (name, expr) in lhs_idents.iter().zip(&rhs_exprs) {
        if name != "_" && let Some(ty) = infer_rhs_first(env, expr, BracesLang::Go) {
            out.push(BindingEntry::new(name.clone(), ty, span));
        }
    }
}

fn bind_go_tuple_short_var(
    env: &ScopedTypeEnv,
    lhs_idents: &[String],
    rhs_expr: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<BindingEntry>,
) {
    let parts = resolve_rhs_candidates(env, rhs_expr, BracesLang::Go)
        .into_iter()
        .map(|t| split_tuple_type_parts(&t, '(', ')'))
        .find(|p| !p.is_empty())
        .unwrap_or_default();
    for (name, ty) in lhs_idents.iter().zip(parts) {
        if name != "_" {
            let clean = crate::expr_infer::strip_go_named_tuple_part(&ty);
            out.push(BindingEntry::new(name.clone(), clean, span));
        }
    }
}

fn collect_go_range_binding(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<BindingEntry>,
) {
    let (Some(left), Some(right)) = (node.field("left"), node.field("right")) else {
        return;
    };
    let span = ActiveSpan::from(right.range().end);
    let idents = collect_go_idents(&left);
    let cands = resolve_rhs_candidates(env, &right, BracesLang::Go);
    if let Some(first) = idents.first()
        && first != "_"
    {
        let first_ty = cands
            .iter()
            .find_map(|c| super::generics::unwrap_go_range_first_var(c))
            .unwrap_or_else(|| "int".to_string());
        out.push(BindingEntry::new(first.clone(), first_ty, span));
    }
    if let Some(second) = idents.get(1)
        && second != "_"
        && let Some(val_ty) = cands
            .iter()
            .find_map(|c| super::generics::unwrap_go_range_second_var(c))
    {
        out.push(BindingEntry::new(second.clone(), val_ty, span));
    }
}

fn collect_go_receive_binding(
    env: &ScopedTypeEnv,
    node: &Node<'_, StrDoc<BracesLang>>,
    span: ActiveSpan,
    out: &mut Vec<BindingEntry>,
) {
    let (Some(left), Some(right)) = (node.field("left"), node.field("right")) else {
        return;
    };
    let idents = collect_go_idents(&left);
    if let Some(first) = idents.first()
        && first != "_"
    {
        let cands = resolve_rhs_candidates(env, &right, BracesLang::Go);
        if let Some(elem) = cands
            .iter()
            .find_map(|c| braces_ir::unwrap_go_chan_elem_type(c))
            .or_else(|| cands.into_iter().next())
        {
            out.push(BindingEntry::new(first.clone(), elem, span));
        }
    }
    if let Some(second) = idents.get(1)
        && second != "_"
    {
        out.push(BindingEntry::new(second.clone(), "bool", span));
    }
}

fn collect_go_type_case_binding(
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<BindingEntry>,
) {
    let Some(alias) = node
        .parent()
        .filter(|p| p.kind() == "type_switch_statement")
        .and_then(|p| p.field("alias"))
    else {
        return;
    };
    let Some(ty_list) = node.field("type") else {
        return;
    };
    let types: Vec<_> = ty_list
        .children()
        .filter(is_non_comment_named)
        .collect();
    if types.len() == 1 {
        out.push(BindingEntry::new(
            alias.text(),
            types[0].text(),
            ActiveSpan::WHOLE_SCOPE,
        ));
    }
}
