use std::collections::HashSet;

use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, Node};
use braces_ir::{EntropyLimits, FileEntropyReport, FunctionEntropyMetric};

use crate::BracesLang;
use crate::escape_hatches::{is_rust_cfg_test_item, is_test_path};
use crate::normalize::enclosing_symbol_qualname;

/// Computes structural entropy metrics for a single non-test source file.
#[must_use]
pub fn analyze_file_entropy(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    root: &AstGrep<StrDoc<BracesLang>>,
    limits: &EntropyLimits,
) -> Option<FileEntropyReport> {
    if !lang.supports_entropy() || is_test_path(rel_path) {
        return None;
    }
    let lines: Vec<&str> = source.lines().collect();
    let code_loc = count_code_lines(&lines, lang);
    let in_seam = is_public_seam_path(rel_path, &limits.public_seam_segments);
    let mut fn_nodes = Vec::new();
    collect_function_nodes(&root.root(), lang, &mut fn_nodes);

    let mut functions = Vec::with_capacity(fn_nodes.len());
    for fn_node in fn_nodes {
        functions.push(measure_function(&fn_node, &lines, lang, limits, in_seam));
    }
    Some(FileEntropyReport {
        file_path: rel_path.to_string(),
        language: lang.canonical_name().to_string(),
        code_loc,
        functions,
    })
}

fn measure_function(
    fn_node: &Node<'_, StrDoc<BracesLang>>,
    lines: &[&str],
    lang: BracesLang,
    limits: &EntropyLimits,
    in_seam: bool,
) -> FunctionEntropyMetric {
    let qualname = enclosing_symbol_qualname(fn_node, lang);
    let start_line = u32::try_from(fn_node.start_pos().line() + 1).unwrap_or(u32::MAX);
    let end_line = u32::try_from(fn_node.end_pos().line() + 1).unwrap_or(u32::MAX);
    let loc = slice_code_lines(lines, start_line, end_line, lang);
    let param_info = extract_param_info(fn_node, lang);
    let params = u32::try_from(param_info.names.len()).unwrap_or(u32::MAX);
    let cyclomatic = compute_cyclomatic(fn_node, lang);
    let cognitive = compute_cognitive(fn_node, lang);
    let public_fn = is_public_callable(fn_node, &qualname, lang);
    let is_shallow_wrapper = limits.enforce_shallow_wrappers
        && public_fn
        && param_info.names.len() >= 2
        && check_shallow_wrapper(fn_node, &param_info.names, limits.passthrough_ratio);
    let has_boolean_trap =
        limits.enforce_boolean_traps && in_seam && public_fn && param_info.has_bool;
    FunctionEntropyMetric {
        qualname,
        start_line,
        loc,
        params,
        cyclomatic,
        cognitive,
        is_shallow_wrapper,
        has_boolean_trap,
    }
}

fn collect_function_nodes<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
    lang: BracesLang,
    out: &mut Vec<Node<'a, StrDoc<BracesLang>>>,
) {
    if lang == BracesLang::Rust && is_rust_cfg_test_item(node) {
        return;
    }
    if is_function_node_kind(node.kind().as_ref(), lang) {
        out.push(node.clone());
    }
    for child in node.children() {
        collect_function_nodes(&child, lang, out);
    }
}

fn is_function_node_kind(kind: &str, lang: BracesLang) -> bool {
    match lang {
        BracesLang::Python => kind == "function_definition",
        BracesLang::Rust => kind == "function_item",
        BracesLang::Java => matches!(kind, "method_declaration" | "constructor_declaration"),
        BracesLang::Kotlin => kind == "function_declaration",
        BracesLang::Go => matches!(kind, "function_declaration" | "method_declaration"),
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => {
            matches!(kind, "function_declaration" | "method_definition")
        }
        _ => false,
    }
}

struct ParamInfo {
    names: Vec<String>,
    has_bool: bool,
}

fn extract_param_info(fn_node: &Node<'_, StrDoc<BracesLang>>, lang: BracesLang) -> ParamInfo {
    let params_node = fn_node
        .field("parameters")
        .or_else(|| fn_node.children().find(|c| c.kind().contains("parameter")));
    let Some(container) = params_node else {
        return ParamInfo {
            names: Vec::new(),
            has_bool: false,
        };
    };
    let mut names = Vec::new();
    let mut has_bool = false;
    for child in container.children() {
        if !child.is_named() || child.kind().contains("comment") {
            continue;
        }
        if let Some(name) = parse_param_name(&child, lang) {
            if matches!(name.as_str(), "self" | "cls" | "this") {
                continue;
            }
            if param_has_bool_type(&child) {
                has_bool = true;
            }
            names.push(name);
        }
    }
    ParamInfo { names, has_bool }
}

fn parse_param_name(param: &Node<'_, StrDoc<BracesLang>>, lang: BracesLang) -> Option<String> {
    let kind = param.kind();
    if kind == "self_parameter" {
        return None;
    }
    if lang == BracesLang::Python && kind == "identifier" {
        return Some(param.text().trim().to_string());
    }
    let name_node = param
        .field("name")
        .or_else(|| param.field("pattern"))
        .or_else(|| param.children().find(|c| c.kind() == "identifier"));
    let text = name_node
        .map(|n| n.text().trim().trim_start_matches('*').to_string())
        .filter(|s| !s.is_empty())?;
    Some(text)
}

fn param_has_bool_type(param: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let text = param.text();
    let Some(ty_node) = param.field("type") else {
        return text.split(':').nth(1).is_some_and(is_bool_type_text);
    };
    is_bool_type_text(&ty_node.text())
}

fn is_bool_type_text(raw: &str) -> bool {
    let norm = raw.trim().trim_start_matches(':').trim();
    matches!(norm, "bool" | "boolean" | "Boolean")
}

fn compute_cyclomatic(fn_node: &Node<'_, StrDoc<BracesLang>>, lang: BracesLang) -> u32 {
    let mut edges = 1u32;
    let Some(body) = fn_node.field("body") else {
        return edges;
    };
    count_cyclomatic_recursive(&body, lang, &mut edges);
    edges
}

fn count_cyclomatic_recursive(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    edges: &mut u32,
) {
    for child in node.children() {
        if is_function_node_kind(child.kind().as_ref(), lang) {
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
            | "while_statement"
            | "while_expression"
            | "loop_expression"
            | "except_clause"
            | "catch_clause"
            | "match_arm"
            | "case_clause"
            | "switch_case"
            | "conditional_expression"
            | "ternary_expression"
            | "boolean_operator"
    );
    direct || (kind == "binary_expression" && is_logical_binary(node))
}

fn is_logical_binary(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    node.field("operator")
        .is_some_and(|op| matches!(op.text().trim(), "&&" | "||" | "and" | "or"))
}

fn compute_cognitive(fn_node: &Node<'_, StrDoc<BracesLang>>, lang: BracesLang) -> u32 {
    let Some(body) = fn_node.field("body") else {
        return 0;
    };
    score_cognitive_block(&body, lang, 0)
}

fn score_cognitive_block(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    depth: u32,
) -> u32 {
    let mut total = 0u32;
    for child in node.children() {
        let kind = child.kind();
        if is_function_node_kind(kind.as_ref(), lang) {
            continue;
        }
        if is_else_if_clause(&child) {
            let inner = child
                .children()
                .find(|c| matches!(c.kind().as_ref(), "if_expression" | "if_statement"));
            if let Some(if_node) = inner {
                total = total
                    .saturating_add(1)
                    .saturating_add(score_cognitive_block(&if_node, lang, depth));
                continue;
            }
        }
        if is_nesting_control_kind(kind.as_ref()) {
            total = total
                .saturating_add(1 + depth)
                .saturating_add(score_cognitive_block(&child, lang, depth + 1));
        } else if is_flat_branch_kind(kind.as_ref()) {
            total = total
                .saturating_add(1)
                .saturating_add(score_cognitive_block(&child, lang, depth + 1));
        } else {
            total = total.saturating_add(score_cognitive_block(&child, lang, depth));
        }
    }
    total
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
            | "while_statement"
            | "while_expression"
            | "loop_expression"
            | "match_statement"
            | "match_expression"
            | "switch_statement"
            | "switch_expression"
            | "except_clause"
            | "catch_clause"
            | "conditional_expression"
            | "ternary_expression"
    )
}

fn is_flat_branch_kind(kind: &str) -> bool {
    matches!(kind, "elif_clause" | "else_clause" | "boolean_operator")
}

fn check_shallow_wrapper(
    fn_node: &Node<'_, StrDoc<BracesLang>>,
    param_names: &[String],
    ratio: f64,
) -> bool {
    let Some(body) = fn_node.field("body") else {
        return false;
    };
    let stmts: Vec<_> = body
        .children()
        .filter(|c| c.is_named() && !c.kind().contains("comment") && !is_docstring_expr(c))
        .collect();
    if stmts.len() != 1 {
        return false;
    }
    let Some(call_node) = extract_direct_call(&stmts[0]) else {
        return false;
    };
    let forwarded = collect_forwarded_identifiers(&call_node, param_names);
    let total = u32::try_from(param_names.len()).unwrap_or(1);
    let matched = u32::try_from(forwarded.len()).unwrap_or(0);
    (f64::from(matched) / f64::from(total)) >= ratio
}

fn is_docstring_expr(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    node.kind() == "expression_statement"
        && node
            .children()
            .next()
            .is_some_and(|c| c.kind() == "string")
}

fn extract_direct_call<'a>(stmt: &Node<'a, StrDoc<BracesLang>>) -> Option<Node<'a, StrDoc<BracesLang>>> {
    if matches!(stmt.kind().as_ref(), "call" | "call_expression" | "method_invocation") {
        return Some(stmt.clone());
    }
    for child in stmt.children() {
        if matches!(child.kind().as_ref(), "call" | "call_expression" | "method_invocation") {
            return Some(child);
        }
        if child.kind() == "await"
            && let Some(inner) = child.children().find(|c| c.kind() == "call")
        {
            return Some(inner);
        }
    }
    None
}

fn collect_forwarded_identifiers(
    call_node: &Node<'_, StrDoc<BracesLang>>,
    param_names: &[String],
) -> HashSet<String> {
    let param_set: HashSet<&str> = param_names.iter().map(String::as_str).collect();
    let mut forwarded = HashSet::new();
    let Some(args) = call_node
        .field("arguments")
        .or_else(|| call_node.children().find(|c| c.kind().contains("argument")))
    else {
        return forwarded;
    };
    for node in args.dfs() {
        if node.kind() == "identifier" {
            let txt = node.text();
            if param_set.contains(txt.trim()) {
                forwarded.insert(txt.trim().to_string());
            }
        }
    }
    forwarded
}

fn is_public_callable(
    fn_node: &Node<'_, StrDoc<BracesLang>>,
    qualname: &str,
    lang: BracesLang,
) -> bool {
    let leaf = qualname.rsplit('.').next().unwrap_or(qualname);
    match lang {
        BracesLang::Python => !leaf.starts_with('_'),
        BracesLang::Go => leaf.chars().next().is_some_and(char::is_uppercase),
        BracesLang::Rust => fn_node.text().trim_start().starts_with("pub "),
        BracesLang::Java | BracesLang::Kotlin => fn_node.text().contains("public "),
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => {
            !leaf.starts_with('_')
        }
        _ => false,
    }
}

fn is_public_seam_path(rel_path: &str, segments: &[String]) -> bool {
    let norm = rel_path.replace('\\', "/");
    segments.iter().any(|seg| {
        norm.contains(&format!("/{seg}/"))
            || norm.contains(&format!("/{seg}."))
            || norm.starts_with(&format!("{seg}/"))
            || norm.starts_with(&format!("{seg}."))
    })
}

fn count_code_lines(lines: &[&str], lang: BracesLang) -> u32 {
    let prefix = line_comment_prefix(lang);
    let count = lines
        .iter()
        .filter(|raw| {
            let trimmed = raw.trim();
            !trimmed.is_empty() && !trimmed.starts_with(prefix) && !trimmed.starts_with("/*") && !trimmed.starts_with('*')
        })
        .count();
    u32::try_from(count).unwrap_or(u32::MAX)
}

fn slice_code_lines(lines: &[&str], start_line: u32, end_line: u32, lang: BracesLang) -> u32 {
    let s = usize::try_from(start_line.saturating_sub(1)).unwrap_or(0);
    let e = usize::try_from(end_line).unwrap_or(lines.len()).min(lines.len());
    if s >= e {
        return 1;
    }
    count_code_lines(&lines[s..e], lang).max(1)
}

const fn line_comment_prefix(lang: BracesLang) -> &'static str {
    match lang {
        BracesLang::Python | BracesLang::Yaml | BracesLang::Bash => "#",
        BracesLang::Sql => "--",
        _ => "//",
    }
}
