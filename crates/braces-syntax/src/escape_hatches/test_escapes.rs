use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{DiagnosticFinding, EscapeHatchKind};

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;
use crate::jvm_modifiers::parse_jvm_annotation_node;
use crate::rust_lex::split_rust_meta_args;

use super::cfg_pred::peel_rust_attr_body;
use super::suppressions::{extract_comment_rationale, extract_rust_string_value};
use super::{EscapeSpec, build_escape_finding, next_same_line_comment};

const JS_SUITE_ROOTS: &[&str] = &["it", "test", "describe", "context", "suite"];
const JS_FOCUS_ROOTS: &[&str] = &["fit", "fdescribe"];
const JS_DISABLED_ROOTS: &[&str] = &["xit", "xtest", "xdescribe"];

const JVM_DISABLED_FQNS: &[&str] = &[
    "org.junit.jupiter.api.Disabled",
    "org.junit.Ignore",
    "kotlin.test.Ignore",
];
const JVM_DISABLED_SHORTS: &[&str] = &["Disabled", "Ignore"];

/// Scans test files for zero-false-positive focus hijacks and disabled/skipped tests.
#[must_use]
pub(super) fn scan_test_escapes(
    rel_path: &str,
    lang: BracesLang,
    root: &Node<'_, StrDoc<BracesLang>>,
) -> Vec<DiagnosticFinding> {
    let mut out = Vec::new();
    walk_test_escapes(rel_path, lang, root, &mut out);
    out
}

/// Returns `true` when `node` roots a disabled/skipped test subtree whose assertions must count as `0`.
#[must_use]
pub(super) fn is_disabled_test_subtree(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> bool {
    match lang {
        BracesLang::Rust => is_rust_disabled_item(node),
        BracesLang::Python => is_python_disabled_subtree(node),
        BracesLang::Go => is_go_disabled_func(node),
        BracesLang::Java | BracesLang::Kotlin => is_jvm_disabled_item(node),
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => {
            node.kind() == "call_expression" && is_js_ts_outer_disabled_call(node)
        }
        _ => false,
    }
}

fn walk_test_escapes(
    rel_path: &str,
    lang: BracesLang,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<DiagnosticFinding>,
) {
    match lang {
        BracesLang::Rust => check_rust_test_escape(rel_path, node, out),
        BracesLang::Python => check_python_test_escape(rel_path, node, out),
        BracesLang::Go => check_go_test_escape(rel_path, node, out),
        BracesLang::Java | BracesLang::Kotlin => check_jvm_test_escape(rel_path, lang, node, out),
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => {
            check_js_ts_test_escape(rel_path, lang, node, out);
        }
        _ => {}
    }
    for child in node.children() {
        walk_test_escapes(rel_path, lang, &child, out);
    }
}

fn check_rust_test_escape(
    rel_path: &str,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<DiagnosticFinding>,
) {
    if !matches!(node.kind().as_ref(), "attribute_item" | "inner_attribute_item") {
        return;
    }
    let text = node.text();
    let Some((_, body)) = peel_rust_attr_body(&text) else {
        return;
    };
    let trailing = next_same_line_comment(node);
    if let Some((msg, reason)) = classify_rust_disabled_meta(&body, trailing.as_deref()) {
        let spec = EscapeSpec {
            rule_id: "escape-test-disabled",
            kind: EscapeHatchKind::DisabledTest,
            message: msg,
            reason,
        };
        out.push(build_escape_finding(rel_path, BracesLang::Rust, node, &spec));
    }
}

fn classify_rust_disabled_meta(
    meta: &str,
    trailing_comment: Option<&str>,
) -> Option<(&'static str, Option<String>)> {
    let trimmed = meta.trim();
    if let Some(hit) = classify_rust_ignore_meta(trimmed, trailing_comment) {
        return Some(hit);
    }
    if is_rust_cfg_disabled_meta(trimmed) {
        return Some((
            "Found `#[cfg(false)]` / `#[cfg(any())]` compiling out test code",
            trailing_comment.and_then(extract_comment_rationale),
        ));
    }
    unwrap_rust_cfg_attr_disabled(trimmed, trailing_comment)
}

fn classify_rust_ignore_meta(
    trimmed: &str,
    trailing_comment: Option<&str>,
) -> Option<(&'static str, Option<String>)> {
    if is_rust_ignore_path(trimmed) {
        return Some((
            "Found `#[ignore]` disabling a test case",
            trailing_comment.and_then(extract_comment_rationale),
        ));
    }
    let (lhs, rhs) = trimmed.split_once('=')?;
    if !is_rust_ignore_path(lhs.trim()) {
        return None;
    }
    let inline_reason = extract_rust_string_value(rhs.trim_start())
        .map(str::trim)
        .filter(|s| s.len() >= 4)
        .map(ToString::to_string);
    let reason = inline_reason.or_else(|| trailing_comment.and_then(extract_comment_rationale));
    Some(("Found `#[ignore = ...]` disabling a test case", reason))
}

fn is_rust_ignore_path(raw: &str) -> bool {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    let norm = compact.trim_start_matches("::");
    norm == "ignore" || norm.ends_with("::ignore")
}

fn unwrap_rust_cfg_attr_disabled(
    trimmed: &str,
    trailing_comment: Option<&str>,
) -> Option<(&'static str, Option<String>)> {
    let rest = trimmed.strip_prefix("cfg_attr")?;
    let inner = rest
        .trim_start()
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))?;
    let mut args = split_rust_meta_args(inner).into_iter();
    let pred = args.next()?;
    if eval_cfg_bool(pred.trim()) == Some(false) {
        return None;
    }
    args.find_map(|arg| classify_rust_disabled_meta(arg, trailing_comment))
}

fn is_rust_cfg_disabled_meta(trimmed: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix("cfg") else {
        return false;
    };
    let Some(inner) = rest
        .trim_start()
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
    else {
        return false;
    };
    eval_cfg_bool(inner.trim()) == Some(false)
}

fn eval_cfg_bool(expr: &str) -> Option<bool> {
    match expr {
        "false" => return Some(false),
        "true" => return Some(true),
        _ => {}
    }
    let (head, rest) = expr.split_once('(')?;
    let inner = rest.strip_suffix(')')?;
    let args = split_rust_meta_args(inner);
    match head.trim() {
        "not" => args.first().and_then(|a| eval_cfg_bool(a.trim())).map(|b| !b),
        "all" => eval_cfg_all(&args),
        "any" => eval_cfg_any(&args),
        _ => None,
    }
}

fn eval_cfg_all(args: &[&str]) -> Option<bool> {
    if args.is_empty() {
        return Some(true);
    }
    let mut all_true = true;
    for arg in args {
        match eval_cfg_bool(arg.trim()) {
            Some(false) => return Some(false),
            Some(true) => {}
            None => all_true = false,
        }
    }
    all_true.then_some(true)
}

fn eval_cfg_any(args: &[&str]) -> Option<bool> {
    if args.is_empty() {
        return Some(false);
    }
    let mut all_false = true;
    for arg in args {
        match eval_cfg_bool(arg.trim()) {
            Some(true) => return Some(true),
            Some(false) => {}
            None => all_false = false,
        }
    }
    all_false.then_some(false)
}

fn is_rust_disabled_attr(raw: &str) -> bool {
    peel_rust_attr_body(raw)
        .is_some_and(|(_, body)| classify_rust_disabled_meta(&body, None).is_some())
}

fn is_rust_disabled_item(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let kind = node.kind();
    if has_rust_inner_disabled_attr(node, kind.as_ref()) {
        return true;
    }
    if matches!(
        kind.as_ref(),
        "function_item"
            | "mod_item"
            | "impl_item"
            | "expression_statement"
            | "macro_invocation"
            | "block"
            | "let_declaration"
    ) {
        return has_rust_outer_disabled_attr(node);
    }
    false
}

fn has_rust_inner_disabled_attr(node: &Node<'_, StrDoc<BracesLang>>, kind: &str) -> bool {
    let container = match kind {
        "source_file" => Some(node.clone()),
        "mod_item" => node.children().find(|c| c.kind() == "declaration_list"),
        _ => None,
    };
    container.is_some_and(|c| {
        c.children()
            .any(|ch| ch.kind() == "inner_attribute_item" && is_rust_disabled_attr(&ch.text()))
    })
}

fn has_rust_outer_disabled_attr(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let mut prev = node.prev();
    while let Some(sib) = prev {
        if sib.kind() == "attribute_item" && is_rust_disabled_attr(&sib.text()) {
            return true;
        }
        if !sib.kind().contains("comment") && sib.kind() != "attribute_item" {
            break;
        }
        prev = sib.prev();
    }
    false
}

fn check_python_test_escape(
    rel_path: &str,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<DiagnosticFinding>,
) {
    let trailing = next_same_line_comment(node);
    if node.kind() == "decorator"
        && let Some((msg, reason)) =
            classify_python_disabled_decorator(&node.text(), trailing.as_deref())
    {
        let spec = EscapeSpec {
            rule_id: "escape-test-disabled",
            kind: EscapeHatchKind::DisabledTest,
            message: msg,
            reason,
        };
        out.push(build_escape_finding(rel_path, BracesLang::Python, node, &spec));
    } else if node.kind() == "call" && is_python_pytest_skip_call(node) {
        let reason = extract_python_quoted_arg_rationale(&node.text())
            .or_else(|| trailing.as_deref().and_then(extract_comment_rationale));
        let spec = EscapeSpec {
            rule_id: "escape-test-disabled",
            kind: EscapeHatchKind::DisabledTest,
            message: "Found `pytest.skip(...)` disabling test execution at runtime",
            reason,
        };
        out.push(build_escape_finding(rel_path, BracesLang::Python, node, &spec));
    }
}

fn classify_python_disabled_decorator(
    raw: &str,
    trailing: Option<&str>,
) -> Option<(&'static str, Option<String>)> {
    let body = raw.trim().strip_prefix('@')?.trim();
    let head = body.split('(').next().unwrap_or(body).trim();
    let args = body
        .split_once('(')
        .and_then(|(_, rest)| rest.rsplit_once(')').map(|(inner, _)| inner))
        .unwrap_or("");
    let reason = extract_python_reason_kwarg(args)
        .or_else(|| trailing.and_then(extract_comment_rationale));
    if matches!(
        head,
        "pytest.mark.skip"
            | "pytest.mark.skipif"
            | "mark.skip"
            | "mark.skipif"
            | "unittest.skip"
            | "unittest.skipIf"
            | "unittest.skipUnless"
            | "skip"
            | "skipIf"
            | "skipUnless"
    ) {
        return Some(("Found Python test skip decorator disabling test execution", reason));
    }
    if matches!(head, "pytest.mark.xfail" | "mark.xfail") && !python_args_have_strict_true(args) {
        return Some((
            "Found non-strict `@pytest.mark.xfail` allowing silent test failure; require `strict=True`",
            reason,
        ));
    }
    None
}

fn python_args_have_strict_true(args: &str) -> bool {
    split_python_args(args).into_iter().any(|arg| {
        arg.split_once('=')
            .is_some_and(|(k, v)| k.trim() == "strict" && v.trim() == "True")
    })
}

fn extract_python_reason_kwarg(args: &str) -> Option<String> {
    for arg in split_python_args(args) {
        if let Some((k, v)) = arg.split_once('=')
            && k.trim() == "reason"
            && let Some(clean) = strip_simple_quotes(v.trim())
            && clean.len() >= 4
        {
            return Some(clean.to_string());
        }
    }
    extract_python_quoted_arg_rationale(args)
}

#[derive(Default)]
struct PyArgSplitState {
    depth: usize,
    quote: Option<char>,
    escape: bool,
    in_comment: bool,
}

fn split_python_args(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut st = PyArgSplitState::default();
    for ch in raw.chars() {
        step_python_arg_char(ch, &mut st, &mut cur, &mut out);
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        out.push(tail.to_string());
    }
    out
}

fn step_python_arg_char(
    ch: char,
    st: &mut PyArgSplitState,
    cur: &mut String,
    out: &mut Vec<String>,
) {
    if st.in_comment {
        st.in_comment = ch != '\n';
        return;
    }
    if let Some(q) = st.quote {
        cur.push(ch);
        advance_py_quoted(ch, q, st);
        return;
    }
    match ch {
        '#' => st.in_comment = true,
        '\'' | '"' => {
            st.quote = Some(ch);
            cur.push(ch);
        }
        '(' | '[' | '{' => {
            st.depth += 1;
            cur.push(ch);
        }
        ')' | ']' | '}' => {
            st.depth = st.depth.saturating_sub(1);
            cur.push(ch);
        }
        ',' if st.depth == 0 => flush_py_arg(cur, out),
        _ => cur.push(ch),
    }
}

fn advance_py_quoted(ch: char, q: char, st: &mut PyArgSplitState) {
    if st.escape {
        st.escape = false;
    } else if ch == '\\' {
        st.escape = true;
    } else if ch == q {
        st.quote = None;
    }
}

fn flush_py_arg(cur: &mut String, out: &mut Vec<String>) {
    let t = cur.trim();
    if !t.is_empty() {
        out.push(t.to_string());
    }
    cur.clear();
}

fn is_python_pytest_skip_call(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    node.field("function")
        .is_some_and(|f| matches!(f.text().trim(), "pytest.skip" | "pt.skip"))
}

fn is_python_disabled_subtree(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    if node.kind() == "decorated_definition" {
        return node.children().any(|c| {
            c.kind() == "decorator"
                && classify_python_disabled_decorator(&c.text(), None).is_some()
        });
    }
    if node.kind() == "function_definition"
        && let Some(block) = node.children().find(|c| c.kind() == "block")
    {
        return python_block_always_skips(&block);
    }
    false
}

fn python_block_always_skips(block: &Node<'_, StrDoc<BracesLang>>) -> bool {
    block.children().any(|stmt| {
        if stmt.kind() == "expression_statement" {
            return stmt
                .children()
                .find(is_non_comment_named)
                .is_some_and(|c| c.kind() == "call" && is_python_pytest_skip_call(&c));
        }
        if stmt.kind() == "if_statement"
            && stmt.field("condition").is_some_and(|c| c.text().trim() == "True")
            && let Some(conseq) = stmt.field("consequence")
        {
            return python_block_always_skips(&conseq);
        }
        false
    })
}

fn check_go_test_escape(
    rel_path: &str,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<DiagnosticFinding>,
) {
    if node.kind() != "call_expression" || !is_go_testing_skip_call(node) {
        return;
    }
    let trailing = next_same_line_comment(node);
    let reason = extract_python_quoted_arg_rationale(&node.text())
        .or_else(|| trailing.as_deref().and_then(extract_comment_rationale));
    let spec = EscapeSpec {
        rule_id: "escape-test-disabled",
        kind: EscapeHatchKind::DisabledTest,
        message: "Found `t.Skip*` call disabling Go test execution",
        reason,
    };
    out.push(build_escape_finding(rel_path, BracesLang::Go, node, &spec));
}

fn is_go_testing_skip_call(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(func) = node.field("function") else {
        return false;
    };
    if func.kind() != "selector_expression" {
        return false;
    }
    let is_skip_method = func
        .field("field")
        .is_some_and(|f| matches!(f.text().trim(), "Skip" | "Skipf" | "SkipNow"));
    if !is_skip_method {
        return false;
    }
    let Some(recv) = func.field("operand").map(|o| o.text().trim().to_string()) else {
        return false;
    };
    enclosing_go_testing_param(node).is_some_and(|param| param == recv)
}

fn enclosing_go_testing_param(node: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    let mut cur = node.parent();
    while let Some(p) = cur {
        if matches!(p.kind().as_ref(), "function_declaration" | "func_literal")
            && let Some(param) = find_go_testing_param_name(&p)
        {
            return Some(param);
        }
        cur = p.parent();
    }
    None
}

fn find_go_testing_param_name(func_node: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    let params = func_node.field("parameters")?;
    for decl in params.children().filter(|c| c.kind() == "parameter_declaration") {
        let Some(ty) = decl.field("type") else {
            continue;
        };
        let ty_clean: String = ty.text().chars().filter(|c| !c.is_whitespace()).collect();
        if matches!(
            ty_clean.as_str(),
            "*testing.T" | "*testing.B" | "*testing.F" | "testing.TB"
        ) && let Some(name) = decl.field("name")
        {
            return Some(name.text().trim().to_string());
        }
    }
    None
}

fn is_go_disabled_func(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    if !matches!(node.kind().as_ref(), "function_declaration" | "func_literal") {
        return false;
    }
    let Some(param) = find_go_testing_param_name(node) else {
        return false;
    };
    let Some(block) = node.children().find(|c| c.kind() == "block") else {
        return false;
    };
    go_block_always_skips(&block, &param)
}

fn go_block_always_skips(block: &Node<'_, StrDoc<BracesLang>>, param: &str) -> bool {
    for child in block.children() {
        if child.kind() == "statement_list" {
            if child.children().any(|s| go_stmt_always_skips(&s, param)) {
                return true;
            }
        } else if go_stmt_always_skips(&child, param) {
            return true;
        }
    }
    false
}

fn go_stmt_always_skips(stmt: &Node<'_, StrDoc<BracesLang>>, param: &str) -> bool {
    match stmt.kind().as_ref() {
        "expression_statement" => stmt
            .children()
            .find(is_non_comment_named)
            .is_some_and(|c| c.kind() == "call_expression" && go_call_is_param_skip(&c, param)),
        "block" => go_block_always_skips(stmt, param),
        "if_statement" => stmt
            .field("condition")
            .is_some_and(|c| c.text().trim() == "true")
            && stmt
                .field("consequence")
                .is_some_and(|b| go_block_always_skips(&b, param)),
        _ => false,
    }
}

fn go_call_is_param_skip(call: &Node<'_, StrDoc<BracesLang>>, param: &str) -> bool {
    let Some(func) = call.field("function") else {
        return false;
    };
    func.kind() == "selector_expression"
        && func.field("operand").is_some_and(|o| o.text().trim() == param)
        && func
            .field("field")
            .is_some_and(|f| matches!(f.text().trim(), "Skip" | "Skipf" | "SkipNow"))
}

fn check_jvm_test_escape(
    rel_path: &str,
    lang: BracesLang,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<DiagnosticFinding>,
) {
    if !matches!(node.kind().as_ref(), "marker_annotation" | "annotation") {
        return;
    }
    if !is_jvm_disabled_annotation(node) {
        return;
    }
    let trailing = next_same_line_comment(node);
    let reason = extract_python_quoted_arg_rationale(&node.text())
        .or_else(|| trailing.as_deref().and_then(extract_comment_rationale));
    let spec = EscapeSpec {
        rule_id: "escape-test-disabled",
        kind: EscapeHatchKind::DisabledTest,
        message: "Found `@Disabled` / `@Ignore` annotation disabling JVM test execution",
        reason,
    };
    out.push(build_escape_finding(rel_path, lang, node, &spec));
}

fn is_jvm_disabled_annotation(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    parse_jvm_annotation_node(node).iter().any(|ann| {
        if ann.full_name.contains('.') {
            JVM_DISABLED_FQNS.contains(&ann.full_name.as_str())
        } else {
            JVM_DISABLED_SHORTS.contains(&ann.short_name.as_str())
        }
    })
}

fn is_jvm_disabled_item(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    if !matches!(
        node.kind().as_ref(),
        "method_declaration"
            | "class_declaration"
            | "interface_declaration"
            | "function_declaration"
            | "object_declaration"
    ) {
        return false;
    }
    node.children().any(|c| {
        c.kind() == "modifiers"
            && c.children().any(|m| {
                matches!(m.kind().as_ref(), "marker_annotation" | "annotation")
                    && is_jvm_disabled_annotation(&m)
            })
    })
}

fn check_js_ts_test_escape(
    rel_path: &str,
    lang: BracesLang,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<DiagnosticFinding>,
) {
    if node.kind() != "call_expression" || is_inner_each_callee(node) {
        return;
    }
    if is_js_ts_outer_focus_call(node) && !is_inside_js_focus_helper_def(node) {
        let spec = EscapeSpec {
            rule_id: "escape-test-focus-hijack",
            kind: EscapeHatchKind::TestFocusHijack,
            message: "Zero-tolerance focus hijack (`*.only` / `fit` / `fdescribe`) silently skips sibling tests",
            reason: None,
        };
        out.push(build_escape_finding(rel_path, lang, node, &spec));
        return;
    }
    if is_js_ts_outer_disabled_call(node) {
        let trailing = next_same_line_comment(node);
        let spec = EscapeSpec {
            rule_id: "escape-test-disabled",
            kind: EscapeHatchKind::DisabledTest,
            message: "Found skipped/todo JS/TS test disabling test execution",
            reason: trailing.as_deref().and_then(extract_comment_rationale),
        };
        out.push(build_escape_finding(rel_path, lang, node, &spec));
    }
}

fn is_inner_each_callee(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    node.parent().is_some_and(|p| {
        p.kind() == "call_expression"
            && p.field("function")
                .is_some_and(|f| f.range() == node.range())
    })
}

fn is_js_ts_outer_focus_call(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some((root, props)) = extract_js_ts_call_chain(node) else {
        return false;
    };
    if JS_FOCUS_ROOTS.contains(&root.as_str()) {
        return count_js_call_args(node) >= 2;
    }
    JS_SUITE_ROOTS.contains(&root.as_str()) && props.iter().any(|p| p == "only")
}

fn is_inside_js_focus_helper_def(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let mut cur = node.parent();
    while let Some(anc) = cur {
        if matches!(
            anc.kind().as_ref(),
            "arrow_function" | "function_expression" | "function_declaration" | "method_definition"
        ) && is_js_focus_helper_fn(&anc)
        {
            return true;
        }
        cur = anc.parent();
    }
    false
}

fn is_js_focus_helper_fn(func: &Node<'_, StrDoc<BracesLang>>) -> bool {
    if func
        .field("name")
        .is_some_and(|n| is_focus_helper_name(n.text().trim()))
    {
        return true;
    }
    let Some(parent) = func.parent() else {
        return false;
    };
    match parent.kind().as_ref() {
        "assignment_expression" => parent
            .field("left")
            .is_some_and(|lhs| is_js_focus_assignment_lhs(&lhs)),
        "pair" => parent.field("key").is_some_and(|k| {
            let raw = k.text();
            let clean = strip_simple_quotes(raw.trim()).unwrap_or_else(|| raw.trim());
            is_focus_helper_name(clean)
        }),
        "variable_declarator" | "public_field_definition" | "field_definition" => parent
            .field("name")
            .is_some_and(|n| is_focus_helper_name(n.text().trim())),
        _ => false,
    }
}

fn is_js_focus_assignment_lhs(lhs: &Node<'_, StrDoc<BracesLang>>) -> bool {
    match lhs.kind().as_ref() {
        "member_expression" => lhs
            .field("property")
            .is_some_and(|p| p.text().trim() == "only"),
        "subscript_expression" => lhs
            .field("index")
            .is_some_and(|i| strip_simple_quotes(i.text().trim()) == Some("only")),
        "identifier" => is_focus_helper_name(lhs.text().trim()),
        _ => false,
    }
}

fn is_focus_helper_name(raw: &str) -> bool {
    matches!(raw, "only" | "fit" | "fdescribe")
        || raw.ends_with("Only")
        || raw.ends_with("_only")
}

fn is_js_ts_outer_disabled_call(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some((root, props)) = extract_js_ts_call_chain(node) else {
        return false;
    };
    if JS_DISABLED_ROOTS.contains(&root.as_str()) {
        return true;
    }
    JS_SUITE_ROOTS.contains(&root.as_str())
        && props
            .iter()
            .any(|p| matches!(p.as_str(), "skip" | "todo" | "skipIf"))
}

fn count_js_call_args(call: &Node<'_, StrDoc<BracesLang>>) -> usize {
    let Some(args) = call.field("arguments") else {
        return 0;
    };
    args.children().filter(is_non_comment_named).count()
}

fn extract_js_ts_call_chain(node: &Node<'_, StrDoc<BracesLang>>) -> Option<(String, Vec<String>)> {
    let func = node.field("function")?;
    let target = if func.kind() == "call_expression" {
        func.field("function")?
    } else {
        func
    };
    let mut props = Vec::new();
    let mut cur = target;
    for _ in 0..8 {
        match cur.kind().as_ref() {
            "identifier" => {
                props.reverse();
                return Some((cur.text().trim().to_string(), props));
            }
            "member_expression" => {
                let prop = cur.field("property")?.text().trim().to_string();
                props.push(prop);
                cur = cur.field("object")?;
            }
            "subscript_expression" => {
                let idx = cur.field("index")?;
                let prop = strip_simple_quotes(idx.text().trim())?.to_string();
                props.push(prop);
                cur = cur.field("object")?;
            }
            _ => return None,
        }
    }
    None
}

fn extract_python_quoted_arg_rationale(raw: &str) -> Option<String> {
    let (_, after_paren) = raw.split_once('(')?;
    let inner = after_paren.rsplit_once(')').map_or(after_paren, |(i, _)| i);
    for arg in split_python_args(inner) {
        if let Some(clean) = strip_simple_quotes(arg.trim())
            && clean.len() >= 4
        {
            return Some(clean.to_string());
        }
    }
    None
}

fn strip_simple_quotes(s: &str) -> Option<&str> {
    s.strip_prefix('"')
        .and_then(|r| r.strip_suffix('"'))
        .or_else(|| s.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')))
        .map(str::trim)
}
