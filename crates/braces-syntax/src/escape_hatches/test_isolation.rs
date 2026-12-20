use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{DiagnosticFinding, EscapeHatchKind};

use crate::BracesLang;

use super::{EscapeSpec, build_escape_finding};

const PY_INTROSPECTION_CALLS: &[&str] = &[
    "inspect.getsource",
    "inspect.getsourcelines",
    "inspect.findsource",
    "inspect.getfile",
    "linecache.getline",
    "linecache.getlines",
    "dis.dis",
    "sys._getframe",
];

/// Scans test files for blind-isolation breakout probes (source introspection and compile-time embedding).
#[must_use]
pub(super) fn scan_test_isolation_escapes(
    rel_path: &str,
    lang: BracesLang,
    root: &Node<'_, StrDoc<BracesLang>>,
) -> Vec<DiagnosticFinding> {
    let mut out = Vec::new();
    walk_test_node(rel_path, lang, root, &mut out);
    out
}

fn walk_test_node(
    rel_path: &str,
    lang: BracesLang,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<DiagnosticFinding>,
) {
    match lang {
        BracesLang::Python => check_python_test_node(rel_path, node, out),
        BracesLang::Rust => check_rust_test_node(rel_path, node, out),
        BracesLang::Go => check_go_test_node(rel_path, node, out),
        _ => {}
    }
    for child in node.children() {
        walk_test_node(rel_path, lang, &child, out);
    }
}

fn check_python_test_node(
    rel_path: &str,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<DiagnosticFinding>,
) {
    if node.kind() != "call" {
        return;
    }
    let text = node.text();
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if PY_INTROSPECTION_CALLS
        .iter()
        .any(|needle| compact.starts_with(needle))
    {
        let spec = EscapeSpec {
            rule_id: "escape-test-source-introspection",
            kind: EscapeHatchKind::ReflectionBypass,
            message: "Blind-TDD violation: test code must not introspect private production source via `inspect.getsource*` / `linecache` / `dis` / `sys._getframe`",
            reason: None,
        };
        out.push(build_escape_finding(rel_path, BracesLang::Python, node, &spec));
    }
}

fn check_rust_test_node(
    rel_path: &str,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<DiagnosticFinding>,
) {
    if node.kind() != "macro_invocation" {
        return;
    }
    let text = node.text();
    let is_embed = text.starts_with("include_str!") || text.starts_with("include_bytes!");
    if is_embed && (text.contains("../src/") || text.contains("/src/")) {
        let spec = EscapeSpec {
            rule_id: "escape-test-source-embed",
            kind: EscapeHatchKind::ReflectionBypass,
            message: "Blind-TDD violation: test code must not embed production `src/` files via `include_str!` / `include_bytes!`",
            reason: None,
        };
        out.push(build_escape_finding(rel_path, BracesLang::Rust, node, &spec));
    }
}

fn check_go_test_node(
    rel_path: &str,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<DiagnosticFinding>,
) {
    if node.kind() == "comment" {
        let text = node.text();
        if text.trim_start().starts_with("//go:embed") && text.contains("..") {
            let spec = EscapeSpec {
                rule_id: "escape-test-source-embed",
                kind: EscapeHatchKind::ReflectionBypass,
                message: "Blind-TDD violation: Go test `//go:embed` must not reach outside test directory",
                reason: None,
            };
            out.push(build_escape_finding(rel_path, BracesLang::Go, node, &spec));
        }
    }
}
