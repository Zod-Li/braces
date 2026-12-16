use ast_grep_core::matcher::Pattern;
use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, Node};

use crate::BracesLang;

/// Returns whether a bare pattern should be wrapped in a language context before building.
pub(crate) fn should_prefer_contextual_pattern(
    lang: BracesLang,
    pre_src: &str,
    direct_failed: bool,
) -> bool {
    let trimmed = pre_src.trim();
    if trimmed.is_empty() {
        return false;
    }
    match lang {
        BracesLang::Go => !starts_with_go_top_level_kw(trimmed),
        BracesLang::Java | BracesLang::Kotlin | BracesLang::Rust => {
            direct_failed || has_syntax_errors(trimmed, lang)
        }
        _ => false,
    }
}

/// Attempts to parse `pre_src` inside a minimal valid syntactic context and build a contextual [`Pattern`].
pub(crate) fn try_build_contextual_pattern(lang: BracesLang, pre_src: &str) -> Option<Pattern> {
    let trimmed = pre_src.trim();
    if trimmed.is_empty() {
        return None;
    }
    for ctx_src in pattern_context_templates(lang, trimmed) {
        if has_syntax_errors(&ctx_src, lang) {
            continue;
        }
        let ast = AstGrep::new(&ctx_src, lang);
        if let Some(selector) = find_unique_matching_selector(&ast.root(), trimmed)
            && let Ok(pattern) = Pattern::contextual(&ctx_src, &selector, lang)
        {
            return Some(pattern);
        }
    }
    None
}

fn starts_with_go_top_level_kw(trimmed: &str) -> bool {
    const GO_TOP_KWS: &[&str] = &["package ", "import ", "func ", "type ", "var ", "const "];
    GO_TOP_KWS.iter().any(|kw| trimmed.starts_with(kw))
}

fn has_syntax_errors(src: &str, lang: BracesLang) -> bool {
    let ast = AstGrep::new(src, lang);
    ast.root().dfs().any(|n| n.is_error() || n.is_missing())
}

fn pattern_context_templates(lang: BracesLang, trimmed: &str) -> Vec<String> {
    match lang {
        BracesLang::Go => vec![
            format!("package _p\nfunc _() {{\n{trimmed}\n}}\n"),
            format!("package _p\nvar _ = {trimmed}\n"),
        ],
        BracesLang::Java => {
            if trimmed.ends_with(';') {
                vec![format!("class _C {{ void _() {{ {trimmed} }} }}")]
            } else {
                vec![
                    format!("class _C {{ void _() {{ {trimmed}; }} }}"),
                    format!("class _C {{ Object _ = {trimmed}; }}"),
                ]
            }
        }
        BracesLang::Kotlin => vec![
            format!("fun _() {{\n{trimmed}\n}}\n"),
            format!("val _x = {trimmed}\n"),
        ],
        BracesLang::Rust => vec![
            format!("fn _() {{ {trimmed} }}"),
            format!("fn _() {{ {trimmed}; }}"),
        ],
        _ => Vec::new(),
    }
}

fn find_unique_matching_selector(
    root: &Node<'_, StrDoc<BracesLang>>,
    target_pre_text: &str,
) -> Option<String> {
    let mut best: Option<(String, std::ops::Range<usize>)> = None;
    for node in root.dfs() {
        if !node.is_named() || node.text().trim() != target_pre_text {
            continue;
        }
        let kind = node.kind();
        if is_wrapper_block_kind(kind.as_ref()) {
            continue;
        }
        best = Some((kind.to_string(), node.range()));
    }
    let (selector, target_range) = best?;
    let first_range = root
        .dfs()
        .find(|n| n.is_named() && n.kind().as_ref() == selector.as_str())
        .map(|n| n.range())?;
    (first_range == target_range).then_some(selector)
}

fn is_wrapper_block_kind(kind: &str) -> bool {
    matches!(
        kind,
        "block" | "function_body" | "statements" | "statement_list" | "expression_statement"
    )
}
