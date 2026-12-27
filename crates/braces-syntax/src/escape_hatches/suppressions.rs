use braces_ir::EscapeHatchKind;

use crate::BracesLang;
use crate::rust_lex::split_rust_meta_args;

use super::cfg_pred::peel_rust_attr_body;

pub(super) struct SuppressionHit {
    pub rule_id: &'static str,
    pub kind: EscapeHatchKind,
    pub message: &'static str,
    pub reason: Option<String>,
}

/// Detects Rust `#[allow/expect(...)]`, `#![allow/expect(...)]`, and `#[cfg_attr(..., allow/expect(...))]`
/// lint suppression attributes via comment-stripped, quote-aware meta parsing.
pub(super) fn detect_rust_attr_suppression(
    raw: &str,
    trailing_comment: Option<&str>,
) -> Option<SuppressionHit> {
    let (is_inner, body) = peel_rust_attr_body(raw)?;
    if meta_is_rust_mutation_skip(&body) {
        let after_attr = raw.rsplit_once(']').map_or("", |(_, rest)| rest);
        let reason = extract_comment_rationale(after_attr)
            .or_else(|| trailing_comment.and_then(extract_comment_rationale));
        return Some(SuppressionHit {
            rule_id: "escape-mutation-skip",
            kind: EscapeHatchKind::MutationSkip,
            message: "Found `#[mutants::skip]` skipping mutation testing coverage",
            reason,
        });
    }
    let (is_cfg_attr, attr_reason) = inspect_rust_suppression_meta(&body)?;
    let message = if is_cfg_attr {
        "Found `#[cfg_attr(..., allow/expect(...))]` conditional lint suppression attribute"
    } else if is_inner {
        "Found `#![allow/expect(...)]` crate-wide suppression attribute"
    } else {
        "Found `#[allow/expect(...)]` Clippy/Rustc suppression attribute"
    };
    let reason = attr_reason
        .or_else(|| {
            let after_attr = raw.rsplit_once(']').map_or("", |(_, rest)| rest);
            extract_comment_rationale(after_attr)
        })
        .or_else(|| trailing_comment.and_then(extract_comment_rationale));
    Some(SuppressionHit {
        rule_id: "escape-suppression-rust",
        kind: EscapeHatchKind::LintSuppression,
        message,
        reason,
    })
}

fn meta_is_rust_mutation_skip(meta: &str) -> bool {
    let trimmed = meta.trim();
    let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    let norm = compact.trim_start_matches("::");
    if norm == "mutants::skip" || norm.ends_with("::mutants::skip") {
        return true;
    }
    if let Some(after_cfg) = trimmed.strip_prefix("cfg_attr")
        && let Some(body) = after_cfg
            .trim_start()
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
    {
        return split_rust_meta_args(body)
            .into_iter()
            .skip(1)
            .any(meta_is_rust_mutation_skip);
    }
    false
}

fn inspect_rust_suppression_meta(meta: &str) -> Option<(bool, Option<String>)> {
    let trimmed = meta.trim();
    if let Some(inner) = extract_direct_rust_suppression_inner(trimmed) {
        return Some((false, extract_rust_allow_reason(inner)));
    }
    let after_cfg = trimmed.strip_prefix("cfg_attr")?;
    let body = after_cfg
        .trim_start()
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))?;
    let matched: Vec<Option<String>> = split_rust_meta_args(body)
        .into_iter()
        .skip(1)
        .filter_map(|arg| inspect_rust_suppression_meta(arg).map(|(_, r)| r))
        .collect();
    if matched.is_empty() {
        return None;
    }
    let combined_reason = if matched.iter().all(Option::is_some) {
        matched.into_iter().flatten().next()
    } else {
        None
    };
    Some((true, combined_reason))
}

fn extract_direct_rust_suppression_inner(trimmed: &str) -> Option<&str> {
    let (head, rest) = trimmed.split_once('(')?;
    let inner = rest.strip_suffix(')')?;
    matches!(head.trim(), "allow" | "expect").then_some(inner)
}

fn extract_rust_allow_reason(inner: &str) -> Option<String> {
    for arg in split_rust_meta_args(inner) {
        if let Some(rest) = arg.strip_prefix("reason")
            && let Some(after_eq) = rest.trim_start().strip_prefix('=')
            && let Some(body) = extract_rust_string_value(after_eq.trim_start())
        {
            let clean = body.trim();
            if clean.len() >= 4 {
                return Some(clean.to_string());
            }
        }
    }
    None
}

/// Detects language-appropriate comment-based lint/type suppression directives.
pub(super) fn detect_comment_suppression(raw: &str, lang: BracesLang) -> Option<SuppressionHit> {
    match lang {
        BracesLang::Python => {
            detect_python_comment_suppression(raw).or_else(|| detect_ast_grep_ignore(raw))
        }
        BracesLang::Go => {
            detect_go_nolint_suppression(raw).or_else(|| detect_ast_grep_ignore(raw))
        }
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => {
            detect_ts_js_comment_suppression(raw)
        }
        _ => detect_ast_grep_ignore(raw),
    }
}

fn detect_python_comment_suppression(raw: &str) -> Option<SuppressionHit> {
    for (idx, _) in raw.match_indices('#') {
        if let Some(after) = raw.get(idx + 1..)
            && let Some(hit) = detect_python_comment_segment(after.trim_start())
        {
            return Some(hit);
        }
    }
    None
}

fn detect_python_comment_segment(body: &str) -> Option<SuppressionHit> {
    if let Some(tail) = strip_prefix_word_ci(body, "noqa") {
        return Some(SuppressionHit {
            rule_id: "escape-suppression-noqa",
            kind: EscapeHatchKind::LintSuppression,
            message: "Found `# noqa` lint suppression directive",
            reason: extract_comment_rationale(tail),
        });
    }
    for linter in ["ruff", "flake8"] {
        if let Some(after_linter) = strip_colon_directive_ci(body, linter)
            && let Some(tail) = strip_prefix_word_ci(after_linter, "noqa")
        {
            return Some(SuppressionHit {
                rule_id: "escape-suppression-noqa",
                kind: EscapeHatchKind::LintSuppression,
                message: "Found `# ruff/flake8: noqa` lint suppression directive",
                reason: extract_comment_rationale(tail),
            });
        }
    }
    if let Some(after_pylint) = strip_colon_directive(body, "pylint")
        && let Some(tail) = strip_prefix_word(after_pylint, "disable")
    {
        return Some(SuppressionHit {
            rule_id: "escape-suppression-pylint",
            kind: EscapeHatchKind::LintSuppression,
            message: "Found `# pylint: disable` lint suppression directive",
            reason: extract_comment_rationale(tail),
        });
    }
    if let Some(after_pragma) = strip_colon_directive_ci(body, "pragma")
        && let Some(tail) = strip_two_words_ci(after_pragma, "no", "mutate")
    {
        return Some(SuppressionHit {
            rule_id: "escape-mutation-skip",
            kind: EscapeHatchKind::MutationSkip,
            message: "Found `# pragma: no mutate` skipping Python mutation testing",
            reason: extract_comment_rationale(tail),
        });
    }
    detect_python_type_checker_suppression(body)
}

fn detect_python_type_checker_suppression(body: &str) -> Option<SuppressionHit> {
    for tool in ["type", "pyright", "basedpyright", "mypy"] {
        let Some(after_tool) = strip_colon_directive(body, tool) else {
            continue;
        };
        if let Some(tail) = strip_prefix_word(after_tool, "ignore")
            .or_else(|| strip_prefix_word(after_tool, "ignore-errors"))
        {
            return Some(SuppressionHit {
                rule_id: "escape-suppression-type-ignore",
                kind: EscapeHatchKind::TypeIgnore,
                message: "Found Python type-checker ignore suppression directive",
                reason: extract_comment_rationale(tail),
            });
        }
        if matches!(tool, "pyright" | "basedpyright") && is_pyright_rule_disable(after_tool) {
            return Some(SuppressionHit {
                rule_id: "escape-suppression-type-ignore",
                kind: EscapeHatchKind::TypeIgnore,
                message: "Found Pyright rule-level type suppression directive",
                reason: extract_comment_rationale(after_tool),
            });
        }
        if tool == "mypy"
            && let Some(tail) = strip_prefix_word(after_tool, "disable-error-code")
        {
            return Some(SuppressionHit {
                rule_id: "escape-suppression-type-ignore",
                kind: EscapeHatchKind::TypeIgnore,
                message: "Found `# mypy: disable-error-code` type suppression directive",
                reason: extract_comment_rationale(tail),
            });
        }
    }
    None
}

fn is_pyright_rule_disable(after_tool: &str) -> bool {
    let head = after_tool.split("--").next().unwrap_or(after_tool);
    head.split(',').any(|entry| {
        let Some((k, v)) = entry.split_once('=') else {
            return false;
        };
        let key = k.trim();
        let val = v.split_whitespace().next().unwrap_or("").trim_matches(['"', '\'']);
        (key.starts_with("report") || key == "strict")
            && (val.eq_ignore_ascii_case("false") || val.eq_ignore_ascii_case("none"))
    })
}

fn detect_go_nolint_suppression(raw: &str) -> Option<SuppressionHit> {
    let trimmed = raw.trim();
    let body = if let Some(rest) = trimmed.strip_prefix("//") {
        rest.trim_start()
    } else {
        let rest = trimmed.strip_prefix("/*")?;
        rest.strip_suffix("*/").unwrap_or(rest).trim()
    };
    if let Some(tail) = strip_prefix_word(body, "nolint") {
        let reason = extract_comment_rationale(tail)
            .or_else(|| extract_go_nolint_inline_reason(tail));
        return Some(SuppressionHit {
            rule_id: "escape-suppression-go",
            kind: EscapeHatchKind::LintSuppression,
            message: "Found `nolint` Go lint suppression directive",
            reason,
        });
    }
    if let Some(after_lint) = strip_colon_directive(body, "lint")
        && let Some(tail) = strip_prefix_word(after_lint, "ignore")
            .or_else(|| strip_prefix_word(after_lint, "file-ignore"))
    {
        return Some(SuppressionHit {
            rule_id: "escape-suppression-go",
            kind: EscapeHatchKind::LintSuppression,
            message: "Found `lint:ignore` Go staticcheck suppression directive",
            reason: extract_comment_rationale(tail),
        });
    }
    None
}

fn extract_go_nolint_inline_reason(tail: &str) -> Option<String> {
    let (_, explanation) = tail.split_once("//")?;
    let clean = explanation.trim();
    (clean.len() >= 4).then(|| clean.to_string())
}

const TS_JS_SUPPRESSION_MARKERS: &[(&str, &str, EscapeHatchKind, &str)] = &[
    (
        "@ts-ignore",
        "escape-suppression-ts",
        EscapeHatchKind::TypeIgnore,
        "Found `@ts-ignore` type suppression directive",
    ),
    (
        "@ts-expect-error",
        "escape-suppression-ts",
        EscapeHatchKind::TypeIgnore,
        "Found `@ts-expect-error` type suppression directive",
    ),
    (
        "@ts-nocheck",
        "escape-suppression-ts",
        EscapeHatchKind::TypeIgnore,
        "Found `@ts-nocheck` file-wide type suppression directive",
    ),
    (
        "eslint-disable-next-line",
        "escape-suppression-js",
        EscapeHatchKind::LintSuppression,
        "Found `eslint-disable` lint suppression directive",
    ),
    (
        "eslint-disable-line",
        "escape-suppression-js",
        EscapeHatchKind::LintSuppression,
        "Found `eslint-disable` lint suppression directive",
    ),
    (
        "eslint-disable",
        "escape-suppression-js",
        EscapeHatchKind::LintSuppression,
        "Found `eslint-disable` lint suppression directive",
    ),
    (
        "biome-ignore-all",
        "escape-suppression-js",
        EscapeHatchKind::LintSuppression,
        "Found `biome-ignore` lint suppression directive",
    ),
    (
        "biome-ignore",
        "escape-suppression-js",
        EscapeHatchKind::LintSuppression,
        "Found `biome-ignore` lint suppression directive",
    ),
];

fn detect_ts_js_comment_suppression(raw: &str) -> Option<SuppressionHit> {
    for body in iter_comment_directive_lines(raw) {
        if let Some(hit) = match_ts_js_directive_line(body) {
            return Some(hit);
        }
    }
    detect_ast_grep_ignore(raw)
}

fn match_ts_js_directive_line(body: &str) -> Option<SuppressionHit> {
    if let Some(tail) = strip_two_words_ci(body, "stryker", "disable") {
        return Some(SuppressionHit {
            rule_id: "escape-mutation-skip",
            kind: EscapeHatchKind::MutationSkip,
            message: "Found `Stryker disable` comment skipping JS/TS mutation testing",
            reason: extract_comment_rationale(tail),
        });
    }
    for &(needle, rule_id, kind, message) in TS_JS_SUPPRESSION_MARKERS {
        if let Some(tail) = strip_prefix_word(body, needle) {
            let is_biome = needle.starts_with("biome-ignore");
            let reason = extract_comment_rationale(tail)
                .or_else(|| is_biome.then(|| extract_biome_colon_reason(tail)).flatten());
            return Some(SuppressionHit {
                rule_id,
                kind,
                message,
                reason,
            });
        }
    }
    None
}

fn extract_biome_colon_reason(tail: &str) -> Option<String> {
    let cleaned = tail.trim().trim_end_matches("*/").trim();
    let (_, rhs) = cleaned.split_once(':')?;
    let clean = rhs.trim();
    (clean.len() >= 4).then(|| clean.to_string())
}

fn detect_ast_grep_ignore(raw: &str) -> Option<SuppressionHit> {
    for body in iter_comment_directive_lines(raw) {
        if let Some(tail) = strip_prefix_word(body, "ast-grep-ignore") {
            return Some(SuppressionHit {
                rule_id: "escape-suppression-astgrep",
                kind: EscapeHatchKind::LintSuppression,
                message: "Found `ast-grep-ignore` rule suppression comment",
                reason: extract_comment_rationale(tail),
            });
        }
    }
    None
}

fn iter_comment_directive_lines(raw: &str) -> Vec<&str> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("//") {
        let body = rest
            .trim_start_matches('/')
            .trim_start_matches('!')
            .trim_start();
        return (!body.is_empty()).then_some(body).into_iter().collect();
    }
    if let Some(rest) = trimmed.strip_prefix("/*") {
        let inner = rest.strip_suffix("*/").unwrap_or(rest);
        return inner
            .lines()
            .map(|l| l.trim_start().trim_start_matches('*').trim_start())
            .filter(|l| !l.is_empty())
            .collect();
    }
    if let Some(rest) = trimmed.strip_prefix('#') {
        let body = rest.trim_start_matches('#').trim_start();
        return (!body.is_empty()).then_some(body).into_iter().collect();
    }
    Vec::new()
}

fn strip_colon_directive<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    let rest = body.strip_prefix(key)?;
    let after_colon = rest.trim_start().strip_prefix(':')?;
    Some(after_colon.trim_start())
}

fn strip_colon_directive_ci<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    let head = body.get(..key.len())?;
    if !head.eq_ignore_ascii_case(key) {
        return None;
    }
    let after_colon = body.get(key.len()..)?.trim_start().strip_prefix(':')?;
    Some(after_colon.trim_start())
}

fn strip_two_words_ci<'a>(body: &'a str, first: &str, second: &str) -> Option<&'a str> {
    let after_first = strip_prefix_word_ci(body.trim_start(), first)?;
    let trimmed = after_first.trim_start();
    if trimmed.len() == after_first.len() {
        return None;
    }
    strip_prefix_word_ci(trimmed, second)
}

fn strip_prefix_word_ci<'a>(body: &'a str, word: &str) -> Option<&'a str> {
    let head = body.get(..word.len())?;
    if !head.eq_ignore_ascii_case(word) {
        return None;
    }
    let tail = body.get(word.len()..)?;
    is_word_boundary_after(tail).then_some(tail)
}

fn strip_prefix_word<'a>(body: &'a str, word: &str) -> Option<&'a str> {
    let tail = body.strip_prefix(word)?;
    is_word_boundary_after(tail).then_some(tail)
}

fn is_word_boundary_after(tail: &str) -> bool {
    !tail
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub(super) fn extract_rust_string_value(after_eq: &str) -> Option<&str> {
    if let Some(quoted) = after_eq.strip_prefix('"') {
        let mut esc = false;
        for (idx, b) in quoted.bytes().enumerate() {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                return quoted.get(..idx);
            }
        }
        return None;
    }
    let after_r = after_eq.strip_prefix('r')?;
    let hashes = after_r.bytes().take_while(|&b| b == b'#').count();
    let rest = after_r.get(hashes..)?.strip_prefix('"')?;
    let end_pat = format!("\"{}", "#".repeat(hashes));
    let end_idx = rest.find(&end_pat)?;
    rest.get(..end_idx)
}

/// Extracts an explicit human rationale following `--`, `because`, or `reason:` (case-insensitive).
pub(super) fn extract_comment_rationale(raw: &str) -> Option<String> {
    let cleaned = raw.trim().trim_end_matches("*/").trim();
    if let Some((_, rhs)) = cleaned.split_once("--") {
        let text = rhs.trim();
        if text.len() >= 4 {
            return Some(text.to_string());
        }
    }
    let lower = cleaned.to_ascii_lowercase();
    for marker in ["because", "reason:"] {
        if let Some(pos) = lower.find(marker)
            && let Some(text) = cleaned.get(pos + marker.len()..).map(str::trim)
            && text.len() >= 4
        {
            return Some(text.to_string());
        }
    }
    None
}
