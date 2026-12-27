use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, Node};
use braces_ir::{
    DiagnosticFinding, FindingCategory, Severity, SourceSpan, StableFingerprint, WaiverFile,
    WaiverRecord, normalize_workspace_rel,
};
use braces_syntax::BracesLang;
use globset::Glob;

/// Single inline suppression directive discovered in source code (`ADR-0008`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineSuppression {
    pub file_path: String,
    pub line: u32,
    pub col: u32,
    pub rule_id: String,
    pub text: String,
    pub waiver_id: Option<String>,
    pub lint_tokens: Vec<String>,
}

/// Returns `true` when `finding` represents an inline suppression directive (not `.unwrap()` etc.).
#[must_use]
pub fn is_suppression_finding(finding: &DiagnosticFinding) -> bool {
    finding.category == FindingCategory::EscapeHatch
        && (finding.suppression_reason.is_some()
            || finding.rule_id.contains("suppression")
            || finding.rule_id.contains("type-ignore")
            || finding.rule_id.contains("lint"))
}

/// Extracts a `waiver:<id>` reference from an inline suppression or comment line.
#[must_use]
pub fn extract_waiver_id(text: &str) -> Option<String> {
    extract_waiver_id_case_preserving(text)
}

fn extract_waiver_id_case_preserving(text: &str) -> Option<String> {
    let target = b"waiver:";
    let bytes = text.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = bytes
        .get(offset..)?
        .windows(target.len())
        .position(|w| w.eq_ignore_ascii_case(target))
    {
        let pos = offset + rel;
        let next_start = pos + target.len();
        if let Some(after) = text.get(next_start..) {
            let id: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                .collect();
            if !id.is_empty() {
                return Some(id);
            }
        }
        offset = next_start;
    }
    None
}

/// Scans `source` for real inline suppression directives via Tree-sitter AST,
/// ignoring doc comments and string literals and isolating each attribute independently.
#[must_use]
pub fn scan_inline_suppressions(file_path: &str, source: &str) -> Vec<InlineSuppression> {
    let Some(lang) = BracesLang::from_extension(Path::new(file_path)) else {
        return scan_fallback_comment_lines(file_path, source);
    };
    let ast = AstGrep::new(source, lang);
    let mut out = Vec::new();
    let lines: Vec<&str> = source.lines().collect();
    let ctx = AstScanCtx {
        file_path,
        lang,
        lines: &lines,
    };
    for node in ast.root().dfs() {
        inspect_ast_suppression_node(&node, &ctx, &mut out);
    }
    out.sort_by_key(|s| (s.line, s.col));
    out
}

struct AstScanCtx<'a> {
    file_path: &'a str,
    lang: BracesLang,
    lines: &'a [&'a str],
}

fn inspect_ast_suppression_node(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &AstScanCtx<'_>,
    out: &mut Vec<InlineSuppression>,
) {
    let kind = node.kind();
    if ctx.lang == BracesLang::Rust
        && matches!(kind.as_ref(), "attribute_item" | "inner_attribute_item")
    {
        inspect_rust_attr_node(node, ctx, out);
        return;
    }
    if matches!(ctx.lang, BracesLang::Java | BracesLang::Kotlin)
        && matches!(kind.as_ref(), "marker_annotation" | "annotation")
    {
        inspect_jvm_annotation_node(node, ctx, out);
        return;
    }
    if matches!(
        kind.as_ref(),
        "doc_comment" | "outer_doc_comment_marker" | "inner_doc_comment_marker"
    ) {
        return;
    }
    if kind.contains("comment") {
        inspect_comment_node(node, ctx, out);
    }
}

fn inspect_rust_attr_node(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &AstScanCtx<'_>,
    out: &mut Vec<InlineSuppression>,
) {
    let raw = node.text();
    let Some(tokens) = extract_rust_attr_lint_tokens(&raw) else {
        return;
    };
    let start = node.start_pos();
    let line = u32::try_from(start.line() + 1).unwrap_or(u32::MAX);
    let col = u32::try_from(start.column(node) + 1).unwrap_or(u32::MAX);
    let end_line = node.end_pos().line();
    let inline_waiver = find_same_line_comment_waiver(node, end_line)
        .or_else(|| find_prev_line_comment_waiver(ctx.lines, start.line()));
    let attr_waiver = extract_waiver_id_case_preserving(&raw);
    out.push(InlineSuppression {
        file_path: ctx.file_path.to_string(),
        line,
        col,
        rule_id: "escape-suppression-rust".to_string(),
        text: raw.trim().to_string(),
        waiver_id: attr_waiver.or(inline_waiver),
        lint_tokens: tokens,
    });
}

fn extract_rust_attr_lint_tokens(raw: &str) -> Option<Vec<String>> {
    let trimmed = raw.trim();
    let after_hash = trimmed.strip_prefix('#')?.trim_start();
    let after_bang = after_hash
        .strip_prefix('!')
        .map_or(after_hash, str::trim_start);
    let body = after_bang
        .strip_prefix('[')
        .and_then(|s| s.rsplit_once(']').map(|(inner, _)| inner))?
        .trim();
    let (head, rest) = body.split_once('(')?;
    let kind = head.trim();
    if !matches!(kind, "allow" | "expect") {
        return None;
    }
    let inner = rest.rsplit_once(')').map(|(x, _)| x)?;
    let mut tokens = Vec::new();
    for part in split_top_level_commas(inner) {
        let p = part.trim();
        if p.is_empty() || p.starts_with("reason") {
            continue;
        }
        tokens.push(p.to_string());
    }
    Some(tokens)
}

fn inspect_jvm_annotation_node(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &AstScanCtx<'_>,
    out: &mut Vec<InlineSuppression>,
) {
    let raw = node.text();
    let trimmed = raw.trim();
    let is_java_sup = trimmed.starts_with("@SuppressWarnings")
        || trimmed.starts_with("@java.lang.SuppressWarnings");
    let is_kt_sup = ctx.lang == BracesLang::Kotlin
        && (has_attr_name(trimmed, "@Suppress") || has_attr_name(trimmed, "@kotlin.Suppress"));
    if !is_java_sup && !is_kt_sup {
        return;
    }
    let start = node.start_pos();
    let line = u32::try_from(start.line() + 1).unwrap_or(u32::MAX);
    let col = u32::try_from(start.column(node) + 1).unwrap_or(u32::MAX);
    let rule_id = if ctx.lang == BracesLang::Kotlin && is_kt_sup {
        "escape-suppression-kotlin"
    } else {
        "escape-suppression-java"
    };
    let waiver_id = extract_waiver_id_case_preserving(&raw)
        .or_else(|| find_same_line_comment_waiver(node, node.end_pos().line()))
        .or_else(|| find_prev_line_comment_waiver(ctx.lines, start.line()));
    out.push(InlineSuppression {
        file_path: ctx.file_path.to_string(),
        line,
        col,
        rule_id: rule_id.to_string(),
        text: trimmed.to_string(),
        waiver_id,
        lint_tokens: extract_quoted_annotation_tokens(trimmed),
    });
}

fn inspect_comment_node(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &AstScanCtx<'_>,
    out: &mut Vec<InlineSuppression>,
) {
    let raw = node.text();
    let trimmed = raw.trim();
    if is_lang_doc_comment(ctx.lang, trimmed) {
        return;
    }
    let Some(rule_id) = detect_comment_directive(trimmed) else {
        return;
    };
    let start = node.start_pos();
    let line = u32::try_from(start.line() + 1).unwrap_or(u32::MAX);
    let col = u32::try_from(start.column(node) + 1).unwrap_or(u32::MAX);
    let waiver_id = extract_waiver_id_case_preserving(trimmed)
        .or_else(|| find_prev_line_comment_waiver(ctx.lines, start.line()));
    let lint_tokens = extract_comment_lint_tokens(trimmed);
    out.push(InlineSuppression {
        file_path: ctx.file_path.to_string(),
        line,
        col,
        rule_id: rule_id.to_string(),
        text: trimmed.to_string(),
        waiver_id,
        lint_tokens,
    });
}

fn find_same_line_comment_waiver(
    node: &Node<'_, StrDoc<BracesLang>>,
    end_line: usize,
) -> Option<String> {
    let mut cur = node.clone();
    for _ in 0..4 {
        let mut next = cur.next();
        while let Some(sib) = next {
            if sib.start_pos().line() > end_line {
                break;
            }
            if sib.kind().contains("comment")
                && let Some(id) = extract_waiver_id_case_preserving(&sib.text())
            {
                return Some(id);
            }
            next = sib.next();
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent.end_pos().line() != end_line {
            break;
        }
        cur = parent;
    }
    None
}

fn find_prev_line_comment_waiver(lines: &[&str], zero_based_line: usize) -> Option<String> {
    let prev = lines.get(zero_based_line.checked_sub(1)?)?;
    if !is_standalone_non_doc_comment(prev) {
        return None;
    }
    extract_waiver_id_case_preserving(prev)
}

fn scan_fallback_comment_lines(file_path: &str, source: &str) -> Vec<InlineSuppression> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if !is_standalone_non_doc_comment(trimmed) {
            continue;
        }
        if let Some(rule_id) = detect_comment_directive(trimmed) {
            let waiver_id = extract_waiver_id_case_preserving(trimmed)
                .or_else(|| find_prev_line_comment_waiver(&lines, idx));
            out.push(InlineSuppression {
                file_path: file_path.to_string(),
                line: u32::try_from(idx + 1).unwrap_or(u32::MAX),
                col: 1,
                rule_id: rule_id.to_string(),
                text: trimmed.to_string(),
                waiver_id,
                lint_tokens: extract_comment_lint_tokens(trimmed),
            });
        }
    }
    out
}

const COMMENT_DIRECTIVES: &[(&str, &str)] = &[
    ("//nolint", "escape-suppression-go"),
    ("// nolint", "escape-suppression-go"),
    ("lint:ignore", "escape-suppression-go"),
    ("@ts-ignore", "escape-suppression-ts"),
    ("@ts-expect-error", "escape-suppression-ts"),
    ("@ts-nocheck", "escape-suppression-ts"),
    ("eslint-disable", "escape-suppression-js"),
    ("biome-ignore", "escape-suppression-js"),
    ("# noqa", "escape-suppression-noqa"),
    ("ruff: noqa", "escape-suppression-noqa"),
    ("pylint: disable", "escape-suppression-pylint"),
    ("# type: ignore", "escape-suppression-type-ignore"),
    ("# type:ignore", "escape-suppression-type-ignore"),
    ("ast-grep-ignore", "escape-suppression-astgrep"),
];

fn detect_comment_directive(trimmed_comment: &str) -> Option<&'static str> {
    COMMENT_DIRECTIVES
        .iter()
        .find_map(|&(pat, rule)| trimmed_comment.contains(pat).then_some(rule))
}

fn is_standalone_non_doc_comment(line: &str) -> bool {
    let t = line.trim();
    if is_doc_comment_prefix(t) {
        return false;
    }
    t.starts_with("//") || t.starts_with('#') || t.starts_with("/*")
}

fn has_attr_name(trimmed: &str, prefix: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix(prefix) else {
        return false;
    };
    rest.chars()
        .next()
        .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_')
}

fn is_lang_doc_comment(lang: BracesLang, s: &str) -> bool {
    matches!(lang, BracesLang::Rust) && is_doc_comment_prefix(s)
}

fn is_doc_comment_prefix(s: &str) -> bool {
    s.starts_with("///") || s.starts_with("//!")
}

fn split_top_level_commas(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut state = CommaSplitState::default();
    let mut start = 0usize;
    for (idx, ch) in input.char_indices() {
        if state.step_is_comma(ch) {
            push_slice(input, start, idx, &mut parts);
            start = idx + 1;
        }
    }
    if let Some(tail) = input.get(start..) {
        parts.push(tail);
    }
    parts
}

#[derive(Default)]
struct CommaSplitState {
    depth: usize,
    in_str: bool,
    esc: bool,
}

impl CommaSplitState {
    fn step_is_comma(&mut self, ch: char) -> bool {
        if self.in_str {
            self.step_string(ch);
            return false;
        }
        match ch {
            '"' => self.in_str = true,
            '(' | '[' | '{' => self.depth += 1,
            ')' | ']' | '}' => self.depth = self.depth.saturating_sub(1),
            ',' if self.depth == 0 => return true,
            _ => {}
        }
        false
    }

    fn step_string(&mut self, ch: char) {
        if self.esc {
            self.esc = false;
        } else if ch == '\\' {
            self.esc = true;
        } else if ch == '"' {
            self.in_str = false;
        }
    }
}

fn push_slice<'a>(input: &'a str, start: usize, end: usize, out: &mut Vec<&'a str>) {
    if let Some(seg) = input.get(start..end) {
        out.push(seg);
    }
}

fn extract_quoted_annotation_tokens(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut rest = raw;
    while let Some((_, after_q)) = rest.split_once('"') {
        let Some((val, tail)) = after_q.split_once('"') else {
            break;
        };
        let clean = val.trim();
        if !clean.is_empty() {
            tokens.push(clean.to_string());
        }
        rest = tail;
    }
    tokens
}

fn extract_comment_lint_tokens(comment: &str) -> Vec<String> {
    let before_waiver = comment
        .as_bytes()
        .windows("waiver:".len())
        .position(|w| w.eq_ignore_ascii_case(b"waiver:"))
        .and_then(|idx| comment.get(..idx))
        .unwrap_or(comment);
    let trimmed = before_waiver.trim();
    for prefix in ["//nolint:", "// nolint:", "# noqa:", "ruff: noqa:", "pylint: disable="] {
        if let Some(idx) = trimmed.find(prefix)
            && let Some(after) = trimmed.get(idx + prefix.len()..)
        {
            let tail = after.split("//").next().unwrap_or("").trim();
            return tail
                .split(',')
                .filter_map(|part| {
                    part.split_whitespace()
                        .next()
                        .map(|t| t.trim_end_matches('#'))
                })
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
        }
    }
    Vec::new()
}

/// Returns today's UTC calendar date formatted as `YYYY-MM-DD`.
#[must_use]
pub fn today_iso_date() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (
        year,
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

/// Validates inline suppressions against plain-TOML [`WaiverFile`] entries (`ADR-0008`).
#[must_use]
pub fn validate_inline_waivers(
    waivers: &WaiverFile,
    suppressions: &[InlineSuppression],
    today_yyyy_mm_dd: &str,
) -> Vec<DiagnosticFinding> {
    let by_id: BTreeMap<&str, &WaiverRecord> = waivers
        .waivers
        .iter()
        .map(|w| (w.id.as_str(), w))
        .collect();
    let mut findings = Vec::new();
    for sup in suppressions {
        if let Some(finding) = check_single_suppression(sup, &by_id, today_yyyy_mm_dd) {
            findings.push(finding);
        }
    }
    findings
}

/// Validates suppression `EscapeHatch` findings against plain-TOML [`WaiverFile`].
#[must_use]
pub fn validate_finding_waivers(
    waivers: &WaiverFile,
    findings: &[DiagnosticFinding],
    today_yyyy_mm_dd: &str,
) -> Vec<DiagnosticFinding> {
    let sups: Vec<InlineSuppression> = findings
        .iter()
        .filter(|f| is_suppression_finding(f))
        .map(|f| {
            let reason = f.suppression_reason.as_deref().unwrap_or("");
            InlineSuppression {
                file_path: f.file_path.clone(),
                line: f.span.start_line,
                col: f.span.start_col,
                rule_id: f.rule_id.clone(),
                text: reason.to_string(),
                waiver_id: extract_waiver_id_case_preserving(reason),
                lint_tokens: extract_comment_lint_tokens(reason),
            }
        })
        .collect();
    validate_inline_waivers(waivers, &sups, today_yyyy_mm_dd)
}

fn check_single_suppression(
    sup: &InlineSuppression,
    by_id: &BTreeMap<&str, &WaiverRecord>,
    today: &str,
) -> Option<DiagnosticFinding> {
    let Some(ref id) = sup.waiver_id else {
        return Some(make_waiver_finding(
            "waiver-missing-id",
            sup,
            "inline suppression requires `waiver:<id>` referencing `config/braces_waivers.toml`"
                .to_string(),
        ));
    };
    let Some(record) = by_id.get(id.as_str()) else {
        return Some(make_waiver_finding(
            "waiver-unknown-id",
            sup,
            format!("unknown waiver id `{id}` not found in `config/braces_waivers.toml`"),
        ));
    };
    if !braces_ir::is_valid_iso_date(&record.expires) || record.expires.as_str() < today {
        return Some(make_waiver_finding(
            "waiver-expired",
            sup,
            format!(
                "waiver `{id}` (owner `{}`) expired on `{}` (today `{today}`)",
                record.owner, record.expires
            ),
        ));
    }
    if !waiver_matches_rule(record, sup) {
        return Some(make_waiver_finding(
            "waiver-rule-mismatch",
            sup,
            format!(
                "waiver `{id}` applies to rule `{}` but suppression targets `{}`",
                record.rule, sup.rule_id
            ),
        ));
    }
    if !waiver_matches_path(record, &sup.file_path) {
        return Some(make_waiver_finding(
            "waiver-path-mismatch",
            sup,
            format!(
                "waiver `{id}` path_glob `{}` does not match `{}`",
                record.path_glob, sup.file_path
            ),
        ));
    }
    None
}

fn waiver_matches_rule(record: &WaiverRecord, sup: &InlineSuppression) -> bool {
    let rule = record.rule.trim();
    if rule == "*" || rule == sup.rule_id {
        return true;
    }
    !sup.lint_tokens.is_empty() && sup.lint_tokens.iter().all(|tok| tok == rule)
}

fn waiver_matches_path(record: &WaiverRecord, file_path: &str) -> bool {
    let norm = normalize_workspace_rel(file_path);
    Glob::new(record.path_glob.trim()).is_ok_and(|g| g.compile_matcher().is_match(&norm))
}

fn make_waiver_finding(
    rule_id: &str,
    sup: &InlineSuppression,
    message: String,
) -> DiagnosticFinding {
    let ast_hash = format!("{}:{}:{}:{}", sup.file_path, sup.line, sup.col, sup.rule_id);
    let fp = StableFingerprint::compute("braces-ratchet", rule_id, &sup.file_path, &ast_hash);
    DiagnosticFinding {
        tool: "braces-ratchet".to_string(),
        rule_id: rule_id.to_string(),
        category: FindingCategory::EscapeHatch,
        severity: Severity::Error,
        message,
        file_path: sup.file_path.clone(),
        span: SourceSpan {
            start_line: sup.line.max(1),
            start_col: sup.col.max(1),
            end_line: sup.line.max(1),
            end_col: sup.col.max(1),
        },
        fingerprint: fp,
        suppression_reason: None,
        description: None,
        proof_class: None,
        shape_metric: None,
    }
}
