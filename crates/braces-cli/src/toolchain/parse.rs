use std::path::Path;

use braces_ir::{DiagnosticFinding, FindingCategory, Severity, SourceSpan, StableFingerprint};

/// Diagnostic context identifying the external toolchain command being parsed.
pub struct ToolchainGateMeta<'a> {
    pub program: &'a str,
    pub cmd_label: &'a str,
    pub tool: &'a str,
    pub rule_id: &'a str,
}

/// Parses compiler/formatter output lines into structured per-file diagnostics with `SourceSpan`.
#[must_use]
pub fn parse_toolchain_diagnostics(
    repo_root: &Path,
    meta: &ToolchainGateMeta<'_>,
    raw_output: &str,
) -> Vec<DiagnosticFinding> {
    let parsed = collect_line_diagnostics(repo_root, meta, raw_output);
    if !parsed.is_empty() {
        return parsed;
    }
    let snippet: String = raw_output
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(6)
        .collect::<Vec<_>>()
        .join(" | ");
    vec![make_tc_finding(
        meta.tool,
        meta.rule_id,
        "<toolchain>",
        point_span(1, 1),
        format!("toolchain gate `{}` failed: {snippet}", meta.cmd_label),
    )]
}

fn collect_line_diagnostics(
    repo_root: &Path,
    meta: &ToolchainGateMeta<'_>,
    raw_output: &str,
) -> Vec<DiagnosticFinding> {
    let mut parsed = Vec::new();
    let mut pending_headline: Option<String> = None;
    let mut skip_rustc_block = false;
    for trimmed in raw_output.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if update_rustc_block_state(trimmed, &mut pending_headline, &mut skip_rustc_block) {
            continue;
        }
        if skip_rustc_block && trimmed.starts_with("--> ") {
            continue;
        }
        if let Some((path, span, msg)) =
            extract_line_diagnostic(repo_root, meta.program, trimmed, pending_headline.as_deref())
        {
            pending_headline = None;
            parsed.push(make_tc_finding(meta.tool, meta.rule_id, &path, span, msg));
            if parsed.len() >= 25 {
                break;
            }
        }
    }
    parsed
}

fn update_rustc_block_state(
    trimmed: &str,
    pending_headline: &mut Option<String>,
    skip_rustc_block: &mut bool,
) -> bool {
    if is_rustc_headline(trimmed) {
        *pending_headline = Some(trimmed.to_string());
        *skip_rustc_block = false;
        return true;
    }
    if is_rustc_non_error_headline(trimmed) {
        *pending_headline = None;
        *skip_rustc_block = true;
        return true;
    }
    false
}

fn is_rustc_headline(trimmed: &str) -> bool {
    trimmed.starts_with("error[") || trimmed.starts_with("error:")
}

fn is_rustc_non_error_headline(trimmed: &str) -> bool {
    trimmed.starts_with("warning:")
        || trimmed.starts_with("warning[")
        || trimmed.starts_with("note:")
        || trimmed.starts_with("help:")
}

fn extract_line_diagnostic(
    repo_root: &Path,
    program: &str,
    line: &str,
    pending_headline: Option<&str>,
) -> Option<(String, SourceSpan, String)> {
    if program == "gofmt"
        && Path::new(line)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("go"))
    {
        let rel = normalize_repo_rel(repo_root, line);
        return Some((
            rel,
            point_span(1, 1),
            format!("file `{line}` is not gofmt-formatted"),
        ));
    }
    if let Some(hit) = parse_rustfmt_diff_line(repo_root, line) {
        return Some(hit);
    }
    if let Some(hit) = parse_tsc_paren_line(repo_root, line) {
        return Some(hit);
    }
    if let Some(hit) = parse_rustc_arrow_line(repo_root, line, pending_headline) {
        return Some(hit);
    }
    parse_colon_file_line(repo_root, line)
}

fn parse_rustfmt_diff_line(repo_root: &Path, line: &str) -> Option<(String, SourceSpan, String)> {
    let rest = line.strip_prefix("Diff in ")?;
    let (raw_path, tail) = rest.split_once(" at line ")?;
    let line_no = tail
        .trim_end_matches(':')
        .trim()
        .parse::<u32>()
        .unwrap_or(1)
        .max(1);
    let rel = normalize_repo_rel(repo_root, raw_path.trim());
    Some((
        rel,
        point_span(line_no, 1),
        format!("rustfmt formatting drift at line {line_no}"),
    ))
}

fn parse_tsc_paren_line(repo_root: &Path, line: &str) -> Option<(String, SourceSpan, String)> {
    let (path_part, rest) = line.split_once('(')?;
    let (coords, msg_raw) = rest.split_once("):")?;
    let (ln_s, col_s) = coords.split_once(',')?;
    let ln = ln_s.trim().parse::<u32>().ok()?;
    let col = col_s.trim().parse::<u32>().ok()?;
    if !looks_like_source_path(path_part.trim()) {
        return None;
    }
    let rel = normalize_repo_rel(repo_root, path_part.trim());
    Some((rel, point_span(ln, col), msg_raw.trim().to_string()))
}

fn parse_rustc_arrow_line(
    repo_root: &Path,
    line: &str,
    pending_headline: Option<&str>,
) -> Option<(String, SourceSpan, String)> {
    let rest = line.strip_prefix("--> ")?;
    let mut parts = rest.rsplitn(3, ':');
    let col = parts.next()?.trim().parse::<u32>().ok()?;
    let ln = parts.next()?.trim().parse::<u32>().ok()?;
    let raw_path = parts.next()?.trim();
    if !looks_like_source_path(raw_path) {
        return None;
    }
    let rel = normalize_repo_rel(repo_root, raw_path);
    let msg = match pending_headline {
        Some(head) => format!("{head} ({rel}:{ln}:{col})"),
        None => format!("compiler diagnostic at {rel}:{ln}:{col}"),
    };
    Some((rel, point_span(ln, col), msg))
}

fn parse_colon_file_line(repo_root: &Path, line: &str) -> Option<(String, SourceSpan, String)> {
    let (raw_path, rest) = line.split_once(':')?;
    if !looks_like_source_path(raw_path.trim()) {
        return None;
    }
    let (ln_str, after_ln) = rest.split_once(':')?;
    let ln = ln_str.trim().parse::<u32>().ok()?;
    let (col, msg) = if let Some((col_s, tail)) = after_ln.split_once(':')
        && let Ok(c) = col_s.trim().parse::<u32>()
    {
        (c, tail.trim().to_string())
    } else {
        (1, after_ln.trim().to_string())
    };
    if msg.is_empty() {
        return None;
    }
    let rel = normalize_repo_rel(repo_root, raw_path.trim());
    Some((rel, point_span(ln, col), msg))
}

fn looks_like_source_path(raw: &str) -> bool {
    !raw.is_empty()
        && !raw.contains(' ')
        && raw.contains('.')
        && !raw.starts_with("http")
}

fn normalize_repo_rel(repo_root: &Path, raw: &str) -> String {
    let p = Path::new(raw);
    let stripped = p.strip_prefix(repo_root).unwrap_or(p);
    stripped
        .to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

fn point_span(line: u32, col: u32) -> SourceSpan {
    let l = line.max(1);
    let c = col.max(1);
    SourceSpan {
        start_line: l,
        start_col: c,
        end_line: l,
        end_col: c,
    }
}

fn make_tc_finding(
    tool: &str,
    rule_id: &str,
    file_path: &str,
    span: SourceSpan,
    message: String,
) -> DiagnosticFinding {
    let ast_hash = blake3::hash(format!("{tool}:{rule_id}:{file_path}:{message}").as_bytes())
        .to_hex()
        .to_string();
    let fp = StableFingerprint::compute(tool, rule_id, file_path, &ast_hash);
    DiagnosticFinding {
        tool: tool.to_string(),
        rule_id: rule_id.to_string(),
        category: FindingCategory::ToolchainGate,
        severity: Severity::Error,
        message,
        file_path: file_path.to_string(),
        span,
        fingerprint: fp,
        suppression_reason: None,
        description: None,
        proof_class: None,
        shape_metric: None,
    }
}
