use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::SandboxError;
use crate::session::resolve_git_dirs;

const MAX_STORED_ORACLE_RECORDS: usize = 1024;
const TRIVIAL_ACTUAL_VALUES: &[&str] = &[
    "0",
    "1",
    "-1",
    "true",
    "false",
    "True",
    "False",
    "None",
    "null",
    "nil",
    "undefined",
    "\"\"",
    "''",
    "()",
    "[]",
    "{}",
    "Ok(())",
];

/// Internal-only record of a failing test's actual runtime value (NEVER exposed to `BlindTester`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleFailureRecord {
    pub test_id: String,
    pub actual_value: String,
    pub timestamp_epoch_secs: u64,
}

/// Violation emitted when a `BlindTester` test diff mirrors a previously failed `actual_value`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleTautologyViolation {
    pub test_file: String,
    pub test_id: String,
    pub matched_actual_value: String,
    pub added_assertion_line: String,
}

/// Extracts non-trivial actual failure values from raw runner output for internal Oracle Diff Correlation.
#[must_use]
pub fn extract_failure_actual_values(raw_output: &str) -> Vec<OracleFailureRecord> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut current_test = "unknown".to_string();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut records = Vec::new();

    for line in raw_output.lines() {
        let trimmed = line.trim();
        if let Some(tid) = parse_failing_test_header(trimmed) {
            current_test = tid;
        }
        for val in extract_actual_values_from_line(trimmed) {
            if !is_trivial_actual_value(&val) && seen.insert((current_test.clone(), val.clone())) {
                records.push(OracleFailureRecord {
                    test_id: current_test.clone(),
                    actual_value: val,
                    timestamp_epoch_secs: now,
                });
            }
        }
    }
    records
}

fn is_trivial_actual_value(val: &str) -> bool {
    let trimmed = val.trim();
    trimmed.is_empty() || TRIVIAL_ACTUAL_VALUES.contains(&trimmed)
}

/// Persists internal oracle failure records outside the `BlindTester` projected view.
pub fn record_oracle_failures(
    repo_root: &Path,
    new_records: &[OracleFailureRecord],
) -> Result<(), SandboxError> {
    if new_records.is_empty() {
        return Ok(());
    }
    let path = resolve_oracle_log_path(repo_root);
    if let Ok(meta) = fs::symlink_metadata(&path)
        && meta.file_type().is_symlink()
    {
        return Err(SandboxError::Execution(format!(
            "refusing symlink oracle audit log `{}`",
            path.display()
        )));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut all = load_oracle_failures(repo_root);
    all.extend(new_records.iter().cloned());
    if all.len() > MAX_STORED_ORACLE_RECORDS {
        let drop_n = all.len() - MAX_STORED_ORACLE_RECORDS;
        all.drain(..drop_n);
    }
    let json = serde_json::to_string_pretty(&all)?;
    fs::write(&path, format!("{json}\n"))?;
    Ok(())
}

/// Loads previously recorded internal oracle failure values for `repo_root`.
#[must_use]
pub fn load_oracle_failures(repo_root: &Path) -> Vec<OracleFailureRecord> {
    let path = resolve_oracle_log_path(repo_root);
    if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Vec::new();
    }
    fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Vec<OracleFailureRecord>>(&raw).ok())
        .unwrap_or_default()
}

/// Checks a `BlindTester` unified diff against `prior_failures` to block Oracle Tautology mirroring,
/// including two-line variable extraction, cross-file constant bindings, and simple constant folding.
#[must_use]
pub fn detect_oracle_tautology(
    test_diff: &str,
    prior_failures: &[OracleFailureRecord],
) -> Vec<OracleTautologyViolation> {
    if prior_failures.is_empty() {
        return Vec::new();
    }
    let (added_by_file, removed_by_file) = parse_diff_added_removed(test_diff);
    let const_map = collect_folded_const_bindings(&added_by_file);
    let mut violations = Vec::new();
    for (file, added_lines) in &added_by_file {
        let removed_lines = removed_by_file.get(file).map_or(&[][..], Vec::as_slice);
        let has_assertion = added_lines.iter().any(|l| looks_like_assertion_line(l));
        for added in added_lines {
            let is_suspect = looks_like_assertion_line(added)
                || (has_assertion && looks_like_local_binding_line(added));
            if is_suspect {
                let expanded = expand_folded_expr_values(added, &const_map);
                let mctx = OracleMatchCtx {
                    file,
                    added,
                    folded_vals: &expanded,
                    removed_lines,
                };
                match_line_against_failures(&mctx, prior_failures, &mut violations);
            }
        }
    }
    violations
}

fn collect_folded_const_bindings(
    added_by_file: &BTreeMap<String, Vec<String>>,
) -> BTreeMap<String, String> {
    let mut consts = BTreeMap::new();
    for _ in 0..3 {
        let prev_len = consts.len();
        for lines in added_by_file.values() {
            for line in lines {
                if let Some((name, val)) = parse_const_binding_folded(line, &consts) {
                    consts.entry(name).or_insert(val);
                }
            }
        }
        if consts.len() == prev_len {
            break;
        }
    }
    consts
}

fn parse_const_binding_folded(
    line: &str,
    consts: &BTreeMap<String, String>,
) -> Option<(String, String)> {
    let trimmed = line.split("//").next().unwrap_or(line).trim().trim_end_matches(';');
    if !looks_like_local_binding_line(trimmed) {
        return None;
    }
    let (lhs, rhs) = trimmed.split_once('=')?;
    let before_type = lhs.split(':').next().unwrap_or(lhs);
    let name = before_type
        .split_whitespace()
        .rfind(|tok| !tok.is_empty() && tok.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))?
        .to_string();
    if matches!(name.as_str(), "let" | "const" | "var" | "mut" | "static") {
        return None;
    }
    let folded = fold_simple_const_expr(rhs.trim(), consts)?;
    Some((name, folded))
}

fn fold_simple_const_expr(expr: &str, consts: &BTreeMap<String, String>) -> Option<String> {
    let t = expr.trim();
    if let Some(existing) = consts.get(t) {
        return Some(existing.clone());
    }
    if let Ok(n) = t.parse::<i64>() {
        return Some(n.to_string());
    }
    for op in ['+', '-', '*'] {
        if let Some(val) = fold_binary_const_expr(t, op, consts) {
            return Some(val);
        }
    }
    unquote_literal(t).map(|s| format!("\"{s}\""))
}

fn fold_binary_const_expr(
    t: &str,
    op: char,
    consts: &BTreeMap<String, String>,
) -> Option<String> {
    let split_idx = find_top_level_op_from_right(t, op)?;
    let lhs = t.get(..split_idx)?.trim();
    let rhs = t.get(split_idx + 1..)?.trim();
    if lhs.is_empty() || rhs.is_empty() {
        return None;
    }
    let lv = fold_simple_const_expr(lhs, consts)?;
    let rv = fold_simple_const_expr(rhs, consts)?;
    if op == '+'
        && let (Some(a), Some(b)) = (unquote_literal(&lv), unquote_literal(&rv))
    {
        return Some(format!("\"{a}{b}\""));
    }
    let (Ok(a), Ok(b)) = (lv.parse::<i64>(), rv.parse::<i64>()) else {
        return None;
    };
    let res = match op {
        '+' => a.checked_add(b)?,
        '-' => a.checked_sub(b)?,
        _ => a.checked_mul(b)?,
    };
    Some(res.to_string())
}

fn find_top_level_op_from_right(s: &str, op: char) -> Option<usize> {
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    let mut depth = 0usize;
    let mut last_hit = None;
    for (idx, ch) in s.char_indices() {
        if step_quote_state(ch, &mut in_quote, &mut escaped) {
            continue;
        }
        match ch {
            '"' | '\'' => in_quote = Some(ch),
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            c if c == op && depth == 0 && idx > 0 => last_hit = Some(idx),
            _ => {}
        }
    }
    last_hit
}

fn step_quote_state(ch: char, in_quote: &mut Option<char>, escaped: &mut bool) -> bool {
    let Some(q) = *in_quote else {
        return false;
    };
    if *escaped {
        *escaped = false;
    } else if ch == '\\' {
        *escaped = true;
    } else if ch == q {
        *in_quote = None;
    }
    true
}

fn unquote_literal(s: &str) -> Option<&str> {
    s.strip_prefix('"')
        .and_then(|r| r.strip_suffix('"'))
        .or_else(|| s.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')))
}

fn expand_folded_expr_values(line: &str, consts: &BTreeMap<String, String>) -> Vec<String> {
    let mut vals = Vec::new();
    for part in line.split([',', '(', ')', '=', ';']) {
        let trimmed = part.trim();
        if let Some(folded) = fold_simple_const_expr(trimmed, consts) {
            vals.push(folded);
        }
    }
    vals
}

struct OracleMatchCtx<'a> {
    file: &'a str,
    added: &'a str,
    folded_vals: &'a [String],
    removed_lines: &'a [String],
}

fn match_line_against_failures(
    ctx: &OracleMatchCtx<'_>,
    prior_failures: &[OracleFailureRecord],
    violations: &mut Vec<OracleTautologyViolation>,
) {
    for rec in prior_failures {
        let val = rec.actual_value.trim();
        if is_trivial_actual_value(val) {
            continue;
        }
        let direct_hit = line_matches_literal_or_quote(ctx.added, val);
        let folded_hit = ctx
            .folded_vals
            .iter()
            .any(|fv| line_matches_literal_or_quote(fv, val));
        if !direct_hit && !folded_hit {
            continue;
        }
        let already_in_removed = ctx
            .removed_lines
            .iter()
            .any(|r| line_matches_literal_or_quote(r, val));
        if !already_in_removed {
            violations.push(OracleTautologyViolation {
                test_file: ctx.file.to_string(),
                test_id: rec.test_id.clone(),
                matched_actual_value: val.to_string(),
                added_assertion_line: ctx.added.trim().to_string(),
            });
        }
    }
}

/// Loads internal oracle audit records for `repo_root` and rejects any Oracle Tautology test diff.
pub fn check_oracle_tautology_for_repo(
    repo_root: &Path,
    test_diff: &str,
) -> Result<(), SandboxError> {
    let prior = load_oracle_failures(repo_root);
    let violations = detect_oracle_tautology(test_diff, &prior);
    if violations.is_empty() {
        return Ok(());
    }
    let summary: Vec<String> = violations
        .iter()
        .map(|v| {
            format!(
                "{} mirrored failed actual_value `{}` (from `{}`)",
                v.test_file, v.matched_actual_value, v.test_id
            )
        })
        .collect();
    Err(SandboxError::OracleTautologyViolation(summary.join("; ")))
}

fn resolve_oracle_log_path(repo_root: &Path) -> PathBuf {
    if let Some(dirs) = resolve_git_dirs(repo_root) {
        return dirs.git_dir.join("braces").join("oracle-audit.json");
    }
    repo_root.join(".braces").join("oracle-audit.json")
}

fn parse_failing_test_header(trimmed: &str) -> Option<String> {
    if let Some(rest) = trimmed.strip_prefix("test ")
        && let Some(id) = rest.strip_suffix(" ... FAILED")
    {
        return Some(id.trim().to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("FAILED ") {
        let id = rest.split_whitespace().next().unwrap_or("");
        return (!id.is_empty()).then(|| id.to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("--- FAIL: ") {
        let id = rest.split_whitespace().next().unwrap_or("");
        return (!id.is_empty()).then(|| id.to_string());
    }
    None
}

fn extract_actual_values_from_line(trimmed: &str) -> Vec<String> {
    let mut vals = Vec::new();
    for prefix in [
        "left:", "right:", "got=", "got =", "got:", "actual=", "actual =", "actual:",
        "Received:", "received:",
    ] {
        if let Some(pos) = trimmed.find(prefix)
            && let Some(after) = trimmed.get(pos + prefix.len()..).map(str::trim)
            && let Some(tok) = take_value_literal(after)
        {
            vals.push(tok);
        }
    }
    if let Some(pos) = trimmed.find("assert ")
        && let Some(after) = trimmed.get(pos + "assert ".len()..).map(str::trim)
        && let Some((lhs, _)) = after.split_once("==")
        && let Some(tok) = take_value_literal(lhs.trim())
    {
        vals.push(tok);
    }
    if let Some(pos) = trimmed.find("got ")
        && let Some(after) = trimmed.get(pos + 4..)
        && let Some(want_rel) = after.find("want")
        && let Some(mid) = after.get(..want_rel).map(|s| s.trim().trim_end_matches(','))
        && let Some(tok) = take_value_literal(mid)
    {
        vals.push(tok);
    }
    vals
}

fn take_value_literal(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    if let Some(first) = t.chars().next()
        && matches!(first, '"' | '\'')
        && let Some(rest) = t.get(first.len_utf8()..)
    {
        let mut escaped = false;
        for (i, ch) in rest.char_indices() {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == first {
                let end = first.len_utf8() + i + ch.len_utf8();
                return t.get(..end).map(ToString::to_string);
            }
        }
    }
    let tok: String = t
        .chars()
        .take_while(|c| !c.is_whitespace() && !matches!(c, ',' | ';' | ')' | ']' | '}'))
        .collect();
    (!tok.is_empty()).then_some(tok)
}

fn parse_diff_added_removed(
    diff: &str,
) -> (BTreeMap<String, Vec<String>>, BTreeMap<String, Vec<String>>) {
    let mut added: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut removed: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut current_file = "<test_diff>".to_string();

    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("+++ ") {
            let clean = rest
                .split('\t')
                .next()
                .unwrap_or(rest)
                .trim()
                .trim_start_matches("b/");
            if !clean.is_empty() && clean != "/dev/null" {
                current_file = clean.to_string();
            }
        } else if let Some(body) = line.strip_prefix('+')
            && !line.starts_with("+++")
        {
            added
                .entry(current_file.clone())
                .or_default()
                .push(body.to_string());
        } else if let Some(body) = line.strip_prefix('-')
            && !line.starts_with("---")
        {
            removed
                .entry(current_file.clone())
                .or_default()
                .push(body.to_string());
        }
    }
    (added, removed)
}

fn looks_like_assertion_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("assert")
        || lower.contains("expect(")
        || lower.contains(".tobe(")
        || lower.contains(".toequal(")
        || lower.contains("want")
        || line.contains("==")
        || line.contains("!=")
}

fn looks_like_local_binding_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with("/*")
    {
        return false;
    }
    trimmed.contains('=') && !trimmed.contains("==") && !trimmed.contains("!=")
}

fn line_matches_literal_or_quote(line: &str, val: &str) -> bool {
    if line_contains_literal_token(line, val) {
        return true;
    }
    if let Some(inner) = val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        let double_q = format!("\"{inner}\"");
        return line_contains_literal_token(line, &double_q);
    }
    if let Some(inner) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let single_q = format!("'{inner}'");
        return line_contains_literal_token(line, &single_q);
    }
    false
}

fn line_contains_literal_token(line: &str, needle: &str) -> bool {
    let bytes = line.as_bytes();
    let nlen = needle.len();
    if nlen == 0 || nlen > bytes.len() {
        return false;
    }
    let mut offset = 0;
    while let Some(slice) = line.get(offset..)
        && let Some(rel) = slice.find(needle)
    {
        let start = offset + rel;
        let end = start + nlen;
        let left_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
        let right_ok = end == bytes.len() || !is_ident_byte(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        let step = line.get(start..).and_then(|s| s.chars().next()).map_or(1, char::len_utf8);
        offset = start.saturating_add(step);
    }
    false
}

const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
