use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::Command;

use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, Node};
use braces_ir::{IgnoreMatcher, read_bounded_regular_file};
use braces_syntax::{BracesLang, is_non_comment_named, is_test_path};
use serde::{Deserialize, Serialize};

use crate::MutateError;

const GIT_EMPTY_TREE_OID: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
const MAX_UNTRACKED_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_EXPLICIT_DIFF_BYTES: u64 = 16 * 1024 * 1024;

/// Inclusive 1-based line interval covering an enclosing AST statement, guard, or expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LineRange {
    pub start: u32,
    pub end: u32,
}

impl LineRange {
    /// Returns `true` when `line` lies inside `[self.start, self.end]`.
    #[must_use]
    pub const fn contains(self, line: u32) -> bool {
        line >= self.start && line <= self.end
    }
}

/// Production diff hunk with complete enclosing AST spans and mutable-AST classification.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DiffFileHunk {
    pub file_path: String,
    pub added_lines: Vec<u32>,
    #[serde(default)]
    pub deleted_anchors: Vec<u32>,
    #[serde(default)]
    pub stmt_ranges: Vec<LineRange>,
    #[serde(default)]
    pub has_mutable_ast: bool,
}

/// Complete filtered production diff bundle ready for external mutation runners.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ScopedDiffBundle {
    pub hunks: Vec<DiffFileHunk>,
    pub unified_diff: String,
    pub diff_blake3: String,
    pub has_any_mutable_ast: bool,
}

#[derive(Default)]
struct HunkCursorState {
    file: Option<String>,
    new_line: Option<u32>,
    rem_old: u32,
    rem_new: u32,
}

impl HunkCursorState {
    const fn in_hunk(&self) -> bool {
        self.rem_old > 0 || self.rem_new > 0
    }
}

/// Parses a standard unified diff into per-file 1-based added/modified line sets and deletion anchors.
#[must_use]
pub fn parse_unified_diff(diff_text: &str) -> Vec<DiffFileHunk> {
    let mut added_by_file: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    let mut del_by_file: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    let mut st = HunkCursorState::default();

    for line in diff_text.lines() {
        if st.in_hunk() {
            advance_hunk_cursor(line, &mut st, &mut added_by_file, &mut del_by_file);
        } else {
            process_non_hunk_line(line, &mut st);
        }
    }

    let mut all_files: BTreeSet<String> = added_by_file.keys().cloned().collect();
    all_files.extend(del_by_file.keys().cloned());
    all_files
        .into_iter()
        .map(|file_path| {
            let mut added_lines = added_by_file.remove(&file_path).unwrap_or_default();
            added_lines.sort_unstable();
            added_lines.dedup();
            let mut deleted_anchors = del_by_file.remove(&file_path).unwrap_or_default();
            deleted_anchors.sort_unstable();
            deleted_anchors.dedup();
            DiffFileHunk {
                file_path,
                added_lines,
                deleted_anchors,
                stmt_ranges: Vec::new(),
                has_mutable_ast: false,
            }
        })
        .collect()
}

fn process_non_hunk_line(line: &str, st: &mut HunkCursorState) {
    if let Some(header) = parse_header_file_line(line) {
        st.file = match header {
            HeaderFile::File(path) => Some(path),
            HeaderFile::DevNull => None,
        };
        st.new_line = None;
    } else if line.starts_with("--- ") || line.starts_with("diff --git ") {
        st.new_line = None;
    } else if line.starts_with("@@ ")
        && let Some((old_c, new_s, new_c)) = parse_hunk_header(line)
    {
        st.new_line = Some(new_s);
        st.rem_old = old_c;
        st.rem_new = new_c;
    }
}

/// Builds a clean production-only diff bundle including untracked new source files.
pub fn build_production_diff_bundle(
    repo_root: &Path,
    ignores: &[String],
    explicit_diff: Option<&Path>,
    base_ref: Option<&str>,
) -> Result<ScopedDiffBundle, MutateError> {
    let ignore_matcher = IgnoreMatcher::compile_lossy(ignores);
    let raw_diff = match explicit_diff {
        Some(path) => read_bounded_regular_file(path, MAX_EXPLICIT_DIFF_BYTES, "explicit diff file")
            .map_err(|e| MutateError::GitDiff(e.to_string()))?,
        None => collect_git_diff_with_untracked(repo_root, base_ref, &ignore_matcher)?,
    };
    let filtered_diff = filter_production_diff_sections(&raw_diff, &ignore_matcher);
    let parsed = parse_unified_diff(&filtered_diff);
    let mut hunks = Vec::with_capacity(parsed.len());
    let mut has_any_mutable_ast = false;
    for mut hunk in parsed {
        if is_test_path(&hunk.file_path) || ignore_matcher.is_ignored(&hunk.file_path) {
            continue;
        }
        enrich_hunk_ast(repo_root, &mut hunk);
        has_any_mutable_ast |= hunk.has_mutable_ast;
        hunks.push(hunk);
    }
    let diff_blake3 = blake3::hash(filtered_diff.as_bytes()).to_hex().to_string();
    Ok(ScopedDiffBundle {
        hunks,
        unified_diff: filtered_diff,
        diff_blake3,
        has_any_mutable_ast,
    })
}

fn collect_git_diff_with_untracked(
    repo_root: &Path,
    base_ref: Option<&str>,
    ignore_matcher: &IgnoreMatcher,
) -> Result<String, MutateError> {
    let mut combined = run_git_diff(repo_root, base_ref)?;
    for rel in list_untracked_files(repo_root)? {
        let norm = rel.replace('\\', "/");
        if is_test_path(&norm) || ignore_matcher.is_ignored(&norm) {
            continue;
        }
        let abs = repo_root.join(&norm);
        if BracesLang::from_extension(&abs).is_none()
            || !abs.is_file()
            || fs::metadata(&abs).is_ok_and(|m| m.len() > MAX_UNTRACKED_FILE_BYTES)
        {
            continue;
        }
        if let Ok(content) = fs::read_to_string(&abs) {
            append_synthesized_new_file_diff(&mut combined, &norm, &content);
        }
    }
    Ok(combined)
}

fn resolve_safe_base_oid(repo_root: &Path, base_ref: &str) -> Result<String, MutateError> {
    let trimmed = base_ref.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.chars().any(|c| c.is_ascii_control() || c.is_whitespace())
    {
        return Err(MutateError::GitDiff(format!(
            "refusing unsafe git base ref `{base_ref}`"
        )));
    }
    for suffix in ["^{commit}", "^{tree}"] {
        let spec = format!("{trimmed}{suffix}");
        let out = Command::new("git")
            .arg("-C")
            .arg(repo_root)
            .args(["rev-parse", "--verify", "--end-of-options", &spec])
            .output()?;
        if out.status.success() {
            let oid = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !oid.is_empty() {
                return Ok(oid);
            }
        }
    }
    Err(MutateError::GitDiff(format!(
        "git base ref `{trimmed}` could not be resolved to a valid commit or tree"
    )))
}

fn run_git_diff(repo_root: &Path, base_ref: Option<&str>) -> Result<String, MutateError> {
    let target_oid = match base_ref {
        Some(base) => resolve_safe_base_oid(repo_root, base)?,
        None if git_has_head(repo_root) => "HEAD".to_string(),
        None => GIT_EMPTY_TREE_OID.to_string(),
    };
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["-c", "core.quotePath=false", "diff", "--unified=0", &target_oid, "--"])
        .output()?;
    if !out.status.success() {
        return Err(MutateError::GitDiff(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn git_has_head(repo_root: &Path) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn list_untracked_files(repo_root: &Path) -> Result<Vec<String>, MutateError> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["ls-files", "-z", "--others", "--exclude-standard"])
        .output()?;
    if !out.status.success() {
        return Ok(Vec::new());
    }
    Ok(out
        .stdout
        .split(|&b| b == 0)
        .filter(|slice| !slice.is_empty())
        .map(|slice| String::from_utf8_lossy(slice).to_string())
        .collect())
}

fn append_synthesized_new_file_diff(out: &mut String, rel_path: &str, content: &str) {
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() {
        return;
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    let _ = write!(
        out,
        "diff --git a/{rel_path} b/{rel_path}\nnew file mode 100644\n--- /dev/null\n+++ b/{rel_path}\n@@ -0,0 +1,{} @@\n",
        lines.len()
    );
    for line in lines {
        out.push('+');
        out.push_str(line);
        out.push('\n');
    }
}

fn filter_production_diff_sections(raw_diff: &str, ignore_matcher: &IgnoreMatcher) -> String {
    let mut kept = String::with_capacity(raw_diff.len());
    let mut section = String::new();
    let mut current_rel: Option<String> = None;
    let mut rem_old = 0u32;
    let mut rem_new = 0u32;

    for line in raw_diff.lines() {
        if rem_old > 0 || rem_new > 0 {
            step_filter_counters(line, &mut rem_old, &mut rem_new);
            section.push_str(line);
            section.push('\n');
            continue;
        }
        if line.starts_with("diff --git ") || (line.starts_with("--- ") && current_rel.is_some()) {
            flush_diff_section(&section, current_rel.as_deref(), ignore_matcher, &mut kept);
            section.clear();
            current_rel = None;
        }
        if let Some(HeaderFile::File(path)) = parse_header_file_line(line) {
            current_rel = Some(path);
        } else if line.starts_with("@@ ")
            && let Some((o, _, n)) = parse_hunk_header(line)
        {
            rem_old = o;
            rem_new = n;
        }
        section.push_str(line);
        section.push('\n');
    }
    flush_diff_section(&section, current_rel.as_deref(), ignore_matcher, &mut kept);
    kept
}

fn step_filter_counters(line: &str, rem_old: &mut u32, rem_new: &mut u32) {
    if line.starts_with('\\') {
        return;
    }
    if line.starts_with('-') {
        *rem_old = rem_old.saturating_sub(1);
    } else if line.starts_with('+') {
        *rem_new = rem_new.saturating_sub(1);
    } else {
        *rem_old = rem_old.saturating_sub(1);
        *rem_new = rem_new.saturating_sub(1);
    }
}

fn flush_diff_section(
    section: &str,
    rel: Option<&str>,
    ignore_matcher: &IgnoreMatcher,
    out: &mut String,
) {
    if let Some(path) = rel
        && !is_test_path(path)
        && !ignore_matcher.is_ignored(path)
    {
        out.push_str(section);
    }
}

fn enrich_hunk_ast(repo_root: &Path, hunk: &mut DiffFileHunk) {
    let abs = repo_root.join(&hunk.file_path);
    let Some(lang) = BracesLang::from_extension(&abs) else {
        return;
    };
    let Ok(source) = fs::read_to_string(&abs) else {
        return;
    };
    let root = AstGrep::new(&source, lang);
    let mut changed_set: BTreeSet<u32> = hunk.added_lines.iter().copied().collect();
    changed_set.extend(hunk.deleted_anchors.iter().copied());
    let mut ranges: BTreeSet<LineRange> = BTreeSet::new();
    let mut has_mutable = !hunk.deleted_anchors.is_empty();

    for node in root.root().dfs() {
        inspect_ast_node_for_hunk(&node, &changed_set, &mut ranges, &mut has_mutable);
    }
    for &l in &changed_set {
        ranges.insert(LineRange { start: l, end: l });
    }
    hunk.stmt_ranges = ranges.into_iter().collect();
    hunk.has_mutable_ast = has_mutable;
}

fn inspect_ast_node_for_hunk(
    node: &Node<'_, StrDoc<BracesLang>>,
    changed_set: &BTreeSet<u32>,
    ranges: &mut BTreeSet<LineRange>,
    has_mutable: &mut bool,
) {
    let start = u32::try_from(node.start_pos().line() + 1).unwrap_or(u32::MAX);
    let end = u32::try_from(node.end_pos().line() + 1).unwrap_or(u32::MAX);
    if !changed_set.iter().any(|&l| l >= start && l <= end) {
        return;
    }
    record_node_envelope(node, start, end, changed_set, ranges);
    if !*has_mutable
        && is_executable_changed_node(node, changed_set)
        && !is_non_executable_context(node)
    {
        *has_mutable = true;
    }
}

fn record_node_envelope(
    node: &Node<'_, StrDoc<BracesLang>>,
    start: u32,
    end: u32,
    changed_set: &BTreeSet<u32>,
    ranges: &mut BTreeSet<LineRange>,
) {
    let kind = node.kind();
    if is_function_envelope(kind.as_ref()) {
        let brace_line = find_header_end_line(node, start);
        ranges.insert(LineRange { start, end: brace_line });
    } else if is_branch_header_envelope(kind.as_ref()) {
        let header_end = find_header_end_line(node, start);
        if changed_set.iter().any(|&l| l >= start && l <= header_end) {
            ranges.insert(LineRange { start, end: header_end });
        }
    } else if is_stmt_or_expr_envelope(kind.as_ref()) && !has_compound_control_child(node) {
        ranges.insert(LineRange { start, end });
    }
}

fn has_compound_control_child(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    node.children().any(|child| {
        matches!(
            child.kind().as_ref(),
            "if_expression"
                | "if_statement"
                | "match_expression"
                | "switch_statement"
                | "while_expression"
                | "while_statement"
                | "for_expression"
                | "for_statement"
                | "loop_expression"
                | "block"
                | "statement_block"
                | "compound_statement"
                | "closure_expression"
                | "arrow_function"
        )
    })
}

fn find_header_end_line(node: &Node<'_, StrDoc<BracesLang>>, fallback: u32) -> u32 {
    if let Some(cond) = node.field("condition") {
        let cond_end = u32::try_from(cond.end_pos().line() + 1).unwrap_or(fallback);
        return cond_end.max(fallback);
    }
    if let Some(body) = node.field("body").or_else(|| node.field("consequence")) {
        let line = u32::try_from(body.start_pos().line() + 1).unwrap_or(fallback);
        return line.max(fallback);
    }
    fallback
}

fn is_function_envelope(kind: &str) -> bool {
    matches!(
        kind,
        "function_item"
            | "function_declaration"
            | "function_definition"
            | "method_declaration"
            | "method_definition"
    )
}

fn is_branch_header_envelope(kind: &str) -> bool {
    matches!(
        kind,
        "if_expression"
            | "if_statement"
            | "while_expression"
            | "while_statement"
            | "for_expression"
            | "for_statement"
    )
}

fn is_stmt_or_expr_envelope(kind: &str) -> bool {
    matches!(
        kind,
        "expression_statement"
            | "return_statement"
            | "return_expression"
            | "let_declaration"
            | "assignment_expression"
            | "compound_assignment_expr"
            | "binary_expression"
            | "comparison_operator"
            | "boolean_operator"
            | "conditional_expression"
            | "ternary_expression"
            | "match_arm"
    )
}

fn is_executable_changed_node(
    node: &Node<'_, StrDoc<BracesLang>>,
    changed_set: &BTreeSet<u32>,
) -> bool {
    if !is_non_comment_named(node) {
        return false;
    }
    let start = u32::try_from(node.start_pos().line() + 1).unwrap_or(u32::MAX);
    let end = u32::try_from(node.end_pos().line() + 1).unwrap_or(u32::MAX);
    if !changed_set.contains(&start) && !changed_set.contains(&end) {
        return false;
    }
    matches!(
        node.kind().as_ref(),
        "if_expression" | "if_statement" | "match_expression" | "match_arm" | "switch_statement"
            | "while_expression" | "while_statement" | "for_expression" | "for_statement"
            | "loop_expression" | "conditional_expression" | "ternary_expression"
            | "binary_expression" | "unary_expression" | "not_operator" | "boolean_operator"
            | "comparison_operator" | "assignment_expression" | "compound_assignment_expr"
            | "augmented_assignment" | "call_expression" | "call" | "method_invocation"
            | "macro_invocation" | "return_expression" | "return_statement" | "const_item"
            | "static_item" | "let_declaration" | "true" | "false" | "boolean_literal"
            | "integer_literal" | "float_literal" | "number" | "string_literal"
    ) && is_inside_executable_owner(node)
}

fn is_inside_executable_owner(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let mut cur = Some(node.clone());
    while let Some(n) = cur {
        if matches!(
            n.kind().as_ref(),
            "function_item" | "function_declaration" | "function_definition"
                | "method_declaration" | "method_definition" | "const_item" | "static_item"
                | "arrow_function" | "closure_expression"
        ) {
            return true;
        }
        cur = n.parent();
    }
    false
}

fn is_non_executable_context(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let mut cur = Some(node.clone());
    while let Some(n) = cur {
        if matches!(
            n.kind().as_ref(),
            "attribute_item" | "inner_attribute_item" | "decorator" | "use_declaration"
                | "import_statement" | "import_from_statement" | "import_declaration"
                | "package_clause" | "parameters" | "formal_parameters"
        ) {
            return true;
        }
        cur = n.parent();
    }
    false
}

enum HeaderFile {
    File(String),
    DevNull,
}

fn parse_header_file_line(line: &str) -> Option<HeaderFile> {
    let rest = line.strip_prefix("+++ ")?;
    let path_part = rest.split('\t').next().unwrap_or(rest).trim();
    let unquoted = unquote_git_path(path_part);
    let clean = unquoted.strip_prefix("b/").unwrap_or(&unquoted);
    if clean == "/dev/null" || clean.is_empty() {
        Some(HeaderFile::DevNull)
    } else {
        Some(HeaderFile::File(clean.replace('\\', "/")))
    }
}

fn unquote_git_path(raw: &str) -> String {
    let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return raw.to_string();
    };
    let mut bytes = Vec::with_capacity(inner.len());
    let raw_bytes = inner.as_bytes();
    let mut i = 0;
    while i < raw_bytes.len() {
        if raw_bytes[i] == b'\\' && i + 1 < raw_bytes.len() {
            let (decoded, step) = decode_git_escape(&raw_bytes[i + 1..]);
            bytes.push(decoded);
            i += 1 + step;
        } else {
            bytes.push(raw_bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&bytes).to_string()
}

fn decode_git_escape(rest: &[u8]) -> (u8, usize) {
    if rest.len() >= 3 && rest[..3].iter().all(|b| (b'0'..=b'7').contains(b)) {
        let val = ((rest[0] - b'0') << 6) | ((rest[1] - b'0') << 3) | (rest[2] - b'0');
        return (val, 3);
    }
    let ch = match rest[0] {
        b'n' => b'\n',
        b't' => b'\t',
        b'r' => b'\r',
        other => other,
    };
    (ch, 1)
}

fn advance_hunk_cursor(
    line: &str,
    st: &mut HunkCursorState,
    added_by_file: &mut BTreeMap<String, Vec<u32>>,
    del_by_file: &mut BTreeMap<String, Vec<u32>>,
) {
    if line.starts_with('\\') {
        return;
    }
    let (Some(file), Some(line_num)) = (st.file.as_deref(), st.new_line) else {
        return;
    };
    if let Some(deleted_text) = line.strip_prefix('-') {
        st.rem_old = st.rem_old.saturating_sub(1);
        let t = deleted_text.trim();
        if !t.is_empty() && !t.starts_with("//") && !t.starts_with('#') && !t.starts_with("/*") && !t.starts_with('*') {
            del_by_file.entry(file.to_string()).or_default().push(line_num.max(1));
        }
        return;
    }
    if line.starts_with('+') {
        st.rem_new = st.rem_new.saturating_sub(1);
        added_by_file.entry(file.to_string()).or_default().push(line_num.max(1));
        st.new_line = Some(line_num.saturating_add(1));
        return;
    }
    st.rem_old = st.rem_old.saturating_sub(1);
    st.rem_new = st.rem_new.saturating_sub(1);
    st.new_line = Some(line_num.saturating_add(1));
}

fn parse_hunk_header(header: &str) -> Option<(u32, u32, u32)> {
    let rest = header.strip_prefix("@@ ")?;
    let mut parts = rest.split_whitespace();
    let old_tok = parts.next()?.strip_prefix('-')?;
    let new_tok = parts.next()?.strip_prefix('+')?;
    let old_count = match old_tok.split_once(',') {
        Some((_, c)) => c.parse::<u32>().ok()?,
        None => 1,
    };
    let (new_start, new_count) = match new_tok.split_once(',') {
        Some((s, c)) => (s.parse::<u32>().ok()?, c.parse::<u32>().ok()?),
        None => (new_tok.parse::<u32>().ok()?, 1),
    };
    Some((old_count, new_start, new_count))
}
