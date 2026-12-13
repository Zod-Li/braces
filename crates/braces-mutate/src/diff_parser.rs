use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::MutateError;

/// Added/modified 1-based line numbers for a single file in a unified Git diff.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DiffFileHunk {
    pub file_path: String,
    pub added_lines: Vec<u32>,
}

/// Parses standard unified diff output into per-file modified 1-based line sets.
#[must_use]
pub fn parse_unified_diff(diff_text: &str) -> Vec<DiffFileHunk> {
    let mut by_file: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    let mut current_file: Option<String> = None;
    let mut current_new_line: Option<u32> = None;

    for line in diff_text.lines() {
        if let Some(header) = parse_header_file_line(line) {
            current_file = match header {
                HeaderFile::File(path) => Some(path),
                HeaderFile::DevNull => None,
            };
            current_new_line = None;
            continue;
        }
        if line.starts_with("--- ") || line.starts_with("diff --git ") {
            current_new_line = None;
            continue;
        }
        if line.starts_with("@@ ") {
            current_new_line = parse_plus_hunk_range(line).map(|(start, _)| start);
            continue;
        }
        advance_hunk_cursor(line, current_file.as_deref(), &mut current_new_line, &mut by_file);
    }

    by_file
        .into_iter()
        .map(|(file_path, mut added_lines)| {
            added_lines.sort_unstable();
            added_lines.dedup();
            DiffFileHunk { file_path, added_lines }
        })
        .collect()
}

enum HeaderFile {
    File(String),
    DevNull,
}

fn parse_header_file_line(line: &str) -> Option<HeaderFile> {
    let rest = line.strip_prefix("+++ ")?;
    let clean = rest.trim().strip_prefix("b/").unwrap_or(rest.trim());
    if clean == "/dev/null" || clean.is_empty() {
        Some(HeaderFile::DevNull)
    } else {
        Some(HeaderFile::File(clean.replace('\\', "/")))
    }
}

fn advance_hunk_cursor(
    line: &str,
    current_file: Option<&str>,
    cursor: &mut Option<u32>,
    by_file: &mut BTreeMap<String, Vec<u32>>,
) {
    let (Some(file), Some(line_num)) = (current_file, *cursor) else {
        return;
    };
    if line.starts_with('\\') || line.starts_with('-') {
        return;
    }
    if line.starts_with('+') {
        by_file.entry(file.to_string()).or_default().push(line_num);
    }
    *cursor = Some(line_num.saturating_add(1));
}

/// Collects modified line hunks using `git diff --unified=0` inside `repo_root`.
pub fn collect_git_diff_hunks(
    repo_root: &Path,
    base_ref: Option<&str>,
) -> Result<Vec<DiffFileHunk>, MutateError> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo_root).arg("diff").arg("--unified=0");
    if let Some(base) = base_ref {
        cmd.arg(format!("{base}..HEAD"));
    }
    let out = cmd.output()?;
    if !out.status.success() {
        return Err(MutateError::GitDiff(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(parse_unified_diff(&text))
}

fn parse_plus_hunk_range(header: &str) -> Option<(u32, u32)> {
    let plus_part = header.split('+').nth(1)?;
    let range_str = plus_part.split_whitespace().next()?;
    if let Some((s, c)) = range_str.split_once(',') {
        let start = s.parse::<u32>().ok()?;
        let count = c.parse::<u32>().ok()?;
        Some((start, count))
    } else {
        let start = range_str.parse::<u32>().ok()?;
        Some((start, 1))
    }
}
