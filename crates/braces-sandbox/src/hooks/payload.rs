use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use crate::SandboxError;

const COMMAND_KEYS: &[&str] = &["command", "cmd", "CommandLine"];
const PATH_KEYS: &[&str] = &[
    "file_path",
    "filePath",
    "notebook_path",
    "path",
    "Path",
    "AbsolutePath",
    "absolute_path",
    "target_file",
    "TargetFile",
    "targetFile",
    "TargetPath",
    "target_path",
    "SearchPath",
    "searchPath",
    "SearchDirectory",
    "DirectoryPath",
    "directory_path",
    "directoryPath",
];
const PATH_ARRAY_KEYS: &[&str] = &["paths", "files"];
const GLOB_FILTER_KEYS: &[&str] = &["glob", "include", "IncludePattern"];
const GLOB_PATTERN_TOOLS: &[&str] = &["glob", "find_by_name", "search_files"];
const RECURSIVE_READ_TOOLS: &[&str] = &[
    "grep",
    "grep_search",
    "glob",
    "find_by_name",
    "search_files",
];
const SCOPE_DIR_KEYS: &[&str] = &[
    "path",
    "Path",
    "SearchPath",
    "searchPath",
    "SearchDirectory",
    "DirectoryPath",
    "directory_path",
    "directoryPath",
];

/// Normalized agent tool category inferred from tool name and host event metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToolKind {
    Shell,
    Write,
    Read,
    Other,
}

/// Host-agnostic normalized view of a `PreTool` / `PostTool` hook payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedHookPayload {
    pub tool_kind: ToolKind,
    pub command: String,
    pub target_paths: Vec<String>,
    pub cwd_hint: Option<PathBuf>,
    pub is_recursive_read: bool,
}

/// Extracts workspace root or working directory hint from a hook JSON payload (`cwd`, `workspacePaths`, `workspace_roots`).
#[must_use]
pub fn extract_workspace_root_hint(payload_json: &str) -> Option<PathBuf> {
    let payload: Value = serde_json::from_str(payload_json).ok()?;
    extract_workspace_hint_from_value(&payload)
}

/// Extracts the first repo-relative edited file path from a `PostTool` hook JSON payload.
#[must_use]
pub fn extract_edited_rel_path(repo_root: &Path, payload_json: &str) -> Option<String> {
    let parsed = parse_hook_payload(repo_root, payload_json).ok()?;
    if parsed.tool_kind != ToolKind::Write {
        return None;
    }
    parsed
        .target_paths
        .into_iter()
        .find(|p| !p.is_empty() && p != "." && !p.starts_with('/') && !p.starts_with(".."))
}

pub(crate) fn parse_hook_payload(
    repo_root: &Path,
    payload_json: &str,
) -> Result<ParsedHookPayload, SandboxError> {
    let payload: Value = if payload_json.trim().is_empty() {
        Value::Object(serde_json::Map::new())
    } else {
        serde_json::from_str(payload_json)?
    };
    let tool_name = extract_tool_name(&payload);
    let event_name = extract_event_name(&payload);
    let cwd_hint = extract_cwd_from_value(&payload);
    let scopes = collect_arg_scopes(&payload);
    let command = first_string_in_scopes(&scopes, COMMAND_KEYS).unwrap_or_default();
    let is_recursive_read = is_recursive_read_invocation(&tool_name, &scopes);
    let mut raw_paths = collect_raw_paths(&scopes, &tool_name);
    if is_recursive_read && raw_paths.is_empty() {
        raw_paths.push(".".to_string());
    }
    let target_paths = raw_paths
        .into_iter()
        .flat_map(|raw| resolve_repo_rel_candidates(repo_root, cwd_hint.as_deref(), &raw))
        .filter(|p| !p.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let tool_kind = classify_tool_kind(&tool_name, &event_name, !command.is_empty());
    Ok(ParsedHookPayload {
        tool_kind,
        command,
        target_paths,
        cwd_hint,
        is_recursive_read,
    })
}

/// Normalizes a raw file/dir path (relative, absolute, or symlink) into a canonical-first repo-relative slash path.
pub(crate) fn normalize_repo_rel_path(
    repo_root: &Path,
    cwd_hint: Option<&Path>,
    raw: &str,
) -> String {
    let cleaned = raw.trim().replace('\\', "/");
    if cleaned.is_empty() {
        return String::new();
    }
    let (lex_target, abs_repo) = resolve_lexical_target(repo_root, cwd_hint, &cleaned);
    let canon_target = canonicalize_existing_ancestor(&lex_target);
    let canon_repo = canonicalize_existing_ancestor(&abs_repo);
    if let Some(rel) = strip_non_empty_prefix(&canon_target, &canon_repo) {
        return rel;
    }
    if let Some(rel) = strip_non_empty_prefix(&lex_target, &abs_repo) {
        return rel;
    }
    path_to_slash_str(&canon_target)
}

/// Returns both canonical and (when distinct) lexical repo-relative paths so symlink targets and link locations are both checked.
pub(crate) fn resolve_repo_rel_candidates(
    repo_root: &Path,
    cwd_hint: Option<&Path>,
    raw: &str,
) -> Vec<String> {
    let cleaned = raw.trim().replace('\\', "/");
    if cleaned.is_empty() {
        return Vec::new();
    }
    let (lex_target, abs_repo) = resolve_lexical_target(repo_root, cwd_hint, &cleaned);
    let canon_target = canonicalize_existing_ancestor(&lex_target);
    let canon_repo = canonicalize_existing_ancestor(&abs_repo);
    let mut out = Vec::with_capacity(2);
    let primary = strip_non_empty_prefix(&canon_target, &canon_repo)
        .unwrap_or_else(|| path_to_slash_str(&canon_target));
    if !primary.is_empty() {
        out.push(primary);
    }
    if let Some(lex_rel) = strip_non_empty_prefix(&lex_target, &abs_repo)
        && !lex_rel.is_empty()
        && !out.contains(&lex_rel)
    {
        out.push(lex_rel);
    }
    out
}

fn resolve_lexical_target(
    repo_root: &Path,
    cwd_hint: Option<&Path>,
    cleaned: &str,
) -> (PathBuf, PathBuf) {
    let abs_repo = anchor_to_cwd(repo_root);
    let path_obj = Path::new(cleaned);
    let joined = if path_obj.is_absolute() {
        path_obj.to_path_buf()
    } else if let Some(cwd) = cwd_hint {
        anchor_to_cwd(cwd).join(path_obj)
    } else {
        abs_repo.join(path_obj)
    };
    (lexical_normalize(&joined), abs_repo)
}

fn anchor_to_cwd(path: &Path) -> PathBuf {
    if path.is_absolute() {
        return lexical_normalize(path);
    }
    let anchored =
        std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path));
    lexical_normalize(&anchored)
}

fn canonicalize_existing_ancestor(path: &Path) -> PathBuf {
    for anc in path.ancestors() {
        if anc.as_os_str().is_empty() {
            break;
        }
        if let Ok(canon) = fs::canonicalize(anc) {
            return match path.strip_prefix(anc) {
                Ok(tail) if !tail.as_os_str().is_empty() => canon.join(tail),
                _ => canon,
            };
        }
    }
    path.to_path_buf()
}

fn strip_non_empty_prefix(candidate: &Path, base: &Path) -> Option<String> {
    if base.as_os_str().is_empty() {
        return None;
    }
    if candidate == base {
        return Some(".".to_string());
    }
    candidate.strip_prefix(base).ok().map(path_to_slash_str)
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

fn path_to_slash_str(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

fn extract_tool_name(payload: &Value) -> String {
    for key in ["tool_name", "tool", "name"] {
        if let Some(s) = payload.get(key).and_then(Value::as_str) {
            return s.to_string();
        }
    }
    payload
        .get("toolCall")
        .and_then(|tc| tc.get("name"))
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .unwrap_or_default()
}

fn extract_event_name(payload: &Value) -> String {
    payload
        .get("hook_event_name")
        .or_else(|| payload.get("hookEventName"))
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .unwrap_or_default()
}

fn extract_workspace_hint_from_value(payload: &Value) -> Option<PathBuf> {
    for arr_key in ["workspacePaths", "workspace_roots"] {
        if let Some(first) = payload
            .get(arr_key)
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            return Some(PathBuf::from(first.trim()));
        }
    }
    extract_cwd_from_value(payload)
}

fn extract_cwd_from_value(payload: &Value) -> Option<PathBuf> {
    payload
        .get("cwd")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn collect_arg_scopes(payload: &Value) -> Vec<&Value> {
    let mut scopes = vec![payload];
    if let Some(sub) = payload.get("tool_input") {
        scopes.push(sub);
    }
    if let Some(sub) = payload.get("arguments") {
        scopes.push(sub);
    }
    if let Some(sub) = payload.get("toolCall").and_then(|tc| tc.get("args")) {
        scopes.push(sub);
    }
    scopes
}

fn first_string_in_scopes(scopes: &[&Value], keys: &[&str]) -> Option<String> {
    for scope in scopes {
        for key in keys {
            if let Some(s) = scope.get(*key).and_then(Value::as_str)
                && !s.trim().is_empty()
            {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn is_recursive_read_invocation(tool_name: &str, scopes: &[&Value]) -> bool {
    let tool_lower = tool_name.trim().to_ascii_lowercase();
    if RECURSIVE_READ_TOOLS.contains(&tool_lower.as_str()) {
        return true;
    }
    scopes.iter().any(|s| {
        s.get("Recursive").and_then(Value::as_bool) == Some(true)
            || s.get("recursive").and_then(Value::as_bool) == Some(true)
    })
}

fn collect_raw_paths(scopes: &[&Value], tool_name: &str) -> Vec<String> {
    let tool_lower = tool_name.trim().to_ascii_lowercase();
    let include_pattern_key = GLOB_PATTERN_TOOLS.contains(&tool_lower.as_str());
    let mut out = Vec::new();
    for scope in scopes {
        collect_scope_paths(scope, include_pattern_key, &mut out);
    }
    out
}

fn collect_scope_paths(scope: &Value, include_pattern_key: bool, out: &mut Vec<String>) {
    for key in PATH_KEYS {
        if let Some(s) = scope.get(*key).and_then(Value::as_str)
            && !s.trim().is_empty()
        {
            out.push(s.to_string());
        }
    }
    for key in PATH_ARRAY_KEYS {
        let Some(arr) = scope.get(*key).and_then(Value::as_array) else {
            continue;
        };
        out.extend(
            arr.iter()
                .filter_map(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(ToString::to_string),
        );
    }
    collect_scope_glob_filters(scope, include_pattern_key, out);
}

fn collect_scope_glob_filters(scope: &Value, include_pattern_key: bool, out: &mut Vec<String>) {
    let base_dir = SCOPE_DIR_KEYS
        .iter()
        .find_map(|k| scope.get(*k).and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty());
    for key in GLOB_FILTER_KEYS {
        if let Some(pat) = scope.get(*key).and_then(Value::as_str) {
            push_scoped_glob_pattern(base_dir, pat, out);
        }
    }
    if include_pattern_key {
        for key in ["pattern", "Pattern"] {
            if let Some(pat) = scope.get(key).and_then(Value::as_str) {
                push_scoped_glob_pattern(base_dir, pat, out);
            }
        }
    }
}

fn push_scoped_glob_pattern(base_dir: Option<&str>, raw_pat: &str, out: &mut Vec<String>) {
    let clean = raw_pat.trim().replace('\\', "/");
    if clean.is_empty() {
        return;
    }
    if let Some(dir) = base_dir
        && !clean.starts_with('/')
    {
        let joined = format!("{}/{}", dir.trim_end_matches('/'), clean.trim_start_matches("./"));
        out.push(joined);
        return;
    }
    // Fail-closed: an unscoped recursive glob pattern without a literal root prefix
    // searches from repository root (`.`); push its literal search root so read-isolation
    // checks overlap with any `deny_read` subtree.
    let lit_root = glob_literal_dir_root(&clean);
    out.push(lit_root);
    out.push(clean);
}

fn glob_literal_dir_root(pattern: &str) -> String {
    let trimmed = pattern.trim_start_matches("./");
    let segs: Vec<&str> = trimmed
        .split('/')
        .take_while(|seg| !seg.is_empty() && !seg.contains(['*', '?', '[', '{']))
        .collect();
    if segs.is_empty() {
        ".".to_string()
    } else if pattern.starts_with('/') {
        format!("/{}", segs.join("/"))
    } else {
        segs.join("/")
    }
}

fn classify_tool_kind(tool_name: &str, event_name: &str, has_command: bool) -> ToolKind {
    let event = event_name.trim().to_ascii_lowercase();
    let tool = tool_name.trim().to_ascii_lowercase();
    if has_command
        || event == "beforeshellexecution"
        || matches!(
            tool.as_str(),
            "bash" | "sh" | "zsh" | "run_command" | "shell" | "terminal" | "execute_command" | "cmd"
        )
    {
        return ToolKind::Shell;
    }
    if event == "afterfileedit"
        || matches!(
            tool.as_str(),
            "write"
                | "edit"
                | "multiedit"
                | "notebookedit"
                | "write_file"
                | "write_to_file"
                | "edit_file"
                | "replace_file_content"
                | "multi_replace_file_content"
                | "create_file"
                | "delete_file"
                | "remove_file"
        )
    {
        return ToolKind::Write;
    }
    if event == "beforereadfile"
        || matches!(
            tool.as_str(),
            "read"
                | "view"
                | "read_file"
                | "view_file"
                | "grep"
                | "grep_search"
                | "glob"
                | "find_by_name"
                | "list_dir"
                | "list_directory"
                | "search_files"
                | "view_file_outline"
                | "view_code_item"
        )
    {
        return ToolKind::Read;
    }
    ToolKind::Other
}
