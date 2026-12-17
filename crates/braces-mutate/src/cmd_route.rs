use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use braces_ir::{FileSemanticFacts, MutationConfig};
use braces_syntax::is_test_path;

use crate::MutateError;
use crate::runner::select_impacted_tests;

/// Resolved working directory and test invocation for evaluating a single AST mutant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MutantTestPlan {
    pub working_rel_dir: PathBuf,
    pub argv: Vec<String>,
    pub cargo_target_dir: Option<PathBuf>,
}

/// Resolves the subproject-scoped test command for `mutant_rel_path`, forwarding Python `impacted_tests` when available.
pub(crate) fn resolve_mutant_test_plan(
    orig_root: &Path,
    ws_root: &Path,
    cfg: &MutationConfig,
    mutant_rel_path: &str,
    impacted_tests: &[String],
) -> Result<MutantTestPlan, MutateError> {
    if let Some(cmd) = &cfg.test_command
        && !cmd.is_empty()
    {
        let cargo_target_dir = cmd
            .first()
            .is_some_and(|p| p == "cargo")
            .then(|| orig_root.join("target"));
        return Ok(MutantTestPlan {
            working_rel_dir: PathBuf::new(),
            argv: cmd.clone(),
            cargo_target_dir,
        });
    }
    let mutant_abs = ws_root.join(mutant_rel_path);
    let mutant_dir = mutant_abs.parent().unwrap_or(ws_root);
    let mut cur = mutant_dir;
    loop {
        if let Some(plan) = probe_subproject_dir(orig_root, ws_root, cur, mutant_dir, impacted_tests) {
            return Ok(plan);
        }
        if cur == ws_root {
            break;
        }
        match cur.parent() {
            Some(parent) if parent.starts_with(ws_root) => cur = parent,
            _ => break,
        }
    }
    Err(MutateError::Runner(format!(
        "could not infer test command for `{mutant_rel_path}`; set `[mutation].test_command` in braces.toml"
    )))
}

fn probe_subproject_dir(
    orig_root: &Path,
    ws_root: &Path,
    dir: &Path,
    mutant_dir: &Path,
    impacted_tests: &[String],
) -> Option<MutantTestPlan> {
    if dir.join("Cargo.toml").is_file() {
        return Some(build_cargo_plan(orig_root, ws_root, dir));
    }
    if dir.join("go.mod").is_file() {
        return Some(build_go_plan(ws_root, dir, mutant_dir));
    }
    if dir.join("pytest.ini").is_file() || dir.join("pyproject.toml").is_file() {
        return Some(build_pytest_plan(ws_root, dir, impacted_tests));
    }
    if dir.join("package.json").is_file() {
        return Some(MutantTestPlan {
            working_rel_dir: rel_path_buf(ws_root, dir),
            argv: vec!["npm".to_string(), "test".to_string()],
            cargo_target_dir: None,
        });
    }
    None
}

fn build_cargo_plan(orig_root: &Path, ws_root: &Path, crate_dir: &Path) -> MutantTestPlan {
    let pkg_name = extract_cargo_package_name(&crate_dir.join("Cargo.toml"));
    let cargo_ws = find_cargo_workspace_root(crate_dir, ws_root);
    let working_rel_dir = rel_path_buf(ws_root, &cargo_ws);
    let mut argv = vec!["cargo".to_string(), "test".to_string()];
    if let Some(pkg) = pkg_name
        && crate_has_own_tests(crate_dir)
    {
        argv.push("-p".to_string());
        argv.push(pkg);
    }
    argv.push("-q".to_string());
    let cargo_target_dir = Some(orig_root.join(&working_rel_dir).join("target"));
    MutantTestPlan {
        working_rel_dir,
        argv,
        cargo_target_dir,
    }
}

fn build_go_plan(ws_root: &Path, mod_dir: &Path, mutant_dir: &Path) -> MutantTestPlan {
    let working_rel_dir = rel_path_buf(ws_root, mod_dir);
    let pkg_rel = rel_path_buf(mod_dir, mutant_dir);
    let pkg_arg = if pkg_rel.as_os_str().is_empty() || !dir_has_go_tests(mutant_dir) {
        "./...".to_string()
    } else {
        format!("./{}", pkg_rel.to_string_lossy().replace('\\', "/"))
    };
    MutantTestPlan {
        working_rel_dir,
        argv: vec![
            "go".to_string(),
            "test".to_string(),
            "-count=1".to_string(),
            pkg_arg,
        ],
        cargo_target_dir: None,
    }
}

fn dir_has_go_tests(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.ends_with("_test.go"))
    })
}

fn crate_has_own_tests(crate_dir: &Path) -> bool {
    if crate_dir.join("tests").is_dir() {
        return true;
    }
    dir_contains_rust_test_attr(&crate_dir.join("src"))
}

fn dir_contains_rust_test_attr(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() && dir_contains_rust_test_attr(&path) {
            return true;
        }
        let is_rs = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("rs"));
        if is_rs
            && fs::read_to_string(&path)
                .is_ok_and(|raw| raw.contains("#[test]") || raw.contains("#[cfg(test)]"))
        {
            return true;
        }
    }
    false
}

fn build_pytest_plan(ws_root: &Path, py_root: &Path, impacted_tests: &[String]) -> MutantTestPlan {
    let working_rel_dir = rel_path_buf(ws_root, py_root);
    let prefix = working_rel_dir.to_string_lossy().replace('\\', "/");
    let mut argv = vec![
        "python3".to_string(),
        "-m".to_string(),
        "pytest".to_string(),
        "-q".to_string(),
        "-x".to_string(),
    ];
    for test_rel in impacted_tests {
        let norm = test_rel.replace('\\', "/");
        if !Path::new(&norm)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("py"))
        {
            continue;
        }
        let scoped = if prefix.is_empty() {
            Some(norm.as_str())
        } else {
            norm.strip_prefix(&format!("{prefix}/"))
        };
        if let Some(rel) = scoped
            && py_root.join(rel).is_file()
        {
            argv.push(rel.to_string());
        }
    }
    MutantTestPlan {
        working_rel_dir,
        argv,
        cargo_target_dir: None,
    }
}

fn find_cargo_workspace_root(start: &Path, ws_root: &Path) -> PathBuf {
    let mut best = start.to_path_buf();
    let mut cur = start;
    loop {
        let manifest = cur.join("Cargo.toml");
        if manifest.is_file()
            && fs::read_to_string(&manifest).is_ok_and(|raw| raw.contains("[workspace]"))
        {
            best = cur.to_path_buf();
        }
        if cur == ws_root {
            break;
        }
        match cur.parent() {
            Some(parent) if parent.starts_with(ws_root) => cur = parent,
            _ => break,
        }
    }
    best
}

fn extract_cargo_package_name(cargo_toml: &Path) -> Option<String> {
    let raw = fs::read_to_string(cargo_toml).ok()?;
    let mut in_package = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_package = trimmed == "[package]";
            continue;
        }
        if !in_package {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("name")
            && let Some(val) = rest.trim_start().strip_prefix('=')
        {
            let cleaned = val.trim().trim_matches(['"', '\'']);
            if !cleaned.is_empty() {
                return Some(cleaned.to_string());
            }
        }
    }
    None
}

fn rel_path_buf(base: &Path, path: &Path) -> PathBuf {
    path.strip_prefix(base)
        .map(Path::to_path_buf)
        .unwrap_or_default()
}

/// Resolves impacted test files using semantic facts plus on-disk identifier matching on test files
/// (compensating for production-graph isolation that leaves `referenced_identifiers` empty on test paths).
pub(crate) fn resolve_campaign_impacted_tests(
    repo_root: &Path,
    facts: &[FileSemanticFacts],
    changed_files: &[String],
) -> Vec<String> {
    let mut selected: BTreeSet<String> = select_impacted_tests(facts, changed_files)
        .into_iter()
        .collect();
    let tokens = collect_changed_symbol_tokens(facts, changed_files);
    if tokens.is_empty() {
        return selected.into_iter().collect();
    }
    for f in facts {
        if !is_test_path(&f.file_path) || selected.contains(&f.file_path) {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(repo_root.join(&f.file_path))
            && contains_any_ident(&raw, &tokens)
        {
            selected.insert(f.file_path.clone());
        }
    }
    selected.into_iter().collect()
}

fn collect_changed_symbol_tokens(
    facts: &[FileSemanticFacts],
    changed_files: &[String],
) -> Vec<String> {
    let changed_set: BTreeSet<String> = changed_files
        .iter()
        .map(|s| s.replace('\\', "/"))
        .collect();
    let mut tokens = BTreeSet::new();
    for f in facts {
        if !changed_set.contains(&f.file_path) {
            continue;
        }
        for sym in &f.symbols {
            if sym.name.len() >= 4 && !sym.name.starts_with('_') {
                tokens.insert(sym.name.clone());
            }
        }
    }
    tokens.into_iter().collect()
}

fn contains_any_ident(source: &str, tokens: &[String]) -> bool {
    tokens
        .iter()
        .any(|tok| has_word_boundary_match(source, tok))
}

fn has_word_boundary_match(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let end = abs + needle.len();
        let left_ok = abs == 0 || !is_ident_byte(bytes[abs - 1]);
        let right_ok = end >= bytes.len() || !is_ident_byte(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
