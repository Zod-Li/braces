use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

use braces_ir::IgnoreMatcher;
use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};

use crate::SandboxError;

/// Cryptographic `BLAKE3` snapshot of workspace files used for pre/post sandbox witness checks.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MerkleWitness {
    pub root_blake3: String,
    pub files: BTreeMap<String, String>,
}

impl MerkleWitness {
    /// Captures a deterministic sorted `BLAKE3` snapshot of all non-ignored files under `repo_root`.
    pub fn capture(repo_root: &Path, ignores: &[String]) -> Result<Self, SandboxError> {
        let matcher = compile_witness_ignores(ignores)?;
        let prune_matcher = matcher.clone();
        let root_buf = repo_root.to_path_buf();
        let mut files = BTreeMap::new();
        let mut walker = WalkBuilder::new(repo_root);
        walker
            .hidden(false)
            .follow_links(false)
            .git_ignore(true)
            .git_exclude(true)
            .filter_entry(move |entry| {
                if entry.depth() == 0 {
                    return true;
                }
                if is_skipped_walk_dir(entry.file_name()) {
                    return false;
                }
                if entry.file_type().is_some_and(|ft| ft.is_dir()) {
                    let rel = normalize_rel(&root_buf, entry.path());
                    return !prune_matcher.can_prune_dir(&rel);
                }
                true
            });

        for entry_res in walker.build() {
            let entry = entry_res?;
            if !entry
                .file_type()
                .is_some_and(|ft| ft.is_file() && !ft.is_symlink())
            {
                continue;
            }
            let rel = normalize_rel(repo_root, entry.path());
            if matcher.is_ignored(&rel) {
                continue;
            }
            let digest = hash_file_streaming(entry.path())?;
            files.insert(rel, digest);
        }

        let root_blake3 = compute_merkle_root(&files);
        Ok(Self { root_blake3, files })
    }

    /// Captures a scoped `BLAKE3` witness for `protected_patterns`, pruning `ignores` during wildcard scans.
    pub fn capture_protected_with_ignores(
        repo_root: &Path,
        protected_patterns: &[String],
        ignores: &[String],
    ) -> Result<Self, SandboxError> {
        if protected_patterns.is_empty() {
            return Ok(Self {
                root_blake3: compute_merkle_root(&BTreeMap::new()),
                files: BTreeMap::new(),
            });
        }
        let mut files = BTreeMap::new();
        let mut wildcard_pats = Vec::new();
        for pat in protected_patterns {
            collect_protected_pattern(repo_root, pat, &mut files, &mut wildcard_pats);
        }
        if !wildcard_pats.is_empty() {
            let set = build_glob_set(&wildcard_pats)?;
            let ignore_matcher = compile_witness_ignores(ignores)?;
            hash_matching_wildcards(repo_root, &set, &ignore_matcher, &mut files);
        }
        let root_blake3 = compute_merkle_root(&files);
        Ok(Self { root_blake3, files })
    }

    /// Saves a witness snapshot as pretty JSON.
    pub fn save(&self, path: &Path) -> Result<(), SandboxError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let body = serde_json::to_string_pretty(self)?;
        fs::write(path, format!("{body}\n"))?;
        Ok(())
    }

    /// Loads a previously captured witness snapshot from disk.
    pub fn load(path: &Path) -> Result<Self, SandboxError> {
        let raw = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }
}

fn collect_protected_pattern(
    repo_root: &Path,
    pat: &str,
    files: &mut BTreeMap<String, String>,
    wildcard_pats: &mut Vec<String>,
) {
    let clean = pat.trim().replace('\\', "/").trim_start_matches('/').to_string();
    if clean.is_empty() {
        return;
    }
    if !clean.contains(['*', '?', '[', '{']) {
        if !has_symlink_component(repo_root, &clean) {
            let full = repo_root.join(&clean);
            if fs::symlink_metadata(&full).is_ok_and(|m| m.is_file())
                && let Ok(digest) = hash_file_streaming(&full)
            {
                files.insert(clean, digest);
            }
        }
    } else if let Some(dir_prefix) = clean.strip_suffix("/**")
        && !dir_prefix.contains(['*', '?', '[', '{'])
    {
        if !has_symlink_component(repo_root, dir_prefix) {
            hash_protected_subtree(repo_root, &repo_root.join(dir_prefix), files);
        }
    } else {
        wildcard_pats.push(clean);
    }
}

fn has_symlink_component(repo_root: &Path, rel: &str) -> bool {
    let mut cur = repo_root.to_path_buf();
    for seg in rel.split('/').filter(|s| !s.is_empty()) {
        cur.push(seg);
        if fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
            return true;
        }
    }
    false
}

fn hash_protected_subtree(repo_root: &Path, dir: &Path, files: &mut BTreeMap<String, String>) {
    if !fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
        return;
    }
    let mut walker = WalkBuilder::new(dir);
    walker
        .hidden(false)
        .follow_links(false)
        .git_ignore(false)
        .git_exclude(false)
        .filter_entry(|entry| entry.depth() == 0 || !is_skipped_walk_dir(entry.file_name()));
    for entry in walker.build().flatten() {
        if !entry
            .file_type()
            .is_some_and(|ft| ft.is_file() && !ft.is_symlink())
        {
            continue;
        }
        let path = entry.path();
        if !is_disposable_cache_artifact(path)
            && let Ok(digest) = hash_file_streaming(path)
        {
            let rel = normalize_rel(repo_root, path);
            files.insert(rel, digest);
        }
    }
}

fn hash_file_streaming(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn is_skipped_walk_dir(name: &std::ffi::OsStr) -> bool {
    matches!(
        name.to_str(),
        Some(
            ".git"
                | "target"
                | "node_modules"
                | ".venv"
                | "__pycache__"
                | ".mypy_cache"
                | ".ruff_cache"
                | ".scratch"
                | "dist"
                | "build"
        )
    )
}

fn is_disposable_cache_artifact(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("redb") || ext.eq_ignore_ascii_case("lock"))
}

fn hash_matching_wildcards(
    repo_root: &Path,
    glob_set: &GlobSet,
    ignore_matcher: &IgnoreMatcher,
    files: &mut BTreeMap<String, String>,
) {
    let prune = ignore_matcher.clone();
    let root_buf = repo_root.to_path_buf();
    let mut walker = WalkBuilder::new(repo_root);
    walker
        .hidden(false)
        .follow_links(false)
        .git_ignore(true)
        .filter_entry(move |e| {
            if e.depth() == 0 {
                return true;
            }
            if is_skipped_walk_dir(e.file_name()) {
                return false;
            }
            if e.file_type().is_some_and(|ft| ft.is_dir()) {
                let rel = normalize_rel(&root_buf, e.path());
                return !prune.can_prune_dir(&rel);
            }
            true
        });
    for entry in walker.build().flatten() {
        if !entry
            .file_type()
            .is_some_and(|ft| ft.is_file() && !ft.is_symlink())
        {
            continue;
        }
        let rel = normalize_rel(repo_root, entry.path());
        if !ignore_matcher.is_ignored(&rel)
            && glob_set.is_match(&rel)
            && !files.contains_key(&rel)
            && let Ok(digest) = hash_file_streaming(entry.path())
        {
            files.insert(rel, digest);
        }
    }
}

/// Verifies that no file matching `deny_write_globs` was created, deleted, or modified between `pre` and `post`.
pub fn verify_protected_unchanged(
    pre: &MerkleWitness,
    post: &MerkleWitness,
    deny_write_globs: &[String],
) -> Result<(), SandboxError> {
    if deny_write_globs.is_empty() {
        return Ok(());
    }
    let protected = build_glob_set(deny_write_globs)?;
    let all_paths: BTreeSet<&String> = pre.files.keys().chain(post.files.keys()).collect();
    let mut violations = Vec::new();
    for path in all_paths {
        if !protected.is_match(path) {
            continue;
        }
        if pre.files.get(path) != post.files.get(path) {
            violations.push(path.clone());
        }
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(SandboxError::WitnessWriteViolation(violations))
    }
}

pub(crate) fn build_glob_set(patterns: &[String]) -> Result<GlobSet, SandboxError> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        builder.add(Glob::new(pat)?);
    }
    Ok(builder.build()?)
}

fn compile_witness_ignores(ignores: &[String]) -> Result<IgnoreMatcher, SandboxError> {
    let mut patterns = vec![
        ".git/**".to_string(),
        "target/**".to_string(),
        "node_modules/**".to_string(),
        ".venv/**".to_string(),
        "__pycache__/**".to_string(),
    ];
    patterns.extend(ignores.iter().cloned());
    IgnoreMatcher::compile(&patterns).map_err(|e| SandboxError::Execution(e.to_string()))
}

fn normalize_rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn compute_merkle_root(files: &BTreeMap<String, String>) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"braces:witness:v1\0");
    for (rel, digest) in files {
        hasher.update(rel.as_bytes());
        hasher.update(b"=");
        hasher.update(digest.as_bytes());
        hasher.update(b"\0");
    }
    hasher.finalize().to_hex().to_string()
}
