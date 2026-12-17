use std::collections::{BTreeMap, BTreeSet};
use std::fs;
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
            .git_ignore(true)
            .git_exclude(true)
            .filter_entry(move |entry| {
                if entry.depth() == 0 {
                    return true;
                }
                if entry.file_name() == ".git" {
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
            if !entry.file_type().is_some_and(|ft| ft.is_file()) {
                continue;
            }
            let rel = normalize_rel(repo_root, entry.path());
            if matcher.is_ignored(&rel) {
                continue;
            }
            let bytes = fs::read(entry.path())?;
            let digest = blake3::hash(&bytes).to_hex().to_string();
            files.insert(rel, digest);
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

/// Verifies that no file matching `deny_write_globs` was created, modified, or deleted between `before` and `after`.
pub fn verify_protected_unchanged(
    before: &MerkleWitness,
    after: &MerkleWitness,
    deny_write_globs: &[String],
) -> Result<(), SandboxError> {
    if deny_write_globs.is_empty() || before.root_blake3 == after.root_blake3 {
        return Ok(());
    }
    let deny_set = build_glob_set(deny_write_globs)?;
    let mut keys: BTreeSet<&str> = before.files.keys().map(String::as_str).collect();
    keys.extend(after.files.keys().map(String::as_str));

    let mut violations = Vec::new();
    for key in keys {
        if deny_set.is_match(key) && before.files.get(key) != after.files.get(key) {
            violations.push(key.to_string());
        }
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(SandboxError::WitnessWriteViolation(violations))
    }
}

/// Builds a reusable `GlobSet` from pattern strings.
pub fn build_glob_set(patterns: &[String]) -> Result<GlobSet, SandboxError> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        builder.add(Glob::new(pat)?);
    }
    Ok(builder.build()?)
}

fn compile_witness_ignores(ignores: &[String]) -> Result<IgnoreMatcher, SandboxError> {
    for pat in ignores {
        let trimmed = pat.trim();
        let body = trimmed.strip_prefix('!').map_or(trimmed, str::trim);
        Glob::new(body)?;
    }
    IgnoreMatcher::compile(ignores).map_err(|err| SandboxError::Execution(err.to_string()))
}

fn compute_merkle_root(files: &BTreeMap<String, String>) -> String {
    let mut hasher = blake3::Hasher::new();
    for (path, hash) in files {
        hasher.update(path.as_bytes());
        hasher.update(b"=");
        hasher.update(hash.as_bytes());
        hasher.update(b"\n");
    }
    hasher.finalize().to_hex().to_string()
}

fn normalize_rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}
