use globset::{Glob, GlobMatcher};

use crate::IrError;

#[derive(Debug, Clone)]
struct CompiledIgnoreRule {
    negated: bool,
    file_glob: GlobMatcher,
    dir_subtree_glob: Option<GlobMatcher>,
    static_prefix: String,
}

impl CompiledIgnoreRule {
    fn compile(raw: &str) -> Result<Self, IrError> {
        let trimmed = raw.trim();
        let (negated, body) = match trimmed.strip_prefix('!') {
            Some(rest) => (true, rest.trim()),
            None => (false, trimmed),
        };
        if body.is_empty() {
            return Err(IrError::InvalidManifest(format!(
                "invalid empty ignore pattern `{raw}`"
            )));
        }
        let norm = normalize_rel_path(body);
        if norm.is_empty() {
            return Err(IrError::InvalidManifest(format!(
                "invalid empty ignore pattern `{raw}`"
            )));
        }
        let file_glob = compile_glob(&norm, raw)?;
        let dir_subtree_glob = build_dir_subtree_glob(&norm, raw)?;
        let static_prefix = extract_static_prefix(&norm);
        Ok(Self {
            negated,
            file_glob,
            dir_subtree_glob,
            static_prefix,
        })
    }

    fn matches_path(&self, norm_path: &str) -> bool {
        if self.file_glob.is_match(norm_path) {
            return true;
        }
        self.dir_subtree_glob
            .as_ref()
            .is_some_and(|g| g.is_match(norm_path))
    }

    fn may_match_under(&self, norm_dir: &str) -> bool {
        if self.static_prefix.is_empty() {
            return true;
        }
        let p = self.static_prefix.as_str();
        p == norm_dir || is_dir_prefix_of(norm_dir, p) || is_dir_prefix_of(p, norm_dir)
    }
}

/// Ordered `.gitignore`-style path ignore matcher supporting `!pattern` re-inclusion and directory pruning.
#[derive(Debug, Clone, Default)]
pub struct IgnoreMatcher {
    rules: Vec<CompiledIgnoreRule>,
}

impl IgnoreMatcher {
    /// Compiles ordered ignore patterns (`!pattern` re-includes previously ignored paths), failing closed on invalid globs.
    pub fn compile(patterns: &[String]) -> Result<Self, IrError> {
        let mut rules = Vec::with_capacity(patterns.len());
        for pat in patterns {
            rules.push(CompiledIgnoreRule::compile(pat)?);
        }
        Ok(Self { rules })
    }

    /// Compiles valid ignore patterns best-effort, skipping malformed entries.
    #[must_use]
    pub fn compile_lossy(patterns: &[String]) -> Self {
        let rules = patterns
            .iter()
            .filter_map(|pat| CompiledIgnoreRule::compile(pat).ok())
            .collect();
        Self { rules }
    }

    /// Returns `true` if `rel_path` is ignored after evaluating all rules in declaration order.
    #[must_use]
    pub fn is_ignored(&self, rel_path: &str) -> bool {
        let norm = normalize_rel_path(rel_path);
        if norm.is_empty() {
            return false;
        }
        let mut ignored = false;
        for rule in &self.rules {
            if rule.matches_path(&norm) {
                ignored = !rule.negated;
            }
        }
        ignored
    }

    /// Returns `true` when directory `rel_dir` and its entire subtree can be pruned without missing any `!pattern` re-inclusion.
    #[must_use]
    pub fn can_prune_dir(&self, rel_dir: &str) -> bool {
        let norm = normalize_rel_path(rel_dir);
        if norm.is_empty() {
            return false;
        }
        let probe = format!("{norm}/__braces_probe__");
        if !self.is_ignored(&probe) {
            return false;
        }
        !self
            .rules
            .iter()
            .any(|rule| rule.negated && rule.may_match_under(&norm))
    }
}

fn compile_glob(pattern: &str, original: &str) -> Result<GlobMatcher, IrError> {
    let glob = Glob::new(pattern).map_err(|err| {
        IrError::InvalidManifest(format!("invalid glob `{original}` in project.ignores: {err}"))
    })?;
    Ok(glob.compile_matcher())
}

fn build_dir_subtree_glob(norm: &str, original: &str) -> Result<Option<GlobMatcher>, IrError> {
    if norm.ends_with("/**") || norm.ends_with('*') {
        return Ok(None);
    }
    let subtree = format!("{norm}/**");
    Ok(Some(compile_glob(&subtree, original)?))
}

fn normalize_rel_path(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let mut s = replaced.as_str();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s.trim_matches('/').to_string()
}

fn extract_static_prefix(norm: &str) -> String {
    let Some(meta_idx) = norm.find(['*', '?', '[', '{']) else {
        return norm.to_string();
    };
    let before = norm.get(..meta_idx).unwrap_or(norm);
    if let Some(trimmed) = before.strip_suffix('/') {
        return trimmed.trim_matches('/').to_string();
    }
    match before.rsplit_once('/') {
        Some((dir, _)) => dir.trim_matches('/').to_string(),
        None => String::new(),
    }
}

fn is_dir_prefix_of(dir: &str, path: &str) -> bool {
    path.strip_prefix(dir)
        .is_some_and(|rest| rest.starts_with('/'))
}
