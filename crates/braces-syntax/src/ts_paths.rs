use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const TS_EXTS: &[&str] = &[
    ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".d.ts", ".d.mts", ".d.cts",
];
const TS_ESM_TS_EXTS: &[&str] = &[".ts", ".tsx", ".mts", ".cts", ".d.ts"];
const TS_INDEXES: &[&str] = &[
    "index.ts", "index.tsx", "index.mts", "index.cts", "index.js", "index.jsx", "index.mjs",
    "index.cjs", "index.d.ts",
];

#[derive(Debug, Clone)]
struct TsPathRule {
    prefix: String,
    suffix: String,
    has_star: bool,
    defining_dir: String,
    targets: Vec<String>,
}

#[derive(Debug, Clone)]
struct TsConfigScope {
    config_dir: String,
    resolved_base_url: Option<String>,
    rules: Vec<TsPathRule>,
}

/// Canonical workspace `tsconfig*.json` / `jsconfig.json` path-alias & `baseUrl` resolver.
/// Supports pure-memory candidate probing against discovered workspace files for cache consistency.
#[derive(Debug, Clone, Default)]
pub struct TsPathResolver {
    repo_root: PathBuf,
    scopes: Vec<TsConfigScope>,
    loaded_files: Vec<PathBuf>,
    known_ts_files: Option<BTreeSet<String>>,
}

impl TsPathResolver {
    /// Loads all `tsconfig*.json` / `jsconfig.json` files with `"extends"` inheritance (disk-probed).
    #[must_use]
    pub fn from_config_files(repo_root: &Path, config_paths: &[PathBuf]) -> Self {
        let mut by_dir: BTreeMap<String, TsConfigScope> = BTreeMap::new();
        let mut all_loaded: BTreeSet<PathBuf> = BTreeSet::new();
        for cfg_path in config_paths {
            let mut visited = BTreeSet::new();
            let loaded = load_merged_tsconfig(repo_root, cfg_path, &mut visited);
            all_loaded.extend(visited);
            let Some((resolved_base_url, mut rules)) = loaded else { continue };
            if rules.is_empty() && resolved_base_url.is_none() { continue; }
            sort_ts_path_rules(&mut rules);
            let dir_rel = config_dir_rel(repo_root, cfg_path);
            let is_primary = cfg_path.file_name().and_then(|n| n.to_str())
                .is_some_and(|n| matches!(n, "tsconfig.json" | "jsconfig.json"));
            if is_primary || !by_dir.contains_key(&dir_rel) {
                by_dir.insert(
                    dir_rel.clone(),
                    TsConfigScope { config_dir: dir_rel, resolved_base_url, rules },
                );
            }
        }
        let mut scopes: Vec<TsConfigScope> = by_dir.into_values().collect();
        scopes.sort_by(|a, b| {
            b.config_dir.len().cmp(&a.config_dir.len()).then_with(|| a.config_dir.cmp(&b.config_dir))
        });
        Self {
            repo_root: repo_root.to_path_buf(),
            scopes,
            loaded_files: all_loaded.into_iter().collect(),
            known_ts_files: None,
        }
    }

    /// Binds a pre-discovered workspace TS/JS file set for pure-memory, cache-consistent probing.
    #[must_use]
    pub fn with_known_ts_files(mut self, known_ts_files: BTreeSet<String>) -> Self {
        let normalized: BTreeSet<String> = known_ts_files
            .into_iter()
            .map(|p| p.replace('\\', "/").trim_start_matches("./").to_string())
            .filter(|p| !p.is_empty())
            .collect();
        self.known_ts_files = Some(normalized);
        self
    }

    /// Returns all canonicalized tsconfig/jsconfig and `"extends"` ancestor files loaded during discovery.
    #[must_use]
    pub fn loaded_files(&self) -> &[PathBuf] {
        &self.loaded_files
    }

    /// Returns `true` when no `paths` or `baseUrl` scopes were loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.scopes.is_empty()
    }

    /// Resolves an import `specifier` from `source_rel_path` into candidate repo-relative paths.
    #[must_use]
    pub fn resolve_alias(&self, source_rel_path: &str, specifier: &str) -> Vec<String> {
        if self.scopes.is_empty() || specifier.starts_with('.') {
            return Vec::new();
        }
        let norm_src = source_rel_path.replace('\\', "/");
        for scope in &self.scopes {
            if !scope.config_dir.is_empty()
                && norm_src != scope.config_dir
                && !norm_src.starts_with(&format!("{}/", scope.config_dir))
            {
                continue;
            }
            let hits = self.expand_scope_rules(specifier, scope);
            if !hits.is_empty() {
                return hits;
            }
        }
        Vec::new()
    }

    fn expand_scope_rules(&self, spec: &str, scope: &TsConfigScope) -> Vec<String> {
        for rule in &scope.rules {
            let anchor = scope.resolved_base_url.as_deref().unwrap_or(&rule.defining_dir);
            let hits = self.expand_single_rule(spec, rule, anchor);
            if !hits.is_empty() {
                return hits;
            }
        }
        if let Some(base_url) = scope.resolved_base_url.as_deref() {
            let cand = join_lexical(base_url, spec);
            if !cand.is_empty() && self.candidate_exists(&cand) {
                return vec![cand];
            }
        }
        Vec::new()
    }

    fn expand_single_rule(&self, spec: &str, rule: &TsPathRule, anchor: &str) -> Vec<String> {
        let matched = if rule.has_star {
            spec.strip_prefix(&rule.prefix).and_then(|r| r.strip_suffix(&rule.suffix))
        } else {
            (spec == rule.prefix).then_some("")
        };
        let Some(captured) = matched else {
            return Vec::new();
        };
        let candidates: Vec<String> = rule
            .targets
            .iter()
            .map(|t| if rule.has_star { t.replace('*', captured) } else { t.clone() })
            .map(|sub| join_lexical(anchor, &sub))
            .filter(|full| !full.is_empty())
            .collect();
        if let Some(hit) = candidates.iter().find(|c| self.candidate_exists(c)) {
            return vec![hit.clone()];
        }
        let is_catch_all = rule.has_star && rule.prefix.is_empty() && rule.suffix.is_empty();
        if is_catch_all {
            Vec::new()
        } else {
            candidates.into_iter().take(1).collect()
        }
    }

    fn candidate_exists(&self, rel: &str) -> bool {
        let clean = rel.trim_start_matches("./").trim_end_matches('/');
        if clean.is_empty() {
            return false;
        }
        if self.file_exists(clean)
            || TS_EXTS.iter().any(|ext| self.file_exists(&format!("{clean}{ext}")))
            || TS_INDEXES.iter().any(|idx| self.file_exists(&format!("{clean}/{idx}")))
        {
            return true;
        }
        strip_js_esm_ext(clean).is_some_and(|stem| {
            TS_ESM_TS_EXTS.iter().any(|ext| self.file_exists(&format!("{stem}{ext}")))
        })
    }

    fn file_exists(&self, rel: &str) -> bool {
        match &self.known_ts_files {
            Some(set) => set.contains(rel),
            None => self.repo_root.join(rel).is_file(),
        }
    }
}

fn strip_js_esm_ext(clean: &str) -> Option<&str> {
    clean.strip_suffix(".js").or_else(|| clean.strip_suffix(".mjs")).or_else(|| clean.strip_suffix(".cjs"))
}

fn sort_ts_path_rules(rules: &mut [TsPathRule]) {
    rules.sort_by(|a, b| {
        a.has_star.cmp(&b.has_star)
            .then_with(|| b.prefix.len().cmp(&a.prefix.len()))
            .then_with(|| b.suffix.len().cmp(&a.suffix.len()))
            .then_with(|| a.prefix.cmp(&b.prefix))
            .then_with(|| a.suffix.cmp(&b.suffix))
    });
}

fn config_dir_rel(repo_root: &Path, cfg_path: &Path) -> String {
    let parent = cfg_path.parent().unwrap_or(repo_root);
    if let (Ok(cr), Ok(cp)) = (fs::canonicalize(repo_root), fs::canonicalize(parent))
        && let Ok(rel) = cp.strip_prefix(&cr)
    {
        return rel.to_string_lossy().replace('\\', "/").trim_matches('/').to_string();
    }
    parent.strip_prefix(repo_root)
        .map_or_else(|_| String::new(), |p| join_lexical("", &p.to_string_lossy()))
}

struct MergedTsConfig {
    resolved_base_url: Option<String>,
    rules_map: BTreeMap<String, TsPathRule>,
}

fn load_merged_tsconfig(
    repo_root: &Path,
    cfg_path: &Path,
    visited: &mut BTreeSet<PathBuf>,
) -> Option<(Option<String>, Vec<TsPathRule>)> {
    let canon = fs::canonicalize(cfg_path).unwrap_or_else(|_| cfg_path.to_path_buf());
    if !visited.insert(canon) {
        return None;
    }
    let raw = fs::read_to_string(cfg_path).ok()?;
    let val: serde_json::Value = serde_json::from_str(&strip_jsonc(&raw)).ok()?;
    let mut merged = MergedTsConfig { resolved_base_url: None, rules_map: BTreeMap::new() };
    merge_parent_tsconfigs(repo_root, cfg_path, &val, visited, &mut merged);
    let cfg_dir = config_dir_rel(repo_root, cfg_path);
    apply_compiler_options(&val, &cfg_dir, &mut merged);
    Some((merged.resolved_base_url, merged.rules_map.into_values().collect()))
}

fn merge_parent_tsconfigs(
    repo_root: &Path,
    cfg_path: &Path,
    val: &serde_json::Value,
    visited: &mut BTreeSet<PathBuf>,
    merged: &mut MergedTsConfig,
) {
    let parents: Vec<&str> = match val.get("extends") {
        Some(serde_json::Value::String(s)) => vec![s.as_str()],
        Some(serde_json::Value::Array(arr)) => arr.iter().filter_map(serde_json::Value::as_str).collect(),
        _ => return,
    };
    for ext in parents {
        let Some(parent_path) = resolve_extends_path(cfg_path, ext) else { continue };
        let Some((pbase, prules)) = load_merged_tsconfig(repo_root, &parent_path, visited) else {
            continue;
        };
        if pbase.is_some() {
            merged.resolved_base_url = pbase;
        }
        for rule in prules {
            let star = if rule.has_star { "*" } else { "" };
            merged.rules_map.insert(format!("{}{star}{}", rule.prefix, rule.suffix), rule);
        }
    }
}

fn apply_compiler_options(val: &serde_json::Value, cfg_dir: &str, merged: &mut MergedTsConfig) {
    let Some(comp) = val.get("compilerOptions").and_then(serde_json::Value::as_object) else {
        return;
    };
    if let Some(b) = comp.get("baseUrl").and_then(serde_json::Value::as_str) {
        let clean = b.trim().replace('\\', "/").trim_start_matches("./").trim_end_matches('/').to_string();
        merged.resolved_base_url = Some(join_lexical(cfg_dir, &clean));
    }
    let Some(paths_obj) = comp.get("paths").and_then(serde_json::Value::as_object) else {
        return;
    };
    for (pat, target_val) in paths_obj {
        if let Some(rule) = parse_ts_path_rule(pat, target_val, cfg_dir) {
            merged.rules_map.insert(pat.clone(), rule);
        }
    }
}

fn resolve_extends_path(cfg_path: &Path, extends: &str) -> Option<PathBuf> {
    let trimmed = extends.trim();
    if trimmed.is_empty() || (!trimmed.starts_with('.') && !trimmed.starts_with('/')) {
        return None;
    }
    let dir = cfg_path.parent()?;
    let direct = dir.join(trimmed);
    if direct.is_file() {
        return Some(direct);
    }
    let with_json = dir.join(format!("{trimmed}.json"));
    with_json.is_file().then_some(with_json)
}

fn parse_ts_path_rule(
    pattern: &str,
    target_val: &serde_json::Value,
    defining_dir: &str,
) -> Option<TsPathRule> {
    let targets: Vec<String> = target_val
        .as_array()?
        .iter()
        .filter_map(serde_json::Value::as_str)
        .map(ToString::to_string)
        .collect();
    if targets.is_empty() {
        return None;
    }
    let (prefix, suffix, has_star) = match pattern.split_once('*') {
        Some((p, s)) => (p.to_string(), s.to_string(), true),
        None => (pattern.to_string(), String::new(), false),
    };
    Some(TsPathRule { prefix, suffix, has_star, defining_dir: defining_dir.to_string(), targets })
}

/// Lexically joins `base` and `rel` using forward slashes, normalizing `.` and `..`.
#[must_use]
pub fn join_lexical(base: &str, rel: &str) -> String {
    let rel_norm = rel.replace('\\', "/");
    let mut stack: Vec<&str> = base.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    for seg in rel_norm.split('/') {
        match seg {
            "" | "." => {}
            ".." => { stack.pop(); }
            other => stack.push(other),
        }
    }
    stack.join("/")
}

fn strip_jsonc(raw: &str) -> String {
    strip_jsonc_trailing_commas(&strip_jsonc_comments(raw))
}

fn strip_jsonc_comments(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let (mut out, mut i, mut chunk_start) = (String::with_capacity(raw.len()), 0usize, 0usize);
    while i < bytes.len() {
        if bytes[i] == b'"' {
            i = skip_json_string(bytes, i);
        } else if let Some((next_i, pad_space)) = skip_jsonc_comment(bytes, i) {
            if let Some(seg) = raw.get(chunk_start..i) {
                out.push_str(seg);
            }
            if pad_space { out.push(' '); }
            i = next_i;
            chunk_start = i;
        } else {
            i += 1;
        }
    }
    if let Some(tail) = raw.get(chunk_start..) {
        out.push_str(tail);
    }
    out
}

fn strip_jsonc_trailing_commas(src: &str) -> String {
    let bytes = src.as_bytes();
    let (mut out, mut i, mut chunk_start) = (String::with_capacity(src.len()), 0usize, 0usize);
    while i < bytes.len() {
        if bytes[i] == b'"' {
            i = skip_json_string(bytes, i);
        } else if bytes[i] == b',' && next_non_ws_is_closer(bytes, i + 1) {
            if let Some(seg) = src.get(chunk_start..i) {
                out.push_str(seg);
            }
            i += 1;
            chunk_start = i;
        } else {
            i += 1;
        }
    }
    if let Some(tail) = src.get(chunk_start..) {
        out.push_str(tail);
    }
    out
}

fn next_non_ws_is_closer(bytes: &[u8], mut i: usize) -> bool {
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') { i += 1; }
    matches!(bytes.get(i), Some(b'}' | b']'))
}

fn skip_json_string(bytes: &[u8], start: usize) -> usize {
    let (mut i, mut esc) = (start + 1, false);
    while i < bytes.len() {
        let b = bytes[i];
        i += 1;
        if esc { esc = false; } else if b == b'\\' { esc = true; } else if b == b'"' { break; }
    }
    i
}

fn skip_jsonc_comment(bytes: &[u8], i: usize) -> Option<(usize, bool)> {
    if bytes[i] != b'/' { return None; }
    match bytes.get(i + 1).copied()? {
        b'/' => {
            let mut cur = i + 2;
            while cur < bytes.len() && bytes[cur] != b'\n' { cur += 1; }
            Some((cur, false))
        }
        b'*' => {
            let mut cur = i + 2;
            while cur + 1 < bytes.len() && !(bytes[cur] == b'*' && bytes[cur + 1] == b'/') { cur += 1; }
            Some(((cur + 2).min(bytes.len()), true))
        }
        _ => None,
    }
}
