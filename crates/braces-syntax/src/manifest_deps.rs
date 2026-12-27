use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use braces_ir::{DagConfig, ImportEdge};

/// Normalizes `path` relative to `root` using forward slashes.
pub(crate) fn rel_unix(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Resolves the logical package/crate name owning `rel_path`.
#[must_use]
pub fn resolve_package(rel_path: &str, cfg: &DagConfig) -> String {
    let norm = rel_path.replace('\\', "/");
    resolve_package_with_hint(&norm, None, cfg)
}

/// Resolves the logical package/crate name owning `rel_path` with an optional JVM `package` header hint.
#[must_use]
pub fn resolve_package_with_hint(
    rel_path: &str,
    jvm_pkg: Option<&str>,
    cfg: &DagConfig,
) -> String {
    let norm = rel_path.replace('\\', "/");
    if let Some(pkg) = match_explicit_configured_pkg(&norm, jvm_pkg, cfg) {
        return pkg;
    }
    let parts: Vec<&str> = norm.split('/').collect();
    if parts.len() >= 3
        && matches!(
            parts[0],
            "crates" | "packages" | "apps" | "services" | "libs" | "modules"
        )
    {
        return parts[1].to_string();
    }
    if parts.len() >= 2 {
        return parts[0].to_string();
    }
    "<root>".to_string()
}

pub(crate) fn match_explicit_configured_pkg(
    norm_path: &str,
    jvm_pkg: Option<&str>,
    cfg: &DagConfig,
) -> Option<String> {
    cfg.layers
        .iter()
        .flat_map(|layer| layer.packages.iter())
        .filter(|pkg| matches_configured_pkg(norm_path, pkg) || jvm_pkg_matches(jvm_pkg, pkg))
        .max_by_key(|pkg| pkg.len())
        .cloned()
}

fn matches_configured_pkg(norm_path: &str, pkg: &str) -> bool {
    let pkg_norm = pkg.trim_matches('/');
    norm_path.starts_with(&format!("{pkg_norm}/"))
        || norm_path.starts_with(&format!("crates/{pkg_norm}/"))
        || norm_path.contains(&format!("/{pkg_norm}/"))
}

fn jvm_pkg_matches(jvm_pkg: Option<&str>, configured: &str) -> bool {
    let Some(decl) = jvm_pkg else {
        return false;
    };
    let cfg_norm = configured.trim();
    decl == cfg_norm
        || decl.starts_with(&format!("{cfg_norm}."))
        || decl.split('.').any(|seg| seg == cfg_norm)
}

const DIGEST_EXTRA_FILES: &[&str] = &[
    "Cargo.lock", "package-lock.json", "pnpm-lock.yaml", "pnpm-workspace.yaml", "yarn.lock",
    "bun.lock", "bun.lockb", "uv.lock", "poetry.lock", "go.sum", "go.work", "rust-toolchain.toml",
    "rust-toolchain", "rustfmt.toml", ".rustfmt.toml", "clippy.toml", ".clippy.toml",
    ".golangci.yml", ".golangci.yaml", "golangci.yml", "golangci.yaml", "biome.json",
    "biome.jsonc", "deno.json", "deno.jsonc", ".editorconfig", ".ktlint", "ruff.toml",
    ".ruff.toml", "mypy.ini", "setup.cfg", "tox.ini", ".flake8", ".pylintrc", "pylintrc",
    "pyrightconfig.json", ".npmrc", ".yarnrc.yml", ".shellcheckrc", "checkstyle.xml",
    "detekt.yml", "detekt.yaml", "Makefile", "justfile", "settings.gradle", "settings.gradle.kts",
    "braces.toml",
];

pub(crate) fn is_digest_extra_file(fname: &str, rel_path: &str) -> bool {
    if fname == "braces_fingerprints.json" {
        return false;
    }
    DIGEST_EXTRA_FILES.contains(&fname)
        || has_digest_config_prefix(fname)
        || is_cargo_dir_config(rel_path)
        || has_digest_config_ext(fname)
}

fn has_digest_config_prefix(fname: &str) -> bool {
    fname.starts_with("eslint.config.")
        || fname == ".eslintrc"
        || fname.starts_with(".eslintrc.")
        || fname.starts_with("prettier.config.")
        || fname.starts_with(".prettierrc")
}

fn is_cargo_dir_config(rel_path: &str) -> bool {
    matches!(rel_path, ".cargo/config.toml" | ".cargo/config")
        || rel_path.ends_with("/.cargo/config.toml")
        || rel_path.ends_with("/.cargo/config")
}

fn has_digest_config_ext(fname: &str) -> bool {
    Path::new(fname)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            ["toml", "ini", "cfg", "lock"]
                .iter()
                .any(|cand| ext.eq_ignore_ascii_case(cand))
        })
}

pub(crate) fn compute_manifest_digest(repo_root: &Path, files: &[PathBuf]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"braces:manifests:v2\n");
    for path in files {
        let rel = rel_unix(repo_root, path);
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        if let Ok(bytes) = fs::read(path) {
            hasher.update(&bytes);
        }
        hasher.update(b"\n");
    }
    hasher.finalize().to_hex().to_string()
}

/// Parsed manifest package identity and raw dependency entries.
#[derive(Debug, Clone)]
pub(crate) struct ParsedManifest {
    pub canonical_pkg: String,
    pub aliases: Vec<String>,
    pub raw_deps: Vec<(String, u32)>,
    pub dep_renames: Vec<(String, String)>,
    pub is_workspace_aggregator: bool,
}

pub(crate) fn parse_cargo_workspace_dep_renames(cargo_path: &Path) -> BTreeMap<String, String> {
    let Ok(raw) = fs::read_to_string(cargo_path) else {
        return BTreeMap::new();
    };
    let Ok(val) = toml::from_str::<toml::Value>(&raw) else {
        return BTreeMap::new();
    };
    let Some(deps) = val
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(toml::Value::as_table)
    else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for (dep_key, spec) in deps {
        if let Some(actual) = spec.get("package").and_then(toml::Value::as_str) {
            let norm = actual.replace('_', "-");
            if dep_key.replace('_', "-") != norm {
                out.insert(dep_key.clone(), norm);
            }
        }
    }
    out
}

pub(crate) fn parse_cargo_manifest(
    cargo_path: &Path,
    ws_renames: &BTreeMap<String, String>,
) -> Option<ParsedManifest> {
    let raw = fs::read_to_string(cargo_path).ok()?;
    let val = toml::from_str::<toml::Value>(&raw).ok()?;
    let pkg_name = val
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(toml::Value::as_str)?;
    let canonical_pkg = pkg_name.replace('_', "-");
    let mut aliases = vec![canonical_pkg.clone(), pkg_name.to_string()];
    let underscore = canonical_pkg.replace('-', "_");
    if underscore != canonical_pkg {
        aliases.push(underscore);
    }
    let mut raw_deps = Vec::new();
    let mut dep_renames = Vec::new();
    collect_cargo_dep_sections(&val, &raw, ws_renames, &mut raw_deps, &mut dep_renames);
    if let Some(targets) = val.get("target").and_then(toml::Value::as_table) {
        for target_cfg in targets.values() {
            collect_cargo_dep_sections(target_cfg, &raw, ws_renames, &mut raw_deps, &mut dep_renames);
        }
    }
    Some(ParsedManifest {
        canonical_pkg,
        aliases,
        raw_deps,
        dep_renames,
        is_workspace_aggregator: false,
    })
}

fn collect_cargo_dep_sections(
    root: &toml::Value,
    raw: &str,
    ws_renames: &BTreeMap<String, String>,
    out: &mut Vec<(String, u32)>,
    renames: &mut Vec<(String, String)>,
) {
    for section in ["dependencies", "build-dependencies"] {
        if let Some(table) = root.get(section).and_then(toml::Value::as_table) {
            for (dep_key, spec) in table {
                let explicit = spec.get("package").and_then(toml::Value::as_str);
                let inherited = (explicit.is_none()
                    && spec.get("workspace").and_then(toml::Value::as_bool) == Some(true))
                .then(|| ws_renames.get(dep_key).map(String::as_str))
                .flatten();
                let pkg_override = explicit.or(inherited);
                let actual = pkg_override.unwrap_or(dep_key.as_str());
                let norm_actual = actual.replace('_', "-");
                if pkg_override.is_some() && dep_key.replace('_', "-") != norm_actual {
                    renames.push((dep_key.clone(), norm_actual.clone()));
                }
                out.push((norm_actual, find_line_containing(raw, dep_key)));
            }
        }
    }
}

pub(crate) fn parse_package_json_manifest(pkg_path: &Path) -> Option<ParsedManifest> {
    let raw = fs::read_to_string(pkg_path).ok()?;
    let val = serde_json::from_str::<serde_json::Value>(&raw).ok()?;
    let is_workspace_aggregator = val.get("workspaces").is_some();
    let raw_name = val.get("name").and_then(serde_json::Value::as_str);
    let canonical_pkg = raw_name.map_or_else(|| infer_dir_pkg(pkg_path), ToString::to_string);
    let mut aliases = vec![canonical_pkg.clone()];
    if let Some((_, unscoped)) = canonical_pkg.split_once('/')
        && !unscoped.is_empty()
    {
        aliases.push(unscoped.to_string());
        aliases.push(unscoped.replace('_', "-"));
    }
    let dir_name = infer_dir_pkg(pkg_path);
    if dir_name != "<root>" && dir_name != canonical_pkg {
        aliases.push(dir_name);
    }
    let mut raw_deps = Vec::new();
    for section in ["dependencies", "peerDependencies"] {
        if let Some(obj) = val.get(section).and_then(serde_json::Value::as_object) {
            for dep in obj.keys() {
                raw_deps.push((dep.clone(), find_line_containing(&raw, dep)));
            }
        }
    }
    Some(ParsedManifest {
        canonical_pkg,
        aliases,
        raw_deps,
        dep_renames: Vec::new(),
        is_workspace_aggregator,
    })
}

pub(crate) fn parse_pyproject_manifest(py_path: &Path) -> Option<ParsedManifest> {
    let raw = fs::read_to_string(py_path).ok()?;
    let val = toml::from_str::<toml::Value>(&raw).ok()?;
    let project = val.get("project").and_then(toml::Value::as_table);
    let poetry = val
        .get("tool")
        .and_then(|t| t.get("poetry"))
        .and_then(toml::Value::as_table);
    let raw_name = project
        .and_then(|p| p.get("name"))
        .or_else(|| poetry.and_then(|p| p.get("name")))
        .and_then(toml::Value::as_str);
    let canonical_pkg = raw_name.map_or_else(|| infer_dir_pkg(py_path), |s| s.replace('_', "-"));
    let mut aliases = vec![canonical_pkg.clone(), canonical_pkg.replace('-', "_")];
    if let Some(orig) = raw_name {
        aliases.push(orig.to_string());
    }
    let mut raw_deps = Vec::new();
    if let Some(deps) = project
        .and_then(|p| p.get("dependencies"))
        .and_then(toml::Value::as_array)
    {
        for item in deps.iter().filter_map(toml::Value::as_str) {
            let dep_name = parse_pep508_name(item);
            if !dep_name.is_empty() {
                raw_deps.push((dep_name.clone(), find_line_containing(&raw, &dep_name)));
            }
        }
    }
    if let Some(deps) = poetry
        .and_then(|p| p.get("dependencies"))
        .and_then(toml::Value::as_table)
    {
        for dep in deps.keys().filter(|k| k.as_str() != "python") {
            let norm = dep.replace('_', "-").to_ascii_lowercase();
            raw_deps.push((norm, find_line_containing(&raw, dep)));
        }
    }
    Some(ParsedManifest {
        canonical_pkg,
        aliases,
        raw_deps,
        dep_renames: Vec::new(),
        is_workspace_aggregator: project.is_none() && poetry.is_none(),
    })
}

pub(crate) fn parse_go_mod_manifest(mod_path: &Path) -> Option<ParsedManifest> {
    let raw = fs::read_to_string(mod_path).ok()?;
    let mut src_pkg = infer_dir_pkg(mod_path);
    let mut in_require_block = false;
    let mut raw_deps = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(1);
        apply_go_mod_line(line, line_no, &mut src_pkg, &mut in_require_block, &mut raw_deps);
    }
    let mut aliases = vec![src_pkg.clone()];
    let default_name = braces_ir::go_default_package_name(&src_pkg);
    if !default_name.is_empty() && default_name != src_pkg {
        aliases.push(default_name.to_string());
    }
    Some(ParsedManifest {
        canonical_pkg: src_pkg,
        aliases,
        raw_deps,
        dep_renames: Vec::new(),
        is_workspace_aggregator: false,
    })
}

fn apply_go_mod_line(
    line: &str,
    line_no: u32,
    src_pkg: &mut String,
    in_require_block: &mut bool,
    raw_deps: &mut Vec<(String, u32)>,
) {
    let (code_part, comment_part) = line.split_once("//").unwrap_or((line, ""));
    let trimmed = code_part.trim();
    if let Some(rest) = trimmed.strip_prefix("module ") {
        let clean = rest.split_whitespace().next().unwrap_or("").trim_matches(['"', '`']);
        if !clean.is_empty() {
            *src_pkg = clean.to_string();
        }
    } else if trimmed.starts_with("require (") || trimmed == "require(" {
        *in_require_block = true;
    } else if *in_require_block && trimmed == ")" {
        *in_require_block = false;
    } else if !is_go_indirect_comment(comment_part)
        && let Some(mod_name) = extract_go_require_target(trimmed, *in_require_block)
    {
        raw_deps.push((mod_name, line_no));
    }
}

fn is_go_indirect_comment(comment: &str) -> bool {
    let trimmed = comment.trim();
    trimmed == "indirect" || trimmed.starts_with("indirect ") || trimmed.starts_with("indirect\t")
}

pub(crate) fn dedupe_edges(edges: Vec<ImportEdge>) -> Vec<ImportEdge> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(edges.len());
    for edge in edges {
        let key = (
            edge.source_file.clone(),
            edge.source_package.clone(),
            edge.target_package.clone(),
            edge.line,
        );
        if seen.insert(key) {
            out.push(edge);
        }
    }
    out
}

fn parse_pep508_name(spec: &str) -> String {
    let head = spec
        .split(['>', '<', '=', '!', '~', ';', '[', ' '])
        .next()
        .unwrap_or_default()
        .trim();
    head.replace('_', "-").to_ascii_lowercase()
}

fn extract_go_require_target(trimmed: &str, in_block: bool) -> Option<String> {
    let entry = if in_block {
        trimmed
    } else {
        trimmed.strip_prefix("require ")?
    };
    let mod_name = entry.split_whitespace().next()?.trim_matches(['"', '`']);
    (!mod_name.is_empty()).then(|| mod_name.to_string())
}

fn infer_dir_pkg(manifest_path: &Path) -> String {
    manifest_path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("<root>")
        .replace('_', "-")
}

fn find_line_containing(raw: &str, needle: &str) -> u32 {
    for (idx, line) in raw.lines().enumerate() {
        if line.contains(needle) {
            return u32::try_from(idx + 1).unwrap_or(1);
        }
    }
    1
}
