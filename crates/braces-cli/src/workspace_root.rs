use std::fs;
use std::path::{Path, PathBuf};

use braces_ir::{BracesManifest, normalize_workspace_rel};

/// Resolved workspace root, parsed manifest, and optional relative report filters.
pub struct ResolvedWorkspace {
    pub root: PathBuf,
    pub base_dir: PathBuf,
    pub manifest: BracesManifest,
    pub rel_filters: Vec<String>,
}

/// Resolves workspace root strictly via `--config`, `--root`, or upward `braces.toml` discovery.
///
/// Fails closed if `braces.toml` cannot be located instead of falling back to defaults.
pub fn resolve_workspace(
    root_opt: Option<&Path>,
    paths: &[PathBuf],
    config_opt: Option<&Path>,
) -> Result<ResolvedWorkspace, String> {
    let cfg_path = locate_manifest_path(root_opt, paths, config_opt)?;
    let raw = fs::read_to_string(&cfg_path)
        .map_err(|e| format!("failed to read {}: {e}", cfg_path.display()))?;
    let manifest = BracesManifest::parse_toml(&raw)
        .map_err(|e| format!("invalid {}: {e}", cfg_path.display()))?;
    let base_dir = cfg_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let root = fs::canonicalize(&base_dir).unwrap_or_else(|_| base_dir.clone());
    let rel_filters = compute_rel_filters(&root, paths);
    Ok(ResolvedWorkspace {
        root,
        base_dir,
        manifest,
        rel_filters,
    })
}

/// Returns `true` when `rel_path` matches at least one normalized filter prefix (or filters are empty).
#[must_use]
pub fn matches_rel_filters(rel_path: &str, filters: &[String]) -> bool {
    if filters.is_empty() {
        return true;
    }
    let norm = normalize_workspace_rel(rel_path);
    filters.iter().any(|flt| {
        let f = flt.trim_end_matches('/');
        norm == f || norm.starts_with(&format!("{f}/"))
    })
}

fn locate_manifest_path(
    root_opt: Option<&Path>,
    paths: &[PathBuf],
    config_opt: Option<&Path>,
) -> Result<PathBuf, String> {
    if let Some(cfg) = config_opt {
        if cfg.is_file() {
            return Ok(cfg.to_path_buf());
        }
        return Err(format!("config file not found: {}", cfg.display()));
    }
    if let Some(root) = root_opt {
        let cand = root.join("braces.toml");
        if cand.is_file() {
            return Ok(cand);
        }
        return Err(format!(
            "braces.toml not found under --root `{}`; run `braces init` or pass --config",
            root.display()
        ));
    }
    let start_path = paths
        .first()
        .map_or_else(|| Path::new("."), PathBuf::as_path);
    let anchor = resolve_start_dir(start_path)?;
    walk_up_for_manifest(&anchor).ok_or_else(|| {
        format!(
            "braces.toml not found in `{}` or any ancestor directory; run `braces init` or pass --config",
            anchor.display()
        )
    })
}

fn resolve_start_dir(start_path: &Path) -> Result<PathBuf, String> {
    let abs = if start_path.is_absolute() {
        start_path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("failed to resolve current directory: {e}"))?
            .join(start_path)
    };
    let canon = fs::canonicalize(&abs).unwrap_or(abs);
    if canon.is_file() {
        Ok(canon.parent().unwrap_or(&canon).to_path_buf())
    } else {
        Ok(canon)
    }
}

fn walk_up_for_manifest(start: &Path) -> Option<PathBuf> {
    let mut cur = Some(start);
    while let Some(dir) = cur {
        let cand = dir.join("braces.toml");
        if cand.is_file() {
            return Some(cand);
        }
        cur = dir.parent();
    }
    None
}

fn compute_rel_filters(canon_root: &Path, paths: &[PathBuf]) -> Vec<String> {
    let cwd = std::env::current_dir().ok();
    let mut out = Vec::new();
    for raw in paths {
        let abs = if raw.is_absolute() {
            raw.clone()
        } else if let Some(ref c) = cwd {
            c.join(raw)
        } else {
            canon_root.join(raw)
        };
        let canon = fs::canonicalize(&abs).unwrap_or(abs);
        let Ok(stripped) = canon.strip_prefix(canon_root) else {
            continue;
        };
        let norm = normalize_workspace_rel(&stripped.to_string_lossy());
        if norm.is_empty() || norm == "." {
            return Vec::new();
        }
        if !out.contains(&norm) {
            out.push(norm);
        }
    }
    out
}
