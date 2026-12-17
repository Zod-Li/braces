use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::UNIX_EPOCH;

use braces_db::SmartCache;
use braces_ir::{DaemonConfig, IgnoreMatcher};

/// Merkle inputs and cache configuration governing external toolchain pass caching.
pub struct ToolchainCacheCtx<'a> {
    pub daemon: &'a DaemonConfig,
    pub use_cache: bool,
    pub manifest_digest: &'a str,
    pub sources_merkle: &'a str,
    pub scanned_rel_paths: &'a [String],
    pub ignores: &'a [String],
}

/// Opens `SmartCache` (daemon-first, `redb` fallback) without direct `.redb` lock contention.
pub fn open_toolchain_cache(
    repo_root: &Path,
    ctx: &ToolchainCacheCtx<'_>,
) -> Result<Option<SmartCache>, String> {
    if !ctx.use_cache || !ctx.daemon.enabled {
        return Ok(None);
    }
    let cache = SmartCache::open(repo_root, ctx.daemon)
        .map_err(|e| format!("toolchain cache open: {e}"))?;
    Ok(Some(cache))
}

/// Checks `TOOLCHAIN_PASS_TABLE` via `SmartCache`; returns `true` on exact Merkle pass hit.
pub fn check_cached_pass(
    cache: Option<&SmartCache>,
    cmd_id: &str,
    merkle_key: &str,
) -> Result<bool, String> {
    let Some(c) = cache else {
        return Ok(false);
    };
    c.check_toolchain_pass(cmd_id, merkle_key)
        .map_err(|e| format!("toolchain cache read: {e}"))
}

/// Persists a verified passing `merkle_key` for `cmd_id` via `SmartCache` (never called on failure).
pub fn record_cached_pass(
    cache: Option<&SmartCache>,
    cmd_id: &str,
    merkle_key: &str,
) -> Result<(), String> {
    let Some(c) = cache else {
        return Ok(());
    };
    c.record_toolchain_pass(cmd_id, merkle_key)
        .map_err(|e| format!("toolchain cache write: {e}"))
}

/// Builds a bounded, deterministic command slot ID for `TOOLCHAIN_PASS_TABLE`.
#[must_use]
pub fn compute_toolchain_cmd_id(rule_id: &str, idx: usize, rel_dir: &str, cmd: &[String]) -> String {
    let program = cmd.first().map_or("", String::as_str);
    if rel_dir.is_empty() {
        format!("{rule_id}:{idx}:{program}")
    } else {
        format!("{rule_id}:{idx}:{rel_dir}:{program}")
    }
}

/// Inputs binding a toolchain pass cache key to cwd, argv, tool version, manifests, and workspace state.
pub struct ToolchainKeySpec<'a> {
    pub working_dir: &'a Path,
    pub rel_dir: &'a str,
    pub cmd: &'a [String],
    pub version_probe: &'a str,
    pub manifest_digest: &'a str,
    pub sources_merkle: &'a str,
}

/// Computes the complete Merkle cache key binding cwd, argv, tool version, manifests/lockfiles, and workspace state.
#[must_use]
pub fn compute_toolchain_merkle_key(spec: &ToolchainKeySpec<'_>) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"braces:tc-pass:v5\0");
    hasher.update(spec.rel_dir.as_bytes());
    hasher.update(b"\0");
    for arg in spec.cmd {
        hasher.update(arg.as_bytes());
        hasher.update(b"\x1f");
    }
    hasher.update(b"\0");
    hash_referenced_cmd_files(spec.working_dir, spec.cmd, &mut hasher);
    hasher.update(b"\0");
    hasher.update(spec.version_probe.as_bytes());
    hasher.update(b"\0");
    hasher.update(spec.manifest_digest.as_bytes());
    hasher.update(b"\0");
    hasher.update(spec.sources_merkle.as_bytes());
    hasher.finalize().to_hex().to_string()
}

const ASSET_SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "dist",
    "build",
    ".venv",
    "__pycache__",
    ".braces",
];
const MAX_HASHED_ASSET_BYTES: u64 = 16 * 1024 * 1024;

/// Computes a deterministic BLAKE3 Merkle digest over all non-ignored workspace compiler inputs/assets.
#[must_use]
pub fn compute_workspace_assets_merkle(
    repo_root: &Path,
    explicit_cache_dir: Option<&str>,
    ignores: &[String],
) -> String {
    let skip_cache = explicit_cache_dir.map(|raw| {
        let p = Path::new(raw);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            repo_root.join(p)
        }
    });
    let ignore_matcher = IgnoreMatcher::compile_lossy(ignores);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"braces:tc-assets:v3\0");
    let mut visited_dirs = BTreeSet::new();
    if let Ok(canon) = fs::canonicalize(repo_root) {
        visited_dirs.insert(canon);
    }
    let mut ctx = AssetWalkCtx {
        root: repo_root,
        skip_cache: skip_cache.as_deref(),
        ignores: &ignore_matcher,
        visited_dirs: &mut visited_dirs,
        hasher: &mut hasher,
    };
    hash_asset_dir(repo_root, &mut ctx);
    hasher.finalize().to_hex().to_string()
}

struct AssetWalkCtx<'a> {
    root: &'a Path,
    skip_cache: Option<&'a Path>,
    ignores: &'a IgnoreMatcher,
    visited_dirs: &'a mut BTreeSet<PathBuf>,
    hasher: &'a mut blake3::Hasher,
}

fn hash_asset_dir(dir: &Path, ctx: &mut AssetWalkCtx<'_>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        hash_asset_entry(&path, ctx);
    }
}

fn hash_asset_entry(path: &Path, ctx: &mut AssetWalkCtx<'_>) {
    if ctx.skip_cache.is_some_and(|sc| path == sc) {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let rel = rel_unix_path(ctx.root, path);
    if meta.file_type().is_symlink() {
        if !ctx.ignores.is_ignored(&rel) {
            hash_symlink_asset(path, fname, &rel, ctx);
        }
    } else if meta.is_dir() {
        visit_asset_subdir(path, fname, &rel, ctx);
    } else if meta.is_file() && !is_braces_state_artifact(fname) && !ctx.ignores.is_ignored(&rel) {
        hash_single_asset(ctx.root, path, &meta, ctx.hasher);
    }
}

fn visit_asset_subdir(path: &Path, fname: &str, rel: &str, ctx: &mut AssetWalkCtx<'_>) {
    if ASSET_SKIP_DIRS.contains(&fname) || ctx.ignores.can_prune_dir(rel) {
        return;
    }
    if let Ok(canon) = fs::canonicalize(path) {
        ctx.visited_dirs.insert(canon);
    }
    hash_asset_dir(path, ctx);
}

fn rel_unix_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn hash_symlink_asset(path: &Path, fname: &str, rel: &str, ctx: &mut AssetWalkCtx<'_>) {
    ctx.hasher.update(b"symlink:");
    ctx.hasher.update(rel.as_bytes());
    ctx.hasher.update(b"->");
    if let Ok(target) = fs::read_link(path) {
        ctx.hasher.update(target.to_string_lossy().as_bytes());
    }
    ctx.hasher.update(b"\0");
    let Ok(target_meta) = fs::metadata(path) else {
        ctx.hasher.update(b"dangling\0");
        return;
    };
    if target_meta.is_file() && !is_braces_state_artifact(fname) {
        hash_single_asset(ctx.root, path, &target_meta, ctx.hasher);
    } else if target_meta.is_dir()
        && !ASSET_SKIP_DIRS.contains(&fname)
        && !ctx.ignores.can_prune_dir(rel)
        && let Ok(canon) = fs::canonicalize(path)
        && ctx.visited_dirs.insert(canon)
    {
        hash_asset_dir(path, ctx);
    }
}

fn is_braces_state_artifact(fname: &str) -> bool {
    if matches!(fname, "braces_fingerprints.json" | "baseline.lock.json") {
        return true;
    }
    Path::new(fname)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("redb")
                || ext.eq_ignore_ascii_case("sock")
                || ext.eq_ignore_ascii_case("sarif")
        })
}

fn hash_single_asset(
    root: &Path,
    path: &Path,
    meta: &fs::Metadata,
    hasher: &mut blake3::Hasher,
) {
    let rel = path
        .strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    hasher.update(rel.as_bytes());
    hasher.update(b"=");
    if meta.len() <= MAX_HASHED_ASSET_BYTES
        && let Ok(bytes) = fs::read(path)
    {
        hasher.update(blake3::hash(&bytes).as_bytes());
    } else {
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        hasher.update(&meta.len().to_le_bytes());
        hasher.update(&mtime.to_le_bytes());
    }
    hasher.update(b"\0");
}

fn hash_referenced_cmd_files(working_dir: &Path, cmd: &[String], hasher: &mut blake3::Hasher) {
    for arg in cmd.iter().skip(1) {
        if arg.is_empty() || arg.starts_with('-') {
            continue;
        }
        let candidate = working_dir.join(arg);
        if candidate.is_file()
            && let Ok(bytes) = fs::read(&candidate)
        {
            hasher.update(arg.as_bytes());
            hasher.update(b"=");
            hasher.update(&bytes);
            hasher.update(b"\x1e");
        }
    }
}

pub fn probe_tool_version(repo_root: &Path, cmd: &[String]) -> String {
    let Some(program) = cmd.first().map(String::as_str) else {
        return String::new();
    };
    let bin_name = Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(program);
    match bin_name {
        "cargo" => probe_cargo_version(repo_root, cmd),
        "go" | "gofmt" => run_version_cmd(repo_root, "go", &["version"]),
        "tsc" | "biome" | "prettier" | "pyright" | "mypy" | "ruff" | "ktlint" | "shellcheck"
        | "shfmt" => {
            run_version_cmd(repo_root, program, &["--version"])
        }
        "mvnw" => probe_wrapper_version(
            repo_root,
            "mvnw",
            ".mvn/wrapper/maven-wrapper.properties",
        ),
        "gradlew" => probe_wrapper_version(
            repo_root,
            "gradlew",
            "gradle/wrapper/gradle-wrapper.properties",
        ),
        _ => fingerprint_binary_without_exec(repo_root, program),
    }
}

fn probe_cargo_version(repo_root: &Path, cmd: &[String]) -> String {
    if cmd.get(1).is_some_and(|sub| sub == "fmt") {
        return run_version_cmd(repo_root, "cargo", &["fmt", "--version"]);
    }
    let cargo_v = run_version_cmd(repo_root, "cargo", &["--version"]);
    let rustc_v = run_version_cmd(repo_root, "rustc", &["--version"]);
    format!("{cargo_v}|{rustc_v}")
}

fn probe_wrapper_version(repo_root: &Path, wrapper: &str, props_rel: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    for rel in [wrapper, props_rel] {
        if let Ok(bytes) = fs::read(repo_root.join(rel)) {
            hasher.update(rel.as_bytes());
            hasher.update(&bytes);
        }
    }
    let java_v = run_version_cmd(repo_root, "java", &["-version"]);
    format!("{}:{java_v}", hasher.finalize().to_hex())
}

fn run_version_cmd(repo_root: &Path, program: &str, args: &[&str]) -> String {
    let Ok(out) = Command::new(program)
        .args(args)
        .current_dir(repo_root)
        .output()
    else {
        return fingerprint_binary_without_exec(repo_root, program);
    };
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !stdout.is_empty() {
        return stdout;
    }
    String::from_utf8_lossy(&out.stderr).trim().to_string()
}

fn fingerprint_binary_without_exec(repo_root: &Path, program: &str) -> String {
    let candidate = resolve_binary_path(repo_root, program);
    let Some(path) = candidate else {
        return format!("unresolved:{program}");
    };
    if path.starts_with(repo_root)
        && let Ok(bytes) = fs::read(&path)
    {
        return format!("local:{}", blake3::hash(&bytes).to_hex());
    }
    let Ok(meta) = fs::metadata(&path) else {
        return format!("path:{}", path.display());
    };
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    format!("bin:{}:{}:{mtime}", path.display(), meta.len())
}

fn resolve_binary_path(repo_root: &Path, program: &str) -> Option<PathBuf> {
    let raw = Path::new(program);
    if raw.is_absolute() && raw.is_file() {
        return Some(raw.to_path_buf());
    }
    if program.contains('/') || program.contains('\\') {
        let local = repo_root.join(raw);
        if local.is_file() {
            return Some(local);
        }
    }
    let path_var = std::env::var_os("PATH")?;
    std::env::split_paths(&path_var)
        .map(|dir| dir.join(program))
        .find(|cand| cand.is_file())
}
