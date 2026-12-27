use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, UNIX_EPOCH};

use braces_ir::{
    DagConfig, ImportEdge, normalize_workspace_rel, read_bounded_regular_file,
    resolve_git_dir_for_repo,
};
use serde_json::{Value, json};

/// Package graph discovered from native package manager metadata with static fallback (`ADR-0006`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NativePackageGraph {
    /// Canonical package name -> workspace-relative directory.
    pub packages: BTreeMap<String, String>,
    /// Deduplicated cross-package dependency edges.
    pub edges: Vec<ImportEdge>,
    /// Metadata backends that contributed packages or edges (e.g. `cargo-metadata`, `pnpm-workspace`).
    pub sources: Vec<String>,
    /// True when a native metadata command timed out or failed and the result should not be cached.
    pub degraded: bool,
}

const PKG_GRAPH_CACHE_SCHEMA: &str = "pkg-graph-v2";
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
const MANIFEST_NAMES: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    "go.mod",
    "go.work",
    "package.json",
    "pnpm-workspace.yaml",
    "tsconfig.json",
    "pyproject.toml",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    "gradle.properties",
    "libs.versions.toml",
];
const MAX_MANIFEST_WALK_DEPTH: usize = 32;
const SKIP_DIRS: &[&str] = &[
    ".git", "target", "node_modules", ".venv", "__pycache__", "dist", "build", ".braces",
];

const MAX_CMD_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;

/// Executes `cmd` with a strict wall-clock timeout and bounded output capture.
pub(crate) fn run_cmd_with_timeout_status(
    cmd: &mut Command,
    timeout: Duration,
) -> Option<(bool, Vec<u8>, Vec<u8>)> {
    use std::io::Read;

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().ok()?;
    let mut out_pipe = child.stdout.take()?;
    let mut err_pipe = child.stderr.take()?;
    let t_out = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out_pipe.by_ref().take(MAX_CMD_OUTPUT_BYTES).read_to_end(&mut buf);
        buf
    });
    let t_err = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = err_pipe.by_ref().take(MAX_CMD_OUTPUT_BYTES).read_to_end(&mut buf);
        buf
    });
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = t_out.join().ok()?;
                let stderr = t_err.join().unwrap_or_default();
                return Some((status.success(), stdout, stderr));
            }
            Ok(None) if start.elapsed() < timeout => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = t_out.join();
                let _ = t_err.join();
                return None;
            }
        }
    }
}

/// Executes `cmd` with a strict wall-clock timeout, returning stdout bytes on zero exit.
pub(crate) fn run_cmd_with_timeout(cmd: &mut Command, timeout: Duration) -> Option<Vec<u8>> {
    let (ok, stdout, _stderr) = run_cmd_with_timeout_status(cmd, timeout)?;
    ok.then_some(stdout)
}

/// Computes a fast `BLAKE3` fingerprint over workspace manifest `(rel_path, len, mtime)`, `ignores`, and `dag_cfg`.
pub(crate) fn compute_pkg_graph_fingerprint(
    repo_root: &Path,
    ignores: &[String],
    dag_cfg: &DagConfig,
) -> String {
    let has_root_go = repo_root.join("go.mod").is_file() || repo_root.join("go.work").is_file();
    let mut stat_entries: Vec<(String, u64, u128)> = Vec::new();
    collect_fingerprint_entries(repo_root, repo_root, 0, has_root_go, &mut stat_entries);
    stat_entries.sort();

    let mut hasher = blake3::Hasher::new();
    hasher.update(PKG_GRAPH_CACHE_SCHEMA.as_bytes());
    hasher.update(b"\n");
    for (rel, len, mtime) in stat_entries {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(&len.to_le_bytes());
        hasher.update(&mtime.to_le_bytes());
    }
    hash_dag_fingerprint_config(&mut hasher, ignores, dag_cfg);
    hasher.finalize().to_hex().to_string()
}

fn hash_dag_fingerprint_config(
    hasher: &mut blake3::Hasher,
    ignores: &[String],
    dag_cfg: &DagConfig,
) {
    for ign in ignores {
        hasher.update(b"ign:");
        hasher.update(ign.as_bytes());
        hasher.update(b"\0");
    }
    for root in &dag_cfg.public_roots {
        hasher.update(b"pubroot:");
        hasher.update(root.as_bytes());
        hasher.update(b"\0");
    }
    for seam in &dag_cfg.public_seam_names {
        hasher.update(b"seam:");
        hasher.update(seam.as_bytes());
        hasher.update(b"\0");
    }
    for layer in &dag_cfg.layers {
        hasher.update(layer.name.as_bytes());
        hasher.update(&layer.rank.to_le_bytes());
        for pkg in &layer.packages {
            hasher.update(pkg.as_bytes());
            hasher.update(b"\0");
        }
    }
    for pkg in &dag_cfg.packages {
        hasher.update(b"pkg:");
        hasher.update(pkg.name.as_bytes());
        hasher.update(b"\0");
        for p in &pkg.public {
            hasher.update(p.as_bytes());
            hasher.update(b"\0");
        }
    }
    for rule in &dag_cfg.deny_imports {
        hasher.update(b"deny:");
        hasher.update(rule.from.as_bytes());
        hasher.update(b"->");
        for d in &rule.deny {
            hasher.update(d.as_bytes());
            hasher.update(b"\0");
        }
    }
}

fn collect_fingerprint_entries(
    root: &Path,
    dir: &Path,
    depth: usize,
    parent_has_go: bool,
    out: &mut Vec<(String, u64, u128)>,
) {
    let include_go =
        parent_has_go || dir.join("go.mod").is_file() || dir.join("go.work").is_file();
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        process_fingerprint_entry(root, &entry, depth, include_go, out);
    }
}

fn process_fingerprint_entry(
    root: &Path,
    entry: &fs::DirEntry,
    depth: usize,
    include_go_sources: bool,
    out: &mut Vec<(String, u64, u128)>,
) {
    let Ok(ft) = entry.file_type() else {
        return;
    };
    if ft.is_symlink() {
        return;
    }
    let name = entry.file_name();
    let name_str = name.to_string_lossy();
    if ft.is_dir() {
        if depth < MAX_MANIFEST_WALK_DEPTH && !SKIP_DIRS.contains(&name_str.as_ref()) {
            collect_fingerprint_entries(root, &entry.path(), depth + 1, include_go_sources, out);
        }
        return;
    }
    if !ft.is_file() || !is_tracked_fingerprint_file(name_str.as_ref(), include_go_sources) {
        return;
    }
    if let Ok(meta) = entry.metadata() {
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        let path = entry.path();
        let rel = path.strip_prefix(root).unwrap_or(&path);
        out.push((
            normalize_workspace_rel(&rel.to_string_lossy()),
            meta.len(),
            mtime,
        ));
    }
}

fn is_tracked_fingerprint_file(name: &str, include_go_sources: bool) -> bool {
    MANIFEST_NAMES.contains(&name)
        || (include_go_sources
            && Path::new(name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("go")))
}

fn cache_path_for_repo(repo_root: &Path) -> Option<PathBuf> {
    let git_dir = resolve_git_dir_for_repo(repo_root)?;
    Some(git_dir.join("braces").join("pkg_graph_cache.json"))
}

/// Loads cached [`NativePackageGraph`] if `<git_dir>/braces/pkg_graph_cache.json` matches `fingerprint`.
pub(crate) fn load_cached_pkg_graph(
    repo_root: &Path,
    fingerprint: &str,
) -> Option<NativePackageGraph> {
    let path = cache_path_for_repo(repo_root)?;
    let raw = read_bounded_regular_file(&path, MAX_CMD_OUTPUT_BYTES, "pkg graph cache").ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    if val.get("schema_version").and_then(Value::as_str) != Some(PKG_GRAPH_CACHE_SCHEMA)
        || val.get("fingerprint").and_then(Value::as_str) != Some(fingerprint)
    {
        return None;
    }
    decode_graph(&val)
}

/// Atomically persists `graph` keyed by `fingerprint` into `<git_dir>/braces/pkg_graph_cache.json`.
pub(crate) fn save_cached_pkg_graph(
    repo_root: &Path,
    fingerprint: &str,
    graph: &NativePackageGraph,
) {
    let Some(path) = cache_path_for_repo(repo_root) else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let edges_json: Vec<Value> = graph
        .edges
        .iter()
        .map(|e| {
            json!({
                "source_file": e.source_file,
                "source_package": e.source_package,
                "target_package": e.target_package,
                "target_segments": e.target_segments,
                "line": e.line,
            })
        })
        .collect();
    let doc = json!({
        "schema_version": PKG_GRAPH_CACHE_SCHEMA,
        "fingerprint": fingerprint,
        "packages": graph.packages,
        "edges": edges_json,
        "sources": graph.sources,
    });
    let Ok(body) = serde_json::to_string(&doc) else {
        return;
    };
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp = path.with_file_name(format!(
        ".pkg_graph_cache.tmp.{}.{seq}.{nanos}",
        std::process::id()
    ));
    if fs::write(&tmp, body).is_ok() {
        let _ = fs::rename(&tmp, &path);
    }
}

fn decode_graph(val: &Value) -> Option<NativePackageGraph> {
    let mut packages = BTreeMap::new();
    if let Some(obj) = val.get("packages").and_then(Value::as_object) {
        for (k, v) in obj {
            packages.insert(k.clone(), v.as_str()?.to_string());
        }
    }
    let mut edges = Vec::new();
    if let Some(arr) = val.get("edges").and_then(Value::as_array) {
        for item in arr {
            edges.push(decode_edge(item)?);
        }
    }
    let sources = val
        .get("sources")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    Some(NativePackageGraph {
        packages,
        edges,
        sources,
        degraded: false,
    })
}

fn decode_edge(item: &Value) -> Option<ImportEdge> {
    let segs = item
        .get("target_segments")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    Some(ImportEdge {
        source_file: item.get("source_file")?.as_str()?.to_string(),
        source_package: item.get("source_package")?.as_str()?.to_string(),
        target_package: item.get("target_package")?.as_str()?.to_string(),
        target_segments: segs,
        line: u32::try_from(item.get("line")?.as_u64()?).unwrap_or(1),
    })
}
