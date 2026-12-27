use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use braces_ir::{DagConfig, ImportEdge, normalize_workspace_rel};
use braces_syntax::WorkspacePackageRegistry;
use globset::Glob;
use serde_json::Value;

pub use crate::pkg_metadata_cache::NativePackageGraph;
use crate::pkg_metadata_cache::{
    compute_pkg_graph_fingerprint, load_cached_pkg_graph, run_cmd_with_timeout,
    save_cached_pkg_graph,
};

const METADATA_CMD_TIMEOUT: Duration = Duration::from_secs(3);

/// Discovers cross-package dependencies via native package manager metadata
/// (`cargo metadata`, `go list`, `package.json` + `pnpm-workspace.yaml`, `pyproject.toml`),
/// falling back to [`WorkspacePackageRegistry`] when tools or manifests are unavailable.
#[must_use]
pub fn discover_native_package_graph(
    repo_root: &Path,
    ignores: &[String],
    dag_cfg: &DagConfig,
) -> NativePackageGraph {
    let fp = compute_pkg_graph_fingerprint(repo_root, ignores, dag_cfg);
    if let Some(cached) = load_cached_pkg_graph(repo_root, &fp) {
        return cached;
    }
    let mut graph = NativePackageGraph::default();
    let mut seen_edges = BTreeSet::new();

    if repo_root.join("Cargo.toml").is_file() {
        ingest_cargo_metadata(repo_root, &mut graph, &mut seen_edges);
    }
    if repo_root.join("go.mod").is_file() || repo_root.join("go.work").is_file() {
        ingest_go_list(repo_root, &mut graph, &mut seen_edges);
    }
    if repo_root.join("pnpm-workspace.yaml").is_file() || repo_root.join("package.json").is_file() {
        ingest_js_workspaces(repo_root, &mut graph, &mut seen_edges);
    }
    if repo_root.join("pyproject.toml").is_file() {
        ingest_python_workspace(repo_root, &mut graph, &mut seen_edges);
    }
    merge_registry_fallback(repo_root, ignores, dag_cfg, &mut graph, &mut seen_edges);
    if !graph.degraded {
        save_cached_pkg_graph(repo_root, &fp, &graph);
    }
    graph
}

fn norm_pkg_name(raw: &str) -> String {
    raw.trim().replace('_', "-")
}

fn rel_dir_from_manifest(repo_root: &Path, manifest_path: &Path) -> String {
    let canon_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let parent = manifest_path.parent().unwrap_or(repo_root);
    let canon_parent = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    let rel = canon_parent.strip_prefix(&canon_root).unwrap_or(parent);
    normalize_workspace_rel(&rel.to_string_lossy())
}

fn make_pkg_edge(source_file: String, source_package: String, target_package: String) -> ImportEdge {
    ImportEdge {
        source_file,
        source_package,
        target_package,
        target_segments: Vec::new(),
        line: 1,
    }
}

fn push_unique_edge(
    edge: ImportEdge,
    graph: &mut NativePackageGraph,
    seen: &mut BTreeSet<(String, String)>,
) {
    let src = norm_pkg_name(&edge.source_package);
    let dst = norm_pkg_name(&edge.target_package);
    if src.is_empty() || dst.is_empty() || src == dst {
        return;
    }
    if seen.insert((src, dst)) {
        graph.edges.push(edge);
    }
}

fn ingest_cargo_metadata(
    repo_root: &Path,
    graph: &mut NativePackageGraph,
    seen: &mut BTreeSet<(String, String)>,
) {
    let manifest_path = repo_root.join("Cargo.toml");
    let mut cmd = Command::new("cargo");
    cmd.args([
        "metadata",
        "--offline",
        "--no-deps",
        "--format-version",
        "1",
        "--manifest-path",
    ])
    .arg(&manifest_path);
    let Some(stdout) = run_cmd_with_timeout(&mut cmd, METADATA_CMD_TIMEOUT) else {
        graph.degraded = true;
        return;
    };
    let Ok(json) = serde_json::from_slice::<Value>(&stdout) else {
        graph.degraded = true;
        return;
    };
    let Some(pkgs) = json.get("packages").and_then(Value::as_array) else {
        return;
    };
    let mut ws_pkgs = BTreeSet::new();
    for pkg in pkgs {
        if let Some(name) = pkg.get("name").and_then(Value::as_str) {
            let norm = norm_pkg_name(name);
            ws_pkgs.insert(norm.clone());
            if let Some(mpath) = pkg.get("manifest_path").and_then(Value::as_str) {
                graph
                    .packages
                    .insert(norm, rel_dir_from_manifest(repo_root, Path::new(mpath)));
            }
        }
    }
    if !ws_pkgs.is_empty() {
        graph.sources.push("cargo-metadata".to_string());
    }
    collect_cargo_edges(repo_root, pkgs, &ws_pkgs, graph, seen);
}

fn collect_cargo_edges(
    repo_root: &Path,
    pkgs: &[Value],
    ws_pkgs: &BTreeSet<String>,
    graph: &mut NativePackageGraph,
    seen: &mut BTreeSet<(String, String)>,
) {
    for pkg in pkgs {
        let Some(src_raw) = pkg.get("name").and_then(Value::as_str) else {
            continue;
        };
        let src = norm_pkg_name(src_raw);
        let src_file = pkg
            .get("manifest_path")
            .and_then(Value::as_str)
            .map_or_else(|| "Cargo.toml".to_string(), |p| rel_file(repo_root, Path::new(p)));
        let Some(deps) = pkg.get("dependencies").and_then(Value::as_array) else {
            continue;
        };
        for dep in deps {
            if dep.get("kind").and_then(Value::as_str) == Some("dev") {
                continue;
            }
            let Some(dep_name) = dep.get("name").and_then(Value::as_str) else {
                continue;
            };
            let dst = norm_pkg_name(dep_name);
            if ws_pkgs.contains(&dst) {
                push_unique_edge(
                    make_pkg_edge(src_file.clone(), src.clone(), dst),
                    graph,
                    seen,
                );
            }
        }
    }
}

fn ingest_go_list(
    repo_root: &Path,
    graph: &mut NativePackageGraph,
    seen: &mut BTreeSet<(String, String)>,
) {
    let mut cmd = Command::new("go");
    cmd.args(["list", "-e", "-json", "./..."])
        .current_dir(repo_root)
        .env("GOPROXY", "off")
        .env("GOFLAGS", "-mod=readonly");
    let Some(stdout) = run_cmd_with_timeout(&mut cmd, METADATA_CMD_TIMEOUT) else {
        graph.degraded = true;
        return;
    };
    if stdout.is_empty() {
        return;
    }
    let (pkgs, import_to_dir) = parse_go_list_stream(repo_root, &stdout);
    if pkgs.is_empty() {
        return;
    }
    graph.sources.push("go-list".to_string());
    for entry in pkgs {
        graph
            .packages
            .insert(entry.import_path.clone(), entry.rel_dir.clone());
        let src_file = if entry.rel_dir.is_empty() {
            "go.mod".to_string()
        } else {
            format!("{}/go.mod", entry.rel_dir)
        };
        for target in entry.imports {
            if import_to_dir.contains_key(&target) {
                push_unique_edge(
                    make_pkg_edge(src_file.clone(), entry.import_path.clone(), target),
                    graph,
                    seen,
                );
            }
        }
    }
}

struct GoPkgEntry {
    import_path: String,
    rel_dir: String,
    imports: Vec<String>,
}

fn parse_go_list_stream(
    repo_root: &Path,
    stdout: &[u8],
) -> (Vec<GoPkgEntry>, BTreeMap<String, String>) {
    let stream = serde_json::Deserializer::from_slice(stdout).into_iter::<Value>();
    let mut pkgs = Vec::new();
    let mut import_to_dir = BTreeMap::new();
    for item in stream.flatten() {
        let Some(imp) = item.get("ImportPath").and_then(Value::as_str) else {
            continue;
        };
        let Some(dir) = item.get("Dir").and_then(Value::as_str) else {
            continue;
        };
        let rel_dir = rel_file(repo_root, Path::new(dir));
        import_to_dir.insert(imp.to_string(), rel_dir.clone());
        let imports = item
            .get("Imports")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        pkgs.push(GoPkgEntry {
            import_path: imp.to_string(),
            rel_dir,
            imports,
        });
    }
    (pkgs, import_to_dir)
}

fn ingest_js_workspaces(
    repo_root: &Path,
    graph: &mut NativePackageGraph,
    seen: &mut BTreeSet<(String, String)>,
) {
    let mut patterns = parse_pnpm_workspace_patterns(&repo_root.join("pnpm-workspace.yaml"));
    let root_pkg_json = repo_root.join("package.json");
    patterns.extend(parse_npm_workspace_patterns(&root_pkg_json));
    let mut manifest_paths = expand_workspace_globs(repo_root, &patterns, "package.json");
    if root_pkg_json.is_file() {
        manifest_paths.push(root_pkg_json);
    }
    manifest_paths.sort();
    manifest_paths.dedup();
    if manifest_paths.is_empty() {
        return;
    }
    let parsed = parse_js_pkg_manifests(repo_root, &manifest_paths);
    if parsed.is_empty() {
        return;
    }
    let source_label = if repo_root.join("pnpm-workspace.yaml").is_file() {
        "pnpm-workspace"
    } else {
        "package-json-workspace"
    };
    graph.sources.push(source_label.to_string());
    let ws_names: BTreeSet<String> = parsed.iter().map(|(n, _, _, _)| n.clone()).collect();
    for (name, rel_dir, src_file, deps) in parsed {
        graph.packages.insert(name.clone(), rel_dir);
        for dep in deps {
            if ws_names.contains(&dep) {
                push_unique_edge(
                    make_pkg_edge(src_file.clone(), name.clone(), dep),
                    graph,
                    seen,
                );
            }
        }
    }
}

fn parse_pnpm_workspace_patterns(path: &Path) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut in_packages = false;
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed == "packages:" {
            in_packages = true;
            continue;
        }
        if is_top_level_yaml_key(line, trimmed) {
            in_packages = false;
            continue;
        }
        if in_packages && let Some(pat) = parse_pnpm_list_item(trimmed) {
            out.push(pat);
        }
    }
    out
}

fn is_top_level_yaml_key(raw_line: &str, trimmed: &str) -> bool {
    !raw_line.starts_with(' ') && !raw_line.starts_with('\t') && !trimmed.starts_with('-')
}

fn parse_pnpm_list_item(trimmed: &str) -> Option<String> {
    let pat = trimmed
        .strip_prefix('-')?
        .trim()
        .trim_matches(|c| c == '\'' || c == '"');
    (!pat.is_empty() && !pat.starts_with('!')).then(|| pat.to_string())
}

fn parse_npm_workspace_patterns(pkg_json: &Path) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(pkg_json) else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    let arr = val
        .get("workspaces")
        .and_then(|w| w.as_array().or_else(|| w.get("packages").and_then(Value::as_array)));
    arr.map(|items| {
        items
            .iter()
            .filter_map(Value::as_str)
            .filter(|s| !s.starts_with('!'))
            .map(ToString::to_string)
            .collect()
    })
    .unwrap_or_default()
}

fn parse_js_pkg_manifests(
    repo_root: &Path,
    paths: &[PathBuf],
) -> Vec<(String, String, String, Vec<String>)> {
    let mut out = Vec::new();
    for path in paths {
        let Ok(raw) = fs::read_to_string(path) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let Some(name) = val.get("name").and_then(Value::as_str) else {
            continue;
        };
        let mut deps = Vec::new();
        for section in ["dependencies", "peerDependencies", "optionalDependencies"] {
            if let Some(obj) = val.get(section).and_then(Value::as_object) {
                deps.extend(obj.keys().cloned());
            }
        }
        out.push((
            name.to_string(),
            rel_dir_from_manifest(repo_root, path),
            rel_file(repo_root, path),
            deps,
        ));
    }
    out
}

fn ingest_python_workspace(
    repo_root: &Path,
    graph: &mut NativePackageGraph,
    seen: &mut BTreeSet<(String, String)>,
) {
    let root_py = repo_root.join("pyproject.toml");
    let patterns = parse_uv_workspace_members(&root_py);
    let mut manifests = expand_workspace_globs(repo_root, &patterns, "pyproject.toml");
    manifests.push(root_py);
    manifests.sort();
    manifests.dedup();
    let parsed = parse_python_manifests(repo_root, &manifests);
    if parsed.is_empty() {
        return;
    }
    graph.sources.push("pyproject".to_string());
    let ws_names: BTreeSet<String> = parsed.iter().map(|(n, _, _, _)| n.clone()).collect();
    for (name, rel_dir, src_file, deps) in parsed {
        graph.packages.insert(name.clone(), rel_dir);
        for dep in deps {
            if ws_names.contains(&dep) {
                push_unique_edge(
                    make_pkg_edge(src_file.clone(), name.clone(), dep),
                    graph,
                    seen,
                );
            }
        }
    }
}

fn parse_uv_workspace_members(pyproject_path: &Path) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(pyproject_path) else {
        return Vec::new();
    };
    let Ok(val) = toml::from_str::<toml::Value>(&raw) else {
        return Vec::new();
    };
    val.get("tool")
        .and_then(|t| t.get("uv"))
        .and_then(|u| u.get("workspace"))
        .and_then(|w| w.get("members"))
        .and_then(toml::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(toml::Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_python_manifests(
    repo_root: &Path,
    paths: &[PathBuf],
) -> Vec<(String, String, String, Vec<String>)> {
    let mut out = Vec::new();
    for path in paths {
        let Ok(raw) = fs::read_to_string(path) else {
            continue;
        };
        let Ok(val) = toml::from_str::<toml::Value>(&raw) else {
            continue;
        };
        let Some(name) = val
            .get("project")
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str)
            .or_else(|| {
                val.get("tool")
                    .and_then(|t| t.get("poetry"))
                    .and_then(|p| p.get("name"))
                    .and_then(toml::Value::as_str)
            })
        else {
            continue;
        };
        let deps = extract_python_dep_names(&val);
        out.push((
            norm_pkg_name(name),
            rel_dir_from_manifest(repo_root, path),
            rel_file(repo_root, path),
            deps,
        ));
    }
    out
}

fn extract_python_dep_names(val: &toml::Value) -> Vec<String> {
    let mut deps = extract_pep621_deps(val);
    deps.extend(extract_poetry_deps(val));
    deps
}

fn extract_pep621_deps(val: &toml::Value) -> Vec<String> {
    let Some(arr) = val
        .get("project")
        .and_then(|p| p.get("dependencies"))
        .and_then(toml::Value::as_array)
    else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(toml::Value::as_str)
        .filter_map(|item| {
            let head = item
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                .next()?;
            (!head.is_empty()).then(|| norm_pkg_name(head))
        })
        .collect()
}

fn extract_poetry_deps(val: &toml::Value) -> Vec<String> {
    let Some(tbl) = val
        .get("tool")
        .and_then(|t| t.get("poetry"))
        .and_then(|p| p.get("dependencies"))
        .and_then(toml::Value::as_table)
    else {
        return Vec::new();
    };
    tbl.keys()
        .filter(|k| k.as_str() != "python")
        .map(|k| norm_pkg_name(k))
        .collect()
}

fn expand_workspace_globs(
    repo_root: &Path,
    patterns: &[String],
    manifest_name: &str,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for pat in patterns {
        let clean = pat.trim().trim_end_matches('/');
        let Ok(glob) = Glob::new(clean) else {
            continue;
        };
        let matcher = glob.compile_matcher();
        collect_matching_dirs(repo_root, repo_root, &matcher, manifest_name, &mut out);
    }
    out
}

fn collect_matching_dirs(
    root: &Path,
    dir: &Path,
    matcher: &globset::GlobMatcher,
    manifest_name: &str,
    out: &mut Vec<PathBuf>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            ".git" | "node_modules" | "target" | ".venv" | "__pycache__"
        ) {
            continue;
        }
        let rel = rel_file(root, &path);
        if matcher.is_match(&rel) {
            let cand = path.join(manifest_name);
            if cand.is_file() {
                out.push(cand);
            }
        }
        if rel.matches('/').count() < 3 {
            collect_matching_dirs(root, &path, matcher, manifest_name, out);
        }
    }
}

fn merge_registry_fallback(
    repo_root: &Path,
    ignores: &[String],
    dag_cfg: &DagConfig,
    graph: &mut NativePackageGraph,
    seen: &mut BTreeSet<(String, String)>,
) {
    let registry = WorkspacePackageRegistry::discover(repo_root, ignores, dag_cfg);
    let mut added_fallback = false;
    for edge in registry.manifest_edges() {
        let before = graph.edges.len();
        push_unique_edge(edge.clone(), graph, seen);
        if graph.edges.len() > before {
            added_fallback = true;
        }
    }
    if added_fallback || graph.sources.is_empty() {
        graph.sources.push("manifest-fallback".to_string());
    }
}

fn rel_file(repo_root: &Path, path: &Path) -> String {
    let canon_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let canon_path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let rel = canon_path.strip_prefix(&canon_root).unwrap_or(path);
    normalize_workspace_rel(&rel.to_string_lossy())
}
