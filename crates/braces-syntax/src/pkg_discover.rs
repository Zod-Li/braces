use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use braces_ir::{DagConfig, IgnoreMatcher};
use ignore::WalkBuilder;

use crate::BracesLang;
use crate::escape_hatches::is_test_path;
use crate::header_lex::{GoBuildClass, peek_file_source_header};
use crate::manifest_deps::is_digest_extra_file;
use crate::pkg_registry::resolve_package_with_hint;

const DEFAULT_SKIP_DIRS: &[&str] = &[
    ".git", "node_modules", "target", "dist", "build", ".venv", "__pycache__", ".braces",
];

#[derive(Default)]
struct GoDirCandidates {
    unconstrained: BTreeSet<String>,
    conditional: BTreeSet<String>,
}

#[derive(Default)]
pub(crate) struct DiscoveredFiles {
    pub manifests: Vec<PathBuf>,
    pub tsconfigs: Vec<PathBuf>,
    pub digest_files: Vec<PathBuf>,
    pub root_ts_stems: BTreeSet<String>,
    pub root_py_stems: BTreeSet<String>,
    pub ts_rel_files: BTreeSet<String>,
    pub jvm_file_pkgs: Vec<(String, String)>,
    pub go_dir_pkg_names: BTreeMap<String, String>,
    pub go_ambiguous_dirs: BTreeSet<String>,
}

pub(crate) fn discover_workspace_files(repo_root: &Path, ignores: &[String]) -> DiscoveredFiles {
    let matcher = IgnoreMatcher::compile_lossy(ignores);
    let mut found = DiscoveredFiles::default();
    let mut go_candidates: BTreeMap<String, GoDirCandidates> = BTreeMap::new();
    let files = collect_walk_files(repo_root, &matcher);
    collect_ancestor_manifests(repo_root, &files, &mut found);
    for (rel, path) in files {
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        classify_discovered_file(&fname, &rel, path, &mut found, &mut go_candidates);
    }
    reduce_go_dir_candidates(go_candidates, &mut found);
    found.manifests.sort();
    found.manifests.dedup();
    found.tsconfigs.sort();
    found.tsconfigs.dedup();
    found.digest_files.sort();
    found.digest_files.dedup();
    found
}

const ANCESTOR_MANIFESTS: &[&str] = &[
    "Cargo.toml",
    "pyproject.toml",
    "go.mod",
    "package.json",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
];

const ANCESTOR_TSCONFIGS: &[&str] = &["tsconfig.json", "tsconfig.base.json", "jsconfig.json"];

fn collect_ancestor_manifests(
    repo_root: &Path,
    governed_files: &[(String, PathBuf)],
    found: &mut DiscoveredFiles,
) {
    let mut visited_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for (_, file_path) in governed_files {
        let mut cur = file_path.parent();
        while let Some(dir) = cur {
            if !dir.starts_with(repo_root) || !visited_dirs.insert(dir.to_path_buf()) {
                break;
            }
            probe_dir_manifests(dir, found);
            if dir == repo_root {
                break;
            }
            cur = dir.parent();
        }
    }
}

fn probe_dir_manifests(dir: &Path, found: &mut DiscoveredFiles) {
    for name in ANCESTOR_MANIFESTS {
        let cand = dir.join(name);
        if cand.is_file() {
            found.digest_files.push(cand.clone());
            found.manifests.push(cand);
        }
    }
    for name in ANCESTOR_TSCONFIGS {
        let cand = dir.join(name);
        if cand.is_file() {
            found.digest_files.push(cand.clone());
            found.tsconfigs.push(cand);
        }
    }
    let cargo_lock = dir.join("Cargo.lock");
    if cargo_lock.is_file() {
        found.digest_files.push(cargo_lock);
    }
}

fn collect_walk_files(repo_root: &Path, ignores: &IgnoreMatcher) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let prune_matcher = ignores.clone();
    let root_buf = repo_root.to_path_buf();
    let walker = WalkBuilder::new(repo_root)
        .hidden(false)
        .git_ignore(true)
        .filter_entry(move |e| should_visit_discover_entry(e, &root_buf, &prune_matcher))
        .build();
    for entry in walker.flatten() {
        if entry.path_is_symlink() || !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let path = entry.into_path();
        let rel = rel_unix(repo_root, &path);
        if ignores.is_ignored(&rel) {
            continue;
        }
        out.push((rel, path));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn should_visit_discover_entry(
    entry: &ignore::DirEntry,
    root: &Path,
    ignores: &IgnoreMatcher,
) -> bool {
    if entry.depth() == 0 {
        return true;
    }
    if entry.path_is_symlink() {
        return false;
    }
    if entry.file_type().is_some_and(|ft| ft.is_dir()) {
        let name = entry.file_name().to_str().unwrap_or("");
        if DEFAULT_SKIP_DIRS.contains(&name) {
            return false;
        }
        let rel = rel_unix(root, entry.path());
        if ignores.can_prune_dir(&rel) {
            return false;
        }
    }
    true
}

fn classify_discovered_file(
    fname: &str,
    rel_path: &str,
    path: PathBuf,
    found: &mut DiscoveredFiles,
    go_candidates: &mut BTreeMap<String, GoDirCandidates>,
) {
    if !rel_path.contains('/') {
        record_root_module_stem(fname, found);
    }
    if is_ts_js_source_file(fname) {
        found.ts_rel_files.insert(rel_path.to_string());
    }
    record_lang_pkg_header(fname, rel_path, &path, found, go_candidates);
    let is_manifest = matches!(
        fname,
        "Cargo.toml"
            | "package.json"
            | "pyproject.toml"
            | "go.mod"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
    );
    let is_tsconfig = fname == "jsconfig.json"
        || (fname.starts_with("tsconfig")
            && Path::new(fname)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("json")));
    if is_manifest {
        found.digest_files.push(path.clone());
        found.manifests.push(path);
    } else if is_tsconfig {
        found.digest_files.push(path.clone());
        found.tsconfigs.push(path);
    } else if is_digest_extra_file(fname, rel_path) {
        found.digest_files.push(path);
    }
}

fn record_lang_pkg_header(
    fname: &str,
    rel_path: &str,
    path: &Path,
    found: &mut DiscoveredFiles,
    go_candidates: &mut BTreeMap<String, GoDirCandidates>,
) {
    if is_test_path(rel_path) {
        return;
    }
    if let Some(jvm_lang) = jvm_source_lang(fname) {
        if let Some(facts) = peek_file_source_header(jvm_lang, path)
            && let Some(pkg) = facts.package_name
        {
            found.jvm_file_pkgs.push((rel_path.to_string(), pkg));
        }
    } else if Path::new(fname)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("go"))
        && let Some(facts) = peek_file_source_header(BracesLang::Go, path)
        && facts.go_build_class != GoBuildClass::ExcludedAux
        && let Some(pkg) = facts.package_name
        && pkg != "main"
        && !pkg.ends_with("_test")
    {
        let rel_dir = rel_path.rsplit_once('/').map_or("", |(d, _)| d);
        let entry = go_candidates.entry(rel_dir.to_string()).or_default();
        match facts.go_build_class {
            GoBuildClass::Unconstrained => {
                entry.unconstrained.insert(pkg);
            }
            GoBuildClass::Conditional => {
                entry.conditional.insert(pkg);
            }
            GoBuildClass::ExcludedAux => {}
        }
    }
}

fn reduce_go_dir_candidates(
    go_candidates: BTreeMap<String, GoDirCandidates>,
    found: &mut DiscoveredFiles,
) {
    for (rel_dir, cand) in go_candidates {
        let active = if cand.unconstrained.is_empty() {
            cand.conditional
        } else {
            cand.unconstrained
        };
        if active.len() > 1 {
            found.go_ambiguous_dirs.insert(rel_dir);
        } else if let Some(pkg) = active.into_iter().next() {
            found.go_dir_pkg_names.insert(rel_dir, pkg);
        }
    }
}

fn record_root_module_stem(fname: &str, found: &mut DiscoveredFiles) {
    let lower = fname.to_ascii_lowercase();
    for dts in [".d.ts", ".d.mts", ".d.cts"] {
        if lower.ends_with(dts) && fname.len() > dts.len() {
            found
                .root_ts_stems
                .insert(fname[..fname.len() - dts.len()].to_string());
            return;
        }
    }
    let Some((stem, ext)) = fname.rsplit_once('.') else {
        return;
    };
    if stem.is_empty() {
        return;
    }
    if matches!(
        ext.to_ascii_lowercase().as_str(),
        "ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs"
    ) {
        found.root_ts_stems.insert(stem.to_string());
    } else if matches!(ext.to_ascii_lowercase().as_str(), "py" | "pyi") && stem != "__init__" {
        found.root_py_stems.insert(stem.to_string());
    }
}

fn is_ts_js_source_file(fname: &str) -> bool {
    Path::new(fname)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| {
            matches!(
                e.to_ascii_lowercase().as_str(),
                "ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs"
            )
        })
}

fn jvm_source_lang(fname: &str) -> Option<BracesLang> {
    let ext = Path::new(fname).extension()?.to_str()?;
    if ext.eq_ignore_ascii_case("java") {
        Some(BracesLang::Java)
    } else if ext.eq_ignore_ascii_case("kt") {
        Some(BracesLang::Kotlin)
    } else {
        None
    }
}

pub(crate) fn rel_unix(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

pub(crate) struct ReconciledJvmPackages {
    pub declared_pkgs: BTreeSet<String>,
    pub owner_lcp_roots: BTreeMap<String, String>,
}

/// Maps unambiguous JVM module root packages to their manifest module IDs and collapses subpackages.
pub(crate) fn reconcile_jvm_packages_and_aliases(
    jvm_file_pkgs: &[(String, String)],
    dag_cfg: &DagConfig,
    cfg_pkgs: &BTreeMap<String, String>,
    dir_to_pkg: &BTreeMap<String, String>,
    name_aliases: &mut BTreeMap<String, String>,
) -> ReconciledJvmPackages {
    let grouped = group_jvm_pkg_owners(jvm_file_pkgs, dag_cfg, dir_to_pkg, cfg_pkgs);
    let cfg_roots: Vec<&str> = cfg_pkgs.values().map(String::as_str).collect();
    let mut owner_lcp_roots = BTreeMap::new();
    let mut effective =
        collect_owned_jvm_roots(&grouped, &cfg_roots, name_aliases, &mut owner_lcp_roots);
    let dir_roots: Vec<&str> = cfg_roots
        .into_iter()
        .chain(dir_to_pkg.values().map(String::as_str))
        .collect();
    for pkg in grouped.unowned {
        if !is_dot_subpackage_of_any(&pkg, &dir_roots) {
            effective.insert(pkg);
        }
    }
    ReconciledJvmPackages {
        declared_pkgs: effective,
        owner_lcp_roots,
    }
}

struct GroupedJvmPkgs<'a> {
    pkg_to_owners: BTreeMap<&'a str, BTreeSet<String>>,
    owner_to_pkgs: BTreeMap<String, BTreeSet<&'a str>>,
    unowned: BTreeSet<String>,
}

fn group_jvm_pkg_owners<'a>(
    jvm_file_pkgs: &'a [(String, String)],
    dag_cfg: &DagConfig,
    dir_to_pkg: &'a BTreeMap<String, String>,
    cfg_pkgs: &'a BTreeMap<String, String>,
) -> GroupedJvmPkgs<'a> {
    let mut pkg_to_owners: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    let mut owner_to_pkgs: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    let mut unowned: BTreeSet<String> = BTreeSet::new();
    for (rel_path, jvm_pkg) in jvm_file_pkgs {
        let explicit = match_jvm_manifest_owner(rel_path, dir_to_pkg)
            .or_else(|| match_jvm_configured_owner(rel_path, jvm_pkg, cfg_pkgs))
            .map(ToString::to_string);
        let owner = explicit.or_else(|| {
            (!is_jvm_pkg_in_deny_imports(jvm_pkg, dag_cfg))
                .then(|| resolve_package_with_hint(rel_path, Some(jvm_pkg), dag_cfg))
        });
        if let Some(owner) = owner {
            pkg_to_owners
                .entry(jvm_pkg.as_str())
                .or_default()
                .insert(owner.clone());
            owner_to_pkgs
                .entry(owner)
                .or_default()
                .insert(jvm_pkg.as_str());
        } else {
            unowned.insert(jvm_pkg.clone());
        }
    }
    GroupedJvmPkgs {
        pkg_to_owners,
        owner_to_pkgs,
        unowned,
    }
}

fn is_jvm_pkg_in_deny_imports(jvm_pkg: &str, dag_cfg: &DagConfig) -> bool {
    dag_cfg.deny_imports.iter().any(|r| {
        (r.from != "*" && (jvm_pkg == r.from || is_dot_subpackage(jvm_pkg, &r.from)))
            || r.deny
                .iter()
                .any(|d| jvm_pkg == d || is_dot_subpackage(jvm_pkg, d))
    })
}

fn match_jvm_configured_owner<'a>(
    rel_path: &str,
    jvm_pkg: &str,
    cfg_pkgs: &'a BTreeMap<String, String>,
) -> Option<&'a str> {
    let unique_pkgs: BTreeSet<&str> = cfg_pkgs.values().map(String::as_str).collect();
    let dir_hits: Vec<&str> = unique_pkgs
        .iter()
        .copied()
        .filter(|p| {
            let clean = p.trim_matches('/');
            !clean.is_empty()
                && (rel_path.starts_with(&format!("{clean}/"))
                    || rel_path.contains(&format!("/{clean}/")))
        })
        .collect();
    if dir_hits.len() == 1 {
        return Some(dir_hits[0]);
    }
    let pkg_hits: Vec<&str> = unique_pkgs
        .iter()
        .copied()
        .filter(|p| {
            jvm_pkg == *p
                || jvm_pkg.starts_with(&format!("{p}."))
                || jvm_pkg.split('.').any(|seg| seg == *p)
        })
        .collect();
    (pkg_hits.len() == 1).then(|| pkg_hits[0])
}

const JVM_SUBPKG_TAILS: &[&str] = &[
    "internal", "impl", "private", "detail", "api", "spi", "contracts", "ports", "models",
    "schemas",
];

struct JvmRootCtx<'a> {
    grouped: &'a GroupedJvmPkgs<'a>,
    cfg_roots: &'a [&'a str],
}

fn collect_owned_jvm_roots(
    grouped: &GroupedJvmPkgs<'_>,
    cfg_roots: &[&str],
    name_aliases: &mut BTreeMap<String, String>,
    owner_lcp_roots: &mut BTreeMap<String, String>,
) -> BTreeSet<String> {
    let ctx = JvmRootCtx { grouped, cfg_roots };
    let mut effective = BTreeSet::new();
    for (owner, pkgs) in &grouped.owner_to_pkgs {
        let lcp_opt = compute_owner_jvm_lcp(owner, pkgs);
        if let Some(ref lcp) = lcp_opt {
            owner_lcp_roots.insert(owner.replace('_', "-"), lcp.clone());
        }
        if let Some(root) = lcp_opt
            && is_exclusively_owned_jvm_root(owner, &root, grouped)
            && !is_dot_subpackage_of_any(&root, cfg_roots)
        {
            if root != *owner {
                name_aliases
                    .entry(root.clone())
                    .or_insert_with(|| owner.clone());
            }
            effective.insert(root);
            continue;
        }
        collect_owner_fallback_jvm_roots(&ctx, owner, pkgs, name_aliases, &mut effective);
    }
    effective
}

fn collect_owner_fallback_jvm_roots(
    ctx: &JvmRootCtx<'_>,
    owner: &str,
    pkgs: &BTreeSet<&str>,
    name_aliases: &mut BTreeMap<String, String>,
    effective: &mut BTreeSet<String>,
) {
    for &pkg in pkgs {
        if is_dot_subpackage_of_any(pkg, ctx.cfg_roots) || has_shorter_dot_prefix(pkg, pkgs) {
            continue;
        }
        if ctx
            .grouped
            .pkg_to_owners
            .get(pkg)
            .is_some_and(|s| s.len() == 1)
            && pkg != owner
        {
            name_aliases
                .entry(pkg.to_string())
                .or_insert_with(|| owner.to_string());
        }
        effective.insert(pkg.to_string());
    }
}

fn compute_owner_jvm_lcp(owner: &str, pkgs: &BTreeSet<&str>) -> Option<String> {
    let mut iter = pkgs.iter();
    let mut prefix: Vec<&str> = iter.next()?.split('.').collect();
    for pkg in iter {
        let segs: Vec<&str> = pkg.split('.').collect();
        let common = prefix
            .iter()
            .zip(segs.iter())
            .take_while(|(a, b)| a == b)
            .count();
        prefix.truncate(common);
    }
    while prefix.len() > 1 {
        let last = prefix[prefix.len() - 1];
        if is_jvm_subpkg_tail(last) && !last.eq_ignore_ascii_case(owner) {
            prefix.pop();
        } else {
            break;
        }
    }
    if prefix.is_empty() || (prefix.len() == 1 && is_jvm_subpkg_tail(prefix[0])) {
        return None;
    }
    Some(prefix.join("."))
}

fn is_jvm_subpkg_tail(seg: &str) -> bool {
    JVM_SUBPKG_TAILS
        .iter()
        .any(|tail| seg.eq_ignore_ascii_case(tail))
}

fn is_exclusively_owned_jvm_root(
    owner: &str,
    candidate: &str,
    grouped: &GroupedJvmPkgs<'_>,
) -> bool {
    let other_claims = grouped
        .owner_to_pkgs
        .iter()
        .filter(|(other, _)| other.as_str() != owner)
        .flat_map(|(_, ps)| ps.iter())
        .any(|p| *p == candidate || is_dot_subpackage(p, candidate));
    let unowned_claims = grouped
        .unowned
        .iter()
        .any(|u| u == candidate || is_dot_subpackage(u, candidate));
    !other_claims && !unowned_claims
}

fn is_dot_subpackage(pkg: &str, root: &str) -> bool {
    pkg.len() > root.len() && pkg.starts_with(root) && pkg.as_bytes()[root.len()] == b'.'
}

fn match_jvm_manifest_owner<'a>(
    rel_path: &str,
    dir_to_pkg: &'a BTreeMap<String, String>,
) -> Option<&'a str> {
    let allow_root = dir_to_pkg.len() == 1;
    let mut best: Option<(&str, &str)> = None;
    for (dir, pkg) in dir_to_pkg {
        if dir.is_empty() && !allow_root {
            continue;
        }
        let matches =
            dir.is_empty() || rel_path == dir || rel_path.starts_with(&format!("{dir}/"));
        if matches && best.is_none_or(|(prev, _)| dir.len() > prev.len()) {
            best = Some((dir.as_str(), pkg.as_str()));
        }
    }
    best.map(|(_, pkg)| pkg)
}

fn has_shorter_dot_prefix(pkg: &str, siblings: &BTreeSet<&str>) -> bool {
    siblings.iter().any(|&other| {
        pkg.len() > other.len() && pkg.starts_with(other) && pkg.as_bytes()[other.len()] == b'.'
    })
}

fn is_dot_subpackage_of_any(pkg: &str, roots: &[&str]) -> bool {
    roots.iter().any(|&root| {
        pkg.len() > root.len() && pkg.starts_with(root) && pkg.as_bytes()[root.len()] == b'.'
    })
}
