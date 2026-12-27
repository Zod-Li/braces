use std::collections::{BTreeMap, BTreeSet};

use braces_ir::{DagConfig, Ecosystem, ImportEdge};

use crate::jvm_manifests::build_jvm_edges;
use crate::manifest_deps::dedupe_edges;
use crate::type_infer::module_stem_from_path;

pub(crate) struct PendingManifestEdges {
    pub rel_file: String,
    pub src_pkg: String,
    pub raw_deps: Vec<(String, u32)>,
    pub is_jvm: bool,
}

pub(crate) struct RegistryDigestInputs<'a> {
    pub raw_file_digest: &'a str,
    pub dag_cfg: &'a DagConfig,
    pub dir_to_pkg: &'a BTreeMap<String, String>,
    pub eco_dir_to_pkg: &'a BTreeMap<(Ecosystem, String), String>,
    pub go_dir_to_module: &'a BTreeMap<String, String>,
    pub name_aliases: &'a BTreeMap<String, String>,
    pub scoped_dep_aliases: &'a BTreeMap<(String, String), String>,
    pub root_ts_stems: &'a BTreeSet<String>,
    pub root_py_stems: &'a BTreeSet<String>,
    pub ts_rel_files: &'a BTreeSet<String>,
    pub jvm_declared_pkgs: &'a BTreeSet<String>,
    pub jvm_owner_roots: &'a BTreeMap<String, String>,
    pub go_dir_pkg_names: &'a BTreeMap<String, String>,
    pub go_ambiguous_dirs: &'a BTreeSet<String>,
}

pub(crate) fn finalize_registry_digest(inp: &RegistryDigestInputs<'_>) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"braces:registry:v9\0");
    h.update(inp.raw_file_digest.as_bytes());
    h.update(b"\0");
    if let Ok(dag_json) = serde_json::to_string(inp.dag_cfg) {
        h.update(dag_json.as_bytes());
    }
    hash_str_map(&mut h, b"dir", inp.dir_to_pkg);
    h.update(b"ecodir\0");
    for ((eco, dir), pkg) in inp.eco_dir_to_pkg {
        h.update(eco.as_str().as_bytes());
        h.update(b":");
        h.update(dir.as_bytes());
        h.update(b"=");
        h.update(pkg.as_bytes());
        h.update(b"\0");
    }
    hash_str_map(&mut h, b"gomod", inp.go_dir_to_module);
    hash_str_map(&mut h, b"alias", inp.name_aliases);
    hash_str_map(&mut h, b"jvmroot", inp.jvm_owner_roots);
    hash_str_map(&mut h, b"gopkg", inp.go_dir_pkg_names);
    hash_str_set(&mut h, b"goambig", inp.go_ambiguous_dirs);
    hash_str_set(&mut h, b"roott", inp.root_ts_stems);
    hash_str_set(&mut h, b"rootp", inp.root_py_stems);
    hash_str_set(&mut h, b"tsfiles", inp.ts_rel_files);
    hash_str_set(&mut h, b"jvmpkg", inp.jvm_declared_pkgs);
    for ((src, alias), dst) in inp.scoped_dep_aliases {
        for part in ["sdep", src, alias, dst] {
            h.update(part.as_bytes());
            h.update(b"\0");
        }
    }
    h.finalize().to_hex().to_string()
}

fn hash_str_map(h: &mut blake3::Hasher, tag: &[u8], map: &BTreeMap<String, String>) {
    h.update(tag);
    h.update(b"\0");
    for (k, v) in map {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.as_bytes());
        h.update(b"\0");
    }
}

fn hash_str_set(h: &mut blake3::Hasher, tag: &[u8], set: &BTreeSet<String>) {
    h.update(tag);
    h.update(b"\0");
    for item in set {
        h.update(item.as_bytes());
        h.update(b"\0");
    }
}

pub(crate) fn match_go_module_target_dir(
    go_dir_to_module: &BTreeMap<String, String>,
    clean_import: &str,
) -> Option<String> {
    let mut best: Option<(&str, &str)> = None;
    for (mod_dir, mod_path) in go_dir_to_module {
        let matched =
            clean_import == mod_path || clean_import.starts_with(&format!("{mod_path}/"));
        if matched && best.is_none_or(|(_, prev)| mod_path.len() > prev.len()) {
            best = Some((mod_dir.as_str(), mod_path.as_str()));
        }
    }
    let (mod_dir, mod_path) = best?;
    let sub = clean_import.get(mod_path.len()..).unwrap_or("").trim_matches('/');
    let target_dir = if mod_dir.is_empty() {
        sub.to_string()
    } else if sub.is_empty() {
        mod_dir.to_string()
    } else {
        format!("{mod_dir}/{sub}")
    };
    Some(target_dir)
}

pub(crate) fn resolve_scoped_dep_aliases(
    pending_renames: &[(String, String, String)],
    name_aliases: &BTreeMap<String, String>,
) -> BTreeMap<(String, String), String> {
    let mut out = BTreeMap::new();
    for (src_pkg, alias_key, actual_pkg) in pending_renames {
        let norm_src = src_pkg.trim().replace('_', "-");
        let target = name_aliases
            .get(actual_pkg)
            .or_else(|| name_aliases.get(&actual_pkg.replace('_', "-")))
            .cloned()
            .unwrap_or_else(|| actual_pkg.clone());
        out.insert((norm_src.clone(), alias_key.clone()), target.clone());
        out.insert((norm_src, alias_key.replace('_', "-")), target);
    }
    out
}

pub(crate) fn collect_configured_pkg_names(cfg: &DagConfig) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for layer in &cfg.layers {
        for pkg in &layer.packages {
            map.insert(pkg.trim().replace('_', "-"), pkg.trim().to_string());
        }
    }
    map
}

pub(crate) fn resolve_pending_edges(
    pending: &[PendingManifestEdges],
    name_aliases: &BTreeMap<String, String>,
) -> Vec<ImportEdge> {
    let mut edges = Vec::new();
    let resolve_fn = |raw: &str| -> String {
        name_aliases
            .get(raw)
            .or_else(|| name_aliases.get(&raw.replace('_', "-")))
            .cloned()
            .unwrap_or_else(|| raw.to_string())
    };
    for item in pending {
        if item.is_jvm {
            build_jvm_edges(
                &item.rel_file,
                &item.src_pkg,
                &item.raw_deps,
                &resolve_fn,
                &mut edges,
            );
            continue;
        }
        for (dep, line) in &item.raw_deps {
            let target = resolve_fn(dep);
            if !target.is_empty() && target != item.src_pkg {
                edges.push(ImportEdge {
                    source_file: item.rel_file.clone(),
                    source_package: item.src_pkg.clone(),
                    target_package: target,
                    target_segments: Vec::new(),
                    line: *line,
                });
            }
        }
    }
    dedupe_edges(edges)
}

pub(crate) fn format_resolved_ts_type_source(
    target_rel: &str,
    pkg: String,
    matched_dir: Option<&str>,
) -> String {
    let is_pkg_root = matched_dir.is_some_and(|d| {
        target_rel == d
            || target_rel == format!("{d}/src")
            || target_rel == format!("{d}/index.ts")
            || target_rel == format!("{d}/src/index.ts")
            || target_rel == format!("{d}/index.tsx")
            || target_rel == format!("{d}/src/index.tsx")
    });
    if is_pkg_root {
        return pkg;
    }
    match module_stem_from_path(target_rel) {
        Some(stem) => format!("{pkg}/src/{stem}"),
        None => pkg,
    }
}

pub(crate) fn align_with_configured_pkg(
    canonical: &str,
    aliases: &[String],
    cfg_pkgs: &BTreeMap<String, String>,
) -> String {
    if let Some(hit) = cfg_pkgs.get(&canonical.replace('_', "-")) {
        return hit.clone();
    }
    for alias in aliases {
        if let Some(hit) = cfg_pkgs.get(&alias.replace('_', "-")) {
            return hit.clone();
        }
    }
    canonical.to_string()
}
