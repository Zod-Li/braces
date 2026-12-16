use std::collections::{BTreeMap, BTreeSet, HashMap};

use braces_ir::FileSigSummary;
use braces_semantic::WorkspacePackageRegistry;
use petgraph::algo::tarjan_scc;
use petgraph::graph::{DiGraph, NodeIndex};

/// Inverted index mapping exported type/function/newtype/alias symbol names to their owning normalized packages.
#[derive(Debug, Default)]
pub struct SymbolPkgIndex {
    by_symbol: HashMap<String, BTreeSet<String>>,
}

impl SymbolPkgIndex {
    /// Builds the symbol-to-package index from Stage-1 [`FileSigSummary`] records.
    #[must_use]
    pub fn build(
        summaries: &BTreeMap<String, FileSigSummary>,
        pkg_registry: &WorkspacePackageRegistry,
    ) -> Self {
        let mut by_symbol: HashMap<String, BTreeSet<String>> = HashMap::new();
        for summary in summaries.values() {
            let pkg = normalize_pkg_id(&summary.package, pkg_registry);
            if pkg.is_empty() {
                continue;
            }
            record_summary_symbols(summary, &pkg, &mut by_symbol);
        }
        Self { by_symbol }
    }

    /// Scans identifier tokens in `content` and returns all foreign normalized packages defining any referenced symbol.
    #[must_use]
    pub fn referenced_foreign_pkgs(&self, content: &str, own_norm_pkg: &str) -> Vec<String> {
        if self.by_symbol.is_empty() || content.is_empty() {
            return Vec::new();
        }
        let mut pkgs = BTreeSet::new();
        let mut cursor = 0usize;
        while let Some((tok, next)) = next_ident_token(content, cursor) {
            cursor = next;
            self.collect_foreign_owners(tok, own_norm_pkg, &mut pkgs);
        }
        pkgs.into_iter().collect()
    }

    fn collect_foreign_owners(&self, tok: &str, own_norm_pkg: &str, out: &mut BTreeSet<String>) {
        let Some(owners) = self.by_symbol.get(tok) else {
            return;
        };
        for owner in owners {
            if owner != own_norm_pkg {
                out.insert(owner.clone());
            }
        }
    }
}

fn next_ident_token(content: &str, mut idx: usize) -> Option<(&str, usize)> {
    let bytes = content.as_bytes();
    while idx < bytes.len() && !is_ident_start(bytes[idx]) {
        idx += 1;
    }
    if idx >= bytes.len() {
        return None;
    }
    let start = idx;
    idx += 1;
    while idx < bytes.len() && is_ident_continue(bytes[idx]) {
        idx += 1;
    }
    Some((&content[start..idx], idx))
}

/// Folds Tarjan-SCC condensation hashes over the normalized package dependency graph.
pub(crate) fn fold_condensation_hashes(
    graph: &DiGraph<String, ()>,
    own_hashes: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let sccs = tarjan_scc(graph);
    let mut node_to_scc = BTreeMap::new();
    let mut scc_min_names = Vec::with_capacity(sccs.len());
    for (scc_idx, comp) in sccs.iter().enumerate() {
        scc_min_names.push(comp.iter().map(|&n| graph[n].as_str()).min().unwrap_or("").to_string());
        for &node in comp {
            node_to_scc.insert(node, scc_idx);
        }
    }
    let mut scc_hashes: Vec<String> = vec![String::new(); sccs.len()];
    let mut pkg_hashes = BTreeMap::new();
    for (scc_idx, comp) in sccs.iter().enumerate() {
        let mut members: Vec<&str> = comp.iter().map(|&n| graph[n].as_str()).collect();
        members.sort_unstable();
        let scc_meta = SccHashSlices {
            min_names: &scc_min_names,
            hashes: &scc_hashes,
        };
        let dep_sccs = collect_dep_scc_hashes(graph, comp, scc_idx, &node_to_scc, scc_meta);
        let scc_hash = hash_scc_node(&members, own_hashes, &dep_sccs);
        for pkg in members {
            pkg_hashes.insert(pkg.to_string(), scc_hash.clone());
        }
        scc_hashes[scc_idx] = scc_hash;
    }
    pkg_hashes
}

#[derive(Clone, Copy)]
struct SccHashSlices<'a> {
    min_names: &'a [String],
    hashes: &'a [String],
}

fn collect_dep_scc_hashes<'a>(
    graph: &DiGraph<String, ()>,
    comp: &[NodeIndex],
    scc_idx: usize,
    node_to_scc: &BTreeMap<NodeIndex, usize>,
    scc_meta: SccHashSlices<'a>,
) -> BTreeMap<&'a str, &'a str> {
    let mut dep_sccs = BTreeMap::new();
    for &node in comp {
        for nbr in graph.neighbors(node) {
            if let Some(&dep_idx) = node_to_scc.get(&nbr)
                && dep_idx != scc_idx
            {
                dep_sccs.insert(
                    scc_meta.min_names[dep_idx].as_str(),
                    scc_meta.hashes[dep_idx].as_str(),
                );
            }
        }
    }
    dep_sccs
}

fn hash_scc_node(
    members: &[&str],
    own_hashes: &BTreeMap<String, String>,
    dep_sccs: &BTreeMap<&str, &str>,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"braces:scc-sig:v1\0");
    for &pkg in members {
        hash_kv(&mut hasher, b"pkg:", pkg, own_hashes.get(pkg).map_or("", String::as_str));
    }
    for (dep_name, dep_hash) in dep_sccs {
        hash_kv(&mut hasher, b"dep:", dep_name, dep_hash);
    }
    hasher.finalize().to_hex().to_string()
}

pub(crate) fn hash_kv(hasher: &mut blake3::Hasher, tag: &[u8], key: &str, val: &str) {
    hasher.update(tag);
    hasher.update(key.as_bytes());
    hasher.update(b"=");
    hasher.update(val.as_bytes());
    hasher.update(b"\0");
}

fn record_summary_symbols(
    summary: &FileSigSummary,
    pkg: &str,
    out: &mut HashMap<String, BTreeSet<String>>,
) {
    for dt in &summary.declared_types {
        insert_sym(out, dt, pkg);
    }
    for name in summary.newtypes.keys() {
        insert_sym(out, name, pkg);
    }
    for ty in summary.exported_type_fields.keys() {
        insert_sym(out, ty, pkg);
    }
    for key in summary.exported_fn_returns.keys() {
        record_fn_key_symbols(key, pkg, out);
    }
}

fn record_fn_key_symbols(key: &str, pkg: &str, out: &mut HashMap<String, BTreeSet<String>>) {
    if let Some(target) = key.strip_prefix("unval_ctor:") {
        insert_sym(out, target, pkg);
        return;
    }
    if let Some(alias) = key.strip_prefix("alias:") {
        insert_sym(out, alias, pkg);
        return;
    }
    if let Some(rest) = key.strip_prefix("mod:") {
        if let Some((_, fn_name)) = rest.split_once("::") {
            insert_sym(out, fn_name, pkg);
        }
        return;
    }
    if let Some((owner, method)) = key.split_once("::") {
        insert_sym(out, owner, pkg);
        insert_sym(out, method, pkg);
        return;
    }
    insert_sym(out, key, pkg);
}

fn insert_sym(out: &mut HashMap<String, BTreeSet<String>>, raw: &str, pkg: &str) {
    let clean = raw.trim();
    if !clean.is_empty() {
        out.entry(clean.to_string()).or_default().insert(pkg.to_string());
    }
}

fn normalize_pkg_id(raw: &str, pkg_registry: &WorkspacePackageRegistry) -> String {
    pkg_registry
        .resolve_package_alias(raw)
        .unwrap_or(raw)
        .trim()
        .replace('_', "-")
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

const fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}
