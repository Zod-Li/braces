use std::collections::{BTreeMap, BTreeSet};

use ast_grep_core::AstGrep;
use braces_db::{CacheTelemetry, SlotCache};
use braces_ir::{DagConfig, FileSigSummary, ImportEdge};
use braces_semantic::{
    ImportExtractTarget, WorkspacePackageRegistry, extract_imports_and_reexports_with_registry,
};
use braces_syntax::{BracesLang, ScopedTypeEnv, WorkspaceTypeIndex, is_test_path};
use petgraph::graph::{DiGraph, NodeIndex};
use rayon::prelude::*;

use crate::sig_sym_deps::{SymbolPkgIndex, fold_condensation_hashes, hash_kv};

const SIG_CACHE_SALT: &str = "braces:sig:v38";

/// Pre-read repository source file with canonical package identity and Stage-1 cache key.
pub struct RawSource {
    pub rel_path: String,
    pub lang: BracesLang,
    pub pkg_id: String,
    pub content: String,
    pub content_hash: String,
    pub sig_key: String,
}

/// Output of Stage-1 signature extraction and condensation-DAG transitive hashing.
pub struct SigSliceResult {
    pub summaries_by_path: BTreeMap<String, FileSigSummary>,
    pub transitive_pkg_hashes: BTreeMap<String, String>,
    pub sym_pkg_index: SymbolPkgIndex,
}

impl SigSliceResult {
    /// Lazily materializes the cross-file [`WorkspaceTypeIndex`] only when Stage-2 has cache misses.
    #[must_use]
    pub fn build_workspace_index(
        &self,
        pkg_registry: &WorkspacePackageRegistry,
    ) -> WorkspaceTypeIndex {
        let mut workspace_index = WorkspaceTypeIndex::default();
        for summary in self.summaries_by_path.values() {
            let scope_pkg =
                pkg_registry.resolve_type_scope_package(&summary.file_path, &summary.package);
            if scope_pkg == summary.package {
                workspace_index.merge_from_sig_summary(summary);
            } else {
                workspace_index.merge_from_sig_summary_with_scope(summary, &scope_pkg);
            }
        }
        workspace_index
    }

    /// Computes the Stage-2 transitive dependency signature slice hash for a source file and its content.
    #[must_use]
    pub fn slice_hash_for_source(
        &self,
        pkg_id: &str,
        rel_path: &str,
        content: &str,
        pkg_registry: &WorkspacePackageRegistry,
    ) -> String {
        let own_pkg = normalize_pkg_id(pkg_id, pkg_registry);
        let mut relevant = BTreeSet::new();
        insert_nonempty(&mut relevant, own_pkg.clone());
        if let Some(summary) = self.summaries_by_path.get(rel_path) {
            for dep in &summary.direct_imported_pkgs {
                insert_nonempty(&mut relevant, normalize_pkg_id(dep, pkg_registry));
            }
        }
        for sym_dep in self.sym_pkg_index.referenced_foreign_pkgs(content, &own_pkg) {
            insert_nonempty(&mut relevant, sym_dep);
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"braces:slice:v22\0");
        for pkg in relevant {
            let hash = self.transitive_pkg_hashes.get(&pkg).map_or("", String::as_str);
            hash_kv(&mut hasher, b"", &pkg, hash);
        }
        hasher.finalize().to_hex().to_string()
    }
}

/// Computes a deterministic BLAKE3 digest of [`DagConfig`] so Stage-1 import/package slices
/// invalidate automatically whenever `[architecture.dag]` settings change.
#[must_use]
pub fn compute_dag_cfg_digest(dag_cfg: &DagConfig) -> String {
    let bytes = serde_json::to_vec(dag_cfg).unwrap_or_default();
    blake3::hash(&bytes).to_hex().to_string()
}

/// Computes the deterministic Stage-1 signature slot cache key for a file.
#[must_use]
pub fn compute_sig_key(
    manifest_digest: &str,
    dag_cfg_digest: &str,
    pkg_id: &str,
    rel_path: &str,
    content_hash: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    for part in [
        SIG_CACHE_SALT,
        manifest_digest,
        dag_cfg_digest,
        pkg_id,
        rel_path,
        content_hash,
    ] {
        hasher.update(part.as_bytes());
        hasher.update(b"\0");
    }
    hasher.finalize().to_hex().to_string()
}

/// Computes a deterministic Merkle BLAKE3 digest across all scanned repository sources.
#[must_use]
pub fn compute_sources_merkle(sources: &[RawSource]) -> String {
    let ordered: BTreeMap<&str, &str> = sources
        .iter()
        .map(|s| (s.rel_path.as_str(), s.content_hash.as_str()))
        .collect();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"braces:sources-merkle:v1\0");
    for (rel, content_hash) in ordered {
        hash_kv(&mut hasher, b"", rel, content_hash);
    }
    hasher.finalize().to_hex().to_string()
}

/// Resolves Stage-1 signature summaries via lock-free `SlotCache`, builds `WorkspaceTypeIndex`,
/// and folds condensation-DAG transitive package signature hashes.
pub fn resolve_sig_slices(
    raw_sources: &[RawSource],
    cache: Option<&SlotCache>,
    dag_cfg: &DagConfig,
    pkg_registry: &WorkspacePackageRegistry,
    tel: &mut CacheTelemetry,
) -> SigSliceResult {
    let prod: Vec<&RawSource> = raw_sources
        .iter()
        .filter(|s| s.lang.supports_entropy() && !is_test_path(&s.rel_path))
        .collect();
    let queries: Vec<(String, String)> = prod
        .iter()
        .map(|s| (s.rel_path.clone(), s.sig_key.clone()))
        .collect();
    let mut summaries = cache
        .map(|c| c.get_sig_slots(&queries))
        .unwrap_or_default();
    let missing: Vec<&RawSource> = prod
        .iter()
        .copied()
        .filter(|s| !summaries.contains_key(&s.rel_path))
        .collect();
    tel.sig_hits = tel
        .sig_hits
        .saturating_add(prod.len().saturating_sub(missing.len()));
    tel.sig_misses = tel.sig_misses.saturating_add(missing.len());
    let computed: Vec<(String, String, FileSigSummary)> = missing
        .par_iter()
        .map(|src| extract_file_sig_summary(src, dag_cfg, pkg_registry))
        .collect();
    if let Some(c) = cache
        && !computed.is_empty()
    {
        c.try_put_sig_slots(&computed, tel);
    }
    for (rel_path, _, summary) in computed {
        summaries.insert(rel_path, summary);
    }
    let sym_pkg_index = SymbolPkgIndex::build(&summaries, pkg_registry);
    let transitive_pkg_hashes = compute_transitive_pkg_sig_hashes(
        raw_sources,
        &summaries,
        pkg_registry,
        &sym_pkg_index,
    );
    SigSliceResult {
        summaries_by_path: summaries,
        transitive_pkg_hashes,
        sym_pkg_index,
    }
}

fn extract_file_sig_summary(
    src: &RawSource,
    dag_cfg: &DagConfig,
    pkg_registry: &WorkspacePackageRegistry,
) -> (String, String, FileSigSummary) {
    let root = AstGrep::new(&src.content, src.lang);
    let env = ScopedTypeEnv::build_with_index(src.lang, &root, None);
    let extracted = extract_imports_and_reexports_with_registry(
        ImportExtractTarget {
            rel_path: &src.rel_path,
            src_pkg: &src.pkg_id,
        },
        src.lang,
        &root,
        dag_cfg,
        Some(pkg_registry),
    );
    let direct_imported_pkgs =
        collect_direct_imported_pkgs(&src.pkg_id, &extracted.edges, pkg_registry);
    let mut referenced_external_idents: BTreeSet<String> = extracted
        .bindings
        .iter()
        .map(|b| b.exported_name.clone())
        .filter(|n| !n.is_empty() && n != "*")
        .collect();
    for edge in &extracted.edges {
        if let Some(last) = edge.target_segments.last()
            && !last.is_empty()
            && last != "*"
        {
            referenced_external_idents.insert(last.clone());
        }
    }
    let mut seam_exports: BTreeSet<String> = extracted.reexports.into_iter().collect();
    let declared_types = env.exported_declared_types();
    let exported_fn_returns = env.exported_fn_returns_for_path(&src.rel_path);
    for t in &declared_types {
        seam_exports.insert(t.clone());
    }
    for f in exported_fn_returns.keys() {
        seam_exports.insert(f.clone());
    }
    let summary = FileSigSummary {
        file_path: src.rel_path.clone(),
        package: src.pkg_id.clone(),
        declared_types,
        exported_fn_returns,
        exported_type_fields: env.exported_type_fields(),
        newtypes: env.exported_newtypes(),
        direct_imported_pkgs,
        referenced_external_idents: referenced_external_idents.into_iter().collect(),
        seam_exports: seam_exports.into_iter().collect(),
    };
    (src.rel_path.clone(), src.sig_key.clone(), summary)
}

fn collect_direct_imported_pkgs(
    src_pkg: &str,
    edges: &[ImportEdge],
    pkg_registry: &WorkspacePackageRegistry,
) -> Vec<String> {
    let src_norm = normalize_pkg_id(src_pkg, pkg_registry);
    let mut set = BTreeSet::new();
    for edge in edges {
        let dst = normalize_pkg_id(&edge.target_package, pkg_registry);
        if !dst.is_empty() && dst != src_norm {
            set.insert(dst);
        }
    }
    set.into_iter().collect()
}

fn normalize_pkg_id(raw: &str, pkg_registry: &WorkspacePackageRegistry) -> String {
    pkg_registry
        .resolve_package_alias(raw)
        .unwrap_or(raw)
        .trim()
        .replace('_', "-")
}

fn compute_transitive_pkg_sig_hashes(
    raw_sources: &[RawSource],
    summaries: &BTreeMap<String, FileSigSummary>,
    pkg_registry: &WorkspacePackageRegistry,
    sym_pkg_index: &SymbolPkgIndex,
) -> BTreeMap<String, String> {
    let (nodes, edges) =
        collect_pkg_graph_inputs(raw_sources, summaries, pkg_registry, sym_pkg_index);
    let own_hashes = compute_own_pkg_sig_hashes(&nodes, summaries, pkg_registry);
    let graph = build_pkg_digraph(&nodes, &edges);
    fold_condensation_hashes(&graph, &own_hashes)
}

fn collect_pkg_graph_inputs(
    raw_sources: &[RawSource],
    summaries: &BTreeMap<String, FileSigSummary>,
    pkg_registry: &WorkspacePackageRegistry,
    sym_pkg_index: &SymbolPkgIndex,
) -> (BTreeSet<String>, BTreeSet<(String, String)>) {
    let mut nodes = BTreeSet::new();
    let mut edges = BTreeSet::new();
    for pkg in pkg_registry.known_packages() {
        insert_nonempty(&mut nodes, normalize_pkg_id(&pkg, pkg_registry));
    }
    for src in raw_sources {
        let src_norm = normalize_pkg_id(&src.pkg_id, pkg_registry);
        insert_nonempty(&mut nodes, src_norm.clone());
        for dep in sym_pkg_index.referenced_foreign_pkgs(&src.content, &src_norm) {
            record_pkg_edge(&mut nodes, &mut edges, src_norm.clone(), dep);
        }
    }
    for edge in pkg_registry.manifest_edges() {
        let src = normalize_pkg_id(&edge.source_package, pkg_registry);
        let dst = normalize_pkg_id(&edge.target_package, pkg_registry);
        record_pkg_edge(&mut nodes, &mut edges, src, dst);
    }
    for summary in summaries.values() {
        let src = normalize_pkg_id(&summary.package, pkg_registry);
        insert_nonempty(&mut nodes, src.clone());
        for dep in &summary.direct_imported_pkgs {
            record_pkg_edge(&mut nodes, &mut edges, src.clone(), normalize_pkg_id(dep, pkg_registry));
        }
    }
    (nodes, edges)
}

fn insert_nonempty(set: &mut BTreeSet<String>, val: String) {
    if !val.is_empty() {
        set.insert(val);
    }
}

fn record_pkg_edge(
    nodes: &mut BTreeSet<String>,
    edges: &mut BTreeSet<(String, String)>,
    src: String,
    dst: String,
) {
    insert_nonempty(nodes, src.clone());
    if !dst.is_empty() {
        nodes.insert(dst.clone());
        if !src.is_empty() && src != dst {
            edges.insert((src, dst));
        }
    }
}

fn compute_own_pkg_sig_hashes(
    nodes: &BTreeSet<String>,
    summaries: &BTreeMap<String, FileSigSummary>,
    pkg_registry: &WorkspacePackageRegistry,
) -> BTreeMap<String, String> {
    let mut by_pkg: BTreeMap<String, Vec<&FileSigSummary>> = BTreeMap::new();
    for summary in summaries.values() {
        by_pkg.entry(normalize_pkg_id(&summary.package, pkg_registry)).or_default().push(summary);
    }
    nodes
        .iter()
        .map(|pkg| {
            let mut h = blake3::Hasher::new();
            hash_kv(&mut h, b"braces:pkgsig:v2\0", pkg, "");
            for summary in by_pkg.get(pkg).into_iter().flatten() {
                hash_file_sig_summary(&mut h, summary);
            }
            (pkg.clone(), h.finalize().to_hex().to_string())
        })
        .collect()
}

fn hash_file_sig_summary(h: &mut blake3::Hasher, s: &FileSigSummary) {
    hash_kv(h, b"f:", &s.file_path, "");
    for dt in &s.declared_types {
        hash_kv(h, b"d:", dt, "");
    }
    for (k, v) in &s.exported_fn_returns {
        hash_kv(h, b"fn:", k, v);
    }
    for (ty, fields) in &s.exported_type_fields {
        h.update(b"tf:");
        h.update(ty.as_bytes());
        for (fname, fty) in fields {
            hash_kv(h, b".", fname, fty);
        }
    }
    for (name, nf) in &s.newtypes {
        hash_kv(h, b"nt:", name, &nf.inner_type);
        h.update(&[
            u8::from(nf.has_pub_field),
            u8::from(nf.has_unvalidated_deserialize),
            u8::from(nf.is_type_alias()),
            u8::from(nf.has_unvalidated_constructor),
            0,
        ]);
    }
}

fn build_pkg_digraph(
    nodes: &BTreeSet<String>,
    edges: &BTreeSet<(String, String)>,
) -> DiGraph<String, ()> {
    let mut graph = DiGraph::new();
    let idx_map: BTreeMap<String, NodeIndex> = nodes
        .iter()
        .map(|pkg| (pkg.clone(), graph.add_node(pkg.clone())))
        .collect();
    for (src, dst) in edges {
        if let (Some(&u), Some(&v)) = (idx_map.get(src), idx_map.get(dst)) {
            graph.add_edge(u, v, ());
        }
    }
    graph
}
