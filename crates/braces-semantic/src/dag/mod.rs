mod dead_report;
mod deprecated_hygiene;
mod leaky_barrel;
mod policy;
mod reachability;
mod rta;
mod seam_tree;
mod symbol_graph;
mod symbol_resolve;
mod type_hierarchy;
mod wildcard_reexport;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use braces_ir::{DagConfig, DiagnosticFinding, FileSemanticFacts, ImportEdge};
use braces_syntax::is_test_path;
use globset::{Glob, GlobSet, GlobSetBuilder};
use petgraph::algo::tarjan_scc;
use petgraph::graph::DiGraph;

use crate::SemanticError;

use self::policy::{
    EdgePolicyCtx, check_edge_policies, check_forbidden_imports,
    check_member_binding_seam_bypasses, make_dag_finding,
};
use self::leaky_barrel::check_leaky_barrel_wildcards;
use self::reachability::detect_unreachable_symbols;
use self::seam_tree::PackageModuleTree;

/// Summary of architectural DAG, seam firewall, and reachability checks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DagReport {
    pub findings: Vec<DiagnosticFinding>,
    pub edges_count: usize,
    pub cycle_count: usize,
    pub dead_symbols_count: usize,
}

/// Verifies unidirectional layer DAG, wildcard forbidden imports, public seam boundaries, and qualified reachability.
pub fn analyze_architecture_dag_with_extra_edges(
    facts: &[FileSemanticFacts],
    cfg: &DagConfig,
    extra_edges: &[ImportEdge],
) -> Result<DagReport, SemanticError> {
    let prod_facts: Vec<&FileSemanticFacts> = facts
        .iter()
        .filter(|f| !is_test_path(&f.file_path))
        .collect();
    let mut report = DagReport::default();

    let layer_ranks = build_layer_rank_map(cfg);
    let known_pkgs = collect_known_packages(&prod_facts, &layer_ranks);
    let all_edges = collect_all_edges(&prod_facts, extra_edges);
    let internal_edges = filter_internal_edges(&all_edges, &known_pkgs);

    let public_root_globs = resolve_effective_root_globs(&prod_facts, &cfg.effective_public_roots())?;
    let explicit_pkg_public = compile_explicit_pkg_public_globs(cfg)?;

    if cfg.is_enabled() {
        let seam_set: BTreeSet<&str> = cfg.public_seam_names.iter().map(String::as_str).collect();
        let module_tree = PackageModuleTree::build(
            &prod_facts,
            &seam_set,
            &public_root_globs,
            explicit_pkg_public,
        );
        report.edges_count = internal_edges.len();
        let (cycle_edges, cycle_count) =
            detect_package_cycles(&internal_edges, &mut report.findings);
        report.cycle_count = cycle_count;
        let policy_ctx = EdgePolicyCtx {
            ranks: &layer_ranks,
            cycle_edges: &cycle_edges,
            module_tree: &module_tree,
            cfg,
        };
        check_edge_policies(&internal_edges, &policy_ctx, &mut report.findings);
        check_member_binding_seam_bypasses(&prod_facts, &policy_ctx, &known_pkgs, &mut report.findings);
        check_leaky_barrel_wildcards(&prod_facts, &module_tree, cfg, &mut report.findings);
        check_forbidden_imports(&all_edges, &prod_facts, cfg, &mut report.findings);
    }

    if cfg.enforce_entrypoint_reachability {
        let ep_globs = resolve_effective_root_globs(&prod_facts, &cfg.entrypoints)?;
        let pkg_reach = build_transitive_pkg_deps(&internal_edges);
        let dead = detect_unreachable_symbols(&prod_facts, &ep_globs, &public_root_globs, &pkg_reach);
        report.dead_symbols_count = dead.len();
        report.findings.extend(dead);
    }

    Ok(report)
}

pub(crate) fn norm_pkg(raw: &str) -> String {
    raw.trim().replace('_', "-")
}

pub(crate) fn pkg_can_reach(
    src_pkg: &str,
    dst_pkg: &str,
    pkg_reach: &BTreeMap<String, BTreeSet<String>>,
) -> bool {
    let s = norm_pkg(src_pkg);
    let d = norm_pkg(dst_pkg);
    s == d || pkg_reach.get(&s).is_some_and(|set| set.contains(&d))
}

fn build_layer_rank_map(cfg: &DagConfig) -> BTreeMap<String, (String, u32)> {
    let mut map = BTreeMap::new();
    for layer in &cfg.layers {
        for pkg in &layer.packages {
            map.insert(norm_pkg(pkg), (layer.name.clone(), layer.rank));
        }
    }
    map
}

fn compile_explicit_pkg_public_globs(
    cfg: &DagConfig,
) -> Result<BTreeMap<String, GlobSet>, SemanticError> {
    let mut out = BTreeMap::new();
    for spec in &cfg.packages {
        if spec.public.is_empty() {
            continue;
        }
        let mut builder = GlobSetBuilder::new();
        for pat in &spec.public {
            let trimmed = pat.trim().trim_start_matches('/');
            if !trimmed.is_empty() {
                builder.add(Glob::new(trimmed)?);
            }
        }
        out.insert(norm_pkg(&spec.name), builder.build()?);
    }
    Ok(out)
}

fn collect_known_packages(
    facts: &[&FileSemanticFacts],
    ranks: &BTreeMap<String, (String, u32)>,
) -> BTreeSet<String> {
    let mut pkgs: BTreeSet<String> = ranks.keys().cloned().collect();
    for f in facts {
        if f.package != "<root>" {
            pkgs.insert(norm_pkg(&f.package));
        }
    }
    pkgs
}

fn collect_all_edges<'a>(
    facts: &'a [&FileSemanticFacts],
    extra: &'a [ImportEdge],
) -> Vec<&'a ImportEdge> {
    let mut out = Vec::new();
    for f in facts {
        for edge in &f.imports {
            out.push(edge);
        }
    }
    for edge in extra {
        out.push(edge);
    }
    out
}

fn filter_internal_edges<'a>(
    all_edges: &[&'a ImportEdge],
    known_pkgs: &BTreeSet<String>,
) -> Vec<&'a ImportEdge> {
    all_edges
        .iter()
        .copied()
        .filter(|edge| {
            let src = norm_pkg(&edge.source_package);
            let dst = norm_pkg(&edge.target_package);
            src != dst && known_pkgs.contains(&dst)
        })
        .collect()
}

fn detect_package_cycles(
    edges: &[&ImportEdge],
    findings: &mut Vec<DiagnosticFinding>,
) -> (BTreeSet<(String, String)>, usize) {
    let graph = build_package_graph(edges);
    let sccs = tarjan_scc(&graph);
    let mut cycle_edges = BTreeSet::new();
    let mut cycle_count = 0usize;
    for comp in sccs {
        if comp.len() <= 1 {
            continue;
        }
        cycle_count += 1;
        let members: BTreeSet<String> = comp.into_iter().map(|i| graph[i].clone()).collect();
        let chain = format_shortest_cycle_chain(edges, &members);
        record_cycle_edges(edges, &members, &chain, &mut cycle_edges, findings);
    }
    (cycle_edges, cycle_count)
}

fn build_package_graph(edges: &[&ImportEdge]) -> DiGraph<String, ()> {
    let mut graph: DiGraph<String, ()> = DiGraph::new();
    let mut idx_map = BTreeMap::new();
    for edge in edges {
        let src = norm_pkg(&edge.source_package);
        let dst = norm_pkg(&edge.target_package);
        let s_idx = *idx_map.entry(src.clone()).or_insert_with(|| graph.add_node(src));
        let d_idx = *idx_map.entry(dst.clone()).or_insert_with(|| graph.add_node(dst));
        if !graph.contains_edge(s_idx, d_idx) {
            graph.add_edge(s_idx, d_idx, ());
        }
    }
    graph
}

fn format_shortest_cycle_chain(edges: &[&ImportEdge], members: &BTreeSet<String>) -> String {
    let adj = build_member_adjacency(edges, members);
    let Some(start) = members.iter().next().cloned() else {
        return String::new();
    };
    let mut q: VecDeque<Vec<String>> = VecDeque::from([vec![start.clone()]]);
    let mut visited: BTreeSet<String> = BTreeSet::new();
    while let Some(path) = q.pop_front() {
        let Some(nexts) = path.last().and_then(|last| adj.get(last)) else {
            continue;
        };
        if let Some(closed) = expand_cycle_frontier(&path, nexts, &start, &mut visited, &mut q) {
            return closed;
        }
    }
    members.iter().cloned().collect::<Vec<_>>().join(" <-> ")
}

fn build_member_adjacency(
    edges: &[&ImportEdge],
    members: &BTreeSet<String>,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for edge in edges {
        let src = norm_pkg(&edge.source_package);
        let dst = norm_pkg(&edge.target_package);
        if members.contains(&src) && members.contains(&dst) && src != dst {
            adj.entry(src).or_default().insert(dst);
        }
    }
    adj
}

fn expand_cycle_frontier(
    path: &[String],
    nexts: &BTreeSet<String>,
    start: &str,
    visited: &mut BTreeSet<String>,
    queue: &mut VecDeque<Vec<String>>,
) -> Option<String> {
    for nxt in nexts {
        if nxt == start {
            let mut closed = path.to_vec();
            closed.push(start.to_string());
            return Some(closed.join(" -> "));
        }
        if visited.insert(nxt.clone()) {
            let mut next_path = path.to_vec();
            next_path.push(nxt.clone());
            queue.push_back(next_path);
        }
    }
    None
}

fn record_cycle_edges(
    edges: &[&ImportEdge],
    members: &BTreeSet<String>,
    cycle_chain: &str,
    cycle_edges: &mut BTreeSet<(String, String)>,
    findings: &mut Vec<DiagnosticFinding>,
) {
    for edge in edges {
        let src = norm_pkg(&edge.source_package);
        let dst = norm_pkg(&edge.target_package);
        if !members.contains(&src) || !members.contains(&dst) {
            continue;
        }
        if cycle_edges.insert((src.clone(), dst.clone())) {
            findings.push(make_dag_finding(
                "dag-cycle-detected",
                edge,
                format!("cross-package cycle detected: `{src}` -> `{dst}` (cycle: `{cycle_chain}`)"),
            ));
        }
    }
}

fn build_transitive_pkg_deps(edges: &[&ImportEdge]) -> BTreeMap<String, BTreeSet<String>> {
    let mut direct: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for e in edges {
        direct
            .entry(norm_pkg(&e.source_package))
            .or_default()
            .insert(norm_pkg(&e.target_package));
    }
    direct
        .keys()
        .map(|src| (src.clone(), bfs_pkg_closure(src, &direct)))
        .collect()
}

fn bfs_pkg_closure(src: &str, direct: &BTreeMap<String, BTreeSet<String>>) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut q = VecDeque::from([src.to_string()]);
    while let Some(cur) = q.pop_front() {
        let Some(nexts) = direct.get(&cur) else {
            continue;
        };
        for nxt in nexts {
            if seen.insert(nxt.clone()) {
                q.push_back(nxt.clone());
            }
        }
    }
    seen
}

fn resolve_effective_root_globs(
    facts: &[&FileSemanticFacts],
    patterns: &[String],
) -> Result<GlobSet, SemanticError> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        add_effective_root_pattern(facts, pat, &mut builder)?;
    }
    Ok(builder.build()?)
}

fn add_effective_root_pattern(
    facts: &[&FileSemanticFacts],
    pat: &str,
    builder: &mut GlobSetBuilder,
) -> Result<(), SemanticError> {
    let norm = normalize_rel_path(pat);
    if norm.is_empty() {
        return Ok(());
    }
    let glob = Glob::new(&norm)?;
    let matcher = glob.compile_matcher();
    let direct_hit = facts
        .iter()
        .any(|f| matcher.is_match(normalize_rel_path(&f.file_path)));
    if direct_hit || norm.contains('*') {
        builder.add(glob);
        return Ok(());
    }
    let fallback_paths = find_shallowest_suffix_matches(facts, &norm);
    if fallback_paths.is_empty() {
        builder.add(glob);
    } else {
        for matched in fallback_paths {
            builder.add(Glob::new(&matched)?);
        }
    }
    Ok(())
}

fn find_shallowest_suffix_matches(
    facts: &[&FileSemanticFacts],
    norm_pat: &str,
) -> Vec<String> {
    let suffix = format!("/{norm_pat}");
    let mut candidates: Vec<(usize, String, String)> = facts
        .iter()
        .filter_map(|f| {
            let norm = normalize_rel_path(&f.file_path);
            if norm == norm_pat || norm.ends_with(&suffix) {
                let depth = norm.matches('/').count();
                let dir = norm.rsplit_once('/').map_or(String::new(), |(d, _)| d.to_string());
                Some((depth, dir, norm))
            } else {
                None
            }
        })
        .collect();
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut chosen_dirs: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for (_, dir, norm_path) in candidates {
        let under_existing = chosen_dirs.iter().any(|root_dir| {
            root_dir.is_empty() || dir == *root_dir || dir.starts_with(&format!("{root_dir}/"))
        });
        if !under_existing {
            chosen_dirs.push(dir);
            out.push(norm_path);
        }
    }
    out
}

pub(crate) fn normalize_rel_path(raw: &str) -> String {
    raw.trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}
