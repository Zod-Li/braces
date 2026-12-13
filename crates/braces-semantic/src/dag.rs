use std::collections::{BTreeMap, BTreeSet, VecDeque};

use braces_ir::{
    DagConfig, DiagnosticFinding, FileSemanticFacts, FindingCategory, ImportEdge, Severity,
    SourceSpan, StableFingerprint, SymbolDef,
};
use braces_syntax::is_test_path;
use globset::{Glob, GlobSet, GlobSetBuilder};
use petgraph::algo::tarjan_scc;
use petgraph::graph::DiGraph;

use crate::SemanticError;

/// Summary of architectural DAG, seam firewall, and reachability checks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DagReport {
    pub findings: Vec<DiagnosticFinding>,
    pub edges_count: usize,
    pub cycle_count: usize,
    pub dead_symbols_count: usize,
}

/// Verifies unidirectional layer DAG, public seam boundaries, and entrypoint reachability.
pub fn analyze_architecture_dag(
    facts: &[FileSemanticFacts],
    cfg: &DagConfig,
) -> Result<DagReport, SemanticError> {
    let prod_facts: Vec<&FileSemanticFacts> = facts
        .iter()
        .filter(|f| !is_test_path(&f.file_path))
        .collect();
    let mut report = DagReport::default();

    if cfg.is_enabled() {
        let layer_ranks = build_layer_rank_map(cfg);
        let known_pkgs = collect_known_packages(&prod_facts, &layer_ranks);
        let edges = collect_internal_edges(&prod_facts, &known_pkgs);
        report.edges_count = edges.len();
        let cycle_pairs = detect_package_cycles(&edges, &mut report.findings);
        report.cycle_count = cycle_pairs.1;
        check_edge_policies(&edges, &layer_ranks, &cycle_pairs.0, cfg, &mut report.findings);
    }

    if cfg.enforce_entrypoint_reachability {
        let ep_globs = build_glob_set(&cfg.entrypoints)?;
        let dead = detect_unreachable_symbols(&prod_facts, &ep_globs);
        report.dead_symbols_count = dead.len();
        report.findings.extend(dead);
    }

    Ok(report)
}

fn norm_pkg(raw: &str) -> String {
    raw.trim().replace('_', "-")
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

fn collect_internal_edges<'a>(
    facts: &'a [&FileSemanticFacts],
    known_pkgs: &BTreeSet<String>,
) -> Vec<&'a ImportEdge> {
    let mut out = Vec::new();
    for f in facts {
        for edge in &f.imports {
            let src = norm_pkg(&edge.source_package);
            let dst = norm_pkg(&edge.target_package);
            if src != dst && known_pkgs.contains(&dst) {
                out.push(edge);
            }
        }
    }
    out
}

fn detect_package_cycles(
    edges: &[&ImportEdge],
    findings: &mut Vec<DiagnosticFinding>,
) -> (BTreeSet<(String, String)>, usize) {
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
    let sccs = tarjan_scc(&graph);
    let mut cycle_edges = BTreeSet::new();
    let mut cycle_count = 0usize;
    for comp in sccs {
        if comp.len() <= 1 {
            continue;
        }
        cycle_count += 1;
        let members: BTreeSet<String> = comp.into_iter().map(|i| graph[i].clone()).collect();
        for edge in edges {
            let src = norm_pkg(&edge.source_package);
            let dst = norm_pkg(&edge.target_package);
            if members.contains(&src) && members.contains(&dst) && cycle_edges.insert((src.clone(), dst.clone())) {
                findings.push(make_dag_finding(
                    "dag-cycle-detected",
                    edge,
                    format!("检测到跨包循环依赖：`{src}` -> `{dst}` 处于环路中"),
                ));
            }
        }
    }
    (cycle_edges, cycle_count)
}

fn check_edge_policies(
    edges: &[&ImportEdge],
    ranks: &BTreeMap<String, (String, u32)>,
    cycle_edges: &BTreeSet<(String, String)>,
    cfg: &DagConfig,
    findings: &mut Vec<DiagnosticFinding>,
) {
    let seams: BTreeSet<&str> = cfg.public_seam_names.iter().map(String::as_str).collect();
    for edge in edges {
        let src = norm_pkg(&edge.source_package);
        let dst = norm_pkg(&edge.target_package);
        if let (Some((s_name, s_rank)), Some((d_name, d_rank))) = (ranks.get(&src), ranks.get(&dst))
            && s_rank < d_rank
            && !cycle_edges.contains(&(src.clone(), dst.clone()))
        {
            findings.push(make_dag_finding(
                "dag-layer-direction-violation",
                edge,
                format!(
                    "逆向分层依赖：`{src}`（{s_name} rank={s_rank}）禁止导入更高层 `{dst}`（{d_name} rank={d_rank}）"
                ),
            ));
        }
        if is_private_seam_bypass(edge, &seams) {
            findings.push(make_dag_finding(
                "dag-private-seam-violation",
                edge,
                format!(
                    "跨包私密内穿导入：`{src}` 绕过公开 Seam（{:?}）直接导入 `{dst}` 内部模块 `{}`",
                    cfg.public_seam_names,
                    edge.target_segments.join(".")
                ),
            ));
        }
    }
}

fn is_private_seam_bypass(edge: &ImportEdge, seams: &BTreeSet<&str>) -> bool {
    if edge.target_segments.is_empty() {
        return false;
    }
    let ext = std::path::Path::new(&edge.source_file)
        .extension()
        .and_then(|e| e.to_str());
    if ext.is_some_and(|e| e.eq_ignore_ascii_case("py")) {
        let first = edge.target_segments[0].as_str();
        return !seams.contains(first);
    }
    if ext.is_some_and(|e| e.eq_ignore_ascii_case("rs")) && edge.target_segments.len() >= 2 {
        let first = edge.target_segments[0].as_str();
        return !seams.contains(first);
    }
    edge.target_segments
        .iter()
        .any(|seg| !seams.contains(seg.as_str()) && (seg.starts_with('_') || seg == "internal"))
}

fn make_dag_finding(rule_id: &str, edge: &ImportEdge, message: String) -> DiagnosticFinding {
    let qualname = format!("{}->{}", norm_pkg(&edge.source_package), norm_pkg(&edge.target_package));
    let sub_hash = blake3::hash(format!("{rule_id}:{}:{}", edge.source_file, edge.target_segments.join(".")).as_bytes())
        .to_hex()
        .to_string();
    let fp = StableFingerprint::compute("braces-dag", rule_id, &qualname, &sub_hash);
    DiagnosticFinding {
        tool: "braces-dag".to_string(),
        rule_id: rule_id.to_string(),
        category: FindingCategory::ArchitectureDag,
        severity: Severity::Error,
        message,
        file_path: edge.source_file.clone(),
        span: SourceSpan {
            start_line: edge.line.max(1),
            start_col: 1,
            end_line: edge.line.max(1),
            end_col: 1,
        },
        fingerprint: fp,
        suppression_reason: None,
        fix_suggestion: None,
    }
}

fn detect_unreachable_symbols(
    facts: &[&FileSemanticFacts],
    ep_globs: &GlobSet,
) -> Vec<DiagnosticFinding> {
    let entry_files = collect_entry_files(facts, ep_globs);
    let mut symbol_index: BTreeMap<&str, Vec<&SymbolDef>> = BTreeMap::new();
    for f in facts {
        for sym in &f.symbols {
            symbol_index.entry(sym.name.as_str()).or_default().push(sym);
        }
    }
    let reachable_files = if entry_files.is_empty() {
        BTreeSet::new()
    } else {
        bfs_reachable_files(facts, &entry_files, &symbol_index)
    };
    let referenced_in_scope = collect_live_identifiers(facts, &reachable_files, !entry_files.is_empty());

    facts
        .iter()
        .flat_map(|f| f.symbols.iter())
        .filter(|sym| !is_symbol_exempt(sym, &entry_files))
        .filter(|sym| !is_symbol_live(sym, !entry_files.is_empty(), &referenced_in_scope))
        .map(make_dead_symbol_finding)
        .collect()
}

fn is_symbol_exempt(sym: &SymbolDef, entry_files: &BTreeSet<&str>) -> bool {
    !sym.is_public || sym.is_entrypoint || sym.is_in_seam || entry_files.contains(sym.file_path.as_str())
}

fn is_symbol_live(
    sym: &SymbolDef,
    has_entrypoints: bool,
    referenced_in_scope: &BTreeSet<(&str, Option<&str>)>,
) -> bool {
    let scope = (!has_entrypoints).then_some(sym.file_path.as_str());
    referenced_in_scope.contains(&(sym.name.as_str(), scope))
}

fn collect_entry_files<'a>(facts: &[&'a FileSemanticFacts], ep_globs: &GlobSet) -> BTreeSet<&'a str> {
    let mut set = BTreeSet::new();
    for f in facts {
        if ep_globs.is_match(&f.file_path) || f.symbols.iter().any(|s| s.is_entrypoint) {
            set.insert(f.file_path.as_str());
        }
    }
    set
}

fn bfs_reachable_files<'a>(
    facts: &[&'a FileSemanticFacts],
    entry_files: &BTreeSet<&'a str>,
    symbol_index: &BTreeMap<&str, Vec<&'a SymbolDef>>,
) -> BTreeSet<&'a str> {
    let by_path: BTreeMap<&str, &FileSemanticFacts> =
        facts.iter().map(|f| (f.file_path.as_str(), *f)).collect();
    let mut visited: BTreeSet<&'a str> = entry_files.clone();
    let mut queue: VecDeque<&'a str> = entry_files.iter().copied().collect();

    while let Some(path) = queue.pop_front() {
        if let Some(file) = by_path.get(path) {
            enqueue_file_deps(file, symbol_index, &mut visited, &mut queue);
        }
    }
    visited
}

fn enqueue_file_deps<'a>(
    file: &FileSemanticFacts,
    symbol_index: &BTreeMap<&str, Vec<&'a SymbolDef>>,
    visited: &mut BTreeSet<&'a str>,
    queue: &mut VecDeque<&'a str>,
) {
    for ident in &file.referenced_identifiers {
        let Some(defs) = symbol_index.get(ident.as_str()) else {
            continue;
        };
        for sym in defs {
            if visited.insert(sym.file_path.as_str()) {
                queue.push_back(sym.file_path.as_str());
            }
        }
    }
}

fn collect_live_identifiers<'a>(
    facts: &'a [&FileSemanticFacts],
    reachable_files: &BTreeSet<&str>,
    has_entrypoints: bool,
) -> BTreeSet<(&'a str, Option<&'a str>)> {
    let mut out = BTreeSet::new();
    if has_entrypoints {
        collect_reachable_refs(facts, reachable_files, &mut out);
    } else {
        collect_cross_file_refs(facts, &mut out);
    }
    out
}

fn collect_reachable_refs<'a>(
    facts: &'a [&FileSemanticFacts],
    reachable_files: &BTreeSet<&str>,
    out: &mut BTreeSet<(&'a str, Option<&'a str>)>,
) {
    for f in facts.iter().filter(|f| reachable_files.contains(f.file_path.as_str())) {
        for ident in &f.referenced_identifiers {
            out.insert((ident.as_str(), None));
        }
    }
}

fn collect_cross_file_refs<'a>(
    facts: &'a [&FileSemanticFacts],
    out: &mut BTreeSet<(&'a str, Option<&'a str>)>,
) {
    for f in facts {
        for other in facts.iter().filter(|o| o.file_path != f.file_path) {
            for ident in &f.referenced_identifiers {
                out.insert((ident.as_str(), Some(other.file_path.as_str())));
            }
        }
    }
}

fn make_dead_symbol_finding(sym: &SymbolDef) -> DiagnosticFinding {
    let ast_hash = blake3::hash(sym.qualname.as_bytes()).to_hex().to_string();
    let fp = StableFingerprint::compute("braces-reachability", "dead-unwired-public-symbol", &sym.qualname, &ast_hash);
    DiagnosticFinding {
        tool: "braces-reachability".to_string(),
        rule_id: "dead-unwired-public-symbol".to_string(),
        category: FindingCategory::DeadSymbol,
        severity: Severity::Error,
        message: format!(
            "公开符号 `{}` 未被任何生产入口图引用（可能仅为测试辅助函数或 R10 假接线）",
            sym.qualname
        ),
        file_path: sym.file_path.clone(),
        span: SourceSpan {
            start_line: sym.line.max(1),
            start_col: 1,
            end_line: sym.line.max(1),
            end_col: 1,
        },
        fingerprint: fp,
        suppression_reason: None,
        fix_suggestion: None,
    }
}

fn build_glob_set(patterns: &[String]) -> Result<GlobSet, SemanticError> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        builder.add(Glob::new(pat)?);
    }
    Ok(builder.build()?)
}
