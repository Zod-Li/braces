use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use braces_ir::{DiagnosticFinding, FileSemanticFacts, ImportEdge};
use petgraph::algo::tarjan_scc;
use petgraph::graph::DiGraph;

use super::norm_pkg;
use super::policy::make_dag_finding;

const BARREL_STEMS: &[&str] = &["lib", "mod", "main", "index", "__init__"];
const CODE_EXTS: &[&str] = &["rs", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs", "py"];

/// Detects intra-package file/module dependency cycles (`dag-intra-package-cycle`)
/// among non-barrel implementation files using Tarjan SCC.
pub(super) fn detect_intra_package_cycles(
    facts: &[&FileSemanticFacts],
    findings: &mut Vec<DiagnosticFinding>,
) -> usize {
    let by_pkg = group_non_barrel_files(facts);
    let mut cycle_count = 0usize;
    for (pkg, files) in &by_pkg {
        if files.len() < 2 {
            continue;
        }
        let edges = resolve_intra_pkg_edges(facts, pkg, files);
        cycle_count = cycle_count.saturating_add(record_file_sccs(pkg, &edges, findings));
    }
    cycle_count
}

fn group_non_barrel_files<'a>(
    facts: &'a [&FileSemanticFacts],
) -> BTreeMap<String, BTreeSet<&'a str>> {
    let mut by_pkg: BTreeMap<String, BTreeSet<&'a str>> = BTreeMap::new();
    for f in facts {
        if is_barrel_file(&f.file_path) {
            continue;
        }
        if !has_supported_ext(&f.file_path) {
            continue;
        }
        let pkg = norm_pkg(&f.package);
        if pkg.is_empty() || pkg == "<root>" {
            continue;
        }
        by_pkg.entry(pkg).or_default().insert(f.file_path.as_str());
    }
    by_pkg
}

fn resolve_intra_pkg_edges<'a>(
    facts: &'a [&FileSemanticFacts],
    pkg: &str,
    pkg_files: &BTreeSet<&'a str>,
) -> Vec<(&'a str, &'a str, &'a ImportEdge)> {
    let mut out = Vec::new();
    for f in facts
        .iter()
        .filter(|f| norm_pkg(&f.package) == pkg && pkg_files.contains(f.file_path.as_str()))
    {
        collect_file_intra_edges(f, pkg, pkg_files, &mut out);
    }
    out
}

fn collect_file_intra_edges<'a>(
    f: &'a FileSemanticFacts,
    pkg: &str,
    pkg_files: &BTreeSet<&'a str>,
    out: &mut Vec<(&'a str, &'a str, &'a ImportEdge)>,
) {
    for edge in &f.imports {
        if norm_pkg(&edge.target_package) != pkg || edge.target_segments.is_empty() {
            continue;
        }
        if let Some(dst) = resolve_target_file(&f.file_path, &edge.target_segments, pkg_files)
            && dst != f.file_path.as_str()
        {
            out.push((f.file_path.as_str(), dst, edge));
        }
    }
}

fn resolve_target_file<'a>(
    src_file: &str,
    segs: &[String],
    pkg_files: &BTreeSet<&'a str>,
) -> Option<&'a str> {
    if Path::new(src_file)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
    {
        return resolve_rust_local_file(src_file, segs, pkg_files);
    }
    resolve_generic_local_file(src_file, segs, pkg_files)
}

fn resolve_rust_local_file<'a>(
    src_file: &str,
    segs: &[String],
    pkg_files: &BTreeSet<&'a str>,
) -> Option<&'a str> {
    let anchor = segs.first()?.as_str();
    if !matches!(anchor, "crate" | "self" | "super") {
        return None;
    }
    let rest = &segs[1..];
    let extra_supers = if anchor == "super" {
        rest.iter().take_while(|s| s.as_str() == "super").count()
    } else {
        0
    };
    let clean: Vec<&str> = rest
        .iter()
        .skip(extra_supers)
        .take_while(|s| s.as_str() != "*")
        .map(String::as_str)
        .collect();
    if clean.is_empty() {
        return None;
    }
    let base = rust_anchor_dir(src_file, anchor, 1 + extra_supers);
    probe_rust_file_candidates(&base, anchor, &clean, pkg_files)
}

fn probe_rust_file_candidates<'a>(
    base: &str,
    anchor: &str,
    clean: &[&str],
    pkg_files: &BTreeSet<&'a str>,
) -> Option<&'a str> {
    for take_len in (1..=clean.len()).rev() {
        let mut rel = base.to_string();
        for seg in &clean[..take_len] {
            if !rel.is_empty() {
                rel.push('/');
            }
            rel.push_str(seg);
        }
        let cand = format!("{rel}.rs");
        if let Some(hit) = pkg_files.get(cand.as_str()) {
            return Some(hit);
        }
    }
    if anchor == "super" && !base.is_empty() {
        let parent_mod = format!("{base}.rs");
        return pkg_files.get(parent_mod.as_str()).copied();
    }
    None
}

fn rust_anchor_dir(src_file: &str, anchor: &str, super_hops: usize) -> String {
    let norm = src_file.replace('\\', "/");
    match anchor {
        "crate" => {
            if let Some((prefix, _)) = norm.rsplit_once("/src/") {
                format!("{prefix}/src")
            } else if norm.starts_with("src/") {
                "src".to_string()
            } else {
                String::new()
            }
        }
        "self" => rust_self_anchor_dir(&norm),
        "super" => {
            let parent = norm.rsplit_once('/').map_or("", |(d, _)| d);
            let pops = super_hops.saturating_sub(1);
            let mut parts: Vec<&str> = parent.split('/').filter(|s| !s.is_empty()).collect();
            parts.truncate(parts.len().saturating_sub(pops));
            parts.join("/")
        }
        _ => String::new(),
    }
}

fn rust_self_anchor_dir(norm: &str) -> String {
    let parent = norm.rsplit_once('/').map_or("", |(d, _)| d);
    let stem = Path::new(norm)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if matches!(stem, "mod" | "lib" | "main") || stem.is_empty() {
        parent.to_string()
    } else if parent.is_empty() {
        stem.to_string()
    } else {
        format!("{parent}/{stem}")
    }
}

fn resolve_generic_local_file<'a>(
    src_file: &str,
    segs: &[String],
    pkg_files: &BTreeSet<&'a str>,
) -> Option<&'a str> {
    let clean: Vec<&str> = segs
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty() && *s != "*")
        .collect();
    if clean.is_empty() {
        return None;
    }
    let joined = clean.join("/");
    let norm_src = src_file.replace('\\', "/");
    let src_dir = norm_src.rsplit_once('/').map_or("", |(d, _)| d);
    let rel_prefix = if src_dir.is_empty() {
        joined.clone()
    } else {
        format!("{src_dir}/{joined}")
    };
    let suffix = format!("/{joined}");
    let mut local_hits = Vec::new();
    let mut suffix_hits = Vec::new();
    for &file in pkg_files {
        let stem_path = strip_ext(file);
        if stem_path == rel_prefix {
            local_hits.push(file);
        } else if stem_path == joined || stem_path.ends_with(&suffix) {
            suffix_hits.push(file);
        }
    }
    if local_hits.len() == 1 {
        return Some(local_hits[0]);
    }
    (suffix_hits.len() == 1).then(|| suffix_hits[0])
}

fn record_file_sccs<'a>(
    pkg: &str,
    edges: &[(&'a str, &'a str, &'a ImportEdge)],
    findings: &mut Vec<DiagnosticFinding>,
) -> usize {
    if edges.is_empty() {
        return 0;
    }
    let graph = build_file_graph(edges);
    let mut emitted_pairs: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut count = 0usize;
    for comp in tarjan_scc(&graph) {
        if comp.len() <= 1 {
            continue;
        }
        count = count.saturating_add(1);
        let members: BTreeSet<&str> = comp.into_iter().map(|i| graph[i]).collect();
        emit_scc_edges(pkg, edges, &members, &mut emitted_pairs, findings);
    }
    count
}

fn build_file_graph<'a>(edges: &[(&'a str, &'a str, &'a ImportEdge)]) -> DiGraph<&'a str, ()> {
    let mut graph: DiGraph<&'a str, ()> = DiGraph::new();
    let mut idx_map = BTreeMap::new();
    for &(src, dst, _) in edges {
        let s = *idx_map.entry(src).or_insert_with(|| graph.add_node(src));
        let d = *idx_map.entry(dst).or_insert_with(|| graph.add_node(dst));
        if !graph.contains_edge(s, d) {
            graph.add_edge(s, d, ());
        }
    }
    graph
}

fn emit_scc_edges<'a>(
    pkg: &str,
    edges: &[(&'a str, &'a str, &'a ImportEdge)],
    members: &BTreeSet<&str>,
    emitted_pairs: &mut BTreeSet<(&'a str, &'a str)>,
    findings: &mut Vec<DiagnosticFinding>,
) {
    for &(src, dst, edge) in edges {
        if members.contains(src) && members.contains(dst) && emitted_pairs.insert((src, dst)) {
            findings.push(make_dag_finding(
                "dag-intra-package-cycle",
                edge,
                format!("intra-package file cycle in `{pkg}`: `{src}` -> `{dst}`"),
            ));
        }
    }
}

fn is_barrel_file(path: &str) -> bool {
    Path::new(path)
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|stem| BARREL_STEMS.contains(&stem))
}

fn has_supported_ext(path: &str) -> bool {
    Path::new(path)
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| CODE_EXTS.iter().any(|e| ext.eq_ignore_ascii_case(e)))
}

fn strip_ext(path: &str) -> &str {
    match path.rsplit_once('.') {
        Some((stem, _)) => stem,
        None => path,
    }
}
