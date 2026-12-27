use std::collections::{BTreeMap, BTreeSet};

use braces_ir::{
    DagConfig, DiagnosticFinding, FileSemanticFacts, FindingCategory, ForbiddenImportRule,
    ImportEdge, Severity, SourceSpan, StableFingerprint,
};
use globset::Glob;

use super::norm_pkg;
use super::seam_tree::PackageModuleTree;

pub(super) struct EdgePolicyCtx<'a> {
    pub ranks: &'a BTreeMap<String, (String, u32)>,
    pub cycle_edges: &'a BTreeSet<(String, String)>,
    pub module_tree: &'a PackageModuleTree,
    pub cfg: &'a DagConfig,
}

pub(super) fn check_edge_policies(
    edges: &[&ImportEdge],
    ctx: &EdgePolicyCtx<'_>,
    findings: &mut Vec<DiagnosticFinding>,
) {
    let seams: BTreeSet<&str> = ctx.cfg.public_seam_names.iter().map(String::as_str).collect();
    for edge in edges {
        let src = norm_pkg(&edge.source_package);
        let dst = norm_pkg(&edge.target_package);
        if let (Some((s_name, s_rank)), Some((d_name, d_rank))) =
            (ctx.ranks.get(&src), ctx.ranks.get(&dst))
            && s_rank < d_rank
            && !ctx.cycle_edges.contains(&(src.clone(), dst.clone()))
        {
            findings.push(make_dag_finding(
                "dag-layer-direction-violation",
                edge,
                format!(
                    "reverse layer dependency: `{src}` ({s_name} rank={s_rank}) must not import higher layer `{dst}` ({d_name} rank={d_rank})"
                ),
            ));
        }
        if ctx.module_tree.is_private_seam_bypass(edge, &seams) {
            findings.push(make_dag_finding(
                "dag-private-seam-violation",
                edge,
                format!(
                    "private seam bypass: `{src}` bypasses public seams ({:?}) to import `{dst}` internal module `{}`",
                    ctx.cfg.public_seam_names,
                    edge.target_segments.join(".")
                ),
            ));
        }
    }
}

pub(super) fn check_member_binding_seam_bypasses(
    facts: &[&FileSemanticFacts],
    ctx: &EdgePolicyCtx<'_>,
    known_pkgs: &BTreeSet<String>,
    findings: &mut Vec<DiagnosticFinding>,
) {
    let mut seen: BTreeSet<(&str, String, &str)> = BTreeSet::new();
    for f in facts.iter().filter(|f| f.language == "python") {
        check_py_file_member_seams(f, ctx, known_pkgs, &mut seen, findings);
    }
}

fn check_py_file_member_seams<'a>(
    f: &'a FileSemanticFacts,
    ctx: &EdgePolicyCtx<'_>,
    known_pkgs: &BTreeSet<String>,
    seen: &mut BTreeSet<(&'a str, String, &'a str)>,
    findings: &mut Vec<DiagnosticFinding>,
) {
    let seams: BTreeSet<&str> = ctx.cfg.public_seam_names.iter().map(String::as_str).collect();
    let src = norm_pkg(&f.package);
    for b in &f.import_bindings {
        if !b.target_segments.is_empty() || b.exported_name == "*" {
            continue;
        }
        let dst = norm_pkg(&b.target_package);
        if dst.is_empty() || dst == src || !known_pkgs.contains(&dst) {
            continue;
        }
        if !seen.insert((f.file_path.as_str(), dst.clone(), b.exported_name.as_str())) {
            continue;
        }
        if !ctx
            .module_tree
            .is_member_binding_private_seam_bypass(&dst, &b.exported_name, &seams)
        {
            continue;
        }
        let line = find_matching_import_line(f, &dst, &[]);
        let synth_edge = ImportEdge {
            source_file: f.file_path.clone(),
            source_package: f.package.clone(),
            target_package: b.target_package.clone(),
            target_segments: vec![b.exported_name.clone()],
            line,
        };
        findings.push(make_dag_finding(
            "dag-private-seam-violation",
            &synth_edge,
            format!(
                "private seam bypass: `{src}` bypasses public seams ({:?}) to import `{dst}` internal module `{}`",
                ctx.cfg.public_seam_names, b.exported_name
            ),
        ));
    }
}

fn find_matching_import_line(f: &FileSemanticFacts, dst_norm: &str, segs: &[String]) -> u32 {
    f.imports
        .iter()
        .find(|e| norm_pkg(&e.target_package) == dst_norm && e.target_segments == segs)
        .or_else(|| f.imports.iter().find(|e| norm_pkg(&e.target_package) == dst_norm))
        .map_or(1, |e| e.line)
}

pub(super) fn check_forbidden_imports(
    all_edges: &[&ImportEdge],
    facts: &[&FileSemanticFacts],
    cfg: &DagConfig,
    findings: &mut Vec<DiagnosticFinding>,
) {
    if cfg.deny_imports.is_empty() {
        return;
    }
    let mut emitted: BTreeSet<(String, u32, usize)> = BTreeSet::new();
    for edge in all_edges {
        if is_same_pkg_rust_local_edge(edge) {
            continue;
        }
        check_edge_against_deny_rules(edge, &cfg.deny_imports, &mut emitted, findings);
    }
    for f in facts {
        check_member_bindings_against_deny(f, &cfg.deny_imports, &mut emitted, findings);
    }
}

fn is_same_pkg_rust_local_edge(edge: &ImportEdge) -> bool {
    std::path::Path::new(&edge.source_file)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
        && norm_pkg(&edge.source_package) == norm_pkg(&edge.target_package)
        && edge
            .target_segments
            .first()
            .is_some_and(|s| matches!(s.as_str(), "crate" | "self" | "super"))
}

fn check_member_bindings_against_deny(
    f: &FileSemanticFacts,
    rules: &[ForbiddenImportRule],
    emitted: &mut BTreeSet<(String, u32, usize)>,
    findings: &mut Vec<DiagnosticFinding>,
) {
    let src_norm = norm_pkg(&f.package);
    for b in &f.import_bindings {
        if b.exported_name == "*" || b.exported_name.is_empty() || b.target_package.is_empty() {
            continue;
        }
        let dst_norm = norm_pkg(&b.target_package);
        if f.language == "rust" && dst_norm == src_norm {
            continue;
        }
        let line = find_matching_import_line(f, &dst_norm, &b.target_segments);
        let mut segs = b.target_segments.clone();
        segs.push(b.exported_name.clone());
        let synth = ImportEdge {
            source_file: f.file_path.clone(),
            source_package: f.package.clone(),
            target_package: b.target_package.clone(),
            target_segments: segs,
            line,
        };
        check_edge_against_deny_rules(&synth, rules, emitted, findings);
    }
}

fn check_edge_against_deny_rules(
    edge: &ImportEdge,
    rules: &[ForbiddenImportRule],
    emitted: &mut BTreeSet<(String, u32, usize)>,
    findings: &mut Vec<DiagnosticFinding>,
) {
    let src = norm_pkg(&edge.source_package);
    let candidates = edge_deny_candidates(edge);
    for (rule_idx, rule) in rules.iter().enumerate() {
        let from_norm = norm_pkg(&rule.from);
        let from_match = from_norm == "*" || pkg_pattern_matches(&from_norm, &src);
        let matched = candidates.iter().find(|cand| {
            rule.deny.iter().any(|d| {
                let trimmed = d.trim();
                let lower = trimmed.to_ascii_lowercase();
                let norm = norm_pkg(&lower);
                pkg_pattern_matches(trimmed, cand)
                    || pkg_pattern_matches(&lower, cand)
                    || pkg_pattern_matches(&norm, cand)
            })
        });
        if from_match
            && let Some(target_hit) = matched
            && emitted.insert((edge.source_file.clone(), edge.line.max(1), rule_idx))
        {
            let why = if rule.reason.trim().is_empty() {
                String::new()
            } else {
                format!(" ({})", rule.reason.trim())
            };
            findings.push(make_dag_finding(
                "dag-forbidden-import",
                edge,
                format!("forbidden dependency: `{src}` must not import `{target_hit}`{why}"),
            ));
        }
    }
}

fn edge_deny_candidates(edge: &ImportEdge) -> Vec<String> {
    let segs = collect_edge_segments(edge);
    let mut out = Vec::new();
    for len in (1..=segs.len()).rev() {
        append_slice_candidates(&segs[..len], &mut out);
    }
    if is_go_source_file(&edge.source_file)
        && let Some(leaf) = find_go_pkg_leaf(&segs)
    {
        push_candidate_variants(leaf, &mut out);
    }
    out
}

fn collect_edge_segments(edge: &ImportEdge) -> Vec<&str> {
    let mut segs = Vec::with_capacity(1 + edge.target_segments.len());
    let head = edge.target_package.trim();
    if !head.is_empty() {
        segs.push(head);
    }
    segs.extend(
        edge.target_segments
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty()),
    );
    segs
}

fn append_slice_candidates(slice: &[&str], out: &mut Vec<String>) {
    if slice.len() == 1 {
        push_candidate_variants(slice[0], out);
        return;
    }
    for sep in ["/", ".", "::"] {
        push_candidate_variants(&slice.join(sep), out);
    }
}

fn is_go_source_file(path: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("go"))
}

fn find_go_pkg_leaf<'a>(segs: &[&'a str]) -> Option<&'a str> {
    segs.iter()
        .rev()
        .copied()
        .find(|s| !braces_ir::is_go_major_version_token(s))
}

fn push_candidate_variants(raw: &str, out: &mut Vec<String>) {
    let lower = raw.to_ascii_lowercase();
    let norm = norm_pkg(&lower);
    for cand in [raw.to_string(), lower, norm] {
        if !cand.is_empty() && !out.contains(&cand) {
            out.push(cand);
        }
    }
}

fn pkg_pattern_matches(pattern: &str, candidate: &str) -> bool {
    if pattern == candidate {
        return true;
    }
    if let Some(prefix) = pattern
        .strip_suffix(".*")
        .or_else(|| pattern.strip_suffix("::*"))
        .or_else(|| pattern.strip_suffix("/*"))
        && prefix == candidate
    {
        return true;
    }
    if pattern.contains(['*', '?', '['])
        && let Ok(glob) = Glob::new(pattern)
    {
        return glob.compile_matcher().is_match(candidate);
    }
    false
}

pub(super) fn make_dag_finding(
    rule_id: &str,
    edge: &ImportEdge,
    message: String,
) -> DiagnosticFinding {
    let qualname = format!(
        "{}->{}",
        norm_pkg(&edge.source_package),
        norm_pkg(&edge.target_package)
    );
    let sub_hash = blake3::hash(
        format!(
            "{rule_id}:{}:{}",
            edge.source_file,
            edge.target_segments.join(".")
        )
        .as_bytes(),
    )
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
        description: None,
        proof_class: None,
        shape_metric: None,
    }
}
