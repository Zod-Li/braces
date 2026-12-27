use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path};
use std::time::Instant;

use ast_grep_core::AstGrep;
use braces_ir::{
    BracesManifest, FileSemanticFacts, FindingCategory, IgnoreMatcher, ScanReport,
    normalize_workspace_rel,
};
use braces_ratchet::RatchetVerdict;
use braces_semantic::{
    analyze_architecture_dag_with_extra_edges, detect_cross_package_cycles,
    discover_native_package_graph, extract_file_semantic_facts_with_registry,
};
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, TypeEnvContext, TypeEnvImportMode,
    load_rule_suite, resolve_package_with_hint, scan_parsed_unit, scan_source_header,
    sort_report, verify_rule_suite,
};

use crate::commands::{
    RatchetEvalInput, apply_plain_toml_waivers, evaluate_ratchet_combined_with_scope,
    load_or_empty_baseline, resolve_baseline_path,
};

/// Result of a Tier-2 `SliceLocal` incremental verification pass.
#[derive(Debug, Clone)]
pub struct SliceEvalResult {
    pub verdict: RatchetVerdict,
    pub eval_files: Vec<String>,
    pub induced_files: BTreeMap<String, Vec<String>>,
    pub early_cutoff_hit: bool,
    pub duration_ms: u64,
}

/// Returns empty legacy waivers set (waivers are enforced via plain-TOML [`apply_plain_toml_waivers`]).
#[must_use]
pub fn load_tracked_waivers(_base_dir: &Path) -> BTreeSet<String> {
    BTreeSet::new()
}

/// Executes Tier-2 `SliceLocal` incremental analysis verifying rule suite integrity first.
pub fn evaluate_slice_files(
    repo_root: &Path,
    manifest: &BracesManifest,
    base_dir: &Path,
    target_rel_paths: &[String],
    include_reverse_deps: bool,
) -> Result<SliceEvalResult, String> {
    let started = Instant::now();
    let ignores = IgnoreMatcher::compile_lossy(&manifest.project.ignores);
    let targets = expand_target_paths(repo_root, target_rel_paths, &ignores)?;
    if targets.is_empty() {
        return Ok(empty_slice_result(started));
    }
    let induced_files = if include_reverse_deps {
        discover_reverse_importers(repo_root, &targets, &ignores)
    } else {
        BTreeMap::new()
    };
    let mut eval_set: BTreeSet<String> = targets.iter().cloned().collect();
    for importers in induced_files.values() {
        eval_set.extend(importers.iter().cloned());
    }
    let eval_files: Vec<String> = eval_set.into_iter().collect();
    let suite = load_rule_suite(repo_root, manifest).map_err(|e| format!("rule load: {e}"))?;
    verify_slice_rule_suite(&suite)?;
    let baseline = load_or_empty_baseline(&resolve_baseline_path(base_dir, manifest))?;
    let waivers = load_tracked_waivers(base_dir);
    let (mut report, facts) = scan_slice_units(repo_root, manifest, &suite, &eval_files)?;
    append_slice_cross_checks(repo_root, manifest, &facts, &mut report)?;
    apply_plain_toml_waivers(repo_root, base_dir, manifest, &eval_files, &mut report)?;
    sort_report(&mut report);

    let mut verdict = evaluate_ratchet_combined_with_scope(&RatchetEvalInput {
        base_dir,
        legacy_baseline: &baseline,
        report: &report,
        manifest,
        legacy_waivers: &waivers,
        slice_files: Some(&eval_files),
    })?;
    verdict
        .violations
        .retain(|v| v.category != FindingCategory::DeadSymbol || v.rule_id == "dead-private-symbol");
    verdict.passed = verdict.violations.is_empty();

    Ok(SliceEvalResult {
        verdict,
        eval_files,
        induced_files,
        early_cutoff_hit: false,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

fn verify_slice_rule_suite(suite: &braces_syntax::LoadedRuleSuite) -> Result<(), String> {
    let rep = verify_rule_suite(suite);
    if rep.is_ok() {
        return Ok(());
    }
    let reasons: Vec<String> = rep
        .failures
        .iter()
        .map(|f| format!("`{}`: {}", f.rule_id, f.reason))
        .collect();
    Err(format!("rule self-test failed: {}", reasons.join("; ")))
}

fn discover_reverse_importers(
    repo_root: &Path,
    targets: &[String],
    ignores: &IgnoreMatcher,
) -> BTreeMap<String, Vec<String>> {
    let target_set: BTreeSet<&str> = targets.iter().map(String::as_str).collect();
    let stems: Vec<(&str, String)> = targets
        .iter()
        .filter_map(|t| {
            Path::new(t)
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !matches!(*s, "lib" | "mod" | "index" | "__init__" | "main"))
                .map(|s| (t.as_str(), s.to_string()))
        })
        .collect();
    if stems.is_empty() {
        return BTreeMap::new();
    }
    let mut all_files = BTreeSet::new();
    collect_dir_files(repo_root, repo_root, ignores, &mut all_files);
    let mut induced: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for rel in all_files {
        if target_set.contains(rel.as_str()) {
            continue;
        }
        let Ok(src) = fs::read_to_string(repo_root.join(&rel)) else {
            continue;
        };
        record_matching_reverse_imports(&rel, &src, &stems, &mut induced);
    }
    induced
}

fn record_matching_reverse_imports(
    importer: &str,
    src: &str,
    stems: &[(&str, String)],
    induced: &mut BTreeMap<String, Vec<String>>,
) {
    let has_import_kw = src.lines().any(is_import_line);
    if !has_import_kw {
        return;
    }
    for (target, stem) in stems {
        let hit = src
            .lines()
            .filter(|l| is_import_line(l))
            .any(|l| line_references_ident(l, stem));
        if hit {
            induced
                .entry((*target).to_string())
                .or_default()
                .push(importer.to_string());
        }
    }
}

const IMPORT_LINE_PREFIXES: &[&str] = &[
    "use ",
    "pub use ",
    "pub(crate) use ",
    "pub(super) use ",
    "mod ",
    "pub mod ",
    "import ",
    "from ",
    "export ",
];

fn is_import_line(line: &str) -> bool {
    let t = line.trim_start();
    if ["//", "#", "/*", "*"].iter().any(|c| t.starts_with(c)) {
        return false;
    }
    IMPORT_LINE_PREFIXES.iter().any(|p| t.starts_with(p))
        || t.contains("require(")
        || t.contains("import(")
}

fn line_references_ident(line: &str, ident: &str) -> bool {
    line.split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|tok| tok == ident)
}

fn empty_slice_result(started: Instant) -> SliceEvalResult {
    SliceEvalResult {
        verdict: RatchetVerdict {
            passed: true,
            violations: Vec::new(),
            total_findings: 0,
            total_test_assertions: 0,
        },
        eval_files: Vec::new(),
        induced_files: BTreeMap::new(),
        early_cutoff_hit: true,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}

fn expand_target_paths(
    repo_root: &Path,
    raw_paths: &[String],
    ignores: &IgnoreMatcher,
) -> Result<Vec<String>, String> {
    let repo_canon = fs::canonicalize(repo_root)
        .map_err(|e| format!("cannot canonicalize repo root `{}`: {e}", repo_root.display()))?;
    let mut out = BTreeSet::new();
    for raw in raw_paths {
        expand_single_target(repo_root, &repo_canon, raw, ignores, &mut out)?;
    }
    Ok(out.into_iter().collect())
}

fn expand_single_target(
    repo_root: &Path,
    repo_canon: &Path,
    raw: &str,
    ignores: &IgnoreMatcher,
    out: &mut BTreeSet<String>,
) -> Result<(), String> {
    let p = Path::new(raw);
    if p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "refusing slice target path `{raw}`: must be relative without `..`"
        ));
    }
    let norm = normalize_workspace_rel(raw);
    if norm.is_empty() || ignores.is_ignored(&norm) {
        return Ok(());
    }
    let full = repo_root.join(&norm);
    let Ok(meta) = fs::symlink_metadata(&full) else {
        return Ok(());
    };
    if meta.file_type().is_symlink() {
        return Err(format!("refusing symlink slice target `{norm}`"));
    }
    let canon = fs::canonicalize(&full)
        .map_err(|e| format!("cannot canonicalize slice target `{norm}`: {e}"))?;
    if !canon.starts_with(repo_canon) {
        return Err(format!("slice target `{norm}` escapes repository root"));
    }
    if meta.is_file() {
        out.insert(norm);
    } else if meta.is_dir() {
        collect_dir_files(repo_root, &full, ignores, out);
    }
    Ok(())
}

fn collect_dir_files(
    repo_root: &Path,
    dir: &Path,
    ignores: &IgnoreMatcher,
    out: &mut BTreeSet<String>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        let Ok(rel) = p.strip_prefix(repo_root) else {
            continue;
        };
        let norm_rel = normalize_workspace_rel(&rel.to_string_lossy());
        if ignores.is_ignored(&norm_rel) {
            continue;
        }
        if ft.is_dir() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !matches!(
                name.as_str(),
                ".git" | "target" | "node_modules" | "__pycache__" | ".venv" | "dist" | "build" | ".scratch"
            ) {
                collect_dir_files(repo_root, &p, ignores, out);
            }
        } else if ft.is_file() && BracesLang::from_extension(&p).is_some() {
            out.insert(norm_rel);
        }
    }
}

fn scan_slice_units(
    repo_root: &Path,
    manifest: &BracesManifest,
    suite: &braces_syntax::LoadedRuleSuite,
    eval_files: &[String],
) -> Result<(ScanReport, Vec<FileSemanticFacts>), String> {
    let mut report = ScanReport {
        scanned_files_count: u64::try_from(eval_files.len()).unwrap_or(u64::MAX),
        ..ScanReport::default()
    };
    let mut facts = Vec::new();
    for rel in eval_files {
        let full = repo_root.join(rel);
        let Some(lang) = BracesLang::from_extension(&full) else {
            continue;
        };
        let content = fs::read_to_string(&full)
            .map_err(|e| format!("failed to read slice target `{rel}`: {e}"))?;
        let root = AstGrep::new(&content, lang);
        let header = scan_source_header(lang, &content);
        let pkg = resolve_package_with_hint(
            rel,
            header.package_name.as_deref(),
            &manifest.architecture.dag,
        );
        let type_env = ScopedTypeEnv::build_with_context(
            lang,
            &root,
            &TypeEnvContext {
                current_pkg: Some(&pkg),
                import_mode: TypeEnvImportMode::LocalOnly,
            },
        );
        let parsed = ParsedSourceUnit {
            rel_path: rel,
            lang,
            source: &content,
            root: &root,
            type_env: &type_env,
        };
        let syn = scan_parsed_unit(&parsed, manifest, suite);
        let sem = extract_file_semantic_facts_with_registry(&parsed, &manifest.architecture.dag, None);
        report.findings.extend(syn.findings);
        if let Some(ent) = syn.entropy {
            report.file_entropy.push(ent);
        }
        if let Some(cnt) = syn.assertions {
            report.test_assertions.push(cnt);
        }
        facts.push(sem);
    }
    Ok((report, facts))
}

fn append_slice_cross_checks(
    repo_root: &Path,
    manifest: &BracesManifest,
    facts: &[FileSemanticFacts],
    report: &mut ScanReport,
) -> Result<(), String> {
    if !manifest.architecture.dag.is_enabled() {
        return Ok(());
    }
    let native_graph = discover_native_package_graph(
        repo_root,
        &manifest.project.ignores,
        &manifest.architecture.dag,
    );
    let dag_rep = analyze_architecture_dag_with_extra_edges(
        facts,
        &manifest.architecture.dag,
        &native_graph.edges,
    )
    .map_err(|e| format!("slice dag check: {e}"))?;
    report.findings.extend(dag_rep.findings);
    let mut all_edges = native_graph.edges;
    for f in facts {
        all_edges.extend(f.imports.iter().cloned());
    }
    for cyc in detect_cross_package_cycles(&all_edges, &manifest.architecture.dag) {
        if !report
            .findings
            .iter()
            .any(|f| f.rule_id == cyc.rule_id && f.message == cyc.message)
        {
            report.findings.push(cyc);
        }
    }
    Ok(())
}
