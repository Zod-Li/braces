use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use ast_grep_core::AstGrep;
use braces_db::{CacheTelemetry, SlotCache};
use braces_ir::{
    BracesManifest, CachedFileUnit, DagConfig, FileSemanticFacts, ScanReport, from_sarif_json,
};
use braces_semantic::{
    DagReport, WorkspacePackageRegistry, analyze_architecture_dag_with_extra_edges,
    detect_cross_package_cycles, discover_native_package_graph,
    extract_file_semantic_facts_with_registry,
};
use braces_syntax::{
    BracesLang, LoadedRuleSuite, ParsedSourceUnit, ScopedTypeEnv, TypeEnvContext,
    TypeEnvImportMode, check_prompt_budgets, collect_target_files, compute_suite_digest,
    filter_files_by_language_roots, load_rule_suite, scan_parsed_unit, scan_source_header,
    sort_report,
};
use rayon::prelude::*;

struct RawSource {
    rel_path: String,
    lang: BracesLang,
    pkg_id: String,
    content: String,
    content_hash: String,
}

struct LoadedSource {
    rel_path: String,
    lang: BracesLang,
    pkg_id: String,
    content: String,
    unit_key: String,
}

struct Stage2Context<'a> {
    manifest: &'a BracesManifest,
    suite: &'a LoadedRuleSuite,
    pkg_registry: &'a WorkspacePackageRegistry,
}

/// Complete output of a single incremental pipeline run, reusable by `dag`, `contracts`, and toolchain caching.
pub struct PipelineOutput {
    pub report: ScanReport,
    pub facts: Vec<FileSemanticFacts>,
    pub pkg_registry: WorkspacePackageRegistry,
    pub dag_report: Option<DagReport>,
    pub sources_merkle_blake3: String,
    pub scanned_rel_paths: Vec<String>,
}

/// Executes incremental cached syntactic + semantic analysis across `repo_root`.
pub fn run_full_pipeline(
    repo_root: &Path,
    manifest: &BracesManifest,
    use_cache: bool,
) -> Result<(ScanReport, Vec<FileSemanticFacts>), String> {
    let out = run_full_pipeline_default_suite(repo_root, manifest, use_cache)?;
    Ok((out.report, out.facts))
}

/// Executes the full pipeline with a freshly loaded rule suite, returning the discovered registry and reports.
pub fn run_full_pipeline_default_suite(
    repo_root: &Path,
    manifest: &BracesManifest,
    use_cache: bool,
) -> Result<PipelineOutput, String> {
    let suite = load_rule_suite(repo_root, manifest).map_err(|e| format!("rule load: {e}"))?;
    run_full_pipeline_with_registry(repo_root, manifest, use_cache, &suite)
}

/// Executes incremental cached syntactic + semantic analysis reusing an already-loaded rule suite.
pub fn run_full_pipeline_with_suite(
    repo_root: &Path,
    manifest: &BracesManifest,
    use_cache: bool,
    suite: &LoadedRuleSuite,
) -> Result<(ScanReport, Vec<FileSemanticFacts>), String> {
    let out = run_full_pipeline_with_registry(repo_root, manifest, use_cache, suite)?;
    Ok((out.report, out.facts))
}

/// Executes the content-addressed per-file cached pipeline and returns reusable workspace artifacts.
pub fn run_full_pipeline_with_registry(
    repo_root: &Path,
    manifest: &BracesManifest,
    use_cache: bool,
    suite: &LoadedRuleSuite,
) -> Result<PipelineOutput, String> {
    let started = Instant::now();
    let (pkg_registry, raw_sources) = discover_and_load_sources(repo_root, manifest)?;
    let sources_merkle_blake3 = compute_sources_merkle(&raw_sources);
    let scanned_rel_paths: Vec<String> = raw_sources.iter().map(|s| s.rel_path.clone()).collect();
    let mut cache_tel = CacheTelemetry::default();
    let cache = open_pipeline_cache(repo_root, manifest, use_cache);

    let base_cfg_hash = compute_base_config_hash(manifest, suite)?;
    let sources = key_loaded_sources(raw_sources, &base_cfg_hash, &pkg_registry);
    let stage2_ctx = Stage2Context {
        manifest,
        suite,
        pkg_registry: &pkg_registry,
    };
    let (units, cache_hits, cache_misses) =
        resolve_cached_units(&sources, cache.as_ref(), &stage2_ctx, &mut cache_tel);
    prune_and_close_cache(cache, &scanned_rel_paths, &mut cache_tel);

    let (mut report, facts) = assemble_scan_report(sources.len(), cache_hits, cache_misses, units);
    let dag_report = append_cross_file_findings(repo_root, manifest, &facts, &pkg_registry, &mut report)?;
    sort_report(&mut report);
    report.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(PipelineOutput {
        report,
        facts,
        pkg_registry,
        dag_report,
        sources_merkle_blake3,
        scanned_rel_paths,
    })
}

fn compute_sources_merkle(sources: &[RawSource]) -> String {
    let mut pairs: Vec<(&str, &str)> = sources
        .iter()
        .map(|s| (s.rel_path.as_str(), s.content_hash.as_str()))
        .collect();
    pairs.sort_unstable();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"braces:merkle:v2\0");
    for (rel, hash) in pairs {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(hash.as_bytes());
        hasher.update(b"\0");
    }
    hasher.finalize().to_hex().to_string()
}

fn discover_and_load_sources(
    repo_root: &Path,
    manifest: &BracesManifest,
) -> Result<(WorkspacePackageRegistry, Vec<RawSource>), String> {
    let (pkg_registry, files_res) = rayon::join(
        || {
            WorkspacePackageRegistry::discover(
                repo_root,
                &manifest.project.ignores,
                &manifest.architecture.dag,
            )
        },
        || {
            let raw_files = collect_target_files(repo_root, &manifest.project.ignores)
                .map_err(|e| format!("file walk: {e}"))?;
            filter_files_by_language_roots(raw_files, &manifest.languages)
                .map_err(|e| format!("language roots: {e}"))
        },
    );
    let files = files_res?;
    let raw_sources = read_raw_sources(&files, &pkg_registry, &manifest.architecture.dag)?;
    Ok((pkg_registry, raw_sources))
}

fn open_pipeline_cache(
    repo_root: &Path,
    manifest: &BracesManifest,
    use_cache: bool,
) -> Option<SlotCache> {
    if use_cache && manifest.daemon.enabled {
        Some(SlotCache::open_lossy(
            repo_root,
            manifest.daemon.cache_dir.as_deref(),
        ))
    } else {
        None
    }
}

fn prune_and_close_cache(
    cache: Option<SlotCache>,
    scanned_rel_paths: &[String],
    tel: &mut CacheTelemetry,
) {
    if let Some(c) = cache {
        let active_paths: BTreeSet<String> = scanned_rel_paths.iter().cloned().collect();
        let _ = c.try_prune_stale_paths(&active_paths, tel);
    }
}

/// Imports external SARIF 2.1.0 diagnostic files and merges them deterministically into `report`.
pub fn merge_external_sarif(paths: &[PathBuf], report: &mut ScanReport) -> Result<(), String> {
    for path in paths {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read SARIF `{}`: {e}", path.display()))?;
        let imported = from_sarif_json(&raw)
            .map_err(|e| format!("failed to parse SARIF `{}`: {e}", path.display()))?;
        report.findings.extend(imported);
    }
    if !paths.is_empty() {
        sort_report(report);
    }
    Ok(())
}

fn compute_base_config_hash(
    manifest: &BracesManifest,
    suite: &LoadedRuleSuite,
) -> Result<String, String> {
    let view = serde_json::json!({
        "project": &manifest.project,
        "ratchet": &manifest.ratchet,
        "rules": &manifest.rules,
        "languages": &manifest.languages,
        "architecture": &manifest.architecture,
        "contracts": &manifest.contracts,
    });
    let manifest_json = serde_json::to_string(&view).map_err(|e| e.to_string())?;
    let suite_digest = compute_suite_digest(suite);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"braces:cfg:v31\0");
    hasher.update(env!("CARGO_PKG_VERSION").as_bytes());
    hasher.update(b"\0");
    hasher.update(manifest_json.as_bytes());
    hasher.update(b"\0");
    hasher.update(suite_digest.as_bytes());
    Ok(hasher.finalize().to_hex().to_string())
}

fn compute_stage2_unit_key(base_cfg_hash: &str, manifest_digest: &str, src: &RawSource) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"braces:unit:v46\0");
    for part in [
        base_cfg_hash,
        manifest_digest,
        src.pkg_id.as_str(),
        src.rel_path.as_str(),
        src.content_hash.as_str(),
    ] {
        hasher.update(part.as_bytes());
        hasher.update(b"\0");
    }
    hasher.finalize().to_hex().to_string()
}

fn read_raw_sources(
    files: &[(PathBuf, String, BracesLang)],
    pkg_registry: &WorkspacePackageRegistry,
    dag_cfg: &DagConfig,
) -> Result<Vec<RawSource>, String> {
    let maybe_sources: Result<Vec<Option<RawSource>>, String> = files
        .par_iter()
        .map(|(abs, rel, lang)| {
            let bytes = fs::read(abs)
                .map_err(|e| format!("failed to read {}: {e}", abs.display()))?;
            if bytes.contains(&0) {
                return Ok(None);
            }
            let content_hash = blake3::hash(&bytes).to_hex().to_string();
            let content = String::from_utf8(bytes)
                .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned());
            let jvm_hint = matches!(lang, BracesLang::Java | BracesLang::Kotlin)
                .then(|| scan_source_header(*lang, &content).package_name)
                .flatten();
            let pkg_id = pkg_registry.resolve_package_for_path(rel, jvm_hint.as_deref(), dag_cfg);
            Ok(Some(RawSource {
                rel_path: rel.clone(),
                lang: *lang,
                pkg_id,
                content,
                content_hash,
            }))
        })
        .collect();
    Ok(maybe_sources?.into_iter().flatten().collect())
}

fn key_loaded_sources(
    raw: Vec<RawSource>,
    base_cfg_hash: &str,
    pkg_registry: &WorkspacePackageRegistry,
) -> Vec<LoadedSource> {
    let manifest_digest = pkg_registry.manifest_digest_blake3();
    raw.into_par_iter()
        .map(|s| {
            let unit_key = compute_stage2_unit_key(base_cfg_hash, manifest_digest, &s);
            LoadedSource {
                rel_path: s.rel_path,
                lang: s.lang,
                pkg_id: s.pkg_id,
                content: s.content,
                unit_key,
            }
        })
        .collect()
}

fn resolve_cached_units(
    sources: &[LoadedSource],
    cache: Option<&SlotCache>,
    ctx: &Stage2Context<'_>,
    tel: &mut CacheTelemetry,
) -> (Vec<CachedFileUnit>, u64, u64) {
    let queries: Vec<(String, String)> = sources
        .iter()
        .map(|s| (s.rel_path.clone(), s.unit_key.clone()))
        .collect();
    let mut cached_map: BTreeMap<String, CachedFileUnit> = cache
        .map(|c| c.get_unit_slots(&queries))
        .unwrap_or_default();

    let missing: Vec<&LoadedSource> = sources
        .iter()
        .filter(|s| !cached_map.contains_key(&s.rel_path))
        .collect();
    tel.unit_misses = tel.unit_misses.saturating_add(missing.len());
    tel.unit_hits = tel
        .unit_hits
        .saturating_add(sources.len().saturating_sub(missing.len()));
    let misses = u64::try_from(missing.len()).unwrap_or(u64::MAX);
    let hits = u64::try_from(sources.len().saturating_sub(missing.len())).unwrap_or(0);

    if !missing.is_empty() {
        let computed: Vec<(String, String, CachedFileUnit)> =
            missing.par_iter().map(|src| compute_unit(src, ctx)).collect();
        if let Some(c) = cache {
            c.try_put_unit_slots(&computed, tel);
        }
        for (rel_path, _, unit) in computed {
            cached_map.insert(rel_path, unit);
        }
    }

    let ordered = sources
        .iter()
        .filter_map(|s| cached_map.remove(&s.rel_path))
        .collect();
    (ordered, hits, misses)
}

fn compute_unit(src: &LoadedSource, ctx: &Stage2Context<'_>) -> (String, String, CachedFileUnit) {
    let root = AstGrep::new(&src.content, src.lang);
    let scope_pkg = ctx
        .pkg_registry
        .resolve_type_scope_package(&src.rel_path, &src.pkg_id);
    let resolve_ts = |spec: &str| {
        ctx.pkg_registry.resolve_ts_type_import_source(
            &src.rel_path,
            spec,
            &ctx.manifest.architecture.dag,
        )
    };
    let type_env = ScopedTypeEnv::build_with_context(
        src.lang,
        &root,
        &TypeEnvContext {
            current_pkg: Some(&scope_pkg),
            import_mode: TypeEnvImportMode::Workspace {
                registry: ctx.pkg_registry,
                resolve_spec: Some(&resolve_ts),
            },
        },
    );
    let parsed = ParsedSourceUnit {
        rel_path: &src.rel_path,
        lang: src.lang,
        source: &src.content,
        root: &root,
        type_env: &type_env,
    };
    let syn = scan_parsed_unit(&parsed, ctx.manifest, ctx.suite);
    let semantic = extract_file_semantic_facts_with_registry(
        &parsed,
        &ctx.manifest.architecture.dag,
        Some(ctx.pkg_registry),
    );
    let unit = CachedFileUnit {
        findings: syn.findings,
        entropy: syn.entropy,
        assertions: syn.assertions,
        semantic,
    };
    (src.rel_path.clone(), src.unit_key.clone(), unit)
}

fn assemble_scan_report(
    scanned_len: usize,
    cache_hits: u64,
    cache_misses: u64,
    units: Vec<CachedFileUnit>,
) -> (ScanReport, Vec<FileSemanticFacts>) {
    let mut report = ScanReport {
        scanned_files_count: u64::try_from(scanned_len).unwrap_or(u64::MAX),
        cache_hits,
        cache_misses,
        ..ScanReport::default()
    };
    let mut facts = Vec::with_capacity(units.len());
    for unit in units {
        report.findings.extend(unit.findings);
        if let Some(ent) = unit.entropy {
            report.file_entropy.push(ent);
        }
        if let Some(cnt) = unit.assertions {
            report.test_assertions.push(cnt);
        }
        facts.push(unit.semantic);
    }
    (report, facts)
}

fn append_cross_file_findings(
    repo_root: &Path,
    manifest: &BracesManifest,
    facts: &[FileSemanticFacts],
    pkg_registry: &WorkspacePackageRegistry,
    report: &mut ScanReport,
) -> Result<Option<DagReport>, String> {
    let dag_report = if manifest.architecture.dag.is_enabled() {
        let effective_dag = merge_stage2_contract_lock_seeds(repo_root, &manifest.architecture.dag);
        let native_graph = discover_native_package_graph(
            repo_root,
            &manifest.project.ignores,
            &effective_dag,
        );
        let mut extra_edges = pkg_registry.manifest_edges().to_vec();
        extra_edges.extend(native_graph.edges);
        let mut rep = analyze_architecture_dag_with_extra_edges(
            facts,
            &effective_dag,
            &extra_edges,
        )
        .map_err(|e| format!("dag check: {e}"))?;
        let mut pkg_edges = extra_edges;
        for f in facts {
            pkg_edges.extend(f.imports.iter().cloned());
        }
        for cyc in detect_cross_package_cycles(&pkg_edges, &effective_dag) {
            if !rep
                .findings
                .iter()
                .any(|f| f.rule_id == cyc.rule_id && f.message == cyc.message)
            {
                rep.cycle_count += 1;
                rep.findings.push(cyc);
            }
        }
        report.findings.extend(rep.findings.clone());
        Some(rep)
    } else {
        None
    };
    let prompt_findings = check_prompt_budgets(repo_root, manifest).map_err(|e| e.to_string())?;
    report.findings.extend(prompt_findings);
    Ok(dag_report)
}

fn merge_stage2_contract_lock_seeds(repo_root: &Path, dag_cfg: &DagConfig) -> DagConfig {
    let Some(lock_path) = braces_sandbox::resolve_contracts_lock_path(repo_root) else {
        return dag_cfg.clone();
    };
    let Ok(lock) = braces_attest::verify_stage3_integrity(repo_root, &lock_path) else {
        return dag_cfg.clone();
    };
    if lock.contracts.is_empty() {
        return dag_cfg.clone();
    }
    let mut merged = dag_cfg.clone();
    for rel in lock.contracts.keys() {
        if !merged.public_roots.contains(rel) {
            merged.public_roots.push(rel.clone());
        }
    }
    merged
}
