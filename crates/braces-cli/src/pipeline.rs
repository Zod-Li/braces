use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use braces_db::{SmartCache, compute_unit_cache_key};
use braces_ir::{BracesManifest, CachedFileUnit, FileSemanticFacts, ScanReport};
use braces_semantic::{
    analyze_architecture_dag, extract_file_semantic_facts, verify_contract_bindings,
};
use braces_syntax::{
    BracesLang, LoadedRuleSuite, check_prompt_budgets, collect_target_files, load_rule_suite,
    scan_source_unit, sort_report,
};
use rayon::prelude::*;

struct LoadedSource {
    rel_path: String,
    lang: BracesLang,
    content: String,
    cache_key: String,
}

/// Executes incremental cached syntactic + semantic analysis across `repo_root`.
pub fn run_full_pipeline(
    repo_root: &Path,
    manifest: &BracesManifest,
    use_cache: bool,
) -> Result<(ScanReport, Vec<FileSemanticFacts>), String> {
    let started = Instant::now();
    let suite = load_rule_suite(repo_root, manifest).map_err(|e| format!("rule load: {e}"))?;
    let cfg_hash = compute_config_hash(manifest, &suite)?;
    let files = collect_target_files(repo_root, &manifest.project.ignores)
        .map_err(|e| format!("file walk: {e}"))?;
    let sources = read_and_key_sources(&files, &cfg_hash)?;

    let cache = if use_cache && manifest.daemon.enabled {
        Some(SmartCache::open(repo_root, &manifest.daemon).map_err(|e| format!("cache: {e}"))?)
    } else {
        None
    };

    let (units, cache_hits, cache_misses) =
        resolve_cached_units(&sources, cache.as_ref(), manifest, &suite)?;

    let mut report = ScanReport {
        scanned_files_count: u64::try_from(sources.len()).unwrap_or(u64::MAX),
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

    append_cross_file_findings(repo_root, manifest, &facts, &mut report)?;
    sort_report(&mut report);
    report.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok((report, facts))
}

fn compute_config_hash(manifest: &BracesManifest, suite: &LoadedRuleSuite) -> Result<String, String> {
    let manifest_json = serde_json::to_string(manifest).map_err(|e| e.to_string())?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(manifest_json.as_bytes());
    for id in suite.rules_by_id.keys() {
        hasher.update(b"\0");
        hasher.update(id.as_bytes());
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn read_and_key_sources(
    files: &[(PathBuf, String, BracesLang)],
    cfg_hash: &str,
) -> Result<Vec<LoadedSource>, String> {
    files
        .par_iter()
        .map(|(abs, rel, lang)| {
            let content = fs::read_to_string(abs)
                .map_err(|e| format!("failed to read {}: {e}", abs.display()))?;
            let cache_key = compute_unit_cache_key(cfg_hash, rel, &content);
            Ok(LoadedSource {
                rel_path: rel.clone(),
                lang: *lang,
                content,
                cache_key,
            })
        })
        .collect()
}

fn resolve_cached_units(
    sources: &[LoadedSource],
    cache: Option<&SmartCache>,
    manifest: &BracesManifest,
    suite: &LoadedRuleSuite,
) -> Result<(Vec<CachedFileUnit>, u64, u64), String> {
    let keys: Vec<String> = sources.iter().map(|s| s.cache_key.clone()).collect();
    let mut cached_map: BTreeMap<String, CachedFileUnit> = if let Some(c) = cache {
        c.get_many(&keys).map_err(|e| format!("cache read: {e}"))?
    } else {
        BTreeMap::new()
    };

    let missing: Vec<&LoadedSource> = sources
        .iter()
        .filter(|s| !cached_map.contains_key(&s.cache_key))
        .collect();
    let misses = u64::try_from(missing.len()).unwrap_or(u64::MAX);
    let hits = u64::try_from(sources.len().saturating_sub(missing.len())).unwrap_or(0);

    let computed: Vec<(String, CachedFileUnit)> = missing
        .par_iter()
        .map(|src| compute_unit(src, manifest, suite))
        .collect();

    if let Some(c) = cache
        && !computed.is_empty()
    {
        c.put_many(&computed).map_err(|e| format!("cache write: {e}"))?;
    }
    for (k, v) in computed {
        cached_map.insert(k, v);
    }

    let ordered = sources
        .iter()
        .filter_map(|s| cached_map.remove(&s.cache_key))
        .collect();
    Ok((ordered, hits, misses))
}

fn compute_unit(
    src: &LoadedSource,
    manifest: &BracesManifest,
    suite: &LoadedRuleSuite,
) -> (String, CachedFileUnit) {
    let syn = scan_source_unit(&src.rel_path, src.lang, &src.content, manifest, suite);
    let semantic = extract_file_semantic_facts(
        &src.rel_path,
        src.lang,
        &src.content,
        &manifest.architecture.dag,
    );
    let unit = CachedFileUnit {
        findings: syn.findings,
        entropy: syn.entropy,
        assertions: syn.assertions,
        semantic,
    };
    (src.cache_key.clone(), unit)
}

fn append_cross_file_findings(
    repo_root: &Path,
    manifest: &BracesManifest,
    facts: &[FileSemanticFacts],
    report: &mut ScanReport,
) -> Result<(), String> {
    if manifest.architecture.dag.is_enabled() {
        let dag_rep = analyze_architecture_dag(facts, &manifest.architecture.dag)
            .map_err(|e| format!("dag check: {e}"))?;
        report.findings.extend(dag_rep.findings);
    }
    if !manifest.contracts.bindings.is_empty() {
        let contract_rep = verify_contract_bindings(facts, &manifest.contracts);
        report.findings.extend(contract_rep.findings);
    }
    let prompt_findings = check_prompt_budgets(repo_root, manifest).map_err(|e| e.to_string())?;
    report.findings.extend(prompt_findings);
    Ok(())
}
