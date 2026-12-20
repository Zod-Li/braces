use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::Instant;

use ast_grep_core::AstGrep;
use braces_db::SlotCache;
use braces_ir::{
    BracesManifest, ContractBindingSpec, FileSemanticFacts, FileSigSummary, FindingCategory,
    ScanReport, WaiversFile, normalize_workspace_rel,
};
use braces_ratchet::{
    RatchetBaseline, RatchetVerdict, RatchetViolation, evaluate_ratchet_with_waivers,
};
use braces_semantic::{
    ImportExtractTarget, analyze_architecture_dag_with_extra_edges,
    extract_file_semantic_facts_with_registry, extract_imports_and_reexports_with_registry,
    verify_contract_bindings,
};
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, TypeEnvContext, TypeEnvImportMode,
    WorkspaceTypeIndex, load_rule_suite, resolve_package_with_hint, scan_parsed_unit,
    scan_source_header, sort_report,
};

use crate::commands::{load_or_empty_baseline, resolve_baseline_path};

/// Result of a Tier-2 `SliceLocal` incremental verification pass.
#[derive(Debug, Clone)]
pub struct SliceEvalResult {
    pub verdict: RatchetVerdict,
    pub eval_files: Vec<String>,
    pub induced_files: BTreeMap<String, Vec<String>>,
    pub early_cutoff_hit: bool,
    pub duration_ms: u64,
}

/// Loads Git-tracked L1-protected waivers from `config/braces_waivers.toml`, if present.
#[must_use]
pub fn load_tracked_waivers(base_dir: &Path) -> BTreeSet<String> {
    let path = base_dir.join("config/braces_waivers.toml");
    let Ok(raw) = fs::read_to_string(path) else {
        return BTreeSet::new();
    };
    let Ok(parsed) = toml::from_str::<WaiversFile>(&raw) else {
        return BTreeSet::new();
    };
    parsed
        .waivers
        .into_iter()
        .map(|w| w.fingerprint_id)
        .collect()
}

/// Executes Tier-2 `SliceLocal` incremental analysis (`< 50ms`) with `FileSigSummary` early-cutoff.
///
/// Avoids full-repository disk walks and closed-world RTA while still propagating signature
/// changes to direct/carrier-closure reverse dependents when `include_reverse_deps` is `true`.
pub fn evaluate_slice_files(
    repo_root: &Path,
    manifest: &BracesManifest,
    base_dir: &Path,
    target_rel_paths: &[String],
    include_reverse_deps: bool,
) -> Result<SliceEvalResult, String> {
    let started = Instant::now();
    let targets = expand_target_paths(repo_root, target_rel_paths);
    if targets.is_empty() {
        return Ok(empty_slice_result(started));
    }
    let suite = load_rule_suite(repo_root, manifest).map_err(|e| format!("rule load: {e}"))?;
    let baseline = load_or_empty_baseline(&resolve_baseline_path(base_dir, manifest))?;
    let waivers = load_tracked_waivers(base_dir);
    let cache = SlotCache::open_lossy(repo_root, manifest.daemon.cache_dir.as_deref());
    let mut active_sigs = cache.get_any_sig_slots(&targets);
    let (changed_syms, sig_causes) =
        refresh_target_sigs(repo_root, manifest, &targets, &mut active_sigs);
    let early_cutoff_hit = changed_syms.is_empty();
    let all_sigs = if include_reverse_deps && !early_cutoff_hit {
        let mut full = cache.list_all_sig_slots();
        for (k, v) in &active_sigs {
            full.insert(k.clone(), v.clone());
        }
        full
    } else {
        active_sigs
    };
    let eval_ctx = SliceEvalSetCtx {
        bindings: &manifest.contracts.bindings,
        all_sigs: &all_sigs,
        changed_syms: &changed_syms,
        sym_causes: &sig_causes,
        include_reverse_deps,
    };
    let (eval_files, induced_files) = build_eval_file_set(&targets, &eval_ctx);

    let ws_index = build_workspace_index_from_sigs(&all_sigs);
    let (mut report, facts) = scan_slice_units(repo_root, manifest, &suite, &eval_files, &ws_index);
    append_slice_cross_checks(manifest, &facts, &targets, &mut report);
    sort_report(&mut report);

    let scoped_baseline = slice_baseline_for_files(&baseline, &eval_files);
    let mut verdict = evaluate_ratchet_with_waivers(&scoped_baseline, &report, &manifest.ratchet, &waivers)
        .map_err(|e| format!("ratchet evaluation: {e}"))?;
    verdict
        .violations
        .retain(|v| v.category != FindingCategory::DeadSymbol || v.rule_id == "dead-private-symbol");
    annotate_induced_violations(&mut verdict.violations, &induced_files);
    verdict.passed = verdict.violations.is_empty();

    Ok(SliceEvalResult {
        verdict,
        eval_files,
        induced_files,
        early_cutoff_hit,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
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

fn expand_target_paths(repo_root: &Path, raw_paths: &[String]) -> Vec<String> {
    let mut out = BTreeSet::new();
    for raw in raw_paths {
        let norm = normalize_workspace_rel(raw);
        let full = repo_root.join(&norm);
        if full.is_file() {
            out.insert(norm);
        } else if full.is_dir() {
            collect_dir_files(repo_root, &full, &mut out);
        }
    }
    out.into_iter().collect()
}

fn collect_dir_files(repo_root: &Path, dir: &Path, out: &mut BTreeSet<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !matches!(name.as_str(), ".git" | "target" | "node_modules" | "__pycache__" | ".venv")
            {
                collect_dir_files(repo_root, &p, out);
            }
        } else if p.is_file()
            && BracesLang::from_extension(&p).is_some()
            && let Ok(rel) = p.strip_prefix(repo_root)
        {
            out.insert(normalize_workspace_rel(&rel.to_string_lossy()));
        }
    }
}

fn refresh_target_sigs(
    repo_root: &Path,
    manifest: &BracesManifest,
    targets: &[String],
    all_sigs: &mut BTreeMap<String, FileSigSummary>,
) -> (BTreeSet<String>, BTreeMap<String, String>) {
    let mut changed_syms = BTreeSet::new();
    let mut sym_causes = BTreeMap::new();
    for rel in targets {
        let full = repo_root.join(rel);
        let Some(lang) = BracesLang::from_extension(&full) else {
            continue;
        };
        let Ok(content) = fs::read_to_string(&full) else {
            continue;
        };
        let fresh = extract_slice_sig(rel, lang, &content, manifest);
        if let Some(prev) = all_sigs.get(rel) {
            diff_sig_exports(prev, &fresh, rel, &mut changed_syms, &mut sym_causes);
        }
        all_sigs.insert(rel.clone(), fresh);
    }
    (changed_syms, sym_causes)
}

fn extract_slice_sig(
    rel_path: &str,
    lang: BracesLang,
    content: &str,
    manifest: &BracesManifest,
) -> FileSigSummary {
    let header = scan_source_header(lang, content);
    let pkg = resolve_package_with_hint(rel_path, header.package_name.as_deref(), &manifest.architecture.dag);
    let root = AstGrep::new(content, lang);
    let env = ScopedTypeEnv::build_with_index(lang, &root, None);
    let extracted = extract_imports_and_reexports_with_registry(
        ImportExtractTarget {
            rel_path,
            src_pkg: &pkg,
        },
        lang,
        &root,
        &manifest.architecture.dag,
        None,
    );
    let declared_types = env.exported_declared_types();
    let exported_fn_returns = env.exported_fn_returns_for_path(rel_path);
    let mut seam_exports: BTreeSet<String> = extracted.reexports.into_iter().collect();
    seam_exports.extend(declared_types.iter().cloned());
    seam_exports.extend(exported_fn_returns.keys().cloned());
    FileSigSummary {
        file_path: rel_path.to_string(),
        package: pkg,
        declared_types,
        exported_fn_returns,
        exported_type_fields: env.exported_type_fields(),
        newtypes: env.exported_newtypes(),
        direct_imported_pkgs: Vec::new(),
        referenced_external_idents: extracted
            .bindings
            .into_iter()
            .map(|b| b.exported_name)
            .collect(),
        seam_exports: seam_exports.into_iter().collect(),
    }
}

fn diff_sig_exports(
    prev: &FileSigSummary,
    curr: &FileSigSummary,
    rel_path: &str,
    changed: &mut BTreeSet<String>,
    causes: &mut BTreeMap<String, String>,
) {
    for (fn_name, ret) in &curr.exported_fn_returns {
        if prev.exported_fn_returns.get(fn_name) != Some(ret) {
            changed.insert(fn_name.clone());
            causes.insert(fn_name.clone(), format!("{rel_path}::{fn_name}"));
        }
    }
    for (ty_name, fields) in &curr.exported_type_fields {
        if prev.exported_type_fields.get(ty_name) != Some(fields) {
            changed.insert(ty_name.clone());
            causes.insert(ty_name.clone(), format!("{rel_path}::{ty_name}"));
        }
    }
    for (nt_name, nt) in &curr.newtypes {
        if prev.newtypes.get(nt_name) != Some(nt) {
            changed.insert(nt_name.clone());
            causes.insert(nt_name.clone(), format!("{rel_path}::{nt_name}"));
        }
    }
}

struct SliceEvalSetCtx<'a> {
    bindings: &'a [ContractBindingSpec],
    all_sigs: &'a BTreeMap<String, FileSigSummary>,
    changed_syms: &'a BTreeSet<String>,
    sym_causes: &'a BTreeMap<String, String>,
    include_reverse_deps: bool,
}

fn build_eval_file_set(
    targets: &[String],
    ctx: &SliceEvalSetCtx<'_>,
) -> (Vec<String>, BTreeMap<String, Vec<String>>) {
    let mut set: BTreeSet<String> = targets.iter().cloned().collect();
    add_contract_peer_files(ctx.bindings, &mut set);
    let mut induced = BTreeMap::new();
    if ctx.include_reverse_deps && !ctx.changed_syms.is_empty() {
        collect_induced_dependents(ctx, &mut set, &mut induced);
    }
    (set.into_iter().collect(), induced)
}

fn add_contract_peer_files(bindings: &[ContractBindingSpec], set: &mut BTreeSet<String>) {
    for binding in bindings {
        let touches_binding = binding
            .sources
            .iter()
            .any(|s| set.contains(&normalize_workspace_rel(&s.path)));
        if touches_binding {
            for src in &binding.sources {
                set.insert(normalize_workspace_rel(&src.path));
            }
        }
    }
}

fn collect_induced_dependents(
    ctx: &SliceEvalSetCtx<'_>,
    set: &mut BTreeSet<String>,
    induced: &mut BTreeMap<String, Vec<String>>,
) {
    let closure = expand_carrier_closure(ctx.changed_syms, ctx.all_sigs);
    for (path, sig) in ctx.all_sigs {
        if set.contains(path) {
            continue;
        }
        let matched: Vec<String> = sig
            .referenced_external_idents
            .iter()
            .filter(|id| closure.contains(id.as_str()))
            .map(|id| ctx.sym_causes.get(id).cloned().unwrap_or_else(|| id.clone()))
            .collect();
        if !matched.is_empty() {
            set.insert(path.clone());
            induced.insert(path.clone(), matched);
        }
    }
}

fn expand_carrier_closure(
    initial: &BTreeSet<String>,
    all_sigs: &BTreeMap<String, FileSigSummary>,
) -> BTreeSet<String> {
    let mut closure = initial.clone();
    for _ in 0..3 {
        let prev_len = closure.len();
        for sig in all_sigs.values() {
            expand_sig_carriers(sig, &mut closure);
        }
        if closure.len() == prev_len {
            break;
        }
    }
    closure
}

fn expand_sig_carriers(sig: &FileSigSummary, closure: &mut BTreeSet<String>) {
    for (fn_name, ret_ty) in &sig.exported_fn_returns {
        if closure.iter().any(|sym| ret_ty.contains(sym.as_str())) {
            closure.insert(fn_name.clone());
        }
    }
    for (ty_name, fields) in &sig.exported_type_fields {
        let carries = fields
            .values()
            .any(|ft| closure.iter().any(|sym| ft.contains(sym.as_str())));
        if carries {
            closure.insert(ty_name.clone());
        }
    }
}

fn build_workspace_index_from_sigs(
    all_sigs: &BTreeMap<String, FileSigSummary>,
) -> WorkspaceTypeIndex {
    let mut index = WorkspaceTypeIndex::default();
    for sig in all_sigs.values() {
        index.merge_from_sig_summary(sig);
    }
    index
}

fn scan_slice_units(
    repo_root: &Path,
    manifest: &BracesManifest,
    suite: &braces_syntax::LoadedRuleSuite,
    eval_files: &[String],
    ws_index: &WorkspaceTypeIndex,
) -> (ScanReport, Vec<FileSemanticFacts>) {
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
        let Ok(content) = fs::read_to_string(&full) else {
            continue;
        };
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
                workspace_index: Some(ws_index),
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
    (report, facts)
}

fn append_slice_cross_checks(
    manifest: &BracesManifest,
    facts: &[FileSemanticFacts],
    targets: &[String],
    report: &mut ScanReport,
) {
    if manifest.architecture.dag.is_enabled() {
        let mut slice_dag = manifest.architecture.dag.clone();
        slice_dag.enforce_entrypoint_reachability = false;
        if let Ok(dag_rep) = analyze_architecture_dag_with_extra_edges(facts, &slice_dag, &[]) {
            report.findings.extend(dag_rep.findings);
        }
    }
    let target_set: BTreeSet<&str> = targets.iter().map(String::as_str).collect();
    let relevant: Vec<ContractBindingSpec> = manifest
        .contracts
        .bindings
        .iter()
        .filter(|b| {
            b.sources
                .iter()
                .any(|s| target_set.contains(normalize_workspace_rel(&s.path).as_str()))
        })
        .cloned()
        .collect();
    if !relevant.is_empty() {
        let cfg = braces_ir::ContractsConfig { bindings: relevant };
        let rep = verify_contract_bindings(facts, &cfg);
        report.findings.extend(rep.findings);
    }
}

fn slice_baseline_for_files(baseline: &RatchetBaseline, eval_files: &[String]) -> RatchetBaseline {
    let active: BTreeSet<&str> = eval_files.iter().map(String::as_str).collect();
    let mut scoped = baseline.clone();
    scoped.total_test_assertions = 0;
    scoped
        .test_assertion_files
        .retain(|path, _| active.contains(path.as_str()));
    scoped
}

fn annotate_induced_violations(
    violations: &mut [RatchetViolation],
    induced_files: &BTreeMap<String, Vec<String>>,
) {
    for v in violations {
        if let Some(causes) = induced_files.get(&v.file_path) {
            let summary = causes.join(", ");
            v.message = format!("[induced by signature change of `{summary}`] {}", v.message);
        }
    }
}
