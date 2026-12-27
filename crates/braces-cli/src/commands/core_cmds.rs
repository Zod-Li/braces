use std::fs;
use std::path::{Path, PathBuf};

use braces_ir::{BracesManifest, ScanReport, generate_manifest_json_schema, to_sarif_json};
use braces_ratchet::RatchetVerdict;
use braces_semantic::{
    DagReport, analyze_architecture_dag_with_extra_edges, run_external_tools,
    verify_codegen_contracts,
};
use braces_syntax::{LoadedRuleSuite, load_rule_suite, sort_report, verify_rule_suite};

use crate::cli_args::OutputFormat;
use crate::commands::{
    EXIT_ERROR, EXIT_GATE_VIOLATION, EXIT_OK, apply_plain_toml_waivers,
    check_external_tool_reports, evaluate_ratchet_combined, load_manifest_ok,
    load_or_empty_baseline, report_codegen_tool_statuses, resolve_baseline_path,
};
use crate::pipeline::{
    PipelineOutput, merge_external_sarif, run_full_pipeline, run_full_pipeline_default_suite,
    run_full_pipeline_with_registry,
};
use crate::slice_eval::{evaluate_slice_files, load_tracked_waivers};
use crate::toolchain::{ToolchainCacheCtx, run_toolchain_gates_cached};
use crate::workspace_root::{matches_rel_filters, resolve_workspace};

pub struct ScanCliArgs<'a> {
    pub root_opt: Option<&'a Path>,
    pub paths: &'a [PathBuf],
    pub config_opt: Option<&'a Path>,
    pub sarif_opt: Option<&'a Path>,
    pub import_sarif: &'a [PathBuf],
    pub format: OutputFormat,
    pub use_cache: bool,
}

pub struct CheckCliArgs<'a> {
    pub root_opt: Option<&'a Path>,
    pub paths: &'a [PathBuf],
    pub config_opt: Option<&'a Path>,
    pub sarif_opt: Option<&'a Path>,
    pub import_sarif: &'a [PathBuf],
    pub run_toolchain: bool,
    pub slice_mode: bool,
    pub format: OutputFormat,
    pub use_cache: bool,
}

pub fn cmd_schema(out: Option<&Path>) -> u8 {
    let Ok(schema_json) = generate_manifest_json_schema() else {
        eprintln!("[braces] error generating manifest schema");
        return EXIT_ERROR;
    };
    if let Some(target) = out {
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
            && let Err(err) = fs::create_dir_all(parent)
        {
            eprintln!("[braces] failed to create parent directory: {err}");
            return EXIT_ERROR;
        }
        if let Err(err) = fs::write(target, format!("{schema_json}\n")) {
            eprintln!("[braces] failed to write schema: {err}");
            return EXIT_ERROR;
        }
        println!("wrote manifest schema to {}", target.display());
    } else {
        println!("{schema_json}");
    }
    EXIT_OK
}

pub fn cmd_test_rules(repo_root: &Path, config_opt: Option<&Path>) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    let Ok(suite) = load_rule_suite(repo_root, &manifest)
        .map_err(|e| eprintln!("[braces] failed to load rules: {e}"))
    else {
        return EXIT_ERROR;
    };
    let report = verify_rule_suite(&suite);
    if report.is_ok() {
        println!(
            "[braces] test-rules PASS: {}/{} rules verified",
            report.passed, report.total_rules
        );
        EXIT_OK
    } else {
        for fail in &report.failures {
            eprintln!("[braces] FAIL `{}`: {}", fail.rule_id, fail.reason);
        }
        EXIT_GATE_VIOLATION
    }
}

pub fn cmd_scan(args: &ScanCliArgs<'_>) -> u8 {
    let Ok(ws) = resolve_workspace(args.root_opt, args.paths, args.config_opt)
        .map_err(|m| eprintln!("[braces] {m}"))
    else {
        return EXIT_ERROR;
    };
    let Ok((mut report, _)) = run_full_pipeline(&ws.root, &ws.manifest, args.use_cache)
        .map_err(|m| eprintln!("[braces] scan failed: {m}"))
    else {
        return EXIT_ERROR;
    };
    if let Err(msg) = merge_external_sarif(args.import_sarif, &mut report) {
        eprintln!("[braces] {msg}");
        return EXIT_ERROR;
    }
    if !ws.rel_filters.is_empty() {
        report
            .findings
            .retain(|f| matches_rel_filters(&f.file_path, &ws.rel_filters));
    }
    if let Err(code) = maybe_write_sarif(&report, args.sarif_opt) {
        return code;
    }
    print_scan_report(&report, args.format);
    EXIT_OK
}

pub fn cmd_check(args: &CheckCliArgs<'_>) -> u8 {
    let Ok(ws) = resolve_workspace(args.root_opt, args.paths, args.config_opt)
        .map_err(|m| eprintln!("[braces] {m}"))
    else {
        return EXIT_ERROR;
    };
    if args.slice_mode && !ws.rel_filters.is_empty() {
        return run_slice_check(&ws, args.format);
    }
    let Ok(suite) = load_and_verify_rules(&ws.root, &ws.manifest) else {
        return EXIT_GATE_VIOLATION;
    };
    let baseline_path = resolve_baseline_path(&ws.base_dir, &ws.manifest);
    let Ok(baseline) = load_or_empty_baseline(&baseline_path).map_err(|m| eprintln!("[braces] {m}"))
    else {
        return EXIT_ERROR;
    };
    let waivers = load_tracked_waivers(&ws.base_dir);
    let Ok(mut out) =
        run_full_pipeline_with_registry(&ws.root, &ws.manifest, args.use_cache, &suite)
            .map_err(|m| eprintln!("[braces] scan failed: {m}"))
    else {
        return EXIT_ERROR;
    };
    if let Err(code) = fold_check_externals(&ws.root, args, &ws.manifest, &mut out) {
        return code;
    }
    if let Err(msg) = apply_plain_toml_waivers(
        &ws.root,
        &ws.base_dir,
        &ws.manifest,
        &out.scanned_rel_paths,
        &mut out.report,
    ) {
        eprintln!("[braces] {msg}");
        return EXIT_ERROR;
    }
    sort_report(&mut out.report);
    if let Err(code) = maybe_write_sarif(&out.report, args.sarif_opt) {
        return code;
    }
    match evaluate_ratchet_combined(
        &ws.base_dir,
        &baseline,
        &out.report,
        &ws.manifest,
        &waivers,
    ) {
        Ok(verdict) => finalize_check_verdict(&ws, verdict, args.format),
        Err(err) => {
            eprintln!("[braces] {err}");
            EXIT_ERROR
        }
    }
}

fn finalize_check_verdict(
    ws: &crate::workspace_root::ResolvedWorkspace,
    mut verdict: RatchetVerdict,
    format: OutputFormat,
) -> u8 {
    if !ws.rel_filters.is_empty() {
        verdict
            .violations
            .retain(|v| matches_rel_filters(&v.file_path, &ws.rel_filters));
        verdict.passed = verdict.violations.is_empty();
    }
    print_verdict(&verdict, format);
    if !verdict.passed {
        return EXIT_GATE_VIOLATION;
    }
    if ws.rel_filters.is_empty() {
        let _ = braces_sandbox::clear_quarantine_tombstone(&ws.root);
    }
    EXIT_OK
}

fn run_slice_check(ws: &crate::workspace_root::ResolvedWorkspace, format: OutputFormat) -> u8 {
    match evaluate_slice_files(&ws.root, &ws.manifest, &ws.base_dir, &ws.rel_filters, true) {
        Ok(res) => {
            if format == OutputFormat::Text {
                eprintln!(
                    "[braces slice] files={} induced={} early_cutoff={} duration={}ms",
                    res.eval_files.len(),
                    res.induced_files.len(),
                    res.early_cutoff_hit,
                    res.duration_ms
                );
            }
            print_verdict(&res.verdict, format);
            if res.verdict.passed {
                EXIT_OK
            } else {
                EXIT_GATE_VIOLATION
            }
        }
        Err(msg) => {
            eprintln!("[braces] slice check failed: {msg}");
            EXIT_ERROR
        }
    }
}

fn fold_check_externals(
    repo_root: &Path,
    args: &CheckCliArgs<'_>,
    manifest: &BracesManifest,
    out: &mut PipelineOutput,
) -> Result<(), u8> {
    merge_external_sarif(args.import_sarif, &mut out.report).map_err(|m| {
        eprintln!("[braces] {m}");
        EXIT_ERROR
    })?;
    let should_run_tc = args.run_toolchain || manifest.toolchain.should_enforce_in_check();
    let tc_ctx = ToolchainCacheCtx {
        daemon: &manifest.daemon,
        use_cache: args.use_cache,
        manifest_digest: out.pkg_registry.manifest_digest_blake3(),
        sources_merkle: &out.sources_merkle_blake3,
        scanned_rel_paths: &out.scanned_rel_paths,
        ignores: &manifest.project.ignores,
    };
    let tc_findings =
        run_toolchain_gates_cached(repo_root, &manifest.toolchain, should_run_tc, &tc_ctx)
            .map_err(|m| {
                eprintln!("[braces] toolchain gate error: {m}");
                EXIT_ERROR
            })?;
    if !tc_findings.is_empty() {
        out.report.findings.extend(tc_findings);
    }
    if manifest.external_tools.enabled {
        let ext = run_external_tools(repo_root, &manifest.external_tools);
        check_external_tool_reports(&ext.reports).map_err(|(code, m)| {
            eprintln!("[braces] {m}");
            code
        })?;
        if !ext.findings.is_empty() {
            out.report.findings.extend(ext.findings);
        }
    }
    sort_report(&mut out.report);
    Ok(())
}

pub fn cmd_dag(
    root_opt: Option<&Path>,
    paths: &[PathBuf],
    config_opt: Option<&Path>,
    format: OutputFormat,
    use_cache: bool,
) -> u8 {
    let Ok(ws) = resolve_workspace(root_opt, paths, config_opt)
        .map_err(|m| eprintln!("[braces] {m}"))
    else {
        return EXIT_ERROR;
    };
    let Ok(out) = run_full_pipeline_default_suite(&ws.root, &ws.manifest, use_cache)
        .map_err(|m| eprintln!("[braces] dag scan failed: {m}"))
    else {
        return EXIT_ERROR;
    };
    let mut rep = if let Some(existing) = out.dag_report {
        existing
    } else {
        let mut cfg = ws.manifest.architecture.dag;
        if cfg.enabled.is_none() {
            cfg.enabled = Some(true);
        }
        let Ok(computed) = analyze_architecture_dag_with_extra_edges(
            &out.facts,
            &cfg,
            out.pkg_registry.manifest_edges(),
        )
        .map_err(|e| eprintln!("[braces] dag evaluation failed: {e}")) else {
            return EXIT_ERROR;
        };
        computed
    };
    if !ws.rel_filters.is_empty() {
        rep.findings
            .retain(|f| matches_rel_filters(&f.file_path, &ws.rel_filters));
    }
    print_dag_report(&rep, format);
    if rep.findings.is_empty() {
        EXIT_OK
    } else {
        EXIT_GATE_VIOLATION
    }
}

fn print_dag_report(rep: &DagReport, format: OutputFormat) {
    if format == OutputFormat::Json {
        if let Ok(json) = serde_json::to_string_pretty(&rep.findings) {
            println!("{json}");
        }
        return;
    }
    println!(
        "[braces] dag: edges={}, cycles={}, dead_symbols={}, findings={}",
        rep.edges_count,
        rep.cycle_count,
        rep.dead_symbols_count,
        rep.findings.len()
    );
    for f in &rep.findings {
        eprintln!(
            "{}:{}: [{}] {}",
            f.file_path, f.span.start_line, f.rule_id, f.message
        );
    }
}

pub fn cmd_contracts(
    root_opt: Option<&Path>,
    paths: &[PathBuf],
    config_opt: Option<&Path>,
    format: OutputFormat,
    _use_cache: bool,
) -> u8 {
    let Ok(ws) = resolve_workspace(root_opt, paths, config_opt)
        .map_err(|m| eprintln!("[braces] {m}"))
    else {
        return EXIT_ERROR;
    };
    let mut findings = Vec::new();
    let mut checked_bindings = 0usize;
    let mut unavailable_codegen = Vec::new();
    if !ws.manifest.contracts.codegen.is_empty() {
        let cg = verify_codegen_contracts(
            &ws.root,
            &ws.manifest.contracts.codegen,
            ws.manifest.external_tools.timeout_secs,
        );
        unavailable_codegen = report_codegen_tool_statuses(&cg.tool_statuses);
        checked_bindings = cg.checked_specs;
        findings = cg.findings;
    }
    if !ws.rel_filters.is_empty() {
        findings.retain(|f| matches_rel_filters(&f.file_path, &ws.rel_filters));
    }
    if format == OutputFormat::Json {
        if let Ok(json) = serde_json::to_string_pretty(&findings) {
            println!("{json}");
        }
    } else {
        println!(
            "[braces] contracts: bindings={checked_bindings}, findings={}",
            findings.len()
        );
        for f in &findings {
            eprintln!(
                "{}:{}: [{}] {}",
                f.file_path, f.span.start_line, f.rule_id, f.message
            );
        }
    }
    if !findings.is_empty() {
        EXIT_GATE_VIOLATION
    } else if !unavailable_codegen.is_empty() {
        crate::commands::EXIT_INDETERMINATE
    } else {
        EXIT_OK
    }
}

fn load_and_verify_rules(
    repo_root: &Path,
    manifest: &BracesManifest,
) -> Result<LoadedRuleSuite, u8> {
    let suite = load_rule_suite(repo_root, manifest).map_err(|e| {
        eprintln!("[braces] failed to load rules: {e}");
        EXIT_ERROR
    })?;
    let rep = verify_rule_suite(&suite);
    if rep.is_ok() {
        return Ok(suite);
    }
    for fail in &rep.failures {
        eprintln!(
            "[braces] rule self-test FAIL `{}`: {}",
            fail.rule_id, fail.reason
        );
    }
    Err(EXIT_GATE_VIOLATION)
}

fn maybe_write_sarif(report: &ScanReport, sarif_opt: Option<&Path>) -> Result<(), u8> {
    let Some(path) = sarif_opt else {
        return Ok(());
    };
    let sarif = to_sarif_json(report).map_err(|e| {
        eprintln!("[braces] SARIF error: {e}");
        EXIT_ERROR
    })?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|_| EXIT_ERROR)?;
    }
    fs::write(path, format!("{sarif}\n")).map_err(|_| EXIT_ERROR)?;
    Ok(())
}

fn print_scan_report(report: &ScanReport, format: OutputFormat) {
    if format == OutputFormat::Json {
        if let Ok(json) = serde_json::to_string_pretty(report) {
            println!("{json}");
        }
        return;
    }
    println!(
        "[braces] scanned {} files in {}ms (cache hits={}, misses={}): findings={}, entropy_files={}, test_files={}",
        report.scanned_files_count,
        report.duration_ms,
        report.cache_hits,
        report.cache_misses,
        report.findings.len(),
        report.file_entropy.len(),
        report.test_assertions.len()
    );
    for f in &report.findings {
        println!(
            "{}:{}:{}: [{}] {}: {}",
            f.file_path,
            f.span.start_line,
            f.span.start_col,
            f.rule_id,
            f.fingerprint.symbol_qualname,
            f.message
        );
        if let Some(desc) = &f.description {
            println!("  why: {desc}");
        }
    }
}

fn print_verdict(verdict: &RatchetVerdict, format: OutputFormat) {
    if format == OutputFormat::Json {
        if let Ok(json) = serde_json::to_string_pretty(verdict) {
            println!("{json}");
        }
        return;
    }
    if verdict.passed {
        println!(
            "[braces] check PASS: 0 ratchet violations (scanned findings={}, test_assertions={})",
            verdict.total_findings, verdict.total_test_assertions
        );
        return;
    }
    for v in &verdict.violations {
        eprintln!("{}:{}: [{}] {}", v.file_path, v.line, v.rule_id, v.message);
        if let Some(desc) = &v.description {
            eprintln!("  why: {desc}");
        }
    }
    eprintln!(
        "[braces] check FAIL: {} ratchet violation(s)",
        verdict.violations.len()
    );
}
