use std::path::Path;

use braces_formal::{
    ApalacheCheckSpec, DiscoveredSpec, FormalToolStatus, ProverDriver, ProverExecCtx, TlcExecCtx,
    TlcRunVerdict, TraceVerifyReport, discover_spec_suite, discover_tlc_toolchain,
    generate_refinement_harnesses, run_apalache_inductive_check, run_prover_driver,
    run_tlc_model_check, scan_spec_closure, verify_spec_trace,
};
use braces_ir::{BracesManifest, FormalProfile, MutationReportFormat, Principal};
use serde_json::json;
use braces_mutate::{
    IngestOptions, MutationExecCtx, MutationReport, ingest_mutation_report,
    project_blind_tdd_summary, run_external_mutation_gate,
};

use crate::cli_args::{FormalAction, MutateAction, OutputFormat};
use crate::commands::{EXIT_ERROR, EXIT_GATE_VIOLATION, EXIT_OK, load_manifest_ok};
use crate::pipeline::run_full_pipeline_default_suite;

pub fn cmd_mutate(action: MutateAction, repo_root: &Path, config_opt: Option<&Path>) -> u8 {
    match action {
        MutateAction::Diff {
            diff_file,
            base,
            no_cache,
        } => {
            let base_opt = (!base.is_empty()).then_some(base.as_str());
            run_mutate_diff(repo_root, config_opt, diff_file.as_deref(), base_opt, !no_cache)
        }
        MutateAction::ImportReport {
            report,
            format,
            min_kill_ratio,
        } => run_mutate_import(repo_root, config_opt, &report, format.into(), min_kill_ratio),
    }
}

fn is_blind_tdd_env() -> bool {
    std::env::var("BRACES_SANDBOX_ROLE")
        .ok()
        .and_then(|r| r.parse::<Principal>().ok())
        == Some(Principal::BlindTester)
}

fn print_role_scoped_mutation(
    report: &MutationReport,
    facts: &[braces_ir::FileSemanticFacts],
) {
    if is_blind_tdd_env() {
        let summary = project_blind_tdd_summary(report, facts);
        if let Ok(json) = serde_json::to_string_pretty(&summary) {
            println!("{json}");
        }
        return;
    }
    if let Ok(json) = serde_json::to_string_pretty(report) {
        println!("{json}");
    }
}

fn report_mutate_error(err: &impl std::fmt::Display) -> u8 {
    if is_blind_tdd_env() {
        eprintln!("[braces mutate] mutation gate failed (details redacted for blind-tdd role)");
    } else {
        eprintln!("[braces mutate] {err}");
    }
    EXIT_ERROR
}

fn run_mutate_import(
    repo_root: &Path,
    config_opt: Option<&Path>,
    report_path: &Path,
    format: MutationReportFormat,
    min_kill_ratio_opt: Option<f64>,
) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    let raw = match braces_ir::read_bounded_regular_file(
        report_path,
        32 * 1024 * 1024,
        "mutation report",
    ) {
        Ok(s) => s,
        Err(e) => return report_mutate_error(&e),
    };
    let min_kill = min_kill_ratio_opt
        .map_or(manifest.mutation.min_kill_ratio, |v| {
            v.max(manifest.mutation.min_kill_ratio)
        });
    let opts = IngestOptions {
        format,
        min_kill_ratio: min_kill,
        hunks: &[],
        require_non_empty_on_mutable_diff: true,
    };
    match ingest_mutation_report(&raw, &opts) {
        Ok(rep) => {
            let facts = if is_blind_tdd_env() {
                run_full_pipeline_default_suite(repo_root, &manifest, true)
                    .map_or_else(|_| Vec::new(), |o| o.facts)
            } else {
                Vec::new()
            };
            print_role_scoped_mutation(&rep, &facts);
            if rep.passed { EXIT_OK } else { EXIT_GATE_VIOLATION }
        }
        Err(err) => report_mutate_error(&err),
    }
}

fn run_mutate_diff(
    repo_root: &Path,
    config_opt: Option<&Path>,
    diff_file: Option<&Path>,
    base: Option<&str>,
    use_cache: bool,
) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    let pipe = match run_full_pipeline_default_suite(repo_root, &manifest, use_cache) {
        Ok(p) => p,
        Err(e) => return report_mutate_error(&e),
    };
    let ctx = MutationExecCtx {
        repo_root,
        cfg: &manifest.mutation,
        daemon: &manifest.daemon,
        ignores: &manifest.project.ignores,
        sources_merkle: &pipe.sources_merkle_blake3,
        explicit_diff: diff_file,
        base_ref: base,
        use_cache,
    };
    match run_external_mutation_gate(&ctx) {
        Ok(rep) => {
            print_role_scoped_mutation(&rep, &pipe.facts);
            if rep.passed { EXIT_OK } else { EXIT_GATE_VIOLATION }
        }
        Err(err) => report_mutate_error(&err),
    }
}

pub fn cmd_formal(action: FormalAction, repo_root: &Path, config_opt: Option<&Path>) -> u8 {
    if is_blind_tdd_env() {
        eprintln!("[braces formal] formal verification commands are denied under `blind-tdd` role");
        return EXIT_ERROR;
    }
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    dispatch_formal_action(action, repo_root, &manifest)
}

fn dispatch_formal_action(action: FormalAction, repo_root: &Path, manifest: &BracesManifest) -> u8 {
    match action {
        FormalAction::Inspect { spec } => run_formal_inspect(repo_root, manifest, spec.as_deref()),
        FormalAction::Check { spec, profile, tlc_jar, no_cache } => {
            let prof = profile.map_or(manifest.formal.default_profile, Into::into);
            let args = FormalRunArgs { spec: spec.as_deref(), profile: prof, tlc_jar: tlc_jar.as_deref(), use_cache: !no_cache };
            run_formal_check(repo_root, manifest, &args)
        }
        FormalAction::Test { spec, tlc_jar, no_cache } => {
            let args = FormalRunArgs { spec: spec.as_deref(), profile: manifest.formal.default_profile, tlc_jar: tlc_jar.as_deref(), use_cache: !no_cache };
            run_formal_test(repo_root, manifest, &args)
        }
        FormalAction::VerifyTraces { spec, traces, tlc_jar, no_cache } => {
            let args = FormalRunArgs { spec: spec.as_deref(), profile: FormalProfile::Smoke, tlc_jar: tlc_jar.as_deref(), use_cache: !no_cache };
            run_formal_verify_traces(repo_root, manifest, &args, traces.as_deref())
        }
        FormalAction::GenHarness { out, format } => run_formal_gen_harness(repo_root, out.as_deref(), format),
        FormalAction::Apalache { spec, init, next, ind_inv, expected_sha256 } => {
            let params = ApalacheCliParams { init: &init, next: &next, ind_inv: &ind_inv, expected_sha256: expected_sha256.as_deref() };
            run_formal_apalache(repo_root, manifest, &spec, &params)
        }
        FormalAction::Verify { driver, target, proof, format } => {
            let ctx = ProverExecCtx { repo_root, formal_cfg: &manifest.formal, target_path: &target, proof_path: proof.as_deref() };
            run_formal_verify(driver.into(), &ctx, format)
        }
    }
}

fn run_formal_verify(driver: ProverDriver, ctx: &ProverExecCtx<'_>, format: OutputFormat) -> u8 {
    match run_prover_driver(driver, ctx) {
        Ok(receipt) => {
            print_formal_verify_receipt(&receipt, format);
            match receipt.status.as_str() {
                "passed" => EXIT_OK,
                "unavailable" => crate::commands::EXIT_INDETERMINATE,
                _ => EXIT_GATE_VIOLATION,
            }
        }
        Err(e) => {
            eprintln!("[braces formal verify] {e}");
            EXIT_ERROR
        }
    }
}

fn print_formal_verify_receipt(receipt: &braces_ir::FormalProofReceipt, format: OutputFormat) {
    if format == OutputFormat::Json {
        if let Ok(json) = serde_json::to_string_pretty(receipt) {
            println!("{json}");
        }
        return;
    }
    println!(
        "[braces formal verify] driver={} target={} status={} assurance={}",
        receipt.driver,
        receipt.target_path,
        receipt.status,
        receipt.granted_assurance.as_str()
    );
    for reason in &receipt.rejection_reasons {
        eprintln!("[braces formal verify] {reason}");
    }
}

struct ApalacheCliParams<'a> {
    init: &'a str,
    next: &'a str,
    ind_inv: &'a str,
    expected_sha256: Option<&'a str>,
}

fn run_formal_gen_harness(repo_root: &Path, out_dir: Option<&Path>, format: OutputFormat) -> u8 {
    match generate_refinement_harnesses(repo_root, out_dir) {
        Ok(report) => {
            if format == OutputFormat::Json {
                if let Ok(json) = serde_json::to_string_pretty(&report) {
                    println!("{json}");
                }
            } else {
                for h in &report.generated {
                    println!(
                        "// === {} ({}, {}) ===\n{}",
                        h.suggested_filename, h.target_lang, h.source_file, h.content
                    );
                }
                eprintln!(
                    "[braces formal gen-harness] generated={} written={}",
                    report.generated.len(),
                    report.written_files.len()
                );
            }
            EXIT_OK
        }
        Err(e) => {
            eprintln!("[braces formal gen-harness] {e}");
            EXIT_ERROR
        }
    }
}

fn run_formal_apalache(
    repo_root: &Path,
    manifest: &BracesManifest,
    spec_path: &Path,
    params: &ApalacheCliParams<'_>,
) -> u8 {
    let resolved = match super::codemod_verify::validate_spec_path_inside_repo(repo_root, spec_path) {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("[braces formal apalache] {msg}");
            return EXIT_ERROR;
        }
    };
    let check_spec = ApalacheCheckSpec {
        spec_path: &resolved,
        init: params.init,
        next: params.next,
        ind_inv: params.ind_inv,
        expected_sha256: params.expected_sha256,
        timeout_secs: manifest.formal.timeout_secs,
    };
    match run_apalache_inductive_check(&check_spec) {
        Ok(report) => {
            if let Ok(json) = serde_json::to_string_pretty(&report) {
                println!("{json}");
            }
            match report.status {
                FormalToolStatus::Passed => EXIT_OK,
                FormalToolStatus::Failed => EXIT_GATE_VIOLATION,
                FormalToolStatus::Unavailable => crate::commands::EXIT_INDETERMINATE,
            }
        }
        Err(e) => {
            eprintln!("[braces formal apalache] {e}");
            EXIT_ERROR
        }
    }
}

pub(crate) struct FormalRunArgs<'a> {
    pub spec: Option<&'a str>,
    pub profile: FormalProfile,
    pub tlc_jar: Option<&'a Path>,
    pub use_cache: bool,
}

fn filter_specs<'a>(
    specs: &'a [DiscoveredSpec],
    spec_filter: Option<&str>,
) -> Vec<&'a DiscoveredSpec> {
    match spec_filter {
        Some(name) => specs
            .iter()
            .filter(|s| s.module_name.eq_ignore_ascii_case(name))
            .collect(),
        None => specs.iter().collect(),
    }
}

fn run_formal_inspect(
    repo_root: &Path,
    manifest: &BracesManifest,
    spec_filter: Option<&str>,
) -> u8 {
    let suite = match discover_spec_suite(repo_root, &manifest.formal) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[braces formal] {e}");
            return EXIT_ERROR;
        }
    };
    let selected = filter_specs(&suite.specs, spec_filter);
    if let Some(name) = spec_filter
        && selected.is_empty()
    {
        eprintln!("[braces formal] requested TLA+ spec `{name}` not found");
        return EXIT_ERROR;
    }
    let mut items = Vec::with_capacity(selected.len());
    for spec in selected {
        let closure = match scan_spec_closure(&spec.tla_path, &suite.search_dirs) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[braces formal] {e}");
                return EXIT_ERROR;
            }
        };
        if let Err(e) = validate_spec_cfgs(spec) {
            eprintln!("[braces formal] {e}");
            return EXIT_ERROR;
        }
        items.push(json!({
            "module_name": spec.module_name,
            "tla_path": spec.tla_path,
            "closure_blake3": closure.closure_blake3,
            "variables": closure.variables,
            "constants": closure.constants,
            "has_smoke_cfg": spec.smoke_cfg.is_some(),
            "has_deep_cfg": spec.deep_cfg.is_some(),
            "test_cfgs_count": spec.test_cfgs.len(),
            "trace_files_count": spec.trace_files.len(),
        }));
    }
    let tc_status = discover_tlc_toolchain(repo_root, None).map_or_else(
        |e| json!({ "available": false, "reason": e.to_string() }),
        |t| json!({ "available": true, "tlc_jar": t.tlc_jar, "community_jar": t.community_jar, "toolchain_blake3": t.toolchain_blake3 }),
    );
    let payload = json!({ "toolchain": tc_status, "specs": items });
    if let Ok(pretty) = serde_json::to_string_pretty(&payload) {
        println!("{pretty}");
    }
    EXIT_OK
}

fn validate_spec_cfgs(spec: &braces_formal::DiscoveredSpec) -> Result<(), String> {
    for cfg_path in [spec.smoke_cfg.as_deref(), spec.deep_cfg.as_deref()]
        .into_iter()
        .flatten()
    {
        let raw = braces_ir::read_bounded_regular_file(cfg_path, 2 * 1024 * 1024, "TLA+ cfg")
            .map_err(|e| format!("failed to read `{}`: {e}", cfg_path.display()))?;
        braces_formal::parse_cfg_metadata(&raw)
            .map_err(|e| format!("invalid `.cfg` `{}`: {e}", cfg_path.display()))?;
    }
    Ok(())
}

fn run_formal_check(
    repo_root: &Path,
    manifest: &BracesManifest,
    args: &FormalRunArgs<'_>,
) -> u8 {
    match execute_formal_check(repo_root, manifest, args) {
        Ok((passed, verdicts)) => {
            let body = json!({ "passed": passed, "verdicts": verdicts });
            if let Ok(pretty) = serde_json::to_string_pretty(&body) {
                println!("{pretty}");
            }
            if passed { EXIT_OK } else { EXIT_GATE_VIOLATION }
        }
        Err(msg) => {
            eprintln!("[braces formal] {msg}");
            EXIT_ERROR
        }
    }
}

fn execute_formal_check(
    repo_root: &Path,
    manifest: &BracesManifest,
    args: &FormalRunArgs<'_>,
) -> Result<(bool, Vec<TlcRunVerdict>), String> {
    let suite = discover_spec_suite(repo_root, &manifest.formal).map_err(|e| e.to_string())?;
    let selected = resolve_selected_specs(&suite, args.spec)?;
    if selected.is_empty() {
        return Ok((true, Vec::new()));
    }
    let tc = discover_tlc_toolchain(repo_root, args.tlc_jar).map_err(|e| e.to_string())?;
    let ctx = TlcExecCtx {
        repo_root,
        formal_cfg: &manifest.formal,
        daemon_cfg: &manifest.daemon,
        toolchain: &tc,
        search_dirs: &suite.search_dirs,
        profile: args.profile,
        use_cache: args.use_cache,
    };
    let mut verdicts = Vec::new();
    for spec in selected {
        let cfg_opt = select_primary_cfg(spec, args.profile);
        if let Some(cfg_path) = cfg_opt {
            let v = run_tlc_model_check(&ctx, spec, cfg_path).map_err(|e| e.to_string())?;
            verdicts.push(v);
        }
    }
    if verdicts.is_empty() {
        return Err("discovered TLA+ specs produced 0 model checks (missing `.cfg`)".to_string());
    }
    let passed = verdicts.iter().all(|v| v.passed);
    Ok((passed, verdicts))
}

fn resolve_selected_specs<'a>(
    suite: &'a braces_formal::DiscoveredSpecSuite,
    spec_filter: Option<&str>,
) -> Result<Vec<&'a DiscoveredSpec>, String> {
    let selected = filter_specs(&suite.specs, spec_filter);
    if let Some(name) = spec_filter
        && selected.is_empty()
    {
        return Err(format!("requested TLA+ spec `{name}` not found"));
    }
    if selected.is_empty() && suite.raw_tla_count > 0 {
        return Err(format!(
            "found {} `.tla` file(s) under `spec_dirs` but none have paired `.cfg` / `tests/` / `traces/`",
            suite.raw_tla_count
        ));
    }
    Ok(selected)
}

fn select_primary_cfg(spec: &DiscoveredSpec, profile: FormalProfile) -> Option<&Path> {
    match profile {
        FormalProfile::Deep => spec.deep_cfg.as_deref().or(spec.smoke_cfg.as_deref()),
        FormalProfile::Smoke => spec.smoke_cfg.as_deref().or(spec.deep_cfg.as_deref()),
    }
}

pub(crate) fn execute_formal_test_suite(
    repo_root: &Path,
    manifest: &BracesManifest,
    args: &FormalRunArgs<'_>,
) -> Result<(bool, serde_json::Value), String> {
    let suite = discover_spec_suite(repo_root, &manifest.formal).map_err(|e| e.to_string())?;
    let selected = resolve_selected_specs(&suite, args.spec)?;
    if selected.is_empty() {
        return Ok((
            true,
            json!({ "passed": true, "model_verdicts": [], "trace_reports": [] }),
        ));
    }
    let tc = discover_tlc_toolchain(repo_root, args.tlc_jar).map_err(|e| e.to_string())?;
    let ctx = TlcExecCtx {
        repo_root,
        formal_cfg: &manifest.formal,
        daemon_cfg: &manifest.daemon,
        toolchain: &tc,
        search_dirs: &suite.search_dirs,
        profile: args.profile,
        use_cache: args.use_cache,
    };
    let (model_verdicts, trace_reports) = run_suite_models_and_traces(&ctx, &selected)?;
    if model_verdicts.is_empty() && trace_reports.is_empty() {
        return Err("discovered TLA+ specs produced 0 model checks and 0 trace checks".to_string());
    }
    let passed = model_verdicts.iter().all(|v| v.passed) && trace_reports.iter().all(|t| t.passed);
    Ok((
        passed,
        json!({
            "passed": passed,
            "model_verdicts": model_verdicts,
            "trace_reports": trace_reports,
        }),
    ))
}

fn run_suite_models_and_traces(
    ctx: &TlcExecCtx<'_>,
    selected: &[&DiscoveredSpec],
) -> Result<(Vec<TlcRunVerdict>, Vec<TraceVerifyReport>), String> {
    let mut models = Vec::new();
    let mut traces = Vec::new();
    for spec in selected {
        if let Some(primary) = select_primary_cfg(spec, ctx.profile) {
            models.push(run_tlc_model_check(ctx, spec, primary).map_err(|e| e.to_string())?);
        }
        for test_cfg in &spec.test_cfgs {
            models.push(run_tlc_model_check(ctx, spec, test_cfg).map_err(|e| e.to_string())?);
        }
        for trace_file in &spec.trace_files {
            traces.push(verify_spec_trace(ctx, spec, trace_file).map_err(|e| e.to_string())?);
        }
    }
    Ok((models, traces))
}

fn run_formal_test(
    repo_root: &Path,
    manifest: &BracesManifest,
    args: &FormalRunArgs<'_>,
) -> u8 {
    match execute_formal_test_suite(repo_root, manifest, args) {
        Ok((passed, payload)) => {
            if let Ok(pretty) = serde_json::to_string_pretty(&payload) {
                println!("{pretty}");
            }
            if passed { EXIT_OK } else { EXIT_GATE_VIOLATION }
        }
        Err(msg) => {
            eprintln!("[braces formal] {msg}");
            EXIT_ERROR
        }
    }
}

fn run_formal_verify_traces(
    repo_root: &Path,
    manifest: &BracesManifest,
    args: &FormalRunArgs<'_>,
    explicit_trace: Option<&Path>,
) -> u8 {
    match execute_formal_verify_traces(repo_root, manifest, args, explicit_trace) {
        Ok((passed, body)) => {
            if let Ok(pretty) = serde_json::to_string_pretty(&body) {
                println!("{pretty}");
            }
            if passed { EXIT_OK } else { EXIT_GATE_VIOLATION }
        }
        Err(msg) => {
            eprintln!("[braces formal] {msg}");
            EXIT_ERROR
        }
    }
}

fn execute_formal_verify_traces(
    repo_root: &Path,
    manifest: &BracesManifest,
    args: &FormalRunArgs<'_>,
    explicit_trace: Option<&Path>,
) -> Result<(bool, serde_json::Value), String> {
    let suite = discover_spec_suite(repo_root, &manifest.formal).map_err(|e| e.to_string())?;
    let selected = filter_specs(&suite.specs, args.spec);
    if selected.is_empty() {
        return Err("no matching TLA+ specification discovered".to_string());
    }
    let tc = discover_tlc_toolchain(repo_root, args.tlc_jar).map_err(|e| e.to_string())?;
    let ctx = TlcExecCtx {
        repo_root,
        formal_cfg: &manifest.formal,
        daemon_cfg: &manifest.daemon,
        toolchain: &tc,
        search_dirs: &suite.search_dirs,
        profile: FormalProfile::Smoke,
        use_cache: args.use_cache,
    };
    let reports = collect_trace_reports(&ctx, &selected, explicit_trace)?;
    let passed = !reports.is_empty() && reports.iter().all(|r| r.passed);
    Ok((passed, json!({ "passed": passed, "reports": reports })))
}

fn collect_trace_reports(
    ctx: &TlcExecCtx<'_>,
    selected: &[&DiscoveredSpec],
    explicit_trace: Option<&Path>,
) -> Result<Vec<TraceVerifyReport>, String> {
    let mut reports = Vec::new();
    if let Some(trace_path) = explicit_trace {
        if selected.len() > 1 {
            return Err(
                "multiple TLA+ specs discovered; pass `--spec <ModuleName>` with `--traces`"
                    .to_string(),
            );
        }
        let Some(spec) = selected.first() else {
            return Err("no spec found for trace verification".to_string());
        };
        reports.push(verify_spec_trace(ctx, spec, trace_path).map_err(|e| e.to_string())?);
        return Ok(reports);
    }
    for spec in selected {
        for trace_path in &spec.trace_files {
            reports.push(verify_spec_trace(ctx, spec, trace_path).map_err(|e| e.to_string())?);
        }
    }
    Ok(reports)
}
