use std::fmt::Write as _;
use std::path::Path;

use braces_attest::verify_stage3_integrity;
use braces_ir::{BracesManifest, FindingCategory};
use braces_ratchet::RatchetViolation;
use braces_syntax::{load_rule_suite, sort_report, verify_rule_suite};
use serde_json::{Value, json};

use crate::cli_args::OutputFormat;
use crate::commands::{
    EXIT_ERROR, EXIT_GATE_VIOLATION, EXIT_INDETERMINATE, EXIT_OK, apply_plain_toml_waivers,
    evaluate_ratchet_combined, load_manifest_ok, load_or_empty_baseline,
    report_codegen_tool_statuses, resolve_baseline_path,
};
use crate::pipeline::run_full_pipeline_with_registry;
use crate::provenance::BinaryProvenance;
use crate::slice_eval::{evaluate_slice_files, load_tracked_waivers};
use crate::toolchain::{ToolchainCacheCtx, run_toolchain_gates_cached};

const MAX_DISPLAYED_FAILURES: usize = 12;

/// CLI arguments for `braces gate`.
pub struct GateCliArgs<'a> {
    pub repo_root: &'a Path,
    pub config_opt: Option<&'a Path>,
    pub opts: GateRunOptions,
    pub ci_mode: bool,
    pub emit_receipt: bool,
    pub format: OutputFormat,
}

/// Execution switches for [`evaluate_workspace_gate`].
pub struct GateRunOptions {
    pub run_toolchain: bool,
    pub use_cache: bool,
}

/// Unified single-pass deterministic gate summary (`test-rules` + `check` + `dag` + `contracts` + Stage-3 lock).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateReport {
    pub passed: bool,
    pub indeterminate: bool,
    pub rules_verified: usize,
    pub total_findings: usize,
    pub test_assertions: u32,
    pub stage3_locked_contracts: usize,
    pub failures: Vec<String>,
}

impl GateReport {
    /// Serializes this gate summary into a JSON value for `--format json` and MCP output.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let verdict = if self.passed {
            "pass"
        } else if self.indeterminate {
            "indeterminate"
        } else {
            "fail"
        };
        json!({
            "verdict": verdict,
            "passed": self.passed,
            "indeterminate": self.indeterminate,
            "rules_verified": self.rules_verified,
            "total_findings": self.total_findings,
            "test_assertions": self.test_assertions,
            "stage3_locked_contracts": self.stage3_locked_contracts,
            "failures": self.failures,
            "provenance": BinaryProvenance::current().to_json_value(),
        })
    }
}

/// Executes `braces gate` in a single cached pass.
pub fn cmd_gate(args: &GateCliArgs<'_>) -> u8 {
    let prov = BinaryProvenance::current();
    if args.ci_mode && prov.git_dirty {
        let rules_short = prov.rules_blake3.get(..12).unwrap_or(prov.rules_blake3);
        eprintln!(
            "[braces gate] INDETERMINATE: refusing --ci gate with dirty braces binary ({}, rules={rules_short})",
            prov.git_sha,
        );
        return EXIT_INDETERMINATE;
    }
    let Ok((manifest, base_dir)) = load_manifest_ok(args.repo_root, args.config_opt) else {
        return EXIT_ERROR;
    };
    let opts = GateRunOptions {
        run_toolchain: args.opts.run_toolchain || manifest.toolchain.should_enforce_in_gate(),
        use_cache: !args.ci_mode && args.opts.use_cache,
    };
    match evaluate_workspace_gate(args.repo_root, &manifest, &base_dir, &opts) {
        Ok(report) => finalize_gate_report(&base_dir, &manifest, &report, args),
        Err(msg) => {
            eprintln!("[braces gate] {msg}");
            EXIT_ERROR
        }
    }
}

fn finalize_gate_report(base_dir: &Path, manifest: &BracesManifest, report: &GateReport, args: &GateCliArgs<'_>) -> u8 {
    if args.emit_receipt && report.passed {
        emit_deterministic_gate_receipt(base_dir, manifest, report);
    }
    print_gate_report(report, args.format);
    if report.passed {
        EXIT_OK
    } else if report.indeterminate {
        EXIT_INDETERMINATE
    } else {
        EXIT_GATE_VIOLATION
    }
}

fn compute_gate_assurance_level(
    _manifest: &BracesManifest,
    _report: &GateReport,
) -> braces_ir::AssuranceLevel {
    // Whole-repo gate receipts MUST NOT claim `CodeProved`/`CodeBoundedChecked`
    // from policy config alone without full-scope validated FormalProofReceipt evidence.
    braces_ir::AssuranceLevel::Unverified
}

fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

fn write_receipt_atomic(receipts_dir: &Path, receipt_path: &Path, pretty: &str) {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp_path = receipts_dir.join(format!(".receipt-{}-{nanos}.tmp", std::process::id()));
    let wrote = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, format!("{pretty}\n").as_bytes()));
    if wrote.is_err() || std::fs::rename(&tmp_path, receipt_path).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
}

fn emit_deterministic_gate_receipt(repo_root: &Path, manifest: &BracesManifest, report: &GateReport) {
    let Some(dirs) = braces_sandbox::resolve_git_dirs(repo_root) else {
        return;
    };
    let tree_oid =
        braces_sandbox::capture_worktree_oid(repo_root).unwrap_or_else(|| "no-git".to_string());
    if tree_oid.contains(['/', '\\']) || tree_oid.contains("..") {
        return;
    }
    let braces_dir = dirs.git_dir.join("braces");
    let receipts_dir = braces_dir.join("receipts");
    if is_symlink(&braces_dir) || is_symlink(&receipts_dir) || std::fs::create_dir_all(&receipts_dir).is_err() {
        return;
    }
    let receipt_path = receipts_dir.join(format!("{tree_oid}.json"));
    if is_symlink(&receipt_path) {
        return;
    }
    let assurance = compute_gate_assurance_level(manifest, report);
    let mut sarif_props = std::collections::BTreeMap::new();
    braces_ir::insert_sarif_assurance_level(&mut sarif_props, assurance);
    let body = json!({
        "schema": "braces.gate_receipt.v2",
        "tree_oid": tree_oid,
        "verdict": "pass",
        "assurance_level": assurance.as_str(),
        "rules_verified": report.rules_verified,
        "total_findings": report.total_findings,
        "test_assertions": report.test_assertions,
        "stage3_locked_contracts": report.stage3_locked_contracts,
        "sarif_properties": sarif_props,
        "provenance": BinaryProvenance::current().to_json_value(),
    });
    if let Ok(pretty) = serde_json::to_string_pretty(&body) {
        write_receipt_atomic(&receipts_dir, &receipt_path, &pretty);
    }
}

/// Runs rule self-tests, cached syntactic/semantic/DAG/contract ratchet, optional toolchain, and Stage-3 lock check.
pub fn evaluate_workspace_gate(
    repo_root: &Path,
    manifest: &BracesManifest,
    base_dir: &Path,
    opts: &GateRunOptions,
) -> Result<GateReport, String> {
    let suite = load_rule_suite(repo_root, manifest).map_err(|e| format!("rule load: {e}"))?;
    let rule_rep = verify_rule_suite(&suite);
    let mut failures: Vec<String> = rule_rep
        .failures
        .iter()
        .map(|f| format!("[rule-self-test] `{}`: {}", f.rule_id, f.reason))
        .collect();

    let baseline_path = resolve_baseline_path(base_dir, manifest);
    let baseline = load_or_empty_baseline(&baseline_path)?;
    let mut out = run_full_pipeline_with_registry(repo_root, manifest, opts.use_cache, &suite)?;
    let unavailable_tools =
        append_gate_toolchain_and_waivers(repo_root, base_dir, manifest, opts, &mut out)?;

    let waivers = load_tracked_waivers(base_dir);
    let verdict =
        evaluate_ratchet_combined(base_dir, &baseline, &out.report, manifest, &waivers)?;
    for v in &verdict.violations {
        failures.push(format!(
            "{}:{}: [{}] {}",
            v.file_path, v.line, v.rule_id, v.message
        ));
    }

    if let Some(q) = braces_sandbox::load_quarantine_tombstone(repo_root) {
        failures.push(format!(
            "[quarantine] repository is quarantined after {} consecutive stop-gate failure(s) (epoch={}): {} — run `braces check` until it passes to clear quarantine",
            q.consecutive_failures, q.timestamp_epoch_secs, q.reason
        ));
    }

    let stage3_locked_contracts = check_optional_stage3_lock(repo_root, &mut failures);
    let mut unavailable_tools = unavailable_tools;
    check_workspace_tla_specs(repo_root, manifest, &mut failures, &mut unavailable_tools);
    check_formal_assurance_policies(repo_root, manifest, &out.scanned_rel_paths, &mut failures);
    let mut mut_ctx = MutationGateRunCtx {
        repo_root,
        manifest,
        sources_merkle: &out.sources_merkle_blake3,
        use_cache: opts.use_cache,
    };
    check_configured_mutation_gate(&mut mut_ctx, &mut failures, &mut unavailable_tools);
    let hard_fail = !failures.is_empty();
    let indeterminate = !hard_fail && !unavailable_tools.is_empty();
    failures.extend(unavailable_tools);
    Ok(GateReport {
        passed: failures.is_empty(),
        indeterminate,
        rules_verified: rule_rep.passed,
        total_findings: verdict.total_findings,
        test_assertions: verdict.total_test_assertions,
        stage3_locked_contracts,
        failures,
    })
}

struct MutationGateRunCtx<'a> {
    repo_root: &'a Path,
    manifest: &'a BracesManifest,
    sources_merkle: &'a str,
    use_cache: bool,
}

fn check_configured_mutation_gate(
    run_ctx: &mut MutationGateRunCtx<'_>,
    failures: &mut Vec<String>,
    unavailable_tools: &mut Vec<String>,
) {
    if run_ctx.manifest.mutation.command.is_empty() {
        let configured_report = !run_ctx.manifest.mutation.report_path.trim().is_empty();
        if configured_report
            && braces_mutate::build_production_diff_bundle(
                run_ctx.repo_root,
                &run_ctx.manifest.project.ignores,
                None,
                None,
            )
            .is_ok_and(|b| b.has_any_mutable_ast)
        {
            unavailable_tools.push(
                "[mutation-tool-unavailable] mutation.command is empty while mutation.report_path is configured and mutable production AST changed"
                    .to_string(),
            );
        }
        return;
    }
    let ctx = braces_mutate::MutationExecCtx {
        repo_root: run_ctx.repo_root,
        cfg: &run_ctx.manifest.mutation,
        daemon: &run_ctx.manifest.daemon,
        ignores: &run_ctx.manifest.project.ignores,
        sources_merkle: run_ctx.sources_merkle,
        explicit_diff: None,
        base_ref: None,
        use_cache: run_ctx.use_cache,
    };
    match braces_mutate::run_external_mutation_gate(&ctx) {
        Ok(rep) if rep.passed => {}
        Ok(rep) => failures.push(format!(
            "[mutation-gate] kill_ratio={:.3} < required {:.3} (killed={}, survived={}, no_coverage={}, timed_out={}, suppressed={})",
            rep.kill_ratio,
            run_ctx.manifest.mutation.min_kill_ratio,
            rep.killed,
            rep.survived,
            rep.no_coverage,
            rep.timed_out,
            rep.suppressed
        )),
        Err(braces_mutate::MutateError::UnsafeExecutable(msg)) => {
            unavailable_tools.push(format!("[mutation-tool-unavailable] {msg}"));
        }
        Err(err) => failures.push(format!("[mutation-gate] {err}")),
    }
}

fn check_formal_assurance_policies(
    repo_root: &Path,
    manifest: &BracesManifest,
    scanned_rel_paths: &[String],
    failures: &mut Vec<String>,
) {
    if manifest.formal.policies.is_empty() {
        return;
    }
    let mut candidates = scanned_rel_paths.to_vec();
    let policy_globs: Vec<String> = manifest
        .formal
        .policies
        .iter()
        .map(|p| p.path_glob.clone())
        .collect();
    let policy_matcher = braces_ir::IgnoreMatcher::compile_lossy(&policy_globs);
    collect_extra_proof_files(repo_root, repo_root, &policy_matcher, &mut candidates, failures);
    candidates.sort();
    candidates.dedup();
    failures.extend(braces_formal::evaluate_formal_assurance_policies(
        repo_root,
        &manifest.formal,
        &candidates,
    ));
}

fn collect_extra_proof_files(
    root: &Path,
    dir: &Path,
    policy_matcher: &braces_ir::IgnoreMatcher,
    out: &mut Vec<String>,
    failures: &mut Vec<String>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if ft.is_symlink() {
            if policy_matcher.is_ignored(&rel)
                || matches!(path.extension().and_then(|e| e.to_str()), Some("lean" | "v"))
            {
                failures.push(format!(
                    "[formal-policy] refusing symlink `{rel}` under formal assurance policy"
                ));
            }
            continue;
        }
        if ft.is_dir() && !is_skipped_tla_dir(&entry.file_name()) {
            collect_extra_proof_files(root, &path, policy_matcher, out, failures);
        } else if ft.is_file()
            && matches!(path.extension().and_then(|e| e.to_str()), Some("lean" | "v"))
        {
            out.push(rel);
        }
    }
}

fn check_workspace_tla_specs(
    repo_root: &Path,
    manifest: &BracesManifest,
    failures: &mut Vec<String>,
    unavailable_tools: &mut Vec<String>,
) {
    let mut search_dirs: Vec<std::path::PathBuf> = manifest
        .formal
        .spec_dirs
        .iter()
        .chain(manifest.formal.library_dirs.iter())
        .map(|d| repo_root.join(d))
        .filter(|d| {
            std::fs::symlink_metadata(d).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        })
        .collect();
    search_dirs.sort();
    search_dirs.dedup();

    let toolchain = braces_formal::discover_tlc_toolchain(repo_root, None).ok();
    let mut tla_ctx = TlaGateCtx {
        repo_root,
        search_dirs: &search_dirs,
        sany_ctx: toolchain.as_ref().map(|tc| (tc, manifest.formal.timeout_secs)),
        failures,
        unavailable_tools,
    };
    for spec_dir_rel in &manifest.formal.spec_dirs {
        match resolve_safe_spec_dir(repo_root, spec_dir_rel) {
            Ok(Some(dir)) => walk_gate_tla_dir(&dir, &mut tla_ctx),
            Ok(None) => {}
            Err(msg) => tla_ctx.failures.push(format!("[formal-tla] {msg}")),
        }
    }
}

struct TlaGateCtx<'a> {
    repo_root: &'a Path,
    search_dirs: &'a [std::path::PathBuf],
    sany_ctx: Option<(&'a braces_formal::TlcToolchain, u64)>,
    failures: &'a mut Vec<String>,
    unavailable_tools: &'a mut Vec<String>,
}

fn resolve_safe_spec_dir(repo_root: &Path, rel_str: &str) -> Result<Option<std::path::PathBuf>, String> {
    let rel = Path::new(rel_str);
    if rel.is_absolute()
        || rel
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!("spec_dir `{rel_str}` escapes repository root"));
    }
    let mut cur = repo_root.to_path_buf();
    for comp in rel.components() {
        if let std::path::Component::Normal(seg) = comp {
            cur.push(seg);
            match std::fs::symlink_metadata(&cur) {
                Ok(m) if m.file_type().is_symlink() => {
                    return Err(format!(
                        "refusing symlink in formal spec_dir `{}`",
                        cur.strip_prefix(repo_root).unwrap_or(&cur).display()
                    ));
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(format!("cannot inspect spec_dir `{rel_str}`: {e}")),
            }
        }
    }
    Ok(cur.is_dir().then_some(cur))
}

fn walk_gate_tla_dir(dir: &Path, ctx: &mut TlaGateCtx<'_>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            record_gate_tla_symlink(ctx.repo_root, &path, ctx.failures);
            continue;
        }
        let name = entry.file_name();
        if meta.is_dir() && !is_skipped_tla_dir(&name) {
            walk_gate_tla_dir(&path, ctx);
        } else if path.extension().and_then(|e| e.to_str()) == Some("tla") {
            validate_single_gate_tla_spec(&path, ctx);
        }
    }
}

fn record_gate_tla_symlink(repo_root: &Path, path: &Path, failures: &mut Vec<String>) {
    if path.extension().and_then(|e| e.to_str()) == Some("tla")
        || std::fs::metadata(path).is_ok_and(|m| m.is_dir())
    {
        let rel = path.strip_prefix(repo_root).unwrap_or(path).display();
        failures.push(format!("[formal-tla] refusing symlink `{rel}` under spec_dirs"));
    }
}

fn is_skipped_tla_dir(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .is_some_and(|s| matches!(s, ".git" | "target" | "node_modules" | ".braces"))
}

fn validate_single_gate_tla_spec(tla_path: &Path, ctx: &mut TlaGateCtx<'_>) {
    let rel = tla_path
        .strip_prefix(ctx.repo_root)
        .unwrap_or(tla_path)
        .to_string_lossy()
        .replace('\\', "/");
    if let Err(err) = braces_formal::scan_spec_closure(tla_path, ctx.search_dirs) {
        ctx.failures.push(format!("[formal-tla] {rel}: {err}"));
        return;
    }
    let Some((tc, timeout_secs)) = ctx.sany_ctx else {
        ctx.unavailable_tools.push(format!(
            "[formal-sany-unavailable] `{rel}` present but TLC/SANY toolchain is missing"
        ));
        return;
    };
    let sany = braces_formal::run_sany_check(tla_path, ctx.search_dirs, Some(tc), timeout_secs);
    match sany.status {
        braces_formal::FormalToolStatus::Failed => ctx.failures.push(format!(
            "[formal-sany] {rel}: {}",
            sany.diagnostics.join(" | ")
        )),
        braces_formal::FormalToolStatus::Unavailable => ctx.unavailable_tools.push(format!(
            "[formal-sany-unavailable] {rel}: {}",
            sany.diagnostics.join(" | ")
        )),
        braces_formal::FormalToolStatus::Passed => {}
    }
}

fn append_gate_toolchain_and_waivers(
    repo_root: &Path,
    base_dir: &Path,
    manifest: &BracesManifest,
    opts: &GateRunOptions,
    out: &mut crate::pipeline::PipelineOutput,
) -> Result<Vec<String>, String> {
    let tc_ctx = ToolchainCacheCtx {
        daemon: &manifest.daemon,
        use_cache: opts.use_cache,
        manifest_digest: out.pkg_registry.manifest_digest_blake3(),
        sources_merkle: &out.sources_merkle_blake3,
        scanned_rel_paths: &out.scanned_rel_paths,
        ignores: &manifest.project.ignores,
    };
    let tc_findings =
        run_toolchain_gates_cached(repo_root, &manifest.toolchain, opts.run_toolchain, &tc_ctx)?;
    if !tc_findings.is_empty() {
        out.report.findings.extend(tc_findings);
    }
    let mut unavailable = Vec::new();
    if manifest.external_tools.enabled {
        let ext = braces_semantic::run_external_tools(repo_root, &manifest.external_tools);
        let (failed, unavail) = crate::commands::classify_external_tool_reports(&ext.reports);
        if !failed.is_empty() {
            return Err(format!("external tool execution failed: {}", failed.join("; ")));
        }
        unavailable.extend(unavail);
        out.report.findings.extend(ext.findings);
    }
    if !manifest.contracts.codegen.is_empty() {
        let cg = braces_semantic::verify_codegen_contracts(
            repo_root,
            &manifest.contracts.codegen,
            manifest.external_tools.timeout_secs,
        );
        unavailable.extend(report_codegen_tool_statuses(&cg.tool_statuses));
        out.report.findings.extend(cg.findings);
    }
    apply_plain_toml_waivers(
        repo_root,
        base_dir,
        manifest,
        &out.scanned_rel_paths,
        &mut out.report,
    )?;
    sort_report(&mut out.report);
    Ok(unavailable)
}

/// Evaluates newly introduced ratchet violations scoped to a recently edited path
/// using Tier-2 `SliceLocal` (`< 50ms`) instead of running a full-workspace RTA scan.
pub fn evaluate_edited_file_violations(
    repo_root: &Path,
    manifest: &BracesManifest,
    base_dir: &Path,
    edited_rel: &str,
) -> Result<Vec<String>, String> {
    let edited_norm = normalize_rel_path(edited_rel);
    let res = evaluate_slice_files(
        repo_root,
        manifest,
        base_dir,
        std::slice::from_ref(&edited_norm),
        false,
    )?;
    let hits = res
        .verdict
        .violations
        .into_iter()
        .filter(|v| matches_edited_violation(v, &edited_norm))
        .map(|v| format!("{}:{}: [{}] {}", v.file_path, v.line, v.rule_id, v.message))
        .collect();
    Ok(hits)
}

fn matches_edited_violation(v: &RatchetViolation, edited_norm: &str) -> bool {
    if v.category == FindingCategory::DeadSymbol {
        return false;
    }
    let violation_norm = normalize_rel_path(&v.file_path);
    violation_norm == edited_norm
}

fn normalize_rel_path(path: &str) -> String {
    path.replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

/// Formats a concise, actionable failure summary for `Stop` / `PostTool` hook feedback.
pub fn format_failure_lines(failures: &[String]) -> String {
    let shown: Vec<&str> = failures
        .iter()
        .take(MAX_DISPLAYED_FAILURES)
        .map(String::as_str)
        .collect();
    let mut out = shown.join("\n");
    if failures.len() > MAX_DISPLAYED_FAILURES {
        let extra = failures.len() - MAX_DISPLAYED_FAILURES;
        let _ = write!(out, "\n... and {extra} more violation(s)");
    }
    out
}

fn check_optional_stage3_lock(repo_root: &Path, failures: &mut Vec<String>) -> usize {
    let Some(lock_path) = braces_sandbox::resolve_contracts_lock_path(repo_root) else {
        return 0;
    };
    match verify_stage3_integrity(repo_root, &lock_path) {
        Ok(lock) => lock.contracts.len(),
        Err(err) => {
            failures.push(format!("[stage3-contract-lock] {err}"));
            0
        }
    }
}

fn print_gate_report(report: &GateReport, format: OutputFormat) {
    if format == OutputFormat::Json {
        if let Ok(json) = serde_json::to_string_pretty(&report.to_json_value()) {
            println!("{json}");
        }
        return;
    }
    if report.passed {
        println!(
            "[braces] gate PASS: rules={}, findings={}, test_assertions={}, stage3_locks={}",
            report.rules_verified,
            report.total_findings,
            report.test_assertions,
            report.stage3_locked_contracts
        );
        return;
    }
    for line in &report.failures {
        eprintln!("{line}");
    }
    eprintln!(
        "[braces] gate FAIL: {} blocking violation(s)",
        report.failures.len()
    );
}
