use std::fmt::Write as _;
use std::path::Path;

use braces_attest::verify_stage3_integrity;
use braces_ir::{BracesManifest, ContractBindingSpec, FindingCategory};
use braces_ratchet::{RatchetViolation, evaluate_ratchet_with_waivers};
use braces_syntax::{load_rule_suite, sort_report, verify_rule_suite};
use serde_json::{Value, json};

use crate::cli_args::OutputFormat;
use crate::commands::{
    EXIT_ERROR, EXIT_GATE_VIOLATION, EXIT_INDETERMINATE, EXIT_OK, load_manifest_ok,
    load_or_empty_baseline, resolve_baseline_path,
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
        json!({
            "verdict": if self.passed { "pass" } else { "fail" },
            "passed": self.passed,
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
        eprintln!(
            "[braces gate] INDETERMINATE: refusing --ci gate with dirty braces binary ({}, rules={})",
            prov.git_sha,
            &prov.rules_blake3[..12.min(prov.rules_blake3.len())]
        );
        return EXIT_INDETERMINATE;
    }
    let Ok((manifest, base_dir)) = load_manifest_ok(args.repo_root, args.config_opt) else {
        return EXIT_ERROR;
    };
    let opts = GateRunOptions {
        run_toolchain: args.opts.run_toolchain || manifest.toolchain.should_enforce_in_gate(),
        use_cache: args.opts.use_cache,
    };
    match evaluate_workspace_gate(args.repo_root, &manifest, &base_dir, &opts) {
        Ok(report) => {
            if args.emit_receipt && report.passed {
                emit_deterministic_gate_receipt(&base_dir, &report);
            }
            print_gate_report(&report, args.format);
            if report.passed {
                EXIT_OK
            } else {
                EXIT_GATE_VIOLATION
            }
        }
        Err(msg) => {
            eprintln!("[braces gate] {msg}");
            EXIT_ERROR
        }
    }
}

fn emit_deterministic_gate_receipt(repo_root: &Path, report: &GateReport) {
    let tree_oid =
        braces_sandbox::capture_worktree_oid(repo_root).unwrap_or_else(|| "no-git".to_string());
    let receipts_dir = repo_root.join(".git").join("braces").join("receipts");
    if std::fs::create_dir_all(&receipts_dir).is_err() {
        return;
    }
    let receipt_path = receipts_dir.join(format!("{tree_oid}.json"));
    let body = json!({
        "schema": "braces.gate_receipt.v2",
        "tree_oid": tree_oid,
        "verdict": "pass",
        "rules_verified": report.rules_verified,
        "total_findings": report.total_findings,
        "test_assertions": report.test_assertions,
        "stage3_locked_contracts": report.stage3_locked_contracts,
        "provenance": BinaryProvenance::current().to_json_value(),
    });
    if let Ok(pretty) = serde_json::to_string_pretty(&body) {
        let _ = std::fs::write(&receipt_path, format!("{pretty}\n"));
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
        sort_report(&mut out.report);
    }

    let waivers = load_tracked_waivers(base_dir);
    let verdict = evaluate_ratchet_with_waivers(&baseline, &out.report, &manifest.ratchet, &waivers)
        .map_err(|e| format!("ratchet evaluation: {e}"))?;
    for v in &verdict.violations {
        failures.push(format!(
            "{}:{}: [{}] {}",
            v.file_path, v.line, v.rule_id, v.message
        ));
    }

    let stage3_locked_contracts = check_optional_stage3_lock(repo_root, &mut failures);
    Ok(GateReport {
        passed: failures.is_empty(),
        rules_verified: rule_rep.passed,
        total_findings: verdict.total_findings,
        test_assertions: verdict.total_test_assertions,
        stage3_locked_contracts,
        failures,
    })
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
        .filter(|v| matches_edited_violation(v, &edited_norm, &manifest.contracts.bindings))
        .map(|v| format!("{}:{}: [{}] {}", v.file_path, v.line, v.rule_id, v.message))
        .collect();
    Ok(hits)
}

fn matches_edited_violation(
    v: &RatchetViolation,
    edited_norm: &str,
    bindings: &[ContractBindingSpec],
) -> bool {
    if v.category == FindingCategory::DeadSymbol {
        return false;
    }
    let violation_norm = normalize_rel_path(&v.file_path);
    if violation_norm == edited_norm {
        return true;
    }
    if v.category == FindingCategory::ContractDrift {
        return contract_drift_touches_path(v, &violation_norm, edited_norm, bindings);
    }
    false
}

fn contract_drift_touches_path(
    v: &RatchetViolation,
    violation_norm: &str,
    edited_norm: &str,
    bindings: &[ContractBindingSpec],
) -> bool {
    bindings.iter().any(|binding| {
        let edited_is_bound = binding
            .sources
            .iter()
            .any(|src| rel_paths_match(edited_norm, &normalize_rel_path(&src.path)));
        if !edited_is_bound {
            return false;
        }
        let binding_tag = format!("contract `{}`", binding.name);
        v.message.contains(&binding_tag)
            || binding
                .sources
                .iter()
                .any(|src| rel_paths_match(violation_norm, &normalize_rel_path(&src.path)))
    })
}

fn normalize_rel_path(path: &str) -> String {
    path.replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

fn rel_paths_match(a: &str, b: &str) -> bool {
    a == b || a.ends_with(&format!("/{b}")) || b.ends_with(&format!("/{a}"))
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
    let lock_path = repo_root
        .join(".git")
        .join("braces")
        .join("contracts.lock.json");
    if !lock_path.is_file() {
        return 0;
    }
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
