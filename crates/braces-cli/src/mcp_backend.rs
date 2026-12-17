use std::path::{Path, PathBuf};

use braces_attest::{BlastRadiusInput, classify_blast_radius};
use braces_ir::BracesManifest;
use braces_ratchet::{RatchetBaseline, evaluate_ratchet};
use braces_sandbox::McpToolBackend;
use braces_semantic::{analyze_architecture_dag_with_extra_edges, verify_contract_bindings};
use braces_syntax::{load_rule_suite, sort_report, verify_rule_suite};
use serde_json::{Value, json};

use crate::commands::gate_cmds::{GateRunOptions, evaluate_workspace_gate};
use crate::commands::{load_manifest_and_base, load_or_empty_baseline, resolve_baseline_path};
use crate::pipeline::{run_full_pipeline_default_suite, run_full_pipeline_with_registry};
use crate::toolchain::{ToolchainCacheCtx, run_toolchain_gates_cached};

/// Live deterministic backend backing `braces mcp serve`.
pub struct LiveMcpBackend {
    pub default_root: PathBuf,
    pub manifest: BracesManifest,
    pub base_dir: PathBuf,
}

impl McpToolBackend for LiveMcpBackend {
    fn handle_tool(&self, tool_name: &str, args: Value) -> Result<Value, String> {
        let root = args
            .get("path")
            .and_then(Value::as_str)
            .map_or_else(|| self.default_root.clone(), PathBuf::from);
        let (manifest, base_dir) = if args.get("path").is_some() {
            load_manifest_and_base(&root, None)?
        } else {
            (self.manifest.clone(), self.base_dir.clone())
        };

        match tool_name {
            "braces_gate" => handle_gate(&root, &manifest, &base_dir),
            "braces_check" => handle_check(&root, &manifest, &base_dir),
            "braces_classify_risk" => handle_classify(&args, &manifest),
            "braces_verify_contracts" => handle_contracts(&root, &manifest),
            "braces_dag" => handle_dag(&root, &manifest),
            "braces_ratchet_stats" => handle_stats(&base_dir, &manifest),
            other => Err(format!("unknown MCP tool `{other}`")),
        }
    }
}

fn handle_gate(root: &Path, manifest: &BracesManifest, base_dir: &Path) -> Result<Value, String> {
    let opts = GateRunOptions {
        run_toolchain: manifest.toolchain.should_enforce_in_gate(),
        use_cache: true,
    };
    let report = evaluate_workspace_gate(root, manifest, base_dir, &opts)?;
    Ok(report.to_json_value())
}

fn handle_check(root: &Path, manifest: &BracesManifest, base_dir: &Path) -> Result<Value, String> {
    let suite = load_rule_suite(root, manifest).map_err(|e| format!("rule load: {e}"))?;
    let rule_rep = verify_rule_suite(&suite);
    if !rule_rep.is_ok() {
        let reasons: Vec<String> = rule_rep
            .failures
            .iter()
            .map(|f| format!("`{}`: {}", f.rule_id, f.reason))
            .collect();
        return Err(format!("rule self-test failed: {}", reasons.join("; ")));
    }
    let baseline_path = resolve_baseline_path(base_dir, manifest);
    let baseline = load_or_empty_baseline(&baseline_path)?;
    let mut out = run_full_pipeline_with_registry(root, manifest, true, &suite)?;

    let tc_ctx = ToolchainCacheCtx {
        daemon: &manifest.daemon,
        use_cache: true,
        manifest_digest: out.pkg_registry.manifest_digest_blake3(),
        sources_merkle: &out.sources_merkle_blake3,
        scanned_rel_paths: &out.scanned_rel_paths,
        ignores: &manifest.project.ignores,
    };
    let tc_findings = run_toolchain_gates_cached(
        root,
        &manifest.toolchain,
        manifest.toolchain.should_enforce_in_check(),
        &tc_ctx,
    )?;
    if !tc_findings.is_empty() {
        out.report.findings.extend(tc_findings);
        sort_report(&mut out.report);
    }

    let verdict =
        evaluate_ratchet(&baseline, &out.report, &manifest.ratchet).map_err(|e| e.to_string())?;
    serde_json::to_value(verdict).map_err(|e| e.to_string())
}

fn handle_classify(args: &Value, manifest: &BracesManifest) -> Result<Value, String> {
    let changed_files = args
        .get("changed_files")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let loc_delta = u32::try_from(
        args.get("estimated_loc_delta")
            .and_then(Value::as_u64)
            .unwrap_or(0),
    )
    .unwrap_or(u32::MAX);
    let assertion_drop = args
        .get("test_assertion_drop")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let input = BlastRadiusInput {
        changed_files,
        estimated_loc_delta: loc_delta,
        domains_touched: Vec::new(),
        test_assertion_drop: assertion_drop,
    };
    let decision = classify_blast_radius(&input, manifest).map_err(|e| e.to_string())?;
    serde_json::to_value(decision).map_err(|e| e.to_string())
}

fn handle_contracts(root: &Path, manifest: &BracesManifest) -> Result<Value, String> {
    let out = run_full_pipeline_default_suite(root, manifest, true)?;
    let rep = out
        .contract_report
        .unwrap_or_else(|| verify_contract_bindings(&out.facts, &manifest.contracts));
    Ok(json!({ "checked_bindings": rep.checked_bindings, "findings": rep.findings }))
}

fn handle_dag(root: &Path, manifest: &BracesManifest) -> Result<Value, String> {
    let out = run_full_pipeline_default_suite(root, manifest, true)?;
    let rep = if let Some(existing) = out.dag_report {
        existing
    } else {
        let mut cfg = manifest.architecture.dag.clone();
        if cfg.enabled.is_none() {
            cfg.enabled = Some(true);
        }
        analyze_architecture_dag_with_extra_edges(
            &out.facts,
            &cfg,
            out.pkg_registry.manifest_edges(),
        )
        .map_err(|e| e.to_string())?
    };
    Ok(json!({
        "edges_count": rep.edges_count,
        "cycle_count": rep.cycle_count,
        "dead_symbols_count": rep.dead_symbols_count,
        "findings": rep.findings,
    }))
}

fn handle_stats(base_dir: &Path, manifest: &BracesManifest) -> Result<Value, String> {
    let baseline_path = resolve_baseline_path(base_dir, manifest);
    let baseline: RatchetBaseline = load_or_empty_baseline(&baseline_path)?;
    serde_json::to_value(baseline).map_err(|e| e.to_string())
}
