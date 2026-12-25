use std::path::{Path, PathBuf};

use braces_attest::{BlastRadiusInput, classify_blast_radius};
use braces_ir::{BracesManifest, SandboxRole};
use braces_mutate::{MutationExecCtx, project_blind_tdd_summary, run_external_mutation_gate};
use braces_ratchet::{RatchetBaseline, evaluate_ratchet};
use braces_sandbox::McpToolBackend;
use braces_semantic::{analyze_architecture_dag_with_extra_edges, verify_contract_bindings};
use braces_syntax::{load_rule_suite, sort_report, verify_rule_suite};
use serde_json::{Value, json};

use crate::commands::gate_cmds::{GateRunOptions, evaluate_workspace_gate};
use crate::commands::mutate_formal_cmds::{FormalRunArgs, execute_formal_test_suite};
use crate::commands::{load_manifest_and_base, load_or_empty_baseline, resolve_baseline_path};
use crate::pipeline::{run_full_pipeline_default_suite, run_full_pipeline_with_registry};
use crate::toolchain::{ToolchainCacheCtx, run_toolchain_gates_cached};

/// Live deterministic backend backing `braces mcp serve`.
pub struct LiveMcpBackend {
    pub default_root: PathBuf,
    pub manifest: BracesManifest,
    pub base_dir: PathBuf,
}

fn is_blind_tdd_role() -> bool {
    std::env::var("BRACES_SANDBOX_ROLE")
        .ok()
        .and_then(|r| r.parse::<SandboxRole>().ok())
        == Some(SandboxRole::BlindTdd)
}

struct McpTarget {
    root: PathBuf,
    manifest: BracesManifest,
    base_dir: PathBuf,
}

impl McpToolBackend for LiveMcpBackend {
    fn handle_tool(&self, tool_name: &str, args: Value) -> Result<Value, String> {
        let is_blind = is_blind_tdd_role();
        if is_blind
            && matches!(
                tool_name,
                "braces_gate" | "braces_check" | "braces_dag" | "braces_formal_test"
            )
        {
            return Err(format!(
                "MCP tool `{tool_name}` is denied under `blind-tdd` role to prevent production path leakage"
            ));
        }
        let target = self.resolve_target(&args, is_blind)?;
        dispatch_mcp_tool(tool_name, &target, &args, is_blind)
    }
}

impl LiveMcpBackend {
    fn resolve_target(&self, args: &Value, is_blind: bool) -> Result<McpTarget, String> {
        if !is_blind
            && let Some(path_str) = args.get("path").and_then(Value::as_str)
        {
            let root = PathBuf::from(path_str);
            let (manifest, base_dir) = load_manifest_and_base(&root, None)?;
            return Ok(McpTarget {
                root,
                manifest,
                base_dir,
            });
        }
        Ok(McpTarget {
            root: self.default_root.clone(),
            manifest: self.manifest.clone(),
            base_dir: self.base_dir.clone(),
        })
    }
}

fn dispatch_mcp_tool(
    tool_name: &str,
    target: &McpTarget,
    args: &Value,
    is_blind: bool,
) -> Result<Value, String> {
    match tool_name {
        "braces_gate" => handle_gate(&target.root, &target.manifest, &target.base_dir),
        "braces_check" => handle_check(&target.root, &target.manifest, &target.base_dir),
        "braces_classify_risk" => handle_classify(args, &target.manifest),
        "braces_verify_contracts" => handle_contracts(&target.root, &target.manifest),
        "braces_dag" => handle_dag(&target.root, &target.manifest),
        "braces_ratchet_stats" => handle_stats(&target.base_dir, &target.manifest),
        "braces_mutate_diff" => handle_mutate_diff(&target.root, &target.manifest, args, is_blind),
        "braces_formal_test" => handle_formal_test(&target.root, &target.manifest, args),
        other => Err(format!("unknown MCP tool `{other}`")),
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

fn handle_mutate_diff(
    root: &Path,
    manifest: &BracesManifest,
    args: &Value,
    is_blind: bool,
) -> Result<Value, String> {
    let base_ref = args.get("base").and_then(Value::as_str);
    let redact = |e: String| {
        if is_blind {
            "mutation gate execution failed (details redacted for blind-tdd role)".to_string()
        } else {
            e
        }
    };
    let pipe = run_full_pipeline_default_suite(root, manifest, true).map_err(redact)?;
    let ctx = MutationExecCtx {
        repo_root: root,
        cfg: &manifest.mutation,
        daemon: &manifest.daemon,
        ignores: &manifest.project.ignores,
        sources_merkle: &pipe.sources_merkle_blake3,
        explicit_diff: None,
        base_ref,
        use_cache: true,
    };
    let report = run_external_mutation_gate(&ctx)
        .map_err(|e| redact(e.to_string()))?;
    if is_blind {
        let summary = project_blind_tdd_summary(&report, &pipe.facts);
        serde_json::to_value(summary).map_err(|e| redact(e.to_string()))
    } else {
        serde_json::to_value(report).map_err(|e| e.to_string())
    }
}

fn handle_formal_test(
    root: &Path,
    manifest: &BracesManifest,
    args: &Value,
) -> Result<Value, String> {
    let spec = args.get("spec").and_then(Value::as_str);
    let run_args = FormalRunArgs {
        spec,
        profile: manifest.formal.default_profile,
        tlc_jar: None,
        use_cache: true,
    };
    let (_, payload) = execute_formal_test_suite(root, manifest, &run_args)?;
    Ok(payload)
}
