use std::path::{Path, PathBuf};

use braces_attest::{BlastRadiusInput, classify_blast_radius};
use braces_ir::BracesManifest;
use braces_ratchet::{RatchetBaseline, evaluate_ratchet};
use braces_sandbox::McpToolBackend;
use braces_semantic::{analyze_architecture_dag, verify_contract_bindings};
use serde_json::{Value, json};

use crate::commands::{load_manifest_and_base, load_or_empty_baseline, resolve_baseline_path};
use crate::pipeline::run_full_pipeline;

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
            "braces_check" => handle_check(&root, &manifest, &base_dir),
            "braces_classify_risk" => handle_classify(&args, &manifest),
            "braces_verify_contracts" => handle_contracts(&root, &manifest),
            "braces_dag" => handle_dag(&root, &manifest),
            "braces_ratchet_stats" => handle_stats(&base_dir, &manifest),
            other => Err(format!("unknown MCP tool `{other}`")),
        }
    }
}

fn handle_check(root: &Path, manifest: &BracesManifest, base_dir: &Path) -> Result<Value, String> {
    let baseline_path = resolve_baseline_path(base_dir, manifest);
    let baseline = load_or_empty_baseline(&baseline_path)?;
    let (report, _) = run_full_pipeline(root, manifest, true)?;
    let verdict = evaluate_ratchet(&baseline, &report, &manifest.ratchet).map_err(|e| e.to_string())?;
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
    let loc_delta = u32::try_from(args.get("estimated_loc_delta").and_then(Value::as_u64).unwrap_or(0))
        .unwrap_or(u32::MAX);
    let assertion_drop = args.get("test_assertion_drop").and_then(Value::as_i64).unwrap_or(0);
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
    let (_, facts) = run_full_pipeline(root, manifest, true)?;
    let rep = verify_contract_bindings(&facts, &manifest.contracts);
    Ok(json!({ "checked_bindings": rep.checked_bindings, "findings": rep.findings }))
}

fn handle_dag(root: &Path, manifest: &BracesManifest) -> Result<Value, String> {
    let (_, facts) = run_full_pipeline(root, manifest, true)?;
    let rep = analyze_architecture_dag(&facts, &manifest.architecture.dag).map_err(|e| e.to_string())?;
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
