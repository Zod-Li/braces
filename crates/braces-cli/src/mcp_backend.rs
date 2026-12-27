use std::path::{Path, PathBuf};

use braces_attest::{BlastRadiusInput, classify_blast_radius};
use braces_ir::{BracesManifest, Principal};
use braces_mutate::{MutationExecCtx, project_blind_tdd_summary, run_external_mutation_gate};
use braces_ratchet::RatchetBaseline;
use braces_sandbox::McpToolBackend;
use braces_semantic::analyze_architecture_dag_with_extra_edges;
use braces_syntax::{load_rule_suite, sort_report, verify_rule_suite};
use serde_json::{Value, json};

use crate::commands::gate_cmds::{GateRunOptions, evaluate_workspace_gate};
use crate::commands::mutate_formal_cmds::{FormalRunArgs, execute_formal_test_suite};
use crate::commands::{
    apply_plain_toml_waivers, check_external_tool_reports, evaluate_ratchet_combined,
    load_manifest_and_base, load_or_empty_baseline, report_codegen_tool_statuses,
    resolve_baseline_path,
};
use crate::pipeline::{run_full_pipeline_default_suite, run_full_pipeline_with_registry};
use crate::slice_eval::load_tracked_waivers;
use crate::toolchain::{ToolchainCacheCtx, run_toolchain_gates_cached};

/// Live deterministic backend backing `braces mcp serve`.
pub struct LiveMcpBackend {
    pub default_root: PathBuf,
    pub manifest: BracesManifest,
    pub base_dir: PathBuf,
}

fn current_sandbox_role() -> Result<Option<Principal>, String> {
    let Ok(raw) = std::env::var("BRACES_SANDBOX_ROLE") else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("BRACES_SANDBOX_ROLE is set but empty; refusing fail-open execution".to_string());
    }
    trimmed
        .parse::<Principal>()
        .map(Some)
        .map_err(|_| format!("invalid BRACES_SANDBOX_ROLE `{trimmed}`; refusing fail-open execution"))
}

struct McpTarget {
    root: PathBuf,
    manifest: BracesManifest,
    base_dir: PathBuf,
}

impl McpToolBackend for LiveMcpBackend {
    fn handle_tool(&self, tool_name: &str, args: Value) -> Result<Value, String> {
        let active_role = current_sandbox_role()?;
        let is_blind = active_role == Some(Principal::BlindTester);
        let is_restricted = active_role.is_some_and(|r| r.principal() != Principal::Orchestrator);
        if tool_name == "braces_dispatch_agent" && is_restricted {
            return Err(format!(
                "MCP tool `braces_dispatch_agent` is restricted to Orchestrator principal (denied for `{}`)",
                active_role.map_or("unknown", braces_sandbox::role_label)
            ));
        }
        if is_blind
            && matches!(
                tool_name,
                "braces_gate"
                    | "braces_check"
                    | "braces_dag"
                    | "braces_formal_test"
                    | "braces_codemod_apply"
                    | "braces_verify_contracts"
                    | "braces_ratchet_stats"
            )
        {
            return Err(format!(
                "MCP tool `{tool_name}` is denied under `blind-tdd` role to prevent production path leakage"
            ));
        }
        let target = self.resolve_target(&args, is_restricted)?;
        dispatch_mcp_tool(tool_name, &target, &args, active_role)
    }
}

impl LiveMcpBackend {
    fn resolve_target(&self, args: &Value, is_restricted: bool) -> Result<McpTarget, String> {
        if !is_restricted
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
    active_role: Option<Principal>,
) -> Result<Value, String> {
    match tool_name {
        "braces_gate" => handle_gate(&target.root, &target.manifest, &target.base_dir),
        "braces_check" => handle_check(&target.root, &target.manifest, &target.base_dir),
        "braces_classify_risk" => handle_classify(args, &target.manifest),
        "braces_verify_contracts" => handle_contracts(&target.root, &target.manifest),
        "braces_dag" => handle_dag(&target.root, &target.manifest),
        other => dispatch_mcp_extended_tool(other, target, args, active_role),
    }
}

fn dispatch_mcp_extended_tool(
    tool_name: &str,
    target: &McpTarget,
    args: &Value,
    active_role: Option<Principal>,
) -> Result<Value, String> {
    let is_blind = active_role == Some(Principal::BlindTester);
    match tool_name {
        "braces_ratchet_stats" => handle_stats(&target.base_dir, &target.manifest),
        "braces_mutate_diff" => handle_mutate_diff(&target.root, &target.manifest, args, is_blind),
        "braces_formal_test" => handle_formal_test(&target.root, &target.manifest, args),
        "braces_dispatch_agent" => handle_dispatch_agent(&target.root, &target.manifest, args),
        "braces_codemod_apply" => {
            handle_codemod_apply(&target.root, &target.manifest, args, active_role)
        }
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
    }
    if manifest.external_tools.enabled {
        let ext = braces_semantic::run_external_tools(root, &manifest.external_tools);
        check_external_tool_reports(&ext.reports)
            .map_err(|(code, msg)| format!("exit {code}: {msg}"))?;
        out.report.findings.extend(ext.findings);
    }
    apply_plain_toml_waivers(
        root,
        base_dir,
        manifest,
        &out.scanned_rel_paths,
        &mut out.report,
    )?;
    sort_report(&mut out.report);

    let waivers = load_tracked_waivers(base_dir);
    let verdict =
        evaluate_ratchet_combined(base_dir, &baseline, &out.report, manifest, &waivers)?;
    if verdict.passed {
        let _ = braces_sandbox::clear_quarantine_tombstone(root);
    }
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
    let mut findings = Vec::new();
    let mut checked_bindings = 0usize;
    let mut tool_statuses = Vec::new();
    let mut unavailable_tools = Vec::new();
    if !manifest.contracts.codegen.is_empty() {
        let cg = braces_semantic::verify_codegen_contracts(
            root,
            &manifest.contracts.codegen,
            manifest.external_tools.timeout_secs,
        );
        unavailable_tools = report_codegen_tool_statuses(&cg.tool_statuses);
        tool_statuses = cg.tool_statuses;
        checked_bindings = cg.checked_specs;
        findings = cg.findings;
    }
    if findings.is_empty() && !unavailable_tools.is_empty() {
        return Err(format!(
            "indeterminate: unavailable codegen tools: {}",
            unavailable_tools.join(", ")
        ));
    }
    Ok(json!({
        "checked_bindings": checked_bindings,
        "findings": findings,
        "tool_statuses": tool_statuses,
        "unavailable_tools": unavailable_tools,
        "indeterminate": !unavailable_tools.is_empty(),
    }))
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

fn handle_dispatch_agent(
    root: &Path,
    manifest: &BracesManifest,
    args: &Value,
) -> Result<Value, String> {
    let role_str = args
        .get("role")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required argument `role`".to_string())?;
    let role = role_str.parse::<Principal>()?;
    let agent_str = args
        .get("agent")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required argument `agent`".to_string())?;
    let agent = agent_str.parse::<braces_sandbox::NativeAgentTarget>()?;
    let prompt = args
        .get("prompt")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required argument `prompt`".to_string())?;
    let channel = match args.get("channel").and_then(Value::as_str) {
        Some("print" | "print-fallback") => braces_sandbox::DispatchChannel::PrintFallback,
        _ => braces_sandbox::DispatchChannel::Acp,
    };
    let command: Vec<String> = args
        .get("command")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let spec = braces_sandbox::HeadlessAgentSpec {
        agent,
        command,
        channel,
        prompt: prompt.to_string(),
        role,
        extra_env: Vec::new(),
    };
    let report = braces_sandbox::dispatch_headless_agent(root, manifest, &spec)
        .map_err(|e| e.to_string())?;
    serde_json::to_value(report).map_err(|e| e.to_string())
}

fn handle_codemod_apply(
    root: &Path,
    manifest: &BracesManifest,
    args: &Value,
    active_role: Option<Principal>,
) -> Result<Value, String> {
    if args.get("verify_cmd").is_some_and(|v| !v.is_null()) {
        return Err(
            "MCP tool `braces_codemod_apply` forbids custom `verify_cmd`; built-in language verifiers are always enforced"
                .to_string(),
        );
    }
    let spec_str = args
        .get("spec")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required argument `spec`".to_string())?;
    let tx_mode = parse_mcp_tx_mode(args.get("tx_mode"))?;
    let extra_deny_globs = active_role
        .map(|role| manifest.sandbox.policy_for_role(role).deny_write)
        .unwrap_or_default();
    let cli_args = crate::commands::codemod_cmds::CodemodApplyArgs {
        spec: Path::new(spec_str),
        tx_mode,
        verify_cmd: None,
        extra_deny_globs: &extra_deny_globs,
    };
    let report = crate::commands::codemod_cmds::execute_codemod_apply(root, manifest, &cli_args)?;
    serde_json::to_value(report).map_err(|e| e.to_string())
}

fn parse_mcp_tx_mode(raw: Option<&Value>) -> Result<crate::cli_args::CodemodTxModeArg, String> {
    match raw {
        None | Some(Value::Null) => Ok(crate::cli_args::CodemodTxModeArg::PartialVerified),
        Some(val) => match val.as_str() {
            Some("partial-verified" | "partial_verified") => {
                Ok(crate::cli_args::CodemodTxModeArg::PartialVerified)
            }
            Some("atomic") => Ok(crate::cli_args::CodemodTxModeArg::Atomic),
            Some("dry-run" | "dry_run") => Ok(crate::cli_args::CodemodTxModeArg::DryRun),
            _ => Err(
                "invalid `tx_mode`: expected `partial-verified`, `atomic`, or `dry-run`".to_string(),
            ),
        },
    }
}
