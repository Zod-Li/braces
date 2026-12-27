use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use braces_ir::{BracesManifest, Principal};
use braces_sandbox::{
    DispatchChannel, HeadlessAgentSpec, HookDecision, HookEvalContext, HookOutcome, HookPhase,
    HookWireFormat, MerkleWitness, NativeAgentTarget, SandboxError, StopLoopAction, SyncWriteMode,
    capture_worktree_oid, check_and_record_stop_failure, classify_stop_payload,
    clear_stop_failure_state, compile_seatbelt_profile_for_manifest, create_sealed_worktree,
    current_stop_failure_count, diff_worktree_files, dispatch_headless_agent, evaluate_hook_event,
    exec_under_landlock, extract_edited_rel_path, extract_session_id, extract_workspace_root_hint,
    LandlockExecPolicy, load_or_init_session_seal, load_quarantine_tombstone,
    render_hook_wire_response,
    resolve_effective_hook_role, run_git_proxy_client, run_in_sandbox, run_test_broker,
    serve_mcp_stdio, sync_agent_configs, verify_protected_unchanged, write_quarantine_tombstone,
};

use crate::cli_args::{
    DispatchChannelArg, HookPhaseArg, McpAction, OutputFormat, RoleArg, SandboxAction,
};
use crate::commands::gate_cmds::{
    GateRunOptions, evaluate_edited_file_violations, evaluate_workspace_gate, format_failure_lines,
};
use crate::commands::{
    EXIT_ERROR, EXIT_GATE_VIOLATION, EXIT_INDETERMINATE, EXIT_OK, load_manifest_ok,
};
use crate::mcp_backend::LiveMcpBackend;
use crate::slice_eval::evaluate_slice_files;

pub fn cmd_sandbox(action: SandboxAction, repo_root: &Path, config_opt: Option<&Path>) -> u8 {
    if let SandboxAction::GitClient { sock, args } = action {
        return run_git_client(&sock, &args);
    }
    if let SandboxAction::LandlockExec {
        work_dir,
        allow_read,
        cmd,
    } = action
    {
        return run_landlock_exec(work_dir, allow_read, &cmd);
    }
    let Ok((manifest, resolved_root)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    match action {
        SandboxAction::PrintProfile { role } => {
            run_print_profile(&resolved_root, &manifest, role.into())
        }
        SandboxAction::Run { role, cmd } => {
            run_sandbox_exec(&resolved_root, &manifest, role.into(), &cmd)
        }
        SandboxAction::CaptureWitness { out } => {
            run_capture_witness(&resolved_root, &manifest, &out)
        }
        SandboxAction::VerifyWitness { before, after, role } => {
            run_verify_witness(&manifest, &before, &after, role.into())
        }
        SandboxAction::Test { runner, args } => {
            run_sandbox_test(&resolved_root, &manifest, &runner, &args)
        }
        SandboxAction::WorktreeCreate { role, dest, branch } => {
            run_worktree_create(&resolved_root, role.into(), &dest, branch.as_deref())
        }
        SandboxAction::GitClient { .. } | SandboxAction::LandlockExec { .. } => EXIT_OK,
    }
}

fn run_landlock_exec(work_dir: PathBuf, allow_read: Vec<PathBuf>, cmd: &[String]) -> u8 {
    let policy = LandlockExecPolicy {
        work_dir,
        allow_read,
    };
    match exec_under_landlock(&policy, cmd) {
        Ok(()) => EXIT_OK,
        Err(err @ SandboxError::KernelSandboxUnavailable(_)) => {
            eprintln!("[braces landlock-exec] INDETERMINATE: {err}");
            EXIT_INDETERMINATE
        }
        Err(err) => {
            eprintln!("[braces landlock-exec] {err}");
            EXIT_ERROR
        }
    }
}

fn run_worktree_create(
    repo_root: &Path,
    role: Principal,
    dest: &Path,
    branch: Option<&str>,
) -> u8 {
    match create_sealed_worktree(repo_root, role, dest, branch) {
        Ok(seal) => {
            println!(
                "[braces sandbox] sealed worktree `{}` (role={}, base_tree_oid={})",
                dest.display(),
                seal.role.map_or("none", braces_sandbox::role_label),
                seal.base_tree_oid
            );
            EXIT_OK
        }
        Err(err) => {
            eprintln!("[braces sandbox] {err}");
            EXIT_ERROR
        }
    }
}

fn run_git_client(sock: &Path, args: &[String]) -> u8 {
    match run_git_proxy_client(sock, args) {
        Ok((code, stdout, stderr)) => {
            if !stdout.is_empty() {
                print!("{stdout}");
            }
            if !stderr.is_empty() {
                eprint!("{stderr}");
            }
            u8::try_from(code).unwrap_or(EXIT_GATE_VIOLATION)
        }
        Err(err) => {
            eprintln!("[braces git-client] {err}");
            EXIT_INDETERMINATE
        }
    }
}

fn run_print_profile(repo_root: &Path, manifest: &BracesManifest, role: Principal) -> u8 {
    match compile_seatbelt_profile_for_manifest(repo_root, role, manifest) {
        Ok(sbpl) => {
            println!("{sbpl}");
            EXIT_OK
        }
        Err(err) => {
            eprintln!("[braces] {err}");
            EXIT_ERROR
        }
    }
}

fn run_sandbox_exec(
    repo_root: &Path,
    manifest: &BracesManifest,
    role: Principal,
    cmd: &[String],
) -> u8 {
    match run_in_sandbox(repo_root, role, manifest, cmd) {
        Ok(rep) => {
            if !rep.stdout.is_empty() {
                print!("{}", rep.stdout);
            }
            if !rep.stderr.is_empty() {
                eprint!("{}", rep.stderr);
            }
            if rep.exit_code == 0 {
                EXIT_OK
            } else {
                EXIT_GATE_VIOLATION
            }
        }
        Err(err @ (SandboxError::Timeout { .. } | SandboxError::KernelSandboxUnavailable(_))) => {
            eprintln!("[braces sandbox] INDETERMINATE: {err}");
            EXIT_INDETERMINATE
        }
        Err(err) => {
            eprintln!("[braces sandbox] {err}");
            EXIT_GATE_VIOLATION
        }
    }
}

fn run_sandbox_test(
    repo_root: &Path,
    manifest: &BracesManifest,
    runner: &str,
    args: &[String],
) -> u8 {
    match run_test_broker(repo_root, manifest, runner, args) {
        Ok(rep) => {
            if let Ok(json) = serde_json::to_string_pretty(&rep) {
                println!("{json}");
            }
            if rep.exit_code == 0 {
                EXIT_OK
            } else {
                EXIT_GATE_VIOLATION
            }
        }
        Err(err @ (SandboxError::Timeout { .. } | SandboxError::KernelSandboxUnavailable(_))) => {
            eprintln!("[braces test-broker] INDETERMINATE: {err}");
            EXIT_INDETERMINATE
        }
        Err(err) => {
            eprintln!("[braces test-broker] {err}");
            EXIT_GATE_VIOLATION
        }
    }
}

fn run_capture_witness(repo_root: &Path, manifest: &BracesManifest, out: &Path) -> u8 {
    let Ok(witness) = MerkleWitness::capture(repo_root, &manifest.project.ignores)
        .map_err(|e| eprintln!("[braces] {e}"))
    else {
        return EXIT_ERROR;
    };
    if let Err(err) = witness.save(out) {
        eprintln!("[braces] {err}");
        return EXIT_ERROR;
    }
    println!(
        "[braces] captured witness `{}` (files={}, root={})",
        out.display(),
        witness.files.len(),
        witness.root_blake3
    );
    EXIT_OK
}

fn run_verify_witness(
    manifest: &BracesManifest,
    before: &Path,
    after: &Path,
    role: Principal,
) -> u8 {
    let policy = manifest.sandbox.policy_for_role(role);
    let Ok(b) = MerkleWitness::load(before).map_err(|e| eprintln!("[braces] {e}")) else {
        return EXIT_ERROR;
    };
    let Ok(a) = MerkleWitness::load(after).map_err(|e| eprintln!("[braces] {e}")) else {
        return EXIT_ERROR;
    };
    match verify_protected_unchanged(&b, &a, &policy.deny_write) {
        Ok(()) => {
            println!("[braces] witness check PASS");
            EXIT_OK
        }
        Err(err) => {
            eprintln!("[braces] {err}");
            EXIT_GATE_VIOLATION
        }
    }
}

pub fn cmd_sync_agents(repo_root: &Path, config_opt: Option<&Path>, dry_run: bool) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    let mode = if dry_run {
        SyncWriteMode::DryRun
    } else {
        SyncWriteMode::Apply
    };
    match sync_agent_configs(repo_root, &manifest, mode) {
        Ok(files) => {
            for item in &files {
                println!("[braces sync-agents] {} -> {}", item.agent, item.rel_path);
            }
            EXIT_OK
        }
        Err(err) => {
            eprintln!("[braces sync-agents] {err}");
            EXIT_ERROR
        }
    }
}

pub struct HookCliArgs<'a> {
    pub phase: HookPhaseArg,
    pub agent: &'a str,
    pub role: Option<RoleArg>,
    pub payload_opt: Option<&'a str>,
    pub repo_root: &'a Path,
    pub config_opt: Option<&'a Path>,
}

struct HookExecCtx<'a> {
    repo_root: &'a Path,
    manifest: &'a BracesManifest,
    base_dir: &'a Path,
    agent: &'a str,
    role_opt: Option<Principal>,
    payload: &'a str,
}

pub fn cmd_hook(args: &HookCliArgs<'_>) -> u8 {
    let payload = read_hook_payload(args.payload_opt);
    let resolved_root = resolve_hook_repo_root(args.repo_root, &payload);
    let phase: HookPhase = args.phase.into();
    let Ok((manifest, base_dir)) = load_manifest_ok(&resolved_root, args.config_opt) else {
        return emit_hook_internal_error(args.agent, phase, "failed to load braces.toml manifest");
    };
    let env_role = std::env::var("BRACES_SANDBOX_ROLE").ok();
    let effective_role = resolve_effective_hook_role(
        &manifest,
        args.role.map(Into::into),
        env_role.as_deref(),
    );
    let exec = HookExecCtx {
        repo_root: &resolved_root,
        manifest: &manifest,
        base_dir: &base_dir,
        agent: args.agent,
        role_opt: effective_role,
        payload: &payload,
    };
    let decision = match phase {
        HookPhase::PreTool => eval_pre_tool_hook(&exec),
        HookPhase::PostTool => eval_post_tool_hook(&exec),
        HookPhase::Stop => eval_stop_hook(&exec),
    };
    let Ok(dec) = decision else {
        return emit_hook_internal_error(args.agent, phase, "internal hook evaluation error");
    };
    let wire = render_hook_wire_response(dec);
    println!("{}", wire.stdout_json);
    if let Some(err_msg) = &wire.stderr_message {
        eprintln!("{err_msg}");
    }
    wire.exit_code
}

fn emit_hook_internal_error(agent: &str, phase: HookPhase, reason: &str) -> u8 {
    if HookWireFormat::from_agent_name(agent) == HookWireFormat::Antigravity {
        let dec = HookDecision {
            outcome: HookOutcome::Block,
            reason: format!("[braces] {reason}"),
            agent: agent.to_string(),
            phase,
            overwrite_command: None,
        };
        let wire = render_hook_wire_response(dec);
        println!("{}", wire.stdout_json);
        return EXIT_OK;
    }
    EXIT_ERROR
}

fn read_hook_payload(payload_opt: Option<&str>) -> String {
    if let Some(p) = payload_opt {
        return p.to_string();
    }
    let mut buf = String::new();
    let _ = std::io::stdin().read_to_string(&mut buf);
    buf
}

fn resolve_hook_repo_root(cli_path: &Path, payload: &str) -> PathBuf {
    if cli_path != Path::new(".") {
        return cli_path.to_path_buf();
    }
    if cli_path.join("braces.toml").is_file() || cli_path.join(".git").exists() {
        return std::env::current_dir().unwrap_or_else(|_| cli_path.to_path_buf());
    }
    if let Some(hint) = extract_workspace_root_hint(payload) {
        if let Some(found) = walk_up_repo_root(&hint) {
            return found;
        }
        if hint.is_dir() {
            return hint;
        }
    }
    if let Ok(cwd) = std::env::current_dir()
        && let Some(found) = walk_up_repo_root(&cwd)
    {
        return found;
    }
    cli_path.to_path_buf()
}

fn walk_up_repo_root(start: &Path) -> Option<PathBuf> {
    let mut cur = Some(start);
    while let Some(dir) = cur {
        if dir.join("braces.toml").is_file() || dir.join(".git").exists() {
            return Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    None
}

fn eval_pre_tool_hook(exec: &HookExecCtx<'_>) -> Result<HookDecision, ()> {
    let ctx = HookEvalContext {
        repo_root: exec.repo_root,
        manifest: exec.manifest,
        phase: HookPhase::PreTool,
        agent: exec.agent,
        role_opt: exec.role_opt,
        payload_json: exec.payload,
    };
    evaluate_hook_event(&ctx).map_err(|err| eprintln!("[braces hook] {err}"))
}

fn eval_post_tool_hook(exec: &HookExecCtx<'_>) -> Result<HookDecision, ()> {
    let ctx = HookEvalContext {
        repo_root: exec.repo_root,
        manifest: exec.manifest,
        phase: HookPhase::PostTool,
        agent: exec.agent,
        role_opt: exec.role_opt,
        payload_json: exec.payload,
    };
    let policy_dec = evaluate_hook_event(&ctx).map_err(|err| eprintln!("[braces hook] {err}"))?;
    if policy_dec.outcome != HookOutcome::Allow {
        return Ok(policy_dec);
    }
    let Some(edited_rel) = extract_edited_rel_path(exec.repo_root, exec.payload) else {
        return Ok(policy_dec);
    };
    match evaluate_edited_file_violations(exec.repo_root, exec.manifest, exec.base_dir, &edited_rel)
    {
        Ok(hits) if !hits.is_empty() => Ok(HookDecision {
            outcome: HookOutcome::Block,
            reason: format!(
                "[braces post-tool] `{edited_rel}` introduced {} deterministic violation(s) — fix immediately:\n{}",
                hits.len(),
                format_failure_lines(&hits)
            ),
            agent: exec.agent.to_string(),
            phase: HookPhase::PostTool,
            overwrite_command: None,
        }),
        Ok(_) => Ok(policy_dec),
        Err(msg) => {
            eprintln!("[braces hook post-tool] {msg}");
            Ok(policy_dec)
        }
    }
}

fn eval_stop_hook(exec: &HookExecCtx<'_>) -> Result<HookDecision, ()> {
    if classify_stop_payload(exec.payload) == StopLoopAction::BypassNonNormalTermination {
        return Ok(stop_decision(exec.agent, HookOutcome::Allow, "non-normal termination bypass"));
    }
    if let Some(q) = load_quarantine_tombstone(exec.repo_root) {
        return Ok(stop_decision(
            exec.agent,
            HookOutcome::Block,
            &format!(
                "[braces quarantine] repository is quarantined after {} consecutive stop-gate failure(s) (epoch={}): {} — run full `braces check` until it passes to clear quarantine",
                q.consecutive_failures, q.timestamp_epoch_secs, q.reason
            ),
        ));
    }
    let session_id = extract_session_id(exec.payload);
    let seal = load_or_init_session_seal(exec.repo_root, &session_id, exec.role_opt);
    if let Some(curr_oid) = capture_worktree_oid(exec.repo_root)
        && !seal.base_tree_oid.is_empty()
    {
        if seal.base_tree_oid == curr_oid {
            clear_stop_failure_state(exec.repo_root, exec.payload);
            return Ok(stop_decision(
                exec.agent,
                HookOutcome::Allow,
                "read-only session (base_tree_oid == curr_tree_oid): O(1) allow",
            ));
        }
        let changed = diff_worktree_files(exec.repo_root, &seal.base_tree_oid, &curr_oid);
        if changed.is_empty() {
            clear_stop_failure_state(exec.repo_root, exec.payload);
            return Ok(stop_decision(exec.agent, HookOutcome::Allow, "no workspace changes"));
        }
        let slice = evaluate_slice_files(exec.repo_root, exec.manifest, exec.base_dir, &changed, true)
            .map_err(|msg| eprintln!("[braces hook stop] {msg}"))?;
        let failures: Vec<String> = slice
            .verdict
            .violations
            .iter()
            .map(|v| format!("{}:{}: [{}] {}", v.file_path, v.line, v.rule_id, v.message))
            .collect();
        return Ok(finalize_stop_failures(exec, &failures));
    }
    let opts = GateRunOptions {
        run_toolchain: exec.manifest.toolchain.should_enforce_in_gate(),
        use_cache: true,
    };
    let gate = evaluate_workspace_gate(exec.repo_root, exec.manifest, exec.base_dir, &opts)
        .map_err(|msg| eprintln!("[braces hook stop] {msg}"))?;
    Ok(finalize_stop_failures(exec, &gate.failures))
}

fn finalize_stop_failures(exec: &HookExecCtx<'_>, failures: &[String]) -> HookDecision {
    if failures.is_empty() {
        clear_stop_failure_state(exec.repo_root, exec.payload);
        return stop_decision(exec.agent, HookOutcome::Allow, "ok");
    }
    let max_retries = exec.manifest.sandbox.max_stop_retries;
    if check_and_record_stop_failure(exec.repo_root, exec.payload, max_retries) {
        return stop_decision(
            exec.agent,
            HookOutcome::Block,
            &format!(
                "[braces stop-gate] {} deterministic gate violation(s) remain. Fix all violations before finishing (editing braces.toml or baseline is blocked):\n{}",
                failures.len(),
                format_failure_lines(failures)
            ),
        );
    }
    let count = current_stop_failure_count(exec.repo_root, exec.payload).max(max_retries.max(1));
    let summary = format_failure_lines(failures);
    let q_reason = format!(
        "stop-gate retry budget ({max_retries}) exhausted with {} violation(s): {summary}",
        failures.len()
    );
    let _ = write_quarantine_tombstone(exec.repo_root, &q_reason, count);
    stop_decision(
        exec.agent,
        HookOutcome::Block,
        &format!(
            "[braces quarantine] stop-gate retry budget ({max_retries}) exhausted; repository is quarantined (`quarantine.json`) until `braces check` passes:\n{summary}"
        ),
    )
}

fn stop_decision(agent: &str, outcome: HookOutcome, reason: &str) -> HookDecision {
    HookDecision {
        outcome,
        reason: reason.to_string(),
        agent: agent.to_string(),
        phase: HookPhase::Stop,
        overwrite_command: None,
    }
}

pub struct AgentExecCliArgs<'a> {
    pub role: RoleArg,
    pub agent: &'a str,
    pub prompt: &'a str,
    pub channel: DispatchChannelArg,
    pub format: OutputFormat,
    pub repo_root: &'a Path,
    pub config_opt: Option<&'a Path>,
    pub cmd: &'a [String],
}

pub fn cmd_agent_exec(args: &AgentExecCliArgs<'_>) -> u8 {
    let Ok((manifest, resolved_root)) = load_manifest_ok(args.repo_root, args.config_opt) else {
        return EXIT_ERROR;
    };
    let agent = match args.agent.parse::<NativeAgentTarget>() {
        Ok(a) => a,
        Err(err) => {
            eprintln!("[braces agent-exec] {err}");
            return EXIT_ERROR;
        }
    };
    let channel = match args.channel {
        DispatchChannelArg::Acp => DispatchChannel::Acp,
        DispatchChannelArg::Print => DispatchChannel::PrintFallback,
    };
    let spec = HeadlessAgentSpec {
        agent,
        command: args.cmd.to_vec(),
        channel,
        prompt: args.prompt.to_string(),
        role: args.role.into(),
        extra_env: Vec::new(),
    };
    match dispatch_headless_agent(&resolved_root, &manifest, &spec) {
        Ok(report) => {
            if args.format == OutputFormat::Json {
                if let Ok(json) = serde_json::to_string_pretty(&report) {
                    println!("{json}");
                }
            } else {
                println!(
                    "[braces agent-exec] agent={} role={} isolation={} accepted={} applied={}",
                    report.agent,
                    report.role,
                    report.isolation_level,
                    report.accepted,
                    report.applied_files.len()
                );
            }
            if report.accepted {
                EXIT_OK
            } else {
                EXIT_GATE_VIOLATION
            }
        }
        Err(err) => {
            eprintln!("[braces agent-exec] {err}");
            EXIT_ERROR
        }
    }
}

pub fn cmd_mcp(_action: McpAction, repo_root: &Path, config_opt: Option<&Path>) -> u8 {
    let Ok((manifest, base_dir)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    let backend = Arc::new(LiveMcpBackend {
        default_root: repo_root.to_path_buf(),
        manifest,
        base_dir,
    });
    match serve_mcp_stdio(backend) {
        Ok(()) => EXIT_OK,
        Err(err) => {
            eprintln!("[braces mcp] {err}");
            EXIT_ERROR
        }
    }
}
