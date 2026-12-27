use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use agent_client_protocol::schema::ProtocolVersion;
use agent_client_protocol::v1::schema::{
    EnvVariable, InitializeRequest, McpServer, McpServerStdio, NewSessionRequest,
    PermissionOption, PermissionOptionKind, PromptRequest, RequestPermissionOutcome,
    RequestPermissionRequest, RequestPermissionResponse, SelectedPermissionOutcome,
    SessionNotification, SessionUpdate, ToolCall, ToolCallUpdate,
};
use agent_client_protocol::{ByteStreams, Client};
use braces_ir::{
    AgentExecutionReceipt, BracesManifest, IsolationLevel, Principal,
    is_default_secret_path,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::SandboxError;
use crate::policy_compiler::{
    CompiledNativePolicy, NativeAgentTarget, compile_native_agent_policy,
    enforce_isolation_threshold, verify_isolation_canary, write_compiled_policy_files,
};
use crate::seatbelt::role_label;
use crate::view::{
    apply_view_diff_and_cleanup, commit_view_baseline_overlay, extract_view_diff,
    materialize_projected_view,
};
use crate::watchdog::run_supervised;
use crate::witness::build_glob_set;

const SHINGLE_WINDOW: usize = 5;
const MAX_SHINGLE_FILE_BYTES: u64 = 1024 * 1024;

/// Token-shingle fingerprint index built from hidden files to detect blind-isolation leaks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HiddenShingleIndex {
    pub shingles: BTreeMap<String, String>,
    pub file_count: usize,
    pub shingle_count: usize,
}

/// Reported token-shingle overlap between agent output/diff and a hidden file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShingleLeakHit {
    pub hidden_file: String,
    pub matched_shingles: usize,
}

/// Out-of-view or unauthorized tool call detected during ACP session auditing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpAuditViolation {
    pub tool_name: String,
    pub detail: String,
}

/// Deterministic decision returned for an ACP `session/request_permission` callback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AcpPermissionDecision {
    Allow,
    Deny(String),
}

/// Transport channel used to drive a headless sub-agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DispatchChannel {
    Acp,
    PrintFallback,
}

/// Specification for launching a headless role-isolated sub-agent (`braces agent-exec`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadlessAgentSpec {
    pub agent: NativeAgentTarget,
    pub command: Vec<String>,
    pub channel: DispatchChannel,
    pub prompt: String,
    pub role: Principal,
    pub extra_env: Vec<(String, String)>,
}

/// Auditable execution report produced by [`dispatch_headless_agent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadlessRunReport {
    pub agent: String,
    pub role: Principal,
    pub principal: Principal,
    pub channel: DispatchChannel,
    pub isolation_level: IsolationLevel,
    pub exit_code: i32,
    pub output: String,
    pub applied_files: Vec<String>,
    pub audit_violations: Vec<AcpAuditViolation>,
    pub shingle_leaks: Vec<ShingleLeakHit>,
    pub receipt: AgentExecutionReceipt,
    pub accepted: bool,
}

/// Builds a bounded 5-token `BLAKE3` shingle index over `hidden_files` under `repo_root`.
#[must_use]
pub fn build_hidden_shingle_index(repo_root: &Path, hidden_files: &[String]) -> HiddenShingleIndex {
    let mut shingles = BTreeMap::new();
    let mut file_count = 0usize;
    for rel in hidden_files {
        let full = repo_root.join(rel);
        let Some(text) = read_bounded_utf8(&full) else {
            continue;
        };
        file_count += 1;
        for digest in extract_shingle_digests(&text) {
            shingles.entry(digest).or_insert_with(|| rel.clone());
        }
    }
    let shingle_count = shingles.len();
    HiddenShingleIndex {
        shingles,
        file_count,
        shingle_count,
    }
}

/// Detects overlapping 5-token shingles between `text` (diff or session output) and hidden files.
#[must_use]
pub fn detect_shingle_leaks(index: &HiddenShingleIndex, text: &str) -> Vec<ShingleLeakHit> {
    if index.shingles.is_empty() || text.is_empty() {
        return Vec::new();
    }
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for digest in extract_shingle_digests(text) {
        if let Some(src) = index.shingles.get(&digest) {
            *counts.entry(src.clone()).or_insert(0) += 1;
        }
    }
    counts
        .into_iter()
        .map(|(hidden_file, matched_shingles)| ShingleLeakHit {
            hidden_file,
            matched_shingles,
        })
        .collect()
}

/// Audits ACP `tool_call` `locations` and `rawInput` paths against `view_root` boundaries.
#[must_use]
pub fn audit_tool_call_paths(
    view_root: &Path,
    repo_root: &Path,
    tool_name: &str,
    locations: &[String],
    raw_input: &Value,
) -> Vec<AcpAuditViolation> {
    let canon_view = fs::canonicalize(view_root).unwrap_or_else(|_| view_root.to_path_buf());
    let canon_repo = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let mut violations = Vec::new();
    for loc in locations {
        if let Some(detail) = check_path_outside_view(&canon_view, &canon_repo, loc) {
            violations.push(AcpAuditViolation {
                tool_name: tool_name.to_string(),
                detail,
            });
        }
    }
    for raw_str in extract_raw_input_paths(raw_input) {
        if let Some(detail) = check_path_outside_view(&canon_view, &canon_repo, &raw_str) {
            violations.push(AcpAuditViolation {
                tool_name: tool_name.to_string(),
                detail,
            });
        }
    }
    violations
}

/// Context passed to [`evaluate_acp_permission_request`].
pub struct AcpPermissionContext<'a> {
    pub view_root: &'a Path,
    pub repo_root: &'a Path,
    pub role: Principal,
    pub manifest: &'a BracesManifest,
}

/// Deterministically evaluates an ACP `session/request_permission` callback against role & view policy.
#[must_use]
pub fn evaluate_acp_permission_request(
    ctx: &AcpPermissionContext<'_>,
    locations: &[String],
    raw_input: &Value,
) -> AcpPermissionDecision {
    let violations = audit_tool_call_paths(
        ctx.view_root,
        ctx.repo_root,
        "permission",
        locations,
        raw_input,
    );
    if let Some(first) = violations.first() {
        return AcpPermissionDecision::Deny(first.detail.clone());
    }
    let policy = ctx.manifest.sandbox.policy_for_principal(ctx.role.principal());
    let Ok(control_plane) = build_glob_set(&ctx.manifest.sandbox.control_plane_paths) else {
        return AcpPermissionDecision::Deny("invalid control-plane glob configuration".to_string());
    };
    let Ok(l1_paths) = build_glob_set(&ctx.manifest.attestation.l1_paths) else {
        return AcpPermissionDecision::Deny("invalid l1_paths glob configuration".to_string());
    };
    let Ok(deny_write) = build_glob_set(&policy.deny_write) else {
        return AcpPermissionDecision::Deny("invalid role deny_write glob configuration".to_string());
    };
    let checker = PermissionPathChecker {
        control_plane,
        l1_paths,
        deny_write,
        block_l1: ctx.role.principal() != Principal::Orchestrator,
    };
    let canon_view = fs::canonicalize(ctx.view_root).unwrap_or_else(|_| ctx.view_root.to_path_buf());
    let mut candidate_paths: Vec<String> = locations.to_vec();
    candidate_paths.extend(extract_raw_input_paths(raw_input));
    for raw_loc in &candidate_paths {
        let rel = relativize_in_view(&canon_view, raw_loc);
        if checker.is_blocked(&rel) {
            return AcpPermissionDecision::Deny(format!(
                "role `{}` denied permission on protected path `{rel}`",
                role_label(ctx.role)
            ));
        }
    }
    AcpPermissionDecision::Allow
}

struct PermissionPathChecker {
    control_plane: globset::GlobSet,
    l1_paths: globset::GlobSet,
    deny_write: globset::GlobSet,
    block_l1: bool,
}

impl PermissionPathChecker {
    fn is_blocked(&self, rel: &str) -> bool {
        let lower = rel.to_ascii_lowercase();
        let hit_secret = is_default_secret_path(rel) || is_default_secret_path(&lower);
        let hit_cp = self.control_plane.is_match(rel) || self.control_plane.is_match(&lower);
        let hit_deny = self.deny_write.is_match(rel) || self.deny_write.is_match(&lower);
        let hit_l1 = self.block_l1 && (self.l1_paths.is_match(rel) || self.l1_paths.is_match(&lower));
        hit_secret || hit_cp || hit_deny || hit_l1
    }
}

/// Builds the headless print-mode fallback command keeping the agent's own sandbox enabled.
#[must_use]
pub fn build_print_fallback_command(
    policy: &CompiledNativePolicy,
    view_root: &Path,
    prompt: &str,
    custom_cmd: &[String],
) -> Vec<String> {
    if !custom_cmd.is_empty() {
        let mut cmd = custom_cmd.to_vec();
        cmd.push(prompt.to_string());
        return cmd;
    }
    let view_s = view_root.to_string_lossy();
    let base: &[&str] = match policy.agent {
        NativeAgentTarget::Antigravity => &["agy", "-p", prompt, "--output-format", "json"],
        NativeAgentTarget::ClaudeCode => &["claude", "-p", prompt, "--output-format", "json"],
        NativeAgentTarget::Codex => &["codex", "exec", prompt, "--json", "-C", view_s.as_ref()],
        NativeAgentTarget::GeminiCli => &["gemini", "-p", prompt, "--output-format", "json"],
        NativeAgentTarget::OpenCode => {
            &["opencode", "run", prompt, "--format", "json", "--dir", view_s.as_ref()]
        }
        NativeAgentTarget::CopilotCli => &["copilot", "-p", prompt],
        NativeAgentTarget::Custom => &[prompt],
    };
    let mut cmd: Vec<String> = base.iter().map(|s| (*s).to_string()).collect();
    cmd.extend(policy.cli_args.iter().cloned());
    cmd
}

/// Materializes a `$TMPDIR` view, compiles native agent policy + canary check, runs the sub-agent
/// via ACP or print fallback, audits paths & shingle leaks, and conditionally applies diff back.
pub fn dispatch_headless_agent(
    repo_root: &Path,
    manifest: &BracesManifest,
    spec: &HeadlessAgentSpec,
) -> Result<HeadlessRunReport, SandboxError> {
    let view = materialize_projected_view(repo_root, spec.role, manifest)?;
    let result = dispatch_inside_view(&view, manifest, spec);
    if result.is_err() {
        let _ = view.cleanup();
    }
    result
}

fn dispatch_inside_view(
    view: &crate::view::ProjectedView,
    manifest: &BracesManifest,
    spec: &HeadlessAgentSpec,
) -> Result<HeadlessRunReport, SandboxError> {
    let shingle_idx = build_hidden_shingle_index(&view.repo_root, &view.hidden_files);
    let mut policy = compile_native_agent_policy(
        spec.agent,
        &view.repo_root,
        &view.view_root,
        spec.role,
        manifest,
    )?;
    write_compiled_policy_files(&view.view_root, &policy)?;
    commit_view_baseline_overlay(&view.view_root)?;
    let canary = verify_isolation_canary(&policy, &view.repo_root);
    policy.achieved_isolation = canary.achieved_isolation;
    if !canary.passed {
        return Err(SandboxError::Execution(format!(
            "isolation canary self-check failed ({}): {}",
            canary.tested_mechanism, canary.detail
        )));
    }
    enforce_isolation_threshold(policy.achieved_isolation, manifest)?;

    let (exit_code, output, audit_violations) = match spec.channel {
        DispatchChannel::Acp => run_acp_channel(view, manifest, &policy, spec)?,
        DispatchChannel::PrintFallback => run_print_channel(view, manifest, &policy, spec)?,
    };

    finalize_headless_run(
        view,
        manifest,
        &policy,
        spec,
        ChannelOutcome {
            shingle_idx,
            canary_verified: canary.verified_live,
            exit_code,
            output,
            audit_violations,
        },
    )
}

struct ChannelOutcome {
    shingle_idx: HiddenShingleIndex,
    canary_verified: bool,
    exit_code: i32,
    output: String,
    audit_violations: Vec<AcpAuditViolation>,
}

fn finalize_headless_run(
    view: &crate::view::ProjectedView,
    manifest: &BracesManifest,
    policy: &CompiledNativePolicy,
    spec: &HeadlessAgentSpec,
    outcome: ChannelOutcome,
) -> Result<HeadlessRunReport, SandboxError> {
    let (_, patch_bytes) = extract_view_diff(view)?;
    let patch_text = String::from_utf8_lossy(&patch_bytes);
    let mut shingle_leaks = detect_shingle_leaks(&outcome.shingle_idx, &outcome.output);
    shingle_leaks.extend(detect_shingle_leaks(&outcome.shingle_idx, &patch_text));

    let clean = outcome.exit_code == 0
        && outcome.audit_violations.is_empty()
        && shingle_leaks.is_empty();
    let applied_files = if clean {
        apply_view_diff_and_cleanup(view, manifest)?.applied_files
    } else {
        let _ = view.cleanup();
        Vec::new()
    };
    let min_req = manifest
        .sandbox
        .effective_min_isolation_level(&manifest.project.profiles);
    let rejection_reason = (!clean).then(|| {
        format!(
            "exit_code={}, audit_violations={}, shingle_leaks={}",
            outcome.exit_code,
            outcome.audit_violations.len(),
            shingle_leaks.len()
        )
    });
    let receipt = AgentExecutionReceipt {
        principal: spec.role.principal(),
        agent: spec.agent.as_str().to_string(),
        isolation_level: policy.achieved_isolation,
        min_required_isolation: min_req,
        canary_verified: outcome.canary_verified,
        network_residual_risk: policy.achieved_isolation < IsolationLevel::I3,
        view_root: view.view_root.to_string_lossy().to_string(),
        modified_paths: applied_files.clone(),
        audit_passed: outcome.audit_violations.is_empty() && shingle_leaks.is_empty(),
        rejection_reason,
    };
    let accepted = clean && receipt.meets_isolation_policy();

    Ok(HeadlessRunReport {
        agent: spec.agent.as_str().to_string(),
        role: spec.role,
        principal: spec.role.principal(),
        channel: spec.channel,
        isolation_level: policy.achieved_isolation,
        exit_code: outcome.exit_code,
        output: outcome.output,
        applied_files,
        audit_violations: outcome.audit_violations,
        shingle_leaks,
        receipt,
        accepted,
    })
}

fn run_print_channel(
    view: &crate::view::ProjectedView,
    manifest: &BracesManifest,
    policy: &CompiledNativePolicy,
    spec: &HeadlessAgentSpec,
) -> Result<(i32, String, Vec<AcpAuditViolation>), SandboxError> {
    let cmd_line = build_print_fallback_command(policy, &view.view_root, &spec.prompt, &spec.command);
    let Some((prog, args)) = cmd_line.split_first() else {
        return Err(SandboxError::EmptyCommand);
    };
    let mut cmd = Command::new(prog);
    cmd.args(args)
        .current_dir(&view.view_root)
        .env("BRACES_SANDBOX_ROLE", role_label(spec.role));
    for (k, v) in policy.env_vars.iter().chain(spec.extra_env.iter()) {
        cmd.env(k, v);
    }
    let idle = Duration::from_secs(manifest.sandbox.idle_timeout_secs);
    let wall = Duration::from_secs(manifest.sandbox.wall_timeout_secs);
    let out = run_supervised(&mut cmd, idle, wall)?;
    let combined = format!("{}{}", out.stdout, out.stderr);
    Ok((out.exit_code, combined, Vec::new()))
}

fn run_acp_channel(
    view: &crate::view::ProjectedView,
    manifest: &BracesManifest,
    policy: &CompiledNativePolicy,
    spec: &HeadlessAgentSpec,
) -> Result<(i32, String, Vec<AcpAuditViolation>), SandboxError> {
    let cmd_line = resolve_acp_argv(spec, policy);
    let Some((prog, args)) = cmd_line.split_first() else {
        return Err(SandboxError::EmptyCommand);
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| SandboxError::Execution(format!("failed to start tokio runtime: {e}")))?;

    let state = AcpSessionState::new(view, manifest, spec.role);
    let wall = Duration::from_secs(manifest.sandbox.wall_timeout_secs);
    let run_res = rt.block_on(async {
        let mut child = spawn_acp_child(prog, args, &view.view_root, policy, spec)?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| SandboxError::Execution("ACP child stdin unavailable".to_string()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| SandboxError::Execution("ACP child stdout unavailable".to_string()))?;
        let transport = ByteStreams::new(TokioCompat(stdin), TokioCompat(stdout));
        let timed = Box::pin(tokio::time::timeout(
            wall,
            execute_acp_session(transport, state.clone(), spec.prompt.clone()),
        ))
        .await;
        let _ = child.kill().await;
        match timed {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => Err(SandboxError::Execution(format!("ACP session failed: {err}"))),
            Err(_) => Err(SandboxError::Timeout {
                kind: "acp-wall",
                elapsed_secs: manifest.sandbox.wall_timeout_secs,
                snapshot: "ACP session timed out".to_string(),
            }),
        }
    });
    let captured_out = state.output.lock().map(|g| g.clone()).unwrap_or_default();
    let captured_v = state
        .violations
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    run_res.map(|()| (0, captured_out, captured_v))
}

fn spawn_acp_child(
    prog: &str,
    args: &[String],
    view_root: &Path,
    policy: &CompiledNativePolicy,
    spec: &HeadlessAgentSpec,
) -> Result<tokio::process::Child, SandboxError> {
    let mut cmd = tokio::process::Command::new(prog);
    cmd.args(args)
        .current_dir(view_root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .env("BRACES_SANDBOX_ROLE", role_label(spec.role));
    for (k, v) in policy.env_vars.iter().chain(spec.extra_env.iter()) {
        cmd.env(k, v);
    }
    cmd.spawn()
        .map_err(|e| SandboxError::Execution(format!("failed to spawn ACP agent `{prog}`: {e}")))
}

#[derive(Clone)]
struct AcpSessionState {
    view_root: PathBuf,
    repo_root: PathBuf,
    role: Principal,
    manifest: BracesManifest,
    violations: Arc<Mutex<Vec<AcpAuditViolation>>>,
    output: Arc<Mutex<String>>,
}

impl AcpSessionState {
    fn new(
        view: &crate::view::ProjectedView,
        manifest: &BracesManifest,
        role: Principal,
    ) -> Self {
        Self {
            view_root: view.view_root.clone(),
            repo_root: view.repo_root.clone(),
            role,
            manifest: manifest.clone(),
            violations: Arc::new(Mutex::new(Vec::new())),
            output: Arc::new(Mutex::new(String::new())),
        }
    }
}

async fn execute_acp_session<OB, IB>(
    transport: ByteStreams<OB, IB>,
    state: AcpSessionState,
    prompt: String,
) -> Result<(), agent_client_protocol::Error>
where
    OB: futures::io::AsyncWrite + Send + 'static,
    IB: futures::io::AsyncRead + Send + 'static,
{
    let perm_state = state.clone();
    let notif_state = state.clone();
    Client
        .v1()
        .name("braces-acp-client")
        .on_receive_request(
            async move |req: RequestPermissionRequest, responder, _cx| {
                let outcome = evaluate_and_record_permission(&req, &perm_state);
                responder.respond(RequestPermissionResponse::new(outcome))
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_notification(
            async move |notif: SessionNotification, _cx| {
                record_session_notification(&notif, &notif_state);
                Ok(())
            },
            agent_client_protocol::on_receive_notification!(),
        )
        .connect_with(transport, async move |cx| {
            cx.send_request(InitializeRequest::new(ProtocolVersion::V1))
                .block_task()
                .await?;
            let canon_view = fs::canonicalize(&state.view_root).unwrap_or(state.view_root);
            let new_sess = NewSessionRequest::new(canon_view)
                .mcp_servers(vec![build_braces_mcp_server(state.role)]);
            let sess_resp = cx.send_request(new_sess).block_task().await?;
            let prompt_req = PromptRequest::new(sess_resp.session_id, vec![prompt.into()]);
            let _ = cx.send_request(prompt_req).block_task().await?;
            Ok(())
        })
        .await
}

fn evaluate_and_record_permission(
    req: &RequestPermissionRequest,
    state: &AcpSessionState,
) -> RequestPermissionOutcome {
    let (locs, raw) = extract_update_locations_and_input(&req.tool_call);
    let perm_ctx = AcpPermissionContext {
        view_root: &state.view_root,
        repo_root: &state.repo_root,
        role: state.role,
        manifest: &state.manifest,
    };
    let dec = evaluate_acp_permission_request(&perm_ctx, &locs, &raw);
    if let AcpPermissionDecision::Deny(reason) = &dec
        && let Ok(mut guard) = state.violations.lock()
    {
        guard.push(AcpAuditViolation {
            tool_name: "request_permission".to_string(),
            detail: reason.clone(),
        });
    }
    select_permission_outcome(&req.options, &dec)
}

fn build_braces_mcp_server(role: Principal) -> McpServer {
    let braces_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("braces"));
    McpServer::Stdio(
        McpServerStdio::new("braces", braces_exe)
            .args(vec!["mcp".to_string(), "serve".to_string()])
            .env(vec![EnvVariable::new("BRACES_SANDBOX_ROLE", role_label(role))]),
    )
}

fn resolve_acp_argv(spec: &HeadlessAgentSpec, policy: &CompiledNativePolicy) -> Vec<String> {
    let mut cmd = if spec.command.is_empty() {
        match spec.agent {
            NativeAgentTarget::OpenCode => vec!["opencode".to_string(), "acp".to_string()],
            NativeAgentTarget::ClaudeCode => vec!["claude-acp".to_string()],
            NativeAgentTarget::Codex => vec!["codex-acp".to_string()],
            NativeAgentTarget::Antigravity => vec!["antigravity-acp".to_string()],
            NativeAgentTarget::GeminiCli => vec!["gemini".to_string(), "--acp".to_string()],
            NativeAgentTarget::CopilotCli => {
                vec!["github-copilot-cli".to_string(), "--acp".to_string()]
            }
            NativeAgentTarget::Custom => Vec::new(),
        }
    } else {
        spec.command.clone()
    };
    if !cmd.is_empty() {
        cmd.extend(policy.cli_args.iter().cloned());
    }
    cmd
}

struct TokioCompat<T>(T);

impl<T: tokio::io::AsyncRead + Unpin> futures::io::AsyncRead for TokioCompat<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut read_buf = tokio::io::ReadBuf::new(buf);
        match Pin::new(&mut self.0).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> futures::io::AsyncWrite for TokioCompat<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

fn select_permission_outcome(
    options: &[PermissionOption],
    decision: &AcpPermissionDecision,
) -> RequestPermissionOutcome {
    let want_allow = matches!(decision, AcpPermissionDecision::Allow);
    let chosen = options.iter().find(|opt| {
        if want_allow {
            matches!(
                opt.kind,
                PermissionOptionKind::AllowOnce | PermissionOptionKind::AllowAlways
            )
        } else {
            matches!(
                opt.kind,
                PermissionOptionKind::RejectOnce | PermissionOptionKind::RejectAlways
            )
        }
    });
    match chosen {
        Some(opt) => {
            RequestPermissionOutcome::Selected(SelectedPermissionOutcome::new(opt.option_id.clone()))
        }
        None => RequestPermissionOutcome::Cancelled,
    }
}

fn record_session_notification(notif: &SessionNotification, state: &AcpSessionState) {
    match &notif.update {
        SessionUpdate::ToolCall(tc) => {
            let (locs, raw) = extract_tool_call_locations_and_input(tc);
            let hits = audit_tool_call_paths(
                &state.view_root,
                &state.repo_root,
                &tc.title,
                &locs,
                &raw,
            );
            if !hits.is_empty()
                && let Ok(mut g) = state.violations.lock()
            {
                g.extend(hits);
            }
        }
        SessionUpdate::ToolCallUpdate(upd) => {
            let (locs, raw) = extract_update_locations_and_input(upd);
            let hits = audit_tool_call_paths(
                &state.view_root,
                &state.repo_root,
                "tool_call_update",
                &locs,
                &raw,
            );
            if !hits.is_empty()
                && let Ok(mut g) = state.violations.lock()
            {
                g.extend(hits);
            }
        }
        SessionUpdate::AgentMessageChunk(chunk) => {
            if let Ok(json_val) = serde_json::to_value(&chunk.content)
                && let Some(text) = json_val.get("text").and_then(Value::as_str)
                && let Ok(mut g) = state.output.lock()
            {
                g.push_str(text);
            }
        }
        _ => {}
    }
}

fn extract_tool_call_locations_and_input(tc: &ToolCall) -> (Vec<String>, Value) {
    let locs = tc
        .locations
        .iter()
        .map(|l| l.path.to_string_lossy().to_string())
        .collect();
    let raw = tc.raw_input.clone().unwrap_or(Value::Null);
    (locs, raw)
}

fn extract_update_locations_and_input(upd: &ToolCallUpdate) -> (Vec<String>, Value) {
    let locs = upd
        .fields
        .locations
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|l| l.path.to_string_lossy().to_string())
        .collect();
    let raw = upd.fields.raw_input.clone().unwrap_or(Value::Null);
    (locs, raw)
}

fn check_path_outside_view(canon_view: &Path, canon_repo: &Path, raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let unwrapped = trimmed.strip_prefix("file://").unwrap_or(trimmed);
    if unwrapped == "~" || unwrapped.starts_with("~/") {
        return Some(format!(
            "out-of-view access to home directory path `{trimmed}`"
        ));
    }
    let p = Path::new(unwrapped);
    let resolved = if p.is_absolute() {
        normalize_lexical(p)
    } else {
        normalize_lexical(&canon_view.join(p))
    };
    let canon = fs::canonicalize(&resolved).unwrap_or(resolved);
    if canon.starts_with(canon_view) {
        return None;
    }
    if canon.starts_with(canon_repo) {
        return Some(format!(
            "out-of-view access to real repository path `{trimmed}`"
        ));
    }
    Some(format!(
        "out-of-view access to external path `{trimmed}`"
    ))
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                let _ = out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn relativize_in_view(canon_view: &Path, raw: &str) -> String {
    let unwrapped = raw.trim().strip_prefix("file://").unwrap_or(raw.trim());
    let p = Path::new(unwrapped);
    let resolved = if p.is_absolute() {
        normalize_lexical(p)
    } else {
        normalize_lexical(&canon_view.join(p))
    };
    let canon = fs::canonicalize(&resolved).unwrap_or(resolved);
    let rel = canon.strip_prefix(canon_view).unwrap_or(&canon);
    rel.to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

fn extract_raw_input_paths(val: &Value) -> Vec<String> {
    let mut out = Vec::new();
    collect_path_like_strings(val, false, &mut out);
    out
}

fn collect_path_like_strings(val: &Value, is_path_key: bool, out: &mut Vec<String>) {
    match val {
        Value::String(s) => extract_path_tokens_from_str(s, is_path_key, out),
        Value::Array(arr) => arr
            .iter()
            .for_each(|item| collect_path_like_strings(item, is_path_key, out)),
        Value::Object(map) => {
            for (k, v) in map {
                let path_key = is_path_like_json_key(k);
                collect_path_like_strings(v, path_key, out);
            }
        }
        _ => {}
    }
}

fn is_path_like_json_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "path" | "file_path" | "filepath" | "file" | "target" | "cwd" | "dir" | "directory" | "filename"
    )
}

fn extract_path_tokens_from_str(s: &str, is_path_key: bool, out: &mut Vec<String>) {
    if is_path_key {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            out.push(trimmed.to_string());
        }
    }
    for tok in s.split_whitespace() {
        let clean = tok.trim_matches(['\'', '"', ',', ';', '(', ')']);
        push_if_path_candidate(clean, out);
        if let Some((_, rhs)) = clean.split_once('=') {
            let rhs_clean = rhs.trim_matches(['\'', '"', ',', ';', '(', ')']);
            push_if_path_candidate(rhs_clean, out);
        }
    }
}

fn push_if_path_candidate(tok: &str, out: &mut Vec<String>) {
    if tok.is_empty() {
        return;
    }
    if tok.starts_with('/')
        || tok.starts_with("file://")
        || tok == "~"
        || tok.starts_with("~/")
        || tok == ".."
        || tok.starts_with("../")
        || tok.contains("/../")
        || tok.ends_with("/..")
    {
        out.push(tok.to_string());
    }
}

fn read_bounded_utf8(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_SHINGLE_FILE_BYTES {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_SHINGLE_FILE_BYTES).read_to_end(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

fn extract_shingle_digests(text: &str) -> Vec<String> {
    let tokens: Vec<String> = text
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|t| t.len() >= 3)
        .map(str::to_ascii_lowercase)
        .collect();
    if tokens.len() < SHINGLE_WINDOW {
        return Vec::new();
    }
    tokens
        .windows(SHINGLE_WINDOW)
        .map(|w| {
            let joined = w.join("\0");
            let hex = blake3::hash(joined.as_bytes()).to_hex().to_string();
            hex.get(..16).unwrap_or(&hex).to_string()
        })
        .collect()
}
