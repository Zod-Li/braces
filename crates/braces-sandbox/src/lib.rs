//! OS kernel epistemic sandboxing, `$TMPDIR` projected views, native agent policy compiler,
//! headless ACP runner, scoped `BLAKE3` Merkle witnesses, hooks, and official `rmcp` stdio server.

pub mod acp_runner;
mod agent_merge;
pub mod agent_sync;
mod embedded_skills;
pub mod error;
pub mod git_proxy;
pub mod hooks;
pub mod linux_landlock;
pub mod mcp;
pub mod oracle_guard;
pub mod policy_compiler;
pub mod seatbelt;
pub mod session;
pub mod test_broker;
pub mod view;
pub mod watchdog;
pub mod witness;

pub use acp_runner::{
    AcpAuditViolation, AcpPermissionContext, AcpPermissionDecision, DispatchChannel,
    HeadlessAgentSpec, HeadlessRunReport, HiddenShingleIndex, ShingleLeakHit,
    audit_tool_call_paths, build_hidden_shingle_index, build_print_fallback_command,
    detect_shingle_leaks, dispatch_headless_agent, evaluate_acp_permission_request,
};
pub use agent_sync::{GeneratedAgentFile, SyncWriteMode, sync_agent_configs};
pub use error::SandboxError;
#[cfg(unix)]
pub use git_proxy::run_git_proxy_client;
pub use hooks::{
    HookDecision, HookEvalContext, HookOutcome, HookPhase, HookWireFormat, HookWireResponse,
    QuarantineTombstone, StopLoopAction, check_and_record_stop_failure, classify_stop_payload,
    clear_quarantine_tombstone, clear_stop_failure_state, current_stop_failure_count,
    evaluate_hook_event, extract_edited_rel_path, extract_workspace_root_hint,
    load_quarantine_tombstone, render_hook_wire_response, resolve_effective_hook_role,
    resolve_quarantine_path, write_quarantine_tombstone,
};
pub use linux_landlock::{LandlockExecPolicy, exec_under_landlock};
pub use mcp::{
    BracesMcpServer, McpToolBackend, McpToolDescriptor, builtin_mcp_tools, serve_mcp_stdio,
};
pub use policy_compiler::{
    CanaryCheckReport, CompiledNativePolicy, GeneratedPolicyFile, NativeAgentTarget,
    compile_native_agent_policy, enforce_isolation_threshold, verify_isolation_canary,
    write_compiled_policy_files,
};
pub use seatbelt::{
    EnforcementBackend, SandboxRunReport, compile_seatbelt_profile_for_manifest, role_label,
    run_in_sandbox,
};
pub use session::{
    GitDirs, LatchDelta, SessionSeal, capture_worktree_oid, create_sealed_worktree,
    diff_worktree_files, extract_session_id, load_or_init_session_seal,
    resolve_contracts_lock_path, resolve_git_dirs, resolve_session_seal_path,
    update_session_latch,
};
pub use oracle_guard::{
    OracleFailureRecord, OracleTautologyViolation, check_oracle_tautology_for_repo,
    detect_oracle_tautology, extract_failure_actual_values, load_oracle_failures,
    record_oracle_failures,
};
pub use test_broker::{
    StructuredTestCase, TestBrokerReport, TestFailureKind, TestOutcomeStatus,
    parse_structured_test_results, redact_private_impl_frames, run_test_broker,
};
pub use view::{
    ProjectedView, ViewApplyReport, apply_view_diff_and_cleanup, extract_public_api_surface,
    extract_view_diff, materialize_projected_view, validate_view_write_paths,
};
pub use watchdog::{SupervisedOutput, run_supervised};
pub use witness::{MerkleWitness, verify_protected_unchanged};
