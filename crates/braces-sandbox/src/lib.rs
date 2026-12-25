//! OS kernel epistemic sandboxing, scoped `BLAKE3` Merkle witnesses, ephemeral UDS git broker,
//! whitelisted `TestBroker`, hooks, and stdio MCP server.

mod agent_merge;
pub mod agent_sync;
mod embedded_skills;
pub mod error;
pub mod git_proxy;
pub mod hooks;
pub mod mcp;
pub mod seatbelt;
pub mod session;
pub mod test_broker;
pub mod watchdog;
pub mod witness;

pub use agent_sync::{GeneratedAgentFile, SyncWriteMode, sync_agent_configs};
pub use error::SandboxError;
#[cfg(unix)]
pub use git_proxy::run_git_proxy_client;
pub use hooks::{
    HookDecision, HookEvalContext, HookOutcome, HookPhase, HookWireFormat, HookWireResponse,
    StopLoopAction, check_and_record_stop_failure, classify_stop_payload, clear_stop_failure_state,
    evaluate_hook_event, extract_edited_rel_path, extract_workspace_root_hint,
    render_hook_wire_response, resolve_effective_hook_role,
};
pub use mcp::{McpToolBackend, McpToolDescriptor, builtin_mcp_tools, serve_mcp_stdio};
pub use seatbelt::{
    EnforcementBackend, SandboxRunReport, compile_seatbelt_profile_for_manifest, role_label,
    run_in_sandbox,
};
pub use session::{
    LatchDelta, SessionSeal, capture_worktree_oid, create_sealed_worktree, diff_worktree_files,
    extract_session_id, load_or_init_session_seal, resolve_session_seal_path, shell_single_quote,
    update_session_latch,
};
pub use test_broker::{TestBrokerReport, redact_private_impl_frames, run_test_broker};
pub use watchdog::{SupervisedOutput, run_supervised};
pub use witness::{MerkleWitness, verify_protected_unchanged};
