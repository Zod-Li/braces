//! OS kernel epistemic sandboxing, `BLAKE3` Merkle witnesses, 5-agent zero-trust compiler, hooks, and stdio MCP server.

mod agent_merge;
pub mod agent_sync;
mod embedded_skills;
pub mod error;
pub mod hooks;
pub mod mcp;
pub mod seatbelt;
pub mod witness;

pub use agent_sync::{GeneratedAgentFile, SyncWriteMode, sync_agent_configs};
pub use error::SandboxError;
pub use hooks::{
    HookDecision, HookEvalContext, HookOutcome, HookPhase, HookWireFormat, HookWireResponse,
    StopLoopAction, check_and_record_stop_failure, classify_stop_payload, clear_stop_failure_state,
    evaluate_hook_event, extract_edited_rel_path, extract_workspace_root_hint,
    render_hook_wire_response, resolve_effective_hook_role,
};
pub use mcp::{McpToolBackend, McpToolDescriptor, builtin_mcp_tools, serve_mcp_stdio};
pub use seatbelt::{
    EnforcementBackend, SandboxRunReport, compile_seatbelt_profile, role_label, run_in_sandbox,
};
pub use witness::{MerkleWitness, verify_protected_unchanged};
