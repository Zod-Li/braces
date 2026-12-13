//! OS kernel epistemic sandboxing, `BLAKE3` Merkle witnesses, 5-agent config compiler, hooks, and stdio MCP server.

pub mod agent_sync;
pub mod error;
pub mod hooks;
pub mod mcp;
pub mod seatbelt;
pub mod witness;

pub use agent_sync::{GeneratedAgentFile, SyncWriteMode, sync_agent_configs};
pub use error::SandboxError;
pub use hooks::{HookDecision, HookOutcome, HookPhase, evaluate_hook_event};
pub use mcp::{McpToolBackend, McpToolDescriptor, builtin_mcp_tools, serve_mcp_stdio};
pub use seatbelt::{EnforcementBackend, SandboxRunReport, compile_seatbelt_profile, role_label, run_in_sandbox};
pub use witness::{MerkleWitness, verify_protected_unchanged};
