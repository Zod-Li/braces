use thiserror::Error;

/// Errors raised by OS kernel sandboxing, Merkle witness verification, hooks, or MCP server.
#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Glob pattern error: {0}")]
    Glob(#[from] globset::Error),
    #[error("Walk error: {0}")]
    Walk(#[from] ignore::Error),
    #[error("Empty command cannot be executed inside sandbox")]
    EmptyCommand,
    #[error("Protected write-denied paths mutated during execution: {0:?}")]
    WitnessWriteViolation(Vec<String>),
    #[error("Kernel sandbox unavailable for blind role `{0}` (fail-closed)")]
    KernelSandboxUnavailable(String),
    #[error("Sandbox {kind} timeout after {elapsed_secs}s; diagnostic snapshot: {snapshot}")]
    Timeout {
        kind: &'static str,
        elapsed_secs: u64,
        snapshot: String,
    },
    #[error("Oracle tautology violation: {0}")]
    OracleTautologyViolation(String),
    #[error("Sandbox execution failed: {0}")]
    Execution(String),
}
