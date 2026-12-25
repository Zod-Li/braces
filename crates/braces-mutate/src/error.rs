use thiserror::Error;

/// Errors raised by diff scoping, external mutation execution, or report ingestion.
#[derive(Debug, Error)]
pub enum MutateError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Git diff invocation failed: {0}")]
    GitDiff(String),
    #[error("No mutation command configured; set `[mutation].command` in braces.toml")]
    MissingCommand,
    #[error("External mutation command rejected or unavailable: {0}")]
    UnsafeExecutable(String),
    #[error("External mutation command failed (exit={code}): {stderr}")]
    CommandFailed { code: i32, stderr: String },
    #[error("Mutation report file not found: {0}")]
    ReportNotFound(String),
    #[error("Failed to parse external mutation report: {0}")]
    ReportParse(String),
    #[error("Fail-closed: mutable production AST changed in diff, but external mutation report yielded 0 viable mutants")]
    ZeroMutantsOnMutableDiff,
    #[error("Sandbox watchdog error: {0}")]
    Sandbox(#[from] braces_sandbox::SandboxError),
}
