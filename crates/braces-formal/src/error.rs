use thiserror::Error;

/// Errors raised by native `TLA+ / TLC` discovery, lexical scanning, model checking, and trace refinement.
#[derive(Debug, Error)]
pub enum FormalError {
    #[error("TLC toolchain missing or unusable: {0}")]
    ToolchainMissing(String),
    #[error("TLA+ specification syntax or module graph error: {0}")]
    SpecSyntax(String),
    #[error("Invalid `.cfg` directive or `@braces` pragma: {0}")]
    ConfigPragma(String),
    #[error("Trace refinement failed: {0}")]
    TraceRefinementFailed(String),
    #[error("Sandbox supervision error: {0}")]
    Sandbox(#[from] braces_sandbox::SandboxError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
