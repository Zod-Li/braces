use thiserror::Error;

/// Errors emitted by `braces-semantic` graph and contract verification.
#[derive(Debug, Error)]
pub enum SemanticError {
    /// Invalid glob pattern in entrypoint configuration.
    #[error("invalid entrypoint glob pattern: {0}")]
    Glob(#[from] globset::Error),
}
