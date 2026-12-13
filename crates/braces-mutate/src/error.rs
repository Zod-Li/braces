use thiserror::Error;

/// Errors raised by diff-scoped AST mutation, slice execution, or oracle scaffolding.
#[derive(Debug, Error)]
pub enum MutateError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Unsupported language for mutation/oracle: `{0}`")]
    UnsupportedLanguage(String),
    #[error("Git diff invocation failed: {0}")]
    GitDiff(String),
    #[error("Mutation test execution failed: {0}")]
    Runner(String),
}
