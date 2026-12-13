use thiserror::Error;

/// Errors raised by formal invariant expression parsing, projection, or trace refinement verification.
#[derive(Debug, Error)]
pub enum FormalError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Invalid formal expression `{0}`")]
    ParseExpr(String),
    #[error("Evaluation error: {0}")]
    Eval(String),
    #[error("TLC execution failed: {0}")]
    Tlc(String),
}
