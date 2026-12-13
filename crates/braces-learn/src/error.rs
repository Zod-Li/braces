use thiserror::Error;

/// Errors raised during counterexample-driven rule synthesis or corpus backtesting.
#[derive(Debug, Error)]
pub enum LearnError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("YAML parse error: {0}")]
    Yaml(#[from] serde_saphyr::Error),
    #[error("Syntax engine error: {0}")]
    Syntax(#[from] braces_syntax::SyntaxError),
    #[error("Synthesis failed: {0}")]
    Synthesis(String),
}
