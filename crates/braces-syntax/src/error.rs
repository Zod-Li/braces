use thiserror::Error;

/// Errors returned by `braces-syntax` rule loading, rule testing, and AST scanning.
#[derive(Debug, Error)]
pub enum SyntaxError {
    /// Failed to read or walk a file on disk.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Failed to parse or validate an `ast-grep` rule YAML file.
    #[error("invalid rule configuration: {0}")]
    RuleConfig(String),

    /// Failed to parse a YAML rule-test suite.
    #[error("invalid rule test suite: {0}")]
    RuleTestParse(String),

    /// Invalid glob pattern in rule or manifest ignores.
    #[error("invalid glob pattern: {0}")]
    Glob(#[from] globset::Error),

    /// Failed to compile an internal regular expression.
    #[error("invalid regex pattern: {0}")]
    Regex(#[from] regex::Error),

    /// Failed to traverse repository directory tree.
    #[error("directory walk error: {0}")]
    Walk(#[from] ignore::Error),
}
