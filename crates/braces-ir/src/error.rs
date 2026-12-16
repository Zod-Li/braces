use thiserror::Error;

/// Errors emitted by `braces-ir` contract parsing and SARIF serialization.
#[derive(Debug, Error)]
pub enum IrError {
    /// Failed to parse `braces.toml`.
    #[error("failed to parse manifest TOML: {0}")]
    ManifestToml(#[from] toml::de::Error),

    /// Failed to serialize or deserialize JSON payloads.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Invalid SARIF 2.1.0 document structure or unsupported version.
    #[error("invalid SARIF 2.1.0 payload: {0}")]
    InvalidSarif(String),

    /// Semantically invalid or contradictory `braces.toml` configuration.
    #[error("invalid manifest configuration: {0}")]
    InvalidManifest(String),
}
