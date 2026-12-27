use thiserror::Error;

/// Errors emitted when loading, evaluating, or tightening a ratchet baseline.
#[derive(Debug, Error)]
pub enum RatchetError {
    /// Failed to read or write the baseline file.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Failed to parse or serialize baseline JSON.
    #[error("baseline JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Invalid glob pattern in `zero_tolerance_in`.
    #[error("invalid zero-tolerance glob: {0}")]
    Glob(#[from] globset::Error),

    /// Invalid or unsafe sharded suppression file (symlink, oversize, path traversal, or stem mismatch).
    #[error("invalid suppression shard: {0}")]
    InvalidShard(String),

    /// Refused to tighten baseline while active ratchet regressions exist.
    #[error("cannot tighten baseline while {0} ratchet violation(s) remain")]
    TightenBlockedByViolations(usize),
}
