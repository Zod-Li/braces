use thiserror::Error;

/// Errors raised by 4D blast-radius routing, human L1 approval isolation, and In-Toto attestations.
#[derive(Debug, Error)]
pub enum AttestError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Glob pattern error: {0}")]
    Glob(#[from] globset::Error),
    #[error("Refused human ACCEPT inside agent context environment (`{0}`)")]
    AgentContextForbidden(String),
    #[error("Approver handle `{0}` matches forbidden agent/bot pattern `{1}`")]
    BannedApproverHandle(String, String),
    #[error("Target spec file not found: {0}")]
    SpecNotFound(String),
    #[error("Stage-2 locked contract integrity mismatch on `{file}`: expected `{expected}`, got `{actual}`")]
    ContractTampered {
        file: String,
        expected: String,
        actual: String,
    },
    #[error("In-Toto attestation verification failed: {0}")]
    AttestationTampered(String),
    #[error("OpenSSH L1 signature verification failed: {0}")]
    SignatureVerificationFailed(String),
}
