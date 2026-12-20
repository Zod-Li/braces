use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::AttestError;
use crate::guard::sha256_bytes;

/// In-Toto v1.0 subject descriptor bound to `diff_sha256`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InTotoSubject {
    pub name: String,
    pub digest: BTreeMap<String, String>,
}

/// Deterministic verification evidence embedded inside the In-Toto predicate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BracesAttestationPredicate {
    pub diff_sha256: String,
    pub role: String,
    pub ratchet_passed: bool,
    pub escape_hatch_count: usize,
    pub contract_check_passed: bool,
    pub mutation_kill_ratio: Option<f64>,
    pub builder_id: String,
    pub created_unix_secs: u64,
}

/// Standard In-Toto v1.0 Statement persisted per verified diff.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InTotoStatement {
    #[serde(rename = "_type")]
    pub statement_type: String,
    pub subject: Vec<InTotoSubject>,
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    pub predicate: BracesAttestationPredicate,
}

/// Computes canonical `SHA-256` of diff bytes for In-Toto binding.
#[must_use]
pub fn compute_diff_sha256(diff_bytes: &[u8]) -> String {
    sha256_bytes(diff_bytes)
}

/// Verifies an In-Toto v1.0 bundle against `expected_diff_sha256` and structural validity.
pub fn verify_attestation(
    attestation_path: &Path,
    expected_diff_sha256: &str,
) -> Result<InTotoStatement, AttestError> {
    let raw = fs::read_to_string(attestation_path)?;
    let stmt: InTotoStatement = serde_json::from_str(&raw)?;
    if stmt.statement_type != "https://in-toto.io/Statement/v1" {
        return Err(AttestError::AttestationTampered(format!(
            "unexpected _type `{}`",
            stmt.statement_type
        )));
    }
    let subject_sha = stmt
        .subject
        .first()
        .and_then(|s| s.digest.get("sha256"))
        .map(String::as_str)
        .unwrap_or_default();
    if subject_sha != expected_diff_sha256 || stmt.predicate.diff_sha256 != expected_diff_sha256 {
        return Err(AttestError::AttestationTampered(format!(
            "diff_sha256 mismatch: expected `{expected_diff_sha256}`, subject=`{subject_sha}`, predicate=`{}`",
            stmt.predicate.diff_sha256
        )));
    }
    if !stmt.predicate.ratchet_passed || !stmt.predicate.contract_check_passed {
        return Err(AttestError::AttestationTampered(
            "attestation records failed verification gate".to_string(),
        ));
    }
    Ok(stmt)
}
