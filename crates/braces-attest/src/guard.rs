use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use braces_ir::AttestationConfig;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::AttestError;

const AGENT_CONTEXT_ENV_VARS: &[&str] = &[
    "BRACES_AGENT_CONTEXT",
    "BRACES_SANDBOX_ROLE",
    "CLAUDECODE",
    "CODEX_SANDBOX",
];

/// Cryptographically pinned human architect ACCEPT receipt rejecting agent-context forgery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanAcceptReceipt {
    pub spec_path: String,
    pub spec_sha256: String,
    pub approver: String,
    pub rationale: String,
    pub accepted_unix_secs: u64,
}

/// Stage-2 locked contract hashes checked during Stage-3 worker/verifier execution.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ContractLockFile {
    pub contracts: BTreeMap<String, String>,
}

/// Computes lowercase hex `SHA-256` digest of raw bytes.
#[must_use]
pub fn sha256_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Records an L1 human approval receipt, failing closed if invoked inside an agent context or bot handle.
pub fn record_human_accept(
    repo_root: &Path,
    spec_path: &Path,
    approver: &str,
    rationale: &str,
    cfg: &AttestationConfig,
) -> Result<(HumanAcceptReceipt, PathBuf), AttestError> {
    reject_agent_context()?;
    reject_banned_approver(approver, &cfg.banned_approver_patterns)?;

    let abs_spec = resolve_path(repo_root, spec_path);
    if !abs_spec.is_file() {
        return Err(AttestError::SpecNotFound(abs_spec.display().to_string()));
    }
    let bytes = fs::read(&abs_spec)?;
    let spec_sha256 = sha256_bytes(&bytes);
    let rel_spec = normalize_rel(repo_root, &abs_spec);

    let receipt = HumanAcceptReceipt {
        spec_path: rel_spec,
        spec_sha256: spec_sha256.clone(),
        approver: approver.trim().to_string(),
        rationale: rationale.trim().to_string(),
        accepted_unix_secs: now_unix_secs(),
    };
    let out_dir = resolve_path(repo_root, Path::new(&cfg.store_dir));
    fs::create_dir_all(&out_dir)?;
    let out_file = out_dir.join(format!("accept_{}.json", &spec_sha256[..16]));
    fs::write(&out_file, format!("{}\n", serde_json::to_string_pretty(&receipt)?))?;
    Ok((receipt, out_file))
}

/// Locks Stage-2 contract files by `SHA-256` into `lock_out`.
pub fn lock_stage2_contracts(
    repo_root: &Path,
    contract_paths: &[String],
    lock_out: &Path,
) -> Result<ContractLockFile, AttestError> {
    let mut contracts = BTreeMap::new();
    for rel in contract_paths {
        let abs = resolve_path(repo_root, Path::new(rel));
        if !abs.is_file() {
            return Err(AttestError::SpecNotFound(abs.display().to_string()));
        }
        let digest = sha256_bytes(&fs::read(&abs)?);
        contracts.insert(rel.replace('\\', "/"), digest);
    }
    let lock = ContractLockFile { contracts };
    let abs_lock = resolve_path(repo_root, lock_out);
    if let Some(parent) = abs_lock.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(&abs_lock, format!("{}\n", serde_json::to_string_pretty(&lock)?))?;
    Ok(lock)
}

/// Verifies every Stage-2 locked contract file still matches its pinned `SHA-256`.
pub fn verify_stage3_integrity(repo_root: &Path, lock_path: &Path) -> Result<ContractLockFile, AttestError> {
    let abs_lock = resolve_path(repo_root, lock_path);
    if !abs_lock.is_file() {
        return Err(AttestError::SpecNotFound(abs_lock.display().to_string()));
    }
    let lock: ContractLockFile = serde_json::from_str(&fs::read_to_string(&abs_lock)?)?;
    for (rel, expected) in &lock.contracts {
        let abs = resolve_path(repo_root, Path::new(rel));
        if !abs.is_file() {
            return Err(AttestError::ContractTampered {
                file: rel.clone(),
                expected: expected.clone(),
                actual: "<missing>".to_string(),
            });
        }
        let actual = sha256_bytes(&fs::read(&abs)?);
        if actual != *expected {
            return Err(AttestError::ContractTampered {
                file: rel.clone(),
                expected: expected.clone(),
                actual,
            });
        }
    }
    Ok(lock)
}

fn reject_agent_context() -> Result<(), AttestError> {
    for var in AGENT_CONTEXT_ENV_VARS {
        if let Ok(val) = std::env::var(var)
            && !val.trim().is_empty()
            && val.trim() != "0"
        {
            return Err(AttestError::AgentContextForbidden((*var).to_string()));
        }
    }
    Ok(())
}

fn reject_banned_approver(approver: &str, banned: &[String]) -> Result<(), AttestError> {
    let trimmed = approver.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.is_empty() {
        return Err(AttestError::BannedApproverHandle(
            trimmed.to_string(),
            "<empty>".to_string(),
        ));
    }
    for pat in banned {
        let p_low = pat.trim().to_ascii_lowercase();
        if !p_low.is_empty() && lower.contains(&p_low) {
            return Err(AttestError::BannedApproverHandle(
                trimmed.to_string(),
                pat.clone(),
            ));
        }
    }
    Ok(())
}

fn resolve_path(repo_root: &Path, p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        repo_root.join(p)
    }
}

fn normalize_rel(repo_root: &Path, p: &Path) -> String {
    p.strip_prefix(repo_root)
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\\', "/")
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
