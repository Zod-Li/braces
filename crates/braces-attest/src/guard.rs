use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use braces_ir::AttestationConfig;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::AttestError;

const L1_SSH_NAMESPACE: &str = "braces-l1-accept";
const DEFAULT_ALLOWED_SIGNERS: &str = "config/allowed_signers";

/// Cryptographically verified human architect ACCEPT receipt backed by OpenSSH `ssh-keygen -Y verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanAcceptReceipt {
    pub spec_path: String,
    pub spec_sha256: String,
    pub sig_sha256: String,
    pub signers_file: String,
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

/// Inputs for an OpenSSH-verified human architect L1 ACCEPT receipt.
pub struct HumanAcceptSpec<'a> {
    pub spec_path: &'a Path,
    pub approver: &'a str,
    pub rationale: &'a str,
    pub sig_path: &'a Path,
    pub allowed_signers_opt: Option<&'a Path>,
}

/// Records an L1 human approval receipt after verifying a real OpenSSH detached signature
/// against `config/allowed_signers` (`ssh-keygen -Y verify -n braces-l1-accept`).
pub fn record_human_accept(
    repo_root: &Path,
    req: &HumanAcceptSpec<'_>,
    cfg: &AttestationConfig,
) -> Result<(HumanAcceptReceipt, PathBuf), AttestError> {
    reject_banned_approver(req.approver, &cfg.banned_approver_patterns)?;

    let abs_spec = resolve_path(repo_root, req.spec_path);
    if !abs_spec.is_file() {
        return Err(AttestError::SpecNotFound(abs_spec.display().to_string()));
    }
    let abs_sig = resolve_path(repo_root, req.sig_path);
    if !abs_sig.is_file() {
        return Err(AttestError::SignatureVerificationFailed(format!(
            "detached signature file not found: {}",
            abs_sig.display()
        )));
    }
    let abs_signers = match req.allowed_signers_opt {
        Some(p) => resolve_path(repo_root, p),
        None => repo_root.join(DEFAULT_ALLOWED_SIGNERS),
    };
    if !abs_signers.is_file() {
        return Err(AttestError::SignatureVerificationFailed(format!(
            "allowed_signers file not found: {}",
            abs_signers.display()
        )));
    }

    let spec_bytes = fs::read(&abs_spec)?;
    let sig_bytes = fs::read(&abs_sig)?;
    verify_openssh_signature(&spec_bytes, &abs_sig, &abs_signers, req.approver.trim())?;

    let spec_sha256 = sha256_bytes(&spec_bytes);
    let sig_sha256 = sha256_bytes(&sig_bytes);
    let rel_spec = normalize_rel(repo_root, &abs_spec);
    let rel_signers = normalize_rel(repo_root, &abs_signers);

    let receipt = HumanAcceptReceipt {
        spec_path: rel_spec,
        spec_sha256: spec_sha256.clone(),
        sig_sha256,
        signers_file: rel_signers,
        approver: req.approver.trim().to_string(),
        rationale: req.rationale.trim().to_string(),
        accepted_unix_secs: now_unix_secs(),
    };
    let out_dir = resolve_path(repo_root, Path::new(&cfg.store_dir));
    fs::create_dir_all(&out_dir)?;
    let sha_short = spec_sha256.get(..16).unwrap_or(&spec_sha256);
    let out_file = out_dir.join(format!("accept_{sha_short}.json"));
    fs::write(&out_file, format!("{}\n", serde_json::to_string_pretty(&receipt)?))?;
    Ok((receipt, out_file))
}

fn verify_openssh_signature(
    payload: &[u8],
    sig_path: &Path,
    allowed_signers: &Path,
    principal: &str,
) -> Result<(), AttestError> {
    let mut child = Command::new("/usr/bin/ssh-keygen")
        .args(["-Y", "verify", "-f"])
        .arg(allowed_signers)
        .args(["-I", principal, "-n", L1_SSH_NAMESPACE, "-s"])
        .arg(sig_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            AttestError::SignatureVerificationFailed(format!("failed to spawn ssh-keygen: {e}"))
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(payload)?;
    }
    let output = child.wait_with_output()?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if stderr.is_empty() { stdout } else { stderr };
        Err(AttestError::SignatureVerificationFailed(detail))
    }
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
    let abs_lock = resolve_git_aware_path(repo_root, lock_out);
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
    let abs_lock = resolve_git_aware_path(repo_root, lock_path);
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

fn resolve_git_aware_path(repo_root: &Path, p: &Path) -> PathBuf {
    if !p.is_absolute()
        && let Ok(rest) = p.strip_prefix(".git")
        && let Some(git_dir) = braces_ir::resolve_git_dir_for_repo(repo_root)
    {
        return git_dir.join(rest);
    }
    resolve_path(repo_root, p)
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
