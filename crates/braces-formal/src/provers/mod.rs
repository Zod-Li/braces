pub mod aeneas_lean4;
pub(crate) mod common;
pub mod crosshair;
pub mod kani;
pub mod rocq;
pub mod verus;

use std::path::Path;
use std::str::FromStr;

use braces_ir::{FormalAssurancePolicy, FormalConfig, FormalProofReceipt, IgnoreMatcher};
use serde::{Deserialize, Serialize};

use crate::FormalError;

pub use aeneas_lean4::{
    audit_lean4_source, extract_lean4_source_sha256, validate_lean4_print_axioms,
    verify_aeneas_lean4,
};
pub use crosshair::{audit_crosshair_python_source, verify_crosshair};
pub use kani::{audit_kani_rust_source, verify_kani};
pub use rocq::{audit_rocq_source, validate_rocq_assumptions, verify_rocq};
pub use verus::{audit_verus_source, verify_verus};

/// Supported Layer-4B formal proof driver backends (`ADR-0010`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProverDriver {
    Kani,
    Verus,
    AeneasLean4,
    Rocq,
    Crosshair,
}

impl ProverDriver {
    /// Canonical lowercase kebab-case driver name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Kani => "kani",
            Self::Verus => "verus",
            Self::AeneasLean4 => "aeneas-lean4",
            Self::Rocq => "rocq",
            Self::Crosshair => "crosshair",
        }
    }
}

impl FromStr for ProverDriver {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "kani" => Ok(Self::Kani),
            "verus" => Ok(Self::Verus),
            "aeneas-lean4" | "aeneas_lean4" | "lean4" => Ok(Self::AeneasLean4),
            "rocq" | "coq" => Ok(Self::Rocq),
            "crosshair" => Ok(Self::Crosshair),
            other => Err(format!(
                "unsupported prover driver `{other}` (expected kani, verus, aeneas-lean4, rocq, or crosshair)"
            )),
        }
    }
}

/// Execution context for running a Layer-4B formal prover driver.
pub struct ProverExecCtx<'a> {
    pub repo_root: &'a Path,
    pub formal_cfg: &'a FormalConfig,
    pub target_path: &'a Path,
    pub proof_path: Option<&'a Path>,
}

/// Dispatches a Layer-4B prover driver, always executing static cheat audits before invoking external tools.
pub fn run_prover_driver(
    driver: ProverDriver,
    ctx: &ProverExecCtx<'_>,
) -> Result<FormalProofReceipt, FormalError> {
    match driver {
        ProverDriver::Kani => verify_kani(ctx),
        ProverDriver::Verus => verify_verus(ctx),
        ProverDriver::AeneasLean4 => verify_aeneas_lean4(ctx),
        ProverDriver::Rocq => verify_rocq(ctx),
        ProverDriver::Crosshair => verify_crosshair(ctx),
    }
}

/// Evaluates `[formal].policies` against matching workspace files, failing closed whenever
/// `granted_assurance < policy.min_assurance` (including `Unavailable` -> `Unverified`).
#[must_use]
pub fn evaluate_formal_assurance_policies(
    repo_root: &Path,
    formal_cfg: &FormalConfig,
    candidate_files: &[String],
) -> Vec<String> {
    let mut failures = Vec::new();
    for policy in &formal_cfg.policies {
        evaluate_single_policy(repo_root, formal_cfg, policy, candidate_files, &mut failures);
    }
    failures
}

fn evaluate_single_policy(
    repo_root: &Path,
    formal_cfg: &FormalConfig,
    policy: &FormalAssurancePolicy,
    candidate_files: &[String],
    failures: &mut Vec<String>,
) {
    let glob = IgnoreMatcher::compile_lossy(std::slice::from_ref(&policy.path_glob));
    let targets: Vec<&String> = candidate_files
        .iter()
        .filter(|rel| glob.is_ignored(rel))
        .collect();
    if targets.is_empty() {
        failures.push(format!(
            "[formal-policy] policy `{}` (min_assurance=`{}`) matched 0 workspace files (fail-closed)",
            policy.path_glob,
            policy.min_assurance.as_str()
        ));
        return;
    }
    for rel in targets {
        let driver = match resolve_policy_driver(policy.driver.as_deref(), rel) {
            Ok(d) => d,
            Err(msg) => {
                failures.push(format!("[formal-policy] {rel}: {msg}"));
                continue;
            }
        };
        let (target_buf, proof_buf) = resolve_policy_target_and_proof(driver, rel);
        let ctx = ProverExecCtx {
            repo_root,
            formal_cfg,
            target_path: &target_buf,
            proof_path: proof_buf.as_deref(),
        };
        match run_prover_driver(driver, &ctx) {
            Ok(receipt) if receipt.granted_assurance >= policy.min_assurance => {}
            Ok(receipt) => {
                let why = if receipt.rejection_reasons.is_empty() {
                    receipt.status.clone()
                } else {
                    receipt.rejection_reasons.join("; ")
                };
                failures.push(format!(
                    "[formal-policy] {rel}: driver `{}` granted `{}` < required `{}` ({why})",
                    receipt.driver,
                    receipt.granted_assurance.as_str(),
                    policy.min_assurance.as_str()
                ));
            }
            Err(err) => {
                failures.push(format!("[formal-policy] {rel}: {err}"));
            }
        }
    }
}

fn resolve_policy_target_and_proof(
    driver: ProverDriver,
    rel: &str,
) -> (std::path::PathBuf, Option<std::path::PathBuf>) {
    let p = std::path::PathBuf::from(rel);
    if driver == ProverDriver::AeneasLean4
        && p.extension().and_then(|e| e.to_str()) == Some("lean")
    {
        return (p.with_extension("rs"), Some(p));
    }
    (p, None)
}

fn resolve_policy_driver(explicit: Option<&str>, rel: &str) -> Result<ProverDriver, String> {
    if let Some(raw) = explicit {
        return raw.parse::<ProverDriver>();
    }
    match Path::new(rel).extension().and_then(|e| e.to_str()) {
        Some("v") => Ok(ProverDriver::Rocq),
        Some("lean") => Ok(ProverDriver::AeneasLean4),
        Some("py") => Ok(ProverDriver::Crosshair),
        _ => Ok(ProverDriver::Kani),
    }
}
