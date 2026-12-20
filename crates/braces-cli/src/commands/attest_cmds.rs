use std::fs;
use std::path::Path;

use braces_attest::{
    BlastRadiusInput, HumanAcceptSpec, classify_blast_radius, compute_diff_sha256,
    lock_stage2_contracts, record_human_accept, verify_attestation, verify_stage3_integrity,
};
use braces_ir::BracesManifest;

use crate::cli_args::{AttestAction, GuardAction};
use crate::commands::{EXIT_ERROR, EXIT_GATE_VIOLATION, EXIT_OK, load_manifest_ok};

/// Executes `braces guard` subcommands (blast-radius classify, OpenSSH-signed human accept, Stage-2/3 lock).
pub fn cmd_guard(action: GuardAction, repo_root: &Path, config_opt: Option<&Path>) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    match action {
        GuardAction::Classify {
            changed,
            loc_delta,
            assertion_drop,
        } => run_guard_classify(&manifest, changed, loc_delta, assertion_drop),
        GuardAction::Accept {
            spec,
            approver,
            rationale,
            sig,
            signers,
        } => run_guard_accept(
            repo_root,
            &GuardAcceptInput {
                spec: &spec,
                approver: &approver,
                rationale: &rationale,
                sig: &sig,
                signers: signers.as_deref(),
            },
            &manifest,
        ),
        GuardAction::LockContracts { out, files } => run_guard_lock(repo_root, &files, &out),
        GuardAction::VerifyStage3 { lock } => run_guard_verify_stage3(repo_root, &lock),
    }
}

/// Executes `braces attest` subcommands (In-Toto verification; fake local `attest sign` removed in Kernel v2).
pub fn cmd_attest(action: AttestAction, repo_root: &Path, config_opt: Option<&Path>) -> u8 {
    let Ok((_, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    match action {
        AttestAction::Verify {
            attestation,
            diff_file,
        } => run_attest_verify(&attestation, &diff_file),
    }
}

fn run_guard_classify(
    manifest: &BracesManifest,
    changed_files: Vec<String>,
    estimated_loc_delta: u32,
    test_assertion_drop: i64,
) -> u8 {
    let input = BlastRadiusInput {
        changed_files,
        estimated_loc_delta,
        domains_touched: Vec::new(),
        test_assertion_drop,
    };
    match classify_blast_radius(&input, manifest) {
        Ok(dec) => {
            if let Ok(json) = serde_json::to_string_pretty(&dec) {
                println!("{json}");
            }
            EXIT_OK
        }
        Err(err) => {
            eprintln!("[braces guard] {err}");
            EXIT_ERROR
        }
    }
}

struct GuardAcceptInput<'a> {
    spec: &'a Path,
    approver: &'a str,
    rationale: &'a str,
    sig: &'a Path,
    signers: Option<&'a Path>,
}

fn run_guard_accept(repo_root: &Path, input: &GuardAcceptInput<'_>, manifest: &BracesManifest) -> u8 {
    let req = HumanAcceptSpec {
        spec_path: input.spec,
        approver: input.approver,
        rationale: input.rationale,
        sig_path: input.sig,
        allowed_signers_opt: input.signers,
    };
    match record_human_accept(repo_root, &req, &manifest.attestation) {
        Ok((rec, path)) => {
            println!(
                "[braces guard] SSH-verified ACCEPT recorded `{}` (sha256={}) -> {}",
                rec.spec_path,
                rec.spec_sha256,
                path.display()
            );
            EXIT_OK
        }
        Err(err) => {
            eprintln!("[braces guard] {err}");
            EXIT_GATE_VIOLATION
        }
    }
}

fn run_guard_lock(repo_root: &Path, files: &[String], out: &Path) -> u8 {
    match lock_stage2_contracts(repo_root, files, out) {
        Ok(lock) => {
            println!(
                "[braces guard] locked {} contract file(s) -> {}",
                lock.contracts.len(),
                out.display()
            );
            EXIT_OK
        }
        Err(err) => {
            eprintln!("[braces guard] {err}");
            EXIT_ERROR
        }
    }
}

fn run_guard_verify_stage3(repo_root: &Path, lock: &Path) -> u8 {
    match verify_stage3_integrity(repo_root, lock) {
        Ok(l) => {
            println!(
                "[braces guard] Stage-3 integrity PASS ({} contract files)",
                l.contracts.len()
            );
            EXIT_OK
        }
        Err(err) => {
            eprintln!("[braces guard] {err}");
            EXIT_GATE_VIOLATION
        }
    }
}

fn run_attest_verify(attestation: &Path, diff_file: &Path) -> u8 {
    let Ok(bytes) = fs::read(diff_file).map_err(|e| eprintln!("[braces attest] {e}")) else {
        return EXIT_ERROR;
    };
    let sha = compute_diff_sha256(&bytes);
    match verify_attestation(attestation, &sha) {
        Ok(_) => {
            println!("[braces attest] verification PASS (diff_sha256={sha})");
            EXIT_OK
        }
        Err(err) => {
            eprintln!("[braces attest] {err}");
            EXIT_GATE_VIOLATION
        }
    }
}
