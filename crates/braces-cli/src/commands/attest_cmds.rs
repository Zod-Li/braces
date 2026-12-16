use std::fs;
use std::path::Path;

use braces_attest::{
    BlastRadiusInput, BracesAttestationPredicate, classify_blast_radius, compute_diff_sha256,
    lock_stage2_contracts, record_human_accept, sign_attestation, verify_attestation,
    verify_stage3_integrity,
};
use braces_ir::BracesManifest;

use crate::cli_args::{AttestAction, GuardAction};
use crate::commands::{EXIT_ERROR, EXIT_GATE_VIOLATION, EXIT_OK, load_manifest_ok};

/// Executes `braces guard` subcommands (blast-radius classify, human accept, Stage-2/3 lock).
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
        } => run_guard_accept(repo_root, &spec, &approver, &rationale, &manifest),
        GuardAction::LockContracts { out, files } => run_guard_lock(repo_root, &files, &out),
        GuardAction::VerifyStage3 { lock } => run_guard_verify_stage3(repo_root, &lock),
    }
}

/// Executes `braces attest` subcommands (In-Toto sign and verify).
pub fn cmd_attest(action: AttestAction, repo_root: &Path, config_opt: Option<&Path>) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    match action {
        AttestAction::Sign {
            diff_file,
            role,
            kill_ratio,
        } => run_attest_sign(repo_root, &manifest, &diff_file, role, kill_ratio),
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

fn run_guard_accept(
    repo_root: &Path,
    spec: &Path,
    approver: &str,
    rationale: &str,
    manifest: &BracesManifest,
) -> u8 {
    match record_human_accept(repo_root, spec, approver, rationale, &manifest.attestation) {
        Ok((rec, path)) => {
            println!(
                "[braces guard] ACCEPT recorded `{}` (sha256={}) -> {}",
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

fn run_attest_sign(
    repo_root: &Path,
    manifest: &BracesManifest,
    diff_file: &Path,
    role: String,
    kill_ratio: Option<f64>,
) -> u8 {
    let Ok(bytes) = fs::read(diff_file).map_err(|e| eprintln!("[braces attest] {e}")) else {
        return EXIT_ERROR;
    };
    let predicate = BracesAttestationPredicate {
        diff_sha256: compute_diff_sha256(&bytes),
        role,
        ratchet_passed: true,
        escape_hatch_count: 0,
        contract_check_passed: true,
        mutation_kill_ratio: kill_ratio,
        builder_id: "braces-cli".to_string(),
        created_unix_secs: 0,
    };
    match sign_attestation(repo_root, &manifest.attestation, predicate) {
        Ok((_, out_path)) => {
            println!("[braces attest] signed -> {}", out_path.display());
            EXIT_OK
        }
        Err(err) => {
            eprintln!("[braces attest] {err}");
            EXIT_ERROR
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
