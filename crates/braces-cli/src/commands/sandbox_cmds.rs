use std::fs;
use std::io::{BufReader, Read};
use std::path::Path;

use braces_attest::{
    BlastRadiusInput, BracesAttestationPredicate, classify_blast_radius, compute_diff_sha256,
    lock_stage2_contracts, record_human_accept, sign_attestation, verify_attestation,
    verify_stage3_integrity,
};
use braces_ir::SandboxRole;
use braces_sandbox::{
    HookOutcome, MerkleWitness, SyncWriteMode, compile_seatbelt_profile, evaluate_hook_event,
    run_in_sandbox, serve_mcp_stdio, sync_agent_configs, verify_protected_unchanged,
};

use crate::cli_args::{
    AttestAction, GuardAction, HookPhaseArg, McpAction, RoleArg, SandboxAction,
};
use crate::commands::{EXIT_ERROR, EXIT_GATE_VIOLATION, EXIT_OK, load_manifest_ok};
use crate::mcp_backend::LiveMcpBackend;

pub fn cmd_sandbox(action: SandboxAction, repo_root: &Path, config_opt: Option<&Path>) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    match action {
        SandboxAction::PrintProfile { role } => run_print_profile(repo_root, &manifest, role.into()),
        SandboxAction::Run { role, cmd } => run_sandbox_exec(repo_root, &manifest, role.into(), &cmd),
        SandboxAction::VerifyWitness { before, after, role } => {
            run_verify_witness(&manifest, &before, &after, role.into())
        }
    }
}

fn run_print_profile(repo_root: &Path, manifest: &braces_ir::BracesManifest, role: SandboxRole) -> u8 {
    let policy = manifest.sandbox.policy_for_role(role);
    match compile_seatbelt_profile(repo_root, &policy) {
        Ok(sbpl) => { println!("{sbpl}"); EXIT_OK }
        Err(err) => { eprintln!("[braces] {err}"); EXIT_ERROR }
    }
}

fn run_sandbox_exec(
    repo_root: &Path,
    manifest: &braces_ir::BracesManifest,
    role: SandboxRole,
    cmd: &[String],
) -> u8 {
    match run_in_sandbox(repo_root, role, manifest, cmd) {
        Ok(rep) => {
            if !rep.stdout.is_empty() { print!("{}", rep.stdout); }
            if !rep.stderr.is_empty() { eprint!("{}", rep.stderr); }
            if rep.exit_code == 0 { EXIT_OK } else { EXIT_GATE_VIOLATION }
        }
        Err(err) => { eprintln!("[braces sandbox] {err}"); EXIT_GATE_VIOLATION }
    }
}

fn run_verify_witness(
    manifest: &braces_ir::BracesManifest,
    before: &Path,
    after: &Path,
    role: SandboxRole,
) -> u8 {
    let policy = manifest.sandbox.policy_for_role(role);
    let Ok(b) = MerkleWitness::load(before).map_err(|e| eprintln!("[braces] {e}")) else {
        return EXIT_ERROR;
    };
    let Ok(a) = MerkleWitness::load(after).map_err(|e| eprintln!("[braces] {e}")) else {
        return EXIT_ERROR;
    };
    match verify_protected_unchanged(&b, &a, &policy.deny_write) {
        Ok(()) => { println!("[braces] witness check PASS"); EXIT_OK }
        Err(err) => { eprintln!("[braces] {err}"); EXIT_GATE_VIOLATION }
    }
}

pub fn cmd_sync_agents(repo_root: &Path, config_opt: Option<&Path>, dry_run: bool) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    let mode = if dry_run { SyncWriteMode::DryRun } else { SyncWriteMode::Apply };
    match sync_agent_configs(repo_root, &manifest, mode) {
        Ok(files) => {
            for item in &files {
                println!("[braces sync-agents] {} -> {}", item.agent, item.rel_path);
            }
            EXIT_OK
        }
        Err(err) => { eprintln!("[braces sync-agents] {err}"); EXIT_ERROR }
    }
}

pub struct HookCliArgs<'a> {
    pub phase: HookPhaseArg,
    pub agent: &'a str,
    pub role: Option<RoleArg>,
    pub payload_opt: Option<&'a str>,
    pub repo_root: &'a Path,
    pub config_opt: Option<&'a Path>,
}

pub fn cmd_hook(args: &HookCliArgs<'_>) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(args.repo_root, args.config_opt) else {
        return EXIT_ERROR;
    };
    let payload = if let Some(p) = args.payload_opt {
        p.to_string()
    } else {
        let mut buf = String::new();
        let _ = std::io::stdin().read_to_string(&mut buf);
        buf
    };
    let sandbox_role: Option<SandboxRole> = args.role.map(Into::into);
    match evaluate_hook_event(&manifest, args.phase.into(), args.agent, sandbox_role, &payload) {
        Ok(decision) => {
            if let Ok(json) = serde_json::to_string(&decision) { println!("{json}"); }
            match decision.outcome {
                HookOutcome::Allow => EXIT_OK,
                HookOutcome::Block | HookOutcome::ForceAsk => EXIT_GATE_VIOLATION,
            }
        }
        Err(err) => { eprintln!("[braces hook] {err}"); EXIT_ERROR }
    }
}

pub fn cmd_mcp(_action: McpAction, repo_root: &Path, config_opt: Option<&Path>) -> u8 {
    let Ok((manifest, base_dir)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    let backend = LiveMcpBackend {
        default_root: repo_root.to_path_buf(),
        manifest,
        base_dir,
    };
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    match serve_mcp_stdio(&mut reader, &mut writer, &backend) {
        Ok(()) => EXIT_OK,
        Err(err) => { eprintln!("[braces mcp] {err}"); EXIT_ERROR }
    }
}

pub fn cmd_guard(action: GuardAction, repo_root: &Path, config_opt: Option<&Path>) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    match action {
        GuardAction::Classify { changed, loc_delta, assertion_drop } => {
            run_guard_classify(&manifest, changed, loc_delta, assertion_drop)
        }
        GuardAction::Accept { spec, approver, rationale } => {
            run_guard_accept(repo_root, &spec, &approver, &rationale, &manifest)
        }
        GuardAction::LockContracts { out, files } => run_guard_lock(repo_root, &files, &out),
        GuardAction::VerifyStage3 { lock } => run_guard_verify_stage3(repo_root, &lock),
    }
}

fn run_guard_classify(
    manifest: &braces_ir::BracesManifest,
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
            if let Ok(json) = serde_json::to_string_pretty(&dec) { println!("{json}"); }
            EXIT_OK
        }
        Err(err) => { eprintln!("[braces guard] {err}"); EXIT_ERROR }
    }
}

fn run_guard_accept(
    repo_root: &Path,
    spec: &Path,
    approver: &str,
    rationale: &str,
    manifest: &braces_ir::BracesManifest,
) -> u8 {
    match record_human_accept(repo_root, spec, approver, rationale, &manifest.attestation) {
        Ok((rec, path)) => {
            println!("[braces guard] ACCEPT recorded `{}` (sha256={}) -> {}", rec.spec_path, rec.spec_sha256, path.display());
            EXIT_OK
        }
        Err(err) => { eprintln!("[braces guard] {err}"); EXIT_GATE_VIOLATION }
    }
}

fn run_guard_lock(repo_root: &Path, files: &[String], out: &Path) -> u8 {
    match lock_stage2_contracts(repo_root, files, out) {
        Ok(lock) => {
            println!("[braces guard] locked {} contract file(s) -> {}", lock.contracts.len(), out.display());
            EXIT_OK
        }
        Err(err) => { eprintln!("[braces guard] {err}"); EXIT_ERROR }
    }
}

fn run_guard_verify_stage3(repo_root: &Path, lock: &Path) -> u8 {
    match verify_stage3_integrity(repo_root, lock) {
        Ok(l) => { println!("[braces guard] Stage-3 integrity PASS ({} contract files)", l.contracts.len()); EXIT_OK }
        Err(err) => { eprintln!("[braces guard] {err}"); EXIT_GATE_VIOLATION }
    }
}

pub fn cmd_attest(action: AttestAction, repo_root: &Path, config_opt: Option<&Path>) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    match action {
        AttestAction::Sign { diff_file, role, kill_ratio } => {
            let Ok(bytes) = fs::read(&diff_file).map_err(|e| eprintln!("[braces attest] {e}")) else {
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
                Ok((_, out_path)) => { println!("[braces attest] signed -> {}", out_path.display()); EXIT_OK }
                Err(err) => { eprintln!("[braces attest] {err}"); EXIT_ERROR }
            }
        }
        AttestAction::Verify { attestation, diff_file } => {
            let Ok(bytes) = fs::read(&diff_file).map_err(|e| eprintln!("[braces attest] {e}")) else {
                return EXIT_ERROR;
            };
            let sha = compute_diff_sha256(&bytes);
            match verify_attestation(&attestation, &sha) {
                Ok(_) => { println!("[braces attest] verification PASS (diff_sha256={sha})"); EXIT_OK }
                Err(err) => { eprintln!("[braces attest] {err}"); EXIT_GATE_VIOLATION }
            }
        }
    }
}
