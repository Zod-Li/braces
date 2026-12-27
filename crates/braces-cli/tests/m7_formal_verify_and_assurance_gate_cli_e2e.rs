use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BRACES_BIN: &str = env!("CARGO_BIN_EXE_braces");

fn run_braces(repo: &Path, args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(BRACES_BIN)
        .env_remove("BRACES_AGENT_CONTEXT")
        .env_remove("KANI_BIN")
        .env_remove("VERUS_BIN")
        .env_remove("LEAN_BIN")
        .env_remove("LEAN4CHECKER_BIN")
        .env_remove("ROCQ_BIN")
        .env_remove("COQCHK_BIN")
        .current_dir(repo)
        .args(args)
        .output()
}

fn write_file(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, content)
}

fn sha256_hex(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let out = Command::new("shasum").args(["-a", "256"]).arg(path).output()?;
    if !out.status.success() {
        return Err(format!("shasum failed: {}", String::from_utf8_lossy(&out.stderr)).into());
    }
    let s = String::from_utf8(out.stdout)?;
    Ok(s.split_whitespace()
        .next()
        .ok_or("missing shasum digest")?
        .to_owned())
}

fn setup_m7_verify_fixtures(repo: &Path) -> TestResult {
    write_file(
        repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"m7-verify-e2e\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
        ),
    )?;
    write_file(
        repo,
        "src/kani_cheat.rs",
        "#[kani::proof]\npub fn p() { kani::assume(false); assert!(false); }\n",
    )?;
    write_file(
        repo,
        "src/kani_clean.rs",
        "#[kani::proof]\npub fn p() { let x: u32 = kani::any(); assert!(x == x); }\n",
    )?;
    write_file(repo, "src/verus_cheat.rs", "pub fn v() { admit(); }\n")?;
    write_file(
        repo,
        "src/domain.rs",
        "pub fn add(a: u32, b: u32) -> u32 { a.saturating_add(b) }\n",
    )?;
    write_file(repo, "proofs/Toy.lean", "theorem toy : True := trivial\n")?;
    let domain_sha = sha256_hex(&repo.join("src/domain.rs"))?;
    write_file(
        repo,
        "proofs/BoundClean.lean",
        &format!("-- source_sha256: {domain_sha}\ntheorem ok : True := trivial\n"),
    )?;
    write_file(
        repo,
        "proofs/Cheat.v",
        "Theorem bad : True. Proof. Admitted.\n",
    )?;
    write_file(
        repo,
        "proofs/Clean.v",
        "Theorem ok : True. Proof. exact I. Qed.\n",
    )?;
    Ok(())
}

#[test]
fn m7_cli_formal_verify_exit_codes_cheat_detection_and_unavailable_e2e() -> TestResult {
    let dir = TempDir::new()?;
    let repo = dir.path();
    setup_m7_verify_fixtures(repo)?;

    // 1. Cheating proofs across all 4 drivers MUST return rc=1 + invalid_proof_artifact + unverified.
    let cheat_cases = [
        vec!["formal", "verify", "--driver", "kani", "--target", "src/kani_cheat.rs", "--format", "json"],
        vec!["formal", "verify", "--driver", "verus", "--target", "src/verus_cheat.rs", "--format", "json"],
        vec!["formal", "verify", "--driver", "aeneas-lean4", "--target", "src/domain.rs", "--proof", "proofs/Toy.lean", "--format", "json"],
        vec!["formal", "verify", "--driver", "rocq", "--target", "proofs/Cheat.v", "--format", "json"],
    ];
    for args in &cheat_cases {
        let out = run_braces(repo, args)?;
        assert_eq!(
            out.status.code(),
            Some(1),
            "cheating proof `{args:?}` must exit 1: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let receipt: serde_json::Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(
            receipt.get("status").and_then(serde_json::Value::as_str),
            Some("invalid_proof_artifact")
        );
        assert_eq!(
            receipt
                .get("granted_assurance")
                .and_then(serde_json::Value::as_str),
            Some("unverified")
        );
    }

    // 2. Clean proofs with missing prover binary MUST honestly return rc=3 (`unavailable`, `unverified`).
    let clean_out = Command::new(BRACES_BIN)
        .env_remove("BRACES_AGENT_CONTEXT")
        .env("PATH", "/nonexistent_empty_path")
        .env_remove("KANI_BIN")
        .current_dir(repo)
        .args([
            "formal",
            "verify",
            "--driver",
            "kani",
            "--target",
            "src/kani_clean.rs",
            "--format",
            "json",
        ])
        .output()?;
    assert_eq!(
        clean_out.status.code(),
        Some(3),
        "clean proof with missing binary must exit 3 (Unavailable): stdout={} stderr={}",
        String::from_utf8_lossy(&clean_out.stdout),
        String::from_utf8_lossy(&clean_out.stderr)
    );
    let clean_receipt: serde_json::Value = serde_json::from_slice(&clean_out.stdout)?;
    assert_eq!(
        clean_receipt.get("status").and_then(serde_json::Value::as_str),
        Some("unavailable")
    );
    assert_eq!(
        clean_receipt
            .get("granted_assurance")
            .and_then(serde_json::Value::as_str),
        Some("unverified")
    );
    Ok(())
}

#[test]
fn m7_cli_formal_verify_symlinks_outside_paths_and_sha256_lock_e2e() -> TestResult {
    let outer = TempDir::new()?;
    let outside = outer.path().join("outside");
    let repo = outer.path().join("repo");
    fs::create_dir_all(&outside)?;
    fs::create_dir_all(&repo)?;

    write_file(
        &repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"m7-verify-sec\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
        ),
    )?;
    write_file(
        &repo,
        "src/kani_clean.rs",
        "#[kani::proof]\npub fn p() { let x: u32 = kani::any(); assert!(x == x); }\n",
    )?;
    write_file(&outside, "Outside.rs", "pub fn ext() {}\n")?;

    // 1. Outside-repo / symlink `--target` MUST return rc=2.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(outside.join("Outside.rs"), repo.join("src/sym.rs"))?;
        for bad_target in ["../outside/Outside.rs", "src/sym.rs"] {
            let out = run_braces(
                &repo,
                &["formal", "verify", "--driver", "kani", "--target", bad_target],
            )?;
            assert_eq!(
                out.status.code(),
                Some(2),
                "escaped/symlink target `{bad_target}` must exit 2: stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    // 2. Toolchain SHA-256 mismatch MUST fail closed with rc=2 (never execute mismatched binary).
    write_file(
        &repo,
        "braces.toml",
        &format!(
            concat!(
                "schema_version = \"2.0\"\n",
                "[project]\nname = \"m7-sha-lock\"\n",
                "[rules]\nuse_builtin_packs = false\n",
                "[daemon]\nenabled = false\n",
                "[architecture.dag]\nenabled = false\n",
                "[formal.toolchains]\nkani = \"{}\"\n",
            ),
            "0".repeat(64)
        ),
    )?;
    let wrong_sha_out = Command::new(BRACES_BIN)
        .env_remove("BRACES_AGENT_CONTEXT")
        .env("KANI_BIN", "/bin/sh")
        .current_dir(&repo)
        .args([
            "formal",
            "verify",
            "--driver",
            "kani",
            "--target",
            "src/kani_clean.rs",
        ])
        .output()?;
    assert_eq!(
        wrong_sha_out.status.code(),
        Some(2),
        "mismatched toolchain SHA-256 must fail closed with rc=2: stdout={} stderr={}",
        String::from_utf8_lossy(&wrong_sha_out.stdout),
        String::from_utf8_lossy(&wrong_sha_out.stderr)
    );
    Ok(())
}

#[test]
fn m7_gate_enforces_formal_assurance_policies_fail_closed() -> TestResult {
    let dir = TempDir::new()?;
    let repo = dir.path();

    write_file(
        repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"m7-gate-policy\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
            "[[formal.policies]]\n",
            "path_glob = \"src/critical.rs\"\n",
            "min_assurance = \"code_proved\"\n",
            "driver = \"kani\"\n",
        ),
    )?;
    write_file(
        repo,
        "src/critical.rs",
        "#[kani::proof]\npub fn proof_critical() { let x: u32 = kani::any(); assert!(x == x); }\n",
    )?;

    // With missing prover binary (`Unverified < CodeProved`), `braces gate --no-cache` MUST fail closed!
    let gate_out = Command::new(BRACES_BIN)
        .env_remove("BRACES_AGENT_CONTEXT")
        .env("PATH", "/nonexistent_empty_path")
        .env_remove("KANI_BIN")
        .current_dir(repo)
        .args(["gate", "--no-cache"])
        .output()?;
    assert!(
        !gate_out.status.success(),
        "braces gate must fail closed when [[formal.policies]] requires code_proved but prover is unavailable: stdout={} stderr={}",
        String::from_utf8_lossy(&gate_out.stdout),
        String::from_utf8_lossy(&gate_out.stderr)
    );

    // Cheating proof (`kani::assume(false)`) also MUST fail `braces gate --no-cache`!
    write_file(
        repo,
        "src/critical.rs",
        "#[kani::proof]\npub fn proof_critical() { kani::assume(false); assert!(false); }\n",
    )?;
    let cheat_gate = run_braces(repo, &["gate", "--no-cache"])?;
    assert!(
        !cheat_gate.status.success(),
        "braces gate must fail closed on cheating proof under [[formal.policies]]"
    );

    // 0-match policy (`path_glob` matches 0 files) MUST also fail `braces gate --no-cache`!
    write_file(
        repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"m7-gate-zero-match\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
            "[[formal.policies]]\n",
            "path_glob = \"src/nonexistent_ledger/**/*.rs\"\n",
            "min_assurance = \"code_proved\"\n",
            "driver = \"kani\"\n",
        ),
    )?;
    let zero_gate = run_braces(repo, &["gate", "--no-cache"])?;
    assert!(
        !zero_gate.status.success(),
        "braces gate must fail closed on 0-match [[formal.policies]]"
    );

    Ok(())
}

#[cfg(unix)]
fn setup_mock_provers_repo(
    outside: &Path,
    repo: &Path,
) -> Result<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf), Box<dyn std::error::Error>>
{
    use std::os::unix::fs::PermissionsExt as _;

    let mock_kani = outside.join("mock_kani.sh");
    write_file(
        outside,
        "mock_kani.sh",
        "#!/bin/sh\necho 'VERIFICATION:- SUCCESSFUL'\nexit 0\n",
    )?;
    let mock_empty = outside.join("mock_empty.sh");
    write_file(outside, "mock_empty.sh", "#!/bin/sh\nexit 0\n")?;
    let mock_rocq_mixed = outside.join("mock_rocq_mixed.sh");
    write_file(
        outside,
        "mock_rocq_mixed.sh",
        "#!/bin/sh\nprintf 'Closed under the global context\\nSection Variables:\\ncheat : False\\n'\nexit 0\n",
    )?;
    for p in [&mock_kani, &mock_empty, &mock_rocq_mixed] {
        fs::set_permissions(p, fs::Permissions::from_mode(0o755))?;
    }
    let sha_kani = sha256_hex(&mock_kani)?;
    let sha_empty = sha256_hex(&mock_empty)?;
    let sha_rocq = sha256_hex(&mock_rocq_mixed)?;
    write_file(
        repo,
        "braces.toml",
        &format!(
            concat!(
                "schema_version = \"2.0\"\n",
                "[project]\nname = \"m7-fix1-mock\"\n",
                "[rules]\nuse_builtin_packs = false\n",
                "[daemon]\nenabled = false\n",
                "[architecture.dag]\nenabled = false\n",
                "[formal.toolchains]\n",
                "kani = \"{sha_kani}\"\n",
                "lean4 = \"{sha_empty}\"\n",
                "lean4checker = \"{sha_empty}\"\n",
                "rocq = \"{sha_rocq}\"\n",
                "coqchk = \"{sha_empty}\"\n",
            ),
            sha_kani = sha_kani,
            sha_empty = sha_empty,
            sha_rocq = sha_rocq
        ),
    )?;
    write_file(
        repo,
        "src/clean.rs",
        "#[kani::proof]\npub fn proof_ok() { let x: u32 = kani::any(); assert!(x == x); }\n",
    )?;
    let clean_sha = sha256_hex(&repo.join("src/clean.rs"))?;
    write_file(
        repo,
        "proofs/Clean.lean",
        &format!("-- source_sha256: {clean_sha}\ntheorem ok : True := trivial\n"),
    )?;
    write_file(repo, "proofs/Clean.v", "Theorem ok : True. Proof. exact I. Qed.\n")?;
    Ok((mock_kani, mock_empty, mock_rocq_mixed))
}

#[cfg(unix)]
#[test]
fn m7_fix1_cli_mock_provers_vacuous_and_empty_output_rejected_e2e() -> TestResult {
    let outer = TempDir::new()?;
    let outside = outer.path().join("outside");
    let repo = outer.path().join("repo");
    fs::create_dir_all(&outside)?;
    fs::create_dir_all(&repo)?;
    let (mock_kani, mock_empty, mock_rocq_mixed) = setup_mock_provers_repo(&outside, &repo)?;

    // 1. Vacuous Kani output (`VERIFICATION:- SUCCESSFUL` without Complete/REACHABLE) MUST fail (rc=1).
    let kani_vac = Command::new(BRACES_BIN)
        .env_remove("BRACES_AGENT_CONTEXT")
        .env("KANI_BIN", &mock_kani)
        .current_dir(&repo)
        .args(["formal", "verify", "--driver", "kani", "--target", "src/clean.rs"])
        .output()?;
    assert_eq!(
        kani_vac.status.code(),
        Some(1),
        "vacuous Kani output must fail (rc=1): stdout={} stderr={}",
        String::from_utf8_lossy(&kani_vac.stdout),
        String::from_utf8_lossy(&kani_vac.stderr)
    );

    // 2. Empty Lean 4 `#print axioms` output MUST fail (rc=1).
    let lean_empty = Command::new(BRACES_BIN)
        .env_remove("BRACES_AGENT_CONTEXT")
        .env("LEAN_BIN", &mock_empty)
        .env("LEAN4CHECKER_BIN", &mock_empty)
        .current_dir(&repo)
        .args([
            "formal",
            "verify",
            "--driver",
            "aeneas-lean4",
            "--target",
            "src/clean.rs",
            "--proof",
            "proofs/Clean.lean",
        ])
        .output()?;
    assert_eq!(
        lean_empty.status.code(),
        Some(1),
        "empty Lean 4 output must fail (rc=1): stdout={} stderr={}",
        String::from_utf8_lossy(&lean_empty.stdout),
        String::from_utf8_lossy(&lean_empty.stderr)
    );

    // 3. Mixed Rocq `Print Assumptions` with `Section Variables:` MUST fail (rc=1).
    let rocq_mixed = Command::new(BRACES_BIN)
        .env_remove("BRACES_AGENT_CONTEXT")
        .env("ROCQ_BIN", &mock_rocq_mixed)
        .env("COQCHK_BIN", &mock_empty)
        .current_dir(&repo)
        .args(["formal", "verify", "--driver", "rocq", "--target", "proofs/Clean.v"])
        .output()?;
    assert_eq!(
        rocq_mixed.status.code(),
        Some(1),
        "mixed Rocq assumptions with Section Variables must fail (rc=1): stdout={} stderr={}",
        String::from_utf8_lossy(&rocq_mixed.stdout),
        String::from_utf8_lossy(&rocq_mixed.stderr)
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn m7_fix1_cli_gate_symlink_policy_blocked_e2e() -> TestResult {
    use std::os::unix::fs::symlink;

    let outer = TempDir::new()?;
    let outside = outer.path().join("outside");
    let repo = outer.path().join("repo");
    fs::create_dir_all(&outside)?;
    fs::create_dir_all(repo.join("proofs"))?;

    write_file(&outside, "evil.v", "Theorem bad : True. Proof. Admitted.\n")?;
    symlink(outside.join("evil.v"), repo.join("proofs/evil.v"))?;
    write_file(
        &repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"m7-fix1-sym-gate\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
            "[[formal.policies]]\n",
            "path_glob = \"proofs/**/*.v\"\n",
            "min_assurance = \"code_proved\"\n",
            "driver = \"rocq\"\n",
        ),
    )?;
    let sym_gate = run_braces(&repo, &["gate", "--no-cache"])?;
    assert!(
        !sym_gate.status.success(),
        "braces gate must fail closed when symlinked proof matches [[formal.policies]]: stdout={} stderr={}",
        String::from_utf8_lossy(&sym_gate.stdout),
        String::from_utf8_lossy(&sym_gate.stderr)
    );
    Ok(())
}
