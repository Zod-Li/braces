use std::fs;
use std::path::Path;
use std::process::Command;

use braces_formal::{
    ApalacheCheckSpec, FormalError, ProverDriver, ProverExecCtx, audit_crosshair_python_source,
    audit_kani_rust_source, audit_rocq_source, audit_verus_source, discover_tlc_toolchain,
    generate_refinement_harnesses, parse_cfg_metadata, parse_jsonl_frames,
    run_apalache_inductive_check, run_prover_driver, verify_aeneas_lean4, verify_crosshair,
    verify_rocq,
};
use braces_ir::{AssuranceLevel, FormalConfig};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sha256_hex(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let out = Command::new("shasum").args(["-a", "256"]).arg(path).output()?;
    if !out.status.success() {
        return Err(format!("shasum failed: {}", String::from_utf8_lossy(&out.stderr)).into());
    }
    let text = String::from_utf8(out.stdout)?;
    Ok(text
        .split_whitespace()
        .next()
        .ok_or("missing shasum digest")?
        .to_owned())
}

#[test]
fn e19_lean4_recursive_local_import_audit_catches_hidden_sorry() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path();
    fs::create_dir_all(repo.join("src"))?;
    fs::create_dir_all(repo.join("proofs"))?;

    let target = repo.join("src/domain.rs");
    fs::write(&target, "pub fn id(x: u64) -> u64 { x }\n")?;
    let real_sha = sha256_hex(&target)?;

    fs::write(
        repo.join("proofs/Helper.lean"),
        "theorem sneaky : False := by sorry\n",
    )?;
    let root_proof = repo.join("proofs/Root.lean");
    fs::write(
        &root_proof,
        format!("-- source_sha256: {real_sha}\nimport Helper\ntheorem ok : True := trivial\n"),
    )?;

    let cfg = FormalConfig::default();
    let receipt = verify_aeneas_lean4(&ProverExecCtx {
        repo_root: repo,
        formal_cfg: &cfg,
        target_path: &target,
        proof_path: Some(&root_proof),
    })?;
    assert_eq!(receipt.status, "invalid_proof_artifact", "receipt={receipt:?}");
    assert_eq!(receipt.granted_assurance, AssuranceLevel::Unverified);
    assert_ne!(receipt.rejection_reasons, [] as [String; 0]);
    Ok(())
}

#[test]
fn e20_rocq_recursive_import_and_soundness_flags_rejected() -> TestResult {
    for bad_src in [
        "Unset Guard Checking.\nTheorem t : True. Proof. exact I. Qed.\n",
        "Unset Positivity Checking.\nTheorem t : True. Proof. exact I. Qed.\n",
        "Unset Universe Checking.\nTheorem t : True. Proof. exact I. Qed.\n",
        "(* -type-in-type *)\n-type-in-type\n",
        "-impredicative-set\nTheorem t : True. Proof. exact I. Qed.\n",
    ] {
        let hits = audit_rocq_source(bad_src);
        assert!(
            !hits.is_empty(),
            "Rocq soundness bypass must be rejected: {bad_src}"
        );
    }

    let tmp = TempDir::new()?;
    let repo = tmp.path();
    fs::create_dir_all(repo.join("proofs"))?;
    fs::write(
        repo.join("proofs/Hidden.v"),
        "Theorem bad : False. Proof. Admitted.\n",
    )?;
    let root_v = repo.join("proofs/Main.v");
    fs::write(
        &root_v,
        "Require Import Hidden.\nTheorem ok : True. Proof. exact I. Qed.\n",
    )?;
    let cfg = FormalConfig::default();
    let receipt = verify_rocq(&ProverExecCtx {
        repo_root: repo,
        formal_cfg: &cfg,
        target_path: &root_v,
        proof_path: None,
    })?;
    assert_eq!(receipt.granted_assurance, AssuranceLevel::Unverified);
    assert_eq!(receipt.status, "invalid_proof_artifact", "receipt={receipt:?}");
    Ok(())
}

#[test]
fn e20_verus_and_kani_extra_unsound_patterns_rejected() {
    for verus_bad in [
        "#[verifier::external_type_specification]\npub struct Ex(u64);\n",
        "#[verifier::assume_specification]\npub fn f(x: u64) -> u64 { x }\n",
        "pub fn bad() { unsafe { let _x = 1; } }\n",
    ] {
        let hits = audit_verus_source(verus_bad, "src/v.rs", &[], None, "2026-12-26");
        assert!(
            !hits.is_empty(),
            "Verus unsound pattern must be rejected: {verus_bad}"
        );
    }

    for kani_bad in [
        "#[kani::proof]\npub fn p() { let _: u32 = kani::any_raw(); }\n",
        "#[kani::proof]\n#[kani::unwind(0)]\npub fn p() { assert!(1 + 1 == 2); }\n",
        "#[kani::proof]\npub fn p() { let _x: u32 = unsafe { core::mem::transmute(1i32) }; }\n",
    ] {
        let hits = audit_kani_rust_source(kani_bad);
        assert!(
            !hits.is_empty(),
            "Kani unsound pattern must be rejected: {kani_bad}"
        );
    }
}

#[test]
fn e20_crosshair_driver_ast_audit_and_rejections() -> TestResult {
    let clean = concat!(
        "import deal\n",
        "@deal.post(lambda r: r >= 0)\n",
        "def abs_val(x: int) -> int:\n",
        "    return x if x >= 0 else -x\n",
    );
    let clean_hits = audit_crosshair_python_source(clean);
    assert!(
        clean_hits.is_empty(),
        "clean CrossHair Python contract should pass: {clean_hits:?}"
    );

    for bad_py in [
        "# crosshair: off\n@deal.post(lambda r: r >= 0)\ndef f(x: int) -> int:\n    return x\n",
        "import sys, deal\n@deal.post(lambda r: r >= 0)\ndef f(x: int) -> int:\n    sys.exit(0)\n",
        "import deal\n@deal.post(lambda r: r >= 0)\ndef f(x: int) -> int:\n    assume(False)\n    return x\n",
        "import deal\n@deal.pre(lambda x: False)\n@deal.post(lambda r: r >= 0)\ndef f(x: int) -> int:\n    return x\n",
        "def no_contract(x: int) -> int:\n    return x + 1\n",
    ] {
        let hits = audit_crosshair_python_source(bad_py);
        assert!(
            !hits.is_empty(),
            "CrossHair cheat or missing contract must be rejected: {bad_py}"
        );
    }

    let tmp = TempDir::new()?;
    let repo = tmp.path();
    fs::create_dir_all(repo.join("src"))?;
    let py_file = repo.join("src/bad.py");
    fs::write(&py_file, "def no_contract(x: int) -> int:\n    return x\n")?;
    let cfg = FormalConfig::default();
    let ctx = ProverExecCtx {
        repo_root: repo,
        formal_cfg: &cfg,
        target_path: &py_file,
        proof_path: None,
    };
    let receipt = verify_crosshair(&ctx)?;
    assert_eq!(receipt.granted_assurance, AssuranceLevel::Unverified);
    assert_eq!(
        receipt.status, "invalid_proof_artifact",
        "verify_crosshair must reject missing contract: {receipt:?}"
    );
    let dispatched = run_prover_driver(ProverDriver::Crosshair, &ctx)?;
    assert_eq!(dispatched.granted_assurance, AssuranceLevel::Unverified);
    Ok(())
}

#[test]
fn e21_apalache_rejects_flag_injection_and_cfg_parser_rejects_unclosed_block_comment() -> TestResult
{
    let tmp = TempDir::new()?;
    let spec_path = tmp.path().join("Demo.tla");
    fs::write(
        &spec_path,
        "---- MODULE Demo ----\n\\* @type: Int;\nVARIABLE x\nInit == x = 0\nNext == x' = x + 1\nIndInv == x >= 0\n====\n",
    )?;

    for (init, next, ind_inv) in [
        ("--length=0", "Next", "IndInv"),
        ("Init", "--init=Evil", "IndInv"),
        ("Init", "Next", "Bad Inv; rm"),
    ] {
        let res = run_apalache_inductive_check(&ApalacheCheckSpec {
            spec_path: &spec_path,
            init,
            next,
            ind_inv,
            expected_sha256: None,
            timeout_secs: 5,
        });
        assert!(
            res.is_err(),
            "Apalache must reject non-identifier arg ({init}, {next}, {ind_inv}): {res:?}"
        );
    }

    let unclosed_cfg = "(* unclosed block comment\nINIT Init\nNEXT Next\n";
    let err = parse_cfg_metadata(unclosed_cfg);
    assert!(
        matches!(err, Err(FormalError::ConfigPragma(_))),
        "unclosed block comment in .cfg must return Err(ConfigPragma), got {err:?}"
    );

    Ok(())
}

#[cfg(unix)]
#[test]
fn e21_discovery_rejects_temp_dir_and_symlink_jar() -> TestResult {
    use std::os::unix::fs::symlink;
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;
    let raw_jar = tmp.path().join("tla2tools.jar");
    fs::write(&raw_jar, b"fake-jar")?;
    assert!(
        discover_tlc_toolchain(&repo, Some(&raw_jar)).is_err(),
        "discovery must reject JAR in unsafe temp directory"
    );

    let sym_jar = repo.join("linked.jar");
    symlink(&raw_jar, &sym_jar)?;
    assert!(
        discover_tlc_toolchain(&repo, Some(&sym_jar)).is_err(),
        "discovery must reject symlinked JAR"
    );
    Ok(())
}

#[test]
fn e22_parse_jsonl_frames_rejects_single_frame_and_gen_harness_avoids_tautology() -> TestResult {
    let single = b"{\"x\": 0}\n";
    assert!(
        parse_jsonl_frames(single).is_err(),
        "parse_jsonl_frames must reject single-frame trace (len < 2)"
    );
    let pair = b"{\"x\": 0}\n{\"x\": 1}\n";
    let frames = parse_jsonl_frames(pair)?;
    assert_eq!(frames.len(), 2);

    let tmp = TempDir::new()?;
    let repo = tmp.path();
    fs::create_dir_all(repo.join("src"))?;
    fs::write(
        repo.join("src/domain.rs"),
        concat!(
            "pub struct PosCount(u32);\n",
            "impl PosCount {\n",
            "    pub fn try_new(v: u32) -> Result<Self, &'static str> {\n",
            "        if v == 0 { return Err(\"zero\"); }\n",
            "        Ok(Self(v))\n",
            "    }\n",
            "}\n",
        ),
    )?;
    fs::write(
        repo.join("src/model.py"),
        concat!(
            "from dataclasses import dataclass\n",
            "@dataclass(frozen=True)\n",
            "class Balance:\n",
            "    cents: int\n",
            "    def __post_init__(self) -> None:\n",
            "        if self.cents < 0:\n",
            "            raise ValueError('negative')\n",
        ),
    )?;

    let rep = generate_refinement_harnesses(repo, None)?;
    let rs = rep
        .generated
        .iter()
        .find(|h| h.target_lang == "rust" && h.type_name == "PosCount")
        .ok_or("missing Rust PosCount harness")?;
    assert!(
        rs.content.contains("try_new"),
        "Rust harness must probe real constructor try_new:\n{}",
        rs.content
    );
    assert!(
        !rs.content.contains("size_of_val") || !rs.content.contains("size_of::<"),
        "Rust harness must not emit size_of_val == size_of tautology:\n{}",
        rs.content
    );

    let py = rep
        .generated
        .iter()
        .find(|h| h.target_lang == "python" && h.type_name == "Balance")
        .ok_or("missing Python Balance harness")?;
    assert!(
        py.content.contains("cents"),
        "Python harness must extract real typed field `cents`:\n{}",
        py.content
    );
    assert!(
        py.content.contains("FrozenInstanceError"),
        "Python frozen dataclass harness must check FrozenInstanceError:\n{}",
        py.content
    );
    Ok(())
}
