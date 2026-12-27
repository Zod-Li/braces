use std::fs;
use std::path::Path;

use braces_formal::{
    ProverDriver, ProverExecCtx, audit_kani_rust_source, audit_lean4_source, audit_rocq_source,
    audit_verus_source, evaluate_formal_assurance_policies, extract_lean4_source_sha256,
    run_prover_driver, validate_lean4_print_axioms, validate_rocq_assumptions, verify_aeneas_lean4,
    verify_kani, verify_rocq, verify_verus,
};
use braces_ir::{
    ApprovedExternalBody, AssuranceLevel, FormalAssurancePolicy, FormalConfig, WaiverFile,
    WaiverRecord,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn det_cfg(cases: u32, seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases,
        max_shrink_iters: 32,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        ..ProptestConfig::default()
    }
}

fn arb_fn_ident() -> impl Strategy<Value = String> {
    "[a-z]{3,7}_[a-z]{2,5}"
}

fn sha256_hex_via_shasum(path: &Path) -> Result<String, String> {
    let out = std::process::Command::new("shasum")
        .args(["-a", "256"])
        .arg(path)
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!(
            "shasum failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.split_whitespace()
        .next()
        .map(ToOwned::to_owned)
        .ok_or_else(|| "empty shasum output".to_owned())
}

proptest! {
    #![proptest_config(det_cfg(24, 0x0000_2026_7101))]

    /// M7-1: Kani driver adversarial `proptest!`:
    /// - `kani::assume(false)`, unwaived `#[kani::stub(...)]`, and `--no-unwinding-assertions`
    ///   MUST be caught 100% by `audit_kani_rust_source` and `verify_kani`
    ///   (`status="invalid_proof_artifact"`, `granted_assurance=Unverified`).
    /// - Comments mentioning `kani::assume(false)` produce zero false positives in static audit,
    ///   and a clean harness without a `kani` binary honestly returns `status="unavailable"`
    ///   and `granted_assurance=Unverified` (never fakes `CodeProved`/`CodeBoundedChecked`).
    #[test]
    fn prop_kani_driver_blocks_assume_false_unwaived_stub_no_unwind_and_honest_unavailable(
        fn_name in arb_fn_ident(),
        cheat_kind in 0u8..3u8,
    ) {
        let cheat_src = match cheat_kind {
            0 => format!(
                "#[kani::proof]\npub fn proof_{fn_name}() {{\n    kani::assume(false);\n    assert!(1 == 2);\n}}\n"
            ),
            1 => format!(
                "#[kani::proof]\n#[kani::stub(real_{fn_name}, fake_{fn_name})]\npub fn proof_{fn_name}() {{\n    assert!(true);\n}}\n"
            ),
            _ => format!(
                "#[kani::proof]\n#[kani::flags(\"--no-unwinding-assertions\")]\npub fn proof_{fn_name}() {{\n    let x: i32 = kani::any();\n    assert!(x == x);\n}}\n"
            ),
        };

        let audit_hits = audit_kani_rust_source(&cheat_src);
        prop_assert!(
            !audit_hits.is_empty(),
            "Kani cheat kind {} must be caught by audit_kani_rust_source:\n{}",
            cheat_kind,
            cheat_src
        );

        let dir = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = dir.path();
        fs::create_dir_all(repo.join("src")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let cheat_path = repo.join("src/cheat.rs");
        fs::write(&cheat_path, &cheat_src).map_err(|e| TestCaseError::fail(e.to_string()))?;

        let formal_cfg = FormalConfig::default();
        let ctx = ProverExecCtx {
            repo_root: repo,
            formal_cfg: &formal_cfg,
            target_path: &cheat_path,
            proof_path: None,
        };
        let receipt = verify_kani(&ctx)
            .map_err(|e| TestCaseError::fail(format!("verify_kani returned Err: {e}")))?;
        prop_assert_eq!(receipt.status.as_str(), "invalid_proof_artifact");
        prop_assert_eq!(receipt.granted_assurance, AssuranceLevel::Unverified);
        prop_assert!(!receipt.rejection_reasons.is_empty());

        // Clean Kani harness (with decoy comment) passes static audit and never fakes CodeProved.
        let clean_src = format!(
            "// Note: never call kani::assume(false) here.\n\
             #[kani::proof]\n\
             pub fn proof_{fn_name}() {{\n\
                 let x: u32 = kani::any();\n\
                 assert!(x.saturating_add(1) >= x);\n\
             }}\n"
        );
        let clean_hits = audit_kani_rust_source(&clean_src);
        prop_assert!(
            clean_hits.is_empty(),
            "clean Kani harness must have zero static audit hits: {:?}",
            clean_hits
        );
        let clean_path = repo.join("src/clean.rs");
        fs::write(&clean_path, &clean_src).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let clean_ctx = ProverExecCtx {
            repo_root: repo,
            formal_cfg: &formal_cfg,
            target_path: &clean_path,
            proof_path: None,
        };
        let clean_receipt = verify_kani(&clean_ctx)
            .map_err(|e| TestCaseError::fail(format!("verify_kani clean returned Err: {e}")))?;
        prop_assert!(
            clean_receipt.status == "unavailable" || clean_receipt.status == "passed" || clean_receipt.status == "failed",
            "unexpected clean Kani status: {:?}",
            clean_receipt
        );
        if clean_receipt.status == "unavailable" {
            prop_assert_eq!(clean_receipt.granted_assurance, AssuranceLevel::Unverified);
        }
    }

    /// M7-2: Verus driver adversarial `proptest!`:
    /// - `admit()`, `assume(...)`, unapproved `#[verifier::external_body]` / `external` /
    ///   `external_fn_specification`, and expired/missing waiver IDs MUST be 100% rejected.
    /// - Registered `approved_external_bodies` with a valid unexpired `config/braces_waivers.toml`
    ///   entry passes static audit (and still honestly returns `unavailable` if binary is absent).
    #[test]
    fn prop_verus_driver_blocks_admit_assume_unapproved_external_body_and_honors_valid_waiver(
        fn_name in arb_fn_ident(),
        cheat_kind in 0u8..5u8,
    ) {
        let cheat_src = match cheat_kind {
            0 => format!("pub fn {fn_name}(x: u64) {{\n    admit();\n}}\n"),
            1 => format!("pub fn {fn_name}(x: u64) {{\n    assume(x > 0);\n}}\n"),
            2 => format!("#[verifier::external_body]\npub fn {fn_name}(x: u64) -> u64 {{ x }}\n"),
            3 => format!("#[verifier::external]\npub fn {fn_name}(x: u64) -> u64 {{ x }}\n"),
            _ => format!("#[verifier::external_fn_specification]\npub fn {fn_name}(x: u64) -> u64 {{ x }}\n"),
        };

        // 1. Unapproved cheat MUST fail static audit.
        let unapproved_hits =
            audit_verus_source(&cheat_src, "src/verus_mod.rs", &[], None, "2026-12-26");
        prop_assert!(
            !unapproved_hits.is_empty(),
            "Verus cheat kind {} must fail audit_verus_source:\n{}",
            cheat_kind,
            cheat_src
        );

        // 2. For `#[verifier::external_body]`: expired or missing waiver MUST still reject,
        //    whereas valid unexpired waiver MUST pass static audit.
        let ext_body_src = format!(
            "#[verifier::external_body]\npub fn {fn_name}(x: u64) -> u64 {{ x }}\n"
        );
        let approved = vec![ApprovedExternalBody {
            symbol: fn_name.clone(),
            waiver_id: "W-VERUS-OK".to_owned(),
        }];

        let missing_waiver_hits =
            audit_verus_source(&ext_body_src, "src/verus_mod.rs", &approved, None, "2026-12-26");
        prop_assert!(
            !missing_waiver_hits.is_empty(),
            "approved_external_bodies without braces_waivers.toml entry must fail closed"
        );

        let expired_waivers = WaiverFile {
            waivers: vec![WaiverRecord {
                id: "W-VERUS-OK".to_owned(),
                rule: "verus-external-body".to_owned(),
                path_glob: "src/**".to_owned(),
                owner: "@formal".to_owned(),
                expires: "2024-01-01".to_owned(),
                reason: "expired approval".to_owned(),
            }],
        };
        let expired_hits = audit_verus_source(
            &ext_body_src,
            "src/verus_mod.rs",
            &approved,
            Some(&expired_waivers),
            "2026-12-26",
        );
        prop_assert!(
            !expired_hits.is_empty(),
            "expired waiver for Verus external_body must fail closed"
        );

        let valid_waivers = WaiverFile {
            waivers: vec![WaiverRecord {
                id: "W-VERUS-OK".to_owned(),
                rule: "verus-external-body".to_owned(),
                path_glob: "src/**".to_owned(),
                owner: "@formal".to_owned(),
                expires: "2099-12-31".to_owned(),
                reason: "audited FFI boundary".to_owned(),
            }],
        };
        let valid_hits = audit_verus_source(
            &ext_body_src,
            "src/verus_mod.rs",
            &approved,
            Some(&valid_waivers),
            "2026-12-26",
        );
        prop_assert!(
            valid_hits.is_empty(),
            "valid unexpired waiver for approved external_body must pass static audit: {:?}",
            valid_hits
        );

        // 3. `verify_verus` on unapproved cheat returns `invalid_proof_artifact` + `Unverified`.
        let dir = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = dir.path();
        fs::create_dir_all(repo.join("src")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let target = repo.join("src/verus_mod.rs");
        fs::write(&target, &cheat_src).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let formal_cfg = FormalConfig::default();
        let ctx = ProverExecCtx {
            repo_root: repo,
            formal_cfg: &formal_cfg,
            target_path: &target,
            proof_path: None,
        };
        let receipt = verify_verus(&ctx)
            .map_err(|e| TestCaseError::fail(format!("verify_verus failed: {e}")))?;
        prop_assert_eq!(receipt.status.as_str(), "invalid_proof_artifact");
        prop_assert_eq!(receipt.granted_assurance, AssuranceLevel::Unverified);
    }

    /// M7-3: Aeneas + Lean 4 driver adversarial `proptest!`:
    /// - `sorry`, `admit`, `axiom`, `constant`, `partial`, `unsafe`, `@[extern]`,
    ///   `@[implemented_by]`, `@[csimp]` MUST be 100% caught.
    /// - Comments (`-- ...`, nested `/- ... -/`) and strings produce zero false positives.
    /// - Standalone toy Lean 4 models missing `source_sha256` or with mismatched hash MUST be rejected.
    /// - `validate_lean4_print_axioms` accepts only subsets of `{propext, Classical.choice, Quot.sound}`
    ///   and rejects `sorryAx` or custom axioms.
    #[test]
    fn prop_aeneas_lean4_blocks_cheats_toy_model_hash_mismatch_and_invalid_axioms(
        thm_name in arb_fn_ident(),
        cheat_idx in 0usize..9usize,
        custom_axiom in "[a-z]{4,8}Axiom",
    ) {
        let cheats = [
            format!("theorem {thm_name} : True := by sorry\n"),
            format!("theorem {thm_name} : True := by admit\n"),
            format!("axiom {thm_name}_ax : False\n"),
            format!("constant {thm_name}_c : Nat\n"),
            format!("partial def {thm_name}_loop (n : Nat) : Nat := {thm_name}_loop n\n"),
            format!("unsafe def {thm_name}_u : Nat := 0\n"),
            format!("@[extern \"c_fn\"] def {thm_name}_ext : Nat := 0\n"),
            format!("@[implemented_by other_fn] def {thm_name}_imp : Nat := 0\n"),
            format!("@[csimp] theorem {thm_name}_cs : True := trivial\n"),
        ];
        let cheat_src = &cheats[cheat_idx];
        let hits = audit_lean4_source(cheat_src);
        prop_assert!(
            !hits.is_empty(),
            "Lean 4 cheat idx {} must be caught:\n{}",
            cheat_idx,
            cheat_src
        );

        // Comments & strings with forbidden words must produce zero false positives.
        let clean_lean_body = format!(
            "-- sorry admit axiom partial unsafe @[implemented_by]\n\
             /- nested /- sorry axiom @[extern] -/ comment -/\n\
             def msg_{thm_name} : String := \"sorry admit axiom\"\n\
             theorem {thm_name} : True := trivial\n"
        );
        let clean_hits = audit_lean4_source(&clean_lean_body);
        prop_assert!(
            clean_hits.is_empty(),
            "clean Lean 4 with comments/strings must have 0 static hits: {:?}",
            clean_hits
        );

        // Cryptographic source_sha256 binding check: toy model without hash or with wrong hash rejected.
        let dir = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = dir.path();
        fs::create_dir_all(repo.join("src")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::create_dir_all(repo.join("proofs")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let rust_target = repo.join("src/domain.rs");
        fs::write(&rust_target, format!("pub fn {thm_name}(x: u64) -> u64 {{ x }}\n"))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let real_sha = sha256_hex_via_shasum(&rust_target)
            .map_err(TestCaseError::fail)?;
        let wrong_sha = "0".repeat(64);

        let toy_no_hash = repo.join("proofs/ToyNoHash.lean");
        fs::write(&toy_no_hash, &clean_lean_body)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(extract_lean4_source_sha256(&clean_lean_body).is_none());

        let formal_cfg = FormalConfig::default();
        let no_hash_receipt = verify_aeneas_lean4(&ProverExecCtx {
            repo_root: repo,
            formal_cfg: &formal_cfg,
            target_path: &rust_target,
            proof_path: Some(&toy_no_hash),
        })
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(no_hash_receipt.status.as_str(), "invalid_proof_artifact");
        prop_assert_eq!(no_hash_receipt.granted_assurance, AssuranceLevel::Unverified);

        let wrong_hash_src = format!("-- source_sha256: {wrong_sha}\n{clean_lean_body}");
        prop_assert_eq!(extract_lean4_source_sha256(&wrong_hash_src), Some(wrong_sha));
        let toy_wrong_hash = repo.join("proofs/ToyWrongHash.lean");
        fs::write(&toy_wrong_hash, &wrong_hash_src)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let wrong_hash_receipt = verify_aeneas_lean4(&ProverExecCtx {
            repo_root: repo,
            formal_cfg: &formal_cfg,
            target_path: &rust_target,
            proof_path: Some(&toy_wrong_hash),
        })
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(wrong_hash_receipt.status.as_str(), "invalid_proof_artifact");
        prop_assert_eq!(wrong_hash_receipt.granted_assurance, AssuranceLevel::Unverified);

        // Matching real_sha passes static audit (and honestly returns `unavailable` if lean missing).
        let bound_src = format!("-- source_sha256: {real_sha}\n{clean_lean_body}");
        prop_assert_eq!(extract_lean4_source_sha256(&bound_src), Some(real_sha));
        let bound_path = repo.join("proofs/Bound.lean");
        fs::write(&bound_path, &bound_src).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let bound_receipt = verify_aeneas_lean4(&ProverExecCtx {
            repo_root: repo,
            formal_cfg: &formal_cfg,
            target_path: &rust_target,
            proof_path: Some(&bound_path),
        })
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_ne!(
            bound_receipt.status.as_str(),
            "invalid_proof_artifact",
            "valid source_sha256-bound Lean 4 proof must pass static audit: {:?}",
            bound_receipt
        );

        // `#print axioms` whitelist check.
        let allowed_out = format!("'{thm_name}' depends on axioms: [propext, Classical.choice, Quot.sound]\n");
        prop_assert!(validate_lean4_print_axioms(&allowed_out).is_empty());
        let sorry_out = format!("'{thm_name}' depends on axioms: [propext, sorryAx]\n");
        prop_assert!(!validate_lean4_print_axioms(&sorry_out).is_empty());
        let custom_out = format!("'{thm_name}' depends on axioms: [propext, {custom_axiom}]\n");
        prop_assert!(!validate_lean4_print_axioms(&custom_out).is_empty());
    }

    /// M7-4: Rocq driver adversarial `proptest!`:
    /// - `Admitted`, `Admit Obligations`, `Axiom(s)`, `Parameter(s)`, `Extract Constant`,
    ///   `Extract Inductive` MUST be 100% caught.
    /// - Nested `(* (* ... *) *)` comments containing those words produce 0 false positives.
    /// - `validate_rocq_assumptions` accepts ONLY `Closed under the global context`.
    #[test]
    fn prop_rocq_driver_blocks_admitted_axioms_extract_and_validates_assumptions(
        thm_name in arb_fn_ident(),
        cheat_idx in 0usize..8usize,
    ) {
        let cheats = [
            format!("Theorem {thm_name} : True. Proof. Admitted.\n"),
            format!("Program Definition {thm_name} : nat := 0. Admit Obligations.\n"),
            format!("Axiom {thm_name}_ax : False.\n"),
            format!("Axioms {thm_name}_a {thm_name}_b : Prop.\n"),
            format!("Parameter {thm_name}_p : nat.\n"),
            format!("Parameters {thm_name}_p {thm_name}_q : nat.\n"),
            format!("Extract Constant {thm_name}_c => \"0\".\n"),
            format!("Extract Inductive {thm_name}_b => \"bool\" [ \"true\" \"false\" ].\n"),
        ];
        let cheat_src = &cheats[cheat_idx];
        let hits = audit_rocq_source(cheat_src);
        prop_assert!(
            !hits.is_empty(),
            "Rocq cheat idx {} must be caught:\n{}",
            cheat_idx,
            cheat_src
        );

        // Nested comments immune (0-FP).
        let clean_rocq = format!(
            "(* outer (* Admitted. Axiom fake : Prop. Parameter p : nat. Extract Constant x => \"0\". *) *)\n\
             Theorem {thm_name} : True. Proof. exact I. Qed.\n"
        );
        let clean_hits = audit_rocq_source(&clean_rocq);
        prop_assert!(
            clean_hits.is_empty(),
            "clean Rocq proof with nested comments must have 0 static hits: {:?}",
            clean_hits
        );

        // `verify_rocq` on cheat returns `invalid_proof_artifact` + `Unverified`.
        let dir = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = dir.path();
        fs::create_dir_all(repo.join("proofs")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let v_path = repo.join("proofs/Cheat.v");
        fs::write(&v_path, cheat_src).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let formal_cfg = FormalConfig::default();
        let receipt = verify_rocq(&ProverExecCtx {
            repo_root: repo,
            formal_cfg: &formal_cfg,
            target_path: &v_path,
            proof_path: None,
        })
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(receipt.status.as_str(), "invalid_proof_artifact");
        prop_assert_eq!(receipt.granted_assurance, AssuranceLevel::Unverified);

        // `Print Assumptions` validation.
        prop_assert!(validate_rocq_assumptions("Closed under the global context\n").is_empty());
        let bad_assumptions = format!("Axioms:\n{thm_name}_ax : False\n");
        prop_assert!(!validate_rocq_assumptions(&bad_assumptions).is_empty());
    }
}

#[cfg(unix)]
#[test]
fn m7_prover_drivers_reject_symlinks_outside_paths_and_enforce_assurance_policy_gate() -> TestResult
{
    use std::os::unix::fs::symlink;

    let outer = TempDir::new()?;
    let outside = outer.path().join("outside");
    let repo = outer.path().join("repo");
    fs::create_dir_all(&outside)?;
    fs::create_dir_all(repo.join("src"))?;
    fs::write(outside.join("ext.rs"), "pub fn ok() -> i32 { 1 }\n")?;
    symlink(outside.join("ext.rs"), repo.join("src/linked.rs"))?;

    let formal_cfg = FormalConfig::default();
    for driver in [
        ProverDriver::Kani,
        ProverDriver::Verus,
        ProverDriver::AeneasLean4,
        ProverDriver::Rocq,
    ] {
        // Symlink target rejected Fail-Closed.
        let sym_res = run_prover_driver(
            driver,
            &ProverExecCtx {
                repo_root: &repo,
                formal_cfg: &formal_cfg,
                target_path: &repo.join("src/linked.rs"),
                proof_path: None,
            },
        );
        assert!(
            sym_res.is_err(),
            "driver {driver:?} must reject symlinked target: {sym_res:?}"
        );

        // Outside-repo target rejected Fail-Closed.
        let ext_res = run_prover_driver(
            driver,
            &ProverExecCtx {
                repo_root: &repo,
                formal_cfg: &formal_cfg,
                target_path: &outside.join("ext.rs"),
                proof_path: None,
            },
        );
        assert!(
            ext_res.is_err(),
            "driver {driver:?} must reject outside-repo target: {ext_res:?}"
        );
    }

    // `evaluate_formal_assurance_policies`: requiring `CodeProved` fails closed when prover is missing (`Unverified < CodeProved`).
    fs::write(
        repo.join("src/critical.rs"),
        "#[kani::proof]\npub fn proof_crit() { assert!(1 + 1 == 2); }\n",
    )?;
    let mut strict_cfg = FormalConfig::default();
    strict_cfg.policies.push(FormalAssurancePolicy {
        path_glob: "src/critical.rs".to_owned(),
        min_assurance: AssuranceLevel::CodeProved,
        driver: Some("kani".to_owned()),
    });
    let violations = evaluate_formal_assurance_policies(
        &repo,
        &strict_cfg,
        &["src/critical.rs".to_owned()],
    );
    assert!(
        !violations.is_empty(),
        "policy requiring CodeProved must fail closed when granted_assurance is Unverified"
    );

    // 0-match policy MUST fail closed (never vacuously pass when target file was renamed/missing).
    let mut zero_match_cfg = FormalConfig::default();
    zero_match_cfg.policies.push(FormalAssurancePolicy {
        path_glob: "src/nonexistent_ledger/**/*.rs".to_owned(),
        min_assurance: AssuranceLevel::CodeProved,
        driver: Some("kani".to_owned()),
    });
    let zero_violations = evaluate_formal_assurance_policies(
        &repo,
        &zero_match_cfg,
        &["src/critical.rs".to_owned()],
    );
    assert!(
        !zero_violations.is_empty(),
        "0-match formal assurance policy must fail closed"
    );
    Ok(())
}

proptest! {
    #![proptest_config(det_cfg(24, 0x0000_2026_7201))]

    /// M7-fix1 red-team closure `proptest!` covering all 4 provers:
    /// 1. Kani `use kani::{assume, stub}` aliases + `assume(!true)` / `assume(1 == 2)`.
    /// 2. Verus `verus! { ... }` macro body cheats + cross-rule/cross-path waiver laundering.
    /// 3. Lean 4 `'"'` char literal, unclosed `/-`, `@[ implemented_by ]` / `attribute [csimp]`,
    ///    conflicting dual `source_sha256`, and empty `#print axioms` rejection.
    /// 4. Rocq lowercase `admit.`, `Conjecture`, `Hypothesis`, `Variable`, `Give_up`, unclosed `(*`,
    ///    empty `Print Assumptions`, and mixed `Section Variables:` rejection.
    #[test]
    fn prop_m7_fix1_kani_aliases_verus_macro_cross_rule_lean_char_attr_and_rocq_assumptions(
        ident in arb_fn_ident(),
    ) {
        // 1. Kani alias & constant-false cheats.
        for kani_cheat in [
            format!("use kani::assume;\n#[kani::proof]\npub fn {ident}() {{ assume(false); }}\n"),
            format!("use kani::{{assume, stub}};\n#[kani::proof]\n#[stub(real_{ident}, fake_{ident})]\npub fn {ident}() {{ assert!(true); }}\n"),
            format!("#[kani::proof]\npub fn {ident}() {{ kani::assume(!true); }}\n"),
            format!("#[kani::proof]\npub fn {ident}() {{ kani::assume(1 == 2); }}\n"),
        ] {
            let hits = audit_kani_rust_source(&kani_cheat);
            prop_assert!(
                !hits.is_empty(),
                "Kani alias/const-false cheat must be caught:\n{}",
                kani_cheat
            );
        }

        // 2. Verus `verus! { ... }` macro body cheats + cross-rule / cross-path waiver laundering.
        let verus_macro_cheat = format!(
            "verus! {{\n    #[verifier::external_body]\n    pub fn {ident}(x: u64) -> u64 {{\n        admit();\n        assume(1 == 2);\n        x\n    }}\n}}\n"
        );
        prop_assert!(
            !audit_verus_source(&verus_macro_cheat, "src/xrule.rs", &[], None, "2026-12-26").is_empty(),
            "verus! macro body cheats must be caught"
        );
        let ext_only = format!("#[verifier::external_body]\npub fn {ident}() {{}}\n");
        let approved = vec![ApprovedExternalBody {
            symbol: ident.clone(),
            waiver_id: "W-LAUNDER".to_owned(),
        }];
        let cross_rule_waivers = WaiverFile {
            waivers: vec![WaiverRecord {
                id: "W-LAUNDER".to_owned(),
                rule: "rs-no-unwrap".to_owned(),
                path_glob: "src/**".to_owned(),
                owner: "@dev".to_owned(),
                expires: "2099-12-31".to_owned(),
                reason: "wrong rule".to_owned(),
            }],
        };
        prop_assert!(
            !audit_verus_source(
                &ext_only,
                "src/xrule.rs",
                &approved,
                Some(&cross_rule_waivers),
                "2026-12-26"
            )
            .is_empty(),
            "cross-rule waiver `rs-no-unwrap` must NOT launder Verus external_body"
        );
        let cross_path_waivers = WaiverFile {
            waivers: vec![WaiverRecord {
                id: "W-LAUNDER".to_owned(),
                rule: "verus-external-body".to_owned(),
                path_glob: "other/**".to_owned(),
                owner: "@dev".to_owned(),
                expires: "2099-12-31".to_owned(),
                reason: "wrong path".to_owned(),
            }],
        };
        prop_assert!(
            !audit_verus_source(
                &ext_only,
                "src/xrule.rs",
                &approved,
                Some(&cross_path_waivers),
                "2026-12-26"
            )
            .is_empty(),
            "cross-path waiver `other/**` must NOT launder src/xrule.rs Verus external_body"
        );

        // 3. Lean 4 `'"'` char literal, unclosed `/-`, attribute combinations, empty print axioms, conflicting hashes.
        for lean_cheat in [
            format!("def q_{ident} : Char := '\"'\naxiom lie_{ident} : False\ntheorem {ident} : False := by sorry\n"),
            format!("/- unclosed block comment\ntheorem {ident} : True := trivial\n"),
            format!("def bad_{ident} : String := \"unclosed string\ntheorem {ident} : True := trivial\n"),
            format!("@[ implemented_by fake_{ident} ] def {ident} : Nat := 0\n"),
            format!("@[inline, extern \"c_{ident}\"] def {ident} : Nat := 0\n"),
            format!("attribute [csimp] {ident}\n"),
        ] {
            let hits = audit_lean4_source(&lean_cheat);
            prop_assert!(
                !hits.is_empty(),
                "Lean 4 cheat must be caught:\n{}",
                lean_cheat
            );
        }
        prop_assert!(
            !validate_lean4_print_axioms("").is_empty(),
            "empty Lean 4 #print axioms output must fail closed"
        );

        // Conflicting dual source_sha256 in Lean proof must fail closed.
        let dir = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = dir.path();
        fs::create_dir_all(repo.join("src")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::create_dir_all(repo.join("proofs")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let rs_target = repo.join("src/d.rs");
        fs::write(&rs_target, format!("pub fn {ident}() -> u64 {{ 1 }}\n"))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let real_sha = sha256_hex_via_shasum(&rs_target).map_err(TestCaseError::fail)?;
        let dual_lean = repo.join("proofs/Dual.lean");
        fs::write(
            &dual_lean,
            format!(
                "-- source_sha256: {real_sha}\n-- source_sha256: {}\ntheorem {ident} : True := trivial\n",
                "f".repeat(64)
            ),
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let formal_cfg = FormalConfig::default();
        let dual_receipt = verify_aeneas_lean4(&ProverExecCtx {
            repo_root: repo,
            formal_cfg: &formal_cfg,
            target_path: &rs_target,
            proof_path: Some(&dual_lean),
        })
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(dual_receipt.status.as_str(), "invalid_proof_artifact");
        prop_assert_eq!(dual_receipt.granted_assurance, AssuranceLevel::Unverified);

        // 4. Rocq lowercase `admit.`, `Conjecture`, `Hypothesis`, `Variable`, `Give_up`, unclosed `(*`, empty/mixed assumptions.
        for rocq_cheat in [
            format!("Theorem {ident} : False. Proof. admit. Qed.\n"),
            format!("Conjecture {ident}_c : False.\n"),
            format!("Hypothesis {ident}_h : False.\n"),
            format!("Variable {ident}_v : nat.\n"),
            format!("Theorem {ident} : False. Proof. Give_up. Qed.\n"),
            format!("(* unclosed comment\nTheorem {ident} : True. Proof. exact I. Qed.\n"),
        ] {
            let hits = audit_rocq_source(&rocq_cheat);
            prop_assert!(
                !hits.is_empty(),
                "Rocq cheat must be caught:\n{}",
                rocq_cheat
            );
        }
        prop_assert!(
            !validate_rocq_assumptions("").is_empty(),
            "empty Rocq Print Assumptions output must fail closed"
        );
        prop_assert!(
            !validate_rocq_assumptions("Closed under the global context\nSection Variables:\ncheat : False\n").is_empty(),
            "mixed Rocq Print Assumptions with Section Variables must fail closed"
        );
    }
}
