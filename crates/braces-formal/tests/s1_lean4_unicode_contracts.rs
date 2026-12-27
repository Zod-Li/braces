use braces_formal::{
    audit_lean4_source, extract_lean4_source_sha256, validate_lean4_print_axioms,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};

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

#[test]
fn e18_lean4_multibyte_utf8_angle_brackets_never_panic_and_catch_cheats() {
    let clean = concat!(
        "-- source_sha256: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
        "theorem pair_id (α β : Type) (x : α) (y : β) : (⟨x, y⟩ : α × β).1 = x := rfl\n",
        "/- 嵌套注释 ⟨∀ x, x = x⟩ /- 内层 → ∃ y, y = x -/ -/\n",
        "def label : String := \"⟨中文⟩ λ x → x\"\n",
    );
    let hits = audit_lean4_source(clean);
    assert!(hits.is_empty(), "clean Unicode Lean 4 source failed: {hits:?}");
    assert_eq!(
        extract_lean4_source_sha256(clean).as_deref(),
        Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    );

    let cheated = concat!(
        "def p := ⟨1, 2⟩\n",
        "@[implemented_by evil_impl] def f (x : Nat) : Nat := x\n",
        "theorem bad (∀ : Nat) : False := by sorry\n",
    );
    let cheat_hits = audit_lean4_source(cheated);
    assert!(cheat_hits.iter().any(|r| r.contains("implemented_by")));
    assert!(cheat_hits.iter().any(|r| r.contains("sorry")));

    let attr_after_unicode = "def α := ⟨1, 2⟩\nattribute [extern \"c_fn\"] def g : Nat := 0\n";
    let attr_hits = audit_lean4_source(attr_after_unicode);
    assert!(attr_hits.iter().any(|r| r.contains("extern")));

    let unclosed = "def s := ⟨\"未闭合⟨⟩\n";
    assert_ne!(audit_lean4_source(unclosed), [] as [String; 0]);

    let axioms_ok = "pair_id depends on axioms: [propext, Classical.choice, Quot.sound]\n";
    assert_eq!(validate_lean4_print_axioms(axioms_ok), [] as [String; 0]);
}

proptest! {
    #![proptest_config(det_cfg(64, 0x0000_2026_5104))]

    #[test]
    fn prop_lean4_unicode_audit_never_panics(
        s in "[⟨⟩∀∃→≤≥λαβ中文a-zA-Z0-9_@\\[\\]/'\" \n-]{0,120}",
    ) {
        let _ = audit_lean4_source(&s);
        let _ = extract_lean4_source_sha256(&s);
        let _ = validate_lean4_print_axioms(&s);
    }
}

#[test]
fn lean4_rejects_nested_attr_extern_local_extern_native_decide_and_opaque() {
    for (label, src, expected_substr) in [
        (
            "nested-attr-extern",
            "@[simp [foo], extern \"c_bypass\"] def f : Nat := 0\n",
            "extern",
        ),
        (
            "local-extern",
            "@[local extern \"c\"] def g : Nat := 0\n",
            "extern",
        ),
        (
            "native-decide",
            "theorem t : 1 = 1 := by native_decide\n",
            "native_decide",
        ),
        (
            "opaque-decl",
            "opaque secret : Nat\n",
            "opaque",
        ),
    ] {
        let hits = audit_lean4_source(src);
        assert!(
            hits.iter().any(|h| h.contains(expected_substr)),
            "case {label} must reject `{expected_substr}`, got {hits:?}"
        );
    }

    let zero_axioms = "'thm' does not depend on any axioms\n";
    assert_eq!(
        validate_lean4_print_axioms(zero_axioms),
        [] as [String; 0],
        "theorem with no axioms must be accepted"
    );
}

#[test]
fn cfg_parser_line_comment_unclosed_block_comment_does_not_swallow_following_lines()
-> Result<(), braces_formal::FormalError> {
    let cfg = concat!(
        "\\* TODO: (*\n",
        "\\* @braces.test: expect=\"pass\"\n",
        "INIT Init\n",
        "NEXT Next\n",
        "INVARIANT TypeOK\n",
    );
    let meta = braces_formal::parse_cfg_metadata(cfg)?;
    assert_eq!(meta.expectation, braces_formal::TestExpectation::Pass);
    assert_eq!(meta.init.as_deref(), Some("Init"));
    assert_eq!(meta.next.as_deref(), Some("Next"));
    assert_eq!(meta.invariants, vec!["TypeOK"]);
    Ok(())
}

#[test]
fn is_waiver_active_fails_closed_on_empty_or_invalid_path_glob() {
    let verus_src = "#[verifier::external_body]\npub fn f(x: u64) -> u64 { x }\n";
    let approved = vec![braces_ir::ApprovedExternalBody {
        symbol: "f".to_owned(),
        waiver_id: "W-BAD-GLOB".to_owned(),
    }];
    for bad_glob in ["", "   ", "[unclosed"] {
        let wf = braces_ir::WaiverFile {
            waivers: vec![braces_ir::WaiverRecord {
                id: "W-BAD-GLOB".to_owned(),
                rule: "verus-external-body".to_owned(),
                path_glob: bad_glob.to_owned(),
                owner: "@formal".to_owned(),
                expires: "2099-12-31".to_owned(),
                reason: "invalid glob must fail closed".to_owned(),
            }],
        };
        let hits = braces_formal::audit_verus_source(
            verus_src,
            "src/mod.rs",
            &approved,
            Some(&wf),
            "2026-12-26",
        );
        assert_ne!(
            hits,
            [] as [String; 0],
            "bad waiver path_glob `{bad_glob}` must fail closed in is_waiver_active"
        );
    }
}
