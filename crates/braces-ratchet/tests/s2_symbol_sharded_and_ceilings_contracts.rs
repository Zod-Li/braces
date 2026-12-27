use braces_ir::{
    DiagnosticFinding, EntropyLimits, FindingCategory, RatchetConfig, ScanReport, Severity,
    SourceSpan, StableFingerprint, TestAssertionFileCount,
};
use braces_ratchet::{
    CEILINGS_FILENAME, SHARDED_BASELINE_SCHEMA_V2, ShardedCeilings, ShardedSuppressionBaseline,
    evaluate_ratchet, evaluate_sharded_suppressions, suppress_all_sharded,
};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn make_sym_finding(
    file: &str,
    symbol: &str,
    rule: &str,
    ast_hash: &str,
    line: u32,
) -> DiagnosticFinding {
    DiagnosticFinding {
        tool: "braces-s2".to_owned(),
        rule_id: rule.to_owned(),
        category: FindingCategory::RuleViolation,
        severity: Severity::Error,
        message: format!("{rule} in {symbol}"),
        file_path: file.to_owned(),
        span: SourceSpan {
            start_line: line,
            start_col: 1,
            end_line: line,
            end_col: 8,
        },
        fingerprint: StableFingerprint::compute("braces-s2", rule, symbol, ast_hash),
        suppression_reason: None,
        description: None,
        proof_class: None,
        shape_metric: None,
    }
}

#[test]
fn e10_same_file_fix_alpha_new_beta_must_be_blocked() -> TestResult {
    let alpha = make_sym_finding("crates/core/src/lib.rs", "core::alpha", "rule-a", "h-alpha", 10);
    let baseline = suppress_all_sharded(std::slice::from_ref(&alpha));
    assert_eq!(
        baseline.allowed_symbol_count("crates/core/src/lib.rs", "core::alpha", "rule-a"),
        1
    );
    assert_eq!(
        baseline.allowed_symbol_count("crates/core/src/lib.rs", "core::beta", "rule-a"),
        0
    );
    let shard = baseline
        .shards
        .get("crates__core")
        .ok_or("missing crates__core shard")?;
    assert_eq!(shard.schema_version, SHARDED_BASELINE_SCHEMA_V2);

    // Fix alpha, introduce new violation in beta inside the SAME file -> MUST be blocked!
    let beta = make_sym_finding("crates/core/src/lib.rs", "core::beta", "rule-a", "h-beta", 42);
    let viols = evaluate_sharded_suppressions(&baseline, &[beta], &[])?;
    assert_eq!(
        viols.len(),
        1,
        "same-file cross-symbol quota shift from alpha to beta must be blocked"
    );
    assert_eq!(viols[0].rule_id, "rule-a");
    Ok(())
}

#[test]
fn e10_cross_file_rename_relocation_is_allowed_via_relocation_hash() -> TestResult {
    let old_finding = make_sym_finding(
        "crates/core/src/old_name.rs",
        "core::moved_fn",
        "rule-a",
        "same-ast-hash",
        10,
    );
    let baseline = suppress_all_sharded(&[old_finding]);

    // Old file is gone; identical fingerprint hash moves to new file -> MUST be permitted!
    let relocated = make_sym_finding(
        "crates/core/src/new_name.rs",
        "core::moved_fn",
        "rule-a",
        "same-ast-hash",
        10,
    );
    let viols = evaluate_sharded_suppressions(&baseline, &[relocated], &[])?;
    assert!(
        viols.is_empty(),
        "cross-file rename relocation with matching fingerprint hash must pass: {viols:?}"
    );
    Ok(())
}

#[test]
fn e10_ceilings_json_persists_and_blocks_assertion_drop() -> TestResult {
    let tmp = TempDir::new()?;
    let base_dir = tmp.path().join(".braces/baseline");
    let initial_report = ScanReport {
        test_assertions: vec![TestAssertionFileCount {
            file_path: "crates/core/tests/api.rs".to_owned(),
            assertion_count: 10,
        }],
        ..ScanReport::default()
    };
    let ceilings = ShardedCeilings::from_scan_report(&initial_report, &EntropyLimits::default());
    let mut baseline = ShardedSuppressionBaseline {
        ceilings: Some(ceilings),
        ..ShardedSuppressionBaseline::default()
    };
    baseline.save_dir(&base_dir)?;
    assert!(base_dir.join(CEILINGS_FILENAME).is_file());

    let loaded = ShardedSuppressionBaseline::load_dir(&base_dir)?;
    assert_eq!(loaded.ceilings, baseline.ceilings.take());
    let projected = loaded
        .ceilings
        .as_ref()
        .ok_or("missing loaded ceilings")?
        .to_ratchet_baseline();

    let dropped_report = ScanReport {
        test_assertions: vec![TestAssertionFileCount {
            file_path: "crates/core/tests/api.rs".to_owned(),
            assertion_count: 3,
        }],
        ..ScanReport::default()
    };
    let verdict = evaluate_ratchet(&projected, &dropped_report, &RatchetConfig::default())?;
    assert!(
        !verdict.passed,
        "assertion drop against loaded _ceilings.json must fail ratchet"
    );
    assert!(
        verdict
            .violations
            .iter()
            .any(|v| v.rule_id == "escape-test-assertion-drop"),
        "expected escape-test-assertion-drop violation: {:?}",
        verdict.violations
    );
    Ok(())
}

#[test]
fn shard_name_includes_root_prefix_and_escapes_reserved_names() {
    let crates_shard = braces_ratchet::shard_name_for_path("crates/core/src/a.rs");
    let pkgs_shard = braces_ratchet::shard_name_for_path("packages/core/src/a.rs");
    assert_eq!(crates_shard, "crates__core");
    assert_eq!(pkgs_shard, "packages__core");
    assert_ne!(crates_shard, pkgs_shard);

    let reserved = braces_ratchet::shard_name_for_path("_ceilings/src/a.rs");
    assert_ne!(reserved, "_ceilings");
    let dotdot = braces_ratchet::shard_name_for_path("crates/../src/a.rs");
    assert!(!dotdot.contains(".."));
}

#[test]
fn load_dir_validates_schema_version_and_normalizes_keys() -> TestResult {
    let tmp = TempDir::new()?;
    let dir = tmp.path().join("baseline");
    std::fs::create_dir_all(&dir)?;

    // Bad shard schema_version must fail closed.
    std::fs::write(
        dir.join("crates__core.json"),
        serde_json::json!({
            "schema_version": "legacy-v0",
            "shard": "crates__core",
            "files": {}
        })
        .to_string(),
    )?;
    assert!(ShardedSuppressionBaseline::load_dir(&dir).is_err());
    std::fs::remove_file(dir.join("crates__core.json"))?;

    // Bad _ceilings.json schema_version must fail closed.
    std::fs::write(
        dir.join(CEILINGS_FILENAME),
        serde_json::json!({
            "schema_version": "bad-ceilings-v0"
        })
        .to_string(),
    )?;
    assert!(ShardedSuppressionBaseline::load_dir(&dir).is_err());
    std::fs::remove_file(dir.join(CEILINGS_FILENAME))?;

    // Unnormalized file path & symbol key must normalize on load.
    std::fs::write(
        dir.join("crates__core.json"),
        serde_json::json!({
            "schema_version": SHARDED_BASELINE_SCHEMA_V2,
            "shard": "crates__core",
            "files": {
                "./crates\\core/src/lib.rs": {
                    "  core::alpha  ": {
                        "rule-a": { "count": 1 }
                    }
                }
            }
        })
        .to_string(),
    )?;
    let loaded = ShardedSuppressionBaseline::load_dir(&dir)?;
    assert_eq!(
        loaded.allowed_symbol_count("crates/core/src/lib.rs", "core::alpha", "rule-a"),
        1
    );
    Ok(())
}

#[test]
fn slice_disables_cross_file_relocation_and_prune_bounds_hashes() -> TestResult {
    let old_a = make_sym_finding("crates/core/src/old.rs", "core::moved", "rule-a", "same-h", 1);
    let baseline = suppress_all_sharded(&[old_a]);

    let new_a = make_sym_finding("crates/core/src/new.rs", "core::moved", "rule-a", "same-h", 1);
    let slice_viols = braces_ratchet::evaluate_sharded_suppressions_with_relocation(
        &baseline,
        std::slice::from_ref(&new_a),
        &[],
        false,
    )?;
    assert_eq!(
        slice_viols.len(),
        1,
        "slice mode must disable cross-file relocation"
    );

    // Same-symbol excess finding with matching old hash must NOT self-cancel against quota.
    let f1 = make_sym_finding("crates/core/src/old.rs", "core::moved", "rule-a", "same-h", 1);
    let f2 = make_sym_finding("crates/core/src/old.rs", "core::moved", "rule-a", "same-h", 2);
    let excess_viols = braces_ratchet::evaluate_sharded_suppressions(&baseline, &[f1, f2], &[])?;
    assert_eq!(
        excess_viols.len(),
        1,
        "old hash already covered by quota must not cancel excess finding on same symbol"
    );

    // Prune keeps only active findings' relocation hashes bounded by kept count.
    let h1 = make_sym_finding("crates/core/src/x.rs", "core::f", "rule-a", "h1", 1);
    let h2 = make_sym_finding("crates/core/src/x.rs", "core::f", "rule-a", "h2", 2);
    let b2 = suppress_all_sharded(&[h1, h2.clone()]);
    let (pruned, _) = braces_ratchet::prune_sharded_suppressions(&b2, std::slice::from_ref(&h2));
    let quota = pruned
        .shards
        .get("crates__core")
        .and_then(|s| s.files.get("crates/core/src/x.rs"))
        .and_then(|syms| syms.get("core::f"))
        .and_then(|rules| rules.get("rule-a"))
        .ok_or("missing pruned quota")?;
    assert_eq!(quota.count, 1);
    assert_eq!(quota.relocation_hashes, vec![h2.fingerprint.exact_id]);
    Ok(())
}

#[test]
fn ceilings_merge_monotonic_never_loosens_tighter_bounds() {
    let mut base = ShardedCeilings::default();
    base.type_shape_ceilings.insert("src/a.rs::S::r".to_owned(), 3);
    base.file_loc_ceilings.insert("src/a.rs".to_owned(), 200);
    base.function_entropy_ceilings.insert(
        "src/a.rs::f".to_owned(),
        braces_ratchet::FunctionCeiling {
            max_cyclomatic: Some(8),
            max_cognitive: Some(10),
            max_params: Some(4),
            max_loc: Some(40),
            allow_shallow_wrapper: false,
            allow_boolean_trap: false,
        },
    );
    base.test_assertion_files.insert("tests/a.rs".to_owned(), 10);
    base.total_test_assertions = 10;

    let mut looser = ShardedCeilings::default();
    looser.type_shape_ceilings.insert("src/a.rs::S::r".to_owned(), 9);
    looser.file_loc_ceilings.insert("src/a.rs".to_owned(), 500);
    looser.function_entropy_ceilings.insert(
        "src/a.rs::f".to_owned(),
        braces_ratchet::FunctionCeiling {
            max_cyclomatic: Some(20),
            max_cognitive: None,
            max_params: Some(9),
            max_loc: Some(120),
            allow_shallow_wrapper: true,
            allow_boolean_trap: true,
        },
    );
    looser.test_assertion_files.insert("tests/a.rs".to_owned(), 4);
    looser.total_test_assertions = 4;

    base.merge_monotonic(&looser);
    assert_eq!(base.type_shape_ceilings.get("src/a.rs::S::r"), Some(&3));
    assert_eq!(base.file_loc_ceilings.get("src/a.rs"), Some(&200));
    let fc = base.function_entropy_ceilings.get("src/a.rs::f");
    assert_eq!(fc.and_then(|c| c.max_cyclomatic), Some(8));
    assert_eq!(fc.and_then(|c| c.max_cognitive), Some(10));
    assert_eq!(fc.and_then(|c| c.max_params), Some(4));
    assert_eq!(fc.and_then(|c| c.max_loc), Some(40));
    assert_eq!(base.test_assertion_files.get("tests/a.rs"), Some(&10));
    assert_eq!(base.total_test_assertions, 10);
}
