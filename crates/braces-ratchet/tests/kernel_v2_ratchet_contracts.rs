use std::collections::BTreeSet;

use braces_ir::{
    DiagnosticFinding, FindingCategory, ProofClass, RatchetConfig, ScanReport, Severity,
    SourceSpan, StableFingerprint,
};
use braces_ratchet::{
    BASELINE_SCHEMA_V3, FingerprintAllowance, RatchetBaseline, ViolationKind, evaluate_ratchet,
    evaluate_ratchet_with_waivers, init_baseline, tighten_baseline,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn make_finding(
    rule_id: &str,
    category: FindingCategory,
    file_path: &str,
    symbol: &str,
    ast_hash: &str,
    shape_metric: Option<u32>,
) -> DiagnosticFinding {
    DiagnosticFinding {
        tool: "braces-test".to_owned(),
        rule_id: rule_id.to_owned(),
        category,
        severity: Severity::Warning,
        message: format!("{rule_id} on {symbol}"),
        file_path: file_path.to_owned(),
        span: SourceSpan {
            start_line: 10,
            start_col: 1,
            end_line: 10,
            end_col: 20,
        },
        fingerprint: StableFingerprint::compute("braces-test", rule_id, symbol, ast_hash),
        suppression_reason: None,
        description: None,
        proof_class: Some(ProofClass::SemanticSound),
        shape_metric,
    }
}

#[test]
fn kernel_v2_scoped_fingerprints_enforce_per_file_quotas_and_allow_clean_relocation() -> TestResult
{
    let cfg = RatchetConfig::default();
    let f1 = make_finding(
        "rs-no-unwrap",
        FindingCategory::RuleViolation,
        "src/a.rs",
        "pkg::fn_a",
        "ast_1",
        None,
    );
    let init_report = ScanReport {
        findings: vec![f1.clone()],
        ..ScanReport::default()
    };

    let baseline = init_baseline(&init_report, &cfg.entropy);
    assert_eq!(baseline.schema_version, BASELINE_SCHEMA_V3);
    assert_eq!(
        baseline.scoped_allowed_count("src/a.rs", &f1.fingerprint.exact_id),
        Some(1)
    );

    // Duplicating the same finding into a second file `src/b.rs` while keeping `src/a.rs` MUST fail.
    let f1_dup = make_finding(
        "rs-no-unwrap",
        FindingCategory::RuleViolation,
        "src/b.rs",
        "pkg::fn_a",
        "ast_1",
        None,
    );
    let dup_report = ScanReport {
        findings: vec![f1, f1_dup.clone()],
        ..ScanReport::default()
    };
    let dup_verdict = evaluate_ratchet(&baseline, &dup_report, &cfg)?;
    assert!(!dup_verdict.passed);
    assert!(
        dup_verdict
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::FingerprintRegression && v.file_path == "src/b.rs")
    );

    // Pure relocation (removed from `src/a.rs`, moved to `src/b.rs`) MUST still pass.
    let reloc_report = ScanReport {
        findings: vec![f1_dup],
        ..ScanReport::default()
    };
    let reloc_verdict = evaluate_ratchet(&baseline, &reloc_report, &cfg)?;
    assert!(
        reloc_verdict.passed,
        "clean relocation across files must pass: {:?}",
        reloc_verdict.violations
    );

    Ok(())
}

#[test]
fn kernel_v2_type_shape_ceilings_ratchet_monotonically_and_bridge_legacy_v2() -> TestResult {
    let cfg = RatchetConfig::default();
    let shape_4 = make_finding(
        "shape-boolean-state-explosion",
        FindingCategory::ShapeViolation,
        "src/order.rs",
        "OrderFlags",
        "ast_bools_4",
        Some(4),
    );
    let init_report = ScanReport {
        findings: vec![shape_4.clone()],
        ..ScanReport::default()
    };
    let baseline = init_baseline(&init_report, &cfg.entropy);
    assert_eq!(
        baseline.type_shape_ceiling("src/order.rs", "OrderFlags", "shape-boolean-state-explosion"),
        Some(4)
    );

    // Same metric (4) passes.
    assert!(evaluate_ratchet(&baseline, &init_report, &cfg)?.passed);

    // Increasing metric to 5 fails closed even though the symbol is baselined.
    let shape_5 = make_finding(
        "shape-boolean-state-explosion",
        FindingCategory::ShapeViolation,
        "src/order.rs",
        "OrderFlags",
        "ast_bools_5",
        Some(5),
    );
    let regressed = evaluate_ratchet(
        &baseline,
        &ScanReport {
            findings: vec![shape_5],
            ..ScanReport::default()
        },
        &cfg,
    )?;
    assert!(!regressed.passed);

    // Decreasing metric to 3 passes and tightens the ceiling monotonically to 3.
    let shape_3 = make_finding(
        "shape-boolean-state-explosion",
        FindingCategory::ShapeViolation,
        "src/order.rs",
        "OrderFlags",
        "ast_bools_3",
        Some(3),
    );
    let improved_report = ScanReport {
        findings: vec![shape_3],
        ..ScanReport::default()
    };
    let (tightened, _) = tighten_baseline(&baseline, &improved_report, &cfg)?;
    assert_eq!(
        tightened.type_shape_ceiling("src/order.rs", "OrderFlags", "shape-boolean-state-explosion"),
        Some(3)
    );
    // Regressing back to 4 after tightening to 3 MUST fail.
    assert!(!evaluate_ratchet(&tightened, &init_report, &cfg)?.passed);

    // Legacy v2 bridge: baseline without `type_shape_ceilings` still honors v2 `fingerprints` allowance.
    let mut legacy_v2 = RatchetBaseline {
        schema_version: "braces-ratchet-v2".to_owned(),
        ..RatchetBaseline::default()
    };
    legacy_v2.fingerprints.insert(
        shape_4.fingerprint.exact_id.clone(),
        FingerprintAllowance {
            tool: shape_4.tool.clone(),
            rule_id: shape_4.rule_id.clone(),
            category: shape_4.category,
            symbol_qualname: shape_4.fingerprint.symbol_qualname.clone(),
            ast_blake3: shape_4.fingerprint.normalized_ast_blake3.clone(),
            allowed_count: 1,
            sample_files: vec![shape_4.file_path.clone()],
        },
    );
    let legacy_verdict = evaluate_ratchet(&legacy_v2, &init_report, &cfg)?;
    assert!(
        legacy_verdict.passed,
        "legacy v2 baseline without type_shape_ceilings must still bridge matching fingerprint: {:?}",
        legacy_verdict.violations
    );

    Ok(())
}

#[test]
fn kernel_v2_waivers_exempt_exact_fingerprint_without_weakening_other_findings() -> TestResult {
    let cfg = RatchetConfig::default();
    let baseline = RatchetBaseline::default();
    let waived_finding = make_finding(
        "rs-no-unwrap",
        FindingCategory::RuleViolation,
        "src/a.rs",
        "pkg::legacy",
        "ast_waived",
        None,
    );
    let unwaived_finding = make_finding(
        "rs-no-unwrap",
        FindingCategory::RuleViolation,
        "src/b.rs",
        "pkg::new_fn",
        "ast_new",
        None,
    );
    let waivers = BTreeSet::from([waived_finding.fingerprint.exact_id.clone()]);

    // Report with ONLY the waived finding passes.
    let pass_verdict = evaluate_ratchet_with_waivers(
        &baseline,
        &ScanReport {
            findings: vec![waived_finding.clone()],
            ..ScanReport::default()
        },
        &cfg,
        &waivers,
    )?;
    assert!(pass_verdict.passed);

    // Report with both waived and unwaived findings fails ONLY on the unwaived finding.
    let fail_verdict = evaluate_ratchet_with_waivers(
        &baseline,
        &ScanReport {
            findings: vec![waived_finding, unwaived_finding],
            ..ScanReport::default()
        },
        &cfg,
        &waivers,
    )?;
    assert!(!fail_verdict.passed);
    assert_eq!(fail_verdict.violations.len(), 1);
    assert_eq!(fail_verdict.violations[0].file_path, "src/b.rs");

    Ok(())
}
