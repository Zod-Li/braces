use braces_ir::{
    DiagnosticFinding, FileEntropyReport, FindingCategory, RatchetConfig, ScanReport, Severity,
    SourceSpan, StableFingerprint, TestAssertionFileCount,
};
use braces_ratchet::{ViolationKind, evaluate_ratchet, init_baseline, tighten_baseline};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn deleting_tracked_test_file_triggers_test_assertion_drop() -> TestResult {
    let cfg = RatchetConfig::default();

    let base_report = ScanReport {
        test_assertions: vec![
            TestAssertionFileCount {
                file_path: "tests/order_spec.rs".to_owned(),
                assertion_count: 6,
            },
            TestAssertionFileCount {
                file_path: "tests/risk_spec.rs".to_owned(),
                assertion_count: 4,
            },
        ],
        ..ScanReport::default()
    };
    let baseline = init_baseline(&base_report, &cfg.entropy);
    assert_eq!(baseline.total_test_assertions, 10);

    // Deleting `tests/order_spec.rs` while padding `tests/risk_spec.rs` so total increases (10 -> 12)
    // must still fail closed with `ViolationKind::TestAssertionDrop` (`escape-test-assertion-drop`).
    let deleted_file_report = ScanReport {
        test_assertions: vec![TestAssertionFileCount {
            file_path: "tests/risk_spec.rs".to_owned(),
            assertion_count: 12,
        }],
        ..ScanReport::default()
    };

    let verdict = evaluate_ratchet(&baseline, &deleted_file_report, &cfg)?;
    assert!(
        !verdict.passed,
        "deleting a baseline-tracked test file must fail the ratchet"
    );
    assert!(
        verdict.violations.iter().any(|v| {
            v.kind == ViolationKind::TestAssertionDrop
                && v.rule_id == "escape-test-assertion-drop"
                && v.file_path == "tests/order_spec.rs"
        }),
        "expected TestAssertionDrop (escape-test-assertion-drop) for deleted tests/order_spec.rs, got: {:#?}",
        verdict.violations
    );
    Ok(())
}

#[test]
fn emptying_tracked_test_file_to_zero_assertions_triggers_test_assertion_drop() -> TestResult {
    let cfg = RatchetConfig::default();

    let base_report = ScanReport {
        test_assertions: vec![TestAssertionFileCount {
            file_path: "tests/payments_test.py".to_owned(),
            assertion_count: 3,
        }],
        ..ScanReport::default()
    };
    let baseline = init_baseline(&base_report, &cfg.entropy);

    let emptied_report = ScanReport {
        test_assertions: vec![TestAssertionFileCount {
            file_path: "tests/payments_test.py".to_owned(),
            assertion_count: 0,
        }],
        ..ScanReport::default()
    };

    let verdict = evaluate_ratchet(&baseline, &emptied_report, &cfg)?;
    assert!(!verdict.passed);
    assert!(
        verdict.violations.iter().any(|v| {
            v.kind == ViolationKind::TestAssertionDrop
                && v.rule_id == "escape-test-assertion-drop"
                && v.file_path == "tests/payments_test.py"
        }),
        "expected TestAssertionDrop when file assertions drop to 0, got: {:#?}",
        verdict.violations
    );

    // Keeping or increasing assertions passes cleanly.
    let maintained = ScanReport {
        test_assertions: vec![TestAssertionFileCount {
            file_path: "tests/payments_test.py".to_owned(),
            assertion_count: 4,
        }],
        ..ScanReport::default()
    };
    let ok_verdict = evaluate_ratchet(&baseline, &maintained, &cfg)?;
    assert!(
        ok_verdict.passed,
        "maintaining or increasing assertions should pass, got: {:#?}",
        ok_verdict.violations
    );
    Ok(())
}

#[test]
fn ratchet_violation_propagates_diagnostic_description() -> TestResult {
    let cfg = RatchetConfig::default();
    let baseline = init_baseline(&ScanReport::default(), &cfg.entropy);

    let desc = "Counterexample: float equality fails on 0.1 + 0.2 == 0.3. Remedy: compare with tolerance.";
    let current = ScanReport {
        findings: vec![DiagnosticFinding {
            tool: "ast-grep".to_owned(),
            rule_id: "rs-no-float-equality".to_owned(),
            category: FindingCategory::RuleViolation,
            severity: Severity::Error,
            message: "Disallow direct float equality".to_owned(),
            file_path: "src/math.rs".to_owned(),
            span: SourceSpan {
                start_line: 4,
                start_col: 5,
                end_line: 4,
                end_col: 15,
            },
            fingerprint: StableFingerprint::compute(
                "ast-grep",
                "rs-no-float-equality",
                "math::check",
                "hash_float_eq_1",
            ),
            suppression_reason: None,
            description: Some(desc.to_owned()),
            proof_class: None,
            shape_metric: None,
        }],
        ..ScanReport::default()
    };

    let verdict = evaluate_ratchet(&baseline, &current, &cfg)?;
    assert!(!verdict.passed);
    assert!(
        verdict.violations.iter().any(|v| {
            v.rule_id == "rs-no-float-equality" && v.description.as_deref() == Some(desc)
        }),
        "expected RatchetViolation.description to propagate from DiagnosticFinding, got: {:#?}",
        verdict.violations
    );
    Ok(())
}

#[test]
fn shallow_module_gate_blocks_new_shallow_modules_and_tightens_monotonically() -> TestResult {
    let cfg = RatchetConfig::default();
    let empty_baseline = init_baseline(&ScanReport::default(), &cfg.entropy);

    let shallow_report = ScanReport {
        file_entropy: vec![FileEntropyReport {
            file_path: "src/thin_service.rs".to_owned(),
            language: "rust".to_owned(),
            code_loc: 24,
            functions: Vec::new(),
            public_functions: 4,
            shallow_public_functions: 4,
            is_shallow_module: true,
        }],
        ..ScanReport::default()
    };

    // Unbaselined shallow module must fail with `entropy-shallow-module`.
    let fail_verdict = evaluate_ratchet(&empty_baseline, &shallow_report, &cfg)?;
    assert!(!fail_verdict.passed);
    assert!(
        fail_verdict
            .violations
            .iter()
            .any(|v| v.rule_id == "entropy-shallow-module" && v.file_path == "src/thin_service.rs"),
        "expected entropy-shallow-module violation, got: {:#?}",
        fail_verdict.violations
    );

    // `init_baseline` locks existing shallow module into `shallow_module_allowances`.
    let baseline = init_baseline(&shallow_report, &cfg.entropy);
    assert!(baseline.shallow_module_allowances.contains("src/thin_service.rs"));
    let allowed_verdict = evaluate_ratchet(&baseline, &shallow_report, &cfg)?;
    assert!(
        allowed_verdict.passed,
        "baselined shallow module should pass until tightened, got: {:#?}",
        allowed_verdict.violations
    );

    // Introducing a second shallow module must still be blocked.
    let expanded_report = ScanReport {
        file_entropy: vec![
            shallow_report.file_entropy[0].clone(),
            FileEntropyReport {
                file_path: "src/new_shallow.rs".to_owned(),
                language: "rust".to_owned(),
                code_loc: 18,
                functions: Vec::new(),
                public_functions: 3,
                shallow_public_functions: 3,
                is_shallow_module: true,
            },
        ],
        ..ScanReport::default()
    };
    let expanded_verdict = evaluate_ratchet(&baseline, &expanded_report, &cfg)?;
    assert!(!expanded_verdict.passed);
    assert!(
        expanded_verdict
            .violations
            .iter()
            .any(|v| v.rule_id == "entropy-shallow-module" && v.file_path == "src/new_shallow.rs"),
        "expected entropy-shallow-module for new_shallow.rs, got: {:#?}",
        expanded_verdict.violations
    );

    // Refactoring `src/thin_service.rs` into a deep module + `tighten_baseline` removes allowance.
    let deepened_report = ScanReport {
        file_entropy: vec![FileEntropyReport {
            file_path: "src/thin_service.rs".to_owned(),
            language: "rust".to_owned(),
            code_loc: 80,
            functions: Vec::new(),
            public_functions: 4,
            shallow_public_functions: 0,
            is_shallow_module: false,
        }],
        ..ScanReport::default()
    };
    let (tightened, _summary) = tighten_baseline(&baseline, &deepened_report, &cfg)?;
    assert!(
        !tightened
            .shallow_module_allowances
            .contains("src/thin_service.rs"),
        "tighten_baseline must drop resolved shallow_module_allowances"
    );

    // Re-introducing shallowness after tightening must fail closed.
    let regressed_verdict = evaluate_ratchet(&tightened, &shallow_report, &cfg)?;
    assert!(!regressed_verdict.passed);
    assert!(
        regressed_verdict
            .violations
            .iter()
            .any(|v| v.rule_id == "entropy-shallow-module" && v.file_path == "src/thin_service.rs")
    );

    Ok(())
}
