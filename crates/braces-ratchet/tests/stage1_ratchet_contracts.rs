use std::collections::BTreeSet;

use braces_ir::{
    DiagnosticFinding, FindingCategory, ProofClass, RatchetConfig, ScanReport, Severity,
    SourceSpan, StableFingerprint,
};
use braces_ratchet::{
    RatchetBaseline, ViolationKind, evaluate_ratchet_with_waivers, init_baseline,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn make_escape_finding(
    rule_id: &str,
    file_path: &str,
    symbol: &str,
    ast_hash: &str,
    reason: Option<&str>,
) -> DiagnosticFinding {
    DiagnosticFinding {
        tool: "braces-syntax".to_owned(),
        rule_id: rule_id.to_owned(),
        category: FindingCategory::EscapeHatch,
        severity: Severity::Error,
        message: format!("{rule_id} detected"),
        file_path: file_path.to_owned(),
        span: SourceSpan {
            start_line: 3,
            start_col: 1,
            end_line: 3,
            end_col: 25,
        },
        fingerprint: StableFingerprint::compute("braces-syntax", rule_id, symbol, ast_hash),
        suppression_reason: reason.map(ToOwned::to_owned),
        description: None,
        proof_class: Some(ProofClass::SyntacticExact),
        shape_metric: None,
    }
}

#[test]
fn test_focus_hijack_is_unconditionally_zero_tolerance_even_when_baselined_or_waived() -> TestResult
{
    let cfg = RatchetConfig::default();
    let focus_finding = make_escape_finding(
        "escape-test-focus-hijack",
        "tests/a.test.ts",
        "suite::focused",
        "focus_ast_hash_1",
        Some("temporary local debug"),
    );
    let report = ScanReport {
        findings: vec![focus_finding.clone()],
        ..ScanReport::default()
    };

    // 1. Even if put into the ratchet baseline, focus hijack MUST fail with ZeroToleranceFinding.
    let baselined = init_baseline(&report, &cfg.entropy);
    let verdict_baselined =
        evaluate_ratchet_with_waivers(&baselined, &report, &cfg, &BTreeSet::new())?;
    assert!(!verdict_baselined.passed);
    assert!(
        verdict_baselined
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::ZeroToleranceFinding),
        "expected ZeroToleranceFinding for baselined focus hijack, got: {:?}",
        verdict_baselined.violations
    );

    // 2. Even if explicitly waived by exact fingerprint, focus hijack MUST STILL fail with ZeroToleranceFinding.
    let waivers = BTreeSet::from([focus_finding.fingerprint.exact_id.clone()]);
    let verdict_waived =
        evaluate_ratchet_with_waivers(&RatchetBaseline::default(), &report, &cfg, &waivers)?;
    assert!(!verdict_waived.passed);
    assert!(
        verdict_waived
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::ZeroToleranceFinding),
        "expected ZeroToleranceFinding for waived focus hijack, got: {:?}",
        verdict_waived.violations
    );

    // 3. Even if BOTH baselined AND waived, focus hijack MUST STILL fail with ZeroToleranceFinding.
    let verdict_both = evaluate_ratchet_with_waivers(&baselined, &report, &cfg, &waivers)?;
    assert!(!verdict_both.passed);
    assert!(
        verdict_both
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::ZeroToleranceFinding),
        "expected ZeroToleranceFinding when both baselined and waived, got: {:?}",
        verdict_both.violations
    );

    // Control: a non-focus escape hatch with exact waiver passes cleanly.
    let waived_normal = make_escape_finding(
        "escape-mutation-skip",
        "src/engine.rs",
        "engine::log",
        "mut_ast_hash_1",
        Some("side-effecting telemetry"),
    );
    let normal_waivers = BTreeSet::from([waived_normal.fingerprint.exact_id.clone()]);
    let normal_report = ScanReport {
        findings: vec![waived_normal],
        ..ScanReport::default()
    };
    let normal_verdict = evaluate_ratchet_with_waivers(
        &RatchetBaseline::default(),
        &normal_report,
        &cfg,
        &normal_waivers,
    )?;
    assert!(
        normal_verdict.passed,
        "waived non-focus escape hatch should pass: {:?}",
        normal_verdict.violations
    );

    Ok(())
}
