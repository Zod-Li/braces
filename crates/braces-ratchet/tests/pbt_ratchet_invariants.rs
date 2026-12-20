use braces_ir::{
    DiagnosticFinding, FindingCategory, RatchetConfig, ScanReport, Severity, SourceSpan,
    StableFingerprint,
};
use braces_ratchet::{
    FingerprintAllowance, RatchetBaseline, RatchetViolation, evaluate_ratchet,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};

fn det_cfg(cases: u32, seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases,
        max_shrink_iters: 256,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        ..ProptestConfig::default()
    }
}

const ALL_CATEGORIES: [FindingCategory; 11] = [
    FindingCategory::RuleViolation,
    FindingCategory::EscapeHatch,
    FindingCategory::EntropyOutlier,
    FindingCategory::PromptBudget,
    FindingCategory::ArchitectureDag,
    FindingCategory::DeadSymbol,
    FindingCategory::ContractDrift,
    FindingCategory::FormalViolation,
    FindingCategory::PluginFinding,
    FindingCategory::ShapeViolation,
    FindingCategory::ToolchainGate,
];

#[derive(Debug, Clone)]
struct FindingSpec {
    category: FindingCategory,
    severity: Severity,
    zero_tolerance: bool,
    has_reason: bool,
    baselined: bool,
}

fn category_strategy() -> impl Strategy<Value = FindingCategory> {
    prop::sample::select(ALL_CATEGORIES.to_vec())
}

fn severity_strategy() -> impl Strategy<Value = Severity> {
    prop_oneof![
        Just(Severity::Error),
        Just(Severity::Warning),
        Just(Severity::Note),
    ]
}

fn finding_spec_strategy() -> impl Strategy<Value = FindingSpec> {
    (
        category_strategy(),
        severity_strategy(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(
            |(category, severity, zero_tolerance, has_reason, baselined)| FindingSpec {
                category,
                severity,
                zero_tolerance,
                has_reason,
                baselined,
            },
        )
}

fn build_finding(idx: usize, spec: &FindingSpec) -> DiagnosticFinding {
    let rule_id = format!("pbt-rule-{idx:02}");
    let symbol = format!("pkg::sym_{idx:02}");
    let ast_hash = format!("ast_digest_{idx:02}");
    let file_path = if spec.zero_tolerance {
        format!("critical/mod_{idx:02}.rs")
    } else {
        format!("src/mod_{idx:02}.rs")
    };
    let line = u32::try_from(idx.saturating_add(1)).unwrap_or(1);
    DiagnosticFinding {
        tool: "braces-pbt".to_string(),
        rule_id: rule_id.clone(),
        category: spec.category,
        severity: spec.severity,
        message: format!("synthetic violation #{idx}"),
        file_path,
        span: SourceSpan {
            start_line: line,
            start_col: 1,
            end_line: line,
            end_col: 10,
        },
        fingerprint: StableFingerprint::compute("braces-pbt", &rule_id, &symbol, &ast_hash),
        suppression_reason: spec
            .has_reason
            .then(|| "explicit audited justification".to_string()),
        description: Some("pbt category passthrough check".to_string()),
        proof_class: None,
        shape_metric: None,
    }
}

fn assert_violation_category_wire_lossless(
    violation: &RatchetViolation,
    expected: FindingCategory,
) -> Result<(), TestCaseError> {
    prop_assert_eq!(violation.category, expected);
    let json_val =
        serde_json::to_value(violation).map_err(|e| TestCaseError::fail(e.to_string()))?;
    let cat_str = json_val
        .get("category")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| TestCaseError::fail("missing serialized category field"))?;
    prop_assert!(!cat_str.trim().is_empty());
    let roundtrip: RatchetViolation =
        serde_json::from_value(json_val).map_err(|e| TestCaseError::fail(e.to_string()))?;
    prop_assert_eq!(roundtrip.category, expected);
    Ok(())
}

proptest! {
    #![proptest_config(det_cfg(64, 0xB013_0002_0002_0001))]

    #[test]
    fn pbt_13_ratchet_violations_preserve_finding_category_losslessly(
        specs in prop::collection::vec(finding_spec_strategy(), 1..=24),
    ) {
        let mut cfg = RatchetConfig::default();
        cfg.escape_hatches.zero_tolerance_in = vec!["critical/**".to_string()];

        let mut baseline = RatchetBaseline::default();
        let mut report = ScanReport::default();
        let mut expected_violating = Vec::new();

        for (idx, spec) in specs.iter().enumerate() {
            let finding = build_finding(idx, spec);
            if spec.baselined {
                baseline.fingerprints.insert(
                    finding.fingerprint.exact_id.clone(),
                    FingerprintAllowance {
                        tool: finding.tool.clone(),
                        rule_id: finding.rule_id.clone(),
                        category: finding.category,
                        symbol_qualname: finding.fingerprint.symbol_qualname.clone(),
                        ast_blake3: finding.fingerprint.normalized_ast_blake3.clone(),
                        allowed_count: 1,
                        sample_files: vec![finding.file_path.clone()],
                    },
                );
            }
            if spec.zero_tolerance || !spec.baselined {
                expected_violating.push(finding.clone());
            }
            report.findings.push(finding);
        }

        let verdict = evaluate_ratchet(&baseline, &report, &cfg)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(verdict.passed, expected_violating.is_empty());
        prop_assert_eq!(verdict.violations.len(), expected_violating.len());

        for (violation, expected) in verdict.violations.iter().zip(expected_violating.iter()) {
            prop_assert_eq!(&violation.rule_id, &expected.rule_id);
            prop_assert_eq!(&violation.file_path, &expected.file_path);
            prop_assert_eq!(violation.line, expected.span.start_line);
            assert_violation_category_wire_lossless(violation, expected.category)?;
        }
    }
}

proptest! {
    #![proptest_config(det_cfg(64, 0xB013_0002_0002_0002))]

    #[test]
    fn pbt_13_all_finding_categories_survive_ratchet_evaluation_bijectively(
        order_keys in prop::array::uniform11(any::<u32>()),
        zero_tol_flags in prop::array::uniform11(any::<bool>()),
        reason_flags in prop::array::uniform11(any::<bool>()),
    ) {
        let mut indexed: Vec<(u32, usize)> = order_keys
            .into_iter()
            .enumerate()
            .map(|(i, k)| (k, i))
            .collect();
        indexed.sort_unstable();

        let mut cfg = RatchetConfig::default();
        cfg.escape_hatches.zero_tolerance_in = vec!["critical/**".to_string()];
        let baseline = RatchetBaseline::default();
        let mut report = ScanReport::default();

        for (pos, (_, cat_idx)) in indexed.iter().enumerate() {
            let spec = FindingSpec {
                category: ALL_CATEGORIES[*cat_idx],
                severity: Severity::Error,
                zero_tolerance: zero_tol_flags[*cat_idx],
                has_reason: reason_flags[*cat_idx],
                baselined: false,
            };
            report.findings.push(build_finding(pos, &spec));
        }

        let verdict = evaluate_ratchet(&baseline, &report, &cfg)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(!verdict.passed);
        prop_assert_eq!(verdict.violations.len(), ALL_CATEGORIES.len());

        for (violation, finding) in verdict.violations.iter().zip(report.findings.iter()) {
            assert_violation_category_wire_lossless(violation, finding.category)?;
        }
    }
}
