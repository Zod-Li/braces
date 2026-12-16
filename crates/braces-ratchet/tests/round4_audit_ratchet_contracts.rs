use braces_ir::{
    BracesManifest, EntropyLimits, FileEntropyReport, FunctionEntropyMetric, RatchetConfig,
    ScanReport,
};
use braces_ratchet::{ViolationKind, evaluate_ratchet, init_baseline, tighten_baseline};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn tight_cfg() -> RatchetConfig {
    let mut cfg = BracesManifest::default().ratchet;
    cfg.entropy = EntropyLimits {
        max_file_loc: 500,
        max_func_loc: 60,
        max_cyclomatic: 10,
        max_cognitive: 12,
        max_params: 5,
        ..EntropyLimits::default()
    };
    cfg
}

fn func_report(files: Vec<(&str, &str, u32, u32)>) -> ScanReport {
    let file_entropy = files
        .into_iter()
        .map(|(file_path, qualname, loc, cyclomatic)| FileEntropyReport {
            file_path: file_path.to_owned(),
            language: "rust".to_owned(),
            code_loc: loc + 10,
            functions: vec![FunctionEntropyMetric {
                qualname: qualname.to_owned(),
                start_line: 1,
                loc,
                params: 2,
                cyclomatic,
                cognitive: 4,
                is_shallow_wrapper: false,
                has_boolean_trap: false,
            }],
            public_functions: 1,
            shallow_public_functions: 0,
            is_shallow_module: false,
        })
        .collect();
    ScanReport {
        findings: Vec::new(),
        file_entropy,
        test_assertions: Vec::new(),
        scanned_files_count: 1,
        duration_ms: 1,
        cache_hits: 0,
        cache_misses: 0,
    }
}

// ============================================================================
// P0-6: Strict Monotonicity on Cleared Entropy Dimensions & 1-to-1 Relocation Bijection
// ============================================================================

#[test]
fn p0_6_tighten_clears_fixed_cyclomatic_dimension_and_blocks_regression() -> TestResult {
    let cfg = tight_cfg();

    // Baseline records a function exceeding BOTH loc (85 > 60) and cyclomatic (16 > 10).
    let initial = func_report(vec![("src/lib.rs", "legacy", 85, 16)]);
    let baseline0 = init_baseline(&initial, &cfg.entropy);
    let key = baseline0
        .function_entropy_ceilings
        .keys()
        .find(|k| k.contains("legacy"))
        .cloned()
        .ok_or("missing legacy ceiling in baseline0")?;
    let initial_ceiling = baseline0
        .function_entropy_ceilings
        .get(&key)
        .ok_or("missing ceiling value")?;
    assert_eq!(initial_ceiling.max_cyclomatic, Some(16));
    assert_eq!(initial_ceiling.max_loc, Some(85));

    // Fix cyclomatic down to <= 10 (8) while loc stays over-limit (85).
    let partially_fixed = func_report(vec![("src/lib.rs", "legacy", 85, 8)]);
    let (baseline1, _summary) = tighten_baseline(&baseline0, &partially_fixed, &cfg)?;
    let tightened_ceiling = baseline1
        .function_entropy_ceilings
        .get(&key)
        .ok_or("missing legacy ceiling after tighten")?;
    assert_eq!(
        tightened_ceiling.max_cyclomatic, None,
        "fixed cyclomatic dimension (<= limit) must be cleared to None: {tightened_ceiling:?}"
    );
    assert_eq!(tightened_ceiling.max_loc, Some(85));

    // Regressing cyclomatic back up to 14 (still below old 16, but above global 10) MUST be blocked.
    let regressed = func_report(vec![("src/lib.rs", "legacy", 85, 14)]);
    let verdict = evaluate_ratchet(&baseline1, &regressed, &cfg)?;
    assert!(
        !verdict.passed,
        "regressing a previously cleared cyclomatic dimension must fail evaluate_ratchet"
    );
    assert!(
        verdict
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::FunctionEntropyRegression),
        "expected FunctionEntropyRegression violation: {:#?}",
        verdict.violations
    );
    Ok(())
}

#[test]
fn p0_6_relocation_forbids_quota_cloning_and_only_allows_unique_one_to_one_move() -> TestResult {
    let cfg = tight_cfg();

    let initial = func_report(vec![("src/lib.rs", "legacy", 85, 16)]);
    let baseline0 = init_baseline(&initial, &cfg.entropy);
    assert_eq!(baseline0.function_entropy_ceilings.len(), 1);

    // 1. Cloning: original `src/lib.rs::legacy` still exists AND new `src/brand_new.rs::legacy` is added.
    let cloned = func_report(vec![
        ("src/lib.rs", "legacy", 85, 16),
        ("src/brand_new.rs", "legacy", 85, 16),
    ]);
    let clone_verdict = evaluate_ratchet(&baseline0, &cloned, &cfg)?;
    assert!(
        !clone_verdict.passed,
        "adding same-named over-limit function while original exists must NOT clone quota"
    );
    assert!(
        clone_verdict.violations.iter().any(|v| {
            v.kind == ViolationKind::FunctionEntropyRegression
                && v.file_path == "src/brand_new.rs"
        }),
        "expected FunctionEntropyRegression on src/brand_new.rs: {:#?}",
        clone_verdict.violations
    );
    assert!(
        tighten_baseline(&baseline0, &cloned, &cfg).is_err(),
        "tighten_baseline must reject cloned outlier and never grow function_entropy_ceilings"
    );

    // 2. True 1-to-1 relocation: original `src/lib.rs::legacy` disappears and moves uniquely to `src/moved.rs::legacy`.
    let moved = func_report(vec![("src/moved.rs", "legacy", 85, 16)]);
    let moved_verdict = evaluate_ratchet(&baseline0, &moved, &cfg)?;
    assert!(
        moved_verdict.passed,
        "unique 1-to-1 relocation of legacy outlier must inherit ceiling cleanly: {:#?}",
        moved_verdict.violations
    );
    let (baseline_moved, _summary) = tighten_baseline(&baseline0, &moved, &cfg)?;
    assert_eq!(
        baseline_moved.function_entropy_ceilings.len(),
        1,
        "1-to-1 relocation must keep outlier count strictly bounded at 1"
    );
    Ok(())
}

// ============================================================================
// P2-2: Multi-Dimensional Function Entropy Violation Reports All Dimensions Together
// ============================================================================

#[test]
fn p2_2_multi_dimensional_entropy_violation_reports_all_exceeded_dimensions_at_once() -> TestResult
{
    let cfg = tight_cfg();
    let clean = func_report(vec![("src/svc.rs", "compute", 20, 3)]);
    let baseline = init_baseline(&clean, &cfg.entropy);

    // Violates BOTH loc (90 > 60) AND cyclomatic (15 > 10) simultaneously.
    let multi_bad = func_report(vec![("src/svc.rs", "compute", 90, 15)]);
    let verdict = evaluate_ratchet(&baseline, &multi_bad, &cfg)?;
    assert!(!verdict.passed);

    let entropy_viol = verdict
        .violations
        .iter()
        .find(|v| v.kind == ViolationKind::FunctionEntropyRegression)
        .ok_or("missing FunctionEntropyRegression violation")?;
    let msg = &entropy_viol.message;
    let lower = msg.to_ascii_lowercase();
    assert!(
        msg.contains("; ") && lower.contains("loc") && lower.contains("cyclomatic"),
        "multi-dimensional entropy violation must report ALL exceeded dimensions separated by `; `, got: {msg}"
    );
    Ok(())
}
