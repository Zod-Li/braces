use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use braces_ir::{
    BracesManifest, DiagnosticFinding, EntropyLimits, FileEntropyReport, FindingCategory,
    FunctionEntropyMetric, RatchetConfig, ScanReport, Severity, SourceSpan, StableFingerprint,
    TestAssertionFileCount,
};
use braces_ratchet::{
    RatchetBaseline, RatchetError, ViolationKind, evaluate_ratchet, init_baseline,
    tighten_baseline,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-ratchet-test-{prefix}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn make_finding(
    tool: &str,
    rule_id: &str,
    category: FindingCategory,
    file_path: &str,
    symbol_qualname: &str,
    ast_hash: &str,
    suppression_reason: Option<&str>,
) -> DiagnosticFinding {
    DiagnosticFinding {
        tool: tool.to_owned(),
        rule_id: rule_id.to_owned(),
        category,
        severity: Severity::Warning,
        message: format!("{rule_id} in {symbol_qualname}"),
        file_path: file_path.to_owned(),
        span: SourceSpan {
            start_line: 10,
            start_col: 5,
            end_line: 10,
            end_col: 25,
        },
        fingerprint: StableFingerprint::compute(tool, rule_id, symbol_qualname, ast_hash),
        suppression_reason: suppression_reason.map(str::to_owned),
        description: None,
        proof_class: None,
        shape_metric: None,
    }
}

fn default_cfg() -> RatchetConfig {
    BracesManifest::default().ratchet
}

#[test]
fn baseline_save_and_load_roundtrip() -> TestResult {
    let tmp = TempDir::new("save-load")?;
    let baseline_path = tmp.path.join("config/braces_fingerprints.json");
    let cfg = default_cfg();

    let report = ScanReport {
        findings: vec![make_finding(
            "ast-grep",
            "py-no-wallclock-in-domain",
            FindingCategory::RuleViolation,
            "src/monolith.py",
            "compute_risk",
            "hash_wallclock_1",
            None,
        )],
        file_entropy: vec![FileEntropyReport {
            file_path: "src/monolith.py".to_owned(),
            language: "python".to_owned(),
            code_loc: 700,
            functions: vec![FunctionEntropyMetric {
                qualname: "compute_risk".to_owned(),
                start_line: 1,
                loc: 75,
                params: 6,
                cyclomatic: 14,
                cognitive: 18,
                is_shallow_wrapper: false,
                has_boolean_trap: false,
            }],
            public_functions: 1,
            shallow_public_functions: 0,
            is_shallow_module: false,
        }],
        test_assertions: vec![TestAssertionFileCount {
            file_path: "tests/test_risk.py".to_owned(),
            assertion_count: 4,
        }],
        scanned_files_count: 2,
        duration_ms: 5,
        cache_hits: 0,
        cache_misses: 0,
    };

    let baseline = init_baseline(&report, &cfg.entropy);
    baseline.save(&baseline_path)?;
    let loaded = RatchetBaseline::load(&baseline_path)?;

    assert_eq!(loaded.total_test_assertions, 4);
    assert_eq!(loaded.fingerprints.len(), 1);
    assert_eq!(loaded.file_loc_ceilings.get("src/monolith.py"), Some(&700));
    assert!(
        loaded
            .function_entropy_ceilings
            .keys()
            .any(|k| k.contains("compute_risk")),
        "expected compute_risk ceiling in {:?}",
        loaded.function_entropy_ceilings.keys().collect::<Vec<_>>()
    );
    assert_eq!(
        serde_json::to_string(&loaded)?,
        serde_json::to_string(&baseline)?
    );

    let verdict = evaluate_ratchet(&loaded, &report, &cfg)?;
    assert!(verdict.passed);
    assert_eq!(verdict.violations.len(), 0);
    Ok(())
}

#[test]
fn relocation_invariant_preserves_identity_across_file_split() -> TestResult {
    let cfg = default_cfg();
    let initial_report = ScanReport {
        findings: vec![make_finding(
            "ast-grep",
            "py-no-wallclock-in-domain",
            FindingCategory::RuleViolation,
            "monolith.py",
            "compute_risk",
            "ast_hash_dt_now",
            None,
        )],
        file_entropy: vec![FileEntropyReport {
            file_path: "monolith.py".to_owned(),
            language: "python".to_owned(),
            code_loc: 120,
            functions: vec![FunctionEntropyMetric {
                qualname: "compute_risk".to_owned(),
                start_line: 5,
                loc: 80,
                params: 7,
                cyclomatic: 15,
                cognitive: 20,
                is_shallow_wrapper: false,
                has_boolean_trap: false,
            }],
            public_functions: 1,
            shallow_public_functions: 0,
            is_shallow_module: false,
        }],
        test_assertions: vec![TestAssertionFileCount {
            file_path: "tests/test_monolith.py".to_owned(),
            assertion_count: 3,
        }],
        scanned_files_count: 2,
        duration_ms: 3,
        cache_hits: 0,
        cache_misses: 0,
    };

    let baseline = init_baseline(&initial_report, &cfg.entropy);

    // Move `compute_risk` verbatim from `monolith.py` into `split_a.py`.
    let split_report = ScanReport {
        findings: vec![make_finding(
            "ast-grep",
            "py-no-wallclock-in-domain",
            FindingCategory::RuleViolation,
            "split_a.py",
            "compute_risk",
            "ast_hash_dt_now",
            None,
        )],
        file_entropy: vec![
            FileEntropyReport {
                file_path: "monolith.py".to_owned(),
                language: "python".to_owned(),
                code_loc: 20,
                functions: Vec::new(),
                public_functions: 0,
                shallow_public_functions: 0,
                is_shallow_module: false,
            },
            FileEntropyReport {
                file_path: "split_a.py".to_owned(),
                language: "python".to_owned(),
                code_loc: 100,
                functions: vec![FunctionEntropyMetric {
                    qualname: "compute_risk".to_owned(),
                    start_line: 1,
                    loc: 80,
                    params: 7,
                    cyclomatic: 15,
                    cognitive: 20,
                    is_shallow_wrapper: false,
                    has_boolean_trap: false,
                }],
                public_functions: 1,
                shallow_public_functions: 0,
                is_shallow_module: false,
            },
        ],
        test_assertions: vec![TestAssertionFileCount {
            file_path: "tests/test_monolith.py".to_owned(),
            assertion_count: 3,
        }],
        scanned_files_count: 3,
        duration_ms: 4,
        cache_hits: 0,
        cache_misses: 0,
    };

    let verdict = evaluate_ratchet(&baseline, &split_report, &cfg)?;
    assert!(
        verdict.passed,
        "relocating baselined function across files must pass with 0 violations, got: {:?}",
        verdict.violations
    );
    assert_eq!(verdict.violations.len(), 0);
    Ok(())
}

#[test]
fn same_file_swap_invariant_catches_new_debt() -> TestResult {
    let cfg = default_cfg();
    let initial_report = ScanReport {
        findings: vec![make_finding(
            "ast-grep",
            "py-no-wallclock-in-domain",
            FindingCategory::RuleViolation,
            "legacy.py",
            "fn_old",
            "ast_hash_dt_now",
            None,
        )],
        file_entropy: Vec::new(),
        test_assertions: Vec::new(),
        scanned_files_count: 1,
        duration_ms: 1,
        cache_hits: 0,
        cache_misses: 0,
    };

    let baseline = init_baseline(&initial_report, &cfg.entropy);

    // Fix `fn_old` but introduce a new violation of the same rule in `fn_new` inside `legacy.py`.
    let swapped_report = ScanReport {
        findings: vec![make_finding(
            "ast-grep",
            "py-no-wallclock-in-domain",
            FindingCategory::RuleViolation,
            "legacy.py",
            "fn_new",
            "ast_hash_dt_now",
            None,
        )],
        file_entropy: Vec::new(),
        test_assertions: Vec::new(),
        scanned_files_count: 1,
        duration_ms: 1,
        cache_hits: 0,
        cache_misses: 0,
    };

    let verdict = evaluate_ratchet(&baseline, &swapped_report, &cfg)?;
    assert!(!verdict.passed);
    assert!(
        verdict
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::FingerprintRegression),
        "expected FingerprintRegression, got {:?}",
        verdict.violations
    );
    Ok(())
}

#[test]
fn multiplicity_breach_fails_when_count_exceeds_baseline() -> TestResult {
    let cfg = default_cfg();
    let single = make_finding(
        "ast-grep",
        "py-no-wallclock-in-domain",
        FindingCategory::RuleViolation,
        "service.py",
        "process",
        "ast_hash_dt_now",
        None,
    );
    let initial_report = ScanReport {
        findings: vec![single.clone()],
        file_entropy: Vec::new(),
        test_assertions: Vec::new(),
        scanned_files_count: 1,
        duration_ms: 1,
        cache_hits: 0,
        cache_misses: 0,
    };
    let baseline = init_baseline(&initial_report, &cfg.entropy);

    // Add a 2nd identical subtree violation inside `process`.
    let doubled_report = ScanReport {
        findings: vec![single.clone(), single],
        file_entropy: Vec::new(),
        test_assertions: Vec::new(),
        scanned_files_count: 1,
        duration_ms: 1,
        cache_hits: 0,
        cache_misses: 0,
    };

    let verdict = evaluate_ratchet(&baseline, &doubled_report, &cfg)?;
    assert!(!verdict.passed);
    assert!(
        verdict
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::FingerprintRegression)
    );
    Ok(())
}

#[test]
fn monotonic_tighten_and_tombstone_cleanup_and_regression_block() -> TestResult {
    let cfg = default_cfg();
    let f_a = make_finding(
        "ast-grep",
        "py-no-wallclock-in-domain",
        FindingCategory::RuleViolation,
        "a.py",
        "fn_a",
        "hash_a",
        None,
    );
    let f_b = make_finding(
        "ast-grep",
        "py-no-wallclock-in-domain",
        FindingCategory::RuleViolation,
        "b.py",
        "fn_b",
        "hash_b",
        None,
    );

    let initial_report = ScanReport {
        findings: vec![f_a.clone(), f_a.clone(), f_b],
        file_entropy: Vec::new(),
        test_assertions: vec![TestAssertionFileCount {
            file_path: "tests/test_a.py".to_owned(),
            assertion_count: 2,
        }],
        scanned_files_count: 3,
        duration_ms: 2,
        cache_hits: 0,
        cache_misses: 0,
    };

    let baseline0 = init_baseline(&initial_report, &cfg.entropy);
    assert_eq!(baseline0.fingerprints.len(), 2);
    assert_eq!(
        baseline0
            .fingerprints
            .get(&f_a.fingerprint.exact_id)
            .map(|a| a.allowed_count),
        Some(2)
    );

    // Fix 1 instance of f_a and all instances of f_b; also add 3 more assertions.
    let improved_report = ScanReport {
        findings: vec![f_a.clone()],
        file_entropy: Vec::new(),
        test_assertions: vec![TestAssertionFileCount {
            file_path: "tests/test_a.py".to_owned(),
            assertion_count: 5,
        }],
        scanned_files_count: 3,
        duration_ms: 2,
        cache_hits: 0,
        cache_misses: 0,
    };

    let (baseline1, summary) = tighten_baseline(&baseline0, &improved_report, &cfg)?;
    assert_eq!(summary.fingerprints_before, 2);
    assert_eq!(summary.fingerprints_after, 1);
    assert_eq!(summary.allowances_reduced, 2);
    assert_eq!(summary.total_test_assertions, 5);
    assert_eq!(baseline1.total_test_assertions, 5);
    assert_eq!(
        baseline1
            .fingerprints
            .get(&f_a.fingerprint.exact_id)
            .map(|a| a.allowed_count),
        Some(1)
    );

    // Adding a brand-new violation blocks tightening with TightenBlockedByViolations.
    let regressed_report = ScanReport {
        findings: vec![
            f_a,
            make_finding(
                "ast-grep",
                "py-no-wallclock-in-domain",
                FindingCategory::RuleViolation,
                "c.py",
                "fn_c",
                "hash_c",
                None,
            ),
        ],
        file_entropy: Vec::new(),
        test_assertions: vec![TestAssertionFileCount {
            file_path: "tests/test_a.py".to_owned(),
            assertion_count: 5,
        }],
        scanned_files_count: 4,
        duration_ms: 2,
        cache_hits: 0,
        cache_misses: 0,
    };

    let err = tighten_baseline(&baseline1, &regressed_report, &cfg)
        .err()
        .ok_or("expected tighten_baseline to reject regressions")?;
    assert!(matches!(err, RatchetError::TightenBlockedByViolations(n) if n >= 1));

    Ok(())
}

#[test]
fn escape_hatch_reason_zero_tolerance_and_assertion_drop_invariants() -> TestResult {
    let mut cfg = default_cfg();
    cfg.escape_hatches.forbid_new_without_reason = Some(true);
    cfg.escape_hatches.zero_tolerance_in = vec!["core/**".to_owned()];
    cfg.escape_hatches.max_assertion_net_drop = Some(0);

    let baseline_report = ScanReport {
        findings: vec![make_finding(
            "escape-hatch",
            "eh-ignore-comment",
            FindingCategory::EscapeHatch,
            "core/engine.py",
            "run",
            "hash_core_eh",
            Some("legacy"),
        )],
        file_entropy: Vec::new(),
        test_assertions: vec![TestAssertionFileCount {
            file_path: "tests/test_engine.py".to_owned(),
            assertion_count: 5,
        }],
        scanned_files_count: 2,
        duration_ms: 1,
        cache_hits: 0,
        cache_misses: 0,
    };

    let baseline = init_baseline(&baseline_report, &cfg.entropy);

    // 1. Even though `core/engine.py` finding was in baseline, `zero_tolerance_in` forbids it.
    let verdict_zero = evaluate_ratchet(&baseline, &baseline_report, &cfg)?;
    assert!(!verdict_zero.passed);
    assert!(
        verdict_zero
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::ZeroToleranceFinding)
    );

    // Clean baseline without zero-tolerance violation to test unreasoned vs reasoned & assertion drops.
    let clean_report = ScanReport {
        findings: Vec::new(),
        file_entropy: Vec::new(),
        test_assertions: vec![TestAssertionFileCount {
            file_path: "tests/test_engine.py".to_owned(),
            assertion_count: 5,
        }],
        scanned_files_count: 2,
        duration_ms: 1,
        cache_hits: 0,
        cache_misses: 0,
    };
    let clean_baseline = init_baseline(&clean_report, &cfg.entropy);

    // 2. Unreasoned new escape hatch triggers UnreasonedEscapeHatch.
    let unreasoned_report = ScanReport {
        findings: vec![make_finding(
            "escape-hatch",
            "eh-noqa",
            FindingCategory::EscapeHatch,
            "adapters/http.py",
            "fetch",
            "hash_noqa",
            None,
        )],
        file_entropy: Vec::new(),
        test_assertions: vec![TestAssertionFileCount {
            file_path: "tests/test_engine.py".to_owned(),
            assertion_count: 5,
        }],
        scanned_files_count: 2,
        duration_ms: 1,
        cache_hits: 0,
        cache_misses: 0,
    };
    let unreasoned_verdict = evaluate_ratchet(&clean_baseline, &unreasoned_report, &cfg)?;
    assert!(!unreasoned_verdict.passed);
    assert!(
        unreasoned_verdict
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::UnreasonedEscapeHatch),
        "expected UnreasonedEscapeHatch, got {:?}",
        unreasoned_verdict.violations
    );

    // 3. Reasoned escape hatch does NOT trigger UnreasonedEscapeHatch (though if unbaselined it still flags FingerprintRegression unless baselined).
    let reasoned_report = ScanReport {
        findings: vec![make_finding(
            "escape-hatch",
            "eh-ast-grep-ignore",
            FindingCategory::EscapeHatch,
            "adapters/http.ts",
            "fetch",
            "hash_reasoned",
            Some("legacy interop"),
        )],
        file_entropy: Vec::new(),
        test_assertions: vec![TestAssertionFileCount {
            file_path: "tests/test_engine.py".to_owned(),
            assertion_count: 5,
        }],
        scanned_files_count: 2,
        duration_ms: 1,
        cache_hits: 0,
        cache_misses: 0,
    };
    let reasoned_verdict = evaluate_ratchet(&clean_baseline, &reasoned_report, &cfg)?;
    assert!(
        !reasoned_verdict
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::UnreasonedEscapeHatch),
        "reasoned escape hatch must not produce UnreasonedEscapeHatch: {:?}",
        reasoned_verdict.violations
    );

    // 4. Test assertion drop triggers ViolationKind::TestAssertionDrop.
    let dropped_assertions_report = ScanReport {
        findings: Vec::new(),
        file_entropy: Vec::new(),
        test_assertions: vec![TestAssertionFileCount {
            file_path: "tests/test_engine.py".to_owned(),
            assertion_count: 2,
        }],
        scanned_files_count: 2,
        duration_ms: 1,
        cache_hits: 0,
        cache_misses: 0,
    };
    let drop_verdict = evaluate_ratchet(&clean_baseline, &dropped_assertions_report, &cfg)?;
    assert!(!drop_verdict.passed);
    assert!(
        drop_verdict
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::TestAssertionDrop)
    );

    Ok(())
}

#[test]
fn entropy_regressions_detect_file_loc_and_function_complexity() -> TestResult {
    let limits = EntropyLimits {
        max_file_loc: 50,
        max_func_loc: 20,
        max_cyclomatic: 5,
        max_cognitive: 6,
        max_params: 3,
        ..EntropyLimits::default()
    };
    let mut cfg = default_cfg();
    cfg.entropy = limits.clone();

    let clean = ScanReport {
        findings: Vec::new(),
        file_entropy: vec![FileEntropyReport {
            file_path: "mod.py".to_owned(),
            language: "python".to_owned(),
            code_loc: 30,
            functions: vec![FunctionEntropyMetric {
                qualname: "mod::work".to_owned(),
                start_line: 1,
                loc: 10,
                params: 2,
                cyclomatic: 2,
                cognitive: 1,
                is_shallow_wrapper: false,
                has_boolean_trap: false,
            }],
            public_functions: 1,
            shallow_public_functions: 0,
            is_shallow_module: false,
        }],
        test_assertions: Vec::new(),
        scanned_files_count: 1,
        duration_ms: 1,
        cache_hits: 0,
        cache_misses: 0,
    };

    let baseline = init_baseline(&clean, &limits);

    let bloated = ScanReport {
        findings: Vec::new(),
        file_entropy: vec![FileEntropyReport {
            file_path: "mod.py".to_owned(),
            language: "python".to_owned(),
            code_loc: 85,
            functions: vec![FunctionEntropyMetric {
                qualname: "mod::work".to_owned(),
                start_line: 1,
                loc: 35,
                params: 5,
                cyclomatic: 9,
                cognitive: 11,
                is_shallow_wrapper: false,
                has_boolean_trap: false,
            }],
            public_functions: 1,
            shallow_public_functions: 0,
            is_shallow_module: false,
        }],
        test_assertions: Vec::new(),
        scanned_files_count: 1,
        duration_ms: 1,
        cache_hits: 0,
        cache_misses: 0,
    };

    let verdict = evaluate_ratchet(&baseline, &bloated, &cfg)?;
    assert!(!verdict.passed);
    assert!(
        verdict
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::FileLocRegression)
    );
    assert!(
        verdict
            .violations
            .iter()
            .any(|v| v.kind == ViolationKind::FunctionEntropyRegression)
    );
    Ok(())
}
