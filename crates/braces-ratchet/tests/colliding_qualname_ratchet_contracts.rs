use braces_ir::{
    BracesManifest, EntropyLimits, FileEntropyReport, FunctionEntropyMetric, RatchetConfig,
    ScanReport,
};
use braces_ratchet::{evaluate_ratchet, init_baseline, tighten_baseline};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const FILE_PATH: &str = "src/Overload.java";
const QUALNAME: &str = "Overload.handle";
const KEY: &str = "src/Overload.java::Overload.handle";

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

fn colliding_report(functions: Vec<FunctionEntropyMetric>) -> ScanReport {
    let code_loc = functions.iter().map(|f| f.loc).sum::<u32>().saturating_add(10);
    let public_functions = u32::try_from(functions.len()).unwrap_or(u32::MAX);
    let shallow_public_functions =
        u32::try_from(functions.iter().filter(|f| f.is_shallow_wrapper).count())
            .unwrap_or(u32::MAX);
    ScanReport {
        findings: Vec::new(),
        file_entropy: vec![FileEntropyReport {
            file_path: FILE_PATH.to_owned(),
            language: "java".to_owned(),
            code_loc,
            functions,
            public_functions,
            shallow_public_functions,
            is_shallow_module: false,
        }],
        test_assertions: Vec::new(),
        scanned_files_count: 1,
        duration_ms: 1,
        cache_hits: 0,
        cache_misses: 0,
    }
}

fn entry_a() -> FunctionEntropyMetric {
    FunctionEntropyMetric {
        qualname: QUALNAME.to_owned(),
        start_line: 10,
        loc: 80,
        params: 11,
        cyclomatic: 15,
        cognitive: 18,
        is_shallow_wrapper: false,
        has_boolean_trap: false,
    }
}

fn entry_b() -> FunctionEntropyMetric {
    FunctionEntropyMetric {
        qualname: QUALNAME.to_owned(),
        start_line: 100,
        loc: 5,
        params: 10,
        cyclomatic: 2,
        cognitive: 1,
        is_shallow_wrapper: true,
        has_boolean_trap: true,
    }
}

#[test]
fn init_baseline_merges_colliding_qualnames_order_independently() -> TestResult {
    let cfg = tight_cfg();

    for (label, funcs) in [
        ("[A, B]", vec![entry_a(), entry_b()]),
        ("[B, A]", vec![entry_b(), entry_a()]),
    ] {
        let report = colliding_report(funcs);
        let baseline = init_baseline(&report, &cfg.entropy);
        assert_eq!(
            baseline.function_entropy_ceilings.len(),
            1,
            "{label}: expected single merged ceiling entry"
        );

        let ceiling = baseline
            .function_entropy_ceilings
            .get(KEY)
            .ok_or_else(|| format!("{label}: missing merged ceiling key {KEY}"))?;
        assert_eq!(ceiling.max_cyclomatic, Some(15), "{label}: max_cyclomatic");
        assert_eq!(ceiling.max_cognitive, Some(18), "{label}: max_cognitive");
        assert_eq!(ceiling.max_params, Some(11), "{label}: max_params");
        assert_eq!(ceiling.max_loc, Some(80), "{label}: max_loc");
        assert!(
            ceiling.allow_shallow_wrapper,
            "{label}: allow_shallow_wrapper must be unioned (||)"
        );
        assert!(
            ceiling.allow_boolean_trap,
            "{label}: allow_boolean_trap must be unioned (||)"
        );

        let verdict = evaluate_ratchet(&baseline, &report, &cfg)?;
        assert!(
            verdict.passed,
            "{label}: evaluate_ratchet immediately after init_baseline must pass, got: {:#?}",
            verdict.violations
        );
        assert!(
            verdict.violations.is_empty(),
            "{label}: expected zero violations, got: {:#?}",
            verdict.violations
        );
    }

    Ok(())
}

#[test]
fn tighten_baseline_preserves_merged_numeric_and_boolean_ceilings_for_colliding_qualnames()
-> TestResult {
    let cfg = tight_cfg();
    let initial_report = colliding_report(vec![entry_a(), entry_b()]);
    let baseline0 = init_baseline(&initial_report, &cfg.entropy);

    let entry_a_improved = FunctionEntropyMetric {
        qualname: QUALNAME.to_owned(),
        start_line: 10,
        loc: 70,
        params: 11,
        cyclomatic: 12,
        cognitive: 14,
        is_shallow_wrapper: false,
        has_boolean_trap: false,
    };
    let entry_b_wrapper = FunctionEntropyMetric {
        qualname: QUALNAME.to_owned(),
        start_line: 100,
        loc: 5,
        params: 9,
        cyclomatic: 2,
        cognitive: 1,
        is_shallow_wrapper: true,
        has_boolean_trap: false,
    };

    for (label, improved_funcs) in [
        ("[A_improved, B]", vec![entry_a_improved.clone(), entry_b_wrapper.clone()]),
        ("[B, A_improved]", vec![entry_b_wrapper, entry_a_improved]),
    ] {
        let improved_report = colliding_report(improved_funcs);
        let (tightened, _summary) = tighten_baseline(&baseline0, &improved_report, &cfg)?;

        let ceiling = tightened
            .function_entropy_ceilings
            .get(KEY)
            .ok_or_else(|| format!("{label}: missing tightened ceiling key {KEY}"))?;
        assert_eq!(ceiling.max_cyclomatic, Some(12), "{label}: max_cyclomatic");
        assert_eq!(ceiling.max_cognitive, Some(14), "{label}: max_cognitive");
        assert_eq!(ceiling.max_params, Some(11), "{label}: max_params");
        assert_eq!(ceiling.max_loc, Some(70), "{label}: max_loc");
        assert!(
            ceiling.allow_shallow_wrapper,
            "{label}: allow_shallow_wrapper must remain true"
        );

        let verdict = evaluate_ratchet(&tightened, &improved_report, &cfg)?;
        assert!(
            verdict.passed,
            "{label}: evaluate_ratchet after tighten_baseline must pass, got: {:#?}",
            verdict.violations
        );
        assert!(
            verdict.violations.is_empty(),
            "{label}: expected zero violations, got: {:#?}",
            verdict.violations
        );
    }

    Ok(())
}
