use braces_ir::MutationConfig;
use braces_mutate::{
    DiffFileHunk, MutantKind, OracleKind, normalize_external_mutation_report, parse_unified_diff,
    run_mutation_campaign, scaffold_metamorphic_oracle, synthesize_diff_mutants,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn parse_unified_diff_extracts_exact_added_lines_across_files() -> TestResult {
    let diff = r"diff --git a/src/risk.rs b/src/risk.rs
index 1111111..2222222 100644
--- a/src/risk.rs
+++ b/src/risk.rs
@@ -1,2 +1,4 @@
 pub fn ok(qty: i64) -> bool {
+    let min_qty = 0;
+    qty > min_qty
 }
diff --git a/src/calc.py b/src/calc.py
index 3333333..4444444 100644
--- a/src/calc.py
+++ b/src/calc.py
@@ -10,0 +11,2 @@
+def check(x):
+    return x > 0
";

    let hunks = parse_unified_diff(diff);
    assert_eq!(hunks.len(), 2);

    let calc = hunks
        .iter()
        .find(|h| h.file_path == "src/calc.py")
        .ok_or("missing src/calc.py hunk")?;
    assert_eq!(calc.added_lines, vec![11, 12]);

    let risk = hunks
        .iter()
        .find(|h| h.file_path == "src/risk.rs")
        .ok_or("missing src/risk.rs hunk")?;
    assert_eq!(risk.added_lines, vec![2, 3]);
    Ok(())
}

#[test]
fn synthesize_diff_mutants_handles_rust_and_python() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    std::fs::create_dir_all(root.join("src"))?;

    let rs_src = "pub fn valid_qty(q: i64, limit: i64) -> bool {\n    q > 0 && q <= limit\n}\n";
    let py_src = "def in_bounds(a: int, b: int) -> bool:\n    return a >= 0 and b > 0\n";
    std::fs::write(root.join("src/risk.rs"), rs_src)?;
    std::fs::write(root.join("src/bounds.py"), py_src)?;

    let hunks = vec![
        DiffFileHunk {
            file_path: "src/risk.rs".to_owned(),
            added_lines: vec![2],
        },
        DiffFileHunk {
            file_path: "src/bounds.py".to_owned(),
            added_lines: vec![2],
        },
    ];

    let mutants = synthesize_diff_mutants(root, &hunks, 16)?;
    assert_ne!(mutants.len(), 0);
    assert!(mutants.iter().any(|m| m.file_path == "src/risk.rs"));
    assert!(mutants.iter().any(|m| m.file_path == "src/bounds.py"));
    assert!(mutants.iter().any(|m| matches!(
        m.kind,
        MutantKind::RelationalBoundary | MutantKind::LogicalFlip
    )));
    for m in &mutants {
        assert_ne!(m.mutated_source, "");
    }

    Ok(())
}

#[test]
fn mutation_campaign_kills_real_mutants_and_rejects_tautological_tests() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    std::fs::create_dir_all(root.join("src"))?;
    std::fs::create_dir_all(root.join("tests"))?;

    std::fs::write(
        root.join("src/calc.py"),
        "def is_positive(x: int) -> bool:\n    return x > 0\n",
    )?;
    std::fs::write(
        root.join("tests/test_calc.py"),
        "import sys\nsys.path.insert(0, '.')\nfrom src.calc import is_positive\n\nassert is_positive(1) is True\nassert is_positive(0) is False\nassert is_positive(-1) is False\n",
    )?;

    let hunks = vec![DiffFileHunk {
        file_path: "src/calc.py".to_owned(),
        added_lines: vec![2],
    }];
    let mutants = synthesize_diff_mutants(root, &hunks, 8)?;
    assert_ne!(mutants.len(), 0);

    // 1. Real boundary assertions kill 100% of mutants.
    let strong_cfg = MutationConfig {
        timeout_secs: 10,
        min_kill_ratio: 1.0,
        max_mutants: 8,
        test_command: Some(vec![
            "python3".to_owned(),
            "tests/test_calc.py".to_owned(),
        ]),
    };
    let strong_report = run_mutation_campaign(root, &strong_cfg, &mutants, &[])?;
    assert_eq!(strong_report.mutants_generated, mutants.len());
    assert_eq!(strong_report.survived, 0);
    assert!((strong_report.kill_ratio - 1.0).abs() < f64::EPSILON);
    assert!(strong_report.passed);

    // 2. Always-passing tautological test (`true`) lets mutants survive and fails gate.
    let weak_cfg = MutationConfig {
        timeout_secs: 10,
        min_kill_ratio: 0.8,
        max_mutants: 8,
        test_command: Some(vec![
            "python3".to_owned(),
            "-c".to_owned(),
            "assert True".to_owned(),
        ]),
    };
    let weak_report = run_mutation_campaign(root, &weak_cfg, &mutants, &[])?;
    assert!(weak_report.survived > 0);
    assert!(!weak_report.passed);

    Ok(())
}

#[test]
fn external_mutation_report_normalization_and_metamorphic_oracles() -> TestResult {
    let generic_json = r#"{
  "outcomes": [
    { "file": "src/risk.rs", "line": 10, "status": "Killed" },
    { "file": "src/risk.rs", "line": 12, "status": "Killed" },
    { "file": "src/risk.rs", "line": 15, "status": "Killed" },
    { "file": "src/risk.rs", "line": 20, "status": "Survived" }
  ]
}"#;
    let g_report = normalize_external_mutation_report(generic_json, 0.70)?;
    assert_eq!(g_report.killed, 3, "generic outcomes report: {g_report:?}");
    assert_eq!(g_report.survived, 1);
    assert!((g_report.kill_ratio - 0.75).abs() < 1e-6);
    assert!(g_report.passed);

    let fail_report = normalize_external_mutation_report(generic_json, 0.90)?;
    assert!(!fail_report.passed);

    // Real cargo-mutants (`summary: CaughtMutant/MissedMutant`) must also normalize cleanly.
    let cargo_mutants_json = r#"{
  "outcomes": [
    { "scenario": { "Mutant": { "file": "src/risk.rs", "line": 10 } }, "summary": "CaughtMutant" },
    { "scenario": { "Mutant": { "file": "src/risk.rs", "line": 20 } }, "summary": "MissedMutant" }
  ]
}"#;
    let cm_report = normalize_external_mutation_report(cargo_mutants_json, 0.4)?;
    assert_eq!(cm_report.killed, 1, "cargo-mutants report: {cm_report:?}");
    assert_eq!(cm_report.survived, 1);

    for kind in [
        OracleKind::NoLookaheadPrefix,
        OracleKind::EventIdempotency,
        OracleKind::CodecRoundtrip,
    ] {
        for lang in ["python", "rust", "typescript"] {
            let scaffold = scaffold_metamorphic_oracle(kind, lang, "OrderEngine")?;
            assert!(
                scaffold.contains("OrderEngine"),
                "oracle {kind:?}/{lang} should reference subject"
            );
        }
    }

    Ok(())
}
