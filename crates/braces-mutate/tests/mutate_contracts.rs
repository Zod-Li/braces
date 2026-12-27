use std::fs;
use std::path::Path;
use std::process::Command;

use braces_ir::{DaemonConfig, MutationConfig, MutationReportFormat};
use braces_mutate::{
    DiffFileHunk, IngestOptions, LineRange, MutantStatus, MutateError, MutationExecCtx,
    build_production_diff_bundle, ingest_mutation_report, parse_unified_diff,
    run_external_mutation_gate,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_rel(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, content)
}

fn run_git(root: &Path, args: &[&str]) -> TestResult {
    let out = Command::new("git").args(args).current_dir(root).output()?;
    if !out.status.success() {
        return Err(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(())
}

fn init_git_repo(root: &Path) -> TestResult {
    run_git(root, &["init"])?;
    run_git(root, &["config", "user.email", "test@example.com"])?;
    run_git(root, &["config", "user.name", "Braces Test"])?;
    Ok(())
}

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
fn build_diff_bundle_merges_tracked_and_untracked_and_filters_tests_and_ignores() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    init_git_repo(root)?;

    write_rel(
        root,
        "src/risk.rs",
        "pub fn valid_qty(q: i64) -> bool {\n    q > 0\n}\n",
    )?;
    run_git(root, &["add", "."])?;
    run_git(root, &["commit", "-m", "initial"])?;

    // Modify tracked prod file + create untracked prod file + test file + ignored vendor file.
    write_rel(
        root,
        "src/risk.rs",
        "pub fn valid_qty(q: i64) -> bool {\n    q > 0 && q < 1000\n}\n",
    )?;
    write_rel(
        root,
        "src/new_engine.py",
        "def is_positive(x: int) -> bool:\n    return x > 0\n",
    )?;
    write_rel(
        root,
        "tests/test_new_engine.py",
        "def test_ok():\n    assert True\n",
    )?;
    write_rel(root, "vendor/gen.rs", "pub fn generated() -> i32 { 1 }\n")?;

    let ignores = vec!["vendor/**".to_owned()];
    let bundle = build_production_diff_bundle(root, &ignores, None, None)?;

    assert!(bundle.has_any_mutable_ast);
    assert_ne!(bundle.diff_blake3, "");
    assert!(bundle.unified_diff.contains("src/risk.rs"));
    assert!(bundle.unified_diff.contains("src/new_engine.py"));
    assert_eq!(bundle.hunks.len(), 2, "hunks: {:?}", bundle.hunks);

    let tracked = bundle
        .hunks
        .iter()
        .find(|h| h.file_path == "src/risk.rs")
        .ok_or("missing tracked src/risk.rs")?;
    assert!(tracked.has_mutable_ast);
    assert_ne!(tracked.stmt_ranges.len(), 0);

    let untracked = bundle
        .hunks
        .iter()
        .find(|h| h.file_path == "src/new_engine.py")
        .ok_or("missing untracked src/new_engine.py")?;
    assert!(untracked.has_mutable_ast);
    assert_ne!(untracked.stmt_ranges.len(), 0);

    assert!(!bundle.hunks.iter().any(|h| h.file_path.contains("tests/")));
    assert!(!bundle.hunks.iter().any(|h| h.file_path.contains("vendor/")));
    Ok(())
}

#[test]
fn comment_only_diff_short_circuits_while_logging_diff_is_mutable() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    init_git_repo(root)?;

    write_rel(
        root,
        "src/risk.rs",
        "pub fn valid_qty(q: i64) -> bool {\n    q > 0\n}\n",
    )?;
    run_git(root, &["add", "."])?;
    run_git(root, &["commit", "-m", "initial"])?;

    // Pure comments and blank lines still short-circuit.
    write_rel(
        root,
        "src/risk.rs",
        "// Documentation header comment\npub fn valid_qty(q: i64) -> bool {\n    q > 0\n}\n",
    )?;
    let comment_bundle = build_production_diff_bundle(root, &[], None, None)?;
    assert!(!comment_bundle.has_any_mutable_ast);

    let cfg = MutationConfig::default();
    let daemon = DaemonConfig::default();
    let report = run_external_mutation_gate(&MutationExecCtx {
        repo_root: root,
        cfg: &cfg,
        daemon: &daemon,
        ignores: &[],
        sources_merkle: "merkle-comment-only",
        explicit_diff: None,
        base_ref: None,
        use_cache: false,
    })?;
    assert!(report.skipped_no_mutable_ast);
    assert!(report.passed);
    assert_eq!(report.total_viable, 0);

    // S3 (E17): pure logging macro addition is treated as executable/mutable (no skip heuristic).
    write_rel(
        root,
        "src/risk.rs",
        "// Documentation header comment\npub fn valid_qty(q: i64) -> bool {\n    tracing::info!(\"checking qty\");\n    q > 0\n}\n",
    )?;
    let log_bundle = build_production_diff_bundle(root, &[], None, None)?;
    assert!(
        log_bundle.has_any_mutable_ast,
        "S3 removed pure-logging skip heuristic: logging diff must be mutable"
    );
    Ok(())
}

#[test]
fn ingest_parses_cargo_mutants_and_stryker_with_baseline_nocoverage_and_unviable() -> TestResult {
    let hunks = vec![DiffFileHunk {
        file_path: "src/risk.rs".to_owned(),
        added_lines: vec![10],
        stmt_ranges: vec![LineRange { start: 8, end: 15 }],
        deleted_anchors: Vec::new(),
        has_mutable_ast: true,
    }];

    // 1. cargo-mutants: Baseline ignored, Unviable excluded from denominator, Timeout in denominator.
    let cargo_raw = r#"{
  "outcomes": [
    { "scenario": "Baseline", "summary": "Success" },
    { "scenario": { "Mutant": { "file": "src/risk.rs", "line": 10, "name": "m1" } }, "summary": "CaughtMutant" },
    { "scenario": { "Mutant": { "file": "src/risk.rs", "line": 12, "name": "m2" } }, "summary": "Timeout" },
    { "scenario": { "Mutant": { "file": "src/risk.rs", "line": 13, "name": "m3" } }, "summary": "MissedMutant" },
    { "scenario": { "Mutant": { "file": "src/risk.rs", "line": 14, "name": "m4" } }, "summary": "Unviable" },
    { "scenario": { "Mutant": { "file": "src/risk.rs", "line": 99, "name": "out-of-hunk" } }, "summary": "MissedMutant" }
  ]
}"#;
    let cm = ingest_mutation_report(
        cargo_raw,
        &IngestOptions {
            format: MutationReportFormat::CargoMutants,
            min_kill_ratio: 0.60,
            hunks: &hunks,
            require_non_empty_on_mutable_diff: true,
        },
    )?;
    assert_eq!(cm.killed, 1);
    assert_eq!(cm.timed_out, 1);
    assert_eq!(cm.survived, 1);
    assert_eq!(cm.unviable, 1);
    assert_eq!(cm.total_viable, 3);
    assert!((cm.kill_ratio - (1.0 / 3.0)).abs() < 1e-6);
    assert!(!cm.passed);

    let cm_low_threshold = ingest_mutation_report(
        cargo_raw,
        &IngestOptions {
            format: MutationReportFormat::CargoMutants,
            min_kill_ratio: 0.30,
            hunks: &hunks,
            require_non_empty_on_mutable_diff: true,
        },
    )?;
    assert!(cm_low_threshold.passed);

    // 2. stryker-json: NoCoverage counted in denominator and lowers kill ratio.
    let ts_hunks = vec![DiffFileHunk {
        file_path: "src/calc.ts".to_owned(),
        added_lines: vec![5, 6],
        stmt_ranges: Vec::new(),
        deleted_anchors: Vec::new(),
        has_mutable_ast: true,
    }];
    let stryker_raw = r#"{
  "files": {
    "src/calc.ts": {
      "mutants": [
        { "id": "s1", "mutatorName": "Arithmetic", "status": "Killed", "location": { "start": { "line": 5 } } },
        { "id": "s2", "mutatorName": "Boolean", "status": "NoCoverage", "location": { "start": { "line": 6 } } },
        { "id": "s3", "mutatorName": "Compile", "status": "CompileError", "location": { "start": { "line": 6 } } },
        { "id": "s4", "mutatorName": "Outside", "status": "Survived", "location": { "start": { "line": 40 } } }
      ]
    }
  }
}"#;
    let stryker = ingest_mutation_report(
        stryker_raw,
        &IngestOptions {
            format: MutationReportFormat::Auto,
            min_kill_ratio: 0.80,
            hunks: &ts_hunks,
            require_non_empty_on_mutable_diff: true,
        },
    )?;
    assert_eq!(stryker.killed, 1);
    assert_eq!(stryker.no_coverage, 1);
    assert_eq!(stryker.unviable, 1);
    assert_eq!(stryker.total_viable, 2);
    assert!((stryker.kill_ratio - 0.50).abs() < 1e-6);
    assert!(!stryker.passed);
    Ok(())
}

#[test]
fn ingest_parses_pitest_xml_and_braces_jsonl_and_fails_closed_on_zero_mutants() -> TestResult {
    // 1. PITest XML with Maven package-suffix path alignment.
    let java_hunks = vec![DiffFileHunk {
        file_path: "services/risk/src/main/java/com/acme/risk/RiskEngine.java".to_owned(),
        added_lines: vec![22],
        stmt_ranges: vec![LineRange { start: 20, end: 25 }],
        deleted_anchors: Vec::new(),
        has_mutable_ast: true,
    }];
    let pitest_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<mutations>
  <mutation detected="true" status="KILLED">
    <sourceFile>RiskEngine.java</sourceFile>
    <mutatedClass>com.acme.risk.RiskEngine</mutatedClass>
    <lineNumber>22</lineNumber>
    <mutator>ConditionalsBoundaryMutator</mutator>
  </mutation>
  <mutation detected="false" status="NO_COVERAGE">
    <sourceFile>RiskEngine.java</sourceFile>
    <mutatedClass>com.acme.risk.RiskEngine</mutatedClass>
    <lineNumber>23</lineNumber>
    <mutator>NegateConditionalsMutator</mutator>
  </mutation>
</mutations>"#;
    let pitest = ingest_mutation_report(
        pitest_xml,
        &IngestOptions {
            format: MutationReportFormat::Auto,
            min_kill_ratio: 0.50,
            hunks: &java_hunks,
            require_non_empty_on_mutable_diff: true,
        },
    )?;
    assert_eq!(pitest.killed, 1);
    assert_eq!(pitest.no_coverage, 1);
    assert_eq!(pitest.total_viable, 2);
    assert!(pitest.passed);

    // 2. braces-jsonl format.
    let jsonl = concat!(
        r#"{"mutant_id":"j1","file_path":"src/risk.rs","line":10,"description":"flip >","status":"Killed"}"#,
        "\n",
        r#"{"mutant_id":"j2","file_path":"src/risk.rs","line":11,"description":"flip &&","status":"Survived"}"#,
        "\n",
    );
    let rs_hunks = vec![DiffFileHunk {
        file_path: "src/risk.rs".to_owned(),
        added_lines: vec![10, 11],
        stmt_ranges: vec![LineRange { start: 10, end: 12 }],
        deleted_anchors: Vec::new(),
        has_mutable_ast: true,
    }];
    let parsed_jsonl = ingest_mutation_report(
        jsonl,
        &IngestOptions {
            format: MutationReportFormat::BracesJsonl,
            min_kill_ratio: 0.85,
            hunks: &rs_hunks,
            require_non_empty_on_mutable_diff: true,
        },
    )?;
    assert_eq!(parsed_jsonl.killed, 1);
    assert_eq!(parsed_jsonl.survived, 1);
    assert!(!parsed_jsonl.passed);
    assert!(
        parsed_jsonl
            .outcomes
            .iter()
            .any(|o| o.status == MutantStatus::Survived)
    );

    // 3. Fail-closed ZeroMutantsOnMutableDiff when 0 viable mutants intersect mutable diff.
    let empty_err = ingest_mutation_report(
        r#"{"outcomes":[]}"#,
        &IngestOptions {
            format: MutationReportFormat::CargoMutants,
            min_kill_ratio: 0.85,
            hunks: &rs_hunks,
            require_non_empty_on_mutable_diff: true,
        },
    );
    assert!(
        matches!(empty_err, Err(MutateError::ZeroMutantsOnMutableDiff)),
        "expected ZeroMutantsOnMutableDiff, got: {empty_err:?}"
    );
    Ok(())
}
