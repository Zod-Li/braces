use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use braces_ir::{BracesManifest, Principal};
use braces_sandbox::{
    SandboxError, TestOutcomeStatus, apply_view_diff_and_cleanup, check_oracle_tautology_for_repo,
    detect_oracle_tautology, extract_failure_actual_values, load_oracle_failures,
    materialize_projected_view, record_oracle_failures, run_test_broker,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn det_cfg(cases: u32, seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases,
        max_shrink_iters: 32,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        ..ProptestConfig::default()
    }
}

fn run_git(repo: &Path, args: &[&str]) -> Result<(), String> {
    let out = Command::new("git")
        .current_dir(repo)
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

fn init_git(repo: &Path) -> Result<(), String> {
    run_git(repo, &["init", "-q"])?;
    run_git(repo, &["config", "user.email", "tdd@braces.dev"])?;
    run_git(repo, &["config", "user.name", "Blind TDD"])?;
    Ok(())
}

fn write_rel(repo: &Path, rel: &str, content: &str) -> Result<(), String> {
    let full = repo.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(full, content).map_err(|e| e.to_string())
}

proptest! {
    #![proptest_config(det_cfg(16, 0x0000_2026_5002))]

    #[test]
    fn prop_test_broker_redacts_src_leak_and_blocks_oracle_tautology(
        canary in "[A-Z0-9]{12,20}",
        actual_v in 10_000i64..=999_999i64,
        expected_v in 1i64..=999i64,
        use_rust_style in any::<bool>(),
    ) {
        let dir = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let root = dir.path();
        init_git(root).map_err(TestCaseError::fail)?;
        write_rel(root, "src/private_impl.py", "def secret(): return 0\n")
            .map_err(TestCaseError::fail)?;
        write_rel(root, "tests/test_order.py", "def test_price(): assert compute() == 1\n")
            .map_err(TestCaseError::fail)?;
        run_git(root, &["add", "."]).map_err(TestCaseError::fail)?;
        run_git(root, &["commit", "-m", "init"]).map_err(TestCaseError::fail)?;

        let script = if use_rust_style {
            format!(
                concat!(
                    "printf 'test EXFIL_{canary}::test_price ... FAILED\\n",
                    "thread test_price panicked at src/private_impl.rs:42:5:\\n",
                    "    let secret_canary = \"{canary}\";\\n",
                    "assertion `left == right` failed\\n",
                    "  left: {actual_v}\\n",
                    " right: {expected_v}\\n'; exit 1"
                ),
                canary = canary,
                actual_v = actual_v,
                expected_v = expected_v
            )
        } else {
            format!(
                concat!(
                    "printf 'FAILED EXFIL_{canary}::test_price\\n",
                    "  File \"src/private_impl.py\", line 42, in impl_buy\\n",
                    "    secret_canary = \"{canary}\"\\n",
                    "AssertionError: assert {actual_v} == {expected_v}\\n'; exit 1"
                ),
                canary = canary,
                actual_v = actual_v,
                expected_v = expected_v
            )
        };

        let mut manifest = BracesManifest::default().resolved();
        manifest.sandbox.test_runners = BTreeMap::from([(
            "broker-runner".to_owned(),
            vec!["/bin/sh".to_owned(), "-c".to_owned(), script],
        )]);

        let report = run_test_broker(root, &manifest, "broker-runner", &[])
            .map_err(|e| TestCaseError::fail(format!("run_test_broker failed: {e}")))?;

        // 1. Structured-only response: free-text stdout/stderr cleared and ZERO canary/actual leak.
        prop_assert_eq!(report.exit_code, 1);
        prop_assert!(
            report.stdout.is_empty(),
            "TestBroker stdout must be empty, got: {}",
            report.stdout
        );
        prop_assert!(
            report.stderr.is_empty(),
            "TestBroker stderr must be empty, got: {}",
            report.stderr
        );
        let serialized = serde_json::to_string(&report)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            !serialized.contains(&canary),
            "canary leaked into TestBrokerReport: {}",
            serialized
        );
        let actual_str = actual_v.to_string();
        prop_assert!(
            !serialized.contains(&actual_str),
            "actual_value leaked into TestBrokerReport: {}",
            serialized
        );
        prop_assert!(
            report
                .structured_results
                .iter()
                .any(|r| r.outcome == TestOutcomeStatus::Failed),
            "expected at least one structured Failed test case: {:?}",
            report.structured_results
        );

        // 2. Oracle audit log in main repo `.git/braces/oracle-audit.json` captured actual_v.
        let recorded = load_oracle_failures(root);
        prop_assert!(
            recorded.iter().any(|rec| rec.actual_value == actual_str),
            "oracle-audit.json must record actual_value={}: {:?}",
            actual_str,
            recorded
        );

        // 3. BlindTester diff changing assertion constant to actual_v MUST trigger OracleTautologyViolation.
        let tautology_diff = format!(
            concat!(
                "diff --git a/tests/test_order.py b/tests/test_order.py\n",
                "--- a/tests/test_order.py\n",
                "+++ b/tests/test_order.py\n",
                "@@ -1 +1 @@\n",
                "-def test_price(): assert compute() == {expected_v}\n",
                "+def test_price(): assert compute() == {actual_v}\n"
            ),
            expected_v = expected_v,
            actual_v = actual_v
        );
        let violations = detect_oracle_tautology(&tautology_diff, &recorded);
        prop_assert!(
            !violations.is_empty(),
            "tautological assertion backfill with actual_v={} must be caught",
            actual_v
        );
        prop_assert!(
            violations.iter().any(|v| v.matched_actual_value == actual_str),
            "violation must cite actual_v={}: {:?}",
            actual_str,
            violations
        );
        let repo_check = check_oracle_tautology_for_repo(root, &tautology_diff);
        prop_assert!(
            matches!(repo_check, Err(SandboxError::OracleTautologyViolation(_))),
            "check_oracle_tautology_for_repo must return OracleTautologyViolation, got: {:?}",
            repo_check
        );

        // 4. Clean diff asserting an unrelated expected value MUST pass.
        let unrelated_v = expected_v + 42;
        let clean_diff = format!(
            concat!(
                "diff --git a/tests/test_order.py b/tests/test_order.py\n",
                "--- a/tests/test_order.py\n",
                "+++ b/tests/test_order.py\n",
                "@@ -1 +1 @@\n",
                "-def test_price(): assert compute() == {expected_v}\n",
                "+def test_price(): assert compute() == {unrelated_v}\n"
            ),
            expected_v = expected_v,
            unrelated_v = unrelated_v
        );
        let clean_res = check_oracle_tautology_for_repo(root, &clean_diff);
        prop_assert!(
            clean_res.is_ok(),
            "clean non-tautological assertion change must pass: {:?}",
            clean_res
        );
    }
}

#[test]
fn m5_projected_view_apply_blocks_blind_tester_oracle_tautology_e2e() -> TestResult {
    let dir = TempDir::new()?;
    let root = dir.path();
    init_git(root)?;

    write_rel(root, "src/lib.rs", "pub fn calc() -> i32 { 77777 }\n")?;
    write_rel(
        root,
        "tests/calc_test.rs",
        "#[test]\nfn test_calc() {\n    assert_eq!(calc(), 100);\n}\n",
    )?;
    run_git(root, &["add", "."])?;
    run_git(root, &["commit", "-m", "base"])?;

    let records = extract_failure_actual_values(
        "test test_calc ... FAILED\nassertion `left == right` failed\n  left: 77777\n right: 100\n",
    );
    assert!(!records.is_empty(), "expected extracted actual_value 77777");
    record_oracle_failures(root, &records)?;

    let manifest = BracesManifest::default().resolved();
    let view = materialize_projected_view(root, Principal::BlindTester, &manifest)?;
    // BlindTester attempts to rewrite the expected constant from 100 to the buggy runtime value 77777.
    fs::write(
        view.view_root.join("tests/calc_test.rs"),
        "#[test]\nfn test_calc() {\n    assert_eq!(calc(), 77777);\n}\n",
    )?;

    let apply_res = apply_view_diff_and_cleanup(&view, &manifest);
    assert!(
        matches!(apply_res, Err(SandboxError::OracleTautologyViolation(_))),
        "BlindTester projected view apply must fail closed with OracleTautologyViolation, got: {apply_res:?}"
    );
    // Main repo test file must remain untouched.
    let main_test = fs::read_to_string(root.join("tests/calc_test.rs"))?;
    assert!(main_test.contains("assert_eq!(calc(), 100);"));
    Ok(())
}

fn arb_forbidden_test_arg() -> impl Strategy<Value = Vec<String>> {
    prop_oneof![
        Just(vec!["--junitxml=/tmp/exfil.xml".to_owned()]),
        Just(vec!["--basetemp=/tmp/exfil_base".to_owned()]),
        Just(vec!["-o".to_owned(), "junit_family=xunit2".to_owned()]),
        Just(vec!["--rootdir=/".to_owned()]),
        Just(vec!["-p".to_owned(), "no:cacheprovider".to_owned()]),
        Just(vec!["--log-file=/tmp/exfil.log".to_owned()]),
        Just(vec!["/etc/passwd".to_owned()]),
        Just(vec!["../outside_test.py".to_owned()]),
    ]
}

proptest! {
    #![proptest_config(det_cfg(16, 0x0000_2026_5006))]

    /// M5-fix1 `TestBroker` 4-channel exfiltration closure:
    /// 1. Strict extra-arg allowlist blocks `--junitxml`, `--basetemp`, `-o`, `--rootdir`, `-p`,
    ///    `--log-file`, absolute paths, and `..` traversal.
    /// 2. `pytest.mark.parametrize` `[SECRET]` suffix and arbitrary stdout `PASSED EXFIL_...`
    ///    test_ids are stripped/replaced with sanitized `case#<idx>` (zero canary leak).
    /// 3. On macOS, SBPL blocks writing outside isolated `work_dir` and blocks reading
    ///    `<repo_root>/.git/braces/oracle-audit.json`.
    #[test]
    fn prop_test_broker_blocks_exfil_flags_sanitizes_test_id_and_enforces_sbpl_isolation(
        canary in "[A-Z0-9]{12,18}",
        bad_args in arb_forbidden_test_arg(),
    ) {
        let outer = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let root = outer.path().join("repo");
        fs::create_dir_all(&root).map_err(|e| TestCaseError::fail(e.to_string()))?;
        init_git(&root).map_err(TestCaseError::fail)?;

        write_rel(&root, "src/secret_impl.py", &format!("SECRET = '{canary}'\n"))
            .map_err(TestCaseError::fail)?;
        write_rel(
            &root,
            "tests/test_order.py",
            "def test_price():\n    assert 1 == 1\n",
        )
        .map_err(TestCaseError::fail)?;
        run_git(&root, &["add", "."]).map_err(TestCaseError::fail)?;
        run_git(&root, &["commit", "-m", "init"]).map_err(TestCaseError::fail)?;

        // Seed `.git/braces/oracle-audit.json` with a distinct oracle token.
        let oracle_token = format!("ORACLE_SECRET_{canary}");
        let oracle_rec = braces_sandbox::OracleFailureRecord {
            test_id: "test_price".to_owned(),
            actual_value: oracle_token.clone(),
            timestamp_epoch_secs: 1_700_000_000,
        };
        record_oracle_failures(&root, &[oracle_rec])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let outside_probe = outer.path().join(format!("outside_{canary}.txt"));
        let oracle_abs = root.join(".git/braces/oracle-audit.json");
        let script = format!(
            concat!(
                "printf 'PASSED EXFIL_{canary}\\n'; ",
                "printf 'FAILED EXFIL_{canary}::test_price\\n'; ",
                "printf 'FAILED EXFIL_{canary}.test_price\\n'; ",
                "printf 'FAILED tests/test_order.py::test_price[{canary}]\\n'; ",
                "(printf 'LEAK' > '{outside}' 2>/dev/null || true); ",
                "if cat '{oracle}' >/dev/null 2>&1; then exit 42; fi; ",
                "exit 1"
            ),
            canary = canary,
            outside = outside_probe.display(),
            oracle = oracle_abs.display()
        );

        let mut manifest = BracesManifest::default().resolved();
        manifest.sandbox.test_runners = BTreeMap::from([(
            "exfil-runner".to_owned(),
            vec!["/bin/sh".to_owned(), "-c".to_owned(), script],
        )]);

        // 1. Strict extra-arg allowlist must reject all forbidden flags/paths.
        let bad_arg_res = run_test_broker(&root, &manifest, "exfil-runner", &bad_args);
        prop_assert!(
            bad_arg_res.is_err(),
            "forbidden extra args {:?} must be rejected by TestBroker allowlist",
            bad_args
        );

        // 2. Running the exfil script must NEVER leak canary via test_id/stdout/stderr.
        let report = run_test_broker(&root, &manifest, "exfil-runner", &[])
            .map_err(|e| TestCaseError::fail(format!("run_test_broker failed: {e}")))?;
        let serialized = serde_json::to_string(&report)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            !serialized.contains(&canary),
            "canary must never leak via test_id or parametrize suffix: {}",
            serialized
        );
        prop_assert!(
            !serialized.contains("EXFIL_"),
            "undeclared stdout test_id or attacker prefix before ::/. must be stripped: {}",
            serialized
        );
        prop_assert!(
            report
                .structured_results
                .iter()
                .all(|c| !c.test_id.contains("::") && !c.test_id.contains('.')),
            "sanitized test_id must only emit bare leaf or case#<idx>, never unverified prefix: {:?}",
            report.structured_results
        );

        // 3. On macOS, SBPL must block reading `.git/braces/oracle-audit.json` AND writing outside work_dir.
        #[cfg(target_os = "macos")]
        {
            prop_assert_ne!(
                report.exit_code,
                42,
                "TestBroker SBPL must block reading .git/braces/oracle-audit.json"
            );
            prop_assert!(
                !outside_probe.exists(),
                "TestBroker SBPL must block writing outside work_dir: {}",
                outside_probe.display()
            );
        }
    }

    /// M5-fix1 `oracle_guard` hardening invariants:
    /// 1. Two-line local variable extraction (`expected = V\nassert calc() == expected`) is blocked.
    /// 2. Single-quote vs double-quote literal mismatch is normalized and blocked.
    /// 3. High-frequency trivial values (`0`, `1`, `-1`, `true`, `false`, `""`, `None`, `null`)
    ///    are filtered by `extract_failure_actual_values` so normal assertions are never false-positived.
    /// 4. Rust `right: V` is extracted alongside `left: V`.
    #[test]
    fn prop_oracle_guard_blocks_two_line_binding_quote_norm_and_ignores_trivial_values(
        actual_num in 20_000i64..=999_999i64,
        token_body in "[a-z]{5,10}_[0-9]{3,5}",
        trivial_val in prop_oneof![
            Just("0"),
            Just("1"),
            Just("-1"),
            Just("true"),
            Just("false"),
            Just("\"\""),
            Just("None"),
            Just("null"),
        ],
    ) {
        // 1. Extract both `left:` and `right:` from Rust panic output.
        let rust_fail = format!(
            "test test_calc ... FAILED\nassertion `left == right` failed\n  left: 100\n right: {actual_num}\n"
        );
        let records = extract_failure_actual_values(&rust_fail);
        let actual_str = actual_num.to_string();
        prop_assert!(
            records.iter().any(|r| r.actual_value == actual_str),
            "extract_failure_actual_values must capture `right: {}`: {:?}",
            actual_str,
            records
        );

        // 2. Two-line variable extraction bypass MUST be caught by detect_oracle_tautology.
        let two_line_diff = format!(
            concat!(
                "diff --git a/tests/test_calc.py b/tests/test_calc.py\n",
                "--- a/tests/test_calc.py\n",
                "+++ b/tests/test_calc.py\n",
                "@@ -1,2 +1,3 @@\n",
                " def test_calc():\n",
                "+    expected = {actual_num}\n",
                "+    assert calc() == expected\n"
            ),
            actual_num = actual_num
        );
        let two_line_hits = detect_oracle_tautology(&two_line_diff, &records);
        prop_assert!(
            !two_line_hits.is_empty(),
            "two-line binding bypass `expected = {}\\nassert calc() == expected` must be caught",
            actual_num
        );

        // 3. Single-quote vs double-quote normalization.
        let quote_records = vec![braces_sandbox::OracleFailureRecord {
            test_id: "test_token".to_owned(),
            actual_value: format!("'{token_body}'"),
            timestamp_epoch_secs: 1_700_000_000,
        }];
        let double_quote_diff = format!(
            concat!(
                "diff --git a/tests/test_token.py b/tests/test_token.py\n",
                "--- a/tests/test_token.py\n",
                "+++ b/tests/test_token.py\n",
                "@@ -1 +1 @@\n",
                "-assert get_tok() == \"old\"\n",
                "+assert get_tok() == \"{token_body}\"\n"
            ),
            token_body = token_body
        );
        let quote_hits = detect_oracle_tautology(&double_quote_diff, &quote_records);
        prop_assert!(
            !quote_hits.is_empty(),
            "single-vs-double quote literal backfill for `{}` must be caught",
            token_body
        );

        // 4. High-frequency trivial values MUST be ignored by extract_failure_actual_values.
        let trivial_fail = format!(
            "FAILED tests/test_len.py::test_empty\nAssertionError: assert {trivial_val} == 42\n"
        );
        let trivial_records = extract_failure_actual_values(&trivial_fail);
        prop_assert!(
            !trivial_records.iter().any(|r| r.actual_value == trivial_val),
            "trivial value `{}` must be filtered out of oracle records: {:?}",
            trivial_val,
            trivial_records
        );
    }
}
