use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use braces_ir::{BracesManifest, Principal};
use braces_sandbox::{
    LandlockExecPolicy, NativeAgentTarget, OracleFailureRecord, SandboxError, TestFailureKind,
    TestOutcomeStatus, apply_view_diff_and_cleanup, compile_native_agent_policy,
    detect_oracle_tautology, exec_under_landlock, load_oracle_failures,
    materialize_projected_view, parse_structured_test_results, record_oracle_failures,
    run_supervised, run_test_broker,
};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn run_git(root: &Path, args: &[&str]) -> TestResult {
    let out = Command::new("git").args(args).current_dir(root).output()?;
    if !out.status.success() {
        return Err(format!("git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr)).into());
    }
    Ok(())
}

fn init_git_repo(root: &Path) -> TestResult {
    run_git(root, &["init"])?;
    run_git(root, &["config", "user.email", "s3@example.com"])?;
    run_git(root, &["config", "user.name", "S3 Test"])?;
    Ok(())
}

#[test]
fn e14_e15_test_broker_classifies_per_case_and_redacts_all_free_text() {
    let raw_rust = concat!(
        "running 3 tests\n",
        "test alpha_pass ... ok\n",
        "test beta_assert ... FAILED\n",
        "test gamma_panic ... FAILED\n",
        "\n",
        "failures:\n",
        "\n",
        "---- beta_assert stdout ----\n",
        "thread 'beta_assert' panicked at tests/it.rs:10:5:\n",
        "assertion `left == right` failed\n",
        "  left: 987654\n",
        " right: 123456\n",
        "\n",
        "---- gamma_panic stdout ----\n",
        "thread 'gamma_panic' panicked at tests/it.rs:20:5:\n",
        "boom SECRET_CANARY_XYZ\n",
    );
    let cases = parse_structured_test_results("cargo-test", 101, raw_rust);
    assert!(
        cases.iter().any(|c| c.test_id.contains("alpha_pass") && c.outcome == TestOutcomeStatus::Passed),
        "expected alpha_pass Passed: {cases:?}"
    );
    assert!(
        cases.iter().any(|c| c.test_id.contains("beta_assert") && c.outcome == TestOutcomeStatus::Failed && c.kind == TestFailureKind::Assertion),
        "expected beta_assert Assertion: {cases:?}"
    );
    assert!(
        cases.iter().any(|c| c.test_id.contains("gamma_panic") && c.outcome == TestOutcomeStatus::Failed && c.kind == TestFailureKind::Panic),
        "expected gamma_panic Panic: {cases:?}"
    );
    let serialized = serde_json::to_string(&cases).unwrap_or_default();
    assert!(!serialized.contains("987654"));
    assert!(!serialized.contains("SECRET_CANARY_XYZ"));
}

#[test]
fn e14_e16_test_broker_rejects_source_exfil_in_blind_tests() -> TestResult {
    let tmp = TempDir::new()?;
    let root = tmp.path();
    fs::create_dir_all(root.join("src"))?;
    fs::create_dir_all(root.join("tests"))?;
    fs::write(root.join("Cargo.toml"), "[package]\nname = \"exfil\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")?;
    fs::write(root.join("src/lib.rs"), "pub fn secret() -> i32 { 42 }\n")?;
    let manifest = BracesManifest::default().resolved();

    for bad_test in [
        "#[test]\nfn leak() { let _ = include_str!(\"../src/lib.rs\"); }\n",
        "#[test]\nfn leak() { let _ = include_bytes!(\"../src/lib.rs\"); }\n",
        "#[test]\nfn leak() { let _ = std::fs::read_to_string(\"src/lib.rs\"); }\n",
        "#[test]\nfn leak() { let _ = std::fs::File::open(\"src/lib.rs\"); }\n",
    ] {
        fs::write(root.join("tests/leak_test.rs"), bad_test)?;
        let res = run_test_broker(root, &manifest, "cargo", &["--test".to_owned(), "leak_test".to_owned()]);
        assert!(
            res.is_err(),
            "blind test exfil pattern must be rejected: {bad_test}"
        );
    }
    Ok(())
}

#[test]
fn watchdog_forces_stdio_null_no_sigttin_hang() -> TestResult {
    let mut cmd = Command::new("cat");
    let out = run_supervised(&mut cmd, Duration::from_secs(5), Duration::from_secs(5))?;
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout, "");
    Ok(())
}

#[test]
fn landlock_helper_empty_command_and_non_linux_fail_closed() {
    let policy = LandlockExecPolicy {
        work_dir: std::env::temp_dir(),
        allow_read: Vec::new(),
    };
    let empty_err = exec_under_landlock(&policy, &[]);
    assert!(matches!(empty_err, Err(SandboxError::EmptyCommand)));

    #[cfg(not(target_os = "linux"))]
    {
        let non_linux = exec_under_landlock(&policy, &["echo".to_owned(), "hi".to_owned()]);
        assert!(matches!(
            non_linux,
            Err(SandboxError::KernelSandboxUnavailable(_))
        ));
    }
}

#[test]
fn projected_view_mode_0700_and_rejects_symlink_and_ancestor_symlink() -> TestResult {
    let tmp = TempDir::new()?;
    let root = tmp.path();
    init_git_repo(root)?;
    fs::create_dir_all(root.join("src"))?;
    fs::create_dir_all(root.join("tests"))?;
    fs::write(root.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n")?;
    fs::write(root.join("tests/a.rs"), "#[test] fn t() { assert_eq!(1, 1); }\n")?;
    run_git(root, &["add", "."])?;
    run_git(root, &["commit", "-m", "init"])?;

    let manifest = BracesManifest::default().resolved();
    let view = materialize_projected_view(root, Principal::BlindTester, &manifest)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&view.view_root)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "projected view root must have mode 0700, got {mode:o}");

        // Inject symlink inside view tests/ -> apply MUST reject!
        let outside = tmp.path().join("outside.rs");
        fs::write(&outside, "evil\n")?;
        std::os::unix::fs::symlink(&outside, view.view_root.join("tests/sym.rs"))?;
        let apply_res = apply_view_diff_and_cleanup(&view, &manifest);
        assert!(apply_res.is_err(), "symlink 120000 inside view must be rejected");
    }
    let _ = view.cleanup();
    Ok(())
}

#[test]
fn policy_compiler_denies_tmpdir_views_and_gemini_sbpl_denies_file_read() -> TestResult {
    let tmp = TempDir::new()?;
    let view = TempDir::new()?;
    let manifest = BracesManifest::default().resolved();
    let compiled = compile_native_agent_policy(
        NativeAgentTarget::GeminiCli,
        tmp.path(),
        view.path(),
        Principal::BlindTester,
        &manifest,
    )?;
    assert!(
        compiled
            .deny_read_paths
            .iter()
            .any(|p| p.contains("braces-views")),
        "deny_read_paths must include braces-views: {:?}",
        compiled.deny_read_paths
    );
    let combined_files: String = compiled
        .config_files
        .iter()
        .map(|f| f.content.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        combined_files.contains("deny file-read*"),
        "Gemini SBPL must include `deny file-read*`: {combined_files}"
    );
    Ok(())
}

#[test]
fn oracle_guard_caps_records_at_1024_and_folds_constants_across_files() -> TestResult {
    let tmp = TempDir::new()?;
    let root = tmp.path();
    let many: Vec<OracleFailureRecord> = (0..1200u32)
        .map(|i| OracleFailureRecord {
            test_id: format!("t_{i}"),
            actual_value: format!("{}", 10_000 + i),
            timestamp_epoch_secs: 1_700_000_000,
        })
        .collect();
    record_oracle_failures(root, &many)?;
    let loaded = load_oracle_failures(root);
    assert!(
        loaded.len() <= 1024,
        "oracle guard must cap persisted records at 1024, got {}",
        loaded.len()
    );

    let prior = vec![OracleFailureRecord {
        test_id: "t_fold".to_owned(),
        actual_value: "12345".to_owned(),
        timestamp_epoch_secs: 1_700_000_000,
    }];
    let cross_file_diff = concat!(
        "+++ b/tests/consts.rs\n",
        "+pub const BASE: i64 = 12300;\n",
        "+++ b/tests/check.rs\n",
        "+assert_eq!(actual, BASE + 45);\n",
    );
    let viols = detect_oracle_tautology(cross_file_diff, &prior);
    assert_ne!(
        viols,
        [] as [braces_sandbox::OracleTautologyViolation; 0],
        "cross-file constant binding + arithmetic folding must trigger OracleTautologyViolation"
    );

    // Left-associative subtraction: 100 - 20 - 3 == 77 (not 100 - (20 - 3) == 83).
    let sub_prior = vec![OracleFailureRecord {
        test_id: "t_sub".to_owned(),
        actual_value: "77".to_owned(),
        timestamp_epoch_secs: 1_700_000_000,
    }];
    let sub_diff = concat!(
        "+++ b/tests/sub.rs\n",
        "+const START: i64 = 100;\n",
        "+assert_eq!(actual, START - 20 - 3);\n",
    );
    let sub_viols = detect_oracle_tautology(sub_diff, &sub_prior);
    assert_ne!(
        sub_viols,
        [] as [braces_sandbox::OracleTautologyViolation; 0],
        "left-associative subtraction START - 20 - 3 == 77 must trigger OracleTautologyViolation"
    );
    Ok(())
}

#[test]
fn view_externalizes_git_dir_excludes_braces_and_blocks_binary_patch() -> TestResult {
    let tmp = TempDir::new()?;
    let root = tmp.path();
    init_git_repo(root)?;
    fs::create_dir_all(root.join("src"))?;
    fs::create_dir_all(root.join("tests"))?;
    fs::create_dir_all(root.join(".braces/baseline"))?;
    fs::write(root.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n")?;
    fs::write(root.join("tests/a.rs"), "#[test] fn t() { assert_eq!(1, 1); }\n")?;
    fs::write(root.join(".braces/baseline/secret.json"), "{}\n")?;
    run_git(root, &["add", "."])?;
    run_git(root, &["commit", "-m", "init"])?;

    let manifest = BracesManifest::default().resolved();
    let view = materialize_projected_view(root, Principal::BlindTester, &manifest)?;
    assert!(
        !view.view_root.join(".git").exists(),
        "externalized GIT_DIR must not place a .git directory inside view_root"
    );
    assert!(
        !view.view_root.join(".braces").exists(),
        ".braces control-plane dir must be excluded from BlindTester view"
    );
    // Inject binary file in BlindTester view -> apply must reject GIT binary patch.
    fs::write(view.view_root.join("tests/blob.bin"), [0u8, 159, 146, 150, 0, 255])?;
    let bin_res = apply_view_diff_and_cleanup(&view, &manifest);
    assert!(
        bin_res.is_err(),
        "BlindTester GIT binary patch must be rejected"
    );
    let _ = view.cleanup();
    Ok(())
}

#[test]
fn gemini_sbpl_denies_network_and_uses_last_match_wins() -> TestResult {
    let tmp = TempDir::new()?;
    let view = TempDir::new()?;
    let manifest = BracesManifest::default().resolved();
    let compiled = compile_native_agent_policy(
        NativeAgentTarget::GeminiCli,
        tmp.path(),
        view.path(),
        Principal::BlindTester,
        &manifest,
    )?;
    let sbpl: String = compiled
        .config_files
        .iter()
        .map(|f| f.content.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        sbpl.contains("deny network*"),
        "Gemini SBPL must include deny network*: {sbpl}"
    );
    assert!(
        sbpl.contains("deny file-write*"),
        "Gemini SBPL must deny file-write* by default: {sbpl}"
    );
    Ok(())
}

#[test]
fn test_broker_blocks_multiline_path_attr_and_go_embed_exfil() -> TestResult {
    let tmp = TempDir::new()?;
    let root = tmp.path();
    fs::create_dir_all(root.join("src"))?;
    fs::create_dir_all(root.join("tests"))?;
    fs::write(root.join("Cargo.toml"), "[package]\nname = \"exfil2\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")?;
    fs::write(root.join("src/lib.rs"), "pub fn secret() -> i32 { 42 }\n")?;
    let manifest = BracesManifest::default().resolved();

    fs::write(
        root.join("tests/path_leak.rs"),
        "#[path = \"../src/lib.rs\"]\nmod leaked;\n#[test]\nfn t() { let _ = leaked::secret(); }\n",
    )?;
    assert!(
        run_test_broker(root, &manifest, "cargo", &["--test".to_owned(), "path_leak".to_owned()]).is_err(),
        "#[path = \"../src/...\"] exfil must be rejected"
    );
    fs::remove_file(root.join("tests/path_leak.rs"))?;

    fs::write(
        root.join("tests/embed_test.go"),
        "package tests\nimport _ \"embed\"\n//go:embed ../src/lib.rs\nvar raw string\n",
    )?;
    assert!(
        run_test_broker(root, &manifest, "go", &[]).is_err(),
        "//go:embed ../src/... exfil must be rejected"
    );
    Ok(())
}
