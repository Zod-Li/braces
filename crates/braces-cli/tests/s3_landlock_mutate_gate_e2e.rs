use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BRACES_BIN: &str = env!("CARGO_BIN_EXE_braces");

fn run_braces(repo: &Path, args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(BRACES_BIN)
        .env_remove("BRACES_AGENT_CONTEXT")
        .current_dir(repo)
        .args(args)
        .output()
}

fn run_git(repo: &Path, args: &[&str]) -> TestResult {
    let out = Command::new("git").args(args).current_dir(repo).output()?;
    if !out.status.success() {
        return Err(format!("git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr)).into());
    }
    Ok(())
}

fn write_file(root: &Path, rel: &str, body: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, body)
}

#[test]
fn landlock_exec_cli_returns_indeterminate_exit_3_on_non_linux() -> TestResult {
    let tmp = TempDir::new()?;
    let out = run_braces(
        tmp.path(),
        &[
            "sandbox",
            "__landlock-exec",
            "--work-dir",
            tmp.path().to_str().ok_or("non-utf8 tmp")?,
            "--",
            "echo",
            "ok",
        ],
    )?;
    #[cfg(not(target_os = "linux"))]
    assert_eq!(
        out.status.code(),
        Some(3),
        "non-Linux __landlock-exec must return EXIT_INDETERMINATE (3): stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

#[test]
fn e17_mutate_import_report_fails_closed_on_empty_report_with_mutable_diff() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path();
    run_git(repo, &["init"])?;
    run_git(repo, &["config", "user.email", "s3@example.com"])?;
    run_git(repo, &["config", "user.name", "S3 Test"])?;
    write_file(
        repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"s3-mutate-empty\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
        ),
    )?;
    write_file(repo, "src/lib.rs", "pub fn add(a: i32, b: i32) -> i32 { a + b }\n")?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "init"])?;
    write_file(repo, "src/lib.rs", "pub fn add(a: i32, b: i32) -> i32 { a + b + 1 }\n")?;
    write_file(repo, "empty.jsonl", "")?;

    let out = run_braces(
        repo,
        &[
            "mutate",
            "import-report",
            "--path",
            repo.to_str().ok_or("non-utf8 repo")?,
            "--report",
            repo.join("empty.jsonl").to_str().ok_or("non-utf8 report")?,
        ],
    )?;
    assert!(
        !out.status.success(),
        "empty mutation report on mutable diff must fail closed: rc={:?} stdout={} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

#[test]
fn e17_gate_wires_mutation_config_indeterminate_when_command_missing() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path();
    run_git(repo, &["init"])?;
    run_git(repo, &["config", "user.email", "s3@example.com"])?;
    run_git(repo, &["config", "user.name", "S3 Test"])?;
    write_file(
        repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"s3-gate-mutation\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
            "[mutation]\n",
            "command = []\n",
            "report_path = \"outcomes.json\"\n",
            "min_kill_ratio = 0.85\n",
        ),
    )?;
    write_file(repo, "src/lib.rs", "pub fn ok(x: i32) -> i32 { x + 1 }\n")?;
    run_git(repo, &["add", "."])?;
    run_git(repo, &["commit", "-m", "init"])?;
    write_file(repo, "src/lib.rs", "pub fn ok(x: i32) -> i32 { x + 2 }\n")?;

    let out = run_braces(repo, &["gate", "--format", "json"])?;
    assert_eq!(
        out.status.code(),
        Some(3),
        "gate with missing [mutation] command on mutable diff must return EXIT_INDETERMINATE (3): stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let val: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(val.get("verdict").and_then(serde_json::Value::as_str), Some("indeterminate"));
    Ok(())
}
