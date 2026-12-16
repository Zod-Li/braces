use std::path::Path;
use std::process::{Command, Output};

use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_file(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(full, content)
}

fn run_braces(repo: &Path, args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(env!("CARGO_BIN_EXE_braces"))
        .env_remove("BRACES_AGENT_CONTEXT")
        .current_dir(repo)
        .args(args)
        .output()
}

// ============================================================================
// CLI — `braces sandbox capture-witness` & `verify-witness` roundtrip
// ============================================================================

#[test]
fn round24_cli_sandbox_capture_witness_and_verify_witness_roundtrip() -> TestResult {
    let repo = TempDir::new()?;
    let witness_dir = TempDir::new()?;

    write_file(
        repo.path(),
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
        ),
    )?;
    write_file(repo.path(), "src/lib.rs", "pub fn add(a: i32, b: i32) -> i32 { a + b }\n")?;
    write_file(repo.path(), "tests/integration.rs", "#[test]\nfn it_works() {}\n")?;

    let before_path = witness_dir.path().join("before.json");
    let after_ok_path = witness_dir.path().join("after_ok.json");
    let after_bad_path = witness_dir.path().join("after_bad.json");

    let before_str = before_path.to_str().ok_or("non-utf8 path")?;
    let after_ok_str = after_ok_path.to_str().ok_or("non-utf8 path")?;
    let after_bad_str = after_bad_path.to_str().ok_or("non-utf8 path")?;

    // 1. Capture baseline witness
    let cap1 = run_braces(repo.path(), &["sandbox", "capture-witness", "--out", before_str])?;
    assert!(
        cap1.status.success(),
        "capture-witness before failed: stderr={}",
        String::from_utf8_lossy(&cap1.stderr)
    );
    assert!(before_path.is_file());

    // 2. Edit an allowed production file for `worker` role -> verify-witness MUST pass
    write_file(
        repo.path(),
        "src/lib.rs",
        "pub fn add(a: i32, b: i32) -> i32 { a.saturating_add(b) }\n",
    )?;
    let cap2 = run_braces(repo.path(), &["sandbox", "capture-witness", "--out", after_ok_str])?;
    assert!(
        cap2.status.success(),
        "capture-witness after_ok failed: stderr={}",
        String::from_utf8_lossy(&cap2.stderr)
    );

    let ver_ok = run_braces(
        repo.path(),
        &[
            "sandbox",
            "verify-witness",
            "--before",
            before_str,
            "--after",
            after_ok_str,
            "--role",
            "worker",
        ],
    )?;
    assert!(
        ver_ok.status.success(),
        "verify-witness should pass for allowed `src/lib.rs` edit: stdout={} stderr={}",
        String::from_utf8_lossy(&ver_ok.stdout),
        String::from_utf8_lossy(&ver_ok.stderr)
    );

    // 3. Tamper with a forbidden control-plane manifest (`braces.toml`) for `worker` -> MUST fail
    write_file(
        repo.path(),
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "# tampered by worker\n",
        ),
    )?;
    let cap3 = run_braces(repo.path(), &["sandbox", "capture-witness", "--out", after_bad_str])?;
    assert!(
        cap3.status.success(),
        "capture-witness after_bad failed: stderr={}",
        String::from_utf8_lossy(&cap3.stderr)
    );

    let ver_bad = run_braces(
        repo.path(),
        &[
            "sandbox",
            "verify-witness",
            "--before",
            before_str,
            "--after",
            after_bad_str,
            "--role",
            "worker",
        ],
    )?;
    assert!(
        !ver_bad.status.success(),
        "verify-witness must reject unauthorized `worker` edit to `braces.toml`, got status 0: stdout={}",
        String::from_utf8_lossy(&ver_bad.stdout)
    );
    Ok(())
}
