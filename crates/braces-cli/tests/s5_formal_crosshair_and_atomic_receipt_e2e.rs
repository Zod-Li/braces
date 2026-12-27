use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BRACES_BIN: &str = env!("CARGO_BIN_EXE_braces");

fn run_braces(repo: &Path, args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(BRACES_BIN)
        .env_remove("BRACES_AGENT_CONTEXT")
        .env_remove("BRACES_SANDBOX_ROLE")
        .env_remove("CROSSHAIR_BIN")
        .current_dir(repo)
        .args(args)
        .output()
}

fn write_file(root: &Path, rel: &str, body: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, body)
}

#[test]
fn e20_cli_formal_verify_crosshair_rejects_cheated_python() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path();
    write_file(
        repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"e20-crosshair\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
        ),
    )?;
    write_file(
        repo,
        "src/cheat.py",
        "# crosshair: off\ndef f(x: int) -> int:\n    return x\n",
    )?;

    let out = run_braces(
        repo,
        &[
            "formal",
            "verify",
            "--driver",
            "crosshair",
            "--target",
            "src/cheat.py",
            "--format",
            "json",
        ],
    )?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "formal verify --driver crosshair must reject cheated Python: stdout={stdout} stderr={stderr}"
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(
        parsed.get("status").and_then(serde_json::Value::as_str),
        Some("invalid_proof_artifact"),
        "expected invalid_proof_artifact status in JSON output: stdout={stdout} stderr={stderr}"
    );
    Ok(())
}

#[test]
fn e21_cli_formal_inspect_rejects_unclosed_block_comment_in_cfg() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path();
    write_file(
        repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"e21-cfg\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
        ),
    )?;
    write_file(
        repo,
        "specs/Demo.tla",
        "---- MODULE Demo ----\nVARIABLE x\nInit == x = 0\nNext == x' = x\n====\n",
    )?;
    write_file(
        repo,
        "specs/Demo.cfg",
        "(* unclosed comment\nINIT Init\nNEXT Next\nINVARIANT TypeOK\n",
    )?;

    let out = run_braces(repo, &["formal", "inspect"])?;
    assert!(
        !out.status.success(),
        "formal inspect must fail closed on unclosed .cfg block comment: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn e22_cli_gate_emit_receipt_writes_atomically_and_rejects_symlink() -> TestResult {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new()?;
    let repo = tmp.path().join("repo");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&outside)?;
    write_file(
        &repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"e22-receipt\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
        ),
    )?;
    write_file(&repo, "src/lib.rs", "pub fn ok() -> u32 { 1 }\n")?;
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@braces.dev"],
        &["config", "user.name", "Braces Test"],
    ] {
        let out = Command::new("/usr/bin/git").arg("-C").arg(&repo).args(args).output()?;
        if !out.status.success() {
            return Err(format!("git {args:?} failed").into());
        }
    }

    let out = run_braces(&repo, &["gate", "--emit-receipt", "--no-cache"])?;
    assert!(
        out.status.success(),
        "gate --emit-receipt failed: rc={:?} stdout={} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let tree_oid = braces_sandbox::capture_worktree_oid(&repo).ok_or("expected git tree oid")?;
    let receipt_path = repo.join(".git/braces/receipts").join(format!("{tree_oid}.json"));
    let body = fs::read_to_string(&receipt_path)?;
    let parsed: serde_json::Value = serde_json::from_str(&body)?;
    assert_eq!(
        parsed.get("assurance_level").and_then(serde_json::Value::as_str),
        Some("unverified"),
        "whole-repo gate receipt must honestly report unverified assurance_level: {body}"
    );

    // 1. Symlinked receipt target file must NOT overwrite outside victim.
    let real_outside = outside.join("victim.json");
    fs::write(&real_outside, "untouched")?;
    fs::remove_file(&receipt_path)?;
    symlink(&real_outside, &receipt_path)?;
    let sym_file_out = run_braces(&repo, &["gate", "--emit-receipt", "--no-cache"])?;
    assert!(sym_file_out.status.success(), "gate itself still passes when receipt write is skipped");
    assert_eq!(fs::read_to_string(&real_outside)?, "untouched");

    // 2. Symlinked `.git/braces/receipts` dir must NOT write into outside dir.
    let outside_receipts = outside.join("ext_receipts");
    fs::create_dir_all(&outside_receipts)?;
    fs::remove_dir_all(repo.join(".git/braces/receipts"))?;
    symlink(&outside_receipts, repo.join(".git/braces/receipts"))?;
    let _ = run_braces(&repo, &["gate", "--emit-receipt", "--no-cache"])?;
    assert!(fs::read_dir(&outside_receipts)?.next().is_none());

    // 3. Symlinked `.git/braces` dir must NOT create `receipts/` in outside dir.
    let outside_braces = outside.join("ext_braces");
    fs::create_dir_all(&outside_braces)?;
    fs::remove_dir_all(repo.join(".git/braces"))?;
    symlink(&outside_braces, repo.join(".git/braces"))?;
    let _ = run_braces(&repo, &["gate", "--emit-receipt", "--no-cache"])?;
    assert!(fs::read_dir(&outside_braces)?.next().is_none());
    Ok(())
}
