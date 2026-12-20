use std::path::Path;
use std::process::{Command, Output};

use braces_sandbox::capture_worktree_oid;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn run_braces(cwd: &Path, args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(env!("CARGO_BIN_EXE_braces"))
        .env_remove("BRACES_AGENT_CONTEXT")
        .current_dir(cwd)
        .args(args)
        .output()
}

fn write_file(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(full, content)
}

fn init_git_repo(root: &Path) -> Result<(), Box<dyn std::error::Error>> {
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@braces.dev"],
        &["config", "user.name", "Braces Test"],
    ] {
        let out = Command::new("/usr/bin/git").arg("-C").arg(root).args(args).output()?;
        if !out.status.success() {
            return Err(format!("git {args:?} failed").into());
        }
    }
    Ok(())
}

#[test]
fn kernel_v2_phase0_version_provenance_exit_codes_and_removed_subcommands() -> TestResult {
    let dir = TempDir::new()?;

    // 1. `braces --version` prints provenance banner: `braces 1.0.0 (<sha>, clean|dirty, rules=<hash>)`.
    let ver = run_braces(dir.path(), &["--version"])?;
    assert_eq!(ver.status.code(), Some(0));
    let banner = String::from_utf8(ver.stdout)?;
    assert!(
        banner.starts_with("braces 1.0.0 ("),
        "expected provenance version banner, got: {banner}"
    );
    assert!(
        banner.contains("clean, rules=") || banner.contains("dirty, rules="),
        "expected clean|dirty and rules=<hash> in banner, got: {banner}"
    );

    // 2. Deleted subcommands (`braces daemon`, `braces attest sign`) are rejected by CLI (exit 2).
    let daemon = run_braces(dir.path(), &["daemon", "status"])?;
    assert_eq!(daemon.status.code(), Some(2));
    let attest_sign = run_braces(dir.path(), &["attest", "sign"])?;
    assert_eq!(attest_sign.status.code(), Some(2));

    // 3. Fail-closed upward `braces.toml` discovery: empty dir without `braces.toml` exits 2 (ConfigError).
    let no_manifest = run_braces(dir.path(), &["check", "--no-cache"])?;
    assert_eq!(
        no_manifest.status.code(),
        Some(2),
        "missing braces.toml must fail closed with exit 2"
    );

    // 4. `braces gate --ci` fails closed (exit 3 = Indeterminate) when binary was built from a dirty tree.
    write_file(
        dir.path(),
        "braces.toml",
        "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n",
    )?;
    write_file(dir.path(), "src/lib.rs", "pub fn ok() -> i32 { 1 }\n")?;
    let init = run_braces(dir.path(), &["ratchet", "init", "--no-cache"])?;
    assert_eq!(init.status.code(), Some(0));

    let gate_ci = run_braces(dir.path(), &["gate", "--ci", "--no-cache"])?;
    if banner.contains("dirty, rules=") {
        assert_eq!(
            gate_ci.status.code(),
            Some(3),
            "dirty binary must fail closed `braces gate --ci` with exit 3: stderr={}",
            String::from_utf8_lossy(&gate_ci.stderr)
        );
    } else {
        assert_eq!(
            gate_ci.status.code(),
            Some(0),
            "clean binary must pass `braces gate --ci` on clean repo: stderr={}",
            String::from_utf8_lossy(&gate_ci.stderr)
        );
    }

    Ok(())
}

#[test]
fn kernel_v2_phase1_upward_root_discovery_and_repeatable_path_filtering() -> TestResult {
    let dir = TempDir::new()?;
    write_file(
        dir.path(),
        "braces.toml",
        "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = true\n",
    )?;
    write_file(
        dir.path(),
        "crates/a/src/lib.rs",
        "pub fn a(v: Option<i32>) -> i32 { v.unwrap() }\n",
    )?;
    write_file(
        dir.path(),
        "crates/b/src/lib.rs",
        "pub fn b(v: Option<i32>) -> i32 { v.unwrap() }\n",
    )?;

    // Invoked from nested subdir without `--root`: discovers ancestor `braces.toml` cleanly.
    let nested = dir.path().join("crates/a/src");
    let scan_nested = run_braces(&nested, &["scan", "--format", "json", "--no-cache"])?;
    assert_eq!(
        scan_nested.status.code(),
        Some(0),
        "upward root discovery failed: {}",
        String::from_utf8_lossy(&scan_nested.stderr)
    );

    // Repeatable `--path` with explicit `--root` filters findings strictly to requested paths.
    let root_str = dir.path().to_str().ok_or("non-utf8 root")?;
    let scan_one = run_braces(
        dir.path(),
        &[
            "scan",
            "--root",
            root_str,
            "--path",
            "crates/a/src/lib.rs",
            "--format",
            "json",
            "--no-cache",
        ],
    )?;
    assert_eq!(scan_one.status.code(), Some(0));
    let json_one: serde_json::Value = serde_json::from_slice(&scan_one.stdout)?;
    let findings_one = json_one["findings"]
        .as_array()
        .ok_or("expected findings array")?;
    assert_ne!(findings_one.len(), 0);
    assert!(
        findings_one
            .iter()
            .all(|f| f["file_path"].as_str() == Some("crates/a/src/lib.rs")),
        "single --path must filter findings strictly to crates/a/src/lib.rs: {json_one}"
    );

    let scan_both = run_braces(
        dir.path(),
        &[
            "scan",
            "--root",
            root_str,
            "--path",
            "crates/a/src/lib.rs",
            "--path",
            "crates/b/src/lib.rs",
            "--format",
            "json",
            "--no-cache",
        ],
    )?;
    assert_eq!(scan_both.status.code(), Some(0));
    let json_both: serde_json::Value = serde_json::from_slice(&scan_both.stdout)?;
    let findings_both = json_both["findings"]
        .as_array()
        .ok_or("expected findings array")?;
    assert!(
        findings_both
            .iter()
            .any(|f| f["file_path"].as_str() == Some("crates/a/src/lib.rs"))
    );
    assert!(
        findings_both
            .iter()
            .any(|f| f["file_path"].as_str() == Some("crates/b/src/lib.rs"))
    );

    Ok(())
}

#[test]
fn kernel_v2_phase2_slice_check_and_tracked_waivers_toml() -> TestResult {
    let dir = TempDir::new()?;
    let cache_dir = dir.path().join(".braces-cache");
    let cache_str = cache_dir.to_str().ok_or("non-utf8 cache dir")?;

    write_file(
        dir.path(),
        "braces.toml",
        &format!(
            r#"schema_version = "2.0"
[rules]
use_builtin_packs = true
[daemon]
cache_dir = "{cache_str}"
"#
        ),
    )?;
    write_file(dir.path(), "src/a.rs", "pub fn ok_a() -> i32 { 1 }\n")?;
    write_file(dir.path(), "src/b.rs", "pub fn ok_b() -> i32 { 2 }\n")?;

    // Warm cache + clean baseline.
    let init = run_braces(dir.path(), &["ratchet", "init"])?;
    assert_eq!(init.status.code(), Some(0));

    // Introduce a violation in `src/a.rs` and run `braces check --slice --path src/a.rs`.
    write_file(
        dir.path(),
        "src/a.rs",
        "pub fn ok_a(x: Option<i32>) -> i32 { x.unwrap() }\n",
    )?;
    let slice_fail = run_braces(
        dir.path(),
        &["check", "--slice", "--path", "src/a.rs", "--format", "json"],
    )?;
    assert_eq!(
        slice_fail.status.code(),
        Some(1),
        "braces check --slice must detect violation in edited file"
    );

    // Fetch exact fingerprint from `scan --format json` and waive it via `config/braces_waivers.toml`.
    let scan = run_braces(
        dir.path(),
        &["scan", "--path", "src/a.rs", "--format", "json"],
    )?;
    assert_eq!(scan.status.code(), Some(0));
    let scan_json: serde_json::Value = serde_json::from_slice(&scan.stdout)?;
    let first_fp = scan_json["findings"][0]["fingerprint"]["exact_id"]
        .as_str()
        .ok_or("expected finding fingerprint exact_id")?;
    let first_rule = scan_json["findings"][0]["rule_id"]
        .as_str()
        .ok_or("expected finding rule_id")?;
    write_file(
        dir.path(),
        "config/braces_waivers.toml",
        &format!(
            "[[waivers]]\nfingerprint_id = \"{first_fp}\"\nrule_id = \"{first_rule}\"\nfile_path = \"src/a.rs\"\nowner = \"boyuli\"\nreason = \"tracked waiver test\"\n"
        ),
    )?;

    let check_waived = run_braces(dir.path(), &["check", "--slice", "--path", "src/a.rs"])?;
    assert_eq!(
        check_waived.status.code(),
        Some(0),
        "tracked waiver in config/braces_waivers.toml must allow waived finding: stderr={}",
        String::from_utf8_lossy(&check_waived.stderr)
    );

    Ok(())
}

#[test]
fn kernel_v2_phase3_and_phase4_sandbox_exit3_test_broker_and_gate_emit_receipt() -> TestResult {
    let dir = TempDir::new()?;
    let root = dir.path();
    init_git_repo(root)?;

    write_file(
        root,
        "braces.toml",
        r#"schema_version = "2.0"
[rules]
use_builtin_packs = false
[sandbox]
mode = "worktree-witness"
[sandbox.test_runners]
echo-runner = ["/bin/sh", "-c", "printf 'File \"src/priv.py\", line 3, in f\\n    secret = 1\\nOK\\n'"]
"#,
    )?;
    write_file(root, "src/lib.rs", "pub fn ok() -> i32 { 1 }\n")?;

    // 1. `braces sandbox run --role worker` under `worktree-witness` fails closed with exit 3 (`Indeterminate`).
    let unavail = run_braces(
        root,
        &["sandbox", "run", "--role", "worker", "--", "echo", "hi"],
    )?;
    assert_eq!(
        unavail.status.code(),
        Some(3),
        "WorktreeWitness with blind role must exit 3 (Indeterminate): stderr={}",
        String::from_utf8_lossy(&unavail.stderr)
    );

    // 2. `braces sandbox test --runner echo-runner` runs whitelisted runner and redacts private frame.
    let broker_out = run_braces(root, &["sandbox", "test", "--runner", "echo-runner"])?;
    assert_eq!(
        broker_out.status.code(),
        Some(0),
        "sandbox test failed: {}",
        String::from_utf8_lossy(&broker_out.stderr)
    );
    let broker_stdout = String::from_utf8(broker_out.stdout)?;
    assert!(broker_stdout.contains("[REDACTED ProdImpl frame: src/priv.py]"));
    assert!(!broker_stdout.contains("secret = 1"));

    // 3. `braces gate --emit-receipt` writes keyless receipt `.git/braces/receipts/<tree_oid>.json`.
    let init_r = run_braces(root, &["ratchet", "init", "--no-cache"])?;
    assert_eq!(init_r.status.code(), Some(0));

    let gate = run_braces(root, &["gate", "--emit-receipt", "--no-cache"])?;
    assert_eq!(
        gate.status.code(),
        Some(0),
        "braces gate --emit-receipt failed: stdout={} stderr={}",
        String::from_utf8_lossy(&gate.stdout),
        String::from_utf8_lossy(&gate.stderr)
    );
    let tree_oid = capture_worktree_oid(root).ok_or("expected git tree oid")?;
    let receipt_path = root
        .join(".git/braces/receipts")
        .join(format!("{tree_oid}.json"));
    assert!(
        receipt_path.is_file(),
        "expected keyless gate receipt at {}",
        receipt_path.display()
    );
    let receipt_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&receipt_path)?)?;
    assert_eq!(
        receipt_json.get("tree_oid").and_then(serde_json::Value::as_str),
        Some(tree_oid.as_str())
    );

    Ok(())
}
