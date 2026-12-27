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

fn write_file(root: &Path, rel: &str, body: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, body)
}

#[test]
fn slice_eval_fails_closed_when_rule_selftest_fails() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path();
    write_file(
        repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"slice-selftest-fail\"\n",
            "[rules]\nuse_builtin_packs = false\ncustom_dirs = [\"rules\"]\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
        ),
    )?;
    write_file(
        repo,
        "rules/broken.yml",
        concat!(
            "id: broken-selftest-rule\n",
            "language: rust\n",
            "severity: error\n",
            "message: \"never matches valid fixture\"\n",
            "rule:\n",
            "  pattern: \"fn $NAME() {}\"\n",
            "metadata:\n",
            "  braces_test:\n",
            "    valid:\n",
            "      - \"fn bad_valid() {}\"\n",
            "    invalid:\n",
            "      - \"fn triggers() {}\"\n",
        ),
    )?;
    write_file(repo, "src/lib.rs", "pub fn clean() -> i32 { 1 }\n")?;

    let out = run_braces(repo, &["check", "--slice", "--path", "src/lib.rs"])?;
    assert!(
        !out.status.success(),
        "braces check --slice must fail closed on broken rule self-test: rc={:?} stdout={} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

#[test]
fn e06_cli_dag_detects_deep_cargo_manifest_layer_violation_after_edit() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path();
    write_file(
        repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"deep-dag-cli\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = true\n",
            "[[architecture.dag.layers]]\nname = \"L0\"\nrank = 0\npackages = [\"pkg-a\"]\n",
            "[[architecture.dag.layers]]\nname = \"L1\"\nrank = 1\npackages = [\"pkg-b\"]\n",
        ),
    )?;
    write_file(
        repo,
        "Cargo.toml",
        "[workspace]\nresolver = \"2\"\nmembers = [\"services/team/sub/pkg_a\", \"services/team/sub/pkg_b\"]\n",
    )?;
    write_file(
        repo,
        "services/team/sub/pkg_a/Cargo.toml",
        "[package]\nname = \"pkg-a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    write_file(repo, "services/team/sub/pkg_a/src/lib.rs", "pub fn a() {}\n")?;
    write_file(
        repo,
        "services/team/sub/pkg_b/Cargo.toml",
        "[package]\nname = \"pkg-b\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    write_file(repo, "services/team/sub/pkg_b/src/lib.rs", "pub fn b() {}\n")?;

    let ok_out = run_braces(repo, &["dag"])?;
    assert!(
        ok_out.status.success(),
        "initial clean deep workspace must pass braces dag: stdout={} stderr={}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );

    // Mutate depth-4 Cargo.toml to introduce upward L0 -> L1 dependency.
    write_file(
        repo,
        "services/team/sub/pkg_a/Cargo.toml",
        concat!(
            "[package]\nname = \"pkg-a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            "[dependencies]\npkg-b = { path = \"../pkg_b\" }\n",
        ),
    )?;
    let bad_out = run_braces(repo, &["dag"])?;
    assert!(
        !bad_out.status.success(),
        "mutated depth-4 Cargo.toml upward edge must fail braces dag: stdout={} stderr={}",
        String::from_utf8_lossy(&bad_out.stdout),
        String::from_utf8_lossy(&bad_out.stderr)
    );
    Ok(())
}

#[test]
fn sharded_baseline_retains_shape_ceilings_and_slice_scopes_ceilings_file() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path();
    write_file(
        repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"sharded-shape-and-slice\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
            "[ratchet]\nsharded_baseline_dir = \".braces/baseline\"\n",
            "[ratchet.shape]\nenforce_boolean_state_explosion = true\nmax_bool_fields_per_type = 2\n",
        ),
    )?;
    write_file(
        repo,
        "crates/a/src/lib.rs",
        "pub struct Flags { pub a: bool, pub b: bool, pub c: bool }\n",
    )?;
    write_file(
        repo,
        "crates/b/src/lib.rs",
        "pub fn ok(x: Option<i32>) -> i32 { x.unwrap() }\n",
    )?;
    write_file(
        repo,
        "crates/b/tests/b_test.rs",
        "#[test]\nfn t() {\n    assert_eq!(1, 1);\n    assert_eq!(2, 2);\n}\n",
    )?;

    // Create sharded baseline + _ceilings.json.
    let sup = run_braces(repo, &["ratchet", "--suppress-all"])?;
    assert!(
        sup.status.success(),
        "ratchet --suppress-all failed: stderr={}",
        String::from_utf8_lossy(&sup.stderr)
    );

    // 1. Worsening boolean fields in crates/a/src/lib.rs MUST fail even with sharded baseline.
    write_file(
        repo,
        "crates/a/src/lib.rs",
        "pub struct Flags { pub a: bool, pub b: bool, pub c: bool, pub d: bool, pub e: bool }\n",
    )?;
    let full_chk = run_braces(repo, &["check", "--format", "json"])?;
    assert!(
        !full_chk.status.success(),
        "type_shape_ceilings regression must still fail with sharded baseline: stdout={} stderr={}",
        String::from_utf8_lossy(&full_chk.stdout),
        String::from_utf8_lossy(&full_chk.stderr)
    );

    // Restore crates/a/src/lib.rs, drop assertions in crates/b/tests/b_test.rs.
    write_file(
        repo,
        "crates/a/src/lib.rs",
        "pub struct Flags { pub a: bool, pub b: bool, pub c: bool }\n",
    )?;
    write_file(repo, "crates/b/tests/b_test.rs", "#[test]\nfn t() {}\n")?;

    // 2. Slice check on crates/a/src/lib.rs must NOT fail due to assertion drop in crates/b!
    let slice_chk = run_braces(repo, &["check", "--slice", "--path", "crates/a/src/lib.rs"])?;
    assert!(
        slice_chk.status.success(),
        "slice check on crates/a/src/lib.rs must scope _ceilings.json away from crates/b: stdout={} stderr={}",
        String::from_utf8_lossy(&slice_chk.stdout),
        String::from_utf8_lossy(&slice_chk.stderr)
    );
    Ok(())
}
