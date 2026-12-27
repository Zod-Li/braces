use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const DEFAULT_TLC_JAR: &str = "/Users/boyuli/.gemini/antigravity/brain/1fc3c933-1800-470e-a4f7-be84f1455a60/scratch/tools/tla2tools.jar";

fn write_rel(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, content)
}

fn resolve_tlc_jar() -> Option<PathBuf> {
    if let Ok(raw) = std::env::var("BRACES_TLC_JAR") {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Some(p);
        }
    }
    let fallback = PathBuf::from(DEFAULT_TLC_JAR);
    fallback.is_file().then_some(fallback)
}

fn setup_spec_repo() -> Result<TempDir, Box<dyn std::error::Error>> {
    let ws = TempDir::new()?;
    write_rel(ws.path(), "braces.toml", "schema_version = \"2.0\"\n")?;
    write_rel(
        ws.path(),
        "specs/Counter.tla",
        r"---- MODULE Counter ----
EXTENDS Integers
VARIABLES n
Init == n = 0
Inc == n < 2 /\ n' = n + 1
BadInc == n = 0 /\ n' = -1
Next == Inc
NextBad == Inc \/ BadInc
NonNeg == n >= 0
====
",
    )?;
    write_rel(
        ws.path(),
        "specs/Counter.cfg",
        "CHECK_DEADLOCK FALSE\nINIT Init\nNEXT Next\nINVARIANT NonNeg\n",
    )?;
    write_rel(
        ws.path(),
        "specs/tests/CounterNeg.cfg",
        "\\* @braces.spec: Counter\n\\* @braces.test: expect=\"violation\" target=\"NonNeg\"\nCHECK_DEADLOCK FALSE\nINIT Init\nNEXT NextBad\nINVARIANT NonNeg\n",
    )?;
    Ok(ws)
}

#[test]
fn mcp_braces_formal_test_succeeds_for_normal_role_and_is_denied_for_blind_tdd() -> TestResult {
    let ws = setup_spec_repo()?;
    let bin = env!("CARGO_BIN_EXE_braces");

    // 1. BRACES_SANDBOX_ROLE=blind-tdd MUST reject `braces_formal_test`.
    let mut blind_child = Command::new(bin)
        .args(["mcp", "serve", "--path", "."])
        .current_dir(ws.path())
        .env("BRACES_SANDBOX_ROLE", "blind-tdd")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let blind_req = concat!(
        r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"braces-test","version":"1.0.0"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"braces_formal_test","arguments":{"spec":"Counter"}}}"#,
        "\n",
    );
    if let Some(mut stdin) = blind_child.stdin.take() {
        stdin.write_all(blind_req.as_bytes())?;
    }
    let blind_out = blind_child.wait_with_output()?;
    assert!(blind_out.status.success());
    let blind_stdout = String::from_utf8(blind_out.stdout)?;
    let blind_lines: Vec<&str> = blind_stdout.lines().collect();
    assert_eq!(blind_lines.len(), 2, "got: {blind_stdout}");
    let blind_resp: serde_json::Value = serde_json::from_str(blind_lines[1])?;
    let denied = blind_resp.get("error").is_some()
        || blind_resp
            .pointer("/result/isError")
            .and_then(serde_json::Value::as_bool)
            == Some(true);
    assert!(
        denied,
        "Blind-TDD MCP must deny braces_formal_test, got: {blind_stdout}"
    );

    // 2. Normal role with real TLC jar executes `braces_formal_test` and returns passed JSON.
    let Some(tlc_jar) = resolve_tlc_jar() else {
        return Ok(());
    };
    let mut normal_child = Command::new(bin)
        .args(["mcp", "serve", "--path", "."])
        .current_dir(ws.path())
        .env_remove("BRACES_SANDBOX_ROLE")
        .env("BRACES_TLC_JAR", &tlc_jar)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let normal_reqs = concat!(
        r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"braces-test","version":"1.0.0"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"braces_formal_test","arguments":{"spec":"Counter","no_cache":true}}}"#,
        "\n",
    );
    if let Some(mut stdin) = normal_child.stdin.take() {
        stdin.write_all(normal_reqs.as_bytes())?;
    }
    let normal_out = normal_child.wait_with_output()?;
    assert!(normal_out.status.success());
    let normal_stdout = String::from_utf8(normal_out.stdout)?;
    let lines: Vec<&str> = normal_stdout.lines().collect();
    assert_eq!(lines.len(), 3, "got: {normal_stdout}");
    assert!(lines[1].contains("braces_formal_test"));
    assert!(
        lines[2].contains("Counter") && lines[2].contains("passed"),
        "expected formal test verdict in MCP response: {}",
        lines[2]
    );
    Ok(())
}

#[test]
fn cli_formal_commands_pass_on_migrated_workspace_examples_with_real_tlc() -> TestResult {
    let Some(tlc_jar) = resolve_tlc_jar() else {
        return Ok(());
    };
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("unable to locate workspace root")?;
    let bin = env!("CARGO_BIN_EXE_braces");

    for example in ["examples/rust-order-gate", "examples/java-spring-fintech"] {
        let ex_dir = workspace_root.join(example);
        if !ex_dir.is_dir() {
            continue;
        }
        let ex_str = ex_dir.to_str().ok_or("non-utf8 example dir")?;
        let jar_str = tlc_jar.to_str().ok_or("non-utf8 jar path")?;

        for sub in ["inspect", "check", "test", "verify-traces"] {
            let mut cmd = Command::new(bin);
            cmd.args(["formal", "--path", ex_str, sub]);
            if sub != "inspect" {
                cmd.args(["--tlc-jar", jar_str]);
            }
            let out = cmd.output()?;
            assert!(
                out.status.success(),
                "example `{example}` `braces formal {sub}` failed: stdout={}, stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    Ok(())
}

#[test]
fn cli_formal_fails_closed_on_unknown_spec_orphan_tla_and_blind_tdd_role_and_supports_deep()
-> TestResult {
    let ws = setup_spec_repo()?;
    let bin = env!("CARGO_BIN_EXE_braces");
    let root = ws.path().to_str().ok_or("non-utf8 path")?;

    // 1. BRACES_SANDBOX_ROLE=blind-tdd MUST reject CLI `braces formal` subcommands.
    for sub in ["inspect", "check", "test", "verify-traces"] {
        let out = Command::new(bin)
            .args(["formal", "--path", root, sub])
            .env("BRACES_SANDBOX_ROLE", "blind-tdd")
            .output()?;
        assert!(
            !out.status.success(),
            "BRACES_SANDBOX_ROLE=blind-tdd must reject `braces formal {sub}`"
        );
    }

    // 2. Explicit `--spec NonExistent` must fail closed across inspect/check/test.
    let Some(tlc_jar) = resolve_tlc_jar() else {
        return Ok(());
    };
    let jar_str = tlc_jar.to_str().ok_or("non-utf8 jar")?;

    let bad_check = Command::new(bin)
        .args([
            "formal", "--path", root, "check", "--spec", "NonExistent", "--tlc-jar", jar_str,
        ])
        .env_remove("BRACES_SANDBOX_ROLE")
        .output()?;
    assert!(
        !bad_check.status.success(),
        "unknown --spec on `formal check` must fail closed; stdout={}",
        String::from_utf8_lossy(&bad_check.stdout)
    );

    let bad_test = Command::new(bin)
        .args([
            "formal", "--path", root, "test", "--spec", "NonExistent", "--tlc-jar", jar_str,
        ])
        .env_remove("BRACES_SANDBOX_ROLE")
        .output()?;
    assert!(
        !bad_test.status.success(),
        "unknown --spec on `formal test` must fail closed; stdout={}",
        String::from_utf8_lossy(&bad_test.stdout)
    );

    // 3. Orphan `.tla` with zero `.cfg` files -> `braces formal check` must fail closed.
    let orphan_ws = TempDir::new()?;
    write_rel(orphan_ws.path(), "braces.toml", "schema_version = \"2.0\"\n")?;
    write_rel(
        orphan_ws.path(),
        "specs/Orphan.tla",
        "---- MODULE Orphan ----\nVARIABLES x\nInit == x = 0\nNext == x' = x\n====\n",
    )?;
    let orphan_out = Command::new(bin)
        .args([
            "formal",
            "--path",
            orphan_ws.path().to_str().ok_or("non-utf8 orphan dir")?,
            "check",
            "--tlc-jar",
            jar_str,
        ])
        .env_remove("BRACES_SANDBOX_ROLE")
        .output()?;
    assert!(
        !orphan_out.status.success(),
        "spec_dirs with orphan .tla producing 0 checks must fail closed"
    );

    // 4. Deep profile selects `.deep.cfg` automatically during `braces formal test`.
    write_rel(
        ws.path(),
        "specs/Counter.deep.cfg",
        "CHECK_DEADLOCK FALSE\nINIT Init\nNEXT Next\nINVARIANT NonNeg\n",
    )?;
    write_rel(
        ws.path(),
        "braces.toml",
        "schema_version = \"2.0\"\n[formal]\ndefault_profile = \"deep\"\n",
    )?;
    let deep_out = Command::new(bin)
        .args([
            "formal", "--path", root, "test", "--tlc-jar", jar_str, "--no-cache",
        ])
        .env_remove("BRACES_SANDBOX_ROLE")
        .output()?;
    assert!(
        deep_out.status.success(),
        "Deep profile formal test failed: stderr={}",
        String::from_utf8_lossy(&deep_out.stderr)
    );
    let deep_stdout = String::from_utf8(deep_out.stdout)?;
    assert!(
        deep_stdout.contains("Counter.deep.cfg"),
        "Deep profile formal test must select Counter.deep.cfg, got: {deep_stdout}"
    );
    Ok(())
}

#[test]
fn cli_formal_inspect_fails_closed_on_unknown_spec() -> TestResult {
    let ws = setup_spec_repo()?;
    let bin = env!("CARGO_BIN_EXE_braces");
    let root = ws.path().to_str().ok_or("non-utf8 path")?;

    let bad_inspect = Command::new(bin)
        .args(["formal", "--path", root, "inspect", "--spec", "NonExistent"])
        .env_remove("BRACES_SANDBOX_ROLE")
        .output()?;
    assert!(
        !bad_inspect.status.success(),
        "unknown --spec on `formal inspect` must fail closed; stdout={}",
        String::from_utf8_lossy(&bad_inspect.stdout)
    );
    Ok(())
}
