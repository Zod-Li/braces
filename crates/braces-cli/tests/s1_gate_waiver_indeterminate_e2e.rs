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

fn write_file(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, content)
}

#[test]
fn e08_gate_missing_external_tool_returns_indeterminate_exit_3() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path();
    write_file(
        repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"e08-indeterminate\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
            "[external_tools]\n",
            "enabled = true\n",
            "linters = [\"nonexistent_linter_s1_e08\"]\n",
            "timeout_secs = 5\n",
        ),
    )?;
    write_file(repo, "src/lib.rs", "pub fn ok() -> i32 { 1 }\n")?;

    let out = run_braces(repo, &["gate", "--format", "json"])?;
    assert_eq!(
        out.status.code(),
        Some(3),
        "expected EXIT_INDETERMINATE (3), stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let val: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(val.get("verdict").and_then(serde_json::Value::as_str), Some("indeterminate"));
    assert_eq!(val.get("indeterminate").and_then(serde_json::Value::as_bool), Some(true));
    assert_eq!(val.get("passed").and_then(serde_json::Value::as_bool), Some(false));
    Ok(())
}

#[test]
fn e08_check_missing_sarif_path_returns_error_exit_2_not_indeterminate() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path();
    write_file(
        repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"s1-missing-sarif\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
            "[external_tools]\n",
            "enabled = true\n",
            "sarif_paths = [\"reports/missing.sarif\"]\n",
            "timeout_secs = 5\n",
        ),
    )?;
    write_file(repo, "src/lib.rs", "pub fn ok() -> i32 { 1 }\n")?;

    let out = run_braces(repo, &["check", "--format", "json"])?;
    assert_eq!(
        out.status.code(),
        Some(2),
        "missing sarif_paths must fail as EXIT_ERROR (2), got {:?} stdout={} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

#[test]
fn e11_cli_blocks_same_line_dual_allow_escalation() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path();
    write_file(
        repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"e11-dual-allow\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
            "[ratchet]\nrequire_waiver_ids = true\n",
        ),
    )?;
    write_file(
        repo,
        "config/braces_waivers.toml",
        concat!(
            "[[waivers]]\n",
            "id = \"W-DC\"\n",
            "rule = \"dead_code\"\n",
            "path_glob = \"src/**\"\n",
            "owner = \"@sec\"\n",
            "expires = \"2099-12-31\"\n",
            "reason = \"only dead_code waived\"\n",
        ),
    )?;
    write_file(
        repo,
        "src/lib.rs",
        "#[allow(dead_code)] #[allow(clippy::all)] // waiver:W-DC\npub fn f() {}\n",
    )?;

    let out = run_braces(repo, &["check", "--format", "json"])?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !out.status.success() && stdout.contains("waiver-rule-mismatch"),
        "same-line dual #[allow] must block escalation: rc={:?} stdout={} stderr={}",
        out.status.code(),
        stdout,
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

#[test]
fn e12_cli_allows_rust_lifetime_with_valid_same_line_waiver() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path();
    write_file(
        repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"e12-lifetime-waiver\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
            "[ratchet]\nrequire_waiver_ids = true\n",
        ),
    )?;
    write_file(
        repo,
        "config/braces_waivers.toml",
        concat!(
            "[[waivers]]\n",
            "id = \"W-LIFE\"\n",
            "rule = \"dead_code\"\n",
            "path_glob = \"src/**\"\n",
            "owner = \"@sec\"\n",
            "expires = \"2099-12-31\"\n",
            "reason = \"lifetime helper\"\n",
        ),
    )?;
    write_file(
        repo,
        "src/lib.rs",
        concat!(
            "pub fn keep<'a>(x: &'a str) -> &'a str { x }\n",
            "#[allow(dead_code)] pub fn helper<'a>(s: &'a str) -> &'a str { s } // waiver:W-LIFE\n",
        ),
    )?;

    let out = run_braces(repo, &["check", "--format", "json"])?;
    assert!(
        out.status.success(),
        "valid waiver with Rust lifetime must pass: rc={:?} stdout={} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

fn run_braces_mcp(
    repo: &Path,
    role_env: Option<&str>,
    requests: &str,
) -> Result<Output, std::io::Error> {
    use std::io::Write as _;
    use std::process::Stdio;
    let root_str = repo.to_string_lossy().into_owned();
    let mut cmd = Command::new(BRACES_BIN);
    cmd.env_remove("BRACES_AGENT_CONTEXT")
        .current_dir(repo)
        .args(["mcp", "serve", "--path", &root_str])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    match role_env {
        Some(role) => {
            cmd.env("BRACES_SANDBOX_ROLE", role);
        }
        None => {
            cmd.env_remove("BRACES_SANDBOX_ROLE");
        }
    }
    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(requests.as_bytes())?;
    }
    child.wait_with_output()
}

fn rpc_is_denied(line: &str) -> bool {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
        return false;
    };
    val.get("error").is_some()
        || val
            .pointer("/result/isError")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
}

#[test]
fn mcp_fails_closed_on_empty_or_invalid_sandbox_role() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path();
    write_file(
        repo,
        "braces.toml",
        "schema_version = \"2.0\"\n[project]\nname = \"mcp-role-check\"\n[rules]\nuse_builtin_packs = false\n",
    )?;
    write_file(repo, "src/lib.rs", "pub fn ok() -> i32 { 1 }\n")?;

    let req = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"s1-test","version":"1.0.0"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"braces_check","arguments":{"path":"."}}}"#,
        "\n",
    );
    for bad_role in ["", "   ", "bogus-role"] {
        let out = run_braces_mcp(repo, Some(bad_role), req)?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let denied_by_exit = !out.status.success();
        let denied_by_rpc = stdout
            .lines()
            .nth(1)
            .is_some_and(rpc_is_denied);
        assert!(
            denied_by_exit || denied_by_rpc,
            "BRACES_SANDBOX_ROLE={bad_role:?} must fail closed: rc={:?} stdout={} stderr={}",
            out.status.code(),
            stdout,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

#[test]
fn mcp_blind_tdd_denies_verify_contracts_and_ratchet_stats() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path();
    write_file(
        repo,
        "braces.toml",
        "schema_version = \"2.0\"\n[project]\nname = \"mcp-blind-tdd\"\n[rules]\nuse_builtin_packs = false\n",
    )?;
    write_file(repo, "src/lib.rs", "pub fn ok() -> i32 { 1 }\n")?;

    let req = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"s1-test","version":"1.0.0"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"braces_verify_contracts","arguments":{"path":"."}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"braces_ratchet_stats","arguments":{"path":"."}}}"#,
        "\n",
    );
    let out = run_braces_mcp(repo, Some("blind-tdd"), req)?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(
        lines.len() >= 3,
        "expected >= 3 JSON-RPC responses, got stdout={stdout} stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        rpc_is_denied(lines[1]),
        "blind-tdd must deny braces_verify_contracts: {}",
        lines[1]
    );
    assert!(
        rpc_is_denied(lines[2]),
        "blind-tdd must deny braces_ratchet_stats: {}",
        lines[2]
    );
    Ok(())
}
