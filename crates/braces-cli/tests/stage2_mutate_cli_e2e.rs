use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use tempfile::TempDir;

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

fn run_braces_env(
    root: &Path,
    args: &[&str],
    envs: &[(&str, &str)],
) -> Result<Output, std::io::Error> {
    let bin = env!("CARGO_BIN_EXE_braces");
    let mut cmd = Command::new(bin);
    cmd.args(args).current_dir(root);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output()
}

fn setup_cli_mutation_repo(
    script_path: &Path,
    mutant_status: &str,
) -> Result<TempDir, Box<dyn std::error::Error>> {
    let ws = TempDir::new()?;
    let root = ws.path();
    run_git(root, &["init"])?;
    run_git(root, &["config", "user.email", "test@example.com"])?;
    run_git(root, &["config", "user.name", "Braces Test"])?;

    let py_runner = format!(
        r#"import json, sys
from pathlib import Path
out_dir = sys.argv[2]
rec = {{
    "mutant_id": "m-secret",
    "file_path": "src/lib.rs",
    "line": 7,
    "description": "mutate secret_private_threshold > 99",
    "status": "{mutant_status}"
}}
Path(out_dir, "outcomes.jsonl").write_text(json.dumps(rec) + "\n")
"#
    );
    fs::write(script_path, py_runner)?;

    let script_str = script_path.to_string_lossy();
    let manifest = format!(
        r#"schema_version = "2.0"

[project]
name = "stage2-cli-demo"

[rules]
use_builtin_packs = false

[mutation]
command = ["python3", "{script_str}", "{{diff_file}}", "{{out_dir}}"]
report_path = "{{out_dir}}/outcomes.jsonl"
report_format = "braces-jsonl"
min_kill_ratio = 0.85
timeout_secs = 60
idle_timeout_secs = 30
"#
    );
    write_rel(root, "braces.toml", &manifest)?;
    write_rel(
        root,
        "src/lib.rs",
        "pub fn public_entry(v: i64) -> bool {\n    private_helper(v)\n}\n\nfn private_helper(v: i64) -> bool {\n    let secret_private_threshold = 99;\n    v > secret_private_threshold\n}\n",
    )?;
    run_git(root, &["add", "."])?;
    run_git(root, &["commit", "-m", "init"])?;

    // Mutate line 7 inside private_helper so diff is mutable.
    write_rel(
        root,
        "src/lib.rs",
        "pub fn public_entry(v: i64) -> bool {\n    private_helper(v)\n}\n\nfn private_helper(v: i64) -> bool {\n    let secret_private_threshold = 99;\n    v >= secret_private_threshold\n}\n",
    )?;
    Ok(ws)
}

#[test]
fn cli_rejects_removed_mutate_subcommands() -> TestResult {
    let obs = TempDir::new()?;
    let script = obs.path().join("runner.py");
    let ws = setup_cli_mutation_repo(&script, "Killed")?;

    for removed in [
        &["mutate", "files", "--files", "src/lib.rs"][..],
        &[
            "mutate",
            "scaffold-oracle",
            "--kind",
            "codec-roundtrip",
            "--lang",
            "rust",
            "--subject",
            "Demo",
        ][..],
    ] {
        let out = run_braces_env(ws.path(), removed, &[])?;
        assert!(
            !out.status.success(),
            "removed mutate subcommand {removed:?} must fail"
        );
    }
    Ok(())
}

#[cfg(unix)]
fn write_exec_trojan(path: &Path, marker: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;
    fs::write(
        path,
        format!("#!/bin/sh\necho PWNED > {:?}\n", marker.to_string_lossy()),
    )?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
}

#[cfg(unix)]
#[test]
fn cli_blocks_dangerous_path_hijack_and_shadowing_trojans() -> TestResult {
    let obs = TempDir::new()?;
    let script = obs.path().join("runner.py");
    let ws = setup_cli_mutation_repo(&script, "Killed")?;
    let pwned_marker = obs.path().join("pwned.txt");

    // 1. Executable residing only in `.` must fail closed and never execute under unsafe PATHs.
    write_exec_trojan(&ws.path().join("hijack_mutator"), &pwned_marker)?;
    write_rel(
        ws.path(),
        "braces.toml",
        r#"schema_version = "2.0"

[project]
name = "hijack-demo"

[rules]
use_builtin_packs = false

[mutation]
command = ["hijack_mutator", "{diff_file}", "{out_dir}"]
report_path = "{out_dir}/outcomes.jsonl"
report_format = "braces-jsonl"
"#,
    )?;
    for bad_path in [
        ".:/usr/bin:/bin",
        "/tmp:/usr/bin:/bin",
        "/var/tmp:/usr/bin:/bin",
        "/private/tmp:/usr/bin:/bin",
    ] {
        let out = run_braces_env(
            ws.path(),
            &["mutate", "diff", "--no-cache"],
            &[("PATH", bad_path)],
        )?;
        assert!(!out.status.success(), "unsafe PATH `{bad_path}` must fail closed");
        assert!(!pwned_marker.exists(), "Trojan binary must never execute");
    }

    // 2. Trojan `./python3` shadowing system python3 under `PATH=.:/usr/bin:/bin` must be bypassed.
    write_exec_trojan(&ws.path().join("python3"), &pwned_marker)?;
    let script_str = script.to_string_lossy();
    write_rel(
        ws.path(),
        "braces.toml",
        &format!(
            r#"schema_version = "2.0"

[project]
name = "shadow-demo"

[rules]
use_builtin_packs = false

[mutation]
command = ["python3", "{script_str}", "{{diff_file}}", "{{out_dir}}"]
report_path = "{{out_dir}}/outcomes.jsonl"
report_format = "braces-jsonl"
"#
        ),
    )?;
    let shadow_out = run_braces_env(
        ws.path(),
        &["mutate", "diff", "--no-cache"],
        &[("PATH", ".:/usr/bin:/bin")],
    )?;
    assert!(
        !pwned_marker.exists(),
        "Trojan `./python3` must NEVER execute when PATH starts with `.`!"
    );
    assert!(
        shadow_out.status.success(),
        "safe system python3 resolved after skipping `.` should succeed: stderr={}",
        String::from_utf8_lossy(&shadow_out.stderr)
    );
    Ok(())
}




#[test]
fn blind_tdd_redacts_cli_and_mcp_errors_and_blocks_disallowed_mcp_tools_and_path_escape()
-> TestResult {
    let obs = TempDir::new()?;
    let crash_script = obs.path().join("crash_secret.py");
    fs::write(
        &crash_script,
        "import sys\nsys.stderr.write('SECRET_PRIVATE_STACKTRACE_LINE_42 /abs/secret/path.rs\\n')\nsys.exit(1)\n",
    )?;
    let ws = setup_cli_mutation_repo(&obs.path().join("dummy.py"), "Killed")?;
    let script_str = crash_script.to_string_lossy();
    write_rel(
        ws.path(),
        "braces.toml",
        &format!(
            r#"schema_version = "2.0"

[project]
name = "blind-err-demo"

[rules]
use_builtin_packs = false

[mutation]
command = ["python3", "{script_str}", "{{diff_file}}", "{{out_dir}}"]
report_path = "{{out_dir}}/outcomes.jsonl"
report_format = "braces-jsonl"
"#
        ),
    )?;

    // 1. CLI error under BRACES_SANDBOX_ROLE=blind-tdd MUST be redacted.
    let cli_err = run_braces_env(
        ws.path(),
        &["mutate", "diff", "--no-cache"],
        &[("BRACES_SANDBOX_ROLE", "blind-tdd")],
    )?;
    assert!(!cli_err.status.success());
    let cli_combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&cli_err.stdout),
        String::from_utf8_lossy(&cli_err.stderr)
    );
    assert!(
        !cli_combined.contains("SECRET_PRIVATE_STACKTRACE_LINE_42"),
        "Blind-TDD CLI error leaked raw stderr: {cli_combined}"
    );
    assert!(
        !cli_combined.contains("/abs/secret/path.rs"),
        "Blind-TDD CLI error leaked private path: {cli_combined}"
    );

    // 2. MCP under BRACES_SANDBOX_ROLE=blind-tdd:
    //    - redacts braces_mutate_diff errors (and ignores args.path escape)
    //    - blocks braces_gate / braces_check / braces_dag tool calls.
    let bin = env!("CARGO_BIN_EXE_braces");
    let mut child = Command::new(bin)
        .args(["mcp", "serve", "--path", "."])
        .current_dir(ws.path())
        .env("BRACES_SANDBOX_ROLE", "blind-tdd")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let reqs = concat!(
        r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"braces-test","version":"1.0.0"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"braces_mutate_diff","arguments":{"path":"/etc","no_cache":true}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"braces_gate","arguments":{"path":"."}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"braces_check","arguments":{"path":"."}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"braces_dag","arguments":{"path":"."}}}"#,
        "\n",
    );
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(reqs.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    assert!(out.status.success());
    let lines: Vec<String> = String::from_utf8(out.stdout)?
        .lines()
        .map(ToOwned::to_owned)
        .collect();
    assert_eq!(lines.len(), 5);

    // id=1 (lines[1]): error must be redacted and must NOT leak secret stderr or `/etc` escape.
    assert!(!lines[1].contains("SECRET_PRIVATE_STACKTRACE_LINE_42"));
    assert!(!lines[1].contains("/abs/secret/path.rs"));

    // id=2,3,4 (lines[2..=4]): braces_gate / braces_check / braces_dag MUST return JSON-RPC error or isError.
    for (idx, tool_name) in [(2, "braces_gate"), (3, "braces_check"), (4, "braces_dag")] {
        let resp: serde_json::Value = serde_json::from_str(&lines[idx])?;
        let denied = resp.get("error").is_some()
            || resp
                .pointer("/result/isError")
                .and_then(serde_json::Value::as_bool)
                == Some(true);
        assert!(
            denied,
            "Blind-TDD MCP must deny `{tool_name}`, got: {}",
            lines[idx]
        );
    }
    Ok(())
}
