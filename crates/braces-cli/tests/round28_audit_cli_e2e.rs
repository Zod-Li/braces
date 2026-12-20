use std::io::Write;
use std::process::{Command, Output, Stdio};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn run_pre_tool_hook(repo: &std::path::Path, cmd: &str) -> Result<Output, std::io::Error> {
    let payload = serde_json::json!({
        "tool": "Bash",
        "command": cmd,
    })
    .to_string();
    let mut child = Command::new(env!("CARGO_BIN_EXE_braces"))
        .env_remove("BRACES_AGENT_CONTEXT")
        .current_dir(repo)
        .args([
            "hook",
            "pre-tool",
            "--agent",
            "claude-code",
            "--role",
            "worker",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(payload.as_bytes())?;
    }
    child.wait_with_output()
}

#[test]
fn round28_s29_cli_hook_pre_tool_exit_codes_for_bypasses_and_allowed_cmds() -> TestResult {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("braces.toml"), "schema_version = \"2.0\"\n")?;

    // Direct governance flags, direct git object leaks, secrets, and explicit write-denied paths exit 2 (Block).
    for blocked in [
        "git commit --no-verify -m x",
        "rm -f braces.toml",
        "cat tests/secret.rs",
        "cat .env",
    ] {
        let out = run_pre_tool_hook(dir.path(), blocked)?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "`braces hook pre-tool` must exit with code 2 (Block) for `{blocked}`: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Kernel v2: arbitrary / obfuscated shell commands for blind roles are rewritten via
    // `hookSpecificOutput.updatedInput.command` into OS kernel Seatbelt (`braces sandbox run --role worker`).
    for wrapped in [
        r#"env -S "rm -f braces.toml""#,
        r#"find crates/braces-ir/src -name "*.rs""#,
    ] {
        let out = run_pre_tool_hook(dir.path(), wrapped)?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "`braces hook pre-tool` must exit with code 0 and wrap into sandbox for `{wrapped}`: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)?;
        let rewritten = parsed
            .pointer("/hookSpecificOutput/updatedInput/command")
            .and_then(serde_json::Value::as_str)
            .ok_or("expected updatedInput.command sandbox wrapper")?;
        assert!(
            rewritten.starts_with("braces sandbox run --role worker -- /bin/sh -c "),
            "expected OS sandbox wrapper, got: {rewritten}"
        );
    }
    Ok(())
}
