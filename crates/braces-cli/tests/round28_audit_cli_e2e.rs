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

    // Direct governance flags, direct git object leaks, secrets, and explicit write-denied paths
    // (including quoted/wrapped forms containing explicit protected tokens) exit 2 (Block).
    for blocked in [
        "git commit --no-verify -m x",
        "rm -f braces.toml",
        "cat tests/secret.rs",
        "cat .env",
        r#"env -S "rm -f braces.toml""#,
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

    // ADR-0003: benign / non-explicit shell commands exit 0 without nesting `braces sandbox run`
    // in `updatedInput.command` (Agent-native sandbox stays active without macOS Seatbelt nesting).
    for allowed in [
        r#"python3 -c 'p = "bra" + "ces.toml"; print(p)'"#,
        r#"find crates/braces-ir/src -name "*.rs""#,
    ] {
        let out = run_pre_tool_hook(dir.path(), allowed)?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "`braces hook pre-tool` must exit with code 0 for `{allowed}`: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout_trimmed = String::from_utf8_lossy(&out.stdout);
        if !stdout_trimmed.trim().is_empty() {
            let parsed: serde_json::Value = serde_json::from_str(stdout_trimmed.trim())?;
            assert!(
                parsed
                    .pointer("/hookSpecificOutput/updatedInput/command")
                    .is_none(),
                "ADR-0003: PreTool must NOT emit updatedInput.command sandbox wrapper: {parsed}"
            );
        }
    }
    Ok(())
}
