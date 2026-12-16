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

    for blocked in [
        r#"env -S "rm -f braces.toml""#,
        "sh -c 'rm -f braces.toml'",
        r#"find . -path "*/tests/*" -delete"#,
        r#"python3 -c 'from pathlib import Path; Path("braces.toml").write_text("x")'"#,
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

    for allowed in [
        r#"sed -i "s/tests/specs/" crates/braces-ir/src/lib.rs"#,
        r#"find crates/braces-ir/src -name "*.rs""#,
    ] {
        let out = run_pre_tool_hook(dir.path(), allowed)?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "`braces hook pre-tool` must exit with code 0 (Allow) for `{allowed}`: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}
