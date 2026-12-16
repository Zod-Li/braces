use std::process::Command;

type TestResult = Result<(), Box<dyn std::error::Error>>;

// ============================================================================
// S23 — Strict read-only inspection kernel: `braces codemod` permanently removed
// ============================================================================

#[test]
fn round27_s23_cli_help_omits_codemod_and_codemod_subcommand_fails_closed() -> TestResult {
    let bin = env!("CARGO_BIN_EXE_braces");

    let help = Command::new(bin)
        .env_remove("BRACES_AGENT_CONTEXT")
        .arg("--help")
        .output()?;
    assert!(
        help.status.success(),
        "`braces --help` must succeed: {}",
        String::from_utf8_lossy(&help.stderr)
    );
    let help_stdout = String::from_utf8_lossy(&help.stdout);
    let help_stderr = String::from_utf8_lossy(&help.stderr);
    assert!(
        !help_stdout.contains("codemod") && !help_stderr.contains("codemod"),
        "`braces --help` must NOT expose removed `codemod` subcommand:\nstdout:\n{help_stdout}\nstderr:\n{help_stderr}"
    );

    let codemod_bare = Command::new(bin)
        .env_remove("BRACES_AGENT_CONTEXT")
        .arg("codemod")
        .output()?;
    assert!(
        !codemod_bare.status.success(),
        "`braces codemod` must exit with non-zero status code"
    );

    let codemod_help = Command::new(bin)
        .env_remove("BRACES_AGENT_CONTEXT")
        .args(["codemod", "--help"])
        .output()?;
    assert!(
        !codemod_help.status.success(),
        "`braces codemod --help` must exit with non-zero status code"
    );
    Ok(())
}
