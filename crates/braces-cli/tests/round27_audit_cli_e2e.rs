use std::process::Command;

type TestResult = Result<(), Box<dyn std::error::Error>>;

// ============================================================================
// M4 — Explicit transactional `braces codemod apply` subcommand contract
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
    assert!(
        help_stdout.contains("codemod"),
        "M4 `braces --help` must expose explicit `codemod` subcommand:\nstdout:\n{help_stdout}"
    );

    let codemod_bare = Command::new(bin)
        .env_remove("BRACES_AGENT_CONTEXT")
        .arg("codemod")
        .output()?;
    assert!(
        !codemod_bare.status.success(),
        "bare `braces codemod` without subcommand must fail closed"
    );

    let codemod_apply_help = Command::new(bin)
        .env_remove("BRACES_AGENT_CONTEXT")
        .args(["codemod", "apply", "--help"])
        .output()?;
    assert!(
        codemod_apply_help.status.success()
            && String::from_utf8_lossy(&codemod_apply_help.stdout).contains("--tx-mode"),
        "`braces codemod apply --help` must succeed and document --tx-mode"
    );

    let codemod_missing_spec = Command::new(bin)
        .env_remove("BRACES_AGENT_CONTEXT")
        .args(["codemod", "apply"])
        .output()?;
    assert!(
        !codemod_missing_spec.status.success(),
        "`braces codemod apply` without required --spec must fail closed"
    );
    Ok(())
}
