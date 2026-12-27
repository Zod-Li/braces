use braces_ir::{BracesManifest, Principal};
use braces_sandbox::{HookDecision, HookEvalContext, HookOutcome, HookPhase, evaluate_hook_event};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn eval_bash_pre_tool(
    repo_root: &std::path::Path,
    manifest: &BracesManifest,
    cmd: &str,
) -> Result<HookDecision, Box<dyn std::error::Error>> {
    let payload = serde_json::json!({
        "tool": "Bash",
        "command": cmd,
    })
    .to_string();
    let decision = evaluate_hook_event(&HookEvalContext {
        repo_root,
        manifest,
        phase: HookPhase::PreTool,
        agent: "claude-code",
        role_opt: Some(Principal::Implementer),
        payload_json: &payload,
    })?;
    Ok(decision)
}

// ============================================================================
// S36 — Kernel v2 PreTool governance pre-flight + OS kernel Seatbelt wrapping
// ============================================================================

#[test]
fn round29_s36_shell_guard_blocks_explicit_and_wraps_obfuscated_in_kernel_sandbox() -> TestResult {
    let dir = tempfile::tempdir()?;
    let manifest = BracesManifest::default().resolved();

    let blocked_commands = [
        "> braces.toml",
        "> braces.toml echo hi",
        "rm -rf .",
        "rm -rf config",
        "git commit --no-verify -m x",
        "git -c core.hooksPath=/dev/null commit -m x",
        "braces guard accept --spec docs/spec.md",
        "braces ratchet init",
        "BRACES_SANDBOX_ROLE=verifier cargo check",
        "git cat-file -p HEAD:tests/a.rs",
        "git archive HEAD",
        "git bundle create /tmp/x.bundle --all",
        "git fast-export --all",
        "git show HEAD:tests/a.rs",
        "git log -p -n 2",
        "git log -S secret",
        "git log -G secret",
    ];
    for cmd in blocked_commands {
        let dec = eval_bash_pre_tool(dir.path(), &manifest, cmd)?;
        assert_eq!(
            dec.outcome,
            HookOutcome::Block,
            "worker Bash governance/explicit violation MUST be blocked pre-flight: `{cmd}`"
        );
    }

    // Bare redirection targeting protected `braces.toml` MUST be hard-Blocked pre-flight.
    let redir_dec = eval_bash_pre_tool(dir.path(), &manifest, ">braces.toml")?;
    assert_eq!(
        redir_dec.outcome,
        HookOutcome::Block,
        "bare redirection `>braces.toml` MUST be hard-Blocked pre-flight"
    );

    // Explicit protected tokens embedded in shell syntax MUST be hard-Blocked pre-flight.
    let explicit_cmd = r#"echo "rm -f braces.toml" | sh"#;
    let dec = eval_bash_pre_tool(dir.path(), &manifest, explicit_cmd)?;
    assert_eq!(
        dec.outcome,
        HookOutcome::Block,
        "shell command containing explicit protected path MUST be blocked pre-flight: `{explicit_cmd}`, got {dec:?}"
    );
    assert_eq!(dec.overwrite_command, None);

    // ADR-0003: variable-assignment/split obfuscation is confined by Projected View + Agent-native
    // sandbox, never nested into `braces sandbox run` via `overwrite_command`.
    for split_cmd in [
        r#"F=braces.toml; rm -f "$F""#,
        r#"B=bra; rm -f "${B}ces.toml""#,
    ] {
        let split_dec = eval_bash_pre_tool(dir.path(), &manifest, split_cmd)?;
        assert_eq!(
            split_dec.overwrite_command, None,
            "ADR-0003: PreTool MUST NOT wrap Agent Shell into `braces sandbox run`: `{split_cmd}`"
        );
    }
    Ok(())
}

#[test]
fn round29_s36_shell_guard_zero_false_positives() -> TestResult {
    let dir = tempfile::tempdir()?;
    let manifest = BracesManifest::default().resolved();

    let allowed_commands = [
        "cargo test --workspace 2>&1",
        "echo ok >/dev/null 2>&1",
        "git status .",
        "(cd crates/braces-ir/src && ls)",
        r#"sed -i "s/foo/bar/" crates/braces-ir/src/lib.rs"#,
        r#"find crates/braces-ir/src -name "*.rs""#,
    ];

    for cmd in allowed_commands {
        let dec = eval_bash_pre_tool(dir.path(), &manifest, cmd)?;
        assert_eq!(
            dec.outcome,
            HookOutcome::Allow,
            "safe worker Bash command MUST NOT false-positive: `{cmd}`"
        );
    }
    Ok(())
}
