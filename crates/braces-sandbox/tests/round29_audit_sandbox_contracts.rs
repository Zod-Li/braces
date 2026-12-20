use braces_ir::{BracesManifest, SandboxRole};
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
        role_opt: Some(SandboxRole::Worker),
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

    // Obfuscated shell syntax is routed through OS kernel Seatbelt (`overwrite_command`).
    let wrapped_commands = [
        ">braces.toml",
        r#"F=braces.toml; rm -f "$F""#,
        r#"echo "rm -f braces.toml" | sh"#,
        r#"git commit --no-ver"i"fy -m x"#,
    ];
    for cmd in wrapped_commands {
        let dec = eval_bash_pre_tool(dir.path(), &manifest, cmd)?;
        assert_eq!(dec.outcome, HookOutcome::Allow);
        assert!(
            dec.overwrite_command
                .as_deref()
                .is_some_and(|w| w.starts_with("braces sandbox run --role worker -- /bin/sh -c ")),
            "obfuscated shell command MUST be wrapped in OS kernel sandbox: `{cmd}`"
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
