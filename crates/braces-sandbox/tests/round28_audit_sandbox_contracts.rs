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
// S29 — Kernel v2 PreTool pre-flight guard + OS kernel sandbox wrapping
// ============================================================================

#[test]
fn round28_s29_pre_tool_shell_guard_blocks_explicit_and_wraps_dynamic_for_worker() -> TestResult {
    let dir = tempfile::tempdir()?;
    let manifest = BracesManifest::default().resolved();

    let blocked_commands = [
        "env FOO=1 rm -f braces.toml",
        "command rm -f braces.toml",
        "nohup rm -f braces.toml",
        "nice -n 10 rm -f braces.toml",
        "timeout 5 rm -f braces.toml",
        "exec rm -f braces.toml",
        "sed -i 's/a/b/' braces.toml",
        "sed -Ei 's/a/b/' crates/braces-ir/tests/ir_contracts.rs",
        "perl -pi -e 's/a/b/' braces.toml",
        "cat < crates/braces-ir/tests/ir_contracts.rs",
        "git commit --no-verify -m wip",
        "cat .env",
    ];
    for cmd in blocked_commands {
        let dec = eval_bash_pre_tool(dir.path(), &manifest, cmd)?;
        assert_eq!(
            dec.outcome,
            HookOutcome::Block,
            "worker Bash command MUST be blocked pre-flight: `{cmd}`"
        );
    }

    // Kernel v2 delegates obfuscated/subshell/inline-script isolation to OS Seatbelt via `overwrite_command`.
    let kernel_wrapped_commands = [
        r#"env -S "rm -f braces.toml""#,
        "sh -c 'rm -f braces.toml'",
        r#"python3 -c 'from pathlib import Path; Path("braces.toml").write_text("x")'"#,
    ];
    for cmd in kernel_wrapped_commands {
        let dec = eval_bash_pre_tool(dir.path(), &manifest, cmd)?;
        assert_eq!(dec.outcome, HookOutcome::Allow);
        assert!(
            dec.overwrite_command
                .as_deref()
                .is_some_and(|w| w.starts_with("braces sandbox run --role worker -- /bin/sh -c ")),
            "dynamic/subshell command MUST be wrapped in OS kernel sandbox: `{cmd}`, got {dec:?}"
        );
    }
    Ok(())
}

#[test]
fn round28_s29_pre_tool_shell_guard_zero_false_positives_for_allowed_worker_paths() -> TestResult {
    let dir = tempfile::tempdir()?;
    let manifest = BracesManifest::default().resolved();

    let allowed_commands = [
        r#"sed -i "s/foo/bar/" crates/braces-ir/src/lib.rs"#,
        r#"find crates/braces-ir/src -name "*.rs""#,
    ];

    for cmd in allowed_commands {
        let dec = eval_bash_pre_tool(dir.path(), &manifest, cmd)?;
        assert_eq!(
            dec.outcome,
            HookOutcome::Allow,
            "safe worker Bash command on src/ MUST NOT false-positive: `{cmd}`"
        );
    }
    Ok(())
}
