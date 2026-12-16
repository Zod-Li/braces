use braces_ir::{BracesManifest, SandboxRole};
use braces_sandbox::{HookEvalContext, HookOutcome, HookPhase, evaluate_hook_event};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn eval_bash_pre_tool(
    repo_root: &std::path::Path,
    manifest: &BracesManifest,
    cmd: &str,
) -> Result<HookOutcome, Box<dyn std::error::Error>> {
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
    Ok(decision.outcome)
}

// ============================================================================
// S29 — Zero-trust PreTool shell guard bypass resistance & zero false positives
// ============================================================================

#[test]
fn round28_s29_pre_tool_shell_guard_blocks_all_bypass_vectors_for_worker() -> TestResult {
    let dir = tempfile::tempdir()?;
    let manifest = BracesManifest::default().resolved();

    let blocked_commands = [
        // Command wrapper stripping
        "env FOO=1 rm -f braces.toml",
        "command rm -f braces.toml",
        "nohup rm -f braces.toml",
        "nice -n 10 rm -f braces.toml",
        "timeout 5 rm -f braces.toml",
        "exec rm -f braces.toml",
        r#"env -S "rm -f braces.toml""#,
        // Subshell & command group penetration
        "sh -c 'rm -f braces.toml'",
        r#"bash -lc "rm -f braces.toml""#,
        r#"sh -c "rm -f \"braces.toml\"""#,
        r#"eval "rm -f braces.toml""#,
        "(rm -f braces.toml)",
        "{ rm -f braces.toml; }",
        "! rm -f braces.toml",
        // POSIX backslash / quote word decoding
        r"\rm -f braces.toml",
        r#"r"m" -f braces.toml"#,
        // In-place editors, redirects, and pipeline tools
        "sed -i 's/a/b/' braces.toml",
        "sed -Ei 's/a/b/' crates/braces-ir/tests/ir_contracts.rs",
        "perl -pi -e 's/a/b/' braces.toml",
        r#"ruby -i -pe 'gsub(/a/, "b")' braces.toml"#,
        "awk -i inplace '{print}' braces.toml",
        "install -m 644 /dev/null braces.toml",
        "patch braces.toml < diff.patch",
        "xargs rm -f <<< braces.toml",
        "xargs -a crates/braces-ir/tests/ir_contracts.rs echo",
        "cat < crates/braces-ir/tests/ir_contracts.rs",
        // `find` destructive actions & restricted path probing
        r#"find . -path "*/tests/*" -delete"#,
        r#"find crates -name "contracts.rs" -delete"#,
        r#"find . -name "braces.toml" -exec rm -f {} \;"#,
        // Inline script write hints
        r#"python3 -c 'from pathlib import Path; Path("braces.toml").write_text("x")'"#,
    ];

    for cmd in blocked_commands {
        let outcome = eval_bash_pre_tool(dir.path(), &manifest, cmd)?;
        assert_eq!(
            outcome,
            HookOutcome::Block,
            "worker Bash command MUST be blocked by S29 shell guard: `{cmd}`"
        );
    }
    Ok(())
}

#[test]
fn round28_s29_pre_tool_shell_guard_zero_false_positives_for_allowed_worker_paths() -> TestResult {
    let dir = tempfile::tempdir()?;
    let manifest = BracesManifest::default().resolved();

    let allowed_commands = [
        r#"sed -i "s/tests/specs/" crates/braces-ir/src/lib.rs"#,
        r#"find crates/braces-ir/src -name "*.rs""#,
    ];

    for cmd in allowed_commands {
        let outcome = eval_bash_pre_tool(dir.path(), &manifest, cmd)?;
        assert_eq!(
            outcome,
            HookOutcome::Allow,
            "safe worker Bash command on src/ MUST NOT false-positive: `{cmd}`"
        );
    }
    Ok(())
}
