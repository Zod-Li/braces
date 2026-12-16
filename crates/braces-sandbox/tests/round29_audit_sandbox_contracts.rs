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
// S36 — tree-sitter-bash AST PreTool shell guard: bypass resistance & zero FP
// ============================================================================

#[test]
fn round29_s36_bash_ast_shell_guard_blocks_all_bypass_families() -> TestResult {
    let dir = tempfile::tempdir()?;
    let manifest = BracesManifest::default().resolved();

    let blocked_commands = [
        // Prefix / standalone / multi-FD / read-write / heredoc nested redirects
        "> braces.toml",
        ">braces.toml",
        "> braces.toml echo hi",
        "<crates/braces-ir/tests/ir_contracts.rs cat",
        "exec 3> braces.toml",
        "exec <> braces.toml",
        "echo hi 3>braces.toml",
        "cat <<EOF > braces.toml\nhi\nEOF",
        "cat <<EOF\n$(rm braces.toml)\nEOF",
        // Repo root & protected subtree destructive writes
        "rm -rf .",
        "rm -rf .git",
        "rm -rf config",
        "find . -delete",
        // Quoted / concatenated governance decoding
        r#"braces "guard" "accept""#,
        r#"braces ratchet "init""#,
        r#"git commit "-n" -m x"#,
        r#"git "commit" -n -m x"#,
        r#"git commit --no-ver"i"fy -m x"#,
        "env -u BRACES_AGENT_CONTEXT braces check",
        "env --unset=BRACES_AGENT_CONTEXT braces check",
        "env -i braces check",
        r#"unset "BRACES_AGENT_CONTEXT""#,
        r#"sh "-c" "rm braces.toml""#,
        r#"sh +e -c "rm braces.toml""#,
        r#"sed "-i" "s/a/b/" braces.toml"#,
        r#"perl "-pi" -e "" braces.toml"#,
        r#"gawk "-i" inplace "{print}" braces.toml"#,
        // Stateful cwd tracking & builtin/command wrappers
        "cd .git/hooks && rm pre-commit",
        "env -C .git/hooks rm pre-commit",
        "cd config && rm braces_fingerprints.json",
        "env -C config rm braces_fingerprints.json",
        "builtin cd .git/hooks && rm pre-commit",
        "command cd .git/hooks && rm pre-commit",
        // Local variable expansion & unbound dynamic fail-closed
        r#"F=braces.toml; rm -f "$F""#,
        "rm -f $UNBOUND_TARGET",
        "$UNBOUND_CMD braces.toml",
        r#"for f in braces.toml; do rm -f "$f"; done"#,
        // Stdin heredoc / herestring / piped script penetration
        "python3 - <<'PY'\nopen(\"braces.toml\", \"w\").write(\"x\")\nPY",
        "sh <<'SH'\nrm -f braces.toml\nSH",
        r#"bash <<< "rm -f braces.toml""#,
        r#"echo "rm -f braces.toml" | sh"#,
        r#"echo 'open("braces.toml", "w")' | python3"#,
    ];

    for cmd in blocked_commands {
        let outcome = eval_bash_pre_tool(dir.path(), &manifest, cmd)?;
        assert_eq!(
            outcome,
            HookOutcome::Block,
            "worker Bash bypass MUST be blocked by S36 AST shell guard: `{cmd}`"
        );
    }
    Ok(())
}

#[test]
fn round29_s36_bash_ast_shell_guard_zero_false_positives() -> TestResult {
    let dir = tempfile::tempdir()?;
    let manifest = BracesManifest::default().resolved();

    let allowed_commands = [
        "cargo test --workspace 2>&1",
        "echo ok >/dev/null 2>&1",
        "git status .",
        "(cd crates/braces-ir/src && ls)",
        r#"sed -i "s/tests/specs/" crates/braces-ir/src/lib.rs"#,
        r#"find crates/braces-ir/src -name "*.rs""#,
    ];

    for cmd in allowed_commands {
        let outcome = eval_bash_pre_tool(dir.path(), &manifest, cmd)?;
        assert_eq!(
            outcome,
            HookOutcome::Allow,
            "safe worker Bash command MUST NOT false-positive: `{cmd}`"
        );
    }
    Ok(())
}
