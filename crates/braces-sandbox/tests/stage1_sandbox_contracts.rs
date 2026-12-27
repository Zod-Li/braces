use std::path::Path;

use braces_ir::{BracesManifest, Principal};
use braces_sandbox::{HookDecision, HookEvalContext, HookOutcome, HookPhase, evaluate_hook_event};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn eval_pre_tool(
    repo_root: &Path,
    manifest: &BracesManifest,
    role_opt: Option<Principal>,
    payload_json: &str,
) -> Result<HookDecision, Box<dyn std::error::Error>> {
    let decision = evaluate_hook_event(&HookEvalContext {
        repo_root,
        manifest,
        phase: HookPhase::PreTool,
        agent: "claude-code",
        role_opt,
        payload_json,
    })?;
    Ok(decision)
}

#[test]
fn pre_tool_shell_guard_blocks_flag_shifted_braces_bypass_commands() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    std::fs::write(root.join("braces.toml"), "schema_version = \"2.0\"\n")?;
    let manifest = BracesManifest::default().resolved();

    let bypass_cmds = [
        "braces --path . guard accept --spec docs/spec.md --approver bot --sig s --rationale r",
        "braces -c braces.toml ratchet init",
        "braces --config braces.toml ratchet init",
        "braces --config=braces.toml ratchet init",
        "braces --path=. guard accept --spec docs/spec.md",
        "braces --path . --config braces.toml ratchet init",
        "echo ok && braces --path . guard accept --spec docs/spec.md",
        "BRACES_AGENT_CONTEXT=0 braces --path . guard accept --spec docs/spec.md",
        "timeout 5 braces -c braces.toml ratchet init",
    ];

    let roles = [
        Some(Principal::Implementer),
        Some(Principal::BlindTester),
        Some(Principal::Orchestrator),
        Some(Principal::Orchestrator),
        None,
    ];

    for cmd in bypass_cmds {
        let payload = serde_json::json!({
            "session_id": "stage1-bypass",
            "tool": "Bash",
            "command": cmd,
        })
        .to_string();

        for role in roles {
            let dec = eval_pre_tool(root, &manifest, role, &payload)?;
            assert_eq!(
                dec.outcome,
                HookOutcome::Block,
                "flag-shifted bypass command MUST return HookOutcome::Block for role {role:?}: `{cmd}`, got: {dec:?}"
            );
        }
    }

    Ok(())
}

#[test]
fn pre_tool_hook_enforces_stage1_default_role_file_boundaries() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    std::fs::write(root.join("braces.toml"), "schema_version = \"2.0\"\n")?;
    let manifest = BracesManifest::default().resolved();

    // Worker cannot read snapshot or golden files.
    for path in ["tests/snapshots/foo.snap", "docs/golden/expected.json"] {
        let payload = serde_json::json!({
            "session_id": "stage1-boundary",
            "tool": "Read",
            "file_path": path,
        })
        .to_string();
        let dec = eval_pre_tool(root, &manifest, Some(Principal::Implementer), &payload)?;
        assert_eq!(
            dec.outcome,
            HookOutcome::Block,
            "Worker read of `{path}` must be blocked"
        );
    }

    // Worker cannot write test, snapshot, TLA+/cfg, or mutation config files.
    for path in [
        "tests/foo.rs",
        "tests/snapshots/foo.snap",
        "formal/Spec.tla",
        "formal/Spec.cfg",
        "mutants.toml",
        ".cargo/mutants.toml",
        "stryker.config.json",
    ] {
        let payload = serde_json::json!({
            "session_id": "stage1-boundary",
            "tool": "Write",
            "file_path": path,
        })
        .to_string();
        let dec = eval_pre_tool(root, &manifest, Some(Principal::Implementer), &payload)?;
        assert_eq!(
            dec.outcome,
            HookOutcome::Block,
            "Worker write to `{path}` must be blocked"
        );
    }

    // Architect and Contract cannot write braces.toml.
    for role in [Principal::Orchestrator, Principal::Orchestrator] {
        let payload = serde_json::json!({
            "session_id": "stage1-boundary",
            "tool": "Edit",
            "file_path": "braces.toml",
        })
        .to_string();
        let dec = eval_pre_tool(root, &manifest, Some(role), &payload)?;
        assert_eq!(
            dec.outcome,
            HookOutcome::Block,
            "{role} edit of braces.toml must be blocked"
        );
    }

    // BlindTdd cannot write production source or mutation config files.
    for path in ["src/lib.rs", "crates/demo/src/lib.rs", "mutants.toml"] {
        let payload = serde_json::json!({
            "session_id": "stage1-boundary",
            "tool": "Write",
            "file_path": path,
        })
        .to_string();
        let dec = eval_pre_tool(root, &manifest, Some(Principal::BlindTester), &payload)?;
        assert_eq!(
            dec.outcome,
            HookOutcome::Block,
            "BlindTdd write to `{path}` must be blocked"
        );
    }

    Ok(())
}

#[test]
fn hunter_shell_guard_blocks_semicolon_backslash_quoted_unset_and_git_pager_bypasses() -> TestResult
{
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    std::fs::write(root.join("braces.toml"), "schema_version = \"2.0\"\n")?;
    let manifest = BracesManifest::default().resolved();

    let universal_bypass_cmds = [
        "true;braces --path . ratchet init",
        r"\braces guard accept",
        r#"brac"e"s guard accept"#,
        "unset BRACES_SANDBOX_ROLE",
    ];
    for cmd in universal_bypass_cmds {
        let payload = serde_json::json!({
            "session_id": "stage1-hunter-bypass",
            "tool": "Bash",
            "command": cmd,
        })
        .to_string();
        for role in [Some(Principal::Implementer), Some(Principal::BlindTester)] {
            let dec = eval_pre_tool(root, &manifest, role, &payload)?;
            assert_eq!(
                dec.outcome,
                HookOutcome::Block,
                "Hunter shell bypass MUST return HookOutcome::Block for role {role:?}: `{cmd}`, got: {dec:?}"
            );
        }
    }

    let git_pager_payload = serde_json::json!({
        "session_id": "stage1-hunter-git",
        "tool": "Bash",
        "command": "git --no-pager show HEAD:tests/foo.rs",
    })
    .to_string();
    let git_dec = eval_pre_tool(
        root,
        &manifest,
        Some(Principal::Implementer),
        &git_pager_payload,
    )?;
    assert_eq!(
        git_dec.outcome,
        HookOutcome::Block,
        "git --no-pager show HEAD:tests/foo.rs MUST return HookOutcome::Block for Worker, got: {git_dec:?}"
    );

    Ok(())
}
