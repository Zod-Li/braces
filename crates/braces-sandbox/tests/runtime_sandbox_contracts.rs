use std::collections::BTreeSet;
use std::path::Path;

use braces_ir::{BracesManifest, ProfileKind, SandboxMode, Principal};
use braces_sandbox::{
    GeneratedAgentFile, HookDecision, HookEvalContext, HookOutcome, HookPhase, StopLoopAction,
    SyncWriteMode, builtin_mcp_tools, check_and_record_stop_failure, classify_stop_payload,
    clear_stop_failure_state, evaluate_hook_event, extract_edited_rel_path,
    extract_workspace_root_hint, render_hook_wire_response, resolve_effective_hook_role,
    sync_agent_configs,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const EXPECTED_SKILLS: [&str; 5] = [
    "blind-tdd",
    "code-review",
    "retro-learn",
    "tla-model-check",
    "zen-architecture",
];

fn all_agents_manifest() -> Result<BracesManifest, Box<dyn std::error::Error>> {
    let manifest = BracesManifest::parse_toml(
        r#"schema_version = "2.0"

[project]
name = "zero-trust-demo"
agents = ["claude-code", "antigravity", "cursor", "codex", "opencode"]
"#,
    )?
    .resolved();
    Ok(manifest)
}

fn find_file<'a>(
    files: &'a [GeneratedAgentFile],
    rel_path: &str,
) -> Result<&'a GeneratedAgentFile, Box<dyn std::error::Error>> {
    files
        .iter()
        .find(|f| f.rel_path == rel_path)
        .ok_or_else(|| format!("missing generated file {rel_path}").into())
}

fn eval_pre_tool(
    root: &Path,
    manifest: &BracesManifest,
    agent: &str,
    role: Option<Principal>,
    payload: &str,
) -> Result<HookOutcome, Box<dyn std::error::Error>> {
    let decision = evaluate_hook_event(&HookEvalContext {
        repo_root: root,
        manifest,
        phase: HookPhase::PreTool,
        agent,
        role_opt: role,
        payload_json: payload,
    })?;
    Ok(decision.outcome)
}

#[test]
fn sync_agent_configs_emits_claude_antigravity_and_cursor_native_runtimes() -> TestResult {
    let dir = tempfile::tempdir()?;
    let manifest = all_agents_manifest()?;
    let files = sync_agent_configs(dir.path(), &manifest, SyncWriteMode::DryRun)?;

    // Claude Code settings + 5 skills.
    let claude_json: serde_json::Value =
        serde_json::from_str(&find_file(&files, ".claude/settings.json")?.content)?;
    assert!(claude_json.pointer("/hooks/PreToolUse").is_some());
    assert!(claude_json.pointer("/hooks/Stop").is_some());
    assert!(claude_json.pointer("/mcpServers/braces").is_some());
    let post_tool = serde_json::to_string(
        claude_json
            .pointer("/hooks/PostToolUse")
            .ok_or("missing claude PostToolUse")?,
    )?;
    assert!(post_tool.contains("Write|Edit|MultiEdit|NotebookEdit"));

    // Antigravity hooks + plugin + mcp.
    let agy_json: serde_json::Value =
        serde_json::from_str(&find_file(&files, ".agents/hooks.json")?.content)?;
    assert_eq!(
        agy_json
            .pointer("/braces/PreToolUse/0/matcher")
            .and_then(serde_json::Value::as_str),
        Some("*")
    );
    assert!(agy_json.pointer("/braces/PostToolUse").is_some());
    let agy_stop = serde_json::to_string(
        agy_json
            .pointer("/braces/Stop")
            .ok_or("missing antigravity Stop")?,
    )?;
    assert!(agy_stop.contains("braces hook stop --agent antigravity"));
    assert!(find_file(&files, ".agents/plugins/braces/plugin.json").is_ok());
    assert!(find_file(&files, ".agents/plugins/braces/mcp_config.json").is_ok());

    // Cursor hooks + mcp.
    let cursor_json: serde_json::Value =
        serde_json::from_str(&find_file(&files, ".cursor/hooks.json")?.content)?;
    assert_eq!(
        cursor_json
            .get("version")
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );
    for key in [
        "/hooks/beforeReadFile",
        "/hooks/beforeShellExecution",
        "/hooks/beforeMCPExecution",
        "/hooks/afterFileEdit",
        "/hooks/stop",
    ] {
        assert!(cursor_json.pointer(key).is_some(), "missing cursor {key}");
    }
    let cursor_raw = serde_json::to_string(&cursor_json)?;
    assert!(cursor_raw.contains("\"failClosed\":true"));
    assert!(find_file(&files, ".cursor/mcp.json").is_ok());

    Ok(())
}

#[test]
fn sync_agent_configs_deduplicates_shared_skills_and_emits_git_hook() -> TestResult {
    let dir = tempfile::tempdir()?;
    let manifest = all_agents_manifest()?;
    let files = sync_agent_configs(dir.path(), &manifest, SyncWriteMode::DryRun)?;

    assert!(find_file(&files, ".codex/config.toml").is_ok());
    assert!(find_file(&files, "opencode.json").is_ok());

    let mut seen_paths = BTreeSet::new();
    for file in &files {
        assert!(
            seen_paths.insert(file.rel_path.clone()),
            "duplicate generated path: {}",
            file.rel_path
        );
    }

    for skill in EXPECTED_SKILLS {
        assert!(find_file(&files, &format!(".claude/skills/{skill}/SKILL.md")).is_ok());
        assert!(find_file(&files, &format!(".agents/skills/{skill}/SKILL.md")).is_ok());
    }

    let git_hook = find_file(&files, ".githooks/pre-commit")?;
    assert_eq!(git_hook.agent, "git");
    assert!(git_hook.executable);
    assert!(git_hook.content.contains("exec braces gate --path ."));

    Ok(())
}

#[test]
fn sync_agent_configs_installs_executable_git_hook_and_preserves_custom_hook() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    std::fs::create_dir_all(root.join(".git/hooks"))?;
    let manifest = all_agents_manifest()?;

    sync_agent_configs(root, &manifest, SyncWriteMode::Apply)?;

    let installed = root.join(".git/hooks/pre-commit");
    assert!(installed.exists(), ".git/hooks/pre-commit must be installed");
    let content = std::fs::read_to_string(&installed)?;
    assert!(content.contains("braces gate"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&installed)?.permissions().mode();
        assert_ne!(mode & 0o111, 0, ".git/hooks/pre-commit must be executable");
        let githook_mode = std::fs::metadata(root.join(".githooks/pre-commit"))?
            .permissions()
            .mode();
        assert_ne!(
            githook_mode & 0o111,
            0,
            ".githooks/pre-commit must be executable"
        );
    }

    // Existing custom non-braces hook must never be overwritten.
    let custom = "#!/bin/sh\necho custom-user-hook\n";
    std::fs::write(&installed, custom)?;
    sync_agent_configs(root, &manifest, SyncWriteMode::Apply)?;
    assert_eq!(std::fs::read_to_string(&installed)?, custom);

    Ok(())
}

#[test]
fn resolve_effective_hook_role_respects_cli_env_and_manifest_precedence() {
    let mut manifest = BracesManifest::default().resolved();
    manifest.project.profiles = vec![ProfileKind::BlindTdd];
    manifest.sandbox.mode = SandboxMode::KernelEnforced;
    manifest.sandbox.default_hook_role = None;

    assert_eq!(
        resolve_effective_hook_role(&manifest, Some(Principal::Orchestrator), Some("worker")),
        Some(Principal::Orchestrator)
    );
    assert_eq!(
        resolve_effective_hook_role(&manifest, None, Some("blind-tdd")),
        Some(Principal::BlindTester)
    );
    assert_eq!(
        resolve_effective_hook_role(&manifest, None, None),
        Some(Principal::Implementer)
    );

    manifest.sandbox.mode = SandboxMode::Disabled;
    assert_eq!(resolve_effective_hook_role(&manifest, None, None), None);
}

#[test]
fn evaluate_hook_event_blocks_antigravity_tool_call_reads() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    std::fs::create_dir_all(root.join("tests"))?;
    let manifest = BracesManifest::default().resolved();
    let root_str = root.to_str().ok_or("non-utf8 path")?;

    let agy_view_file = format!(
        r#"{{"workspacePaths":["{root_str}"],"toolCall":{{"name":"view_file","args":{{"AbsolutePath":"{root_str}/tests/secret.rs"}}}}}}"#
    );
    assert_eq!(
        extract_workspace_root_hint(&agy_view_file),
        Some(root.to_path_buf())
    );
    assert_eq!(
        eval_pre_tool(
            root,
            &manifest,
            "antigravity",
            Some(Principal::Implementer),
            &agy_view_file,
        )?,
        HookOutcome::Block,
        "Antigravity view_file on tests/secret.rs must be blocked for Worker"
    );

    let agy_read_file = format!(
        r#"{{"workspacePaths":["{root_str}"],"toolCall":{{"name":"read_file","args":{{"Path":"{root_str}/tests/secret.rs"}}}}}}"#
    );
    assert_eq!(
        eval_pre_tool(
            root,
            &manifest,
            "antigravity",
            Some(Principal::Implementer),
            &agy_read_file,
        )?,
        HookOutcome::Block,
        "Antigravity read_file on tests/secret.rs must be blocked for Worker"
    );

    Ok(())
}

#[test]
fn extract_edited_rel_path_supports_antigravity_write_tools() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();

    let agy_write_path = r#"{"toolCall":{"name":"write_file","args":{"Path":"src/domain.rs"}}}"#;
    assert_eq!(
        extract_edited_rel_path(root, agy_write_path),
        Some("src/domain.rs".to_owned()),
        "Antigravity write_file Path must be extracted"
    );

    let agy_write_target_file =
        r#"{"toolCall":{"name":"write_to_file","args":{"TargetFile":"src/domain.rs"}}}"#;
    assert_eq!(
        extract_edited_rel_path(root, agy_write_target_file),
        Some("src/domain.rs".to_owned()),
        "Antigravity write_to_file TargetFile must be extracted"
    );

    Ok(())
}

#[test]
fn evaluate_hook_event_blocks_claude_traversal_and_cursor_directory_reads() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    std::fs::create_dir_all(root.join("src"))?;
    std::fs::create_dir_all(root.join("tests"))?;
    let manifest = BracesManifest::default().resolved();
    let root_str = root.to_str().ok_or("non-utf8 path")?;

    let claude_rel_traversal =
        r#"{"tool_name":"Read","tool_input":{"file_path":"src/../tests/secret.rs"}}"#;
    assert_eq!(
        eval_pre_tool(
            root,
            &manifest,
            "claude-code",
            Some(Principal::Implementer),
            claude_rel_traversal,
        )?,
        HookOutcome::Block,
        "relative traversal src/../tests/secret.rs must be blocked"
    );
    let claude_abs_traversal = format!(
        r#"{{"tool_name":"Read","tool_input":{{"file_path":"{root_str}/src/../tests/secret.rs"}}}}"#
    );
    assert_eq!(
        eval_pre_tool(
            root,
            &manifest,
            "claude-code",
            Some(Principal::Implementer),
            &claude_abs_traversal,
        )?,
        HookOutcome::Block,
        "absolute traversal <root>/src/../tests/secret.rs must be blocked"
    );

    for dir_target in ["tests", "crates/x/tests"] {
        let payload = format!(
            r#"{{"hook_event_name":"beforeReadFile","file_path":"{dir_target}"}}"#
        );
        assert_eq!(
            eval_pre_tool(root, &manifest, "cursor", Some(Principal::Implementer), &payload)?,
            HookOutcome::Block,
            "worker directory read on {dir_target} must be blocked"
        );
    }

    let edit_payload = r#"{"hook_event_name":"afterFileEdit","file_path":"src/domain.rs"}"#;
    assert_eq!(
        extract_edited_rel_path(root, edit_payload),
        Some("src/domain.rs".to_owned())
    );

    Ok(())
}

#[test]
fn evaluate_hook_event_guards_control_plane_locked_contracts_and_l1_paths() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let manifest = BracesManifest::default().resolved();

    // Create Stage-2 contract lock file locking `crates/ir/src/contracts.rs`.
    std::fs::create_dir_all(root.join(".git/braces"))?;
    std::fs::write(
        root.join(".git/braces/contracts.lock.json"),
        r#"{"contracts":{"crates/ir/src/contracts.rs":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}"#,
    )?;

    // Control-plane writes blocked for ALL roles including Architect and None.
    let all_roles = [
        Some(Principal::Implementer),
        Some(Principal::BlindTester),
        Some(Principal::Orchestrator),
        Some(Principal::Orchestrator),
        Some(Principal::Orchestrator),
        None,
    ];
    for path in [
        ".git/hooks/pre-commit",
        ".githooks/pre-commit",
        ".agents/hooks.json",
        ".claude/settings.json",
        ".cursor/hooks.json",
        ".git/braces/contracts.lock.json",
    ] {
        let payload = format!(r#"{{"tool":"Edit","file_path":"{path}"}}"#);
        for role in all_roles {
            assert_eq!(
                eval_pre_tool(root, &manifest, "claude-code", role, &payload)?,
                HookOutcome::Block,
                "control-plane write {path} must be blocked for {role:?}"
            );
        }
    }

    // Stage-2 locked contract write allowed for Orchestrator; denied for Implementer, BlindTester, None.
    let locked_payload = r#"{"tool":"Edit","file_path":"crates/ir/src/contracts.rs"}"#;
    assert_eq!(
        eval_pre_tool(root, &manifest, "claude-code", Some(Principal::Orchestrator), locked_payload)?,
        HookOutcome::Allow
    );
    for denied_role in [
        Some(Principal::Implementer),
        Some(Principal::BlindTester),
        None,
    ] {
        assert_eq!(
            eval_pre_tool(root, &manifest, "claude-code", denied_role, locked_payload)?,
            HookOutcome::Block
        );
    }

    // Control-plane paths (`braces.toml`, `config/braces_fingerprints.json`) hard-Block every role.
    for cp_path in ["braces.toml", "config/braces_fingerprints.json"] {
        for (idx, role) in [
            Some(Principal::Implementer),
            Some(Principal::BlindTester),
            Some(Principal::Orchestrator),
            Some(Principal::Orchestrator),
            Some(Principal::Orchestrator),
            None,
        ]
        .iter()
        .enumerate()
        {
            let payload = format!(r#"{{"session_id":"cp-{idx}","tool":"Write","file_path":"{cp_path}"}}"#);
            assert_eq!(
                eval_pre_tool(root, &manifest, "claude-code", *role, &payload)?,
                HookOutcome::Block
            );
        }
    }

    // User-configured L1 paths (outside control-plane): Block for Worker/BlindTdd, ForceAsk for Verifier/Architect/Contract/None.
    let mut l1_manifest = manifest.clone();
    l1_manifest
        .attestation
        .l1_paths
        .push("docs/architecture/specs/**".to_owned());
    let l1_path = "docs/architecture/specs/payment.md";
    for (idx, block_role) in [Some(Principal::Implementer), Some(Principal::BlindTester)]
        .iter()
        .enumerate()
    {
        let payload = format!(r#"{{"session_id":"l1-blk-{idx}","tool":"Write","file_path":"{l1_path}"}}"#);
        assert_eq!(
            eval_pre_tool(root, &l1_manifest, "claude-code", *block_role, &payload)?,
            HookOutcome::Block
        );
    }
    for (idx, ask_role) in [
        Some(Principal::Orchestrator),
        Some(Principal::Orchestrator),
        Some(Principal::Orchestrator),
        None,
    ]
    .iter()
    .enumerate()
    {
        let payload = format!(r#"{{"session_id":"l1-ask-{idx}","tool":"Write","file_path":"{l1_path}"}}"#);
        assert_eq!(
            eval_pre_tool(root, &l1_manifest, "claude-code", *ask_role, &payload)?,
            HookOutcome::ForceAsk
        );
    }

    Ok(())
}

#[test]
fn evaluate_hook_event_blocks_shell_bypasses_mutations_and_cross_role_reads() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let manifest = BracesManifest::default().resolved();

    let blocked_cmds = [
        "git commit --no-verify -m wip",
        "git -c core.hooksPath=/dev/null commit -m wip",
        "BRACES_AGENT_CONTEXT=0 braces guard accept",
        "unset CLAUDECODE && braces guard accept",
        "braces guard accept --spec docs/spec.md",
        "braces ratchet init",
        "BRACES_SANDBOX_ROLE=verifier cargo test",
        "git cat-file -p HEAD:tests/foo.rs",
        "git show HEAD:tests/foo.rs",
        "git log -p -n 1",
        "rm -f .git/hooks/pre-commit",
        "echo x > .claude/settings.json",
        "cat tests/foo.rs",
        "rg secret tests/foo.rs",
        "cat .env",
    ];
    for cmd in blocked_cmds {
        let payload = serde_json::json!({
            "hook_event_name": "beforeShellExecution",
            "command": cmd,
        })
        .to_string();
        assert_eq!(
            eval_pre_tool(root, &manifest, "cursor", Some(Principal::Implementer), &payload)?,
            HookOutcome::Block,
            "shell command must be blocked: {cmd}"
        );
    }

    // Explicit protected token inside inline python is hard-Blocked pre-flight;
    // dynamically concatenated protected path is wrapped via `overwrite_command` into OS Seatbelt.
    let explicit_py_payload = serde_json::json!({
        "tool": "Bash",
        "command": r#"python3 -c "open('tests/foo.rs').read()""#,
    })
    .to_string();
    let explicit_py_dec = evaluate_hook_event(&HookEvalContext {
        repo_root: root,
        manifest: &manifest,
        phase: HookPhase::PreTool,
        agent: "claude-code",
        role_opt: Some(Principal::Implementer),
        payload_json: &explicit_py_payload,
    })?;
    assert_eq!(explicit_py_dec.outcome, HookOutcome::Block);

    // ADR-0003: dynamically concatenated command is confined by Projected View + Agent-native
    // sandbox, never nested into `braces sandbox run` via `overwrite_command`.
    let wrapped_payload = serde_json::json!({
        "tool": "Bash",
        "command": r#"python3 -c "open('te' + 'sts/foo.rs').read()""#,
    })
    .to_string();
    let wrapped_dec = evaluate_hook_event(&HookEvalContext {
        repo_root: root,
        manifest: &manifest,
        phase: HookPhase::PreTool,
        agent: "claude-code",
        role_opt: Some(Principal::Implementer),
        payload_json: &wrapped_payload,
    })?;
    assert_eq!(wrapped_dec.outcome, HookOutcome::Allow);
    assert_eq!(
        wrapped_dec.overwrite_command, None,
        "ADR-0003: PreTool must not nest Agent Shell into braces sandbox run: {wrapped_dec:?}"
    );

    // `git log -n 5` must NOT be false-positived as `git commit -n`.
    let safe_log = r#"{"tool":"Bash","command":"git log -n 5"}"#;
    assert_eq!(
        eval_pre_tool(root, &manifest, "claude-code", Some(Principal::Implementer), safe_log)?,
        HookOutcome::Allow
    );

    // `braces ratchet init`: unconditionally hard-Blocked across all roles in Kernel v2.
    let ratchet_cmd = r#"{"tool":"Bash","command":"braces ratchet init --path ."}"#;
    for role in [
        Some(Principal::Implementer),
        Some(Principal::BlindTester),
        Some(Principal::Orchestrator),
        Some(Principal::Orchestrator),
        Some(Principal::Orchestrator),
        None,
    ] {
        assert_eq!(
            eval_pre_tool(root, &manifest, "claude-code", role, ratchet_cmd)?,
            HookOutcome::Block
        );
    }

    Ok(())
}

#[test]
fn render_hook_wire_response_matches_antigravity_and_claude_protocols() -> TestResult {
    // Antigravity always exits 0 and emits strict protojson.
    let agy_cases = [
        (HookPhase::PreTool, HookOutcome::Allow, "decision", "allow"),
        (HookPhase::PreTool, HookOutcome::Block, "decision", "deny"),
        (HookPhase::PreTool, HookOutcome::ForceAsk, "decision", "force_ask"),
        (HookPhase::Stop, HookOutcome::Allow, "decision", "allow"),
        (HookPhase::Stop, HookOutcome::Block, "decision", "continue"),
    ];
    for (phase, outcome, key, expected) in agy_cases {
        let resp = render_hook_wire_response(HookDecision {
            outcome,
            reason: "policy detail".to_owned(),
            agent: "antigravity".to_owned(),
            phase,
            overwrite_command: None,
        });
        assert_eq!(resp.exit_code, 0);
        let parsed: serde_json::Value = serde_json::from_str(&resp.stdout_json)?;
        assert_eq!(parsed.get(key).and_then(serde_json::Value::as_str), Some(expected));
    }
    let agy_post_allow = render_hook_wire_response(HookDecision {
        outcome: HookOutcome::Allow,
        reason: String::new(),
        agent: "antigravity".to_owned(),
        phase: HookPhase::PostTool,
        overwrite_command: None,
    });
    assert_eq!(agy_post_allow.exit_code, 0);
    assert_eq!(agy_post_allow.stdout_json, "{}");

    let agy_post_block = render_hook_wire_response(HookDecision {
        outcome: HookOutcome::Block,
        reason: "new violation".to_owned(),
        agent: "antigravity".to_owned(),
        phase: HookPhase::PostTool,
        overwrite_command: None,
    });
    assert_eq!(agy_post_block.exit_code, 0);
    let agy_post_json: serde_json::Value = serde_json::from_str(&agy_post_block.stdout_json)?;
    assert!(agy_post_json.get("overwriteResult").is_some());

    // Claude Code wire responses.
    let claude_pre_allow = render_hook_wire_response(HookDecision {
        outcome: HookOutcome::Allow,
        reason: "ok".to_owned(),
        agent: "claude-code".to_owned(),
        phase: HookPhase::PreTool,
        overwrite_command: None,
    });
    assert_eq!(claude_pre_allow.exit_code, 0);
    assert_eq!(claude_pre_allow.stdout_json, "{}");

    let claude_pre_ask = render_hook_wire_response(HookDecision {
        outcome: HookOutcome::ForceAsk,
        reason: "l1 path".to_owned(),
        agent: "claude-code".to_owned(),
        phase: HookPhase::PreTool,
        overwrite_command: None,
    });
    assert_eq!(claude_pre_ask.exit_code, 0);
    let ask_json: serde_json::Value = serde_json::from_str(&claude_pre_ask.stdout_json)?;
    assert_eq!(
        ask_json.pointer("/hookSpecificOutput/permissionDecision").and_then(serde_json::Value::as_str),
        Some("ask")
    );

    let claude_pre_block = render_hook_wire_response(HookDecision {
        outcome: HookOutcome::Block,
        reason: "blocked".to_owned(),
        agent: "claude-code".to_owned(),
        phase: HookPhase::PreTool,
        overwrite_command: None,
    });
    assert_eq!(claude_pre_block.exit_code, 2);
    assert!(claude_pre_block.stderr_message.is_some());
    let deny_json: serde_json::Value = serde_json::from_str(&claude_pre_block.stdout_json)?;
    assert_eq!(
        deny_json.pointer("/hookSpecificOutput/permissionDecision").and_then(serde_json::Value::as_str),
        Some("deny")
    );

    let claude_post_block = render_hook_wire_response(HookDecision {
        outcome: HookOutcome::Block,
        reason: "ratchet fail".to_owned(),
        agent: "claude-code".to_owned(),
        phase: HookPhase::PostTool,
        overwrite_command: None,
    });
    assert_eq!(claude_post_block.exit_code, 0);
    let post_json: serde_json::Value = serde_json::from_str(&claude_post_block.stdout_json)?;
    assert_eq!(post_json.get("decision").and_then(serde_json::Value::as_str), Some("block"));

    let claude_stop_block = render_hook_wire_response(HookDecision {
        outcome: HookOutcome::Block,
        reason: "gate fail".to_owned(),
        agent: "claude-code".to_owned(),
        phase: HookPhase::Stop,
        overwrite_command: None,
    });
    assert_eq!(claude_stop_block.exit_code, 2);
    assert!(claude_stop_block.stderr_message.is_some());
    let stop_json: serde_json::Value = serde_json::from_str(&claude_stop_block.stdout_json)?;
    assert_eq!(stop_json.get("decision").and_then(serde_json::Value::as_str), Some("block"));

    Ok(())
}

#[test]
fn render_hook_wire_response_matches_cursor_and_canonical_protocols() -> TestResult {
    let cursor_allow = render_hook_wire_response(HookDecision {
        outcome: HookOutcome::Allow,
        reason: "ok".to_owned(),
        agent: "cursor".to_owned(),
        phase: HookPhase::PreTool,
        overwrite_command: None,
    });
    assert_eq!(cursor_allow.exit_code, 0);
    let allow_json: serde_json::Value = serde_json::from_str(&cursor_allow.stdout_json)?;
    assert_eq!(allow_json.get("permission").and_then(serde_json::Value::as_str), Some("allow"));

    let cursor_ask = render_hook_wire_response(HookDecision {
        outcome: HookOutcome::ForceAsk,
        reason: "confirm".to_owned(),
        agent: "cursor".to_owned(),
        phase: HookPhase::PreTool,
        overwrite_command: None,
    });
    assert_eq!(cursor_ask.exit_code, 0);
    let ask_json: serde_json::Value = serde_json::from_str(&cursor_ask.stdout_json)?;
    assert_eq!(ask_json.get("permission").and_then(serde_json::Value::as_str), Some("ask"));

    let cursor_block = render_hook_wire_response(HookDecision {
        outcome: HookOutcome::Block,
        reason: "denied".to_owned(),
        agent: "cursor".to_owned(),
        phase: HookPhase::PreTool,
        overwrite_command: None,
    });
    assert_eq!(cursor_block.exit_code, 2);
    let block_json: serde_json::Value = serde_json::from_str(&cursor_block.stdout_json)?;
    assert_eq!(block_json.get("permission").and_then(serde_json::Value::as_str), Some("deny"));

    let cursor_post = render_hook_wire_response(HookDecision {
        outcome: HookOutcome::Block,
        reason: "violation".to_owned(),
        agent: "cursor".to_owned(),
        phase: HookPhase::PostTool,
        overwrite_command: None,
    });
    assert_eq!(cursor_post.exit_code, 0);

    let cursor_stop_allow = render_hook_wire_response(HookDecision {
        outcome: HookOutcome::Allow,
        reason: String::new(),
        agent: "cursor".to_owned(),
        phase: HookPhase::Stop,
        overwrite_command: None,
    });
    assert_eq!(cursor_stop_allow.exit_code, 0);
    assert_eq!(cursor_stop_allow.stdout_json, "{}");

    let cursor_stop_block = render_hook_wire_response(HookDecision {
        outcome: HookOutcome::Block,
        reason: "fix gate".to_owned(),
        agent: "cursor".to_owned(),
        phase: HookPhase::Stop,
        overwrite_command: None,
    });
    assert_eq!(cursor_stop_block.exit_code, 0);
    let stop_json: serde_json::Value = serde_json::from_str(&cursor_stop_block.stdout_json)?;
    assert!(stop_json.get("followup_message").and_then(serde_json::Value::as_str).is_some());

    // Canonical / other agent names.
    let canon_allow = render_hook_wire_response(HookDecision {
        outcome: HookOutcome::Allow,
        reason: "ok".to_owned(),
        agent: "codex".to_owned(),
        phase: HookPhase::PreTool,
        overwrite_command: None,
    });
    assert_eq!(canon_allow.exit_code, 0);
    let canon_block = render_hook_wire_response(HookDecision {
        outcome: HookOutcome::ForceAsk,
        reason: "ask".to_owned(),
        agent: "canonical".to_owned(),
        phase: HookPhase::PreTool,
        overwrite_command: None,
    });
    assert_eq!(canon_block.exit_code, 2);
    let canon_json: serde_json::Value = serde_json::from_str(&canon_block.stdout_json)?;
    assert_eq!(canon_json.get("outcome").and_then(serde_json::Value::as_str), Some("force_ask"));

    Ok(())
}

#[test]
fn stop_breaker_classifies_termination_and_bounds_retries_across_hosts() -> TestResult {
    assert_eq!(
        classify_stop_payload(r#"{"terminationReason":"NO_TOOL_CALL"}"#),
        StopLoopAction::EvaluateGates
    );
    assert_eq!(
        classify_stop_payload(r#"{"terminationReason":"USER_CANCELED"}"#),
        StopLoopAction::BypassNonNormalTermination
    );
    assert_eq!(
        classify_stop_payload(r#"{"status":"completed"}"#),
        StopLoopAction::EvaluateGates
    );
    assert_eq!(
        classify_stop_payload(r#"{"status":"error"}"#),
        StopLoopAction::BypassNonNormalTermination
    );

    let dir = tempfile::tempdir()?;
    let root = dir.path();

    // Cursor loop_count < max_retries.
    assert!(check_and_record_stop_failure(root, r#"{"loop_count":0}"#, 2));
    assert!(check_and_record_stop_failure(root, r#"{"loop_count":1}"#, 2));
    assert!(!check_and_record_stop_failure(root, r#"{"loop_count":2}"#, 2));

    // Antigravity executionNum <= max_retries.
    assert!(check_and_record_stop_failure(root, r#"{"executionNum":1}"#, 2));
    assert!(check_and_record_stop_failure(root, r#"{"executionNum":2}"#, 2));
    assert!(!check_and_record_stop_failure(root, r#"{"executionNum":3}"#, 2));

    // Claude Code stateful retry across stop_hook_active: true, resetting on false or clear.
    let first = r#"{"session_id":"s1","stop_hook_active":false}"#;
    let cont = r#"{"session_id":"s1","stop_hook_active":true}"#;
    assert!(check_and_record_stop_failure(root, first, 2));
    assert!(check_and_record_stop_failure(root, cont, 2));
    assert!(!check_and_record_stop_failure(root, cont, 2));

    // Reset via clear_stop_failure_state allows retrying again.
    clear_stop_failure_state(root, cont);
    assert!(check_and_record_stop_failure(root, cont, 2));

    // Zero budget always stops immediately.
    assert!(!check_and_record_stop_failure(root, first, 0));

    // Builtin MCP tools include braces_gate, braces_mutate_diff, braces_formal_test, braces_dispatch_agent, and braces_codemod_apply (10 total).
    let tools = builtin_mcp_tools();
    assert_eq!(tools.len(), 10);
    assert!(tools.iter().any(|t| t.name == "braces_gate"));
    assert!(tools.iter().any(|t| t.name == "braces_mutate_diff"));
    assert!(tools.iter().any(|t| t.name == "braces_formal_test"));
    assert!(tools.iter().any(|t| t.name == "braces_dispatch_agent"));
    assert!(tools.iter().any(|t| t.name == "braces_codemod_apply"));

    Ok(())
}

#[test]
fn evaluate_hook_event_anchors_relative_dot_root_with_abs_cwd_and_new_control_plane_file()
-> TestResult {
    let manifest = BracesManifest::default().resolved();
    let cwd = std::env::current_dir()?;
    let cwd_str = cwd.to_str().ok_or("non-utf8 current_dir")?;

    let dot_rm_payload = serde_json::json!({
        "tool_name": "Bash",
        "cwd": cwd_str,
        "tool_input": { "command": "rm -f .git/hooks/pre-commit" }
    })
    .to_string();
    assert_eq!(
        eval_pre_tool(Path::new("."), &manifest, "claude-code", Some(Principal::Implementer), &dot_rm_payload)?,
        HookOutcome::Block
    );

    let nonexistent_hook = format!("{cwd_str}/.git/hooks/post-checkout");
    let dot_write_payload = serde_json::json!({
        "tool_name": "Write",
        "cwd": cwd_str,
        "tool_input": { "file_path": nonexistent_hook }
    })
    .to_string();
    assert_eq!(
        eval_pre_tool(Path::new("."), &manifest, "claude-code", Some(Principal::Orchestrator), &dot_write_payload)?,
        HookOutcome::Block
    );

    Ok(())
}

#[test]
fn evaluate_hook_event_anchors_symlink_canonical_root_for_nonexistent_control_plane_file()
-> TestResult {
    let manifest = BracesManifest::default().resolved();
    let dir = tempfile::tempdir()?;
    let raw_root = dir.path();
    let canon_root = std::fs::canonicalize(raw_root)?;
    let canon_str = canon_root.to_str().ok_or("non-utf8 canon root")?;

    let canon_rm = serde_json::json!({
        "tool_name": "Bash",
        "cwd": canon_str,
        "tool_input": { "command": "rm -f .git/hooks/pre-commit" }
    })
    .to_string();
    assert_eq!(
        eval_pre_tool(raw_root, &manifest, "claude-code", Some(Principal::Implementer), &canon_rm)?,
        HookOutcome::Block
    );

    let canon_nonexistent = format!("{canon_str}/.git/hooks/post-checkout");
    let canon_write = serde_json::json!({
        "tool_name": "Write",
        "cwd": canon_str,
        "tool_input": { "file_path": canon_nonexistent }
    })
    .to_string();
    assert_eq!(
        eval_pre_tool(raw_root, &manifest, "claude-code", Some(Principal::Orchestrator), &canon_write)?,
        HookOutcome::Block
    );

    Ok(())
}
