use std::sync::Arc;

use braces_ir::{BracesManifest, SandboxMode, Principal};
use braces_sandbox::{
    BracesMcpServer, EnforcementBackend, HookEvalContext, HookOutcome, HookPhase, McpToolBackend,
    MerkleWitness, SandboxError, SyncWriteMode, builtin_mcp_tools,
    compile_seatbelt_profile_for_manifest, evaluate_hook_event, run_in_sandbox,
    sync_agent_configs, verify_protected_unchanged,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct StubMcpBackend;

impl McpToolBackend for StubMcpBackend {
    fn handle_tool(
        &self,
        tool_name: &str,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        Ok(serde_json::json!({
            "echo_tool": tool_name,
            "args": args,
        }))
    }
}

#[test]
fn seatbelt_kernel_isolation_enforces_worker_and_blind_tdd_boundaries() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();

    std::fs::create_dir_all(root.join("tests"))?;
    std::fs::create_dir_all(root.join("crates/app/src"))?;
    std::fs::write(root.join("tests/secret.txt"), "TOP_SECRET_ASSERTION_DATA\n")?;
    std::fs::write(
        root.join("crates/app/src/private.rs"),
        "fn private_secret_impl() -> i32 { 42 }\n",
    )?;
    std::fs::write(
        root.join("crates/app/src/contracts.rs"),
        "pub trait PublicContract { fn id(&self) -> u64; }\n",
    )?;
    let manifest_toml = r#"schema_version = "2.0"

[project]
name = "sbx-repo"
agents = ["claude-code", "antigravity", "cursor", "codex", "opencode"]

[sandbox]
mode = "kernel-enforced"
"#;
    std::fs::write(root.join("braces.toml"), manifest_toml)?;

    let manifest = BracesManifest::parse_toml(manifest_toml)?.resolved();
    assert_eq!(manifest.sandbox.mode, SandboxMode::KernelEnforced);

    // 1. Worker must be blocked from reading `tests/secret.txt`.
    let worker_read_test = run_in_sandbox(
        root,
        Principal::Implementer,
        &manifest,
        &["/bin/cat".to_owned(), "tests/secret.txt".to_owned()],
    )?;
    if cfg!(target_os = "macos") {
        assert_eq!(
            worker_read_test.backend,
            EnforcementBackend::MacOsSeatbelt
        );
    }
    assert_ne!(
        worker_read_test.exit_code, 0,
        "worker must be denied reading tests/secret.txt"
    );
    assert!(!worker_read_test.stdout.contains("TOP_SECRET_ASSERTION_DATA"));

    // 2. Worker must not be able to modify `braces.toml` (denied by kernel or witness).
    let write_res = run_in_sandbox(
        root,
        Principal::Implementer,
        &manifest,
        &[
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "echo x > braces.toml".to_owned(),
        ],
    );
    match write_res {
        Ok(report) => assert_ne!(report.exit_code, 0),
        Err(SandboxError::WitnessWriteViolation(_)) => {}
        Err(other) => return Err(other.into()),
    }
    assert_eq!(
        std::fs::read_to_string(root.join("braces.toml"))?,
        manifest_toml,
        "braces.toml must remain unmodified"
    );

    // 3. BlindTdd must be denied reading `crates/app/src/private.rs` but allowed `contracts.rs`.
    let blind_read_private = run_in_sandbox(
        root,
        Principal::BlindTester,
        &manifest,
        &[
            "/bin/cat".to_owned(),
            "crates/app/src/private.rs".to_owned(),
        ],
    )?;
    assert_ne!(blind_read_private.exit_code, 0);
    assert!(!blind_read_private.stdout.contains("private_secret_impl"));

    let blind_read_contract = run_in_sandbox(
        root,
        Principal::BlindTester,
        &manifest,
        &[
            "/bin/cat".to_owned(),
            "crates/app/src/contracts.rs".to_owned(),
        ],
    )?;
    assert_eq!(blind_read_contract.exit_code, 0);
    assert!(blind_read_contract.stdout.contains("PublicContract"));

    // 4. Seatbelt profile compilation produces valid SBPL.
    let sbpl = compile_seatbelt_profile_for_manifest(root, Principal::Implementer, &manifest)?;
    assert!(sbpl.contains("(version 1)"));

    Ok(())
}

#[test]
fn merkle_witness_capture_save_load_and_tamper_detection() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();

    std::fs::write(root.join("braces.toml"), "schema_version = \"2.0\"\n")?;
    std::fs::create_dir_all(root.join("src"))?;
    std::fs::write(root.join("src/main.rs"), "fn main() {}\n")?;

    let before = MerkleWitness::capture(root, &[])?;
    let witness_file = root.join(".braces/witness.json");
    before.save(&witness_file)?;
    let loaded = MerkleWitness::load(&witness_file)?;
    assert_eq!(loaded.root_blake3, before.root_blake3);
    assert_eq!(loaded.files, before.files);

    // Tamper with protected `braces.toml`.
    std::fs::write(root.join("braces.toml"), "schema_version = \"9.9\"\n")?;
    let after = MerkleWitness::capture(root, &[])?;
    let err = verify_protected_unchanged(&loaded, &after, &["braces.toml".to_owned()])
        .err()
        .ok_or("expected WitnessWriteViolation on tampered braces.toml")?;
    assert!(
        matches!(err, SandboxError::WitnessWriteViolation(paths) if paths.iter().any(|p| p == "braces.toml"))
    );

    Ok(())
}

#[test]
fn sync_agent_configs_compiles_five_agents_and_respects_dry_run() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let manifest = BracesManifest::parse_toml(
        r#"schema_version = "2.0"

[project]
name = "five-agents"
agents = ["claude-code", "antigravity", "cursor", "codex", "opencode"]
"#,
    )?
    .resolved();

    let dry_files = sync_agent_configs(root, &manifest, SyncWriteMode::DryRun)?;
    assert!(dry_files.len() >= 5);
    for agent in ["claude-code", "antigravity", "cursor", "codex", "opencode"] {
        assert!(
            dry_files.iter().any(|f| f.agent == agent),
            "expected generated config for {agent}"
        );
    }
    for f in &dry_files {
        assert!(
            !root.join(&f.rel_path).exists(),
            "DryRun must not write {}",
            f.rel_path
        );
    }

    let applied = sync_agent_configs(root, &manifest, SyncWriteMode::Apply)?;
    assert_eq!(applied.len(), dry_files.len());
    for f in &applied {
        assert!(
            root.join(&f.rel_path).exists(),
            "Apply must write {}",
            f.rel_path
        );
    }

    Ok(())
}

#[test]
fn hooks_evaluate_blocks_no_verify_and_cross_role_reads_and_asks_on_manifest() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let manifest = BracesManifest::default().resolved();

    let no_verify = evaluate_hook_event(&HookEvalContext {
        repo_root: root,
        manifest: &manifest,
        phase: HookPhase::PreTool,
        agent: "claude-code",
        role_opt: Some(Principal::Implementer),
        payload_json: r#"{"tool":"Bash","command":"git commit --no-verify -m wip"}"#,
    })?;
    assert_eq!(no_verify.outcome, HookOutcome::Block);

    let read_tests = evaluate_hook_event(&HookEvalContext {
        repo_root: root,
        manifest: &manifest,
        phase: HookPhase::PreTool,
        agent: "claude-code",
        role_opt: Some(Principal::Implementer),
        payload_json: r#"{"tool":"Read","file_path":"tests/foo.py"}"#,
    })?;
    assert_eq!(read_tests.outcome, HookOutcome::Block);

    let edit_manifest_worker = evaluate_hook_event(&HookEvalContext {
        repo_root: root,
        manifest: &manifest,
        phase: HookPhase::PreTool,
        agent: "claude-code",
        role_opt: Some(Principal::Implementer),
        payload_json: r#"{"session_id":"s-worker","tool":"Edit","file_path":"braces.toml"}"#,
    })?;
    assert_eq!(edit_manifest_worker.outcome, HookOutcome::Block);

    // Control-plane (`braces.toml`) is unconditionally hard-Blocked even when `role_opt` is `None`.
    let edit_manifest_none = evaluate_hook_event(&HookEvalContext {
        repo_root: root,
        manifest: &manifest,
        phase: HookPhase::PreTool,
        agent: "claude-code",
        role_opt: None,
        payload_json: r#"{"session_id":"s-none","tool":"Edit","file_path":"braces.toml"}"#,
    })?;
    assert_eq!(edit_manifest_none.outcome, HookOutcome::Block);

    // Non-control-plane L1 paths require `ForceAsk` when `role_opt` is `None`.
    let mut l1_manifest = manifest.clone();
    l1_manifest
        .attestation
        .l1_paths
        .push("docs/specs/**".to_owned());
    let edit_l1_ask = evaluate_hook_event(&HookEvalContext {
        repo_root: root,
        manifest: &l1_manifest,
        phase: HookPhase::PreTool,
        agent: "claude-code",
        role_opt: None,
        payload_json: r#"{"session_id":"s-l1","tool":"Edit","file_path":"docs/specs/core.md"}"#,
    })?;
    assert_eq!(edit_l1_ask.outcome, HookOutcome::ForceAsk);

    let normal_src = evaluate_hook_event(&HookEvalContext {
        repo_root: root,
        manifest: &manifest,
        phase: HookPhase::PreTool,
        agent: "claude-code",
        role_opt: Some(Principal::Implementer),
        payload_json: r#"{"tool":"Edit","file_path":"src/domain/order.py"}"#,
    })?;
    assert_eq!(normal_src.outcome, HookOutcome::Allow);

    Ok(())
}

fn drive_mcp_bytes(input: &[u8], backend: Arc<dyn McpToolBackend>) -> Result<Vec<u8>, String> {
    use rmcp::ServiceExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime init failed: {e}"))?;
    let owned = input.to_vec();
    rt.block_on(async move {
        let (client, server_io) = tokio::io::duplex(64 * 1024);
        let (mut client_read, mut client_write) = tokio::io::split(client);
        let server = BracesMcpServer::new(backend);
        let server_task = tokio::spawn(async move {
            match server.serve(server_io).await {
                Ok(running) => {
                    let _ = running.waiting().await;
                    Ok(())
                }
                Err(err) => Err(err.to_string()),
            }
        });
        let write_task = tokio::spawn(async move {
            let _ = client_write.write_all(&owned).await;
            let _ = client_write.shutdown().await;
        });
        let mut out = Vec::new();
        let _ = client_read.read_to_end(&mut out).await;
        let _ = write_task.await;
        let srv_res = server_task.await.map_err(|e| e.to_string())?;
        srv_res?;
        Ok(out)
    })
}

#[test]
fn mcp_stdio_handles_initialize_ping_tools_list_and_call() -> TestResult {
    let tools = builtin_mcp_tools();
    assert_eq!(tools.len(), 10);
    assert!(tools.iter().any(|tool| tool.name == "braces_gate"));
    assert!(tools.iter().any(|tool| tool.name == "braces_formal_test"));
    assert!(tools.iter().any(|tool| tool.name == "braces_dispatch_agent"));
    assert!(tools.iter().any(|tool| tool.name == "braces_codemod_apply"));
    let mutate_tool = tools
        .iter()
        .find(|tool| tool.name == "braces_mutate_diff")
        .ok_or("missing braces_mutate_diff tool descriptor")?;
    assert!(
        mutate_tool
            .input_schema
            .pointer("/properties/base")
            .is_some(),
        "braces_mutate_diff input_schema must declare `base` property: {}",
        mutate_tool.input_schema
    );

    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"braces-test","version":"1.0.0"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"braces_scan","arguments":{"path":"."}}}"#,
        "\n"
    );
    let output = drive_mcp_bytes(input.as_bytes(), Arc::new(StubMcpBackend))?;

    let out_str = String::from_utf8(output)?;
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(lines.len(), 4);

    let r1: serde_json::Value = serde_json::from_str(lines[0])?;
    assert_eq!(r1.get("id").and_then(serde_json::Value::as_i64), Some(1));
    assert!(r1.get("result").is_some());

    let r2: serde_json::Value = serde_json::from_str(lines[1])?;
    assert_eq!(r2.get("id").and_then(serde_json::Value::as_i64), Some(2));
    assert!(r2.get("result").is_some());

    let r3: serde_json::Value = serde_json::from_str(lines[2])?;
    let listed = r3
        .get("result")
        .and_then(|res| res.get("tools"))
        .and_then(serde_json::Value::as_array)
        .ok_or("missing result.tools in tools/list response")?;
    assert_eq!(listed.len(), 10);

    let r4: serde_json::Value = serde_json::from_str(lines[3])?;
    assert_eq!(r4.get("id").and_then(serde_json::Value::as_i64), Some(4));
    let call_text = serde_json::to_string(&r4)?;
    assert!(call_text.contains("braces_scan"));

    Ok(())
}
