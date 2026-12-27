use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-rt-cli-{prefix}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }

    fn write(&self, rel: &str, content: &str) -> Result<(), std::io::Error> {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(full, content)
    }

    fn path_str(&self) -> Result<&str, Box<dyn std::error::Error>> {
        self.path
            .to_str()
            .ok_or_else(|| "non-utf8 temp dir path".into())
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn run_braces(args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(env!("CARGO_BIN_EXE_braces"))
        .env_remove("BRACES_AGENT_CONTEXT")
        .env_remove("BRACES_ROLE")
        .args(args)
        .output()
}

fn run_braces_in_dir(
    cwd: &Path,
    args: &[&str],
    stdin_payload: Option<&str>,
) -> Result<Output, std::io::Error> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_braces"));
    cmd.current_dir(cwd)
        .env_remove("BRACES_AGENT_CONTEXT")
        .env_remove("BRACES_ROLE")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_payload.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn()?;
    if let Some(payload) = stdin_payload
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin.write_all(payload.as_bytes())?;
    }
    child.wait_with_output()
}

fn setup_clean_rust_repo(prefix: &str) -> Result<TempDir, Box<dyn std::error::Error>> {
    let tmp = TempDir::new(prefix)?;
    std::fs::create_dir_all(tmp.path.join(".git/hooks"))?;
    tmp.write(
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )?;
    tmp.write("src/lib.rs", "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n")?;
    Ok(tmp)
}

#[test]
fn cli_onboard_dry_run_apply_and_live_gate_pass() -> TestResult {
    let tmp = setup_clean_rust_repo("onboard")?;
    let root = tmp.path_str()?;

    // Dry-run must succeed without writing any files.
    let dry = run_braces(&["onboard", "--path", root, "--dry-run"])?;
    assert_eq!(
        dry.status.code(),
        Some(0),
        "onboard --dry-run failed: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    assert!(!tmp.path.join("braces.toml").exists());
    assert!(!tmp.path.join(".claude/settings.json").exists());
    assert!(!tmp.path.join(".githooks/pre-commit").exists());

    // Turnkey apply generates manifest, baseline, 5-agent configs, skills, and git hooks.
    let apply = run_braces(&["onboard", "--path", root])?;
    assert_eq!(
        apply.status.code(),
        Some(0),
        "onboard failed: stdout={} stderr={}",
        String::from_utf8_lossy(&apply.stdout),
        String::from_utf8_lossy(&apply.stderr)
    );

    for expected in [
        "braces.toml",
        "config/braces_fingerprints.json",
        ".claude/settings.json",
        ".claude/skills/blind-tdd/SKILL.md",
        ".agents/hooks.json",
        ".agents/plugins/braces/plugin.json",
        ".agents/plugins/braces/mcp_config.json",
        ".agents/skills/zen-architecture/SKILL.md",
        ".cursor/hooks.json",
        ".cursor/mcp.json",
        ".codex/config.toml",
        "opencode.json",
        ".githooks/pre-commit",
        ".git/hooks/pre-commit",
    ] {
        assert!(
            tmp.path.join(expected).exists(),
            "onboard must create {expected}"
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for hook_rel in [".githooks/pre-commit", ".git/hooks/pre-commit"] {
            let mode = std::fs::metadata(tmp.path.join(hook_rel))?
                .permissions()
                .mode();
            assert_ne!(mode & 0o111, 0, "{hook_rel} must be executable");
        }
    }

    let gate = run_braces(&["gate", "--path", root, "--format", "json"])?;
    assert_eq!(gate.status.code(), Some(0));
    let gate_json: serde_json::Value = serde_json::from_slice(&gate.stdout)?;
    assert_eq!(gate_json.get("passed").and_then(serde_json::Value::as_bool), Some(true));
    assert_eq!(
        gate_json.get("total_findings").and_then(serde_json::Value::as_u64),
        Some(0)
    );

    Ok(())
}

#[test]
fn cli_gate_detects_ratchet_violation_and_stage3_contract_tampering() -> TestResult {
    let tmp = setup_clean_rust_repo("gate")?;
    let root = tmp.path_str()?;
    let onboard = run_braces(&["onboard", "--path", root])?;
    assert_eq!(onboard.status.code(), Some(0));

    // Lock `src/lib.rs` as a Stage-2 contract at `.git/braces/contracts.lock.json`.
    let lock_out = tmp.path.join(".git/braces/contracts.lock.json");
    let lock_out_str = lock_out.to_str().ok_or("non-utf8 lock path")?;
    let lock = run_braces(&[
        "guard",
        "--path",
        root,
        "lock-contracts",
        "--out",
        lock_out_str,
        "--files",
        "src/lib.rs",
    ])?;
    assert_eq!(
        lock.status.code(),
        Some(0),
        "lock-contracts failed: {}",
        String::from_utf8_lossy(&lock.stderr)
    );

    let pass_gate = run_braces(&["gate", "--path", root, "--format", "json"])?;
    assert_eq!(pass_gate.status.code(), Some(0));
    let pass_json: serde_json::Value = serde_json::from_slice(&pass_gate.stdout)?;
    assert_eq!(pass_json.get("passed").and_then(serde_json::Value::as_bool), Some(true));
    assert!(
        pass_json
            .get("stage3_locked_contracts")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0)
            >= 1
    );

    // Tamper with the locked contract AND introduce an escape hatch violation.
    tmp.write(
        "src/lib.rs",
        "#[allow(dead_code)]\npub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
    )?;

    let fail_gate = run_braces(&["gate", "--path", root, "--format", "json"])?;
    assert_eq!(fail_gate.status.code(), Some(1));
    let fail_json: serde_json::Value = serde_json::from_slice(&fail_gate.stdout)?;
    assert_eq!(fail_json.get("passed").and_then(serde_json::Value::as_bool), Some(false));
    let failures = fail_json
        .get("failures")
        .and_then(serde_json::Value::as_array)
        .ok_or("missing failures array in gate json")?;
    assert_ne!(failures.len(), 0);

    Ok(())
}

#[test]
fn cli_hook_pre_tool_resolves_root_from_subdir_and_emits_host_wire_formats() -> TestResult {
    let tmp = setup_clean_rust_repo("hook-pre")?;
    let root = tmp.path_str()?;
    assert_eq!(run_braces(&["onboard", "--path", root])?.status.code(), Some(0));

    // Invoked from `.agents/` subdirectory with default `--path .`: must auto-resolve repo root!
    let agy_dir = tmp.path.join(".agents");
    let agy_deny = run_braces_in_dir(
        &agy_dir,
        &["hook", "pre-tool", "--agent", "antigravity", "--role", "worker"],
        Some(r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"git commit --no-verify -m x"}}}"#),
    )?;
    assert_eq!(agy_deny.status.code(), Some(0));
    let agy_json: serde_json::Value = serde_json::from_slice(&agy_deny.stdout)?;
    assert_eq!(
        agy_json.get("decision").and_then(serde_json::Value::as_str),
        Some("deny")
    );

    // Claude Code: Block -> exit 2 + stderr + permissionDecision == "deny".
    let claude_deny = run_braces_in_dir(
        &tmp.path,
        &["hook", "pre-tool", "--agent", "claude-code", "--role", "worker"],
        Some(r#"{"tool_name":"Read","tool_input":{"file_path":"tests/secret.rs"}}"#),
    )?;
    assert_eq!(claude_deny.status.code(), Some(2));
    assert_ne!(claude_deny.stderr.len(), 0);
    let claude_json: serde_json::Value = serde_json::from_slice(&claude_deny.stdout)?;
    assert_eq!(
        claude_json
            .pointer("/hookSpecificOutput/permissionDecision")
            .and_then(serde_json::Value::as_str),
        Some("deny")
    );

    // Claude Code: control-plane (`braces.toml`) is unconditionally hard-Blocked even for Verifier.
    let claude_cp_block = run_braces_in_dir(
        &tmp.path,
        &["hook", "pre-tool", "--agent", "claude-code", "--role", "verifier"],
        Some(r#"{"tool_name":"Edit","tool_input":{"file_path":"braces.toml"}}"#),
    )?;
    assert_eq!(claude_cp_block.status.code(), Some(2));
    let cp_json: serde_json::Value = serde_json::from_slice(&claude_cp_block.stdout)?;
    assert_eq!(
        cp_json
            .pointer("/hookSpecificOutput/permissionDecision")
            .and_then(serde_json::Value::as_str),
        Some("deny")
    );

    // Claude Code: user-configured L1 path (outside control-plane) -> ForceAsk for Verifier.
    let mut manifest_txt = std::fs::read_to_string(tmp.path.join("braces.toml"))?;
    manifest_txt.push_str("\n[attestation]\nl1_paths = [\"docs/specs/**\"]\n");
    std::fs::write(tmp.path.join("braces.toml"), manifest_txt)?;
    let claude_ask = run_braces_in_dir(
        &tmp.path,
        &["hook", "pre-tool", "--agent", "claude-code", "--role", "verifier"],
        Some(r#"{"tool_name":"Edit","tool_input":{"file_path":"docs/specs/design.md"}}"#),
    )?;
    assert_eq!(claude_ask.status.code(), Some(0));
    let ask_json: serde_json::Value = serde_json::from_slice(&claude_ask.stdout)?;
    assert_eq!(
        ask_json
            .pointer("/hookSpecificOutput/permissionDecision")
            .and_then(serde_json::Value::as_str),
        Some("ask")
    );

    // Cursor: Block -> exit 2 + permission == "deny"; Allow -> exit 0 + permission == "allow".
    let cursor_deny = run_braces_in_dir(
        &tmp.path,
        &["hook", "pre-tool", "--agent", "cursor", "--role", "worker"],
        Some(r#"{"hook_event_name":"beforeReadFile","file_path":"tests/secret.rs"}"#),
    )?;
    assert_eq!(cursor_deny.status.code(), Some(2));
    let cursor_deny_json: serde_json::Value = serde_json::from_slice(&cursor_deny.stdout)?;
    assert_eq!(
        cursor_deny_json.get("permission").and_then(serde_json::Value::as_str),
        Some("deny")
    );

    let cursor_allow = run_braces_in_dir(
        &tmp.path,
        &["hook", "pre-tool", "--agent", "cursor", "--role", "worker"],
        Some(r#"{"hook_event_name":"beforeReadFile","file_path":"src/lib.rs"}"#),
    )?;
    assert_eq!(cursor_allow.status.code(), Some(0));
    let cursor_allow_json: serde_json::Value = serde_json::from_slice(&cursor_allow.stdout)?;
    assert_eq!(
        cursor_allow_json.get("permission").and_then(serde_json::Value::as_str),
        Some("allow")
    );

    Ok(())
}

#[test]
fn cli_hook_post_tool_detects_new_ratchet_violation_and_passes_clean_edit() -> TestResult {
    let tmp = setup_clean_rust_repo("hook-post")?;
    let root = tmp.path_str()?;
    assert_eq!(run_braces(&["onboard", "--path", root])?.status.code(), Some(0));

    // Clean file edit -> `{}` and exit 0.
    let clean_out = run_braces_in_dir(
        &tmp.path,
        &["hook", "post-tool", "--agent", "antigravity"],
        Some(r#"{"toolCall":{"name":"write_to_file","args":{"TargetFile":"src/lib.rs"}}}"#),
    )?;
    assert_eq!(clean_out.status.code(), Some(0));
    assert_eq!(String::from_utf8(clean_out.stdout)?.trim(), "{}");

    // Introduce a new ratchet violation in `src/lib.rs`.
    tmp.write(
        "src/lib.rs",
        "#[allow(dead_code)]\npub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
    )?;

    let claude_violation = run_braces_in_dir(
        &tmp.path,
        &["hook", "post-tool", "--agent", "claude-code"],
        Some(r#"{"tool_name":"Edit","tool_input":{"file_path":"src/lib.rs"}}"#),
    )?;
    assert_eq!(claude_violation.status.code(), Some(0));
    let claude_json: serde_json::Value = serde_json::from_slice(&claude_violation.stdout)?;
    assert_eq!(
        claude_json.get("decision").and_then(serde_json::Value::as_str),
        Some("block"),
        "claude-code post-tool must emit block on violation, got: {claude_json}"
    );

    let agy_violation = run_braces_in_dir(
        &tmp.path,
        &["hook", "post-tool", "--agent", "antigravity"],
        Some(r#"{"toolCall":{"name":"write_to_file","args":{"TargetFile":"src/lib.rs"}}}"#),
    )?;
    assert_eq!(agy_violation.status.code(), Some(0));
    let agy_json: serde_json::Value = serde_json::from_slice(&agy_violation.stdout)?;
    assert!(
        agy_json.get("overwriteResult").is_some(),
        "antigravity post-tool must emit overwriteResult on violation, got: {agy_json}"
    );

    Ok(())
}

#[test]
fn cli_hook_stop_runs_live_gate_bounds_retries_and_bypasses_non_normal() -> TestResult {
    let tmp = setup_clean_rust_repo("hook-stop")?;
    let root = tmp.path_str()?;
    assert_eq!(run_braces(&["onboard", "--path", root])?.status.code(), Some(0));

    // Configure max_stop_retries = 2 in braces.toml.
    let orig = std::fs::read_to_string(tmp.path.join("braces.toml"))?;
    let updated = format!("{orig}\n[sandbox]\nmax_stop_retries = 2\n");
    std::fs::write(tmp.path.join("braces.toml"), updated)?;

    // Clean repo: stop succeeds for all 3 hosts.
    let agy_ok = run_braces_in_dir(
        &tmp.path,
        &["hook", "stop", "--agent", "antigravity"],
        Some(r#"{"terminationReason":"NO_TOOL_CALL","executionNum":1}"#),
    )?;
    assert_eq!(agy_ok.status.code(), Some(0));
    let agy_ok_json: serde_json::Value = serde_json::from_slice(&agy_ok.stdout)?;
    assert_eq!(
        agy_ok_json.get("decision").and_then(serde_json::Value::as_str),
        Some("allow")
    );

    // Introduce a violation so live `gate` fails.
    tmp.write(
        "src/lib.rs",
        "#[allow(dead_code)]\npub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
    )?;

    // Antigravity: executionNum=1 -> continue; executionNum=3 -> continue + quarantine (never allow); USER_CANCELED -> allow.
    let agy_cont = run_braces_in_dir(
        &tmp.path,
        &["hook", "stop", "--agent", "antigravity"],
        Some(r#"{"terminationReason":"NO_TOOL_CALL","executionNum":1}"#),
    )?;
    assert_eq!(agy_cont.status.code(), Some(0));
    let agy_cont_json: serde_json::Value = serde_json::from_slice(&agy_cont.stdout)?;
    assert_eq!(
        agy_cont_json.get("decision").and_then(serde_json::Value::as_str),
        Some("continue")
    );

    let agy_tripped = run_braces_in_dir(
        &tmp.path,
        &["hook", "stop", "--agent", "antigravity"],
        Some(r#"{"terminationReason":"NO_TOOL_CALL","executionNum":3}"#),
    )?;
    assert_eq!(agy_tripped.status.code(), Some(0));
    let agy_tripped_json: serde_json::Value = serde_json::from_slice(&agy_tripped.stdout)?;
    assert_eq!(
        agy_tripped_json.get("decision").and_then(serde_json::Value::as_str),
        Some("continue")
    );
    assert!(
        tmp.path.join(".git/braces/quarantine.json").is_file(),
        "retry exhaustion must write quarantine tombstone"
    );

    let agy_cancel = run_braces_in_dir(
        &tmp.path,
        &["hook", "stop", "--agent", "antigravity"],
        Some(r#"{"terminationReason":"USER_CANCELED","executionNum":1}"#),
    )?;
    assert_eq!(agy_cancel.status.code(), Some(0));
    let agy_cancel_json: serde_json::Value = serde_json::from_slice(&agy_cancel.stdout)?;
    assert_eq!(
        agy_cancel_json.get("decision").and_then(serde_json::Value::as_str),
        Some("allow")
    );

    // Cursor: loop_count=0 -> followup_message; loop_count=2 -> followup_message + quarantine (never allow).
    let cursor_retry = run_braces_in_dir(
        &tmp.path,
        &["hook", "stop", "--agent", "cursor"],
        Some(r#"{"status":"completed","loop_count":0}"#),
    )?;
    assert_eq!(cursor_retry.status.code(), Some(0));
    let cursor_retry_json: serde_json::Value = serde_json::from_slice(&cursor_retry.stdout)?;
    assert!(cursor_retry_json.get("followup_message").is_some());

    let cursor_tripped = run_braces_in_dir(
        &tmp.path,
        &["hook", "stop", "--agent", "cursor"],
        Some(r#"{"status":"completed","loop_count":2}"#),
    )?;
    assert_eq!(cursor_tripped.status.code(), Some(0));
    let cursor_tripped_json: serde_json::Value = serde_json::from_slice(&cursor_tripped.stdout)?;
    assert!(cursor_tripped_json.get("followup_message").is_some());

    // Claude Code: stateful retries up to max_stop_retries (2), then quarantines & blocks (never allows).
    let c1 = run_braces_in_dir(
        &tmp.path,
        &["hook", "stop", "--agent", "claude-code"],
        Some(r#"{"session_id":"sess-42","stop_hook_active":false}"#),
    )?;
    assert_eq!(c1.status.code(), Some(2));
    let c1_json: serde_json::Value = serde_json::from_slice(&c1.stdout)?;
    assert_eq!(c1_json.get("decision").and_then(serde_json::Value::as_str), Some("block"));

    let c2 = run_braces_in_dir(
        &tmp.path,
        &["hook", "stop", "--agent", "claude-code"],
        Some(r#"{"session_id":"sess-42","stop_hook_active":true}"#),
    )?;
    assert_eq!(c2.status.code(), Some(2));

    let c3 = run_braces_in_dir(
        &tmp.path,
        &["hook", "stop", "--agent", "claude-code"],
        Some(r#"{"session_id":"sess-42","stop_hook_active":true}"#),
    )?;
    assert_eq!(c3.status.code(), Some(2));
    let c3_json: serde_json::Value = serde_json::from_slice(&c3.stdout)?;
    assert_eq!(c3_json.get("decision").and_then(serde_json::Value::as_str), Some("block"));

    Ok(())
}

#[test]
fn cli_mcp_serve_handles_braces_gate_tool() -> TestResult {
    let tmp = setup_clean_rust_repo("mcp-gate")?;
    let root = tmp.path_str()?;
    assert_eq!(run_braces(&["onboard", "--path", root])?.status.code(), Some(0));

    let requests = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"braces-test","version":"1.0.0"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"braces_gate","arguments":{"path":"."}}}"#,
        "\n"
    );
    let out = run_braces_in_dir(&tmp.path, &["mcp", "serve", "--path", root], Some(requests))?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "mcp serve failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8(out.stdout)?;
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 3);

    let list_resp: serde_json::Value = serde_json::from_str(lines[1])?;
    let tools = list_resp
        .pointer("/result/tools")
        .and_then(serde_json::Value::as_array)
        .ok_or("missing tools list")?;
    assert_eq!(tools.len(), 10);
    assert!(tools.iter().any(|t| {
        t.get("name").and_then(serde_json::Value::as_str) == Some("braces_gate")
    }));
    assert!(tools.iter().any(|t| {
        t.get("name").and_then(serde_json::Value::as_str) == Some("braces_mutate_diff")
    }));
    assert!(tools.iter().any(|t| {
        t.get("name").and_then(serde_json::Value::as_str) == Some("braces_formal_test")
    }));
    assert!(tools.iter().any(|t| {
        t.get("name").and_then(serde_json::Value::as_str) == Some("braces_dispatch_agent")
    }));
    assert!(tools.iter().any(|t| {
        t.get("name").and_then(serde_json::Value::as_str) == Some("braces_codemod_apply")
    }));

    let call_resp: serde_json::Value = serde_json::from_str(lines[2])?;
    let call_text = serde_json::to_string(&call_resp)?;
    for field in [
        "passed",
        "rules_verified",
        "total_findings",
        "test_assertions",
        "stage3_locked_contracts",
        "failures",
    ] {
        assert!(
            call_text.contains(field),
            "braces_gate MCP response must include {field}, got: {call_text}"
        );
    }

    Ok(())
}

#[test]
fn cli_hook_pre_tool_dot_path_blocks_abs_cwd_rm_and_nonexistent_control_plane_write() -> TestResult
{
    let tmp = setup_clean_rust_repo("hook-dot-anchor")?;
    let raw_root = tmp.path_str()?;
    assert_eq!(run_braces(&["onboard", "--path", raw_root])?.status.code(), Some(0));
    let canon_buf = std::fs::canonicalize(&tmp.path)?;
    let canon_root = canon_buf.to_str().ok_or("non-utf8 canon path")?;

    let cases = [
        serde_json::json!({
            "tool_name": "Bash",
            "cwd": raw_root,
            "tool_input": { "command": "rm -f .git/hooks/pre-commit" }
        }),
        serde_json::json!({
            "tool_name": "Bash",
            "cwd": canon_root,
            "tool_input": { "command": "rm -f .git/hooks/pre-commit" }
        }),
        serde_json::json!({
            "tool_name": "Write",
            "cwd": raw_root,
            "tool_input": { "file_path": format!("{raw_root}/.git/hooks/post-checkout") }
        }),
        serde_json::json!({
            "tool_name": "Write",
            "cwd": canon_root,
            "tool_input": { "file_path": format!("{canon_root}/.git/hooks/post-checkout") }
        }),
    ];

    for payload in cases {
        let payload_str = payload.to_string();
        let out = run_braces_in_dir(
            &tmp.path,
            &["hook", "pre-tool", "--path", ".", "--agent", "claude-code", "--role", "worker"],
            Some(&payload_str),
        )?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected block (exit 2) for payload {payload_str}, got stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        let resp: serde_json::Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(
            resp.pointer("/hookSpecificOutput/permissionDecision")
                .and_then(serde_json::Value::as_str),
            Some("deny")
        );
    }

    Ok(())
}
