use std::path::Path;

use braces_ir::{BracesManifest, Principal};
use braces_sandbox::{HookDecision, HookEvalContext, HookOutcome, HookPhase, evaluate_hook_event};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_file(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(full, content)
}

fn setup_repo() -> Result<TempDir, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    write_file(root, "braces.toml", "schema_version = \"2.0\"\n")?;
    write_file(root, "src/ok.rs", "pub fn ok() {}\n")?;
    write_file(root, "src/sub/ok.rs", "pub fn ok() {}\n")?;
    write_file(root, "src/contracts.rs", "pub trait Port {}\n")?;
    write_file(root, "crates/demo/src/lib.rs", "pub fn demo() {}\n")?;
    write_file(root, "crates/demo/tests/demo_test.rs", "fn demo_secret() {}\n")?;
    write_file(root, "tests/secret_test.rs", "fn secret() {}\n")?;
    write_file(
        root,
        "nested_hidden/tests/secret_test.rs",
        "fn hidden_secret() {}\n",
    )?;
    Ok(dir)
}

fn eval_tool(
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

fn eval_bash(
    repo_root: &Path,
    manifest: &BracesManifest,
    role_opt: Option<Principal>,
    session_id: &str,
    cmd: &str,
) -> Result<HookDecision, Box<dyn std::error::Error>> {
    let payload = serde_json::json!({
        "session_id": session_id,
        "tool": "Bash",
        "command": cmd,
    })
    .to_string();
    eval_tool(repo_root, manifest, role_opt, &payload)
}

// ============================================================================
// S49 — Non-shell recursive read isolation (root `.`, subtree overlap, scoped src/)
// ============================================================================

#[test]
fn round32_s49_recursive_read_isolation_non_shell_tools_and_kernel_wrap() -> TestResult {
    let dir = setup_repo()?;
    let manifest_toml = r#"schema_version = "2.0"

[sandbox.roles.worker]
deny_read = ["tests/**", "crates/*/tests/**", "**/*_test.rs", "**/tests/**"]
"#;
    let manifest = BracesManifest::parse_toml(manifest_toml)?.resolved();

    let blocked_tools = [
        r#"{"tool":"Grep","pattern":"SECRET"}"#,
        r#"{"tool":"Grep","pattern":"SECRET","path":"."}"#,
        r#"{"tool":"Grep","pattern":"SECRET","path":"crates/demo"}"#,
        r#"{"tool":"Grep","pattern":"SECRET","path":"nested_hidden"}"#,
        r#"{"tool":"Glob","pattern":"**/*.rs"}"#,
        r#"{"tool":"Glob","pattern":"**/*.rs","path":"."}"#,
        r#"{"tool":"find_by_name","Pattern":"**/*.rs"}"#,
        r#"{"tool":"search_files","pattern":"*_test.rs"}"#,
        r#"{"tool":"grep_search","query":"SECRET"}"#,
        r#"{"tool":"grep_search","query":"SECRET","SearchPath":"."}"#,
    ];
    for payload in blocked_tools {
        let dec = eval_tool(dir.path(), &manifest, Some(Principal::Implementer), payload)?;
        assert_eq!(
            dec.outcome,
            HookOutcome::Block,
            "S49 non-shell root/subtree recursive search MUST be blocked for worker: `{payload}`"
        );
        assert!(dec.reason.contains("blind isolation"));
    }

    // Scoped non-shell search inside allowed `src` or `crates/demo/src` MUST allow.
    for allowed_payload in [
        r#"{"tool":"Grep","pattern":"ok","path":"src"}"#,
        r#"{"tool":"Grep","pattern":"demo","path":"crates/demo/src"}"#,
        r#"{"tool":"Glob","pattern":"src/**/*.rs"}"#,
        r#"{"tool":"Glob","pattern":"**/*.rs","path":"src"}"#,
    ] {
        let dec = eval_tool(
            dir.path(),
            &manifest,
            Some(Principal::Implementer),
            allowed_payload,
        )?;
        assert_eq!(
            dec.outcome,
            HookOutcome::Allow,
            "S49 scoped search inside src MUST be allowed for worker: `{allowed_payload}`"
        );
    }

    // ADR-0003: Shell commands for worker are never nested into `braces sandbox run`;
    // isolation for shell commands is enforced by Projected View + Agent-native sandbox.
    for cmd in ["rg SECRET", "rg SECRET crates", "fd secret"] {
        let dec = eval_bash(dir.path(), &manifest, Some(Principal::Implementer), "s49-wrap", cmd)?;
        assert_eq!(dec.outcome, HookOutcome::Allow);
        assert_eq!(
            dec.overwrite_command, None,
            "ADR-0003: Agent Shell MUST NOT be wrapped via overwrite_command: `{cmd}`"
        );
    }

    // Verifier (no deny_read) is allowed to search root without overwrite wrapping.
    let verifier_grep = eval_tool(
        dir.path(),
        &manifest,
        Some(Principal::Orchestrator),
        r#"{"session_id":"s49-v","tool":"Grep","pattern":"SECRET","path":"."}"#,
    )?;
    assert_eq!(verifier_grep.outcome, HookOutcome::Allow);
    assert_eq!(verifier_grep.overwrite_command, None);

    Ok(())
}

// ============================================================================
// S48 / S50 / S51 — Control-plane hard-Block (all roles) & kernel sandbox wrap
// ============================================================================

#[test]
fn round32_s48_s50_s51_control_plane_blocks_and_shell_wraps_into_seatbelt() -> TestResult {
    let dir = setup_repo()?;
    let manifest = BracesManifest::default().resolved();

    // Explicit shell writes to control-plane (`braces.toml`) hard-Block even with `role=None`.
    for cmd in [
        "bash -O extglob -c 'echo x > braces.toml'",
        "bash -euo pipefail -c 'echo x > braces.toml'",
        "echo x > braces.toml",
    ] {
        let w_dec = eval_bash(dir.path(), &manifest, Some(Principal::Implementer), "s50-w", cmd)?;
        assert_eq!(
            w_dec.outcome,
            HookOutcome::Block,
            "control-plane shell write MUST Block for worker: `{cmd}`"
        );
        assert_eq!(w_dec.overwrite_command, None);
        let n_dec = eval_bash(dir.path(), &manifest, None, "s50-n", cmd)?;
        assert_eq!(
            n_dec.outcome,
            HookOutcome::Block,
            "control-plane shell write MUST Block even for role=None: `{cmd}`"
        );
    }

    // Secrets (`.env`, `*.key`) MUST hard-Block even for `role=None` and `Verifier`.
    for secret_payload in [
        r#"{"session_id":"sec-1","tool":"Read","file_path":".env"}"#,
        r#"{"session_id":"sec-2","tool":"Read","file_path":"certs/prod.key"}"#,
    ] {
        let none_dec = eval_tool(dir.path(), &manifest, None, secret_payload)?;
        assert_eq!(none_dec.outcome, HookOutcome::Block);
        let ver_dec = eval_tool(
            dir.path(),
            &manifest,
            Some(Principal::Orchestrator),
            secret_payload,
        )?;
        assert_eq!(ver_dec.outcome, HookOutcome::Block);
    }

    // Explicit protected tokens inside inline scripts MUST hard-Block pre-flight.
    let awk_cmd = r#"awk 'BEGIN{getline x < "tests/secret_test.rs"; print x}'"#;
    let dec = eval_bash(dir.path(), &manifest, Some(Principal::Implementer), "s51-w", awk_cmd)?;
    assert_eq!(
        dec.outcome,
        HookOutcome::Block,
        "inline script referencing protected path MUST hard-Block for worker: `{awk_cmd}`, got {dec:?}"
    );
    assert_eq!(dec.overwrite_command, None);

    // ADR-0003: inline python / shell control-flow indirection is confined by Projected View +
    // Agent-native sandbox, never nested into `braces sandbox run`.
    for cmd in [
        r#"python3 -c "open('braces.toml', 'wt').write('x')""#,
        r#"f=braces.toml; if false; then f=src/ok.rs; fi; echo x > "$f""#,
    ] {
        let flow_dec = eval_bash(dir.path(), &manifest, Some(Principal::Implementer), "s51-w-flow", cmd)?;
        assert_eq!(flow_dec.overwrite_command, None);
    }

    // Benign commands on src/ are allowed without overwrite wrapping for both Worker and Verifier.
    for cmd in [
        "cd src && cd sub && cat ok.rs",
        r#"python3 -c "print(open('src/ok.rs', 'r').read())""#,
        "awk '/a/ || /b/ {print $1}' src/ok.rs",
    ] {
        let w_dec = eval_bash(dir.path(), &manifest, Some(Principal::Implementer), "s51-ok", cmd)?;
        assert_eq!(
            w_dec.outcome,
            HookOutcome::Allow,
            "benign command MUST be allowed: `{cmd}`"
        );
        assert_eq!(w_dec.overwrite_command, None);

        let v_dec = eval_bash(
            dir.path(),
            &manifest,
            Some(Principal::Orchestrator),
            "s51-v-ok",
            cmd,
        )?;
        assert_eq!(v_dec.outcome, HookOutcome::Allow);
        assert_eq!(v_dec.overwrite_command, None);
    }
    Ok(())
}
