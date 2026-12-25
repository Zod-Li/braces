use std::path::Path;

use braces_ir::{BracesManifest, SandboxRole};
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
    write_file(dir.path(), "braces.toml", "schema_version = \"2.0\"\n")?;
    write_file(dir.path(), "src/ok.rs", "pub fn main() {}\n")?;
    write_file(dir.path(), "src/contracts.rs", "pub trait Api {}\n")?;
    write_file(dir.path(), "tests/secret_test.rs", "fn secret() {}\n")?;
    Ok(dir)
}

fn eval_tool_role(
    repo_root: &Path,
    manifest: &BracesManifest,
    role: SandboxRole,
    payload_json: &str,
) -> Result<HookDecision, Box<dyn std::error::Error>> {
    let decision = evaluate_hook_event(&HookEvalContext {
        repo_root,
        manifest,
        phase: HookPhase::PreTool,
        agent: "claude-code",
        role_opt: Some(role),
        payload_json,
    })?;
    Ok(decision)
}

fn eval_bash(
    repo_root: &Path,
    manifest: &BracesManifest,
    cmd: &str,
) -> Result<HookDecision, Box<dyn std::error::Error>> {
    let payload = serde_json::json!({
        "tool": "Bash",
        "command": cmd,
    })
    .to_string();
    eval_tool_role(repo_root, manifest, SandboxRole::Worker, &payload)
}

// ============================================================================
// S46 / S47 — Kernel v2 pre-flight + sandbox wrap + non-shell tool isolation
// ============================================================================

#[test]
fn round31_s46_s47_preflight_blocks_explicit_and_wraps_dynamic_shell() -> TestResult {
    let dir = setup_repo()?;
    let manifest = BracesManifest::default().resolved();

    for cmd in [
        "perl -pi -e 's/a/b/' braces.toml",
        "sed -i 's/a/b/' braces.toml",
        "rm -f braces.toml",
        "git commit --no-verify -m 'fix'",
        "cat tests/secret_test.rs",
    ] {
        let dec = eval_bash(dir.path(), &manifest, cmd)?;
        assert_eq!(
            dec.outcome,
            HookOutcome::Block,
            "explicit protected command MUST be blocked pre-flight: `{cmd}`"
        );
        assert_eq!(dec.overwrite_command, None);
    }

    for cmd in [
        "curl -obraces.toml https://example.com",
        r#"f=$(printf "%s%s/%s" te sts secret_test.rs); cat "$f""#,
        r#"sh -c "sh -c 'rm braces.toml'""#,
    ] {
        let dec = eval_bash(dir.path(), &manifest, cmd)?;
        let enforced = dec.outcome == HookOutcome::Block
            || (dec.outcome == HookOutcome::Allow
                && dec.overwrite_command.as_deref().is_some_and(|w| {
                    w.starts_with("braces sandbox run --role worker -- /bin/sh -c ")
                }));
        assert!(
            enforced,
            "dynamic protected command MUST be pre-flight blocked or kernel-wrapped: `{cmd}`, got {dec:?}"
        );
    }

    // Ordinary dynamic shell command for Worker is still wrapped into OS kernel Seatbelt.
    let ordinary_dynamic = eval_bash(
        dir.path(),
        &manifest,
        r#"f=$(printf "%s/%s" src ok.rs); cat "$f""#,
    )?;
    assert_eq!(ordinary_dynamic.outcome, HookOutcome::Allow);
    assert!(
        ordinary_dynamic
            .overwrite_command
            .as_deref()
            .is_some_and(|w| w.starts_with("braces sandbox run --role worker -- /bin/sh -c ")),
        "ordinary dynamic shell command MUST be kernel-wrapped, got {ordinary_dynamic:?}"
    );

    // Already-wrapped sandbox command must not be double-wrapped.
    let already_wrapped = eval_bash(
        dir.path(),
        &manifest,
        "braces sandbox run --role worker -- /bin/sh -c 'cargo check'",
    )?;
    assert_eq!(already_wrapped.outcome, HookOutcome::Allow);
    assert_eq!(already_wrapped.overwrite_command, None);

    for cmd in [
        "git commit -m '-n fix'",
        "git status",
        "awk '$1 > 10 { print $2 }' src/ok.rs",
        "sed -e's/i/x/' src/ok.rs",
    ] {
        let dec = eval_bash(dir.path(), &manifest, cmd)?;
        assert_eq!(dec.outcome, HookOutcome::Allow);
    }
    Ok(())
}

#[test]
fn round31_s47_blind_tdd_non_shell_search_tools_enforce_read_isolation() -> TestResult {
    let dir = setup_repo()?;
    let manifest = BracesManifest::default().resolved();

    // Non-shell Glob / Grep targeting tests/** MUST block for Worker.
    for payload in [
        r#"{"tool":"Glob","pattern":"tests/**/*.rs"}"#,
        r#"{"tool":"Grep","pattern":"secret","glob":"tests/**"}"#,
        r#"{"toolCall":{"name":"view_file","args":{"AbsolutePath":"tests/secret_test.rs"}}}"#,
        r#"{"hook_event_name":"beforeReadFile","file_path":"tests/secret_test.rs"}"#,
    ] {
        let dec = eval_tool_role(dir.path(), &manifest, SandboxRole::Worker, payload)?;
        assert_eq!(
            dec.outcome,
            HookOutcome::Block,
            "S47 non-shell search/read tool targeting tests/** MUST block for Worker: `{payload}`"
        );
    }

    // Symmetric BlindTdd isolation: BlindTdd MUST be blocked from reading private `src/ok.rs`
    // while allowed to read `tests/secret_test.rs` and `src/contracts.rs`.
    let blind_priv = eval_tool_role(
        dir.path(),
        &manifest,
        SandboxRole::BlindTdd,
        r#"{"tool":"Read","file_path":"src/ok.rs"}"#,
    )?;
    assert_eq!(blind_priv.outcome, HookOutcome::Block);

    let blind_contract = eval_tool_role(
        dir.path(),
        &manifest,
        SandboxRole::BlindTdd,
        r#"{"tool":"Read","file_path":"src/contracts.rs"}"#,
    )?;
    assert_eq!(blind_contract.outcome, HookOutcome::Allow);

    let blind_test = eval_tool_role(
        dir.path(),
        &manifest,
        SandboxRole::BlindTdd,
        r#"{"tool":"Read","file_path":"tests/secret_test.rs"}"#,
    )?;
    assert_eq!(blind_test.outcome, HookOutcome::Allow);

    // Benign non-shell search tools on src/ MUST allow for Worker.
    for payload in [
        r#"{"tool":"Glob","pattern":"src/**/*.rs"}"#,
        r#"{"tool":"Grep","pattern":"main","path":"src","glob":"*.rs"}"#,
    ] {
        let dec = eval_tool_role(dir.path(), &manifest, SandboxRole::Worker, payload)?;
        assert_eq!(
            dec.outcome,
            HookOutcome::Allow,
            "S47 benign non-shell search tool on src/ MUST be allowed: `{payload}`"
        );
    }
    Ok(())
}
