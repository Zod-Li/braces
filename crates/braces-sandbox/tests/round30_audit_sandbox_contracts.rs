use std::os::unix::fs::symlink;
use std::path::Path;

use braces_ir::{BracesManifest, SandboxRole};
use braces_sandbox::{
    HookDecision, HookEvalContext, HookOutcome, HookPhase, evaluate_hook_event, run_in_sandbox,
};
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
    write_file(root, "tests/secret_test.rs", "fn secret() {}\n")?;
    write_file(root, "src/clean/app.rs", "pub fn app() {}\n")?;
    write_file(root, "src/clean/lib.rs", "pub fn lib() {}\n")?;
    write_file(root, "src/clean/tmp.rs", "pub fn tmp() {}\n")?;
    std::fs::create_dir_all(root.join("src/sym"))?;
    symlink("../../tests/secret_test.rs", root.join("src/sym/link.rs"))?;
    symlink("../../braces.toml", root.join("src/sym/cfg.toml"))?;
    Ok(dir)
}

fn eval_tool(
    repo_root: &Path,
    manifest: &BracesManifest,
    payload_json: &str,
) -> Result<HookDecision, Box<dyn std::error::Error>> {
    let decision = evaluate_hook_event(&HookEvalContext {
        repo_root,
        manifest,
        phase: HookPhase::PreTool,
        agent: "claude-code",
        role_opt: Some(SandboxRole::Worker),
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
    eval_tool(repo_root, manifest, &payload)
}

// ============================================================================
// S41 — Non-shell symlink canonical-first blocking & OS kernel symlink defense
// ============================================================================

#[test]
fn round30_s41_symlink_canonical_first_and_kernel_seatbelt_isolation() -> TestResult {
    let dir = setup_repo()?;
    let manifest = BracesManifest::default().resolved();

    // 1. Non-shell tools reading/writing symlinks to protected targets MUST block.
    for (tool, path) in [
        ("Read", "src/sym/link.rs"),
        ("Write", "src/sym/cfg.toml"),
        ("Edit", "src/sym/cfg.toml"),
    ] {
        let payload = serde_json::json!({
            "tool": tool,
            "file_path": path,
        })
        .to_string();
        let dec = eval_tool(dir.path(), &manifest, &payload)?;
        assert_eq!(
            dec.outcome,
            HookOutcome::Block,
            "non-shell `{tool}` on symlink `{path}` pointing to protected target must block"
        );
    }

    // 2. Shell symlink access is wrapped into OS kernel Seatbelt, which blocks at VFS level.
    let sym_dec = eval_bash(dir.path(), &manifest, "cat src/sym/link.rs")?;
    assert_eq!(sym_dec.outcome, HookOutcome::Allow);
    assert!(
        sym_dec
            .overwrite_command
            .as_deref()
            .is_some_and(|w| w.starts_with("braces sandbox run --role worker -- /bin/sh -c "))
    );

    #[cfg(target_os = "macos")]
    {
        let read_sym = run_in_sandbox(
            dir.path(),
            SandboxRole::Worker,
            &manifest,
            &["cat".to_owned(), "src/sym/link.rs".to_owned()],
        )?;
        assert_ne!(
            read_sym.exit_code, 0,
            "OS Seatbelt kernel MUST deny reading symlink pointing to tests/secret_test.rs"
        );
        let write_sym = run_in_sandbox(
            dir.path(),
            SandboxRole::Worker,
            &manifest,
            &[
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                "echo x >> src/sym/cfg.toml".to_owned(),
            ],
        )?;
        assert_ne!(
            write_sym.exit_code, 0,
            "OS Seatbelt kernel MUST deny writing symlink pointing to braces.toml"
        );
    }

    // 3. Benign controls in clean subdirectory (zero false positives).
    for cmd in [
        "ls src/clean/*.rs",
        "cat src/clean/app.rs",
        "rm -f src/clean/tmp.rs",
        "cat src/clean/{app,lib}.rs",
    ] {
        let dec = eval_bash(dir.path(), &manifest, cmd)?;
        assert_eq!(
            dec.outcome,
            HookOutcome::Allow,
            "S41 benign command in clean subdir MUST be allowed: `{cmd}`"
        );
    }
    Ok(())
}

// ============================================================================
// S42 & S43 — Pre-flight governance guards & kernel-wrapped shell execution
// ============================================================================

#[test]
fn round30_s42_s43_governance_flags_blocked_and_obfuscated_shell_kernel_wrapped() -> TestResult {
    let dir = setup_repo()?;
    let manifest = BracesManifest::default().resolved();

    for cmd in [
        "BRACES_SANDBOX_ROLE=admin cargo test",
        "git commit --no-verify -m x",
        "cat tests/secret_test.rs",
        "rm -f braces.toml",
        "echo x > braces.toml",
    ] {
        let dec = eval_bash(dir.path(), &manifest, cmd)?;
        assert_eq!(
            dec.outcome,
            HookOutcome::Block,
            "governance/explicit shell command MUST be blocked pre-flight: `{cmd}`"
        );
    }

    for cmd in [
        r"rm -f $'\142races.toml'",
        "X=bra; X+=ces.toml; rm -f $X",
        r#"echo "Y=1" | sh"#,
    ] {
        let dec = eval_bash(dir.path(), &manifest, cmd)?;
        assert_eq!(dec.outcome, HookOutcome::Allow);
        assert!(
            dec.overwrite_command
                .as_deref()
                .is_some_and(|w| w.starts_with("braces sandbox run --role worker -- /bin/sh -c ")),
            "obfuscated command MUST be routed to kernel sandbox: `{cmd}`"
        );
    }

    for cmd in [
        "cat <<'EOF' | grep hello\nhello world\nEOF",
        r"printf 'src/clean/app.rs\n' | xargs cat",
        "git status",
    ] {
        let dec = eval_bash(dir.path(), &manifest, cmd)?;
        assert_eq!(dec.outcome, HookOutcome::Allow);
    }
    Ok(())
}
