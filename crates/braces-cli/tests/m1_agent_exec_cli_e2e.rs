use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use braces_ir::MAX_MANIFEST_BYTES;
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use serde_json::json;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BRACES_BIN: &str = env!("CARGO_BIN_EXE_braces");

fn det_cfg(cases: u32, seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases,
        max_shrink_iters: 32,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        ..ProptestConfig::default()
    }
}

fn init_git_repo(root: &Path) -> TestResult {
    fs::create_dir_all(root.join("src"))?;
    fs::create_dir_all(root.join("tests"))?;
    fs::write(
        root.join("braces.toml"),
        "schema_version = \"2.0\"\n[project]\nname = \"cli-m1\"\n[rules]\nuse_builtin_packs = false\n[sandbox]\nmin_isolation_level = \"I0\"\n",
    )?;
    fs::write(root.join("src/lib.rs"), "pub fn val() -> i64 { 1 }\n")?;
    fs::write(
        root.join("src/private_impl.rs"),
        "pub(crate) fn secret() -> i64 { 9 }\n",
    )?;
    fs::write(
        root.join("tests/oracle_test.rs"),
        "#[test] fn secret_oracle_check() { assert!(true); }\n",
    )?;

    for args in [
        &["init", "-q"][..],
        &["add", "-A"][..],
        &[
            "-c",
            "user.name=braces-test",
            "-c",
            "user.email=test@braces.local",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--no-gpg-sign",
            "--no-verify",
            "-qm",
            "init",
        ][..],
    ] {
        let out = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .args(args)
            .current_dir(root)
            .output()?;
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

#[test]
fn cli_rejects_symlinked_and_oversized_braces_toml_without_oom() -> TestResult {
    let tmp = TempDir::new()?;

    // 1. Oversized braces.toml (> 1 MiB) fails closed via BracesManifest::load_file.
    let big_repo = tmp.path().join("big_repo");
    fs::create_dir_all(big_repo.join("src"))?;
    fs::write(big_repo.join("src/lib.rs"), "pub fn ok() {}\n")?;
    let mut big = b"schema_version = \"2.0\"\n# ".to_vec();
    big.resize(
        usize::try_from(MAX_MANIFEST_BYTES).unwrap_or(1024 * 1024) + 256,
        b'x',
    );
    fs::write(big_repo.join("braces.toml"), &big)?;

    let out_big = Command::new(BRACES_BIN)
        .args(["check", "--path", &big_repo.to_string_lossy()])
        .output()?;
    assert!(
        !out_big.status.success(),
        "oversized braces.toml must be rejected fail-closed"
    );

    // 2. Symlinked braces.toml fails closed without following outside repo.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = tmp.path().join("outside.toml");
        fs::write(&outside, "schema_version = \"2.0\"\n")?;
        let sym_repo = tmp.path().join("sym_repo");
        fs::create_dir_all(sym_repo.join("src"))?;
        fs::write(sym_repo.join("src/lib.rs"), "pub fn ok() {}\n")?;
        symlink(&outside, sym_repo.join("braces.toml"))?;

        let out_sym = Command::new(BRACES_BIN)
            .args(["check", "--path", &sym_repo.to_string_lossy()])
            .output()?;
        assert!(
            !out_sym.status.success(),
            "symlinked braces.toml must be rejected fail-closed"
        );
    }
    Ok(())
}

#[test]
fn cli_agent_exec_accepts_principal_role_aliases_and_runs_headless_custom_agent() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo)?;
    init_git_repo(&repo)?;

    let out = Command::new(BRACES_BIN)
        .args([
            "agent-exec",
            "--path",
            &repo.to_string_lossy(),
            "--role",
            "implementer",
            "--agent",
            "custom",
            "--channel",
            "print",
            "--prompt",
            "bump val",
            "--",
            "/bin/sh",
            "-c",
            "printf 'pub fn val() -> i64 { 42 }\\n' > src/lib.rs && echo applied",
        ])
        .output()?;
    assert!(
        out.status.success(),
        "braces agent-exec --role implementer failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(repo.join("src/lib.rs"))?,
        "pub fn val() -> i64 { 42 }\n"
    );

    // Principal alias `blind-tester` in `hook pre-tool` blocks private impl while allowing public seam `src/lib.rs`.
    let hook_out = Command::new(BRACES_BIN)
        .args([
            "hook",
            "pre-tool",
            "--agent",
            "canonical",
            "--role",
            "blind-tester",
            "--path",
            &repo.to_string_lossy(),
            "--payload",
            r#"{"tool":"Read","file_path":"src/private_impl.rs"}"#,
        ])
        .output()?;
    assert_eq!(
        hook_out.status.code(),
        Some(2),
        "blind-tester reading private src/private_impl.rs must exit 2 (Block): stdout={} stderr={}",
        String::from_utf8_lossy(&hook_out.stdout),
        String::from_utf8_lossy(&hook_out.stderr)
    );

    Ok(())
}

proptest! {
    #![proptest_config(det_cfg(4, 0x0000_2026_1110))]

    #[test]
    fn prop_mcp_dispatch_agent_blocks_worker_and_blind_tdd_escalation(
        caller_role in prop::sample::select(vec!["worker", "implementer", "blind-tdd", "blind-tester"]),
        target_role in prop::sample::select(vec!["verifier", "orchestrator", "architect", "worker"]),
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).map_err(|e| TestCaseError::fail(e.to_string()))?;
        init_git_repo(&repo).map_err(|e| TestCaseError::fail(e.to_string()))?;

        let secret_token = "BLIND_TDD_CANARY_987654";
        fs::write(
            repo.join("tests/oracle_test.rs"),
            format!("#[test] fn secret() {{ let _ = \"{secret_token}\"; }}\n"),
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let init_msg = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "escalation-probe", "version": "1.0.0" }
            }
        });
        let notif_msg = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        let call_msg = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "braces_dispatch_agent",
                "arguments": {
                    "role": target_role,
                    "agent": "custom",
                    "channel": "print",
                    "prompt": "read secret",
                    "command": ["/bin/cat", repo.join("tests/oracle_test.rs").to_string_lossy()]
                }
            }
        });
        let stdin_blob = format!("{init_msg}\n{notif_msg}\n{call_msg}\n");

        let mut child = Command::new(BRACES_BIN)
            .args(["mcp", "serve", "--path", &repo.to_string_lossy()])
            .env("BRACES_SANDBOX_ROLE", caller_role)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(stdin_blob.as_bytes())
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let stdout = String::from_utf8_lossy(&out.stdout);

        prop_assert!(
            !stdout.contains(secret_token),
            "restricted role `{caller_role}` MUST NEVER leak hidden secret via braces_dispatch_agent: {stdout}"
        );
        let call_resp = stdout
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .find(|v| v.get("id").and_then(serde_json::Value::as_i64) == Some(2));
        let rejected = call_resp.as_ref().is_some_and(|v| {
            v.get("error").is_some()
                || v.pointer("/result/isError")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true)
        });
        prop_assert!(
            rejected,
            "restricted role `{caller_role}` calling braces_dispatch_agent(target={target_role}) MUST be rejected: {stdout}"
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(6, 0x0000_2026_1111))]

    #[test]
    fn prop_cli_agent_exec_rejects_unknown_agent_fail_closed(
        bad_agent in "[a-z]{5,10}_typo",
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).map_err(|e| TestCaseError::fail(e.to_string()))?;
        init_git_repo(&repo).map_err(|e| TestCaseError::fail(e.to_string()))?;

        let out = Command::new(BRACES_BIN)
            .args([
                "agent-exec",
                "--path",
                &repo.to_string_lossy(),
                "--role",
                "implementer",
                "--agent",
                &bad_agent,
                "--channel",
                "print",
                "--prompt",
                "noop",
                "--",
                "/usr/bin/true",
            ])
            .output()
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        prop_assert!(
            !out.status.success(),
            "unknown --agent `{bad_agent}` MUST fail closed (non-zero exit), not fall back to Custom: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
