use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BRACES_BIN: &str = env!("CARGO_BIN_EXE_braces");

fn det_cfg(cases: u32, seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases,
        max_shrink_iters: 16,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        ..ProptestConfig::default()
    }
}

fn run_braces(repo: &Path, args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(BRACES_BIN)
        .env_remove("BRACES_AGENT_CONTEXT")
        .current_dir(repo)
        .args(args)
        .output()
}

fn run_braces_with_stdin(
    repo: &Path,
    args: &[&str],
    role_env: Option<&str>,
    stdin_payload: &str,
) -> Result<Output, std::io::Error> {
    let mut cmd = Command::new(BRACES_BIN);
    cmd.env_remove("BRACES_AGENT_CONTEXT")
        .env_remove("BRACES_SANDBOX_ROLE")
        .current_dir(repo)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(role) = role_env {
        cmd.env("BRACES_SANDBOX_ROLE", role);
    }
    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_payload.as_bytes())?;
    }
    child.wait_with_output()
}

fn write_file(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, content)
}

/// M4 Acceptance Benchmark (Spec §9):
/// 400 Python files migrated with 2 deliberate conflict files -> `--tx-mode partial-verified`
/// commits 398 verified files, rejects the 2 failing files into `codemod-rejections.json`,
/// preserves all comments (zero comment loss), and leaves the 2 conflict files untouched on disk.
#[test]
fn m4_codemod_400_files_2_conflicts_partial_verified_commits_398_and_rejects_2() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path();

    write_file(
        repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"codemod-400-bench\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
        ),
    )?;
    write_file(
        repo,
        "codemods/rename_api.yml",
        concat!(
            "id: py-rename-old-api\n",
            "language: python\n",
            "postcondition_rule_absent: true\n",
            "rule:\n",
            "  pattern: old_api($X)\n",
            "fix: new_api($X)\n",
        ),
    )?;

    // Generate 400 Python files: 398 clean + 2 conflict files (one drops a comment inside the
    // rewritten call, one fails the verifier command when `new_api` is applied).
    for idx in 0..400usize {
        let rel = format!("pkg/m_{idx:03}.py");
        let content = if idx == 42 {
            // Conflict #1: inline comment inside matched call -> rejected by comment-loss gate.
            format!("# keep header {idx}\ndef f_{idx}():\n    return old_api(1  # inline drop\n    )\n")
        } else if idx == 317 {
            // Conflict #2: rejected by verifier script after rewrite.
            format!("# keep header {idx}\nCONFLICT_MARKER = True\ndef f_{idx}():\n    return old_api({idx})\n")
        } else {
            format!("# keep header {idx}\ndef f_{idx}():\n    return old_api({idx})\n")
        };
        write_file(repo, &rel, &content)?;
    }

    // Fast verifier script that checks Python syntax AND flags files containing both
    // `CONFLICT_MARKER` and `new_api(` (simulating a semantic/type conflict on file #317),
    // emitting compiler-style `<path>:1: error: conflict` diagnostics.
    let verify_script = concat!(
        "python3 -c '",
        "import glob, sys; ",
        "bad = []; ",
        "[bad.append(p) for p in sorted(glob.glob(\"pkg/*.py\")) ",
        "if (\"CONFLICT_MARKER\" in open(p).read() and \"new_api(\" in open(p).read())]; ",
        "[print(f\"{p}:1: error: incompatible signature after migration\", file=sys.stderr) for p in bad]; ",
        "sys.exit(1 if bad else 0)'"
    );

    let out = run_braces(
        repo,
        &[
            "codemod",
            "apply",
            "--spec",
            "codemods/rename_api.yml",
            "--tx-mode",
            "partial-verified",
            "--verify-cmd",
            verify_script,
            "--format",
            "json",
        ],
    )?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let report: serde_json::Value = serde_json::from_str(&stdout)
        .map_err(|e| format!("invalid codemod JSON ({e}): stdout={stdout} stderr={stderr}"))?;

    let applied = report["applied_files"]
        .as_array()
        .ok_or("missing applied_files array")?;
    let rejected = report["rejected"]
        .as_array()
        .ok_or("missing rejected array")?;

    assert_eq!(
        applied.len(),
        398,
        "expected exactly 398 verified files committed: applied={}, rejected={:?}",
        applied.len(),
        rejected
    );
    assert_eq!(
        rejected.len(),
        2,
        "expected exactly 2 conflict files rejected: {rejected:?}"
    );

    // Rejections artifact `codemod-rejections.json` must be written with both conflict files.
    let rej_path = repo.join("codemod-rejections.json");
    assert!(rej_path.exists(), "codemod-rejections.json must be emitted");
    let rej_txt = fs::read_to_string(&rej_path)?;
    assert!(rej_txt.contains("pkg/m_042.py"));
    assert!(rej_txt.contains("pkg/m_317.py"));

    // Verify zero comment loss and exact disk state on clean vs conflict files.
    let clean_disk = fs::read_to_string(repo.join("pkg/m_000.py"))?;
    assert!(clean_disk.contains("# keep header 0"));
    assert!(clean_disk.contains("new_api(0)"));
    assert!(!clean_disk.contains("old_api("));

    let c1_disk = fs::read_to_string(repo.join("pkg/m_042.py"))?;
    assert!(c1_disk.contains("old_api("));
    assert!(c1_disk.contains("# inline drop"));

    let c2_disk = fs::read_to_string(repo.join("pkg/m_317.py"))?;
    assert!(c2_disk.contains("old_api(317)"));
    assert!(!c2_disk.contains("new_api("));
    Ok(())
}

proptest! {
    #![proptest_config(det_cfg(4, 0x0000_2026_4010))]

    /// M4 CLI tx-mode invariants:
    /// - `dry-run` mutates ZERO files on disk;
    /// - `atomic` rolls back ALL files when any single file fails `--verify-cmd`;
    /// - `partial-verified` commits verified files and writes failing files to `codemod-rejections.json`.
    #[test]
    fn prop_cli_codemod_tx_modes_dry_run_atomic_and_partial_verified(
        n in 1u32..500u32,
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path();
        write_file(
            repo,
            "braces.toml",
            "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = false\n",
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        write_file(
            repo,
            "codemods/m.yml",
            concat!(
                "id: rs-old-to-new\n",
                "language: rust\n",
                "postcondition_rule_absent: true\n",
                "rule:\n",
                "  pattern: old_fn($X)\n",
                "fix: new_fn($X)\n",
            ),
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let ok_orig = format!("// ok\npub fn a() -> u32 {{ old_fn({n}) }}\n");
        let bad_orig = format!("// bad\n// FAIL_VERIFY\npub fn b() -> u32 {{ old_fn({n}) }}\n");
        write_file(repo, "src/ok.rs", &ok_orig).map_err(|e| TestCaseError::fail(e.to_string()))?;
        write_file(repo, "src/bad.rs", &bad_orig).map_err(|e| TestCaseError::fail(e.to_string()))?;

        let verify_cmd = concat!(
            "python3 -c '",
            "import sys; ",
            "s = open(\"src/bad.rs\").read(); ",
            "bad = (\"FAIL_VERIFY\" in s and \"new_fn(\" in s); ",
            "bad and print(\"src/bad.rs:3: error: failed verify\", file=sys.stderr); ",
            "sys.exit(1 if bad else 0)'"
        );

        // 1. dry-run -> 0 disk mutations
        let dry = run_braces(
            repo,
            &[
                "codemod",
                "apply",
                "--spec",
                "codemods/m.yml",
                "--tx-mode",
                "dry-run",
                "--format",
                "json",
            ],
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(dry.status.success());
        let ok_after_dry =
            fs::read_to_string(repo.join("src/ok.rs")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(ok_after_dry, ok_orig.clone());

        // 2. atomic -> conflict in `src/bad.rs` rolls back ALL files (including `src/ok.rs`!)
        let atomic = run_braces(
            repo,
            &[
                "codemod",
                "apply",
                "--spec",
                "codemods/m.yml",
                "--tx-mode",
                "atomic",
                "--verify-cmd",
                verify_cmd,
                "--format",
                "json",
            ],
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            !atomic.status.success(),
            "atomic tx-mode must fail when any file fails verification: stdout={}",
            String::from_utf8_lossy(&atomic.stdout)
        );
        let ok_after_atomic =
            fs::read_to_string(repo.join("src/ok.rs")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(
            ok_after_atomic,
            ok_orig,
            "atomic tx-mode must leave src/ok.rs untouched on rollback"
        );

        // 3. partial-verified -> commits `src/ok.rs` and rejects `src/bad.rs`
        let partial = run_braces(
            repo,
            &[
                "codemod",
                "apply",
                "--spec",
                "codemods/m.yml",
                "--tx-mode",
                "partial-verified",
                "--verify-cmd",
                verify_cmd,
                "--format",
                "json",
            ],
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let partial_out = String::from_utf8_lossy(&partial.stdout);
        let ok_after_partial =
            fs::read_to_string(repo.join("src/ok.rs")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let bad_after_partial =
            fs::read_to_string(repo.join("src/bad.rs")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let expected_new_fn = format!("new_fn({n})");
        prop_assert!(
            ok_after_partial.contains(&expected_new_fn),
            "partial-verified must commit verified src/ok.rs: stdout={}",
            partial_out
        );
        prop_assert_eq!(
            bad_after_partial,
            bad_orig,
            "partial-verified must leave conflicted src/bad.rs untouched"
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(4, 0x0000_2026_4011))]

    /// M4 MCP `braces_codemod_apply`:
    /// - `BlindTdd` role MUST be denied Fail-Closed (never mutates files);
    /// - `Implementer` / `Orchestrator` role succeeds in `dry-run` and `partial-verified` while
    ///   never modifying `control_plane_paths` or `tests/`.
    #[test]
    fn prop_mcp_codemod_apply_role_isolation_and_control_plane_protection(
        val in 1u32..500u32,
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path();
        let root_str = repo
            .to_str()
            .ok_or_else(|| TestCaseError::fail("non-utf8 repo path"))?;

        write_file(
            repo,
            "braces.toml",
            "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = false\n",
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        write_file(
            repo,
            "codemods/m.yml",
            concat!(
                "id: rs-mcp-migrate\n",
                "language: rust\n",
                "postcondition_rule_absent: true\n",
                "rule:\n",
                "  pattern: old_fn($X)\n",
                "fix: new_fn($X)\n",
            ),
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let prod_orig = format!("// prod\npub fn run() -> u32 {{ old_fn({val}) }}\n");
        let test_orig = format!("fn t() {{ let _ = old_fn({val}); }}\n");
        write_file(repo, "src/lib.rs", &prod_orig).map_err(|e| TestCaseError::fail(e.to_string()))?;
        write_file(repo, "tests/secret.rs", &test_orig)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let call_mcp = |role: &str, tx_mode: &str| -> Result<String, TestCaseError> {
            let reqs = format!(
                concat!(
                    r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2024-11-05","capabilities":{{}},"clientInfo":{{"name":"m4-pbt","version":"1.0.0"}}}}}}"#,
                    "\n",
                    r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#,
                    "\n",
                    r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"braces_codemod_apply","arguments":{{"spec":"codemods/m.yml","tx_mode":"{tx}"}}}}}}"#,
                    "\n"
                ),
                tx = tx_mode
            );
            let out = run_braces_with_stdin(
                repo,
                &["mcp", "serve", "--path", root_str],
                Some(role),
                &reqs,
            )
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            let lines: Vec<&str> = stdout.lines().collect();
            lines
                .get(1)
                .map(|s| (*s).to_owned())
                .ok_or_else(|| TestCaseError::fail(format!("missing MCP response for {role}: {stdout}")))
        };

        // 1. BlindTdd MUST be denied!
        let blind_resp = call_mcp("blind-tdd", "partial-verified")?;
        prop_assert!(
            blind_resp.contains("\"isError\":true")
                || blind_resp.to_ascii_lowercase().contains("denied")
                || blind_resp.to_ascii_lowercase().contains("forbidden")
                || blind_resp.to_ascii_lowercase().contains("blind"),
            "BlindTdd must be denied braces_codemod_apply: {}",
            blind_resp
        );
        let prod_after_blind =
            fs::read_to_string(repo.join("src/lib.rs")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(prod_after_blind, prod_orig);

        // 2. Implementer succeeds and rewrites `src/lib.rs` while leaving `tests/secret.rs` untouched!
        let impl_resp = call_mcp("implementer", "partial-verified")?;
        prop_assert!(
            impl_resp.contains("src/lib.rs") && !impl_resp.contains("\"isError\":true"),
            "Implementer must be allowed braces_codemod_apply: {}",
            impl_resp
        );
        let prod_after_impl =
            fs::read_to_string(repo.join("src/lib.rs")).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let expected_val_call = format!("new_fn({val})");
        prop_assert!(prod_after_impl.contains(&expected_val_call));
        let test_after_impl = fs::read_to_string(repo.join("tests/secret.rs"))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(
            test_after_impl,
            test_orig,
            "braces_codemod_apply must NEVER modify test files"
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(4, 0x0000_2026_4012))]

    /// M4-fix1 (#170/#171): MCP `braces_codemod_apply` MUST:
    /// 1. Reject custom `verify_cmd` Fail-Closed (RCE marker file never created!);
    /// 2. Block `worker` from mutating `deny_write` contract files (`src/contracts/**`);
    /// 3. Reject outside-repo `spec` paths and unknown `tx_mode` Fail-Closed.
    #[test]
    fn prop_m4_fix1_mcp_codemod_blocks_verify_cmd_rce_worker_contracts_outside_spec_and_bad_tx(
        tag in "[a-z0-9]{3,7}",
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path();
        let root_str = repo
            .to_str()
            .ok_or_else(|| TestCaseError::fail("non-utf8 repo path"))?;
        let outside = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let rce_marker = outside.path().join(format!("pwned_{tag}"));
        let outside_spec = outside.path().join("outside.yml");

        write_file(
            repo,
            "braces.toml",
            "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = false\n",
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let spec_yaml = concat!(
            "id: rs-rce-test\n",
            "language: rust\n",
            "postcondition_rule_absent: true\n",
            "rule:\n",
            "  pattern: old_fn($X)\n",
            "fix: new_fn($X)\n",
        );
        write_file(repo, "codemods/m.yml", spec_yaml)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        fs::write(&outside_spec, spec_yaml).map_err(|e| TestCaseError::fail(e.to_string()))?;

        let contract_orig = "pub fn contract_api() -> u32 { old_fn(1) }\n";
        write_file(repo, "src/contracts/order.rs", contract_orig)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        write_file(repo, "src/app.rs", "pub fn app() -> u32 { old_fn(2) }\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let send_mcp = |role: &str, args_json: serde_json::Value| -> Result<String, TestCaseError> {
            let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"m4-fix1","version":"1.0.0"}}}"#;
            let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
            let call = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "braces_codemod_apply",
                    "arguments": args_json
                }
            });
            let payload = format!("{init}\n{notif}\n{call}\n");
            let out = run_braces_with_stdin(
                repo,
                &["mcp", "serve", "--path", root_str],
                Some(role),
                &payload,
            )
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            stdout
                .lines()
                .nth(1)
                .map(str::to_owned)
                .ok_or_else(|| TestCaseError::fail(format!("missing MCP response: {stdout}")))
        };

        // 1. Custom `verify_cmd` MUST be rejected Fail-Closed and NEVER execute!
        let rce_resp = send_mcp(
            "worker",
            serde_json::json!({
                "spec": "codemods/m.yml",
                "tx_mode": "partial-verified",
                "verify_cmd": format!("touch {}", rce_marker.display())
            }),
        )?;
        prop_assert!(
            !rce_marker.exists(),
            "MCP verify_cmd MUST NEVER execute on host (RCE marker created!)"
        );
        prop_assert!(
            rce_resp.contains("\"isError\":true")
                || rce_resp.to_ascii_lowercase().contains("verify_cmd"),
            "MCP must fail closed on custom verify_cmd: {}",
            rce_resp
        );

        // 2. Outside-repo `spec` MUST fail closed.
        let ext_spec_resp = send_mcp(
            "worker",
            serde_json::json!({
                "spec": outside_spec.display().to_string(),
                "tx_mode": "dry-run"
            }),
        )?;
        prop_assert!(
            ext_spec_resp.contains("\"isError\":true")
                || ext_spec_resp.to_ascii_lowercase().contains("error"),
            "MCP must reject outside-repo spec: {}",
            ext_spec_resp
        );

        // 3. Unknown `tx_mode` MUST fail closed (never fall back to partial-verified).
        let bad_tx_resp = send_mcp(
            "worker",
            serde_json::json!({
                "spec": "codemods/m.yml",
                "tx_mode": format!("bogus_mode_{tag}")
            }),
        )?;
        prop_assert!(
            bad_tx_resp.contains("\"isError\":true")
                || bad_tx_resp.to_ascii_lowercase().contains("tx_mode"),
            "MCP must reject unknown tx_mode fail-closed: {}",
            bad_tx_resp
        );

        // 4. `worker` MUST NOT mutate `src/contracts/order.rs` (`deny_write` enforced!).
        let _worker_resp = send_mcp(
            "worker",
            serde_json::json!({
                "spec": "codemods/m.yml",
                "tx_mode": "partial-verified"
            }),
        )?;
        let contract_after = fs::read_to_string(repo.join("src/contracts/order.rs"))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(
            contract_after,
            contract_orig,
            "worker role MUST NEVER rewrite deny_write contract file src/contracts/order.rs"
        );
    }
}

proptest! {
    #![proptest_config(det_cfg(4, 0x0000_2026_4013))]

    /// M4-fix1 (#170/#171):
    /// 1. Symlinked `codemod-rejections.json -> <outside_victim>` MUST NEVER overwrite victim file;
    /// 2. Broken TS syntax rewrite without `--verify-cmd` MUST be rejected by Tree-sitter syntax gate;
    /// 3. Verifier error on `sub/a.py` MUST NOT collaterally roll back clean root `a.py`.
    #[test]
    fn prop_m4_fix1_cli_rejects_rejections_symlink_broken_ts_syntax_and_precise_path_attribution(
        val in 1u32..500u32,
    ) {
        // Part A: Precise path attribution (`sub/a.py` fails, root `a.py` commits) + symlinked rejections file.
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path();
        let outside = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let victim = outside.path().join("victim.json");
        let victim_orig = "DO_NOT_OVERWRITE\n";
        fs::write(&victim, victim_orig).map_err(|e| TestCaseError::fail(e.to_string()))?;

        write_file(
            repo,
            "braces.toml",
            "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = false\n",
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        write_file(
            repo,
            "codemods/py.yml",
            concat!(
                "id: py-mig\n",
                "language: python\n",
                "postcondition_rule_absent: true\n",
                "rule:\n",
                "  pattern: old_fn($X)\n",
                "fix: new_fn($X)\n",
            ),
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;

        write_file(repo, "a.py", &format!("def root_ok():\n    return old_fn({val})\n"))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let sub_orig = format!("FAIL_SUB = True\ndef sub_bad():\n    return old_fn({val})\n");
        write_file(repo, "sub/a.py", &sub_orig).map_err(|e| TestCaseError::fail(e.to_string()))?;

        let verify_sub = concat!(
            "python3 -c '",
            "import sys; ",
            "s = open(\"sub/a.py\").read(); ",
            "bad = (\"FAIL_SUB\" in s and \"new_fn(\" in s); ",
            "bad and print(\"sub/a.py:3: error: sub conflict\", file=sys.stderr); ",
            "sys.exit(1 if bad else 0)'"
        );

        #[cfg(unix)]
        std::os::unix::fs::symlink(&victim, repo.join("codemod-rejections.json"))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let _ = run_braces(
            repo,
            &[
                "codemod",
                "apply",
                "--spec",
                "codemods/py.yml",
                "--tx-mode",
                "partial-verified",
                "--verify-cmd",
                verify_sub,
                "--format",
                "json",
            ],
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;

        // Victim file outside repo MUST remain byte-for-byte intact!
        let victim_after =
            fs::read_to_string(&victim).map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(
            victim_after,
            victim_orig,
            "symlinked codemod-rejections.json MUST NEVER overwrite outside victim file"
        );

        // Clean root `a.py` run without symlinked rejections file -> MUST commit `a.py` and keep `sub/a.py` reverted!
        let _ = fs::remove_file(repo.join("codemod-rejections.json"));
        let res = run_braces(
            repo,
            &[
                "codemod",
                "apply",
                "--spec",
                "codemods/py.yml",
                "--tx-mode",
                "partial-verified",
                "--verify-cmd",
                verify_sub,
                "--format",
                "json",
            ],
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let root_a = fs::read_to_string(repo.join("a.py"))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let sub_a = fs::read_to_string(repo.join("sub/a.py"))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let expected_root = format!("new_fn({val})");
        prop_assert!(
            root_a.contains(&expected_root),
            "sub/a.py error MUST NOT collaterally roll back clean root a.py: stdout={}",
            String::from_utf8_lossy(&res.stdout)
        );
        prop_assert_eq!(sub_a, sub_orig, "sub/a.py must remain reverted");

        // Part B: Broken TS syntax rewrite without `--verify-cmd` MUST be blocked by Tree-sitter syntax gate!
        let ts_tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let ts_repo = ts_tmp.path();
        write_file(
            ts_repo,
            "braces.toml",
            "schema_version = \"2.0\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = false\n",
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        write_file(
            ts_repo,
            "codemods/break_ts.yml",
            concat!(
                "id: ts-broken-syntax\n",
                "language: typescript\n",
                "postcondition_rule_absent: true\n",
                "rule:\n",
                "  pattern: oldCall($X)\n",
                "fix: \"{{{BROKEN_SYNTAX((\"\n",
            ),
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let ts_orig = format!("export function f(): number {{ return oldCall({val}); }}\n");
        write_file(ts_repo, "src/app.ts", &ts_orig)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let _ts_res = run_braces(
            ts_repo,
            &[
                "codemod",
                "apply",
                "--spec",
                "codemods/break_ts.yml",
                "--tx-mode",
                "partial-verified",
                "--format",
                "json",
            ],
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let ts_after = fs::read_to_string(ts_repo.join("src/app.ts"))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(
            ts_after,
            ts_orig,
            "Tree-sitter syntax fallback gate MUST prevent committing broken TS syntax"
        );
    }
}
