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
        max_shrink_iters: 32,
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

fn write_file(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, content)
}

proptest! {
    #![proptest_config(det_cfg(6, 0x0000_2026_3010))]

    #[test]
    fn prop_cli_contracts_check_codegen_drift_and_zero_worktree_mutation(
        ver_tag in "[a-z0-9]{4,10}",
        introduce_drift in any::<bool>(),
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path();

        write_file(
            repo,
            "braces.toml",
            concat!(
                "schema_version = \"2.0\"\n",
                "[project]\nname = \"codegen-cli-pbt\"\n",
                "[rules]\nuse_builtin_packs = false\n",
                "[daemon]\nenabled = false\n",
                "[architecture.dag]\nenabled = false\n",
                "[[contracts.codegen]]\n",
                "name = \"api-gen\"\n",
                "schema_path = \"proto/api.schema\"\n",
                "command = [\"/bin/sh\", \"-c\", \"mkdir -p gen && printf '// gen:' > gen/api.rs && cat proto/api.schema >> gen/api.rs\"]\n",
                "output_paths = [\"gen/api.rs\"]\n",
            ),
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let schema_body = format!("v={ver_tag}\n");
        write_file(repo, "proto/api.schema", &schema_body)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let committed_gen = if introduce_drift {
            format!("// DRIFTED_{ver_tag}\n")
        } else {
            format!("// gen:{schema_body}")
        };
        write_file(repo, "gen/api.rs", &committed_gen)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let out = run_braces(repo, &["contracts", "check", "--format", "json"])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let has_drift = stdout.contains("contract-codegen-drift");

        prop_assert_eq!(
            has_drift,
            introduce_drift,
            "braces contracts check drift mismatch (introduce_drift={}): stdout={} stderr={}",
            introduce_drift,
            stdout,
            String::from_utf8_lossy(&out.stderr)
        );
        prop_assert_eq!(
            out.status.success(),
            !introduce_drift,
            "braces contracts check exit code mismatch (introduce_drift={}): rc={:?}",
            introduce_drift,
            out.status.code()
        );

        // Worktree generated file MUST remain byte-for-byte untouched.
        let after = fs::read_to_string(repo.join("gen/api.rs"))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(
            after,
            committed_gen,
            "braces contracts check must NEVER mutate worktree files"
        );
    }
}


#[test]
fn cli_check_and_gate_ingest_external_sarif_and_handle_unavailable_tools() -> TestResult {
    let tmp = TempDir::new()?;
    let repo = tmp.path();

    write_file(
        repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"ext-sarif-cli\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
            "[external_tools]\n",
            "enabled = true\n",
            "linters = [\"nonexistent_linter_xyz_999\"]\n",
            "sarif_paths = [\"reports/java.sarif\"]\n",
            "timeout_secs = 5\n",
        ),
    )?;
    write_file(repo, "src/App.java", "public class App {}\n")?;
    write_file(
        repo,
        "reports/java.sarif",
        &serde_json::json!({
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "error-prone" } },
                "results": [{
                    "ruleId": "BoxedPrimitiveEquality",
                    "level": "error",
                    "message": { "text": "Use Objects.equals instead of ==" },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "src/App.java" },
                            "region": { "startLine": 1, "startColumn": 1 }
                        }
                    }]
                }]
            }]
        })
        .to_string(),
    )?;

    let out = run_braces(repo, &["check", "--format", "json"])?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(3),
        "unavailable configured linter must fail closed with EXIT_INDETERMINATE (3): stdout={stdout} stderr={stderr}"
    );
    assert!(
        stderr.to_ascii_lowercase().contains("unavailable"),
        "expected unavailable notice on stderr: stderr={stderr}"
    );

    // Without the unavailable linter, the ingested external SARIF finding fails the gate cleanly.
    write_file(
        repo,
        "braces.toml",
        concat!(
            "schema_version = \"2.0\"\n",
            "[project]\nname = \"ext-sarif-cli\"\n",
            "[rules]\nuse_builtin_packs = false\n",
            "[daemon]\nenabled = false\n",
            "[architecture.dag]\nenabled = false\n",
            "[external_tools]\n",
            "enabled = true\n",
            "sarif_paths = [\"reports/java.sarif\"]\n",
            "timeout_secs = 5\n",
        ),
    )?;
    let sarif_out = run_braces(repo, &["check", "--format", "json"])?;
    let sarif_stdout = String::from_utf8_lossy(&sarif_out.stdout);
    assert!(
        !sarif_out.status.success(),
        "ingested external SARIF error must fail braces check: stdout={sarif_stdout}"
    );
    assert!(
        sarif_stdout.contains("BoxedPrimitiveEquality"),
        "expected ingested SARIF ruleId in braces check output: stdout={sarif_stdout}"
    );
    Ok(())
}

fn run_braces_with_stdin(
    repo: &Path,
    args: &[&str],
    stdin_payload: &str,
) -> Result<Output, std::io::Error> {
    let mut child = Command::new(BRACES_BIN)
        .env_remove("BRACES_AGENT_CONTEXT")
        .current_dir(repo)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_payload.as_bytes())?;
    }
    child.wait_with_output()
}

proptest! {
    #![proptest_config(det_cfg(4, 0x0000_2026_3012))]

    /// M3-fix1 (#137/#138): CLI (`check` / `contracts check`) and MCP (`braces_check` /
    /// `braces_verify_contracts`) MUST stay 100% consistent on `[external_tools]` (valid SARIF
    /// with non-string PropertyBag, corrupt SARIF Fail-Closed, and explicit `Unavailable` notice)
    /// and `[[contracts.codegen]]` (drift detection + `unavailable:` evolution tool status).
    #[test]
    fn prop_cli_and_mcp_parity_for_external_tools_failed_unavailable_and_codegen(
        tag in "[a-z0-9]{3,7}",
        corrupt_sarif in any::<bool>(),
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = tmp.path();
        let fake_linter = format!("nonexistent_linter_{tag}");
        let fake_evo = format!("nonexistent_evo_{tag}");

        let manifest = format!(
            concat!(
                "schema_version = \"2.0\"\n",
                "[project]\nname = \"mcp-cli-m3-parity\"\n",
                "[rules]\nuse_builtin_packs = false\n",
                "[daemon]\nenabled = false\n",
                "[architecture.dag]\nenabled = false\n",
                "[external_tools]\n",
                "enabled = true\n",
                "linters = [\"{linter}\"]\n",
                "sarif_paths = [\"reports/ext.sarif\"]\n",
                "timeout_secs = 5\n",
                "[[contracts.codegen]]\n",
                "name = \"api-gen\"\n",
                "schema_path = \"proto/api.schema\"\n",
                "command = [\"/bin/sh\", \"-c\", \"mkdir -p gen && printf '// fresh\\n' > gen/api.rs\"]\n",
                "output_paths = [\"gen/api.rs\"]\n",
                "evolution_tool = \"{evo}\"\n",
            ),
            linter = fake_linter,
            evo = fake_evo,
        );
        write_file(repo, "braces.toml", &manifest)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        write_file(repo, "src/App.java", "public class App {}\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        write_file(repo, "proto/api.schema", "v=1\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        write_file(repo, "gen/api.rs", "// DRIFTED\n")
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        let sarif_body = if corrupt_sarif {
            "{BROKEN_SARIF_JSON".to_owned()
        } else {
            serde_json::json!({
                "version": "2.1.0",
                "runs": [{
                    "tool": { "driver": { "name": "error-prone" } },
                    "results": [{
                        "ruleId": "NullAway",
                        "level": "error",
                        "message": { "text": "nullable deref" },
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": "src/App.java" },
                                "region": { "startLine": 1, "startColumn": 1 }
                            }
                        }],
                        "properties": {
                            "tags": ["nullness"],
                            "confidence": 0.99,
                            "fixable": false
                        }
                    }]
                }]
            })
            .to_string()
        };
        write_file(repo, "reports/ext.sarif", &sarif_body)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;

        // 1. CLI `braces check`: MUST fail closed (non-zero) AND explicitly surface unavailable linter.
        let cli_check = run_braces(repo, &["check", "--format", "json"])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let cli_check_err = String::from_utf8_lossy(&cli_check.stderr);
        let cli_check_out = String::from_utf8_lossy(&cli_check.stdout);
        prop_assert!(
            !cli_check.status.success(),
            "CLI braces check must fail closed (corrupt_sarif={}): stdout={} stderr={}",
            corrupt_sarif,
            cli_check_out,
            cli_check_err
        );
        prop_assert!(
            cli_check_err.to_ascii_lowercase().contains("unavailable")
                || cli_check_out.to_ascii_lowercase().contains("unavailable"),
            "CLI braces check must explicitly report unavailable linter `{}`: stdout={} stderr={}",
            fake_linter,
            cli_check_out,
            cli_check_err
        );

        // 2. CLI `braces contracts check`: MUST fail on codegen drift AND explicitly report unavailable evolution_tool.
        let cli_contracts = run_braces(repo, &["contracts", "check", "--format", "json"])
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let cli_c_err = String::from_utf8_lossy(&cli_contracts.stderr);
        let cli_c_out = String::from_utf8_lossy(&cli_contracts.stdout);
        prop_assert!(
            !cli_contracts.status.success() && cli_c_out.contains("contract-codegen-drift"),
            "CLI contracts check must catch codegen drift: stdout={} stderr={}",
            cli_c_out,
            cli_c_err
        );
        prop_assert!(
            cli_c_err.to_ascii_lowercase().contains("unavailable")
                || cli_c_out.to_ascii_lowercase().contains("unavailable"),
            "CLI contracts check must surface unavailable evolution_tool `{}`: stdout={} stderr={}",
            fake_evo,
            cli_c_out,
            cli_c_err
        );

        // 3. MCP `braces_check` & `braces_verify_contracts` parity over real stdio!
        let mcp_requests = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"braces-m3-pbt","version":"1.0.0"}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"braces_check","arguments":{"path":"."}}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"braces_verify_contracts","arguments":{"path":"."}}}"#,
            "\n"
        );
        let root_str = repo
            .to_str()
            .ok_or_else(|| TestCaseError::fail("non-utf8 repo path"))?;
        let mcp_out = run_braces_with_stdin(repo, &["mcp", "serve", "--path", root_str], mcp_requests)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            mcp_out.status.success(),
            "mcp serve failed: stderr={}",
            String::from_utf8_lossy(&mcp_out.stderr)
        );
        let mcp_stdout = String::from_utf8_lossy(&mcp_out.stdout);
        let lines: Vec<&str> = mcp_stdout.lines().collect();
        prop_assert!(
            lines.len() >= 3,
            "expected >= 3 JSON-RPC responses from mcp serve, got: {}",
            mcp_stdout
        );

        let check_line = lines[1];
        let check_rpc: serde_json::Value = serde_json::from_str(check_line)
            .map_err(|e| TestCaseError::fail(format!("invalid MCP check JSON: {e}: {check_line}")))?;
        let check_text = check_rpc
            .pointer("/result/content/0/text")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if corrupt_sarif {
            let is_err = check_rpc
                .pointer("/result/isError")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
                || check_rpc.get("error").is_some();
            prop_assert!(
                is_err || check_text.contains("Failed") || check_text.contains("error"),
                "MCP braces_check must fail closed on corrupt SARIF: {}",
                check_line
            );
        } else {
            let is_err = check_rpc
                .pointer("/result/isError")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
                || check_rpc.get("error").is_some();
            if is_err {
                prop_assert!(
                    check_text.contains("exit 3")
                        && check_text.to_ascii_lowercase().contains("unavailable"),
                    "MCP braces_check error must reflect EXIT_INDETERMINATE (3) for unavailable linter: {}",
                    check_line
                );
            } else {
                let payload: serde_json::Value = serde_json::from_str(check_text).map_err(|e| {
                    TestCaseError::fail(format!(
                        "invalid MCP braces_check text JSON: {e}: {check_text}"
                    ))
                })?;
                prop_assert_eq!(
                    payload.get("passed").and_then(serde_json::Value::as_bool),
                    Some(false),
                    "MCP braces_check must report passed=false on external SARIF finding: {}",
                    check_text
                );
                prop_assert!(
                    check_text.contains("NullAway"),
                    "MCP braces_check must include NullAway finding: {}",
                    check_text
                );
            }
        }

        let contracts_line = lines[2];
        prop_assert!(
            contracts_line.contains("contract-codegen-drift"),
            "MCP braces_verify_contracts must detect codegen drift: {}",
            contracts_line
        );
        prop_assert!(
            contracts_line.to_ascii_lowercase().contains("unavailable"),
            "MCP braces_verify_contracts must surface unavailable evolution_tool status: {}",
            contracts_line
        );
    }
}
