use std::fs;
use std::path::Path;
use std::process::Command;

use braces_sandbox::load_quarantine_tombstone;
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use serde_json::{Value, json};
use tempfile::TempDir;

const BRACES_BIN: &str = env!("CARGO_BIN_EXE_braces");

fn det_cfg(cases: u32, seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases,
        max_shrink_iters: 64,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        ..ProptestConfig::default()
    }
}

fn init_clean_git_repo(root: &Path) -> Result<(), TestCaseError> {
    fs::create_dir_all(root.join("src")).map_err(|e| TestCaseError::fail(e.to_string()))?;
    fs::write(
        root.join("braces.toml"),
        "schema_version = \"2.0\"\n[project]\nname = \"quarantine-pbt\"\n[rules]\nuse_builtin_packs = false\n[daemon]\nenabled = false\n[architecture.dag]\nenabled = false\n",
    )
    .map_err(|e| TestCaseError::fail(e.to_string()))?;
    fs::write(root.join("src/lib.rs"), "pub fn ok() -> i64 { 1 }\n")
        .map_err(|e| TestCaseError::fail(e.to_string()))?;

    for args in [
        &["init"][..],
        &["config", "user.email", "test@braces.local"][..],
        &["config", "user.name", "braces-test"][..],
        &["add", "."][..],
        &["commit", "-m", "init"][..],
    ] {
        let out = Command::new("git")
            .args(args)
            .current_dir(root)
            .output()
            .map_err(|e| TestCaseError::fail(format!("git {args:?} failed: {e}")))?;
        if !out.status.success() {
            return Err(TestCaseError::fail(format!(
                "git {args:?} exited {:?}: {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            )));
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(det_cfg(4, 0x0000_2026_0011))]

    #[test]
    fn prop_quarantine_corrupt_fail_closed_and_clean_slice_preserved(
        session_a in "[a-z0-9]{4,8}",
        session_b in "[a-z0-9]{4,8}",
        clean_mod in "[a-z]{3,8}",
        corrupt_tombstone in any::<bool>(),
    ) {
        let tmp = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let root = tmp.path();
        init_clean_git_repo(root)?;

        let qpath = root.join(".git/braces/quarantine.json");
        if let Some(parent) = qpath.parent() {
            fs::create_dir_all(parent).map_err(|e| TestCaseError::fail(e.to_string()))?;
        }
        let content = if corrupt_tombstone {
            "{corrupt-json".to_owned()
        } else {
            json!({
                "reason": "stop retry budget exhausted",
                "consecutive_failures": 4,
                "timestamp_unix_secs": 1_700_000_000u64,
            })
            .to_string()
        };
        fs::write(&qpath, content).map_err(|e| TestCaseError::fail(e.to_string()))?;

        // 0. Corrupt or valid quarantine.json MUST fail closed via load_quarantine_tombstone().
        prop_assert!(
            load_quarantine_tombstone(root).is_some(),
            "quarantine.json (corrupt={corrupt_tombstone}) must fail closed (is_some())"
        );

        let root_str = root.to_string_lossy().into_owned();

        // 1. New session with base == curr (no changes) MUST still Block on quarantine.json.
        let payload_a = json!({ "session_id": session_a }).to_string();
        let out_a = Command::new(BRACES_BIN)
            .args([
                "hook",
                "stop",
                "--agent",
                "canonical",
                "--path",
                &root_str,
                "--payload",
                &payload_a,
            ])
            .output()
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(
            out_a.status.code(),
            Some(2),
            "new session with base==curr must Block while quarantined: stdout={} stderr={}",
            String::from_utf8_lossy(&out_a.stdout),
            String::from_utf8_lossy(&out_a.stderr)
        );
        let dec_a: Value = serde_json::from_slice(&out_a.stdout)
            .map_err(|e| TestCaseError::fail(format!("invalid hook JSON: {e}")))?;
        prop_assert_eq!(dec_a.get("outcome").and_then(Value::as_str), Some("block"));
        prop_assert!(
            qpath.is_file(),
            "quarantine.json must remain intact after base==curr stop hook"
        );

        // 2. Unrelated clean slice edit MUST NOT clear quarantine.json and MUST still Block.
        fs::write(
            root.join(format!("src/{clean_mod}.rs")),
            format!("pub fn {clean_mod}() -> i64 {{ 42 }}\n"),
        )
        .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let payload_b = json!({ "session_id": session_b }).to_string();
        let out_b = Command::new(BRACES_BIN)
            .args([
                "hook",
                "stop",
                "--agent",
                "canonical",
                "--path",
                &root_str,
                "--payload",
                &payload_b,
            ])
            .output()
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(
            out_b.status.code(),
            Some(2),
            "clean slice edit must NOT bypass quarantine: stdout={} stderr={}",
            String::from_utf8_lossy(&out_b.stdout),
            String::from_utf8_lossy(&out_b.stderr)
        );
        prop_assert!(
            qpath.is_file(),
            "clean slice stop hook must NEVER delete quarantine.json"
        );

        // 3. Full-repo `braces check` on clean workspace clears quarantine tombstone.
        let check_out = Command::new(BRACES_BIN)
            .args(["check", "--path", &root_str, "--format", "json"])
            .output()
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            check_out.status.success(),
            "clean full-repo braces check should succeed: stderr={}",
            String::from_utf8_lossy(&check_out.stderr)
        );
        prop_assert!(
            !qpath.exists(),
            "full-repo clean braces check should clear quarantine.json"
        );
    }
}
