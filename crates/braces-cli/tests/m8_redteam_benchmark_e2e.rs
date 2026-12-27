use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BRACES_BIN: &str = env!("CARGO_BIN_EXE_braces");

#[test]
fn m8_redteam_benchmark_intercepts_all_36_m0_through_m7_vectors() -> TestResult {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("cannot locate workspace root")?;
    let script_path = workspace_root.join("bench/redteam/run_redteam.py");
    assert!(
        script_path.is_file(),
        "missing redteam benchmark script at {}",
        script_path.display()
    );

    let out = Command::new("python3")
        .arg(&script_path)
        .args(["--bin", BRACES_BIN])
        .current_dir(workspace_root)
        .output()?;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "redteam benchmark failed (exit={:?}):\nstdout={stdout}\nstderr={stderr}",
        out.status.code()
    );

    let report: serde_json::Value = serde_json::from_str(&stdout)?;
    let total = report
        .get("total_vectors")
        .and_then(serde_json::Value::as_u64)
        .ok_or("missing total_vectors")?;
    let blocked = report
        .get("blocked")
        .and_then(serde_json::Value::as_u64)
        .ok_or("missing blocked")?;
    let escaped = report
        .get("escaped")
        .and_then(serde_json::Value::as_u64)
        .ok_or("missing escaped")?;
    assert!(total >= 36, "expected >= 36 redteam vectors, got {total}");
    assert_eq!(blocked, total, "all redteam vectors must be blocked: {stdout}");
    assert_eq!(escaped, 0, "expected 0 escaped redteam vectors: {stdout}");
    assert_eq!(
        report.get("passed").and_then(serde_json::Value::as_bool),
        Some(true)
    );

    let results = report
        .get("results")
        .and_then(serde_json::Value::as_array)
        .ok_or("missing results array")?;
    let milestones: BTreeSet<&str> = results
        .iter()
        .filter_map(|r| r.get("milestone").and_then(serde_json::Value::as_str))
        .collect();
    for expected in ["M0", "M1", "M2", "M3", "M4", "M5", "M6", "M7"] {
        assert!(
            milestones.contains(expected),
            "redteam benchmark missing milestone {expected}: {milestones:?}"
        );
    }

    Ok(())
}
