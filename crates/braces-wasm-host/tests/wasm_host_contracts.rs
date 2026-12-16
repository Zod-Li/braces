use braces_ir::{FindingCategory, FreezeWindowSpec};
use braces_wasm_host::{
    CiProvider, WasmHostError, evaluate_release_window, execute_wasm_plugin, generate_ci_pipeline,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn wasm_plugin_executes_valid_wat_with_fuel_metering() -> TestResult {
    let dir = tempfile::tempdir()?;
    let plugin_path = dir.path().join("valid_plugin.wat");

    let payload = r#"[{"rule_id":"wasm-demo","message":"plugin detected pattern","line":2}]"#;
    let escaped = payload.replace('"', "\\\"");
    let len = payload.len();
    let wat_src = format!(
        r#"(module
  (memory (export "memory") 1)
  (data (i32.const 4096) "{escaped}")
  (func (export "braces_analyze") (param $ptr i32) (param $len i32) (result i64)
    (i64.or
      (i64.shl (i64.const 4096) (i64.const 32))
      (i64.const {len})
    )
  )
)"#
    );
    std::fs::write(&plugin_path, wat_src)?;

    let report = execute_wasm_plugin(
        &plugin_path,
        &[("src/app.py", "python", "x = 1\ny = 2\n")],
        50_000,
    )?;

    assert_eq!(report.fuel_limit, 50_000);
    assert!(report.fuel_consumed > 0);
    assert_eq!(report.findings.len(), 1);
    let finding = &report.findings[0];
    assert_eq!(finding.category, FindingCategory::PluginFinding);
    assert_eq!(finding.rule_id, "wasm-demo");
    assert_eq!(finding.file_path, "src/app.py");
    assert_eq!(finding.span.start_line, 2);

    Ok(())
}

#[test]
fn wasm_plugin_terminates_infinite_loop_deterministically_on_fuel_exhaustion() -> TestResult {
    let dir = tempfile::tempdir()?;
    let plugin_path = dir.path().join("infinite_loop.wat");

    let wat_src = r#"(module
  (memory (export "memory") 1)
  (func (export "braces_analyze") (param i32 i32) (result i64)
    (loop $spin
      (br $spin)
    )
    (i64.const 0)
  )
)"#;
    std::fs::write(&plugin_path, wat_src)?;

    let err = execute_wasm_plugin(
        &plugin_path,
        &[("src/lib.rs", "rust", "pub fn ok() {}")],
        5_000,
    )
    .err()
    .ok_or("expected infinite loop WASM plugin to exhaust fuel")?;

    assert!(
        matches!(err, WasmHostError::FuelExhausted(5_000)),
        "expected WasmHostError::FuelExhausted(5_000), got {err:?}"
    );

    Ok(())
}

#[test]
fn ci_pipeline_generator_supports_all_three_providers() {
    let gh = generate_ci_pipeline(CiProvider::GithubActions);
    assert!(gh.contains("braces gate --path . --toolchain") && gh.contains("jobs:"));

    let gl = generate_ci_pipeline(CiProvider::GitlabCi);
    assert!(gl.contains("braces gate --path . --toolchain") && gl.contains("script:"));

    let mq = generate_ci_pipeline(CiProvider::LocalMergeQueue);
    assert!(mq.contains("braces gate --path . --toolchain"));
}

#[test]
fn release_window_enforces_midnight_freeze_and_human_override() -> TestResult {
    let dir = tempfile::tempdir()?;
    let receipt_path = dir.path().join("human_override.json");
    let receipt_json = serde_json::json!({
        "spec_path": "docs/release.md",
        "spec_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "approver": "boyuli",
        "rationale": "emergency hotfix approved",
        "accepted_unix_secs": 1_700_000_000u64
    });
    std::fs::write(&receipt_path, serde_json::to_string_pretty(&receipt_json)?)?;

    let windows = vec![FreezeWindowSpec {
        name: "overnight-prod-freeze".to_owned(),
        start_hour_utc: 22,
        end_hour_utc: 4,
        reason: "After-hours market close freeze".to_owned(),
    }];

    // Inside cross-midnight freeze (23:00 and 02:00 UTC) without override -> denied.
    for frozen_hour in [22u8, 23, 0, 2, 3] {
        let v = evaluate_release_window(&windows, frozen_hour, None)?;
        assert!(!v.allowed, "hour {frozen_hour} should be frozen");
        assert_eq!(v.active_freeze.as_deref(), Some("overnight-prod-freeze"));
        assert!(!v.override_verified);
    }

    // Outside freeze (12:00 UTC) -> allowed.
    let open = evaluate_release_window(&windows, 12, None)?;
    assert!(open.allowed);
    assert!(open.active_freeze.is_none());

    // Inside freeze (23:00 UTC) WITH valid HumanAcceptReceipt -> allowed via override.
    let overridden = evaluate_release_window(&windows, 23, Some(&receipt_path))?;
    assert!(overridden.allowed);
    assert!(overridden.override_verified);

    Ok(())
}
