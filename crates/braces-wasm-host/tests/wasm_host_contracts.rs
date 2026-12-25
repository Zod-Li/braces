use braces_ir::{FindingCategory, Severity};
use braces_wasm_host::{CiProvider, WasmHostError, execute_wasm_plugin, generate_ci_pipeline};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn build_demo_wat(payload: &str) -> String {
    let escaped = payload.replace('"', "\\\"");
    let len = payload.len();
    format!(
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
    )
}

#[test]
fn wasm_plugin_executes_valid_wat_with_fuel_metering_across_multiple_files() -> TestResult {
    let dir = tempfile::tempdir()?;
    let plugin_path = dir.path().join("valid_plugin.wat");
    let payload = r#"[{"rule_id":"wasm-demo","message":"plugin detected pattern","line":2}]"#;
    std::fs::write(&plugin_path, build_demo_wat(payload))?;

    let report = execute_wasm_plugin(
        &plugin_path,
        &[
            ("src/app.py", "python", "x = 1\ny = 2\n"),
            ("src/worker.rs", "rust", "pub fn a() {}\npub fn b() {}\n"),
        ],
        50_000,
    )?;

    assert_eq!(report.fuel_limit, 50_000);
    assert!(report.fuel_consumed > 0);
    assert!(report.fuel_consumed < report.fuel_limit);
    assert_eq!(report.findings.len(), 2);

    let first = &report.findings[0];
    assert_eq!(first.category, FindingCategory::PluginFinding);
    assert_eq!(first.severity, Severity::Error);
    assert_eq!(first.rule_id, "wasm-demo");
    assert_eq!(first.file_path, "src/app.py");
    assert_eq!(first.span.start_line, 2);
    assert!(first.message.contains("plugin detected pattern"));

    let second = &report.findings[1];
    assert_eq!(second.file_path, "src/worker.rs");
    assert_eq!(second.rule_id, "wasm-demo");
    assert_eq!(second.span.start_line, 2);

    Ok(())
}

#[test]
fn wasm_plugin_terminates_infinite_loop_and_rejects_invalid_plugins() -> TestResult {
    let dir = tempfile::tempdir()?;
    let loop_path = dir.path().join("infinite_loop.wat");
    let wat_src = r#"(module
  (memory (export "memory") 1)
  (func (export "braces_analyze") (param i32 i32) (result i64)
    (loop $spin
      (br $spin)
    )
    (i64.const 0)
  )
)"#;
    std::fs::write(&loop_path, wat_src)?;

    let err = execute_wasm_plugin(
        &loop_path,
        &[("src/lib.rs", "rust", "pub fn ok() {}")],
        5_000,
    )
    .err()
    .ok_or("expected infinite loop WASM plugin to exhaust fuel")?;
    assert!(
        matches!(err, WasmHostError::FuelExhausted(5_000)),
        "expected WasmHostError::FuelExhausted(5_000), got {err:?}"
    );

    let missing_path = dir.path().join("does_not_exist.wat");
    let missing_err = execute_wasm_plugin(
        &missing_path,
        &[("src/lib.rs", "rust", "pub fn ok() {}")],
        5_000,
    );
    assert!(missing_err.is_err());

    let no_export_path = dir.path().join("missing_export.wat");
    std::fs::write(&no_export_path, "(module (memory (export \"memory\") 1))")?;
    let no_export_err = execute_wasm_plugin(
        &no_export_path,
        &[("src/lib.rs", "rust", "pub fn ok() {}")],
        5_000,
    );
    assert!(no_export_err.is_err());

    let corrupt_path = dir.path().join("corrupt.wat");
    std::fs::write(&corrupt_path, "(module (broken syntax")?;
    let corrupt_err = execute_wasm_plugin(
        &corrupt_path,
        &[("src/lib.rs", "rust", "pub fn ok() {}")],
        5_000,
    );
    assert!(corrupt_err.is_err());

    Ok(())
}

#[test]
fn ci_pipeline_generator_supports_all_three_providers_without_release_window() {
    let gh = generate_ci_pipeline(CiProvider::GithubActions);
    assert!(gh.contains("braces gate --path . --toolchain"));
    assert!(gh.contains("jobs:"));
    assert!(!gh.contains("check-release-window"));

    let gl = generate_ci_pipeline(CiProvider::GitlabCi);
    assert!(gl.contains("braces gate --path . --toolchain"));
    assert!(gl.contains("script:"));
    assert!(!gl.contains("check-release-window"));

    let mq = generate_ci_pipeline(CiProvider::LocalMergeQueue);
    assert!(mq.contains("braces gate --path . --toolchain"));
    assert!(!mq.contains("check-release-window"));
    assert_eq!(mq, generate_ci_pipeline(CiProvider::LocalMergeQueue));
}
