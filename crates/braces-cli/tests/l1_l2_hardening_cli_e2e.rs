use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-l1l2-hard-cli-{prefix}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }

    fn write(&self, rel: &str, content: &str) -> Result<(), std::io::Error> {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(full, content)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn run_braces(repo: &Path, args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(env!("CARGO_BIN_EXE_braces"))
        .current_dir(repo)
        .args(args)
        .output()
}

#[test]
fn cli_dag_detects_tsconfig_paths_alias_reverse_layer_and_private_seam_bypass() -> TestResult {
    let tmp = TempDir::new("dag-tsconfig")?;
    tmp.write(
        "braces.toml",
        r#"schema_version = "2.0"

[daemon]
enabled = false

[architecture.dag]
enabled = true
public_seam_names = ["api", "contracts"]

[[architecture.dag.layers]]
name = "L0_shared"
rank = 0
packages = ["shared"]

[[architecture.dag.layers]]
name = "L1_billing"
rank = 1
packages = ["billing"]
"#,
    )?;
    tmp.write(
        "tsconfig.json",
        r#"{
  "compilerOptions": {
    "baseUrl": ".",
    "paths": {
      "@billing/*": ["packages/billing/src/*"]
    }
  }
}
"#,
    )?;
    tmp.write(
        "packages/shared/src/use_billing.ts",
        "import { db } from \"@billing/internal/db\";\nexport const leak = db;\n",
    )?;
    tmp.write(
        "packages/billing/src/internal/db.ts",
        "export const db = { ready: true };\n",
    )?;

    let out = run_braces(&tmp.path, &["dag", "--format", "json"])?;
    assert!(
        !out.status.success(),
        "braces dag must fail closed when low-layer TS imports @billing/internal/db"
    );
    let payload: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let findings = payload
        .as_array()
        .ok_or_else(|| format!("expected top-level findings array in braces dag JSON: {payload}"))?;
    assert!(
        findings
            .iter()
            .any(|f| f.get("rule_id").and_then(serde_json::Value::as_str)
                == Some("dag-layer-direction-violation")),
        "expected dag-layer-direction-violation in braces dag output, got: {payload}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.get("rule_id").and_then(serde_json::Value::as_str)
                == Some("dag-private-seam-violation")),
        "expected dag-private-seam-violation in braces dag output, got: {payload}"
    );
    Ok(())
}

#[test]
fn cli_toolchain_preserves_multiline_rustc_error_header_for_span() -> TestResult {
    let tmp = TempDir::new("toolchain-rustc-header")?;
    tmp.write(
        "braces.toml",
        r#"schema_version = "2.0"
[rules]
use_builtin_packs = false
[daemon]
enabled = false
[toolchain]
enforce_in_check = true
typecheck_commands = [[
  "sh", "-c",
  "printf 'error[E0308]: mismatched types\n --> src/lib.rs:4:5\n  |\n4 |     \"bad\"\n  |     ^^^^^ expected i32, found &str\nerror[E0425]: cannot find value `missing` in this scope\n --> src/lib.rs:8:9\n' >&2; exit 1"
]]
format_check_commands = []
"#,
    )?;
    tmp.write("src/lib.rs", "pub fn ok() -> i32 { 1 }\n")?;

    let init = run_braces(&tmp.path, &["ratchet", "init", "--no-cache"])?;
    assert!(
        init.status.success(),
        "ratchet init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let check = run_braces(
        &tmp.path,
        &["check", "--toolchain", "--no-cache", "--format", "json"],
    )?;
    assert!(!check.status.success());

    let payload: serde_json::Value = serde_json::from_slice(&check.stdout)?;
    let violations = payload
        .get("violations")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| format!("expected violations array: {payload}"))?;

    let v_line4 = violations
        .iter()
        .find(|v| {
            v.get("file_path").and_then(serde_json::Value::as_str) == Some("src/lib.rs")
                && v.get("line").and_then(serde_json::Value::as_u64) == Some(4)
        })
        .ok_or_else(|| format!("missing src/lib.rs:4 violation in {payload}"))?;
    let msg4 = v_line4
        .get("message")
        .and_then(serde_json::Value::as_str)
        .ok_or("missing message on line 4 violation")?;
    assert!(
        msg4.contains("E0308") && msg4.contains("mismatched types"),
        "expected rustc error[E0308] header to be preserved on src/lib.rs:4 violation, got: `{msg4}`"
    );

    let v_line8 = violations
        .iter()
        .find(|v| {
            v.get("file_path").and_then(serde_json::Value::as_str) == Some("src/lib.rs")
                && v.get("line").and_then(serde_json::Value::as_u64) == Some(8)
        })
        .ok_or_else(|| format!("missing src/lib.rs:8 violation in {payload}"))?;
    let msg8 = v_line8
        .get("message")
        .and_then(serde_json::Value::as_str)
        .ok_or("missing message on line 8 violation")?;
    assert!(
        msg8.contains("E0425"),
        "expected rustc error[E0425] header on src/lib.rs:8 violation, got: `{msg8}`"
    );

    Ok(())
}

#[test]
fn cli_scan_disambiguates_cross_file_same_name_function_collisions() -> TestResult {
    let tmp = TempDir::new("scan-fn-collision")?;
    tmp.write(
        "braces.toml",
        r#"schema_version = "2.0"
[daemon]
enabled = false
[rules]
use_builtin_packs = true
"#,
    )?;
    tmp.write("src/a_collision.rs", "pub fn get_metric() -> f64 { 1.0 }\n")?;
    tmp.write(
        "src/z_collision.rs",
        "pub fn get_metric() -> String { String::new() }\n",
    )?;
    tmp.write(
        "src/lib.rs",
        "use crate::a_collision::get_metric;\npub fn bad() -> bool { get_metric() == 0.3 }\n",
    )?;
    tmp.write(
        "src/safe_str.rs",
        "use crate::z_collision::get_metric;\npub fn safe() -> bool { get_metric() == \"ok\" }\n",
    )?;

    let out = run_braces(&tmp.path, &["scan", "--no-cache", "--format", "json"])?;
    assert!(
        out.status.success(),
        "braces scan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: braces_ir::ScanReport = serde_json::from_slice(&out.stdout)?;
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.file_path == "src/lib.rs" && f.rule_id == "rs-no-float-equality"),
        "expected rs-no-float-equality on src/lib.rs via a_collision::get_metric, got: {:#?}",
        report.findings
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.file_path == "src/safe_str.rs" && f.rule_id == "rs-no-float-equality"),
        "z_collision::get_metric (String) must not false-positive rs-no-float-equality: {:#?}",
        report.findings
    );
    Ok(())
}
