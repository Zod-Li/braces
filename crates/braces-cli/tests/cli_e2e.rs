use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use braces_ir::from_sarif_json;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-cli-test-{prefix}-{}-{seq}",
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

fn run_braces(args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(env!("CARGO_BIN_EXE_braces"))
        .args(args)
        .output()
}

#[test]
fn cli_schema_outputs_stdout_and_file() -> TestResult {
    let tmp = TempDir::new("schema")?;

    let out_stdout = run_braces(&["schema"])?;
    assert_eq!(out_stdout.status.code(), Some(0));
    let val_stdout: serde_json::Value = serde_json::from_slice(&out_stdout.stdout)?;
    assert_eq!(
        val_stdout.get("title").and_then(|v| v.as_str()),
        Some("BracesManifest")
    );

    let schema_file = tmp.path.join("schema/braces.schema.json");
    let schema_arg = schema_file
        .to_str()
        .ok_or("non-utf8 schema file path")?;
    let out_file = run_braces(&["schema", "--out", schema_arg])?;
    assert_eq!(out_file.status.code(), Some(0));

    let written = std::fs::read_to_string(&schema_file)?;
    let val_file: serde_json::Value = serde_json::from_str(&written)?;
    assert_eq!(val_stdout, val_file);

    Ok(())
}

#[test]
fn cli_test_rules_and_check_fail_when_rule_lacks_invalid_case() -> TestResult {
    let tmp = TempDir::new("rule-meta")?;
    tmp.write(
        "braces.toml",
        r#"schema_version = "2.0"

[project]
name = "rule-meta-test"
profiles = ["strict-architecture"]

[rules]
dirs = ["lint/rules"]
test_dirs = ["lint/rule-tests"]
use_builtin_packs = false
"#,
    )?;
    tmp.write(
        "lint/rules/no-print.yml",
        r#"id: custom-py-no-print
language: python
severity: warning
message: "Avoid print()"
rule:
  pattern: print($$$ARGS)
"#,
    )?;
    // Only `valid`, missing `invalid`.
    tmp.write(
        "lint/rule-tests/no-print-test.yml",
        r#"id: custom-py-no-print
valid:
  - 'logger.info("ok")'
"#,
    )?;
    tmp.write("src/app.py", "def run() -> int:\n    return 1\n")?;

    let root = tmp.path.to_str().ok_or("non-utf8 repo path")?;
    let cfg_path = tmp.path.join("braces.toml");
    let cfg = cfg_path.to_str().ok_or("non-utf8 cfg path")?;

    let test_rules_fail = run_braces(&["test-rules", "--path", root, "--config", cfg])?;
    assert_eq!(
        test_rules_fail.status.code(),
        Some(1),
        "test-rules must exit 1 when rule lacks invalid case"
    );

    // `ratchet init` + `check` must also fail if rule suite self-test gate runs during `check`.
    let _ = run_braces(&["ratchet", "--path", root, "--config", cfg, "init"])?;
    let check_fail = run_braces(&["check", "--path", root, "--config", cfg])?;
    assert_eq!(
        check_fail.status.code(),
        Some(1),
        "braces check must exit 1 when rule lacks invalid test cases"
    );

    // Fix the rule test by adding `invalid` cases -> test-rules & check pass.
    tmp.write(
        "lint/rule-tests/no-print-test.yml",
        r#"id: custom-py-no-print
valid:
  - 'logger.info("ok")'
invalid:
  - 'print("bad")'
"#,
    )?;
    let test_rules_ok = run_braces(&["test-rules", "--path", root, "--config", cfg])?;
    assert_eq!(test_rules_ok.status.code(), Some(0));

    let check_ok = run_braces(&["check", "--path", root, "--config", cfg])?;
    assert_eq!(check_ok.status.code(), Some(0));

    Ok(())
}

#[test]
fn cli_end_to_end_ratchet_scan_sarif_check_tighten_and_prompt_budget() -> TestResult {
    let tmp = TempDir::new("e2e-loop")?;
    tmp.write(
        "braces.toml",
        r#"schema_version = "2.0"

[project]
name = "e2e-cli-repo"
profiles = ["strict-architecture", "blind-tdd"]
prompt_max_lines = { "AGENTS.md" = 80 }

[ratchet]
baseline_file = "config/braces_fingerprints.json"

[rules]
dirs = ["lint/rules"]
test_dirs = ["lint/rule-tests"]
use_builtin_packs = true
"#,
    )?;
    tmp.write("AGENTS.md", "# Project Guide\nKeep modules deep.\n")?;
    tmp.write(
        "src/pricing.py",
        r"from datetime import datetime, timezone

def quote_now(as_of):
    return datetime.now(timezone.utc)
",
    )?;
    tmp.write(
        "tests/test_pricing.py",
        "def test_quote():\n    assert 1 == 1\n",
    )?;

    let root = tmp.path.to_str().ok_or("non-utf8 repo path")?;
    let cfg_path = tmp.path.join("braces.toml");
    let cfg = cfg_path.to_str().ok_or("non-utf8 cfg path")?;

    // 1. `braces test-rules` passes on built-in packs.
    let tr_out = run_braces(&["test-rules", "--path", root, "--config", cfg])?;
    assert_eq!(tr_out.status.code(), Some(0));

    // 2. `braces ratchet init` creates baseline and exits 0.
    let init_out = run_braces(&["ratchet", "--path", root, "--config", cfg, "init"])?;
    assert_eq!(init_out.status.code(), Some(0));
    assert!(tmp.path.join("config/braces_fingerprints.json").exists());

    // 3. `braces ratchet stats` exits 0 and emits valid JSON.
    let stats_out = run_braces(&["ratchet", "--path", root, "--config", cfg, "stats"])?;
    assert_eq!(stats_out.status.code(), Some(0));
    let stats_json: serde_json::Value = serde_json::from_slice(&stats_out.stdout)?;
    assert!(stats_json.is_object());

    // 4. `braces check` exits 0 on baselined state.
    let check0 = run_braces(&["check", "--path", root, "--config", cfg])?;
    assert_eq!(check0.status.code(), Some(0));

    // 5. `braces scan --sarif <file> --format json` exits 0, outputs JSON report & SARIF 2.1.0.
    verify_sarif_scan(&tmp, root, cfg)?;

    // 6. Introduce a new regression -> `check` exits 1, `ratchet tighten` exits 1.
    tmp.write(
        "src/pricing.py",
        r"from datetime import datetime, timezone

def quote_now(as_of):
    return datetime.now(timezone.utc)

def new_leak(as_of):
    return datetime.now(timezone.utc)
",
    )?;
    let check_reg = run_braces(&[
        "check", "--path", root, "--config", cfg, "--format", "json",
    ])?;
    assert_eq!(check_reg.status.code(), Some(1));
    let verdict_json: serde_json::Value = serde_json::from_slice(&check_reg.stdout)?;
    assert_eq!(
        verdict_json
            .get("passed")
            .and_then(serde_json::Value::as_bool),
        Some(false)
    );

    let tighten_fail = run_braces(&["ratchet", "--path", root, "--config", cfg, "tighten"])?;
    assert_eq!(tighten_fail.status.code(), Some(1));

    // 7. Fix all violations -> `ratchet tighten` exits 0, `check` exits 0.
    tmp.write(
        "src/pricing.py",
        "def quote_now(as_of):\n    return as_of\n\ndef new_leak(as_of):\n    return as_of\n",
    )?;
    let tighten_ok = run_braces(&["ratchet", "--path", root, "--config", cfg, "tighten"])?;
    assert_eq!(tighten_ok.status.code(), Some(0));

    let check_clean = run_braces(&["check", "--path", root, "--config", cfg])?;
    assert_eq!(check_clean.status.code(), Some(0));

    verify_prompt_budget_gate(&tmp, root, cfg)
}

fn verify_sarif_scan(tmp: &TempDir, root: &str, cfg: &str) -> TestResult {
    let sarif_path = tmp.path.join("out.sarif");
    let sarif_arg = sarif_path.to_str().ok_or("non-utf8 sarif path")?;
    let scan_out = run_braces(&[
        "scan",
        "--path",
        root,
        "--config",
        cfg,
        "--sarif",
        sarif_arg,
        "--format",
        "json",
    ])?;
    assert_eq!(scan_out.status.code(), Some(0));
    let scan_json: serde_json::Value = serde_json::from_slice(&scan_out.stdout)?;
    assert!(
        scan_json
            .get("findings")
            .and_then(|v| v.as_array())
            .is_some_and(|arr| !arr.is_empty())
    );
    let sarif_raw = std::fs::read_to_string(&sarif_path)?;
    let sarif_val: serde_json::Value = serde_json::from_str(&sarif_raw)?;
    assert_eq!(
        sarif_val.get("version").and_then(|v| v.as_str()),
        Some("2.1.0")
    );
    assert!(sarif_raw.contains("bracesStableFingerprint/v2"));
    let roundtrip = from_sarif_json(&sarif_raw)?;
    assert_ne!(roundtrip.len(), 0);
    Ok(())
}

fn verify_prompt_budget_gate(tmp: &TempDir, root: &str, cfg: &str) -> TestResult {
    // Exceed AGENTS.md > 80 lines -> triggers PromptBudget violation and `check` exits 1.
    let bloated_agents = (1..=85)
        .map(|i| format!("Line {i}: prompt instruction"))
        .collect::<Vec<_>>()
        .join("\n");
    tmp.write("AGENTS.md", &bloated_agents)?;

    let scan_prompt = run_braces(&["scan", "--path", root, "--config", cfg, "--format", "json"])?;
    assert_eq!(scan_prompt.status.code(), Some(0));
    let scan_prompt_str = String::from_utf8(scan_prompt.stdout)?;
    assert!(
        scan_prompt_str.contains("AGENTS.md") && scan_prompt_str.contains("prompt-budget"),
        "expected PromptBudget violation for AGENTS.md > 80 lines in scan output: {scan_prompt_str}"
    );

    let check_prompt = run_braces(&["check", "--path", root, "--config", cfg])?;
    assert_eq!(
        check_prompt.status.code(),
        Some(1),
        "AGENTS.md > 80 lines must fail braces check"
    );

    Ok(())
}
