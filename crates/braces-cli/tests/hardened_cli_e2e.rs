use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use braces_ir::{
    DiagnosticFinding, FindingCategory, ScanReport, Severity, SourceSpan, StableFingerprint,
    to_sarif_json,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-hardened-cli-{prefix}-{}-{seq}",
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

fn run_braces(repo_root: &Path, args: &[&str]) -> Result<Output, std::io::Error> {
    let bin = env!("CARGO_BIN_EXE_braces");
    Command::new(bin)
        .args(args)
        .current_dir(repo_root)
        .output()
}

#[test]
fn cli_redb_cache_invalidates_immediately_when_rule_yaml_pattern_changes() -> TestResult {
    let tmp = TempDir::new("cache-invalidate")?;
    tmp.write(
        "braces.toml",
        r#"schema_version = "2.0"
[rules]
use_builtin_packs = false
dirs = ["lint/rules"]
test_dirs = ["lint/rule-tests"]
[daemon]
enabled = false
cache_dir = ".braces-cache"
"#,
    )?;
    tmp.write(
        "src/app.py",
        "def run(x):\n    alpha_call(x)\n    beta_call(x)\n",
    )?;
    tmp.write(
        "lint/rules/ban.yml",
        r#"id: custom-py-ban
language: python
severity: warning
message: "Disallow legacy call"
rule:
  pattern: alpha_call($X)
"#,
    )?;
    tmp.write(
        "lint/rule-tests/ban-test.yml",
        r"id: custom-py-ban
valid:
  - 'ok_call(x)'
invalid:
  - 'alpha_call(x)'
",
    )?;

    // Cold scan caches result for `alpha_call($X)`.
    let out1 = run_braces(&tmp.path, &["scan", "--format", "json"])?;
    assert!(
        out1.status.success(),
        "scan 1 failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let rep1: ScanReport = serde_json::from_slice(&out1.stdout)?;
    assert_eq!(rep1.findings.len(), 1);
    assert_eq!(rep1.findings[0].span.start_line, 2);

    // Edit rule YAML pattern to `beta_call($X)` without modifying `src/app.py` and WITHOUT `--no-cache`.
    tmp.write(
        "lint/rules/ban.yml",
        r#"id: custom-py-ban
language: python
severity: warning
message: "Disallow legacy call"
rule:
  pattern: beta_call($X)
"#,
    )?;

    let out2 = run_braces(&tmp.path, &["scan", "--format", "json"])?;
    assert!(
        out2.status.success(),
        "scan 2 failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let rep2: ScanReport = serde_json::from_slice(&out2.stdout)?;
    assert_eq!(
        rep2.cache_hits, 0,
        "editing rule YAML pattern must invalidate redb cache immediately"
    );
    assert_eq!(rep2.findings.len(), 1);
    assert_eq!(
        rep2.findings[0].span.start_line, 3,
        "expected updated finding on line 3 (beta_call), got: {:#?}",
        rep2.findings
    );

    Ok(())
}

#[test]
fn cli_language_roots_and_enabled_false_restrict_scanned_files() -> TestResult {
    let tmp = TempDir::new("lang-roots")?;
    tmp.write(
        "braces.toml",
        r#"schema_version = "2.0"
[daemon]
enabled = false

[languages.rust]
enabled = true
roots = ["services/**"]

[languages.python]
enabled = false
"#,
    )?;
    tmp.write("services/a.rs", "pub fn a(v: i32) { dbg!(v); }\n")?;
    tmp.write("legacy/b.rs", "pub fn b(v: i32) { dbg!(v); }\n")?;
    tmp.write("services/c.py", "def c(s):\n    return eval(s)\n")?;

    let out = run_braces(&tmp.path, &["scan", "--format", "json", "--no-cache"])?;
    assert!(
        out.status.success(),
        "scan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rep: ScanReport = serde_json::from_slice(&out.stdout)?;
    assert!(
        rep.findings.iter().any(|f| f.file_path == "services/a.rs"),
        "expected finding inside services/a.rs: {:#?}",
        rep.findings
    );
    assert!(
        !rep.findings.iter().any(|f| f.file_path == "legacy/b.rs"),
        "legacy/b.rs outside languages.rust.roots must be excluded: {:#?}",
        rep.findings
    );
    assert!(
        !rep.findings.iter().any(|f| f.file_path == "services/c.py"),
        "disabled language python must be excluded: {:#?}",
        rep.findings
    );

    Ok(())
}

#[test]
fn cli_check_import_sarif_toolchain_gate_and_mutate_import_report() -> TestResult {
    let tmp = TempDir::new("cli-gates")?;
    tmp.write(
        "braces.toml",
        r#"schema_version = "2.0"
[rules]
use_builtin_packs = false
[daemon]
enabled = false
[mutation]
min_kill_ratio = 0.80
[toolchain]
enforce_in_check = false
typecheck_commands = [["sh", "-c", "echo typecheck boom >&2; exit 1"]]
format_check_commands = []
"#,
    )?;
    tmp.write("src/lib.rs", "pub fn ok(x: i32) -> i32 { x + 1 }\n")?;

    // Initialize clean baseline.
    let init = run_braces(&tmp.path, &["ratchet", "init", "--no-cache"])?;
    assert!(
        init.status.success(),
        "ratchet init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    // 1. `--import-sarif` with an external error SARIF finding must fail `braces check`.
    let ext_report = ScanReport {
        findings: vec![DiagnosticFinding {
            tool: "ext-scanner".to_owned(),
            rule_id: "EXT001".to_owned(),
            category: FindingCategory::RuleViolation,
            severity: Severity::Error,
            message: "External critical security finding".to_owned(),
            file_path: "src/lib.rs".to_owned(),
            span: SourceSpan {
                start_line: 1,
                start_col: 1,
                end_line: 1,
                end_col: 10,
            },
            fingerprint: StableFingerprint::compute("ext-scanner", "EXT001", "ok", "ext_hash_1"),
            suppression_reason: None,
            description: None,
            proof_class: None,
            shape_metric: None,
        }],
        ..ScanReport::default()
    };
    let sarif_body = to_sarif_json(&ext_report)?;
    tmp.write("external.sarif.json", &sarif_body)?;

    let sarif_check = run_braces(
        &tmp.path,
        &["check", "--import-sarif", "external.sarif.json", "--no-cache"],
    )?;
    assert!(
        !sarif_check.status.success(),
        "braces check --import-sarif must fail on new external error SARIF finding"
    );

    // 2. `--toolchain` must fail closed when external typecheck command exits non-zero.
    let tc_check = run_braces(&tmp.path, &["check", "--toolchain", "--no-cache"])?;
    assert!(
        !tc_check.status.success(),
        "braces check --toolchain must fail closed on non-zero external command"
    );

    // 3. `braces mutate import-report`: passes at 100% kill ratio, fails closed below threshold.
    let pass_mut_json = r#"{
  "outcomes": [
    {"id": "m1", "file_path": "src/lib.rs", "line": 1, "description": "replace + with -", "status": "Killed"},
    {"id": "m2", "file_path": "src/lib.rs", "line": 1, "description": "replace 1 with 0", "status": "Killed"}
  ]
}"#;
    tmp.write("mut-pass.json", pass_mut_json)?;
    let mut_pass = run_braces(&tmp.path, &["mutate", "import-report", "--report", "mut-pass.json"])?;
    assert!(
        mut_pass.status.success(),
        "mutate import-report should pass at 100% kill ratio: {}",
        String::from_utf8_lossy(&mut_pass.stderr)
    );
    let mut_pass_out = String::from_utf8_lossy(&mut_pass.stdout);
    assert!(mut_pass_out.contains("\"passed\": true"), "got: {mut_pass_out}");

    let fail_mut_json = r#"{
  "outcomes": [
    {"id": "m1", "file_path": "src/lib.rs", "line": 1, "description": "replace + with -", "status": "Killed"},
    {"id": "m2", "file_path": "src/lib.rs", "line": 1, "description": "replace 1 with 0", "status": "Survived"}
  ]
}"#;
    tmp.write("mut-fail.json", fail_mut_json)?;
    let mut_fail = run_braces(&tmp.path, &["mutate", "import-report", "--report", "mut-fail.json"])?;
    assert!(
        !mut_fail.status.success(),
        "mutate import-report must fail closed at 50% kill ratio < 80%"
    );
    let mut_fail_out = String::from_utf8_lossy(&mut_fail.stdout);
    assert!(mut_fail_out.contains("\"passed\": false"), "got: {mut_fail_out}");

    Ok(())
}
