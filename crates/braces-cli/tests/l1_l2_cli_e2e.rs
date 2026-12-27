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
            "braces-l1l2-cli-{prefix}-{}-{seq}",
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
fn cli_toolchain_parses_structured_spans_for_rustc_tsc_govet_mypy_pyright_and_ruff() -> TestResult {
    let tmp = TempDir::new("toolchain-spans")?;
    // Simulate stderr output from multiple toolchains (`rustc`, `tsc`, `go vet`, `mypy`, `pyright`, `ruff`)
    // in a single configured command and inspect the emitted SARIF/JSON findings via `braces check --toolchain --format json`.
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
  "printf 'error[E0308]: mismatched types\n --> src/lib.rs:12:5\nsrc/app.ts(27,9): error TS2322: Type string is not assignable to number.\npkg/order.go:41:14: printf format %%d has arg of wrong type\nsrc/calc.py:19:4: error: Incompatible return value type [return-value]\nsrc/models.py:33:8 - error: Cannot assign str to int (reportAssignmentType)\nsrc/util.py:7:1: F401 unused import\n' >&2; exit 1"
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
    assert!(
        !check.status.success(),
        "braces check --toolchain must fail closed when typecheck fails"
    );

    let payload: serde_json::Value = serde_json::from_slice(&check.stdout)?;
    let violations = payload
        .get("violations")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| format!("expected violations array in JSON output: {payload}"))?;

    let spans: Vec<(&str, u64)> = violations
        .iter()
        .filter_map(|v| {
            let path = v.get("file_path")?.as_str()?;
            let line = v.get("line")?.as_u64()?;
            Some((path, line))
        })
        .collect();

    for expected in [
        ("src/lib.rs", 12),
        ("src/app.ts", 27),
        ("pkg/order.go", 41),
        ("src/calc.py", 19),
        ("src/models.py", 33),
        ("src/util.py", 7),
    ] {
        assert!(
            spans.contains(&expected),
            "expected parsed toolchain span {expected:?} in violations, got spans={spans:#?}\nfull payload={payload}"
        );
    }

    Ok(())
}

#[test]
fn cli_check_propagates_why_descriptions_in_text_json_and_sarif_and_rejects_fix() -> TestResult {
    let tmp = TempDir::new("check-why")?;
    tmp.write(
        "braces.toml",
        r#"schema_version = "2.0"
[daemon]
enabled = false
[rules]
use_builtin_packs = true
"#,
    )?;
    tmp.write("src/lib.rs", "pub fn ok(x: i32) -> i32 { x + 1 }\n")?;

    // 1. `braces fix` must fail closed at CLI parsing.
    let fix_out = run_braces(&tmp.path, &["fix"])?;
    assert_ne!(
        fix_out.status.code(),
        Some(0),
        "`braces fix` must be rejected by CLI"
    );

    // 2. Establish clean baseline, then introduce a violation from builtin rule `rs-prefer-is-empty`.
    let init = run_braces(&tmp.path, &["ratchet", "init", "--no-cache"])?;
    assert!(init.status.success());

    tmp.write(
        "src/lib.rs",
        "pub fn ok(xs: &[u8]) -> bool { xs.len() == 0 }\n",
    )?;

    // 3. `braces check` text output shows `why: <description>` with Counterexample & Remedy.
    let check_text = run_braces(&tmp.path, &["check", "--no-cache"])?;
    assert!(!check_text.status.success());
    let text_combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&check_text.stdout),
        String::from_utf8_lossy(&check_text.stderr)
    );
    assert!(
        text_combined.contains("why: ")
            && text_combined.contains("Counterexample:")
            && text_combined.contains("Remedy:"),
        "expected `why:` description in `braces check` text output:\n{text_combined}"
    );

    // 4. `braces check --format json` includes `description` on the violation.
    let check_json = run_braces(&tmp.path, &["check", "--no-cache", "--format", "json"])?;
    assert!(!check_json.status.success());
    let payload: serde_json::Value = serde_json::from_slice(&check_json.stdout)?;
    let violations = payload["violations"]
        .as_array()
        .ok_or("missing violations array in check json")?;
    let target = violations
        .iter()
        .find(|v| v["rule_id"].as_str() == Some("rs-prefer-is-empty"))
        .ok_or("expected rs-prefer-is-empty violation in check json")?;
    let desc = target["description"]
        .as_str()
        .ok_or("expected description field on check JSON violation")?;
    assert!(desc.contains("Counterexample:") && desc.contains("Remedy:"));

    // 5. `braces scan --sarif out.sarif` embeds `fullDescription` and `properties.description`, with zero `fixSuggestion`.
    let sarif_path = tmp.path.join("out.sarif");
    let sarif_arg = sarif_path.to_str().ok_or("non-utf8 sarif path")?;
    let scan_sarif = run_braces(&tmp.path, &["scan", "--no-cache", "--sarif", sarif_arg])?;
    assert!(
        scan_sarif.status.success(),
        "scan --sarif failed: {}",
        String::from_utf8_lossy(&scan_sarif.stderr)
    );
    let sarif_text = std::fs::read_to_string(&sarif_path)?;
    assert!(sarif_text.contains("fullDescription"));
    assert!(sarif_text.contains("Counterexample:"));
    assert!(!sarif_text.contains("fixSuggestion"));
    let restored = braces_ir::from_sarif_json(&sarif_text)?;
    assert!(
        restored.iter().any(|f| {
            f.rule_id == "rs-prefer-is-empty"
                && f.description.as_deref().is_some_and(|d| d.contains("Counterexample:"))
        }),
        "SARIF roundtrip must preserve description: {restored:#?}"
    );

    Ok(())
}
