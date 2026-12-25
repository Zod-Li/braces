use std::path::Path;
use std::process::{Command, Output};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_bytes(root: &Path, rel: &str, bytes: &[u8]) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(full, bytes)
}

fn run_braces(repo: &Path, args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(env!("CARGO_BIN_EXE_braces"))
        .env_remove("BRACES_AGENT_CONTEXT")
        .current_dir(repo)
        .args(args)
        .output()
}

// ============================================================================
// P2-1: `braces init` template includes dist/**, .venv/**, vendor/**, **/*.min.js
// ============================================================================

#[test]
fn p2_1_cli_init_template_contains_standard_ignores() -> TestResult {
    let dir = tempfile::tempdir()?;
    write_bytes(dir.path(), "src/main.rs", b"fn main() {}\n")?;

    let out = run_braces(dir.path(), &["init"])?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "`braces init` must succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let manifest_raw = std::fs::read_to_string(dir.path().join("braces.toml"))?;
    for expected in ["dist/**", ".venv/**", "vendor/**", "**/*.min.js"] {
        assert!(
            manifest_raw.contains(expected),
            "`braces init` generated braces.toml must contain `{expected}`:\n{manifest_raw}"
        );
    }
    Ok(())
}

// ============================================================================
// P2-4: Binary `.ts` (NUL bytes) gracefully skipped; Latin-1 `.py`/`.java` fault-tolerant
// ============================================================================

#[test]
fn p2_4_cli_check_skips_binary_ts_and_tolerates_non_utf8_comments_in_py_and_java() -> TestResult {
    let dir = tempfile::tempdir()?;
    write_bytes(
        dir.path(),
        "braces.toml",
        b"schema_version = \"2.0\"\n\n[rules]\nuse_builtin_packs = true\n",
    )?;

    // 1. Simulated MPEG-TS binary segment with NUL bytes and invalid UTF-8 bytes
    let mpeg_ts: Vec<u8> = vec![
        0x47, 0x40, 0x00, 0x10, 0x00, 0xFF, 0xFE, 0x00, 0x01, 0x02, 0x00, 0x47, 0x00, 0x11,
    ];
    write_bytes(dir.path(), "media/segment.ts", &mpeg_ts)?;

    // 2. Python file with Latin-1 comment (0xe9 = 'é') and a real builtin finding (eval)
    let py_latin1 = b"# caf\xe9 comment\ndef run(expr):\n    return eval(expr)\n";
    write_bytes(dir.path(), "src/latin1.py", py_latin1)?;

    // 3. Java file with Latin-1 comment (0xfc = 'ü') and clean code
    let java_latin1 = b"// \xfcber clean helper\npublic class CleanHelper {\n    public int add(int a, int b) { return a + b; }\n}\n";
    write_bytes(dir.path(), "src/CleanHelper.java", java_latin1)?;

    // 4. Ignored dist / minified JS with a violation that must be ignored by default
    write_bytes(dir.path(), "dist/bundle.js", b"eval('1');\n")?;
    write_bytes(dir.path(), "web/app.min.js", b"eval('1');\n")?;

    let out = run_braces(dir.path(), &["check", "--format", "json"])?;
    // Exit code 1 (findings present) or 0 is acceptable, but NEVER 2/3/panic/IO failure
    let code = out.status.code();
    assert!(
        code == Some(0) || code == Some(1),
        "`braces check` must not abort on binary .ts or Latin-1 .py/.java (exit={code:?}): stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let report: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    let violations = report
        .get("violations")
        .and_then(serde_json::Value::as_array)
        .ok_or("missing `violations` array in JSON report")?;

    // Finding in Latin-1 Python file must still be detected
    assert!(
        violations.iter().any(|f| {
            f.get("file_path").and_then(serde_json::Value::as_str) == Some("src/latin1.py")
                && f.get("rule_id").and_then(serde_json::Value::as_str) == Some("py-no-eval-exec")
        }),
        "Latin-1 Python file must be fault-tolerantly scanned and report py-no-eval-exec: {violations:#?}"
    );

    // Binary .ts and ignored dist / min.js must NOT appear in violations
    assert!(
        !violations.iter().any(|f| {
            matches!(
                f.get("file_path").and_then(serde_json::Value::as_str),
                Some("media/segment.ts" | "dist/bundle.js" | "web/app.min.js")
            )
        }),
        "binary .ts and default-ignored dist/min.js must not produce violations: {violations:#?}"
    );
    Ok(())
}
