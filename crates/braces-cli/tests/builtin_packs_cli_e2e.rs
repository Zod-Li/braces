use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use braces_ir::BracesManifest;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-builtin-cli-{prefix}-{}-{seq}",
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

fn assert_rule_summary_json(item: &serde_json::Value) -> TestResult {
    assert!(item.get("id").and_then(|v| v.as_str()).is_some());
    assert!(item.get("language").and_then(|v| v.as_str()).is_some());
    assert!(item.get("severity").is_some());
    assert!(
        item.get("has_fix").is_none(),
        "list-rules JSON must not contain removed `has_fix` field: {item}"
    );
    assert!(item.get("message").and_then(|v| v.as_str()).is_some());
    let desc = item
        .get("description")
        .and_then(|v| v.as_str())
        .ok_or("RuleSummary JSON missing description")?;
    assert!(
        desc.trim().len() >= 40 && desc.contains("Counterexample:") && desc.contains("Remedy:"),
        "expected rich Counterexample/Remedy description on rule {item}"
    );
    Ok(())
}

#[test]
fn cli_list_rules_text_json_lang_filters_and_invalid_lang() -> TestResult {
    let tmp = TempDir::new("list-rules")?;
    let root = tmp.path.to_str().ok_or("non-utf8 repo path")?;

    // 0. Fail-closed root discovery: running without `braces.toml` exits with code 2 (ConfigError).
    let missing_manifest = run_braces(&["list-rules", "--path", root])?;
    assert_eq!(missing_manifest.status.code(), Some(2));

    tmp.write("braces.toml", "schema_version = \"2.0\"\n")?;

    // 1. Default text output succeeds, includes rules across languages, and renders `why:` descriptions.
    let text_out = run_braces(&["list-rules", "--path", root])?;
    assert_eq!(text_out.status.code(), Some(0));
    let text_stdout = String::from_utf8(text_out.stdout)?;
    assert!(text_stdout.contains("rs-prefer-is-empty"));
    assert!(text_stdout.contains("py-no-yaml-unsafe-load"));
    assert!(text_stdout.contains("sql-no-delete-without-where"));
    assert!(
        text_stdout.contains("  why: "),
        "expected indented `why: <description>` lines in list-rules text output"
    );

    // 2. Default JSON output returns 74 sorted RuleSummary objects with rich `description` and NO `has_fix`.
    let json_out = run_braces(&["list-rules", "--path", root, "--format", "json"])?;
    assert_eq!(json_out.status.code(), Some(0));
    let items: Vec<serde_json::Value> = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(items.len(), 74);
    for item in &items {
        assert_rule_summary_json(item)?;
    }

    // 3. `--lang` supports both canonical names and aliases.
    for (lang_flag, expected_len) in [
        ("rust", 9),
        ("rs", 9),
        ("python", 10),
        ("py", 10),
        ("go", 9),
        ("java", 10),
        ("kotlin", 6),
        ("kt", 6),
        ("typescript", 9),
        ("ts", 9),
        ("tsx", 5),
        ("javascript", 7),
        ("js", 7),
        ("bash", 5),
        ("sh", 5),
        ("sql", 4),
    ] {
        let out = run_braces(&[
            "list-rules",
            "--path",
            root,
            "--lang",
            lang_flag,
            "--format",
            "json",
        ])?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "list-rules --lang {lang_flag} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let filtered: Vec<serde_json::Value> = serde_json::from_slice(&out.stdout)?;
        assert_eq!(
            filtered.len(),
            expected_len,
            "unexpected rule count for --lang {lang_flag}"
        );
    }

    // 4. Respects `--config` disabled_rules and disabled languages.
    tmp.write(
        "braces.toml",
        r#"schema_version = "2.0"

[rules]
use_builtin_packs = true
disabled_rules = ["rs-no-panic-in-lib"]

[languages.sh]
enabled = false
"#,
    )?;
    let cfg_path = tmp.path.join("braces.toml");
    let cfg = cfg_path.to_str().ok_or("non-utf8 cfg path")?;
    let cfg_out = run_braces(&[
        "list-rules",
        "--path",
        root,
        "--config",
        cfg,
        "--format",
        "json",
    ])?;
    assert_eq!(cfg_out.status.code(), Some(0));
    let cfg_items: Vec<serde_json::Value> = serde_json::from_slice(&cfg_out.stdout)?;
    assert_eq!(cfg_items.len(), 74 - 1 - 5);
    assert!(!cfg_items.iter().any(|v| {
        v.get("id").and_then(|s| s.as_str()) == Some("rs-no-panic-in-lib")
            || v.get("language").and_then(|s| s.as_str()) == Some("bash")
    }));

    // 5. Invalid `--lang` exits non-zero.
    let bad_lang = run_braces(&["list-rules", "--path", root, "--lang", "cobol"])?;
    assert_ne!(
        bad_lang.status.code(),
        Some(0),
        "invalid --lang must exit non-zero"
    );

    Ok(())
}

#[test]
fn cli_init_detects_languages_generates_valid_manifest_and_enforces_force() -> TestResult {
    let tmp = TempDir::new("init")?;
    tmp.write("src/lib.rs", "pub fn ok() -> i32 { 1 }\n")?;
    tmp.write("app.py", "def ok() -> int:\n    return 1\n")?;
    tmp.write("cmd/main.go", "package main\nfunc main() {}\n")?;
    tmp.write("web/index.ts", "export const ok = 1;\n")?;
    tmp.write("db/schema.sql", "CREATE TABLE items (id INT PRIMARY KEY);\n")?;

    let root = tmp.path.to_str().ok_or("non-utf8 repo path")?;
    let manifest_path = tmp.path.join("braces.toml");

    // 1. `braces init` generates valid `braces.toml`.
    let init_ok = run_braces(&["init", "--path", root])?;
    assert_eq!(
        init_ok.status.code(),
        Some(0),
        "braces init failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&init_ok.stdout),
        String::from_utf8_lossy(&init_ok.stderr)
    );
    assert!(manifest_path.exists());

    let generated = std::fs::read_to_string(&manifest_path)?;
    let parsed = BracesManifest::parse_toml(&generated)?;
    assert!(parsed.rules.use_builtin_packs);
    assert_eq!(parsed.rules.disabled_rules, Vec::<String>::new());

    // Generated manifest works seamlessly with `test-rules` and `list-rules`.
    let cfg = manifest_path.to_str().ok_or("non-utf8 cfg path")?;
    let tr_out = run_braces(&["test-rules", "--path", root, "--config", cfg])?;
    assert_eq!(tr_out.status.code(), Some(0));

    // 2. Re-running without `--force` fails closed and preserves existing `braces.toml`.
    let sentinel = format!("{generated}\n# custom-sentinel\n");
    std::fs::write(&manifest_path, &sentinel)?;
    let init_dup = run_braces(&["init", "--path", root])?;
    assert_ne!(
        init_dup.status.code(),
        Some(0),
        "braces init without --force must fail when braces.toml already exists"
    );
    assert_eq!(
        std::fs::read_to_string(&manifest_path)?,
        sentinel,
        "failed braces init must not overwrite existing braces.toml"
    );

    // 3. Re-running with `--force` succeeds and overwrites `braces.toml`.
    let init_force = run_braces(&["init", "--path", root, "--force"])?;
    assert_eq!(init_force.status.code(), Some(0));
    let overwritten = std::fs::read_to_string(&manifest_path)?;
    assert!(!overwritten.contains("# custom-sentinel"));
    let reparsed = BracesManifest::parse_toml(&overwritten)?;
    assert!(reparsed.rules.use_builtin_packs);
    assert_eq!(reparsed.rules.disabled_rules, Vec::<String>::new());

    Ok(())
}
