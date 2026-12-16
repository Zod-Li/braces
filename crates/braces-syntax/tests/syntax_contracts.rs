use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{BracesManifest, FindingCategory, ScanReport};
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, check_prompt_budgets, collect_target_files,
    filter_files_by_language_roots, is_test_path, load_rule_suite, scan_parsed_unit, sort_report,
    verify_rule_suite,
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
            "braces-syntax-test-{prefix}-{}-{seq}",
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

fn scan_repo(repo_root: &Path, manifest: &BracesManifest) -> Result<ScanReport, Box<dyn std::error::Error>> {
    let suite = load_rule_suite(repo_root, manifest)?;
    let raw_files = collect_target_files(repo_root, &manifest.project.ignores)?;
    let files = filter_files_by_language_roots(raw_files, &manifest.languages)?;
    let mut report = ScanReport {
        scanned_files_count: u64::try_from(files.len()).unwrap_or(u64::MAX),
        ..ScanReport::default()
    };
    for (abs, rel, lang) in files {
        let source = std::fs::read_to_string(&abs)?;
        let root = AstGrep::new(&source, lang);
        let type_env = ScopedTypeEnv::build(lang, &root);
        let unit = ParsedSourceUnit {
            rel_path: &rel,
            lang,
            source: &source,
            root: &root,
            type_env: &type_env,
        };
        let out = scan_parsed_unit(&unit, manifest, &suite);
        report.findings.extend(out.findings);
        if let Some(ent) = out.entropy {
            report.file_entropy.push(ent);
        }
        if let Some(assertions) = out.assertions {
            report.test_assertions.push(assertions);
        }
    }
    report
        .findings
        .extend(check_prompt_budgets(repo_root, manifest)?);
    sort_report(&mut report);
    Ok(report)
}

#[test]
fn language_extension_detection_and_test_paths() {
    let cases = [
        ("Main.java", Some(BracesLang::Java)),
        ("App.kt", Some(BracesLang::Kotlin)),
        ("build.gradle.kts", Some(BracesLang::Kotlin)),
        ("domain.py", Some(BracesLang::Python)),
        ("lib.rs", Some(BracesLang::Rust)),
        ("server.go", Some(BracesLang::Go)),
        ("index.ts", Some(BracesLang::TypeScript)),
        ("Widget.tsx", Some(BracesLang::Tsx)),
        ("util.js", Some(BracesLang::JavaScript)),
        ("schema.sql", Some(BracesLang::Sql)),
        ("config.yaml", Some(BracesLang::Yaml)),
        ("rule.yml", Some(BracesLang::Yaml)),
        ("package.json", Some(BracesLang::Json)),
        ("run.sh", Some(BracesLang::Bash)),
        ("notes.md", None),
        ("README", None),
    ];

    for (file, expected) in cases {
        assert_eq!(
            BracesLang::from_extension(Path::new(file)),
            expected,
            "extension mismatch for {file}"
        );
    }

    assert!(is_test_path("tests/test_order.py"));
    assert!(is_test_path("pkg/order_test.go"));
    assert!(is_test_path("src/order.test.ts"));
    assert!(is_test_path("src/order.spec.tsx"));
    assert!(is_test_path("crates/core/tests/it.rs"));

    assert!(!is_test_path("src/domain/order.py"));
    assert!(!is_test_path("crates/core/src/lib.rs"));
    assert!(!is_test_path("cmd/server/main.go"));
}

#[test]
fn multi_language_repository_scan_covers_all_supported_languages() -> TestResult {
    let tmp = TempDir::new("multilang")?;
    tmp.write(
        "src/Main.java",
        "package app;\npublic class Main {\n  public int add(int a, int b) { return a + b; }\n}\n",
    )?;
    tmp.write(
        "src/App.kt",
        "package app\nfun greet(name: String): String = \"hi \" + name\n",
    )?;
    tmp.write(
        "src/domain.py",
        "def add(a: int, b: int) -> int:\n    return a + b\n",
    )?;
    tmp.write(
        "src/lib.rs",
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
    )?;
    tmp.write(
        "src/main.go",
        "package main\nfunc Add(a int, b int) int { return a + b }\n",
    )?;
    tmp.write(
        "src/index.ts",
        "export function add(a: number, b: number): number { return a + b; }\n",
    )?;
    tmp.write(
        "src/View.tsx",
        "export function View() { return <div>ok</div>; }\n",
    )?;
    tmp.write(
        "src/util.js",
        "export function sub(a, b) { return a - b; }\n",
    )?;
    tmp.write(
        "db/schema.sql",
        "CREATE TABLE orders (id BIGINT PRIMARY KEY, qty INT NOT NULL);\n",
    )?;
    tmp.write("ops/pipeline.yaml", "name: ci\non: [push]\n")?;
    tmp.write("ops/settings.json", "{\"enabled\": true}\n")?;
    tmp.write("scripts/check.sh", "#!/usr/bin/env bash\necho ok\n")?;

    let manifest = BracesManifest::default().resolved();
    let report = scan_repo(&tmp.path, &manifest)?;

    assert!(
        report.scanned_files_count >= 12,
        "expected >= 12 scanned files, got {}",
        report.scanned_files_count
    );

    let languages: Vec<&str> = report
        .file_entropy
        .iter()
        .map(|f| f.language.as_str())
        .collect();
    for expected_lang in ["java", "kotlin", "python", "rust", "go", "typescript", "tsx"] {
        assert!(
            languages.iter().any(|l| l.eq_ignore_ascii_case(expected_lang)),
            "expected language {expected_lang} in file_entropy, got {languages:?}"
        );
    }

    Ok(())
}

#[test]
fn escape_hatch_detection_java_and_python() -> TestResult {
    let tmp = TempDir::new("escape-hatches-jp")?;

    tmp.write(
        "src/LegacyJava.java",
        r#"import java.lang.reflect.Field;
public class LegacyJava {
  @SuppressWarnings("unchecked")
  public void work(Field f) {
    try {
      f.setAccessible(true);
    } catch (Exception e) {}
  }
}
"#,
    )?;

    tmp.write(
        "src/legacy_py.py",
        r#"from typing import Any

def bad_py(order: Any) -> str:
    x = 1  # noqa
    try:
        side = getattr(order, "side", "BUY")
        return str(side)
    except Exception:
        pass
    return "NONE"

def safe_py(order) -> object:
    return getattr(order, "side", None)
"#,
    )?;

    let manifest = BracesManifest::default().resolved();
    let report = scan_repo(&tmp.path, &manifest)?;
    let eh: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.category == FindingCategory::EscapeHatch)
        .collect();

    let java_eh: Vec<_> = eh
        .iter()
        .filter(|f| f.file_path.ends_with("LegacyJava.java"))
        .collect();
    assert!(
        java_eh.len() >= 3,
        "expected >= 3 Java escape hatches (@SuppressWarnings, setAccessible(true), empty catch), got: {java_eh:#?}"
    );

    let py_eh: Vec<_> = eh
        .iter()
        .filter(|f| f.file_path.ends_with("legacy_py.py"))
        .collect();
    assert!(
        py_eh.len() >= 4,
        "expected >= 4 Python escape hatches (# noqa, Any, except:pass, getattr default), got: {py_eh:#?}"
    );
    assert!(
        !py_eh.iter().any(|f| f.span.start_line == 13),
        "getattr(order, \"side\", None) on line 13 must not be falsely flagged: {py_eh:#?}"
    );
    assert!(
        py_eh
            .iter()
            .any(|f| f.span.start_line == 4 && f.suppression_reason.is_none()),
        "bare `# noqa` should have suppression_reason = None: {py_eh:#?}"
    );
    Ok(())
}

#[test]
fn escape_hatch_detection_rust_and_typescript() -> TestResult {
    let tmp = TempDir::new("escape-hatches-rt")?;

    tmp.write(
        "src/lib.rs",
        r"pub fn prod_risky(v: Option<i32>) -> i32 {
    unsafe {
        let _p: *const i32 = &1;
    }
    v.unwrap()
}

#[cfg(test)]
mod tests {
    #[test]
    fn inside_cfg_test_is_exempt() {
        let x = Some(42).unwrap();
        unsafe {
            let _ = &x;
        }
        assert_eq!(x, 42);
    }
}
",
    )?;

    tmp.write(
        "src/legacy_ts.ts",
        r"// ast-grep-ignore: legacy-rule -- legacy interop
export function adapt(raw: any): void {
  try {
    raw.call();
  } catch (e) {}
}
",
    )?;

    let manifest = BracesManifest::default().resolved();
    let report = scan_repo(&tmp.path, &manifest)?;
    let eh: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.category == FindingCategory::EscapeHatch)
        .collect();

    let rs_eh: Vec<_> = eh
        .iter()
        .filter(|f| f.file_path.ends_with("lib.rs"))
        .collect();
    assert!(
        rs_eh.len() >= 2,
        "expected >= 2 Rust escape hatches in prod_risky (unsafe + unwrap), got: {rs_eh:#?}"
    );
    assert!(
        !rs_eh.iter().any(|f| f.span.start_line >= 8),
        "#[cfg(test)] module must not trigger Rust escape-hatch false positives: {rs_eh:#?}"
    );

    let ts_eh: Vec<_> = eh
        .iter()
        .filter(|f| f.file_path.ends_with("legacy_ts.ts"))
        .collect();
    assert!(
        ts_eh.len() >= 3,
        "expected >= 3 TS escape hatches (ast-grep-ignore, any, empty catch), got: {ts_eh:#?}"
    );
    assert!(
        ts_eh
            .iter()
            .any(|f| f.suppression_reason.as_deref() == Some("legacy interop")),
        "expected `// ast-grep-ignore: legacy interop` to preserve suppression_reason: {ts_eh:#?}"
    );

    Ok(())
}

#[test]
fn custom_rule_suite_enforces_valid_and_invalid_meta_invariant() -> TestResult {
    // 1. Complete custom rule with both valid and invalid passes.
    let ok_tmp = TempDir::new("rule-ok")?;
    ok_tmp.write(
        "lint/rules/no-print.yml",
        r#"id: custom-py-no-print
language: python
severity: warning
message: "Avoid print()"
rule:
  pattern: print($$$ARGS)
"#,
    )?;
    ok_tmp.write(
        "lint/rule-tests/no-print-test.yml",
        r#"id: custom-py-no-print
valid:
  - 'logger.info("ready")'
invalid:
  - 'print("debug")'
"#,
    )?;

    let mut manifest = BracesManifest::default();
    manifest.rules.use_builtin_packs = false;
    manifest.rules.dirs = vec!["lint/rules".to_owned()];
    manifest.rules.test_dirs = vec!["lint/rule-tests".to_owned()];
    let manifest = manifest.resolved();

    let suite_ok = load_rule_suite(&ok_tmp.path, &manifest)?;
    let report_ok = verify_rule_suite(&suite_ok);
    assert!(
        report_ok.is_ok(),
        "expected valid+invalid rule suite to pass, failures: {:?}",
        report_ok.failures
    );
    assert_eq!(report_ok.total_rules, 1);
    assert_eq!(report_ok.passed, 1);

    // 2. Rule with ONLY `valid` and NO `invalid` must FAIL meta-invariant!
    let bad_tmp = TempDir::new("rule-missing-invalid")?;
    bad_tmp.write(
        "lint/rules/no-print.yml",
        r#"id: custom-py-no-print
language: python
severity: warning
message: "Avoid print()"
rule:
  pattern: print($$$ARGS)
"#,
    )?;
    bad_tmp.write(
        "lint/rule-tests/no-print-test.yml",
        r#"id: custom-py-no-print
valid:
  - 'logger.info("ready")'
"#,
    )?;

    let suite_bad = load_rule_suite(&bad_tmp.path, &manifest)?;
    let report_bad = verify_rule_suite(&suite_bad);
    assert!(
        !report_bad.is_ok(),
        "rule lacking invalid test cases must fail verify_rule_suite"
    );
    assert_ne!(report_bad.failures.len(), 0);

    // 3. Rule with broken `invalid` case (pattern doesn't match) must FAIL.
    let mismatch_tmp = TempDir::new("rule-mismatch")?;
    mismatch_tmp.write(
        "lint/rules/no-print.yml",
        r#"id: custom-py-no-print
language: python
severity: warning
message: "Avoid print()"
rule:
  pattern: print($$$ARGS)
"#,
    )?;
    mismatch_tmp.write(
        "lint/rule-tests/no-print-test.yml",
        r#"id: custom-py-no-print
valid:
  - 'logger.info("ready")'
invalid:
  - 'logger.debug("not a print")'
"#,
    )?;

    let suite_mismatch = load_rule_suite(&mismatch_tmp.path, &manifest)?;
    let report_mismatch = verify_rule_suite(&suite_mismatch);
    assert!(!report_mismatch.is_ok());

    Ok(())
}

#[test]
fn prompt_budget_and_test_assertion_counting() -> TestResult {
    let tmp = TempDir::new("prompt-and-assertions")?;
    let oversized_agents = (1..=95)
        .map(|i| format!("- rule {i}"))
        .collect::<Vec<_>>()
        .join("\n");
    tmp.write("AGENTS.md", &oversized_agents)?;
    tmp.write(
        "tests/test_math.py",
        r"def test_add():
    assert 1 + 1 == 2
    assert 2 + 2 == 4
    assert 3 + 3 == 6
",
    )?;

    let manifest = BracesManifest::default().resolved();
    let report = scan_repo(&tmp.path, &manifest)?;

    assert!(
        report
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::PromptBudget && f.file_path == "AGENTS.md"),
        "AGENTS.md > 80 lines must trigger PromptBudget finding, got: {:#?}",
        report.findings
    );

    let initial_assertions: u32 = report
        .test_assertions
        .iter()
        .map(|t| t.assertion_count)
        .sum();
    assert!(
        initial_assertions >= 3,
        "expected >= 3 Python assertions, got {initial_assertions}"
    );

    // Delete 2 assertions and rescan -> count drops.
    tmp.write(
        "tests/test_math.py",
        "def test_add():\n    assert 1 + 1 == 2\n",
    )?;
    let report_after = scan_repo(&tmp.path, &manifest)?;
    let after_assertions: u32 = report_after
        .test_assertions
        .iter()
        .map(|t| t.assertion_count)
        .sum();
    assert!(
        after_assertions < initial_assertions,
        "expected assertion count to drop from {initial_assertions}, got {after_assertions}"
    );

    Ok(())
}
