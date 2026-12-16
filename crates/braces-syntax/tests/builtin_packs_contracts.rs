use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{BracesManifest, ScanReport};
use braces_syntax::{
    ParsedSourceUnit, ScopedTypeEnv, collect_target_files, filter_files_by_language_roots,
    load_rule_suite, scan_parsed_unit, sort_report, verify_rule_suite,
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
            "braces-builtin-packs-{prefix}-{}-{seq}",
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
    sort_report(&mut report);
    Ok(report)
}

#[test]
fn builtin_suite_loads_74_rules_across_10_languages_and_passes_self_tests() -> TestResult {
    let tmp = TempDir::new("all-74")?;
    let manifest = BracesManifest::default().resolved();

    let suite = load_rule_suite(&tmp.path, &manifest)?;
    let report = verify_rule_suite(&suite);
    assert!(
        report.is_ok(),
        "expected all 74 built-in rules to pass self-tests, failures: {:#?}",
        report.failures
    );
    assert_eq!(report.total_rules, 74);
    assert_eq!(report.passed, 74);

    let summaries = suite.active_rule_summaries();
    assert_eq!(summaries.len(), 74);

    // Must be sorted by (language, id).
    for pair in summaries.windows(2) {
        let a = &pair[0];
        let b = &pair[1];
        assert!(
            (&a.language, &a.id) <= (&b.language, &b.id),
            "summaries not sorted by (language, id): ({:?}, {:?}) > ({:?}, {:?})",
            a.language,
            a.id,
            b.language,
            b.id
        );
    }

    assert_eq!(suite.builtin_rule_ids.len(), 74);
    assert_eq!(suite.descriptions.len(), 74);

    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut ids: Vec<String> = Vec::new();
    for s in &summaries {
        let val = serde_json::to_value(s)?;
        assert!(
            val.get("has_fix").is_none(),
            "RuleSummary JSON must not contain removed `has_fix` field: {val}"
        );
        let lang = val
            .get("language")
            .and_then(serde_json::Value::as_str)
            .ok_or("RuleSummary missing language string")?
            .to_owned();
        *counts.entry(lang).or_insert(0) += 1;
        ids.push(s.id.clone());
        assert!(!s.message.trim().is_empty(), "empty message for {}", s.id);
        assert!(
            s.description.trim().len() >= 40,
            "built-in rule {} description must be >= 40 chars, got: {:?}",
            s.id,
            s.description
        );
        assert!(
            s.description.contains("Counterexample:") && s.description.contains("Remedy:"),
            "built-in rule {} description must contain Counterexample and Remedy, got: {:?}",
            s.id,
            s.description
        );
    }

    let expected_counts = [
        ("rust", 9),
        ("python", 10),
        ("go", 9),
        ("java", 10),
        ("kotlin", 6),
        ("typescript", 9),
        ("tsx", 5),
        ("javascript", 7),
        ("bash", 5),
        ("sql", 4),
    ];
    assert_eq!(counts.len(), expected_counts.len());
    for (lang, expected_count) in expected_counts {
        assert_eq!(
            counts.get(lang).copied(),
            Some(expected_count),
            "unexpected rule count for {lang}: {counts:?}"
        );
    }

    for removed in [
        "rs-no-stringly-side",
        "py-no-lookahead-shift-bfill",
        "py-no-typeerror-signature-sniff",
        "py-no-wallclock-in-domain",
        "go-no-host-exec",
        "java-no-ambient-clock",
    ] {
        assert!(
            !ids.iter().any(|id| id == removed),
            "removed demo rule {removed} must not be present"
        );
    }

    Ok(())
}

#[test]
fn disabled_rules_filters_out_rules_from_suite_and_scan() -> TestResult {
    let tmp = TempDir::new("disabled-rules")?;
    tmp.write(
        "src/lib.rs",
        "pub fn work(v: i32) {\n    dbg!(v);\n    panic!(\"boom\");\n}\n",
    )?;
    tmp.write("src/app.py", "def run(s):\n    return eval(s)\n")?;

    let mut manifest = BracesManifest::default();
    manifest.rules.disabled_rules = vec![
        "rs-no-panic-in-lib".to_owned(),
        "py-no-eval-exec".to_owned(),
    ];
    let manifest = manifest.resolved();

    let suite = load_rule_suite(&tmp.path, &manifest)?;
    let summaries = suite.active_rule_summaries();
    assert_eq!(summaries.len(), 72);
    assert!(!summaries.iter().any(|s| s.id == "rs-no-panic-in-lib"));
    assert!(!summaries.iter().any(|s| s.id == "py-no-eval-exec"));

    let report = scan_repo(&tmp.path, &manifest)?;
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id == "rs-no-panic-in-lib" || f.rule_id == "py-no-eval-exec"),
        "disabled rules must not emit findings: {:#?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "rs-no-dbg-macro"),
        "enabled rule rs-no-dbg-macro must still trigger: {:#?}",
        report.findings
    );

    Ok(())
}

#[test]
fn disabled_languages_supports_canonical_and_alias_names() -> TestResult {
    let tmp = TempDir::new("disabled-langs")?;
    tmp.write("src/lib.rs", "pub fn f() { dbg!(1); }\n")?;
    tmp.write("src/app.py", "def f(x):\n    return eval(x)\n")?;
    tmp.write("src/index.ts", "export function f() { debugger; }\n")?;
    tmp.write("src/App.kt", "fun f() { println(1) }\n")?;
    tmp.write("scripts/run.sh", "#!/usr/bin/env bash\neval \"echo hi\"\n")?;
    tmp.write("db/q.sql", "SELECT * FROM orders;\n")?;
    tmp.write(
        "cmd/main.go",
        "package main\nimport \"crypto/md5\"\nvar _ = md5.New\n",
    )?;

    // 1. Canonical language disablement: bash (5) + sql (4) + kotlin (6) = 15 disabled -> 59 left.
    let canonical_raw = r#"
schema_version = "2.0"

[languages.bash]
enabled = false

[languages.sql]
enabled = false

[languages.kotlin]
enabled = false
"#;
    let canonical_manifest = BracesManifest::parse_toml(canonical_raw)?;
    let canonical_suite = load_rule_suite(&tmp.path, &canonical_manifest)?;
    let canonical_summaries = canonical_suite.active_rule_summaries();
    assert_eq!(canonical_summaries.len(), 59);
    for s in &canonical_summaries {
        let val = serde_json::to_value(s)?;
        let lang = val
            .get("language")
            .and_then(serde_json::Value::as_str)
            .ok_or("missing language")?;
        assert!(
            lang != "bash" && lang != "sql" && lang != "kotlin",
            "disabled language {lang} remained active"
        );
    }

    // 2. Alias language disablement: py (10) + rs (9) + ts (9) + kt (6) + sh (5) = 39 disabled -> 35 left.
    let alias_raw = r#"
schema_version = "2.0"

[languages.py]
enabled = false

[languages.rs]
enabled = false

[languages.ts]
enabled = false

[languages.kt]
enabled = false

[languages.sh]
enabled = false
"#;
    let alias_manifest = BracesManifest::parse_toml(alias_raw)?;
    let alias_suite = load_rule_suite(&tmp.path, &alias_manifest)?;
    let alias_summaries = alias_suite.active_rule_summaries();
    assert_eq!(alias_summaries.len(), 35);
    for s in &alias_summaries {
        let val = serde_json::to_value(s)?;
        let lang = val
            .get("language")
            .and_then(serde_json::Value::as_str)
            .ok_or("missing language")?;
        assert!(
            !matches!(lang, "python" | "rust" | "typescript" | "kotlin" | "bash"),
            "alias-disabled language {lang} remained active"
        );
    }

    let report = scan_repo(&tmp.path, &alias_manifest)?;
    assert!(
        !report.findings.iter().any(|f| {
            f.tool == "ast-grep"
                && std::path::Path::new(&f.file_path)
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|ext| {
                        ["py", "rs", "ts", "kt", "sh"]
                            .iter()
                            .any(|disabled| ext.eq_ignore_ascii_case(disabled))
                    })
        }),
        "ast-grep findings must not fire for alias-disabled languages: {:#?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "go-no-weak-crypto-hash"),
        "enabled Go pack must still emit findings: {:#?}",
        report.findings
    );

    Ok(())
}

#[test]
fn rust_cfg_test_exemption_skips_prod_only_rules_but_keeps_unignored_rules() -> TestResult {
    let tmp = TempDir::new("rust-cfg-test")?;
    tmp.write(
        "src/lib.rs",
        r#"pub fn prod(opt: Option<i32>, items: &[i32]) -> bool {
    let _v = opt.expect("prod expect");
    dbg!(items.len());
    if items.len() == 0 {
        panic!("empty");
    }
    todo!("finish")
}

#[cfg(test)]
mod tests {
    #[test]
    fn inside_test_module() {
        let v = Some(1).expect("test expect");
        dbg!(v);
        let arr: Vec<i32> = Vec::new();
        if arr.len() == 0 {
            panic!("test panic");
        }
        todo!("test todo");
    }
}
"#,
    )?;

    let manifest = BracesManifest::default().resolved();
    let report = scan_repo(&tmp.path, &manifest)?;
    let lib_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.file_path.ends_with("lib.rs"))
        .collect();

    // Production lines (1..=8) trigger prod-only rules and rs-prefer-is-empty.
    for expected_prod_rule in [
        "rs-no-expect-in-prod",
        "rs-no-dbg-macro",
        "rs-prefer-is-empty",
        "rs-no-panic-in-lib",
        "rs-no-todo-unimplemented",
    ] {
        assert!(
            lib_findings
                .iter()
                .any(|f| f.rule_id == expected_prod_rule && f.span.start_line <= 8),
            "expected {expected_prod_rule} in prod fn (lines <= 8), got: {lib_findings:#?}"
        );
    }

    // Inline #[cfg(test)] lines (>= 10) must exempt prod-only rules with test ignores.
    for exempted_rule in [
        "rs-no-expect-in-prod",
        "rs-no-dbg-macro",
        "rs-no-panic-in-lib",
        "rs-no-todo-unimplemented",
    ] {
        assert!(
            !lib_findings
                .iter()
                .any(|f| f.rule_id == exempted_rule && f.span.start_line >= 10),
            "prod-only rule {exempted_rule} must NOT trigger inside #[cfg(test)]: {lib_findings:#?}"
        );
    }

    // Unignored rule `rs-prefer-is-empty` STILL applies inside #[cfg(test)].
    assert!(
        lib_findings
            .iter()
            .any(|f| f.rule_id == "rs-prefer-is-empty" && f.span.start_line >= 10),
        "rs-prefer-is-empty has no test ignores and must still fire in #[cfg(test)]: {lib_findings:#?}"
    );

    Ok(())
}

#[test]
fn builtin_rules_emit_counterexample_descriptions_across_rust_python_go_and_java() -> TestResult {
    let tmp = TempDir::new("desc-4langs")?;
    tmp.write(
        "src/lib.rs",
        "pub fn is_blank(x: &[u8]) -> bool {\n    x.len() == 0\n}\n",
    )?;
    tmp.write(
        "src/cfg.py",
        "import yaml\n\ndef parse_cfg(raw):\n    return yaml.load(raw)\n",
    )?;
    tmp.write(
        "main.go",
        "package main\nimport (\"errors\"; \"fmt\")\nfunc f(n int) error {\n\treturn errors.New(fmt.Sprintf(\"x=%d\", n))\n}\n",
    )?;
    tmp.write(
        "src/Calc.java",
        "import java.math.BigDecimal;\npublic class Calc {\n  BigDecimal tenth() { return new BigDecimal(0.1); }\n}\n",
    )?;

    let manifest = BracesManifest::default().resolved();
    let report = scan_repo(&tmp.path, &manifest)?;

    for expected_rule in [
        "rs-prefer-is-empty",
        "py-no-yaml-unsafe-load",
        "go-no-errors-new-sprintf",
        "java-no-bigdecimal-float-or-double",
    ] {
        let finding = report
            .findings
            .iter()
            .find(|f| f.rule_id == expected_rule)
            .ok_or_else(|| format!("expected finding for {expected_rule}"))?;
        let desc = finding
            .description
            .as_deref()
            .ok_or_else(|| format!("expected non-empty description on {expected_rule}"))?;
        assert!(
            desc.trim().len() >= 40 && desc.contains("Counterexample:") && desc.contains("Remedy:"),
            "unexpected description on {expected_rule}: {desc:?}"
        );
    }

    Ok(())
}
