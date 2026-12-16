use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{BracesManifest, ScanReport};
use braces_syntax::{
    ParsedSourceUnit, ScopedTypeEnv, SyntaxError, collect_target_files, extract_l2_rule_metadata,
    filter_files_by_language_roots, load_rule_suite, scan_parsed_unit, sort_report,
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
            "braces-m1-syntax-{prefix}-{}-{seq}",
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
fn hybrid_semantic_java_bigdecimal_rule_distinguishes_float_and_string() -> TestResult {
    let tmp = TempDir::new("java-bd")?;
    let java_src = r#"import java.math.BigDecimal;

public class PriceCalc {
  public BigDecimal badLiteral() {
    return new BigDecimal(0.1);
  }

  public BigDecimal badDoubleVar() {
    double rate = 0.25;
    return new BigDecimal(rate);
  }

  public BigDecimal badFloatVar() {
    float f = 0.5f;
    return new BigDecimal(f);
  }

  public BigDecimal safeStringVar() {
    String raw = "0.25";
    return new BigDecimal(raw);
  }

  public BigDecimal safeValueOf(double rate) {
    return BigDecimal.valueOf(rate);
  }
}
"#;
    tmp.write("src/PriceCalc.java", java_src)?;

    let manifest = BracesManifest::default().resolved();
    let report = scan_repo(&tmp.path, &manifest)?;
    let bd_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "java-no-bigdecimal-float-or-double")
        .collect();

    assert_eq!(
        bd_findings.len(),
        3,
        "expected exactly 3 BigDecimal float/double findings (literal, double var, float var), got: {bd_findings:#?}"
    );
    assert!(bd_findings.iter().any(|f| f.span.start_line == 5));
    assert!(bd_findings.iter().any(|f| f.span.start_line == 10));
    assert!(bd_findings.iter().any(|f| f.span.start_line == 15));
    assert!(
        !bd_findings
            .iter()
            .any(|f| f.span.start_line == 20 || f.span.start_line == 24),
        "safe String BigDecimal and BigDecimal.valueOf must not match: {bd_findings:#?}"
    );

    Ok(())
}

#[test]
fn python_is_literal_comparison_rule_precision() -> TestResult {
    let tmp = TempDir::new("py-is-literal")?;
    let py_src = r#"def check_literals(x, y):
    bad1 = x is "abc"
    bad2 = x is 0
    bad3 = x is not 1.5
    good1 = x is None
    good2 = y is not True
    good3 = x == "abc"
    return (bad1, bad2, bad3, good1, good2, good3)
"#;
    tmp.write("src/checks.py", py_src)?;

    let manifest = BracesManifest::default().resolved();
    let report = scan_repo(&tmp.path, &manifest)?;
    let findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "py-no-is-literal-comparison")
        .collect();

    assert_eq!(
        findings.len(),
        3,
        "expected 3 literal `is` findings (lines 2, 3, 4), got: {findings:#?}"
    );
    assert!(findings.iter().any(|f| f.span.start_line == 2));
    assert!(findings.iter().any(|f| f.span.start_line == 3));
    assert!(findings.iter().any(|f| f.span.start_line == 4));
    assert!(
        !findings
            .iter()
            .any(|f| f.span.start_line >= 5),
        "`is None`, `is not True`, and `==` on lines 5-7 must not be flagged: {findings:#?}"
    );

    Ok(())
}

#[test]
fn l2_rules_reject_declarative_fix_or_transform_and_propagate_descriptions() -> TestResult {
    // 1. Custom L2 rule with `fix:` must fail closed during `load_rule_suite`.
    let fix_tmp = TempDir::new("reject-fix")?;
    fix_tmp.write(
        "lint/rules/ts-as-any-fix.yml",
        r#"id: custom-ts-no-as-any-fix
language: typescript
severity: error
message: "Replace `as any` with `as unknown`"
rule:
  pattern: $X as any
fix: ($X as unknown)
"#,
    )?;
    fix_tmp.write(
        "lint/rule-tests/ts-as-any-fix-test.yml",
        "id: custom-ts-no-as-any-fix\nvalid:\n  - 'const v = (x as unknown);'\ninvalid:\n  - 'const v = x as any;'\n",
    )?;
    let mut manifest = BracesManifest::default();
    manifest.rules.use_builtin_packs = false;
    manifest.rules.dirs = vec!["lint/rules".to_owned()];
    manifest.rules.test_dirs = vec!["lint/rule-tests".to_owned()];
    let manifest = manifest.resolved();

    let err_fix = load_rule_suite(&fix_tmp.path, &manifest)
        .err()
        .ok_or("expected load_rule_suite to reject L2 rule containing `fix:`")?;
    assert!(
        matches!(err_fix, SyntaxError::RuleConfig(_)),
        "expected SyntaxError::RuleConfig for `fix:`, got: {err_fix:?}"
    );

    // 2. Custom L2 rule with `transform:` must also fail closed.
    let tf_tmp = TempDir::new("reject-transform")?;
    tf_tmp.write(
        "lint/rules/ts-transform.yml",
        r#"id: custom-ts-transform
language: typescript
severity: error
message: "Disallow raw cast"
rule:
  pattern: $X as any
transform:
  Y:
    replace:
      source: $X
      replace: "a"
      by: "b"
"#,
    )?;
    let err_tf = load_rule_suite(&tf_tmp.path, &manifest)
        .err()
        .ok_or("expected load_rule_suite to reject L2 rule containing `transform:`")?;
    assert!(
        matches!(err_tf, SyntaxError::RuleConfig(_)),
        "expected SyntaxError::RuleConfig for `transform:`, got: {err_tf:?}"
    );

    // 3. Valid custom rule with `description:` loads, verifies, and attaches description to findings.
    let ok_tmp = TempDir::new("desc-ok")?;
    let desc = "Counterexample: casting `raw as any` erases static null/type checks and lets runtime TypeError escape into callers. Remedy: narrow via type guards or `unknown`.";
    ok_tmp.write(
        "lint/rules/ts-desc.yml",
        &format!(
            r#"id: custom-ts-no-as-any
language: typescript
severity: error
message: "Disallow `as any` casts"
description: "{desc}"
rule:
  pattern: $X as any
"#
        ),
    )?;
    ok_tmp.write(
        "lint/rule-tests/ts-desc-test.yml",
        "id: custom-ts-no-as-any\nvalid:\n  - 'const v = (x as unknown);'\ninvalid:\n  - 'const v = x as any;'\n",
    )?;
    ok_tmp.write(
        "src/cast.ts",
        "export function castVal(raw: number): unknown {\n  return raw as any;\n}\n",
    )?;

    let raw_yaml = std::fs::read_to_string(ok_tmp.path.join("lint/rules/ts-desc.yml"))?;
    let meta = extract_l2_rule_metadata(&raw_yaml)?;
    assert_eq!(
        meta.descriptions.get("custom-ts-no-as-any").map(String::as_str),
        Some(desc)
    );

    let suite = load_rule_suite(&ok_tmp.path, &manifest)?;
    assert!(verify_rule_suite(&suite).is_ok());
    let scan = scan_repo(&ok_tmp.path, &manifest)?;
    assert!(
        scan.findings.iter().any(|f| {
            f.rule_id == "custom-ts-no-as-any" && f.description.as_deref() == Some(desc)
        }),
        "expected DiagnosticFinding.description to carry custom rule description, got: {:#?}",
        scan.findings
    );

    Ok(())
}
