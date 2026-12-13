use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use braces_ir::BracesManifest;
use braces_syntax::{BracesLang, apply_fixes_to_source, fix_repository, load_rule_suite, scan_repository};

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
    let report = scan_repository(&tmp.path, &manifest)?;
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
fn python_lookahead_shift_bfill_rule_precision() -> TestResult {
    let tmp = TempDir::new("py-lookahead")?;
    let py_src = r"def build_features(df):
    bad1 = df.shift(-1)
    bad2 = df.shift(periods=-2)
    bad3 = df.bfill()
    good = df.shift(1)
    return (bad1, bad2, bad3, good)
";
    tmp.write("src/features.py", py_src)?;

    let manifest = BracesManifest::default().resolved();
    let report = scan_repository(&tmp.path, &manifest)?;
    let la_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "py-no-lookahead-shift-bfill")
        .collect();

    assert_eq!(
        la_findings.len(),
        3,
        "expected 3 lookahead findings (lines 2, 3, 4), got: {la_findings:#?}"
    );
    assert!(la_findings.iter().any(|f| f.span.start_line == 2));
    assert!(la_findings.iter().any(|f| f.span.start_line == 3));
    assert!(la_findings.iter().any(|f| f.span.start_line == 4));
    assert!(
        !la_findings.iter().any(|f| f.span.start_line == 5),
        "positive df.shift(1) on line 5 must not be flagged: {la_findings:#?}"
    );

    Ok(())
}

#[test]
fn apply_fixes_to_source_and_fix_repository_respect_dry_run_and_syntax() -> TestResult {
    let tmp = TempDir::new("autofix")?;
    let java_orig = r"import java.math.BigDecimal;

public class Calc {
  public BigDecimal build() {
    double rate = 0.25;
    return new BigDecimal(rate);
  }
}
";
    tmp.write("src/Calc.java", java_orig)?;

    // Custom TS rule providing `fix:` for `as any` alongside builtin Java BigDecimal fix.
    tmp.write(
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
    tmp.write(
        "lint/rule-tests/ts-as-any-fix-test.yml",
        r"id: custom-ts-no-as-any-fix
valid:
  - 'const v = (x as unknown);'
invalid:
  - 'const v = x as any;'
",
    )?;
    let ts_orig = "export function castVal(raw: number): unknown {\n  return raw as any;\n}\n";
    tmp.write("src/cast.ts", ts_orig)?;

    let manifest = BracesManifest::default().resolved();
    let suite = load_rule_suite(&tmp.path, &manifest)?;

    // 1. Direct `apply_fixes_to_source` on Java & TypeScript.
    let (java_fixed, java_count) =
        apply_fixes_to_source(BracesLang::Java, java_orig, &suite, "src/Calc.java")
            .ok_or("expected Java BigDecimal fix to apply")?;
    assert_eq!(java_count, 1);
    assert!(java_fixed.contains("BigDecimal.valueOf(rate)"));
    assert!(!java_fixed.contains("new BigDecimal(rate)"));

    let (ts_fixed, ts_count) =
        apply_fixes_to_source(BracesLang::TypeScript, ts_orig, &suite, "src/cast.ts")
            .ok_or("expected TS `as any` fix to apply")?;
    assert_eq!(ts_count, 1);
    assert!(ts_fixed.contains("(raw as unknown)"));
    assert!(!ts_fixed.contains("as any"));

    // 2. `fix_repository` with `dry_run = true` must NOT modify files on disk.
    let dry_report = fix_repository(&tmp.path, &manifest, true)?;
    assert_eq!(dry_report.skipped_syntax_errors, 0);
    assert!(dry_report.replacements_applied >= 2);
    assert_eq!(dry_report.modified_files.len(), 2);
    assert_eq!(
        std::fs::read_to_string(tmp.path.join("src/Calc.java"))?,
        java_orig
    );
    assert_eq!(
        std::fs::read_to_string(tmp.path.join("src/cast.ts"))?,
        ts_orig
    );

    // 3. `fix_repository` with `dry_run = false` persists valid fixed files and clears violations.
    let write_report = fix_repository(&tmp.path, &manifest, false)?;
    assert_eq!(write_report.skipped_syntax_errors, 0);
    assert!(write_report.replacements_applied >= 2);
    assert!(
        std::fs::read_to_string(tmp.path.join("src/Calc.java"))?
            .contains("BigDecimal.valueOf(rate)")
    );
    assert!(
        std::fs::read_to_string(tmp.path.join("src/cast.ts"))?
            .contains("(raw as unknown)")
    );

    let after_scan = scan_repository(&tmp.path, &manifest)?;
    assert!(
        !after_scan
            .findings
            .iter()
            .any(|f| f.rule_id == "java-no-bigdecimal-float-or-double"
                || f.rule_id == "custom-ts-no-as-any-fix"
                || f.rule_id == "ts-no-as-any"),
        "expected fixed repository to have 0 remaining target violations, got: {:#?}",
        after_scan.findings
    );

    Ok(())
}
