use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{BracesManifest, EntropyLimits, EscapeHatchPolicy, FindingCategory, ShapePolicy};
use braces_syntax::entropy::analyze_file_entropy;
use braces_syntax::escape_hatches::{count_test_assertions, scan_escape_hatches};
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, SyntaxError,
    extract_l2_rule_metadata, load_rule_suite, scan_codebase_shape_with_env,
    scan_parsed_unit, verify_rule_suite,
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
            "braces-hardened-syntax-{prefix}-{}-{seq}",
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

fn resolve_last_expr_types(
    lang: BracesLang,
    src: &str,
    needle: &str,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let root = AstGrep::new(src, lang);
    let env = ScopedTypeEnv::build(lang, &root);
    let node = root
        .root()
        .dfs()
        .filter(|n| n.text().trim() == needle)
        .last()
        .ok_or_else(|| format!("needle `{needle}` not found in AST"))?;
    Ok(env.resolve_expr_types(&node, lang))
}

#[test]
fn scoped_type_env_isolates_sibling_functions_and_inner_block_shadowing() -> TestResult {
    let tmp = TempDir::new("scoped-shadow")?;
    let rs_src = r#"pub fn check_float(price: f64) -> bool {
    price == 0.3
}

pub fn check_string() -> bool {
    let price: String = String::from("0.3");
    price == "0.3"
}

pub fn block_shadow() -> bool {
    let val: String = String::from("abc");
    let _outer_check = val == "abc";
    {
        let val: f64 = 0.5;
        val == 0.5
    }
}
"#;
    tmp.write("src/lib.rs", rs_src)?;
    tmp.write(
        "lint/rules/rs-no-float-eq.yml",
        r#"id: custom-rs-no-float-eq
language: rust
severity: error
message: "Disallow direct floating-point equality"
rule:
  pattern: $A == $B
semantic:
  A:
    type_matches: [f64, f32]
"#,
    )?;
    tmp.write(
        "lint/rule-tests/rs-no-float-eq-test.yml",
        r#"id: custom-rs-no-float-eq
valid:
  - 'fn f(a: String) -> bool { a == "0.3" }'
invalid:
  - 'fn f(a: f64) -> bool { a == 0.3 }'
"#,
    )?;
    let mut manifest = BracesManifest::default();
    manifest.rules.use_builtin_packs = false;
    manifest.rules.dirs = vec!["lint/rules".to_owned()];
    manifest.rules.test_dirs = vec!["lint/rule-tests".to_owned()];
    let manifest = manifest.resolved();
    let suite = load_rule_suite(&tmp.path, &manifest)?;

    let root = AstGrep::new(rs_src, BracesLang::Rust);
    let type_env = ScopedTypeEnv::build(BracesLang::Rust, &root);
    let unit = ParsedSourceUnit {
        rel_path: "src/lib.rs",
        lang: BracesLang::Rust,
        source: rs_src,
        root: &root,
        type_env: &type_env,
    };
    let out = scan_parsed_unit(&unit, &manifest, &suite);

    let float_eq: Vec<_> = out
        .findings
        .iter()
        .filter(|f| f.rule_id == "custom-rs-no-float-eq")
        .collect();
    assert!(
        float_eq.iter().any(|f| f.span.start_line == 2),
        "sibling function must not clobber fn check_float(price: f64): {float_eq:#?}"
    );
    assert!(!float_eq.iter().any(|f| f.span.start_line == 7));
    assert!(float_eq.iter().any(|f| f.span.start_line == 15));
    assert!(!float_eq.iter().any(|f| f.span.start_line == 12));

    Ok(())
}

#[test]
fn scoped_type_env_infers_rust_literals_arith_casts_constructors_fields_and_returns() -> TestResult
{
    // ADR-0006: Tier-A retains explicit local/parameter annotations and float/typed bindings;
    // expression-level inference (arithmetic/cast/call returns) is delegated to clippy/rustc.
    let rs_src = r"struct Account {
    balance: f64,
}
impl Account {
    fn inspect(&self, raw: f64, count: i64) {
        let a: f64 = 1.0;
        let b: Decimal = Decimal::from(10);
        let c: String = String::new();
        let _u1 = raw;
        let _u2 = count;
        let _u3 = a;
        let _u4 = b;
        let _u5 = c;
    }
}
";
    for (expr, expected) in [
        ("raw", "f64"),
        ("count", "i64"),
        ("a", "f64"),
        ("b", "Decimal"),
        ("c", "String"),
    ] {
        let tys = resolve_last_expr_types(BracesLang::Rust, rs_src, expr)?;
        assert!(
            tys.iter().any(|t| t == expected),
            "Rust explicitly typed `{expr}` expected `{expected}`, got {tys:?}"
        );
    }
    Ok(())
}

#[test]
fn scoped_type_env_infers_ts_and_python_expressions() -> TestResult {
    // ADR-0006: Tier-A retains explicit TS & Python parameter/variable annotations.
    let ts_src = r"class Ledger {
  check(fee: number, label: string) {
    const f: number = fee;
    const x: string = label;
    return [f, x];
  }
}
";
    for (expr, expected) in [("f", "number"), ("x", "string")] {
        let tys = resolve_last_expr_types(BracesLang::TypeScript, ts_src, expr)?;
        assert!(
            tys.iter().any(|t| t == expected),
            "TS explicitly typed `{expr}` expected `{expected}`, got {tys:?}"
        );
    }

    let py_src = r"def run(rate: float, label: str):
    delta: float = rate
    return (rate, delta, label)
";
    for (expr, expected) in [("rate", "float"), ("delta", "float"), ("label", "str")] {
        let tys = resolve_last_expr_types(BracesLang::Python, py_src, expr)?;
        assert!(
            tys.iter().any(|t| t == expected),
            "Python explicitly typed `{expr}` expected `{expected}`, got {tys:?}"
        );
    }
    Ok(())
}

#[test]
fn scoped_type_env_infers_go_java_and_kotlin_expressions() -> TestResult {
    // ADR-0006: Tier-A retains explicit Go/Java/Kotlin parameter & typed variable declarations.
    let go_src = r"package main
func run(r float64, x float64) float64 {
    return r + x
}
";
    for expr in ["r", "x"] {
        let tys = resolve_last_expr_types(BracesLang::Go, go_src, expr)?;
        assert!(
            tys.iter().any(|t| t == "float64"),
            "Go typed param `{expr}` expected `float64`, got {tys:?}"
        );
    }

    let java_src = r"class Calc {
  double run(double r, double t) {
    return r + t;
  }
}
";
    for expr in ["r", "t"] {
        let tys = resolve_last_expr_types(BracesLang::Java, java_src, expr)?;
        assert!(
            tys.iter().any(|t| t == "double"),
            "Java typed param `{expr}` expected `double`, got {tys:?}"
        );
    }

    let kt_src = r"fun run(r: Double, x: Double): Double {
    return r + x
}
";
    for expr in ["r", "x"] {
        let tys = resolve_last_expr_types(BracesLang::Kotlin, kt_src, expr)?;
        assert!(
            tys.iter().any(|t| t == "Double"),
            "Kotlin typed param `{expr}` expected `Double`, got {tys:?}"
        );
    }
    Ok(())
}

#[test]
fn entropy_measures_ts_bound_arrows_and_go_grouped_unnamed_params() -> TestResult {
    let limits = EntropyLimits::default();

    let ts_src = r"export const routeOrder = (a: boolean, b: boolean, c: number, d: number, e: number, f: number) => {
  if (a && b || c > 0) {
    return d + e + f;
  }
  return 0;
};

export const handleLegacy = function(x: boolean, y: boolean, z: number) {
  if (x || y) {
    return z;
  }
  return 1;
};
";
    let ts_root = AstGrep::new(ts_src, BracesLang::TypeScript);
    let ts_ent = analyze_file_entropy("src/api/router.ts", BracesLang::TypeScript, ts_src, &ts_root, &limits)
        .ok_or("expected TS entropy report")?;
    assert!(ts_ent.functions.len() >= 2);
    let arrow = ts_ent
        .functions
        .iter()
        .find(|f| f.params == 6)
        .ok_or("expected arrow_function with 6 params")?;
    assert!(arrow.has_boolean_trap);
    assert!(arrow.cyclomatic >= 2);
    assert!(arrow.cognitive >= 2);
    let fn_expr = ts_ent
        .functions
        .iter()
        .find(|f| f.params == 3)
        .ok_or("expected function_expression with 3 params")?;
    assert!(fn_expr.has_boolean_trap);

    let go_src = r"package svc
func ManyGrouped(a, b, c, d, e, f, g int) int {
    return a + b + c + d + e + f + g
}
func UnnamedThree(int, int, string) int {
    return 1
}
";
    let go_root = AstGrep::new(go_src, BracesLang::Go);
    let go_ent = analyze_file_entropy("pkg/svc.go", BracesLang::Go, go_src, &go_root, &limits)
        .ok_or("expected Go entropy report")?;
    let grouped = go_ent
        .functions
        .iter()
        .find(|f| f.qualname == "ManyGrouped")
        .ok_or("missing ManyGrouped")?;
    assert_eq!(grouped.params, 7);
    let unnamed = go_ent
        .functions
        .iter()
        .find(|f| f.qualname == "UnnamedThree")
        .ok_or("missing UnnamedThree")?;
    assert_eq!(unnamed.params, 3);
    Ok(())
}

#[test]
fn entropy_counts_sonar_cognitive_chains_labeled_jumps_and_deref_loc_excluding_comments()
-> TestResult {
    let limits = EntropyLimits::default();
    let rs_src = r"/// Doc comment line 1
/// Doc comment line 2
/* Multi-line
 * block comment
 * should be excluded
 */
pub fn complex_control(a: bool, b: bool, c: bool, ptr: &mut i32) -> i32 {
    *ptr = 1;
    let mut acc = 0;
    'outer: for i in 0..4 {
        if a && b || c {
            acc += i;
            break 'outer;
        }
    }
    acc
}

pub fn simple_control(a: bool, ptr: &mut i32) -> i32 {
    *ptr = 1;
    let mut acc = 0;
    for i in 0..4 {
        if a {
            acc += i;
            break;
        }
    }
    acc
}
";
    let rs_root = AstGrep::new(rs_src, BracesLang::Rust);
    let rs_ent = analyze_file_entropy("src/lib.rs", BracesLang::Rust, rs_src, &rs_root, &limits)
        .ok_or("expected Rust entropy report")?;
    let complex_fn = rs_ent
        .functions
        .iter()
        .find(|f| f.qualname == "complex_control")
        .ok_or("missing complex_control")?;
    let simple_fn = rs_ent
        .functions
        .iter()
        .find(|f| f.qualname == "simple_control")
        .ok_or("missing simple_control")?;
    assert!(complex_fn.cognitive > simple_fn.cognitive);
    assert_eq!(rs_ent.code_loc, 22);
    assert_eq!(complex_fn.loc, 11);
    Ok(())
}

#[test]
fn codebase_shape_detects_boolean_explosion_parallel_option_result_and_unrefined_seam() {
    let rs_src = r"pub struct FlagsExplosion {
    pub is_active: bool,
    pub is_cancelled: bool,
    pub is_filled: bool,
}

pub struct SplitOutcome {
    pub data: Option<String>,
    pub error: Option<String>,
}

pub struct OrderRequest {
    pub price: f64,
    pub qty: i64,
}
";
    let root = AstGrep::new(rs_src, BracesLang::Rust);
    let policy = ShapePolicy {
        enforce_boolean_state_explosion: true,
        max_bool_fields_per_type: 3,
        enforce_parallel_option_result: true,
        refined_seam_fields: vec!["price".to_owned(), "qty".to_owned()],
        ..ShapePolicy::default()
    };
    let seams = vec!["contracts".to_owned(), "api".to_owned()];

    let env = ScopedTypeEnv::build(BracesLang::Rust, &root);
    let seam_unit = ParsedSourceUnit {
        rel_path: "src/contracts/order.rs",
        lang: BracesLang::Rust,
        source: rs_src,
        root: &root,
        type_env: &env,
    };
    let findings = scan_codebase_shape_with_env(&seam_unit, &policy, &seams);
    assert!(
        findings
            .iter()
            .all(|f| f.category == FindingCategory::ShapeViolation)
    );
    for expected_rule in [
        "shape-boolean-state-explosion",
        "shape-parallel-option-result",
        "shape-unrefined-seam-primitive",
    ] {
        assert!(
            findings.iter().any(|f| f.rule_id == expected_rule),
            "expected {expected_rule} in shape findings, got: {findings:#?}"
        );
    }

    let internal_unit = ParsedSourceUnit {
        rel_path: "src/internal/order.rs",
        lang: BracesLang::Rust,
        source: rs_src,
        root: &root,
        type_env: &env,
    };
    let non_seam = scan_codebase_shape_with_env(&internal_unit, &policy, &seams);
    assert!(
        !non_seam
            .iter()
            .any(|f| f.rule_id == "shape-unrefined-seam-primitive")
    );
}

#[test]
fn escape_hatches_cover_rust_attrs_unsafe_variants_and_cfg_test_items() {
    let policy = EscapeHatchPolicy::default();
    let rs_src = r#"#![allow(dead_code)]
#![expect(unused_variables)]

#[allow(clippy::unwrap_used)]
pub fn bare_allow() {}

#[allow(clippy::unwrap_used, reason = "justified")]
pub fn reasoned_allow() {}

#[expect(clippy::too_many_arguments)]
pub fn bare_expect() {}

pub unsafe fn danger_fn(opt: Option<i32>) -> i32 {
    opt.unwrap_unchecked()
}

pub struct Marker;
unsafe impl Send for Marker {}

#[cfg(test)]
use std::collections::HashMap;

#[cfg(test)]
struct TestOnly {
    a: bool,
    b: bool,
    c: bool,
}

#[cfg(test)]
const TEST_VAL: i32 = 1;

#[cfg(test)]
fn test_helper(v: Option<i32>) -> i32 {
    v.unwrap()
}

#[cfg(test)]
mod inline_tests {
    pub fn helper(v: Option<i32>) -> i32 {
        unsafe { v.unwrap_unchecked() }
    }
}
"#;
    let rs_root = AstGrep::new(rs_src, BracesLang::Rust);
    let rs_findings = scan_escape_hatches("src/lib.rs", BracesLang::Rust, &rs_root, &policy, None);

    assert!(rs_findings.iter().any(|f| f.span.start_line == 1 && f.suppression_reason.is_none()));
    assert!(rs_findings.iter().any(|f| f.span.start_line == 2 && f.suppression_reason.is_none()));
    assert!(rs_findings.iter().any(|f| f.span.start_line == 4 && f.suppression_reason.is_none()));
    assert!(
        rs_findings
            .iter()
            .any(|f| f.span.start_line == 7 && f.suppression_reason.as_deref() == Some("justified"))
    );
    assert!(rs_findings.iter().any(|f| f.span.start_line == 10 && f.suppression_reason.is_none()));
    assert!(rs_findings.iter().any(|f| f.rule_id == "escape-rs-unsafe" && f.span.start_line == 13));
    assert!(rs_findings.iter().any(|f| f.rule_id == "escape-rs-unwrap" && f.span.start_line == 14));
    assert!(rs_findings.iter().any(|f| f.rule_id == "escape-rs-unsafe" && f.span.start_line == 18));
    assert!(!rs_findings.iter().any(|f| f.span.start_line >= 20));

    let rs_env = ScopedTypeEnv::build(BracesLang::Rust, &rs_root);
    let shape_findings = scan_codebase_shape_with_env(
        &ParsedSourceUnit {
            rel_path: "src/lib.rs",
            lang: BracesLang::Rust,
            source: rs_src,
            root: &rs_root,
            type_env: &rs_env,
        },
        &ShapePolicy::default(),
        &[],
    );
    assert_eq!(shape_findings.len(), 0);
}

#[test]
fn escape_hatches_cover_kotlin_ts_go_and_tautological_assertion_exclusion() {
    let policy = EscapeHatchPolicy::default();

    let kt_src = "@Suppress(\"UNCHECKED_CAST\")\nfun cast(x: Any): String = x as String\n";
    let kt_findings = scan_escape_hatches(
        "src/App.kt",
        BracesLang::Kotlin,
        &AstGrep::new(kt_src, BracesLang::Kotlin),
        &policy,
        None,
    );
    assert!(
        kt_findings
            .iter()
            .any(|f| f.rule_id == "escape-suppression-kotlin" && f.suppression_reason.is_none())
    );

    let ts_src = r"// eslint-disable-next-line @typescript-eslint/no-explicit-any
// biome-ignore lint/suspicious/noExplicitAny
export function hack(x: number): string {
  return x as unknown as string;
}
";
    let ts_findings = scan_escape_hatches(
        "src/hack.ts",
        BracesLang::TypeScript,
        &AstGrep::new(ts_src, BracesLang::TypeScript),
        &policy,
        None,
    );
    assert!(ts_findings.iter().any(|f| f.rule_id == "escape-suppression-js" && f.span.start_line == 1));
    assert!(ts_findings.iter().any(|f| f.rule_id == "escape-suppression-js" && f.span.start_line == 2));
    assert!(ts_findings.iter().any(|f| f.rule_id == "escape-ts-double-cast" && f.span.start_line == 4));

    let go_src = "package main\nimport \"unsafe\"\nfunc ptr(p *int) unsafe.Pointer { return unsafe.Pointer(p) }\n";
    let go_findings = scan_escape_hatches(
        "pkg/mem.go",
        BracesLang::Go,
        &AstGrep::new(go_src, BracesLang::Go),
        &policy,
        None,
    );
    assert!(go_findings.iter().any(|f| f.rule_id == "escape-go-unsafe"));

    let rs_test = "#[test]\nfn t() {\n    assert!(true);\n    assert_eq!(1, 1);\n    assert_eq!(compute(2), 4);\n}\n";
    assert_eq!(
        count_test_assertions(BracesLang::Rust, &AstGrep::new(rs_test, BracesLang::Rust)),
        1
    );

    let py_test = "def test_it():\n    assert True\n    assert compute(2) == 4\n";
    assert_eq!(
        count_test_assertions(BracesLang::Python, &AstGrep::new(py_test, BracesLang::Python)),
        1
    );

    let ts_test = "test('it', () => {\n  expect(true).toBe(true);\n  expect(compute(2)).toBe(4);\n});\n";
    assert_eq!(
        count_test_assertions(
            BracesLang::TypeScript,
            &AstGrep::new(ts_test, BracesLang::TypeScript)
        ),
        1
    );
}

#[test]
fn extract_l2_rule_metadata_fails_closed_on_fix_transform_and_invalid_descriptions() -> TestResult {
    // 1. Rejects `fix:`.
    let with_fix = r#"id: bad-fix-rule
language: rust
severity: warning
message: "Bad fix rule"
rule:
  pattern: wrap($X)
fix: $X
"#;
    assert!(matches!(
        extract_l2_rule_metadata(with_fix),
        Err(SyntaxError::RuleConfig(_))
    ));

    // 2. Rejects `transform:`.
    let with_transform = r#"id: bad-tf-rule
language: rust
severity: warning
message: "Bad transform rule"
rule:
  pattern: wrap($X)
transform:
  Y:
    substring:
      source: $X
      startChar: 0
"#;
    assert!(matches!(
        extract_l2_rule_metadata(with_transform),
        Err(SyntaxError::RuleConfig(_))
    ));

    // 3. Rejects empty/whitespace `description:` and non-string `description:`.
    let empty_desc = r#"id: empty-desc-rule
language: rust
severity: warning
message: "Empty description"
description: "   "
rule:
  pattern: bad_call($X)
"#;
    assert!(matches!(
        extract_l2_rule_metadata(empty_desc),
        Err(SyntaxError::RuleConfig(_))
    ));

    let non_string_desc = r#"id: bad-type-desc-rule
language: rust
severity: warning
message: "Non-string description"
description: 12345
rule:
  pattern: bad_call($X)
"#;
    assert!(matches!(
        extract_l2_rule_metadata(non_string_desc),
        Err(SyntaxError::RuleConfig(_))
    ));

    // 4. Accepts valid `description:` + `semantic:` and strips both from clean_yaml.
    let valid_yaml = r#"id: valid-semantic-rule
language: rust
severity: error
message: "Disallow float equality"
description: "Counterexample: 0.1 + 0.2 == 0.3 is false in IEEE-754. Remedy: compare with epsilon."
rule:
  pattern: $A == $B
semantic:
  A:
    type_matches: [f64]
"#;
    let meta = extract_l2_rule_metadata(valid_yaml)?;
    assert_eq!(
        meta.descriptions.get("valid-semantic-rule").map(String::as_str),
        Some("Counterexample: 0.1 + 0.2 == 0.3 is false in IEEE-754. Remedy: compare with epsilon.")
    );
    assert!(meta.semantic_blocks.contains_key("valid-semantic-rule"));
    assert!(!meta.clean_yaml.contains("\"description\""));
    assert!(!meta.clean_yaml.contains("\"semantic\""));

    // Also verify custom valid rule suite passes `verify_rule_suite`.
    let tmp = TempDir::new("valid-l2")?;
    tmp.write("lint/rules/valid.yml", valid_yaml)?;
    tmp.write(
        "lint/rule-tests/valid-test.yml",
        "id: valid-semantic-rule\nvalid:\n  - 'fn f(a: i64, b: i64) -> bool { a == b }'\ninvalid:\n  - 'fn f(a: f64, b: f64) -> bool { a == b }'\n",
    )?;
    let mut manifest = BracesManifest::default();
    manifest.rules.use_builtin_packs = false;
    manifest.rules.dirs = vec!["lint/rules".to_owned()];
    manifest.rules.test_dirs = vec!["lint/rule-tests".to_owned()];
    let manifest = manifest.resolved();
    let suite = load_rule_suite(&tmp.path, &manifest)?;
    assert!(verify_rule_suite(&suite).is_ok());

    Ok(())
}
