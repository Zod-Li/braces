use std::path::Path;

use ast_grep_core::AstGrep;
use braces_ir::{BracesManifest, EscapeHatchPolicy};
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, load_rule_suite,
    rust_attr_is_cfg_test, scan_parsed_unit,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

// ============================================================================
// P0-2: Fail-Closed Kleene 3-Valued Rust `#[cfg(...)]` Evaluator
// ============================================================================

#[test]
fn p0_2_rust_attr_is_cfg_test_kleene_three_valued_truth_table_and_scan_behavior() {
    for test_only_attr in [
        "#[cfg(test)]",
        "#[cfg(all(test, unix))]",
        "#[cfg(not(not(test)))]",
        "#[cfg(not(any(not(test), windows)))]",
    ] {
        assert!(
            rust_attr_is_cfg_test(test_only_attr),
            "expected `{test_only_attr}` to evaluate as test-only (true)"
        );
    }

    for prod_possible_attr in [
        "#[cfg(any(test, all()))]",
        "#[cfg(any(test, unix))]",
        "#[cfg(not(all(not(test), unix)))]",
        "#[cfg(feature = \"test\")]",
        "#[cfg(false)]",
        "#[cfg(any())]",
    ] {
        assert!(
            !rust_attr_is_cfg_test(prod_possible_attr),
            "expected `{prod_possible_attr}` to fail-closed as production code (false)"
        );
    }

    let prod_src = r#"#[cfg(any(test, all()))]
pub fn sneaky_prod(v: Option<i32>) -> i32 {
    unsafe {
        let _p: *const i32 = &1;
    }
    v.unwrap()
}

#[cfg(feature = "test")]
pub fn feature_flagged() -> i32 {
    1
}
"#;
    let root = AstGrep::new(prod_src, BracesLang::Rust);
    let default_hits = scan_escape_hatches(
        "src/lib.rs",
        BracesLang::Rust,
        &root,
        &EscapeHatchPolicy::default(),
        None,
    );
    assert!(
        default_hits.iter().any(|f| f.rule_id == "escape-rs-unwrap"),
        "#[cfg(any(test, all()))] must NOT exempt `.unwrap()` from production scan: {default_hits:#?}"
    );
    assert!(
        default_hits.iter().any(|f| f.rule_id == "escape-rs-unsafe"),
        "#[cfg(any(test, all()))] must NOT exempt `unsafe` from production scan: {default_hits:#?}"
    );

    let strict_policy = EscapeHatchPolicy {
        forbid_inline_tests_and_mocks: Some(true),
        ..EscapeHatchPolicy::default()
    };
    let strict_hits = scan_escape_hatches("src/lib.rs", BracesLang::Rust, &root, &strict_policy, None);
    assert!(
        !strict_hits
            .iter()
            .any(|f| f.rule_id == "escape-prod-inline-test" && f.span.start_line == 9),
        "#[cfg(feature = \"test\")] must NOT false-positive escape-prod-inline-test: {strict_hits:#?}"
    );
}

// ============================================================================
// P0-4: Rust `use foo::{self as bar, baz};` Legal Folding on Partial Trim
// ============================================================================

// ============================================================================
// P0-5: Codemod Template-Level Lexical Shadowing Hygiene
// ============================================================================

// ============================================================================
// P1-2: Escape Hatch Self-Consistency (`as any` dedup) & Pyright/Mypy Directives
// ============================================================================

#[test]
fn p1_2_ts_as_any_deduplication_and_python_pyright_mypy_suppression_directives() -> TestResult {
    let ts_src = "export function f(x: unknown): number {\n    const a = x as any;\n    const b = x as (any);\n    return a + b;\n}\n";
    let ts_root = AstGrep::new(ts_src, BracesLang::TypeScript);
    let ts_env = ScopedTypeEnv::build(BracesLang::TypeScript, &ts_root);
    let ts_unit = ParsedSourceUnit {
        rel_path: "src/any_cast.ts",
        lang: BracesLang::TypeScript,
        source: ts_src,
        root: &ts_root,
        type_env: &ts_env,
    };

    // 1. With use_builtin_packs = false, escape-ts-any-type catches both `x as any` and `x as (any)`.
    let mut no_packs_manifest = BracesManifest::default();
    no_packs_manifest.rules.use_builtin_packs = false;
    no_packs_manifest.rules.dirs.clear();
    no_packs_manifest.rules.test_dirs.clear();
    let empty_suite = load_rule_suite(Path::new("."), &no_packs_manifest)?;
    let no_packs_out = scan_parsed_unit(&ts_unit, &no_packs_manifest.resolved(), &empty_suite);
    let line2_no_packs: Vec<_> = no_packs_out
        .findings
        .iter()
        .filter(|f| f.span.start_line == 2 && f.rule_id == "escape-ts-any-type")
        .collect();
    let line3_no_packs: Vec<_> = no_packs_out
        .findings
        .iter()
        .filter(|f| f.span.start_line == 3 && f.rule_id == "escape-ts-any-type")
        .collect();
    assert_eq!(
        line2_no_packs.len(),
        1,
        "x as any must be caught by escape-ts-any-type when builtin packs are off: {:#?}",
        no_packs_out.findings
    );
    assert_eq!(
        line3_no_packs.len(),
        1,
        "x as (any) must be caught by escape-ts-any-type when builtin packs are off: {:#?}",
        no_packs_out.findings
    );

    // 2. With use_builtin_packs = true, `x as any` on line 2 must NOT double-report (count == 1).
    let mut with_packs_manifest = BracesManifest::default();
    with_packs_manifest.rules.use_builtin_packs = true;
    with_packs_manifest.rules.dirs.clear();
    with_packs_manifest.rules.test_dirs.clear();
    let builtin_suite = load_rule_suite(Path::new("."), &with_packs_manifest)?;
    let with_packs_out = scan_parsed_unit(&ts_unit, &with_packs_manifest.resolved(), &builtin_suite);
    let line2_with_packs: Vec<_> = with_packs_out
        .findings
        .iter()
        .filter(|f| f.span.start_line == 2)
        .collect();
    assert_eq!(
        line2_with_packs.len(),
        1,
        "`x as any` with builtin packs enabled must NOT double-report: {line2_with_packs:#?}"
    );

    // 3. Python pyright/mypy file/inline directives -> escape-suppression-type-ignore.
    let py_src = concat!(
        "# pyright: reportGeneralTypeIssues=false\n",
        "# pyright: reportArgumentType=none\n",
        "# mypy: disable-error-code=\"attr-defined\"\n",
        "x = 1\n",
    );
    let py_root = AstGrep::new(py_src, BracesLang::Python);
    let py_hits = scan_escape_hatches(
        "src/typed.py",
        BracesLang::Python,
        &py_root,
        &EscapeHatchPolicy::default(),
        None,
    );
    for line in [1, 2, 3] {
        assert!(
            py_hits.iter().any(|f| {
                f.rule_id == "escape-suppression-type-ignore" && f.span.start_line == line
            }),
            "Python suppression directive on line {line} must trigger escape-suppression-type-ignore: {py_hits:#?}"
        );
    }
    Ok(())
}

// ============================================================================
// P1-3: Codemod `--remove-import` Partial Trim Even When Full Spec Key Matches
// ============================================================================

