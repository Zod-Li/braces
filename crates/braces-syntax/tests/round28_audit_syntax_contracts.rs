use std::path::Path;

use ast_grep_core::AstGrep;
use braces_ir::{
    BracesManifest, DiagnosticFinding, EntropyLimits, EscapeHatchPolicy, RefinementDomainKind,
    RefinementFieldRule, ShapePolicy,
};
use braces_syntax::entropy::analyze_file_entropy;
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, load_rule_suite, scan_codebase_shape_with_env,
    scan_parsed_unit,
};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn scan_hatches(rel_path: &str, lang: BracesLang, source: &str) -> Vec<DiagnosticFinding> {
    let root = AstGrep::new(source, lang);
    let policy = EscapeHatchPolicy::default();
    scan_escape_hatches(rel_path, lang, &root, &policy, None)
}

fn scan_shape(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    policy: &ShapePolicy,
) -> Vec<DiagnosticFinding> {
    let root = AstGrep::new(source, lang);
    let env = ScopedTypeEnv::build(lang, &root);
    let unit = ParsedSourceUnit {
        rel_path,
        lang,
        source,
        root: &root,
        type_env: &env,
    };
    scan_codebase_shape_with_env(&unit, policy, &["api".to_string()])
}

fn write_file(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(full, content)
}

// ============================================================================
// S30 — Byte-precise comment-masked LOC accounting in `analyze_file_entropy`
// ============================================================================

#[test]
fn round28_s30_entropy_byte_precise_comment_mask_loc() -> TestResult {
    let rs_src = concat!(
        "// file header comment\n",
        "/*\n",
        " * multi-line pure comment\n",
        " */\n",
        "pub fn update(ptr: &mut i32) -> i32 {\n",
        "    let x = 1; /* trailing */\n",
        "    /* pure block comment line */\n",
        "    \n",
        "    *ptr = x;\n",
        "    x\n",
        "}\n",
    );
    let root = AstGrep::new(rs_src, BracesLang::Rust);
    let report = analyze_file_entropy(
        "src/calc.rs",
        BracesLang::Rust,
        rs_src,
        &root,
        &EntropyLimits::default(),
    )
    .ok_or("expected Rust entropy report")?;
    // Code lines: fn signature, `let x = 1; /* trailing */`, `*ptr = x;`, `x`, `}` -> 5 lines
    assert_eq!(
        report.code_loc, 5,
        "code lines with trailing `/* */` or leading `*ptr` must count, pure comment/blank lines excluded: {report:#?}"
    );
    let fn_metric = report
        .functions
        .iter()
        .find(|f| f.qualname == "update")
        .ok_or("missing `update` function metric")?;
    assert_eq!(
        fn_metric.loc, 5,
        "`update` fn.loc must count `let x = 1; /* trailing */` and `*ptr = x;` while excluding pure comments/blanks: {fn_metric:#?}"
    );

    let ts_src = concat!(
        "/*\n",
        " * pure doc block\n",
        " */\n",
        "export function compute(a: number): number {\n",
        "  const x = a + 1; /* trailing */\n",
        "  // pure line comment\n",
        "  return x;\n",
        "}\n",
    );
    let ts_root = AstGrep::new(ts_src, BracesLang::TypeScript);
    let ts_report = analyze_file_entropy(
        "src/calc.ts",
        BracesLang::TypeScript,
        ts_src,
        &ts_root,
        &EntropyLimits::default(),
    )
    .ok_or("expected TS entropy report")?;
    assert_eq!(ts_report.code_loc, 4, "TS code_loc mismatch: {ts_report:#?}");
    let ts_fn = ts_report
        .functions
        .iter()
        .find(|f| f.qualname == "compute")
        .ok_or("missing `compute` function metric")?;
    assert_eq!(ts_fn.loc, 4, "TS fn.loc mismatch: {ts_fn:#?}");
    Ok(())
}

// ============================================================================
// S31 — Rust scoped unwrap/expect & JVM reflection bypass AST precision
// ============================================================================

#[test]
fn round28_s31_rust_scoped_unwrap_expect_and_jvm_reflection_bypass() {
    let rs_src = concat!(
        "pub fn u1(x: Option<i32>) -> i32 { Option::/* c */unwrap(x) }\n",
        "pub fn u2(x: Option<i32>) -> i32 { (Option::unwrap)(x) }\n",
        "pub fn u3(x: Option<i32>) -> i32 { core::option::Option::<i32>::expect(x, \"m\") }\n",
        "pub fn u4(r: Result<i32, ()>) -> i32 { (Result::<i32, ()>::unwrap)(r) }\n",
        "pub fn u5(x: Option<i32>) -> i32 { std::option::Option::unwrap(x) }\n",
    );
    let rs_hits: Vec<_> = scan_hatches("src/lib.rs", BracesLang::Rust, rs_src)
        .into_iter()
        .filter(|f| {
            matches!(
                f.rule_id.as_str(),
                "escape-rs-unwrap" | "escape-rs-expect" | "escape-rust-unwrap" | "escape-rust-expect"
            )
        })
        .collect();
    assert_eq!(
        rs_hits.len(),
        5,
        "all 5 scoped Rust unwrap/expect forms must be caught, got: {rs_hits:#?}"
    );
    for line in 1..=5 {
        assert!(
            rs_hits.iter().any(|f| f.span.start_line == line),
            "missing Rust unwrap/expect finding on line {line}: {rs_hits:#?}"
        );
    }

    let java_src = concat!(
        "import java.lang.reflect.*;\n",
        "public class Refl {\n",
        "  void bad(Field f, AccessibleObject[] arr) {\n",
        "    f.setAccessible(/* c */ true);\n",
        "    f.setAccessible((Boolean.TRUE));\n",
        "    f.setAccessible((boolean) java.lang.Boolean.TRUE);\n",
        "    AccessibleObject.setAccessible(arr, (true));\n",
        "    f.setAccessible(false);\n",
        "  }\n",
        "}\n",
    );
    let java_hits: Vec<_> = scan_hatches("src/Refl.java", BracesLang::Java, java_src)
        .into_iter()
        .filter(|f| f.rule_id == "escape-jvm-reflection-bypass")
        .collect();
    let java_lines: Vec<u32> = java_hits.iter().map(|f| f.span.start_line).collect();
    assert_eq!(
        java_lines,
        vec![4, 5, 6, 7],
        "Java reflection bypasses (lines 4..7) must trigger and `setAccessible(false)` (line 8) must not: {java_hits:#?}"
    );

    let kt_src = concat!(
        "import java.lang.reflect.Field\n",
        "fun bad(f: Field) {\n",
        "    f.isAccessible = (/* c */ true)\n",
        "    f.isAccessible = (Boolean.TRUE as Boolean)\n",
        "    f.setAccessible(/* c */ true)\n",
        "    f.isAccessible = false\n",
        "}\n",
    );
    let kt_hits: Vec<_> = scan_hatches("src/Refl.kt", BracesLang::Kotlin, kt_src)
        .into_iter()
        .filter(|f| f.rule_id == "escape-jvm-reflection-bypass")
        .collect();
    let kt_lines: Vec<u32> = kt_hits.iter().map(|f| f.span.start_line).collect();
    assert_eq!(
        kt_lines,
        vec![3, 4, 5],
        "Kotlin reflection bypasses (lines 3..5) must trigger and `isAccessible = false` (line 6) must not: {kt_hits:#?}"
    );
}

// ============================================================================
// S32 — Shape checks on inline TS branded primitives vs DomainNewtype
// ============================================================================

#[test]
fn round28_s32_shape_inline_ts_brand_fields_monetary_vs_domain_newtype() {
    let policy = ShapePolicy {
        refinement_rules: vec![
            RefinementFieldRule {
                field: "price".to_string(),
                domain: RefinementDomainKind::NonNegativeMonetary,
            },
            RefinementFieldRule {
                field: "fee".to_string(),
                domain: RefinementDomainKind::NonNegativeMonetary,
            },
            RefinementFieldRule {
                field: "balance".to_string(),
                domain: RefinementDomainKind::NonNegativeMonetary,
            },
            RefinementFieldRule {
                field: "order_id".to_string(),
                domain: RefinementDomainKind::DomainNewtype,
            },
        ],
        ..ShapePolicy::default()
    };

    let cases = [
        (
            "imported_brand",
            concat!(
                "export interface LedgerEntry {\n",
                "  price: number & { readonly __brand: \"Usd\" };\n",
                "  fee: Brand<number, \"Usd\">;\n",
                "  balance: Readonly<Brand<number, \"Usd\">>;\n",
                "  order_id: string & { readonly __tag: \"OrderId\" };\n",
                "}\n",
            ),
        ),
        (
            "same_file_generic_brand_def",
            concat!(
                "export type Brand<T, B extends string> = T & { readonly __brand: B };\n",
                "export interface LedgerEntry {\n",
                "  price: number & { readonly __brand: \"Usd\" };\n",
                "  fee: Brand<number, \"Usd\">;\n",
                "  balance: Readonly<Brand<number, \"Usd\">>;\n",
                "  order_id: string & { readonly __tag: \"OrderId\" };\n",
                "}\n",
            ),
        ),
        (
            "custom_and_swapped_generic_brand_defs",
            concat!(
                "export type CustomBrand<T, B> = T & { readonly __brand: B };\n",
                "export type WithTag<Tag, T> = T & { readonly __tag: Tag };\n",
                "export interface LedgerEntry {\n",
                "  price: CustomBrand<number, \"Usd\">;\n",
                "  fee: WithTag<\"Usd\", number>;\n",
                "  balance: Readonly<WithTag<\"Usd\", number>>;\n",
                "  order_id: WithTag<\"OrderId\", string>;\n",
                "}\n",
            ),
        ),
    ];

    for (label, ts_src) in cases {
        let findings = scan_shape("src/api.ts", BracesLang::TypeScript, ts_src, &policy);
        let seam_hits: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "shape-unrefined-seam-primitive")
            .collect();
        for field in ["price", "fee", "balance"] {
            assert!(
                seam_hits.iter().any(|f| f.message.contains(field)),
                "[{label}] inline branded float field `{field}` must trigger shape-unrefined-seam-primitive, got: {findings:#?}"
            );
        }
        assert!(
            !seam_hits.iter().any(|f| f.message.contains("order_id")),
            "[{label}] branded DomainNewtype `order_id` must NOT trigger shape-unrefined-seam-primitive, got: {findings:#?}"
        );
    }
}

// ============================================================================
// S33 — `semantic.imported_from` through parens & TS type/non-null wrappers
// ============================================================================

#[test]
fn round28_s33_semantic_imported_from_parens_and_ts_type_expr_wrappers() -> TestResult {
    let tmp = TempDir::new()?;
    let rule_yaml = r#"id: ts-ban-legacy-danger
language: typescript
severity: error
message: "Disallow legacy-pkg calls"
description: "Counterexample: legacy-pkg is deprecated."
rule:
  pattern: $CALLEE()
semantic:
  CALLEE:
    imported_from: ["legacy-pkg"]
"#;
    write_file(tmp.path(), "rules/legacy.yml", rule_yaml)?;
    let mut manifest = BracesManifest::default();
    manifest.rules.dirs = vec!["rules".to_string()];
    let suite = load_rule_suite(tmp.path(), &manifest)?;

    let ts_src = concat!(
        "import { danger, getNs } from \"legacy-pkg\";\n",
        "import * as ns from \"legacy-pkg\";\n",
        "export async function run() {\n",
        "  (danger)();\n",
        "  ((ns.danger))();\n",
        "  ((ns!).danger)();\n",
        "  ((ns as any).danger)();\n",
        "  ((await getNs()).danger)();\n",
        "}\n",
    );
    let root = AstGrep::new(ts_src, BracesLang::TypeScript);
    let env = ScopedTypeEnv::build(BracesLang::TypeScript, &root);
    let unit = ParsedSourceUnit {
        rel_path: "src/app.ts",
        lang: BracesLang::TypeScript,
        source: ts_src,
        root: &root,
        type_env: &env,
    };
    let hits: Vec<_> = scan_parsed_unit(&unit, &manifest, &suite)
        .findings
        .into_iter()
        .filter(|f| f.rule_id == "ts-ban-legacy-danger")
        .collect();
    let hit_lines: Vec<u32> = hits.iter().map(|f| f.span.start_line).collect();
    for line in [4, 5, 6, 7, 8] {
        assert!(
            hit_lines.contains(&line),
            "wrapped imported_from call on line {line} must fire `ts-ban-legacy-danger`, got lines {hit_lines:?} ({hits:#?})"
        );
    }
    Ok(())
}

// ============================================================================
// S34 — Shape checks unwrap nullability-preserving wrappers & skip NonNullable
// ============================================================================

#[test]
fn round28_s34_shape_wrapped_nullable_fields_and_non_nullable_control() {
    let policy = ShapePolicy::default();

    let rs_wrapped = concat!(
        "pub struct WrappedParallel {\n",
        "    pub data: Box<Option<i32>>,\n",
        "    pub error: std::sync::Arc<Option<String>>,\n",
        "}\n",
    );
    let rs_hits = scan_shape("src/api.rs", BracesLang::Rust, rs_wrapped, &policy);
    assert!(
        rs_hits
            .iter()
            .any(|f| f.rule_id == "shape-parallel-option-result"),
        "Rust Box<Option<T>> / Arc<Option<T>> parallel fields must trigger shape-parallel-option-result, got: {rs_hits:#?}"
    );

    let ts_wrapped = concat!(
        "export interface WrappedTsNullBag {\n",
        "  a: Readonly<string | null>;\n",
        "  b: Readonly<number | null>;\n",
        "  c: Readonly<boolean | null>;\n",
        "  d: Readonly<string | null>;\n",
        "}\n",
    );
    let ts_hits = scan_shape("src/api.ts", BracesLang::TypeScript, ts_wrapped, &policy);
    assert!(
        ts_hits
            .iter()
            .any(|f| f.rule_id == "shape-nullable-product-explosion"),
        "TS Readonly<T | null> fields must trigger shape-nullable-product-explosion, got: {ts_hits:#?}"
    );

    let ts_non_nullable = concat!(
        "export interface NonNullableSafe {\n",
        "  data: NonNullable<string | null>;\n",
        "  error: NonNullable<string | null>;\n",
        "  a: NonNullable<string | null>;\n",
        "  b: NonNullable<number | null>;\n",
        "  c: NonNullable<boolean | null>;\n",
        "  d: NonNullable<string | null>;\n",
        "}\n",
    );
    let safe_hits = scan_shape("src/api.ts", BracesLang::TypeScript, ts_non_nullable, &policy);
    assert!(
        !safe_hits.iter().any(|f| {
            f.rule_id == "shape-parallel-option-result"
                || f.rule_id == "shape-nullable-product-explosion"
        }),
        "NonNullable<T | null> removes nullability and must NOT trigger nullable shape rules, got: {safe_hits:#?}"
    );
}

// ============================================================================
// S35 — Python `cast(typ=...)` kwargs & TS Pick/Record/ReturnType/InstanceType
// ============================================================================

#[test]
fn round28_s35_python_cast_kwarg_and_ts_utility_escape_lattice() {
    let py_bad = concat!(
        "import typing\n",
        "from typing import Any, cast\n",
        "def bad(x):\n",
        "    a = cast(val=x, typ=typing.Any)\n",
        "    b = typing.cast(typ=Any, val=x)\n",
        "    c = cast(val=x, typ=int)\n",
        "    return (a, b, c)\n",
    );
    let py_all = scan_hatches("app/casts.py", BracesLang::Python, py_bad);
    let py_hits: Vec<_> = py_all
        .iter()
        .filter(|f| f.rule_id == "escape-py-dynamic-any" || f.rule_id == "escape-py-cast-any")
        .collect();
    let py_lines: Vec<u32> = py_hits.iter().map(|f| f.span.start_line).collect();
    assert_eq!(
        py_lines,
        vec![4, 5],
        "Python `cast(val=x, typ=typing.Any)` (line 4) & `typing.cast(typ=Any, val=x)` (line 5) must trigger while `typ=int` (line 6) must not; all findings: {py_all:#?}"
    );

    let ts_bad = concat!(
        "export interface Foo { a: string; }\n",
        "export function b1(x: unknown): Bar { return (x as Pick<Foo, never>) as Bar; }\n",
        "export function b2(x: unknown): Bar { return (x as Record<never, string>) as Bar; }\n",
        "export function b3(x: unknown): Bar { return (x as ReturnType<any>) as Bar; }\n",
        "export function b4(x: unknown): Bar { return (x as InstanceType<any>) as Bar; }\n",
        "export function ok1(x: Foo): Bar { return (x as Pick<Foo, \"a\">) as Bar; }\n",
        "export function ok2(x: unknown): Bar { return (x as Record<string, number>) as Bar; }\n",
        "export function ok3(x: unknown): Bar { return (x as ReturnType<() => number>) as Bar; }\n",
    );
    let ts_hits: Vec<_> = scan_hatches("src/util_casts.ts", BracesLang::TypeScript, ts_bad)
        .into_iter()
        .filter(|f| f.rule_id == "escape-ts-double-cast")
        .collect();
    let ts_lines: Vec<u32> = ts_hits.iter().map(|f| f.span.start_line).collect();
    assert_eq!(
        ts_lines,
        vec![2, 3, 4, 5],
        "TS Pick<Foo, never>/Record<never, ...>/ReturnType<any>/InstanceType<any> (lines 2..5) must trigger while concrete forms (lines 6..8) must not: {ts_hits:#?}"
    );
}
