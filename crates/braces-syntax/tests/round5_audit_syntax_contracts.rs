use std::path::Path;

use ast_grep_core::AstGrep;
use braces_ir::{BracesManifest, EscapeHatchPolicy, ShapePolicy};
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    BracesLang, LoadedRuleSuite, ParsedSourceUnit, ScopedTypeEnv,
    load_rule_suite, scan_codebase_shape_with_env, scan_parsed_unit,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn builtin_suite() -> Result<LoadedRuleSuite, Box<dyn std::error::Error>> {
    let mut manifest = BracesManifest::default();
    manifest.rules.use_builtin_packs = true;
    manifest.rules.dirs.clear();
    manifest.rules.test_dirs.clear();
    Ok(load_rule_suite(Path::new("."), &manifest)?)
}

fn run_shape(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    policy: &ShapePolicy,
    seams: &[String],
) -> Vec<braces_ir::DiagnosticFinding> {
    let root = AstGrep::new(source, lang);
    let env = ScopedTypeEnv::build(lang, &root);
    let unit = ParsedSourceUnit {
        rel_path,
        lang,
        source,
        root: &root,
        type_env: &env,
    };
    scan_codebase_shape_with_env(&unit, policy, seams)
}

// ============================================================================
// Item 3 (Syntax): Rust Nested Comments, Rust 2024 `#[unsafe(...)]` & Trait `unsafe fn`
// ============================================================================

#[test]
fn r5_3_rust_nested_comment_allow_rust2024_unsafe_attr_and_trait_unsafe_fn_caught() {
    let rs_src = r"#[/* bypass */ allow(clippy::unwrap_used)]
pub fn a() {}

#[cfg_attr(all(), /* nested /* comment */ */ allow(dead_code))]
pub fn b() {}

#[unsafe(no_mangle)]
pub extern fn c() {}

#[cfg_attr(all(), unsafe(no_mangle))]
pub extern fn d() {}

pub trait Bad {
    unsafe fn raw(&self);
}
";
    let root = AstGrep::new(rs_src, BracesLang::Rust);
    let hits = scan_escape_hatches(
        "src/lib.rs",
        BracesLang::Rust,
        &root,
        &EscapeHatchPolicy::default(),
        None,
    );

    for line in [1, 4] {
        assert!(
            hits.iter().any(|f| {
                f.rule_id == "escape-suppression-rust" && f.span.start_line == line
            }),
            "nested comment allow on line {line} must trigger escape-suppression-rust: {hits:#?}"
        );
    }
    for line in [7, 10, 14] {
        assert!(
            hits.iter()
                .any(|f| f.rule_id == "escape-rs-unsafe" && f.span.start_line == line),
            "Rust 2024 #[unsafe(..)] / trait unsafe fn on line {line} must trigger escape-rs-unsafe: {hits:#?}"
        );
    }
}

// ============================================================================
// Item 5: Codemod Protects Rust `pub use` / `pub(crate) use` Re-Exports
// ============================================================================

// ============================================================================
// Item 7: `.tsx` Rule Inheritance & Parenthesized Double-Cast Deduplication
// ============================================================================

#[test]
fn r5_7_tsx_inherits_typescript_rules_and_parenthesized_double_cast_deduplicates_any() -> TestResult
{
    let suite = builtin_suite()?;
    let manifest = BracesManifest::default().resolved();

    let tsx_src = r"export function Widget(props: { x?: string; y: unknown }): number {
    var legacy = 1;
    const raw = eval('2');
    const loose = legacy == raw;
    const forced = props.x!.length;
    const d1 = (props.y as (unknown)) as number;
    const d2 = (props.y as (any)) as number;
    return (loose ? 1 : 0) + forced + d1 + d2;
}
";
    let root = AstGrep::new(tsx_src, BracesLang::Tsx);
    let env = ScopedTypeEnv::build(BracesLang::Tsx, &root);
    let unit = ParsedSourceUnit {
        rel_path: "src/Widget.tsx",
        lang: BracesLang::Tsx,
        source: tsx_src,
        root: &root,
        type_env: &env,
    };
    let out = scan_parsed_unit(&unit, &manifest, &suite);

    for expected_rule in [
        "ts-no-var",
        "ts-no-eval",
        "ts-no-loose-equality",
        "ts-no-non-null-assertion",
    ] {
        assert!(
            out.findings.iter().any(|f| f.rule_id == expected_rule),
            ".tsx must inherit active TypeScript rule `{expected_rule}`: {:#?}",
            out.findings
        );
    }
    for line in [6, 7] {
        assert!(
            out.findings.iter().any(|f| {
                f.rule_id == "escape-ts-double-cast" && f.span.start_line == line
            }),
            "parenthesized double cast on line {line} must trigger escape-ts-double-cast: {:#?}",
            out.findings
        );
    }
    assert!(
        !out.findings
            .iter()
            .any(|f| f.rule_id == "escape-ts-any-type" && f.span.start_line == 7),
        "inner `(any)` inside `(x as (any)) as number` must NOT duplicate escape-ts-any-type: {:#?}",
        out.findings
    );
    Ok(())
}

// ============================================================================
// Item 9: Multiline Python/TS Grouped Import Comment-Safe Byte-Range Pruning
// ============================================================================

// ============================================================================
// Item 10: Monetary Seam Field Stem Precision
// ============================================================================

#[test]
fn r5_10_monetary_seam_stem_exempts_string_metadata_and_catches_real_monetary_floats() {
    let policy = ShapePolicy::default();
    let seams = vec!["contracts".to_owned()];

    let meta_src = r"pub struct MetaOrder {
    pub principal_id: String,
    pub price_currency: String,
    pub cost_center: String,
    pub fee_tier: String,
    pub balance_currency: String,
}
";
    let meta_hits = run_shape("src/contracts.rs", BracesLang::Rust, meta_src, &policy, &seams);
    assert!(
        !meta_hits
            .iter()
            .any(|f| f.rule_id == "shape-unrefined-seam-primitive"),
        "non-monetary metadata String fields must have 0 shape-unrefined-seam-primitive FPs: {meta_hits:#?}"
    );

    let money_src = r"pub struct MoneyOrder {
    pub unit_price: f64,
    pub loan_principal: f64,
    pub price_cents: f64,
    pub debt_principal: f64,
}
";
    let money_hits = run_shape("src/contracts.rs", BracesLang::Rust, money_src, &policy, &seams);
    for field in ["unit_price", "loan_principal", "price_cents", "debt_principal"] {
        assert!(
            money_hits.iter().any(|f| {
                f.rule_id == "shape-unrefined-seam-primitive" && f.message.contains(field)
            }),
            "real monetary float field `{field}` must trigger shape-unrefined-seam-primitive: {money_hits:#?}"
        );
    }
}

// ============================================================================
// Item 11: JVM Reflection AST Precision & Kotlin `@file:[...]` Multi-Annotation
// ============================================================================

#[test]
fn r5_11_jvm_reflection_precision_and_kotlin_multi_annotation_file_suppress() {
    let policy = EscapeHatchPolicy::default();

    let java_src = r"import java.lang.reflect.Field;
public class Reflector {
    void unlock(Field f, Runnable r) {
        f.setAccessible( true );
        f.trySetAccessible();
        runAction(() -> { f.setAccessible(true); });
    }
    void runAction(Runnable r) { r.run(); }
}
";
    let java_root = AstGrep::new(java_src, BracesLang::Java);
    let java_hits = scan_escape_hatches("src/Reflector.java", BracesLang::Java, &java_root, &policy, None);
    let refl_hits: Vec<_> = java_hits
        .iter()
        .filter(|f| f.rule_id == "escape-jvm-reflection-bypass")
        .collect();
    assert_eq!(
        refl_hits.len(),
        3,
        "Java setAccessible( true ), trySetAccessible(), and lambda-wrapped setAccessible(true) must report exactly 3 times (no duplicate on outer runAction): {refl_hits:#?}"
    );

    let kt_src = r#"@file:[JvmName("Util") Suppress("UNCHECKED_CAST")]
package util

import kotlin.reflect.KMutableProperty

fun openProp(p: KMutableProperty<*>) {
    p.isAccessible = true
}
"#;
    let kt_root = AstGrep::new(kt_src, BracesLang::Kotlin);
    let kt_hits = scan_escape_hatches("src/Util.kt", BracesLang::Kotlin, &kt_root, &policy, None);
    assert!(
        kt_hits
            .iter()
            .any(|f| f.rule_id == "escape-suppression-kotlin" && f.span.start_line == 1),
        "Kotlin @file:[JvmName(..) Suppress(..)] must trigger escape-suppression-kotlin: {kt_hits:#?}"
    );
    assert!(
        kt_hits
            .iter()
            .any(|f| f.rule_id == "escape-jvm-reflection-bypass" && f.span.start_line == 7),
        "Kotlin `p.isAccessible = true` must trigger escape-jvm-reflection-bypass: {kt_hits:#?}"
    );
}
