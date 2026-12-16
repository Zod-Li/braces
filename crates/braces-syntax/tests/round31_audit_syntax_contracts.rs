use ast_grep_core::AstGrep;
use braces_ir::{
    BracesManifest, DiagnosticFinding, EscapeHatchPolicy, RefinementDomainKind,
    RefinementFieldRule, ShapePolicy,
};
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, load_rule_suite, scan_codebase_shape_with_env,
    scan_parsed_unit,
};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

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

fn scan_hatches(rel_path: &str, lang: BracesLang, source: &str) -> Vec<DiagnosticFinding> {
    let root = AstGrep::new(source, lang);
    let policy = EscapeHatchPolicy::default();
    scan_escape_hatches(rel_path, lang, &root, &policy, None)
}

// ============================================================================
// S45 — Semantic rules penetrate generic aliases (`rs-no-float-equality`)
// ============================================================================

#[test]
fn round31_s45_rust_semantic_rule_penetrates_generic_alias_float_eq() -> TestResult {
    let tmp = TempDir::new()?;
    let manifest = BracesManifest::default().resolved();
    let suite = load_rule_suite(tmp.path(), &manifest)?;

    let rs_src = concat!(
        "pub type MyFloat<T> = T;\n",
        "pub fn bad_float_eq(a: MyFloat<f64>, b: MyFloat<f64>) -> bool { a == b }\n",
        "pub fn ok_int_eq(a: MyFloat<i64>, b: MyFloat<i64>) -> bool { a == b }\n",
    );
    let root = AstGrep::new(rs_src, BracesLang::Rust);
    let env = ScopedTypeEnv::build(BracesLang::Rust, &root);
    let unit = ParsedSourceUnit {
        rel_path: "src/math.rs",
        lang: BracesLang::Rust,
        source: rs_src,
        root: &root,
        type_env: &env,
    };
    let hits: Vec<_> = scan_parsed_unit(&unit, &manifest, &suite)
        .findings
        .into_iter()
        .filter(|f| f.rule_id == "rs-no-float-equality")
        .collect();
    let lines: Vec<u32> = hits.iter().map(|f| f.span.start_line).collect();
    assert_eq!(
        lines,
        vec![2],
        "`MyFloat<f64>` equality on line 2 must trigger rs-no-float-equality while `MyFloat<i64>` on line 3 must not: {hits:#?}"
    );
    Ok(())
}

// ============================================================================
// S45 — TS default type-parameter generic alias escape detection
// ============================================================================

#[test]
fn round31_s45_ts_default_type_param_generic_alias_double_cast() {
    let ts_src = concat!(
        "export type SneakyDefault<T = unknown> = T;\n",
        "export function castBad(x: string): number { return x as SneakyDefault as number; }\n",
        "export function castOk(x: string): number { return x as SneakyDefault<string> as number; }\n",
    );
    let hits: Vec<_> = scan_hatches("src/default_cast.ts", BracesLang::TypeScript, ts_src)
        .into_iter()
        .filter(|f| f.rule_id == "escape-ts-double-cast")
        .collect();
    let lines: Vec<u32> = hits.iter().map(|f| f.span.start_line).collect();
    assert_eq!(
        lines,
        vec![2],
        "`x as SneakyDefault as number` (line 2) must trigger escape-ts-double-cast while `SneakyDefault<string>` (line 3) must not: {hits:#?}"
    );
}

// ============================================================================
// S45 — Go grouped generic params & Go/Kotlin/Java generic Newtypes
// ============================================================================

#[test]
fn round31_s45_go_grouped_generic_and_go_kotlin_java_generic_newtypes() {
    let policy = ShapePolicy {
        refinement_rules: vec![
            RefinementFieldRule {
                field: "UserId".to_string(),
                domain: RefinementDomainKind::DomainNewtype,
            },
            RefinementFieldRule {
                field: "userId".to_string(),
                domain: RefinementDomainKind::DomainNewtype,
            },
            RefinementFieldRule {
                field: "Price".to_string(),
                domain: RefinementDomainKind::NonNegativeMonetary,
            },
            RefinementFieldRule {
                field: "price".to_string(),
                domain: RefinementDomainKind::NonNegativeMonetary,
            },
        ],
        ..ShapePolicy::default()
    };

    // Go: grouped type params `Second[A, B any] = B` + generic `LeakyBox[T any]`
    let go_src = concat!(
        "package api\n",
        "type Second[A, B any] = B\n",
        "type LeakyBox[T any] struct { Val T }\n",
        "type GoGenOrder struct {\n",
        "    UserId Second[int, string]\n",
        "    Price LeakyBox[float64]\n",
        "}\n",
    );
    let go_hits = scan_shape("pkg/api/order.go", BracesLang::Go, go_src, &policy);
    assert!(
        go_hits
            .iter()
            .any(|f| f.rule_id == "shape-unrefined-seam-primitive" && f.message.contains("UserId")),
        "Go `Second[int, string]` on `UserId` must trigger shape-unrefined-seam-primitive: {go_hits:#?}"
    );
    assert!(
        go_hits
            .iter()
            .any(|f| f.rule_id == "shape-leaky-unvalidated-newtype" && f.message.contains("Price")),
        "Go generic `LeakyBox[float64]` on `Price` must trigger shape-leaky-unvalidated-newtype: {go_hits:#?}"
    );

    // Kotlin: `class LeakyKtBox<T>(var value: T)`
    let kt_src = concat!(
        "class LeakyKtBox<T>(var value: T)\n",
        "data class KtGenOrder(val price: LeakyKtBox<Double>, val userId: LeakyKtBox<String>)\n",
    );
    let kt_hits = scan_shape("src/api/Order.kt", BracesLang::Kotlin, kt_src, &policy);
    for field in ["price", "userId"] {
        assert!(
            kt_hits
                .iter()
                .any(|f| f.rule_id == "shape-leaky-unvalidated-newtype" && f.message.contains(field)),
            "Kotlin generic `LeakyKtBox` on `{field}` must trigger shape-leaky-unvalidated-newtype: {kt_hits:#?}"
        );
    }

    // Java: `public record LeakyJavaBox<T>(T value) {}`
    let java_src = concat!(
        "public record LeakyJavaBox<T>(T value) {}\n",
        "public record JavaGenOrder(LeakyJavaBox<Double> price, LeakyJavaBox<String> userId) {}\n",
    );
    let java_hits = scan_shape("src/api/Order.java", BracesLang::Java, java_src, &policy);
    assert!(
        java_hits.iter().any(|f| {
            f.rule_id == "shape-unrefined-seam-primitive"
                && f.message.contains("price")
                && f.message.contains("binary float")
        }),
        "Java generic `LeakyJavaBox<Double>` on `price` must trigger binary-float shape-unrefined-seam-primitive: {java_hits:#?}"
    );
    assert!(
        java_hits
            .iter()
            .any(|f| f.rule_id == "shape-leaky-unvalidated-newtype" && f.message.contains("userId")),
        "Java generic `LeakyJavaBox<String>` on `userId` must trigger shape-leaky-unvalidated-newtype: {java_hits:#?}"
    );
}
