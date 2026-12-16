use ast_grep_core::AstGrep;
use braces_ir::{
    DiagnosticFinding, EscapeHatchPolicy, RefinementDomainKind, RefinementFieldRule, ShapePolicy,
};
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv, scan_codebase_shape_with_env};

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
// S44 — Polyglot generic transparent type aliases penetrate shape checks
// ============================================================================

fn s44_shape_policy() -> ShapePolicy {
    let rules = [
        ("price", RefinementDomainKind::NonNegativeMonetary),
        ("Price", RefinementDomainKind::NonNegativeMonetary),
        ("order_id", RefinementDomainKind::DomainNewtype),
        ("orderId", RefinementDomainKind::DomainNewtype),
        ("OrderID", RefinementDomainKind::DomainNewtype),
    ];
    ShapePolicy {
        refinement_rules: rules
            .into_iter()
            .map(|(field, domain)| RefinementFieldRule {
                field: field.to_string(),
                domain,
            })
            .collect(),
        ..ShapePolicy::default()
    }
}

#[test]
fn round30_s44_polyglot_generic_transparent_aliases_shape_unrefined_seam() {
    let policy = s44_shape_policy();

    let cases: &[(&str, &str, BracesLang, &str, &[&str])] = &[
        (
            "TypeScript",
            "src/api.ts",
            BracesLang::TypeScript,
            concat!(
                "export type Id<T> = T;\n",
                "export type MaybeNull<T> = T | null;\n",
                "export interface OrderApi {\n",
                "  price: Id<number>;\n",
                "  orderId: MaybeNull<string>;\n",
                "}\n",
            ),
            &["price", "orderId"],
        ),
        (
            "Rust",
            "src/api.rs",
            BracesLang::Rust,
            concat!(
                "pub type Wrap<T> = T;\n",
                "pub type Maybe<T> = Option<T>;\n",
                "pub struct OrderApi {\n",
                "    pub order_id: Wrap<u64>,\n",
                "    pub price: Maybe<f64>,\n",
                "}\n",
            ),
            &["order_id", "price"],
        ),
        (
            "Python",
            "src/api.py",
            BracesLang::Python,
            concat!(
                "type Maybe[T] = T | None\n",
                "class OrderApi:\n",
                "    price: Maybe[float]\n",
            ),
            &["price"],
        ),
        (
            "Kotlin",
            "src/Api.kt",
            BracesLang::Kotlin,
            concat!(
                "typealias Boxed<T> = T\n",
                "data class OrderApi(val orderId: Boxed<String>, val price: Boxed<Double>)\n",
            ),
            &["orderId", "price"],
        ),
        (
            "Go",
            "pkg/api/api.go",
            BracesLang::Go,
            concat!(
                "package api\n",
                "type Alias[T any] = T\n",
                "type OrderApi struct {\n",
                "    OrderID Alias[string]\n",
                "    Price Alias[float64]\n",
                "}\n",
            ),
            &["OrderID", "Price"],
        ),
    ];

    for (label, rel, lang, src, expected_fields) in cases {
        let findings = scan_shape(rel, *lang, src, &policy);
        let seam_hits: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "shape-unrefined-seam-primitive")
            .collect();
        for field in *expected_fields {
            assert!(
                seam_hits.iter().any(|f| f.message.contains(field)),
                "[{label}] generic transparent alias field `{field}` must trigger shape-unrefined-seam-primitive, got: {findings:#?}"
            );
        }
    }
}

// ============================================================================
// S44 — TS `escape-ts-double-cast` penetrates generic transparent alias
// ============================================================================

#[test]
fn round30_s44_ts_escape_double_cast_through_generic_alias() {
    let ts_src = concat!(
        "export type Id<T> = T;\n",
        "export function bad(x: unknown): number { return (x as Id<unknown>) as number; }\n",
        "export function ok(x: unknown): number { return (x as Id<number>) as number; }\n",
    );
    let hits: Vec<_> = scan_hatches("src/alias_cast.ts", BracesLang::TypeScript, ts_src)
        .into_iter()
        .filter(|f| f.rule_id == "escape-ts-double-cast")
        .collect();
    let lines: Vec<u32> = hits.iter().map(|f| f.span.start_line).collect();
    assert_eq!(
        lines,
        vec![2],
        "`(x as Id<unknown>) as number` (line 2) must trigger escape-ts-double-cast while `Id<number>` (line 3) must not: {hits:#?}"
    );
}
