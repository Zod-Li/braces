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
    // ADR-0006: Tier-A penetrates non-generic transparent type aliases across all 5 languages;
    // generic type-parameter substitution (`type_infer/generics.rs`) is delegated to external linters.
    let policy = s44_shape_policy();

    let cases: &[(&str, &str, BracesLang, &str, &[&str])] = &[
        (
            "TypeScript",
            "src/api.ts",
            BracesLang::TypeScript,
            concat!(
                "export type RawPrice = number;\n",
                "export type MaybeId = string | null;\n",
                "export interface OrderApi {\n",
                "  price: RawPrice;\n",
                "  orderId: MaybeId;\n",
                "}\n",
            ),
            &["price", "orderId"],
        ),
        (
            "Rust",
            "src/api.rs",
            BracesLang::Rust,
            concat!(
                "pub type RawId = u64;\n",
                "pub type MaybePrice = Option<f64>;\n",
                "pub struct OrderApi {\n",
                "    pub order_id: RawId,\n",
                "    pub price: MaybePrice,\n",
                "}\n",
            ),
            &["order_id", "price"],
        ),
        (
            "Python",
            "src/api.py",
            BracesLang::Python,
            concat!(
                "type MaybePrice = float | None\n",
                "class OrderApi:\n",
                "    price: MaybePrice\n",
            ),
            &["price"],
        ),
        (
            "Kotlin",
            "src/Api.kt",
            BracesLang::Kotlin,
            concat!(
                "typealias RawId = String\n",
                "typealias RawPrice = Double\n",
                "data class OrderApi(val orderId: RawId, val price: RawPrice)\n",
            ),
            &["orderId", "price"],
        ),
        (
            "Go",
            "pkg/api/api.go",
            BracesLang::Go,
            concat!(
                "package api\n",
                "type RawId = string\n",
                "type RawPrice = float64\n",
                "type OrderApi struct {\n",
                "    OrderID RawId\n",
                "    Price RawPrice\n",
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
                "[{label}] transparent alias field `{field}` must trigger shape-unrefined-seam-primitive, got: {findings:#?}"
            );
        }
    }
}

// ============================================================================
// S44 — TS `escape-ts-double-cast` penetrates non-generic transparent alias
// ============================================================================

#[test]
fn round30_s44_ts_escape_double_cast_through_generic_alias() {
    let ts_src = concat!(
        "export type Opaque = unknown;\n",
        "export type NumAlias = number;\n",
        "export function bad(x: unknown): number { return (x as Opaque) as number; }\n",
        "export function ok(x: unknown): number { return (x as NumAlias) as number; }\n",
    );
    let hits: Vec<_> = scan_hatches("src/alias_cast.ts", BracesLang::TypeScript, ts_src)
        .into_iter()
        .filter(|f| f.rule_id == "escape-ts-double-cast")
        .collect();
    let lines: Vec<u32> = hits.iter().map(|f| f.span.start_line).collect();
    assert_eq!(
        lines,
        vec![3],
        "`(x as Opaque) as number` (line 3) must trigger escape-ts-double-cast while `NumAlias` (line 4) must not: {hits:#?}"
    );
}
