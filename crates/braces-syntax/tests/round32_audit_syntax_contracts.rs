use ast_grep_core::AstGrep;
use braces_ir::{DiagnosticFinding, RefinementDomainKind, RefinementFieldRule, ShapePolicy};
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

fn monetary_policy() -> ShapePolicy {
    ShapePolicy {
        refinement_rules: ["amount", "Amount", "price"]
            .into_iter()
            .map(|field| RefinementFieldRule {
                field: field.to_string(),
                domain: RefinementDomainKind::NonNegativeMonetary,
            })
            .collect(),
        ..ShapePolicy::default()
    }
}

// ============================================================================
// S52 — Recursive nested Newtype cross-language & orthogonal multi-diagnostics
// ============================================================================

#[test]
fn round32_s52_rust_nested_newtype_orthogonal_multi_diagnostic() {
    let policy = monetary_policy();

    // 1. Leaky nested float wrapper -> BOTH shape-unrefined-seam-primitive AND shape-leaky-unvalidated-newtype
    let rs_float = concat!(
        "pub struct InnerFloat(pub f64);\n",
        "pub struct OuterFloat(pub InnerFloat);\n",
        "pub struct FloatPayment {\n",
        "    pub amount: OuterFloat,\n",
        "}\n",
    );
    let rs_float_hits = scan_shape("src/api.rs", BracesLang::Rust, rs_float, &policy);
    assert!(
        rs_float_hits
            .iter()
            .any(|f| f.rule_id == "shape-unrefined-seam-primitive" && f.message.contains("amount")),
        "Rust nested leaky float must trigger shape-unrefined-seam-primitive: {rs_float_hits:#?}"
    );
    assert!(
        rs_float_hits
            .iter()
            .any(|f| f.rule_id == "shape-leaky-unvalidated-newtype" && f.message.contains("amount")),
        "Rust nested leaky float must ALSO trigger shape-leaky-unvalidated-newtype: {rs_float_hits:#?}"
    );

    // 2. Sealed nested float wrapper -> ONLY shape-unrefined-seam-primitive (0 leaky)
    let rs_sealed_float = concat!(
        "pub struct SealedInnerFloat(f64);\n",
        "pub struct SealedOuterFloat(SealedInnerFloat);\n",
        "pub struct SealedFloatPayment {\n",
        "    pub amount: SealedOuterFloat,\n",
        "}\n",
    );
    let rs_sf_hits = scan_shape("src/api.rs", BracesLang::Rust, rs_sealed_float, &policy);
    assert!(
        rs_sf_hits
            .iter()
            .any(|f| f.rule_id == "shape-unrefined-seam-primitive" && f.message.contains("amount")),
        "Rust sealed nested float must trigger shape-unrefined-seam-primitive: {rs_sf_hits:#?}"
    );
    assert!(
        !rs_sf_hits
            .iter()
            .any(|f| f.rule_id == "shape-leaky-unvalidated-newtype"),
        "Rust sealed nested float must NOT trigger shape-leaky-unvalidated-newtype: {rs_sf_hits:#?}"
    );

    // 3. Leaky nested signed wrapper -> ONLY shape-leaky-unvalidated-newtype
    let rs_leaky = concat!(
        "pub struct InnerSigned(pub i64);\n",
        "pub struct LeakyOuterSigned(pub InnerSigned);\n",
        "pub struct LeakyOrder {\n",
        "    pub price: LeakyOuterSigned,\n",
        "}\n",
    );
    let rs_leaky_hits = scan_shape("src/api.rs", BracesLang::Rust, rs_leaky, &policy);
    assert!(
        rs_leaky_hits
            .iter()
            .any(|f| f.rule_id == "shape-leaky-unvalidated-newtype" && f.message.contains("price")),
        "Rust nested leaky signed must trigger shape-leaky-unvalidated-newtype: {rs_leaky_hits:#?}"
    );
    assert!(
        !rs_leaky_hits
            .iter()
            .any(|f| f.rule_id == "shape-unrefined-seam-primitive"),
        "Rust nested leaky signed integer must NOT trigger binary-float shape-unrefined-seam-primitive: {rs_leaky_hits:#?}"
    );

    // 4. Sealed nested signed wrapper -> 0 findings
    let rs_sealed = concat!(
        "pub struct InnerSigned(pub i64);\n",
        "pub struct SealedOuterSigned(InnerSigned);\n",
        "pub struct SafeOrder {\n",
        "    pub price: SealedOuterSigned,\n",
        "}\n",
    );
    let rs_sealed_hits = scan_shape("src/api.rs", BracesLang::Rust, rs_sealed, &policy);
    assert!(
        rs_sealed_hits.is_empty(),
        "Rust sealed outer wrapper must emit 0 findings: {rs_sealed_hits:#?}"
    );
}

#[test]
fn round32_s52_go_and_ts_nested_float_newtypes() {
    let policy = monetary_policy();

    // Go nested float defined type -> shape-unrefined-seam-primitive
    let go_float = concat!(
        "package api\n",
        "type InnerFloat float64\n",
        "type OuterFloat InnerFloat\n",
        "type FloatPayment struct {\n",
        "    Amount OuterFloat\n",
        "}\n",
    );
    let go_float_hits = scan_shape("src/api.go", BracesLang::Go, go_float, &policy);
    assert!(
        go_float_hits
            .iter()
            .any(|f| f.rule_id == "shape-unrefined-seam-primitive" && f.message.contains("Amount")),
        "Go nested float defined type must trigger shape-unrefined-seam-primitive: {go_float_hits:#?}"
    );

    // TypeScript nested single-field wrapper interface -> shape-unrefined-seam-primitive
    let ts_float = concat!(
        "export interface InnerFloat { value: number; }\n",
        "export interface OuterFloat { inner: InnerFloat; }\n",
        "export interface FloatPayment {\n",
        "  amount: OuterFloat;\n",
        "}\n",
    );
    let ts_float_hits = scan_shape("src/api.ts", BracesLang::TypeScript, ts_float, &policy);
    assert!(
        ts_float_hits
            .iter()
            .any(|f| f.rule_id == "shape-unrefined-seam-primitive" && f.message.contains("amount")),
        "TS nested single-field wrapper must trigger shape-unrefined-seam-primitive: {ts_float_hits:#?}"
    );
}
