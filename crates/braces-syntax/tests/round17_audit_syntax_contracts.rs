use ast_grep_core::AstGrep;
use braces_ir::{RefinementDomainKind, RefinementFieldRule, ShapePolicy};
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, scan_codebase_shape_with_env,
};


// ============================================================================
// P1-3: Kotlin value class ctor visibility & companion init boundary
// ============================================================================

#[test]
fn round17_audit_kotlin_value_class_ctor_visibility_and_init_boundary() {
    let kt_src = concat!(
        "package api\n\n",
        "@JvmInline\n",
        "value class PriceA(private val cents: Long)\n\n",
        "class PriceB(val cents: Long) {\n",
        "    companion object {\n",
        "        init { require(true) }\n",
        "    }\n",
        "}\n\n",
        "@JvmInline\n",
        "value class PriceC private constructor(private val cents: Long)\n\n",
        "class PriceD(val cents: Long) {\n",
        "    init { require(cents > 0) }\n",
        "}\n\n",
        "data class OrderBadA(val price: PriceA)\n",
        "data class OrderBadB(val price: PriceB)\n",
        "data class OrderSafeC(val price: PriceC)\n",
        "data class OrderSafeD(val price: PriceD)\n",
    );

    let policy = ShapePolicy {
        refinement_rules: vec![RefinementFieldRule {
            field: "price".to_owned(),
            domain: RefinementDomainKind::DomainNewtype,
        }],
        ..ShapePolicy::default()
    };
    let root = AstGrep::new(kt_src, BracesLang::Kotlin);
    let env = ScopedTypeEnv::build(BracesLang::Kotlin, &root);
    let unit = ParsedSourceUnit {
        rel_path: "src/api/Order.kt",
        lang: BracesLang::Kotlin,
        source: kt_src,
        root: &root,
        type_env: &env,
    };
    let hits = scan_codebase_shape_with_env(&unit, &policy, &["api".to_owned()]);
    let leaky_msgs: Vec<&str> = hits
        .iter()
        .filter(|f| f.rule_id == "shape-leaky-unvalidated-newtype")
        .map(|f| f.message.as_str())
        .collect();

    assert!(
        leaky_msgs.iter().any(|m| m.contains("PriceA")),
        "public-ctor value class PriceA without init guard must trigger shape-leaky-unvalidated-newtype: {hits:#?}"
    );
    assert!(
        leaky_msgs.iter().any(|m| m.contains("PriceB")),
        "class PriceB with only companion init must trigger shape-leaky-unvalidated-newtype: {hits:#?}"
    );
    assert!(
        !hits
            .iter()
            .any(|f| f.message.contains("PriceC") || f.message.contains("PriceD")),
        "private-ctor PriceC and instance-init-guarded PriceD must not false-positive: {hits:#?}"
    );
}

// ============================================================================
// P1-6 (Syntax): Rust `Arc<dyn Repo + Send + Sync>` & `&(dyn Repo + Send)`
// ============================================================================


// ============================================================================
// P1-7 (Syntax): Go typed parameters (ADR-0006 Tier-A explicit types)
// ============================================================================

