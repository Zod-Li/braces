
use ast_grep_core::AstGrep;
use braces_ir::{
    EntropyLimits, RefinementDomainKind, RefinementFieldRule, ShapePolicy,
};
use braces_syntax::entropy::analyze_file_entropy;
use braces_syntax::normalize::alpha_normalized_subtree_blake3;
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv,
    enclosing_symbol_qualname, scan_codebase_shape_with_env,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

// ============================================================================
// 1c. Go codemod `/v1` import kept when `v1.Foo()` is still used, removed if dead
// ============================================================================

// ============================================================================
// 2. Codemod UTF-8 safety: backslash + multibyte char (no panic) & no mojibake
// ============================================================================

// ============================================================================
// 6. Kotlin `enclosing_symbol_qualname` & alpha-normalization precision
// ============================================================================

#[test]
fn round19_audit_kotlin_enclosing_qualname_and_alpha_norm() -> TestResult {
    let kt_src = concat!(
        "fun main() {\n",
        "    val a = 1\n",
        "}\n\n",
        "class OrderService(val id: Int) {\n",
        "    constructor() : this(0) {\n",
        "        val b = 2\n",
        "    }\n",
        "    fun forwardOrder(x: Int): Int {\n",
        "        return x + 1\n",
        "    }\n",
        "    fun toggleFlags(a: Boolean, b: Boolean): Boolean {\n",
        "        return a && b\n",
        "    }\n",
        "}\n\n",
        "fun String.sanitize(): String {\n",
        "    return this.trim()\n",
        "}\n",
    );
    let root = AstGrep::new(kt_src, BracesLang::Kotlin);
    let cases = [
        ("val a = 1", "main"),
        ("val b = 2", "OrderService.constructor"),
        ("return x + 1", "OrderService.forwardOrder"),
        ("return a && b", "OrderService.toggleFlags"),
        ("return this.trim()", "String.sanitize"),
    ];
    for (needle, expected_qn) in cases {
        let found = root
            .root()
            .dfs()
            .find(|n| n.text().trim() == needle)
            .ok_or_else(|| format!("missing AST node for `{needle}`"))?;
        let qn = enclosing_symbol_qualname(&found, BracesLang::Kotlin);
        assert_ne!(
            qn, "<top>",
            "Kotlin `{needle}` must NOT fall back to <top>"
        );
        assert_eq!(
            qn, expected_qn,
            "unexpected Kotlin enclosing_symbol_qualname for `{needle}`"
        );
    }

    // Alpha-normalization: renamed local param keeps same hash; different member or callee differs.
    let fn_a = "fun f(a: Box): Int { return compute(a.propA) }\n";
    let fn_b = "fun f(b: Box): Int { return compute(b.propA) }\n";
    let fn_diff_member = "fun f(a: Box): Int { return compute(a.propB) }\n";
    let fn_diff_callee = "fun f(a: Box): Int { return otherFn(a.propA) }\n";

    let hash_of = |src: &str| -> String {
        let g = AstGrep::new(src, BracesLang::Kotlin);
        alpha_normalized_subtree_blake3(&g.root())
    };
    assert_eq!(
        hash_of(fn_a),
        hash_of(fn_b),
        "alpha-renamed local parameter with same member/callee must hash identically"
    );
    assert_ne!(
        hash_of(fn_a),
        hash_of(fn_diff_member),
        "distinct Kotlin member access (`propA` vs `propB`) must NOT collapse in alpha-norm"
    );
    assert_ne!(
        hash_of(fn_a),
        hash_of(fn_diff_callee),
        "distinct Kotlin callee name (`compute` vs `otherFn`) must NOT collapse in alpha-norm"
    );
    Ok(())
}

// ============================================================================
// 7. Kotlin `@JvmInline value class` with computed getter-only property
// ============================================================================

#[test]
fn round19_audit_kotlin_value_class_computed_getter_newtype() {
    let kt_src = concat!(
        "package api\n\n",
        "@JvmInline\n",
        "value class FloatPrice(val raw: Double) {\n",
        "    val isZero: Boolean get() = raw == 0.0\n",
        "}\n\n",
        "@JvmInline\n",
        "value class UnvalidatedPrice(val raw: Long) {\n",
        "    val isZero: Boolean get() = raw == 0L\n",
        "}\n\n",
        "@JvmInline\n",
        "value class SafePrice private constructor(val raw: Long) {\n",
        "    val isZero: Boolean get() = raw == 0L\n",
        "}\n\n",
        "data class FloatOrder(val price: FloatPrice)\n",
        "data class LeakyOrder(val price: UnvalidatedPrice)\n",
        "data class SafeOrder(val price: SafePrice)\n",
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
    assert!(
        hits.iter()
            .any(|f| f.message.contains("FloatPrice") || f.message.contains("FloatOrder")),
        "value class FloatPrice with computed getter must remain a single-field newtype and flag float/leaky price: {hits:#?}"
    );
    assert!(
        hits.iter().any(|f| {
            f.rule_id == "shape-leaky-unvalidated-newtype" && f.message.contains("UnvalidatedPrice")
        }),
        "value class UnvalidatedPrice with computed getter must trigger shape-leaky-unvalidated-newtype: {hits:#?}"
    );
    assert!(
        !hits.iter().any(|f| f.message.contains("SafePrice")),
        "private-ctor SafePrice with computed getter must not false-positive: {hits:#?}"
    );
}

// ============================================================================
// 8. Shallow pass-through wrapper tail-call, transform & closure guards
// ============================================================================

#[test]
fn round19_audit_shallow_wrapper_tail_call_and_closure_guards() -> TestResult {
    let limits = EntropyLimits {
        enforce_shallow_wrappers: true,
        ..EntropyLimits::default()
    };

    let rs_src = concat!(
        "pub struct Order { pub total: i32, pub fee: i32 }\n",
        "pub fn scaled(a: i32, b: i32) -> i32 {\n",
        "    return base_sum(a, b) * 2 + 10;\n",
        "}\n",
        "pub fn wrapped(a: i32, b: i32) -> Order {\n",
        "    Order { total: base_sum(a, b), fee: 100 }\n",
        "}\n",
        "pub fn thin_direct(a: i32, b: i32) -> i32 {\n",
        "    base_sum(a, b)\n",
        "}\n",
        "pub fn thin_bind(a: i32, b: i32) -> i32 {\n",
        "    let res = base_sum(a, b);\n",
        "    res\n",
        "}\n",
    );
    let rs_root = AstGrep::new(rs_src, BracesLang::Rust);
    let rs_ent = analyze_file_entropy("src/svc.rs", BracesLang::Rust, rs_src, &rs_root, &limits)
        .ok_or("expected Rust entropy report")?;
    for deep in ["scaled", "wrapped"] {
        assert!(
            rs_ent
                .functions
                .iter()
                .any(|f| f.qualname.ends_with(deep) && !f.is_shallow_wrapper),
            "non-passthrough Rust `{deep}` must be exempt from shallow wrapper: {rs_ent:#?}"
        );
    }
    for shallow in ["thin_direct", "thin_bind"] {
        assert!(
            rs_ent
                .functions
                .iter()
                .any(|f| f.qualname.ends_with(shallow) && f.is_shallow_wrapper),
            "true shallow Rust `{shallow}` must still be flagged: {rs_ent:#?}"
        );
    }

    let kt_src = concat!(
        "fun withTrail(a: Int, b: Int): Int = baseCall(a, b) { it * 2 + 1 }\n",
        "fun thinKt(a: Int, b: Int): Int = baseCall(a, b)\n",
    );
    let kt_root = AstGrep::new(kt_src, BracesLang::Kotlin);
    let kt_ent = analyze_file_entropy("src/svc.kt", BracesLang::Kotlin, kt_src, &kt_root, &limits)
        .ok_or("expected Kotlin entropy report")?;
    assert!(
        kt_ent
            .functions
            .iter()
            .any(|f| f.qualname == "withTrail" && !f.is_shallow_wrapper),
        "Kotlin trailing lambda wrapper must be exempt: {kt_ent:#?}"
    );
    assert!(
        kt_ent
            .functions
            .iter()
            .any(|f| f.qualname == "thinKt" && f.is_shallow_wrapper),
        "Kotlin direct passthrough must be flagged: {kt_ent:#?}"
    );

    let ts_src = concat!(
        "export function mapped(a: number, b: number): number {\n",
        "  return baseCall(a, b, (v: number) => v + 1);\n",
        "}\n",
        "export function thinTs(a: number, b: number): number {\n",
        "  return baseCall(a, b);\n",
        "}\n",
    );
    let ts_root = AstGrep::new(ts_src, BracesLang::TypeScript);
    let ts_ent =
        analyze_file_entropy("src/svc.ts", BracesLang::TypeScript, ts_src, &ts_root, &limits)
            .ok_or("expected TS entropy report")?;
    assert!(
        ts_ent
            .functions
            .iter()
            .any(|f| f.qualname.ends_with("mapped") && !f.is_shallow_wrapper),
        "TS function passing arrow closure literal must be exempt: {ts_ent:#?}"
    );
    assert!(
        ts_ent
            .functions
            .iter()
            .any(|f| f.qualname.ends_with("thinTs") && f.is_shallow_wrapper),
        "TS direct passthrough must be flagged: {ts_ent:#?}"
    );
    Ok(())
}

// ============================================================================
// 9 (Syntax). JVM annotation string literals must NOT pollute modifiers/override
// ============================================================================

#[test]
fn round19_audit_jvm_annotation_strings_do_not_pollute_shallow_or_visibility() -> TestResult {
    let limits = EntropyLimits {
        enforce_shallow_wrappers: true,
        ..EntropyLimits::default()
    };

    // Kotlin `@Deprecated("Do not override")` must NOT suppress shallow wrapper detection.
    let kt_src = concat!(
        "@Deprecated(\"Do not override\")\n",
        "fun thin(a: Int, b: Int): Int = base(a, b)\n",
    );
    let kt_root = AstGrep::new(kt_src, BracesLang::Kotlin);
    let kt_ent = analyze_file_entropy("src/svc.kt", BracesLang::Kotlin, kt_src, &kt_root, &limits)
        .ok_or("expected Kotlin entropy report")?;
    assert!(
        kt_ent
            .functions
            .iter()
            .any(|f| f.qualname == "thin" && f.is_shallow_wrapper),
        "Kotlin @Deprecated(\"Do not override\") must not suppress shallow wrapper detection: {kt_ent:#?}"
    );

    // Java `@Deprecated("public static abstract")` on package-private method must NOT make it public.
    let java_src = concat!(
        "class Holder {\n",
        "    @Deprecated(\"public static abstract\")\n",
        "    int thinHidden(int a, int b) { return base(a, b); }\n",
        "}\n",
    );
    let java_root = AstGrep::new(java_src, BracesLang::Java);
    let java_ent =
        analyze_file_entropy("src/Holder.java", BracesLang::Java, java_src, &java_root, &limits)
            .ok_or("expected Java entropy report")?;
    assert_eq!(
        java_ent.public_functions, 0,
        "Java @Deprecated(\"public static abstract\") on package-private method must NOT count as public: {java_ent:#?}"
    );
    Ok(())
}
