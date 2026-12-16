use ast_grep_core::AstGrep;
use braces_ir::{
    DiagnosticFinding, EscapeHatchPolicy, RefinementDomainKind, RefinementFieldRule, ShapePolicy,
};
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, is_non_comment_named, scan_codebase_shape_with_env,
};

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

// ============================================================================
// S24 P1-1 & P1-4 — Quote-aware generic escape hatches & TS Brand shape checks
// ============================================================================

#[test]
fn round27_s24_p1_1_ts_double_cast_and_python_annotated_quoted_angle_brackets() {
    let ts_src = concat!(
        "export function c1(x: unknown): Bar { return (x as NonNullable<unknown | \"a>b\">) as Bar; }\n",
        "export function c2(x: unknown): Bar { return (x as Readonly<unknown | \"a<b\">) as Bar; }\n",
        "export function c3(x: unknown): Bar { return (x as Awaited<unknown | \"x>y\">) as Bar; }\n",
    );
    let ts_hits: Vec<_> = scan_hatches("src/casts.ts", BracesLang::TypeScript, ts_src)
        .into_iter()
        .filter(|f| f.rule_id == "escape-ts-double-cast")
        .collect();
    assert_eq!(
        ts_hits.len(),
        3,
        "all 3 quoted-generic TS double-cast forms must trigger escape-ts-double-cast, got: {ts_hits:#?}"
    );

    let py_safe = concat!(
        "from typing import Annotated, Any\n",
        "def ok(v: \"Annotated[int, 'a]b', Any]\") -> int:\n",
        "    return v\n",
    );
    let py_hits: Vec<_> = scan_hatches("app/safe.py", BracesLang::Python, py_safe)
        .into_iter()
        .filter(|f| f.rule_id == "escape-py-dynamic-any")
        .collect();
    assert!(
        py_hits.is_empty(),
        "Python forward-ref `\"Annotated[int, 'a]b', Any]\"` must produce 0 escape-py-dynamic-any, got: {py_hits:#?}"
    );
}

#[test]
fn round27_s24_p1_4_ts_brand_readonly_float_triggers_unrefined_seam_primitive() {
    let ts_src = concat!(
        "export type Brand<T, B extends string> = T & { readonly __brand: B };\n",
        "export type ReadonlyFloatPrice = Brand<Readonly<number>, \"ReadonlyFloatPrice\">;\n",
        "export type TaggedTags = Brand<Array<string>, \"TaggedTags\">;\n",
        "export interface Invoice {\n",
        "  price: ReadonlyFloatPrice;\n",
        "  tags: TaggedTags;\n",
        "}\n",
    );
    let policy = ShapePolicy {
        refinement_rules: vec![RefinementFieldRule {
            field: "price".to_string(),
            domain: RefinementDomainKind::NonNegativeMonetary,
        }],
        ..ShapePolicy::default()
    };
    let findings = scan_shape("src/api.ts", BracesLang::TypeScript, ts_src, &policy);
    let seam_hits: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "shape-unrefined-seam-primitive")
        .collect();
    assert!(
        seam_hits.iter().any(|f| f.message.contains("price")),
        "Brand<Readonly<number>, ...> on monetary field `price` must trigger shape-unrefined-seam-primitive, got: {findings:#?}"
    );
    assert!(
        !seam_hits.iter().any(|f| f.message.contains("tags")),
        "Brand<Array<string>, ...> on non-monetary field `tags` must not false-positive, got: {findings:#?}"
    );
}

// ============================================================================
// S25 P1-2 & P1-6 — Non-comment AST filter, Rust unwrap, TS utility comments,
//                   Kotlin commented private setter
// ============================================================================

#[test]
fn round27_s25_p1_2_non_comment_named_rust_unwrap_and_ts_commented_utility_shape() {
    // 1. `is_non_comment_named` filters comment nodes while accepting real named AST nodes
    let rs_sample = "// line\n/* block */\npub fn ok() -> i32 { 1 }\n";
    let rs_root = AstGrep::new(rs_sample, BracesLang::Rust);
    let mut saw_comment = false;
    let mut saw_fn = false;
    for node in rs_root.root().dfs() {
        let kind = node.kind();
        if kind.contains("comment") {
            saw_comment = true;
            assert!(
                !is_non_comment_named(&node),
                "comment node `{kind}` must return false from is_non_comment_named"
            );
        } else if kind == "function_item" {
            saw_fn = true;
            assert!(is_non_comment_named(&node));
        }
    }
    assert!(saw_comment && saw_fn);

    // 2. Rust parenthesized/commented UFCS unwrap bypasses
    let rs_unwrap = concat!(
        "pub fn a(x: Option<i32>) -> i32 { (/* bypass */ Option::unwrap)(x) }\n",
        "pub fn b() -> i32 { (/* bypass */ Result::<i32, ()>::unwrap)(Ok(1)) }\n",
    );
    let unwrap_hits: Vec<_> = scan_hatches("src/lib.rs", BracesLang::Rust, rs_unwrap)
        .into_iter()
        .filter(|f| f.rule_id == "escape-rs-unwrap")
        .collect();
    assert_eq!(
        unwrap_hits.len(),
        2,
        "both commented parenthesized unwrap calls must trigger escape-rs-unwrap, got: {unwrap_hits:#?}"
    );

    // 3. TS Omit/Required with inline block comments still trigger shape-boolean-state-explosion
    let ts_omit = concat!(
        "export interface BaseFlags {\n",
        "  a: boolean;\n",
        "  b: boolean;\n",
        "  c: boolean;\n",
        "  d: boolean;\n",
        "  dropMe: string;\n",
        "}\n",
        "export type DerivedOmit = Omit</* comment */ BaseFlags, \"dropMe\">;\n",
        "export type DerivedReq = Required<(/* comment */ BaseFlags)>;\n",
    );
    let policy = ShapePolicy::default();
    let ts_shape = scan_shape("src/api.ts", BracesLang::TypeScript, ts_omit, &policy);
    let bool_msgs: Vec<&str> = ts_shape
        .iter()
        .filter(|f| f.rule_id == "shape-boolean-state-explosion")
        .map(|f| f.message.as_str())
        .collect();
    assert!(
        bool_msgs.iter().any(|m| m.contains("DerivedOmit")),
        "Omit</* comment */ BaseFlags, \"dropMe\"> must trigger shape-boolean-state-explosion, got: {ts_shape:#?}"
    );
    assert!(
        bool_msgs.iter().any(|m| m.contains("DerivedReq")),
        "Required<(/* comment */ BaseFlags)> must trigger shape-boolean-state-explosion, got: {ts_shape:#?}"
    );
}

#[test]
fn round27_s25_p1_6_kotlin_commented_private_setter_and_getter_then_private_set() {
    let kt_safe = concat!(
        "class SafeCounter {\n",
        "    var commentedPrivate: Int = 0\n",
        "        // comment\n",
        "        private set\n",
        "    var getterThenPrivateSet: Int = 0\n",
        "        get() = field\n",
        "        // comment\n",
        "        private set\n",
        "    fun inc() { commentedPrivate += 1 }\n",
        "    fun dec() { getterThenPrivateSet -= 1 }\n",
        "}\n",
    );
    let policy = ShapePolicy::default();
    let safe_hits = scan_shape("src/Counter.kt", BracesLang::Kotlin, kt_safe, &policy);
    assert!(
        !safe_hits
            .iter()
            .any(|f| f.rule_id == "shape-leaky-mutable-state"),
        "Kotlin vars with commented `private set` or `get() ... private set` must NOT trigger shape-leaky-mutable-state, got: {safe_hits:#?}"
    );

    // Positive control: unguarded public mutable `var` in stateful class still triggers
    let kt_leaky = concat!(
        "class LeakyCounter {\n",
        "    var publicMutable: Int = 0\n",
        "    fun inc() { publicMutable += 1 }\n",
        "    fun dec() { publicMutable -= 1 }\n",
        "}\n",
    );
    let leaky_hits = scan_shape("src/Leaky.kt", BracesLang::Kotlin, kt_leaky, &policy);
    assert!(
        leaky_hits
            .iter()
            .any(|f| f.rule_id == "shape-leaky-mutable-state"),
        "Kotlin unguarded public `var` in stateful class must trigger shape-leaky-mutable-state, got: {leaky_hits:#?}"
    );
}

// ============================================================================
// S26 P1-3 — Python PEP 563 forward-ref single-source AST evaluation
// ============================================================================

#[test]
fn round27_s26_p1_3_python_pep563_forward_ref_annotated_and_shadowed_any() {
    let safe_py = concat!(
        "from typing import Annotated, Any\n",
        "def ok_nested(a: \"list[Annotated[int, Any]]\", b: \"Annotated[int, Any] | None\") -> int:\n",
        "    return 1\n",
    );
    let safe_hits: Vec<_> = scan_hatches("app/safe_fwd.py", BracesLang::Python, safe_py)
        .into_iter()
        .filter(|f| f.rule_id == "escape-py-dynamic-any")
        .collect();
    assert!(
        safe_hits.is_empty(),
        "nested PEP 563 Annotated metadata must produce 0 escape-py-dynamic-any, got: {safe_hits:#?}"
    );

    let local_any_py = concat!(
        "class Any:\n",
        "    pass\n",
        "def ok_fwd_ref(x: \"Any\") -> \"Any\":\n",
        "    return x\n",
    );
    let local_hits: Vec<_> = scan_hatches("app/local_any.py", BracesLang::Python, local_any_py)
        .into_iter()
        .filter(|f| f.rule_id == "escape-py-dynamic-any")
        .collect();
    assert!(
        local_hits.is_empty(),
        "locally defined `class Any:` must suppress PEP 563 `\"Any\"` forward ref, got: {local_hits:#?}"
    );

    let bad_py = concat!(
        "from typing import Annotated, Any\n",
        "def bad(v: \"list[Annotated[Any, 'meta']]\") -> int:\n",
        "    return 1\n",
    );
    let bad_hits: Vec<_> = scan_hatches("app/bad_fwd.py", BracesLang::Python, bad_py)
        .into_iter()
        .filter(|f| f.rule_id == "escape-py-dynamic-any")
        .collect();
    assert_eq!(
        bad_hits.len(),
        1,
        "PEP 563 `\"list[Annotated[Any, 'meta']]\"` must trigger escape-py-dynamic-any, got: {bad_hits:#?}"
    );
}

// ============================================================================
// S27b P2-1 — TS Utility escape lattice (Exclude / Extract / Omit / Pick)
// ============================================================================

#[test]
fn round27_s27b_p2_1_ts_utility_escape_lattice_and_non_escape_control() {
    let bad_ts = concat!(
        "export function u1(x: unknown): Bar { return (x as Exclude<unknown, never>) as Bar; }\n",
        "export function u2(x: unknown): Bar { return (x as Extract<unknown, unknown>) as Bar; }\n",
        "export function u3(x: unknown): Bar { return (x as Omit<unknown, never>) as Bar; }\n",
        "export function u4(x: unknown): Bar { return (x as Pick<unknown, never>) as Bar; }\n",
    );
    let bad_hits: Vec<_> = scan_hatches("src/util_bad.ts", BracesLang::TypeScript, bad_ts)
        .into_iter()
        .filter(|f| f.rule_id == "escape-ts-double-cast")
        .collect();
    assert_eq!(
        bad_hits.len(),
        4,
        "all 4 TS utility unknown-escape forms must trigger escape-ts-double-cast, got: {bad_hits:#?}"
    );

    let safe_ts = concat!(
        "export function ok(x: string | number): string {\n",
        "  return (x as Exclude<string | number, number>) as string;\n",
        "}\n",
    );
    let safe_hits: Vec<_> = scan_hatches("src/util_ok.ts", BracesLang::TypeScript, safe_ts)
        .into_iter()
        .filter(|f| f.rule_id == "escape-ts-double-cast")
        .collect();
    assert!(
        safe_hits.is_empty(),
        "narrowing `Exclude<string | number, number>` is not an unknown/any escape, got: {safe_hits:#?}"
    );
}

// ============================================================================
// S28 P1-5 & P2-2 — Unified shape base-type resolution & clear threshold text
// ============================================================================

#[test]
fn round27_s28_p1_5_p2_2_shape_aliased_nullable_discriminant_and_threshold_wording() {
    let policy = ShapePolicy::default();

    // Rust `Option<StatusAlias>` where `type StatusAlias = String`
    let rs_src = concat!(
        "pub type StatusAlias = String;\n",
        "pub struct Order {\n",
        "    pub status: Option<StatusAlias>,\n",
        "}\n",
    );
    let rs_hits = scan_shape("src/api.rs", BracesLang::Rust, rs_src, &policy);
    assert!(
        rs_hits
            .iter()
            .any(|f| f.rule_id == "shape-stringly-typed-discriminant"),
        "Rust `Option<StatusAlias>` (alias to String) must trigger shape-stringly-typed-discriminant, got: {rs_hits:#?}"
    );

    // TS `StatusAlias | null` where `type StatusAlias = string`
    let ts_src = concat!(
        "export type StatusAlias = string;\n",
        "export interface Order {\n",
        "  status: StatusAlias | null;\n",
        "}\n",
    );
    let ts_hits = scan_shape("src/api.ts", BracesLang::TypeScript, ts_src, &policy);
    assert!(
        ts_hits
            .iter()
            .any(|f| f.rule_id == "shape-stringly-typed-discriminant"),
        "TS `StatusAlias | null` (alias to string) must trigger shape-stringly-typed-discriminant, got: {ts_hits:#?}"
    );

    // Threshold wording `(threshold >= N, max allowed M)` on boolean & nullable explosion
    let bool_src = "pub struct Flags { pub a: bool, pub b: bool, pub c: bool, pub d: bool }\n";
    let bool_hits: Vec<_> = scan_shape("src/api.rs", BracesLang::Rust, bool_src, &policy)
        .into_iter()
        .filter(|f| f.rule_id == "shape-boolean-state-explosion")
        .collect();
    assert_eq!(bool_hits.len(), 1);
    assert!(
        bool_hits[0].message.contains("(threshold >= ")
            && bool_hits[0].message.contains(", max allowed ")
            && !bool_hits[0].message.contains("(ceiling "),
        "boolean explosion must use `(threshold >= N, max allowed M)` wording, got: {}",
        bool_hits[0].message
    );

    let null_src = "pub struct Opts { pub a: Option<i32>, pub b: Option<i32>, pub c: Option<i32>, pub d: Option<i32>, pub e: Option<i32> }\n";
    let null_hits: Vec<_> = scan_shape("src/api.rs", BracesLang::Rust, null_src, &policy)
        .into_iter()
        .filter(|f| f.rule_id == "shape-nullable-product-explosion")
        .collect();
    assert_eq!(null_hits.len(), 1);
    assert!(
        null_hits[0].message.contains("(threshold >= ")
            && null_hits[0].message.contains(", max allowed ")
            && !null_hits[0].message.contains("(ceiling "),
        "nullable explosion must use `(threshold >= N, max allowed M)` wording, got: {}",
        null_hits[0].message
    );
}
