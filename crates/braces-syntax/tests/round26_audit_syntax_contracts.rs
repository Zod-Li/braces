use ast_grep_core::AstGrep;
use braces_ir::{DiagnosticFinding, EscapeHatchPolicy, ShapePolicy};
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, clean_jvm_type_text, scan_codebase_shape_with_env,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn scan_hatches(rel_path: &str, lang: BracesLang, source: &str) -> Vec<DiagnosticFinding> {
    let root = AstGrep::new(source, lang);
    let policy = EscapeHatchPolicy::default();
    scan_escape_hatches(rel_path, lang, &root, &policy, None)
}

fn resolve_ident_types(
    source: &str,
    lang: BracesLang,
    needle: &str,
    ident: &str,
) -> Result<Vec<String>, String> {
    let root = AstGrep::new(source, lang);
    let env = ScopedTypeEnv::build(lang, &root);
    let needle_pos = source
        .find(needle)
        .ok_or_else(|| format!("missing needle `{needle}`"))?;
    let ident_offset = needle
        .find(ident)
        .ok_or_else(|| format!("missing ident `{ident}` in `{needle}`"))?;
    let target_pos = needle_pos + ident_offset;
    let node = root
        .root()
        .dfs()
        .find(|n| {
            matches!(n.kind().as_ref(), "identifier" | "simple_identifier")
                && n.text() == ident
                && n.range().start == target_pos
        })
        .ok_or_else(|| format!("missing ident node `{ident}` at {target_pos}"))?;
    Ok(env.resolve_expr_types(&node, lang))
}

// ============================================================================
// S18 P1-4 — Rust async Future / Pin<Box<dyn Future + Send>> / Fn + Send
// ============================================================================

#[test]
fn round26_s18_p1_4_rust_async_future_pin_box_and_fn_plus_bounds() -> TestResult {
    let src = r"
use std::future::Future;
use std::pin::Pin;

pub struct Foo;
pub struct Bar;
pub struct Alpha;
pub struct Beta;

pub fn fetch_res() -> impl Future<Output = Result<Foo, Bar>> + Send {
    async { Ok(Foo) }
}

pub fn fetch_pair() -> Pin<Box<dyn Future<Output = (Alpha, Beta)> + Send + 'static>> {
    Box::pin(async { (Alpha, Beta) })
}

pub fn make_cb() -> Box<dyn Fn(i32) -> i32 + Send> {
    Box::new(|x| x)
}

pub async fn run() -> Result<(), Bar> {
    let foo = fetch_res().await?;
    let (left, right) = fetch_pair().await;
    let cb = make_cb();
    let _f = foo;
    let _l = left;
    let _r = right;
    let _c = cb;
    Ok(())
}
";
    let foo_tys = resolve_ident_types(src, BracesLang::Rust, "let _f = foo", "foo")?;
    assert!(
        foo_tys.iter().any(|t| t == "Foo"),
        "`impl Future<Output = Result<Foo, Bar>> + Send` `.await?` must resolve to `Foo`, got: {foo_tys:?}"
    );

    let left_tys = resolve_ident_types(src, BracesLang::Rust, "let _l = left", "left")?;
    let right_tys = resolve_ident_types(src, BracesLang::Rust, "let _r = right", "right")?;
    assert!(
        left_tys.iter().any(|t| t == "Alpha") && right_tys.iter().any(|t| t == "Beta"),
        "`Pin<Box<dyn Future<Output = (Alpha, Beta)> + Send + 'static>>` `.await` destructure must resolve (Alpha, Beta), got: {left_tys:?}, {right_tys:?}"
    );
    Ok(())
}

// ============================================================================
// S18 P1-7 — Shape strict nullable check excludes Result<T, E>
// ============================================================================

#[test]
fn round26_s18_p1_7_shape_strict_nullable_excludes_result_and_unwraps_nullables() {
    let policy = ShapePolicy::default();
    let seams = vec!["api".to_string()];

    // Rust: 5 `Result<User, Err>` fields must NOT trigger shape-nullable-product-explosion
    let rs_results = r"
pub struct User;
pub struct Err;
pub struct BatchResults {
    pub a: Result<User, Err>,
    pub b: Result<User, Err>,
    pub c: Result<User, Err>,
    pub d: Result<User, Err>,
    pub e: Result<User, Err>,
}
";
    let rs_res_root = AstGrep::new(rs_results, BracesLang::Rust);
    let rs_res_env = ScopedTypeEnv::build(BracesLang::Rust, &rs_res_root);
    let rs_res_findings = scan_codebase_shape_with_env(
        &ParsedSourceUnit {
            rel_path: "src/api.rs",
            lang: BracesLang::Rust,
            source: rs_results,
            root: &rs_res_root,
            type_env: &rs_res_env,
        },
        &policy,
        &seams,
    );
    assert!(
        !rs_res_findings
            .iter()
            .any(|f| f.rule_id == "shape-nullable-product-explosion"),
        "5 `Result<User, Err>` fields must NOT be classified as nullable explosion, got: {rs_res_findings:#?}"
    );

    // True nullable explosions across Rust Option, Go *T, Kotlin T?, TS T | null, Java Optional/OptionalInt
    let cases = [
        (
            "src/api.rs",
            BracesLang::Rust,
            "pub struct Bag { pub a: Option<User>, pub b: Option<User>, pub c: Option<User>, pub d: Option<User>, pub e: Option<User> }\n",
        ),
        (
            "pkg/api.go",
            BracesLang::Go,
            "package pkg\ntype Bag struct { A *User; B *User; C *User; D *User; E *User }\n",
        ),
        (
            "src/Api.kt",
            BracesLang::Kotlin,
            "class Bag(val a: User?, val b: User?, val c: User?, val d: User?, val e: User?)\n",
        ),
        (
            "src/api.ts",
            BracesLang::TypeScript,
            "export interface Bag { a: User | null; b: User | null; c: User | null; d: User | null; e: User | null; }\n",
        ),
        (
            "src/Api.java",
            BracesLang::Java,
            "public class Bag { java.util.Optional<User> a; java.util.Optional<User> b; OptionalInt c; OptionalLong d; OptionalDouble e; }\n",
        ),
    ];
    for (rel, lang, src) in cases {
        let root = AstGrep::new(src, lang);
        let env = ScopedTypeEnv::build(lang, &root);
        let findings = scan_codebase_shape_with_env(
            &ParsedSourceUnit {
                rel_path: rel,
                lang,
                source: src,
                root: &root,
                type_env: &env,
            },
            &policy,
            &seams,
        );
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "shape-nullable-product-explosion"),
            "expected shape-nullable-product-explosion for {rel}, got: {findings:#?}"
        );
    }
}

// ============================================================================
// S20 P1-2 — JVM clean_jvm_type_text preserves wildcard/variance spaces
// ============================================================================

#[test]
fn round26_s20_p1_2_jvm_clean_type_text_preserves_wildcard_and_variance_spaces() {
    let java_src = r"
public class Box {
    private List<? extends User> upper;
    private List<? super User> lower;
    private Map<String, ? extends Number> mapped;
    private List<@Nullable String> nullableElems;
}
";
    let jroot = AstGrep::new(java_src, BracesLang::Java);
    let jtypes: Vec<String> = jroot
        .root()
        .dfs()
        .filter(|n| n.kind() == "field_declaration")
        .filter_map(|f| f.field("type"))
        .map(|ty| clean_jvm_type_text(&ty))
        .collect();
    assert_eq!(
        jtypes,
        vec![
            "List<? extends User>",
            "List<? super User>",
            "Map<String,? extends Number>",
            "List<String?>"
        ],
        "Java wildcard bounds must preserve spaces and `@Nullable` inner type arg must render `?`"
    );

    let kt_src = r"
class Box(
    val cov: List<out User>,
    val contra: List<in User>,
    val mapped: Map<String, out Number>
)
";
    let kroot = AstGrep::new(kt_src, BracesLang::Kotlin);
    let ktypes: Vec<String> = kroot
        .root()
        .dfs()
        .filter(|n| n.kind() == "class_parameter")
        .filter_map(|p| p.children().find(|c| c.kind() == "user_type"))
        .map(|ty| clean_jvm_type_text(&ty))
        .collect();
    assert_eq!(
        ktypes,
        vec![
            "List<out User>",
            "List<in User>",
            "Map<String,out Number>"
        ],
        "Kotlin `out`/`in` variance projections must preserve spaces"
    );
}

// ============================================================================
// S19 P1-1 — TS double-cast with comments, parens, angle brackets & control
// ============================================================================

#[test]
fn round26_s19_p1_1_ts_double_cast_comments_parens_angle_and_single_cast_control() {
    let bad_src = concat!(
        "export function c1(x: unknown): Bar { return (x as unknown) as Bar; }\n",
        "export function c2(x: unknown): Bar { return (x as (unknown)) as Bar; }\n",
        "export function c3(x: unknown): Bar { return x as /* bypass */ unknown as Bar; }\n",
        "export function c4(x: unknown): Bar { return (x as (/* bypass */ unknown)) as Bar; }\n",
        "export function c5(x: unknown): Bar { return (x as (/* a */ unknown | never)) as Bar; }\n",
        "export function c6(x: unknown): Bar { return <Bar>(<unknown>x); }\n",
        "export function c7(x: unknown): Bar { return (x as unknown & {}) as Bar; }\n",
        "export function c8(x: unknown): Bar { return (x as NonNullable<unknown>) as Bar; }\n",
    );
    let bad_hits: Vec<_> = scan_hatches("src/bad_casts.ts", BracesLang::TypeScript, bad_src)
        .into_iter()
        .filter(|f| f.rule_id == "escape-ts-double-cast")
        .collect();
    assert_eq!(
        bad_hits.len(),
        8,
        "all 8 TS double-cast bypass forms must trigger escape-ts-double-cast, got: {bad_hits:#?}"
    );

    let ok_src = "export function single(x: unknown): Foo { return x as Foo; }\n";
    let ok_hits: Vec<_> = scan_hatches("src/ok_cast.ts", BracesLang::TypeScript, ok_src)
        .into_iter()
        .filter(|f| f.rule_id == "escape-ts-double-cast")
        .collect();
    assert!(
        ok_hits.is_empty(),
        "single cast `x as Foo` must NOT trigger escape-ts-double-cast, got: {ok_hits:#?}"
    );
}

// ============================================================================
// S19 P1-3 — Python PEP 593 `Annotated` & `Literal` dynamic Any precision
// ============================================================================

#[test]
fn round26_s19_p1_3_python_pep593_annotated_and_literal_dynamic_any() {
    let safe_py = concat!(
        "from typing import Annotated, Any, Literal\n",
        "def ok(\n",
        "    a: Annotated[int, Any],\n",
        "    b: Annotated[str, CustomMeta(Any)],\n",
        "    c: \"Annotated[int, Any]\",\n",
        "    d: Literal[\"Any\"],\n",
        ") -> int:\n",
        "    return a\n",
    );
    let safe_hits: Vec<_> = scan_hatches("app/safe.py", BracesLang::Python, safe_py)
        .into_iter()
        .filter(|f| f.rule_id == "escape-py-dynamic-any")
        .collect();
    assert!(
        safe_hits.is_empty(),
        "`Annotated` metadata & `Literal[\"Any\"]` must NOT trigger escape-py-dynamic-any, got: {safe_hits:#?}"
    );

    let bad_py = concat!(
        "import typing\n",
        "from typing import Annotated, Any\n",
        "def bad(\n",
        "    a: Annotated[Any, \"meta\"],\n",
        "    b: typing.Annotated[Any, 1],\n",
        "    c: \"Annotated[Any, 'meta']\",\n",
        "    d: Annotated[list[Any], \"meta\"],\n",
        ") -> int:\n",
        "    return 1\n",
    );
    let bad_hits: Vec<_> = scan_hatches("app/bad.py", BracesLang::Python, bad_py)
        .into_iter()
        .filter(|f| f.rule_id == "escape-py-dynamic-any")
        .collect();
    assert_eq!(
        bad_hits.len(),
        4,
        "all 4 `Annotated[Any, ...]` / `Annotated[list[Any], ...]` forms must trigger escape-py-dynamic-any, got: {bad_hits:#?}"
    );
}

// ============================================================================
// S22 P2-1 — Rust `cfg_attr` allow reason isolation
// ============================================================================

#[test]
fn round26_s22_p2_1_rust_cfg_attr_allow_reason_isolation() {
    let fake_src = concat!(
        "#[cfg_attr(feature = \"reason = \\\"fake\\\"\", allow(clippy::unwrap_used))]\n",
        "pub fn danger() {}\n",
    );
    let fake_hits: Vec<_> = scan_hatches("src/fake.rs", BracesLang::Rust, fake_src)
        .into_iter()
        .filter(|f| f.rule_id == "escape-suppression-rust")
        .collect();
    assert_eq!(fake_hits.len(), 1, "expected suppression finding: {fake_hits:#?}");
    assert_eq!(
        fake_hits[0].suppression_reason, None,
        "outer `cfg_attr` predicate string must NOT forge inner `allow(...)` reason"
    );

    let valid_src = concat!(
        "#[cfg_attr(test, allow(clippy::unwrap_used, reason = \"valid reason\"))]\n",
        "pub fn safe_test_cfg() {}\n",
    );
    let valid_hits: Vec<_> = scan_hatches("src/valid.rs", BracesLang::Rust, valid_src)
        .into_iter()
        .filter(|f| f.rule_id == "escape-suppression-rust")
        .collect();
    assert_eq!(valid_hits.len(), 1, "expected suppression finding: {valid_hits:#?}");
    assert_eq!(
        valid_hits[0].suppression_reason.as_deref(),
        Some("valid reason"),
        "inner `allow(..., reason = \"valid reason\")` must populate suppression_reason"
    );
}
