use std::path::Path;

use ast_grep_core::AstGrep;
use braces_ir::{
    BracesManifest, EntropyLimits, EscapeHatchPolicy, FindingCategory, RefinementDomainKind,
    RefinementFieldRule, ShapePolicy,
};
use braces_syntax::entropy::analyze_file_entropy;
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    BracesLang, LoadedRuleSuite, ParsedSourceUnit, ScopedTypeEnv,
    WorkspaceTypeIndex, load_rule_suite, scan_codebase_shape_with_env,
    scan_parsed_unit,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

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

fn builtin_suite() -> Result<LoadedRuleSuite, Box<dyn std::error::Error>> {
    let mut manifest = BracesManifest::default();
    manifest.rules.use_builtin_packs = true;
    manifest.rules.dirs.clear();
    manifest.rules.test_dirs.clear();
    Ok(load_rule_suite(Path::new("."), &manifest)?)
}

fn scan_with_builtins(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    suite: &LoadedRuleSuite,
) -> Vec<braces_ir::DiagnosticFinding> {
    let manifest = BracesManifest::default().resolved();
    let root = AstGrep::new(source, lang);
    let env = ScopedTypeEnv::build(lang, &root);
    let unit = ParsedSourceUnit {
        rel_path,
        lang,
        source,
        root: &root,
        type_env: &env,
    };
    scan_parsed_unit(&unit, &manifest, suite).findings
}

fn monetary_policy(field: &str, domain: RefinementDomainKind) -> ShapePolicy {
    ShapePolicy {
        refinement_rules: vec![RefinementFieldRule {
            field: field.to_owned(),
            domain,
        }],
        ..ShapePolicy::default()
    }
}

// ============================================================================
// P0-1: Codemod Imports (Go, TS `as`), Non-Leading Hygiene & Polyglot Playbooks
// ============================================================================

// ============================================================================
// P0-4: Multi-Language Escape Hatch Hardening
// ============================================================================

#[test]
fn p0_4_escape_hatches_catch_whitespace_directives_cfg_test_ufcs_double_cast_and_go_unsafe() {
    let strict = EscapeHatchPolicy {
        forbid_inline_tests_and_mocks: Some(true),
        ..EscapeHatchPolicy::default()
    };

    let py_src = "a = 1  #noqa\nb = 2  #  noqa\nc = 3  # ruff: noqa\nd = 4  #type: ignore\ne = 5  # pyright: ignore\nf = 6  # mypy: ignore-errors\n";
    let py_root = AstGrep::new(py_src, BracesLang::Python);
    let py_hits = scan_escape_hatches("src/mod.py", BracesLang::Python, &py_root, &strict, None);
    assert!(
        py_hits.len() >= 6,
        "all 6 Python suppression variants must be caught, got: {py_hits:#?}"
    );

    let ts_src = "// @ts-nocheck\nexport function castIt(x: unknown): number {\n    return (x as unknown) as number;\n}\n";
    let ts_root = AstGrep::new(ts_src, BracesLang::TypeScript);
    let ts_hits = scan_escape_hatches("src/cast.ts", BracesLang::TypeScript, &ts_root, &strict, None);
    assert!(
        ts_hits
            .iter()
            .any(|f| f.span.start_line == 1 && f.category == FindingCategory::EscapeHatch),
        "// @ts-nocheck on line 1 must be caught as EscapeHatch: {ts_hits:#?}"
    );
    assert!(ts_hits.iter().any(|f| f.rule_id == "escape-ts-double-cast"));

    let rs_src = r"#[allow (dead_code)]
pub fn a() {}

#[cfg_attr(all(), allow(clippy::all))]
pub fn b() {}

#[cfg(all(test))]
mod test_all {}

#[cfg(all(test, unix))]
mod test_all_unix {}

pub fn ufcs(o: Option<i32>, r: Result<i32, i32>) -> i32 {
    let x = Option::unwrap(o);
    let y = Result::unwrap(r);
    let z = std::option::Option::unwrap_unchecked(Some(1));
    x + y + z
}
";
    let rs_root = AstGrep::new(rs_src, BracesLang::Rust);
    let rs_hits = scan_escape_hatches("src/lib.rs", BracesLang::Rust, &rs_root, &strict, None);
    assert!(
        rs_hits
            .iter()
            .filter(|f| f.rule_id == "escape-suppression-rust")
            .count()
            >= 2,
        "spaced #[allow (..)] and #[cfg_attr(.., allow(..))] must be caught: {rs_hits:#?}"
    );
    assert!(
        rs_hits
            .iter()
            .filter(|f| f.rule_id == "escape-prod-inline-test")
            .count()
            >= 2,
        "#[cfg(all(test))] and #[cfg(all(test, unix))] must be caught: {rs_hits:#?}"
    );
    assert!(
        rs_hits
            .iter()
            .filter(|f| f.rule_id == "escape-rs-unwrap")
            .count()
            >= 3,
        "Rust UFCS Option/Result unwrap variants must be caught: {rs_hits:#?}"
    );

    let go_src = r#"package raw

import (
    u "unsafe"
    "unsafe"
)

func hack(b *byte) {
    var p u.Pointer = u.Pointer(b)
    _ = u.Slice(b, 4)
    _ = unsafe.Slice(b, 4)
    _ = unsafe.String(b, 4)
    _ = unsafe.Add(p, 1)
}
"#;
    let go_root = AstGrep::new(go_src, BracesLang::Go);
    let go_hits = scan_escape_hatches("pkg/raw.go", BracesLang::Go, &go_root, &strict, None);
    assert!(
        go_hits
            .iter()
            .filter(|f| f.rule_id == "escape-go-unsafe")
            .count()
            >= 5,
        "Go aliased u.Pointer/u.Slice and unsafe.Slice/String/Add must all trigger escape-go-unsafe: {go_hits:#?}"
    );
}

// ============================================================================
// P0-5: Codebase Shape & Refinement Hardening
// ============================================================================

#[test]
fn p0_5_comment_only_constructor_guards_remain_unvalidated_across_languages() {
    let rs_src = r"pub struct FakeGuarded(i64);
impl FakeGuarded {
    pub fn new(v: i64) -> Self {
        // TODO: check later if v >= 0
        // if valid
        Self(v)
    }
}
pub struct Order { pub price: FakeGuarded }
";
    let rs_hits = run_shape(
        "src/contracts.rs",
        BracesLang::Rust,
        rs_src,
        &monetary_policy("price", RefinementDomainKind::NonNegativeMonetary),
        &["contracts".to_owned()],
    );
    assert!(
        rs_hits
            .iter()
            .any(|f| f.rule_id == "shape-leaky-unvalidated-newtype"),
        "comment-only Rust constructor must trigger shape-leaky-unvalidated-newtype: {rs_hits:#?}"
    );

    let java_src = r"public record CommentPrice(long cents) {
    public CommentPrice {
        // if valid throw new IllegalArgumentException();
    }
}
";
    let java_root = AstGrep::new(java_src, BracesLang::Java);
    let mut java_idx = WorkspaceTypeIndex::default();
    java_idx.extend_from_ast_with_module(Some("m"), BracesLang::Java, &java_root);
    assert!(
        java_idx
            .newtypes
            .get("CommentPrice")
            .is_some_and(|f| f.has_unvalidated_constructor)
    );

    let kt_src = r"@JvmInline
value class CommentKtPrice(val cents: Long) {
    init {
        // require(cents >= 0) TODO: check later
    }
}
";
    let kt_root = AstGrep::new(kt_src, BracesLang::Kotlin);
    let mut kt_idx = WorkspaceTypeIndex::default();
    kt_idx.extend_from_ast_with_module(Some("m"), BracesLang::Kotlin, &kt_root);
    assert!(
        kt_idx
            .newtypes
            .get("CommentKtPrice")
            .is_some_and(|f| f.has_unvalidated_constructor)
    );

    let go_src = r"package money
type CommentGoPrice struct { cents int64 }
func NewCommentGoPrice(v int64) CommentGoPrice {
    // TODO: check later
    // if valid
    return CommentGoPrice{cents: v}
}
";
    let go_root = AstGrep::new(go_src, BracesLang::Go);
    let mut go_idx = WorkspaceTypeIndex::default();
    go_idx.extend_from_ast_with_module(Some("money"), BracesLang::Go, &go_root);
    assert!(
        go_idx
            .newtypes
            .get("CommentGoPrice")
            .is_some_and(|f| f.has_unvalidated_constructor),
        "Go constructor with only commented check must remain unvalidated: {:?}",
        go_idx.newtypes
    );
}

#[test]
fn p0_5_serde_default_exemption_requires_struct_level_attribute_and_tuple_cardinality_works() {
    let rs_src = r"use std::marker::PhantomData;

pub struct FieldDefaultNotExempt {
    #[serde(default)]
    pub a: Option<String>,
    pub b: Option<String>,
    pub c: Option<String>,
    pub d: Option<String>,
}

// serde(default) in comment must not exempt
pub struct CommentDefaultNotExempt {
    pub data: Option<String>,
    pub error: Option<String>,
}

#[serde(default)]
pub struct StructDefaultExempt {
    pub a: Option<String>,
    pub b: Option<String>,
    pub c: Option<String>,
    pub d: Option<String>,
}

pub struct FourOptions(
    pub Option<String>,
    pub Option<String>,
    pub Option<String>,
    pub Option<String>,
);
pub struct FourBools(bool, bool, bool, bool);
pub struct PhantomPair(pub Option<String>, PhantomData<()>);
";
    let hits = run_shape(
        "src/models.rs",
        BracesLang::Rust,
        rs_src,
        &ShapePolicy::default(),
        &["models".to_owned()],
    );
    assert!(
        hits.iter().any(|f| {
            f.rule_id == "shape-nullable-product-explosion"
                && f.message.contains("FieldDefaultNotExempt")
        }),
        "field-level #[serde(default)] must NOT exempt nullable explosion: {hits:#?}"
    );
    assert!(
        hits.iter().any(|f| {
            f.rule_id == "shape-parallel-option-result"
                && f.message.contains("CommentDefaultNotExempt")
        }),
        "commented serde(default) must NOT exempt parallel option: {hits:#?}"
    );
    assert!(
        !hits
            .iter()
            .any(|f| f.message.contains("StructDefaultExempt")),
        "struct-level #[serde(default)] must exempt: {hits:#?}"
    );
    assert!(
        hits.iter().any(|f| {
            f.rule_id == "shape-nullable-product-explosion" && f.message.contains("FourOptions")
        }),
        "tuple struct FourOptions must trigger shape-nullable-product-explosion: {hits:#?}"
    );
    assert!(
        hits.iter().any(|f| {
            f.rule_id == "shape-boolean-state-explosion" && f.message.contains("FourBools")
        }),
        "tuple struct FourBools must trigger shape-boolean-state-explosion: {hits:#?}"
    );
    assert!(
        !hits.iter().any(|f| f.message.contains("PhantomPair")),
        "PhantomData must be transparent in tuple struct cardinality: {hits:#?}"
    );
}

#[test]
fn p0_5_leaky_decimal_phantom_float_and_go_defined_type_refinements() {
    let rs_src = r"use std::marker::PhantomData;
pub struct LeakyDecPrice(pub Decimal);
pub struct PhantomFloatPrice(f64, PhantomData<()>);
pub struct Order {
    pub price: LeakyDecPrice,
    pub alt_price: PhantomFloatPrice,
}
";
    let policy = ShapePolicy {
        refinement_rules: vec![
            RefinementFieldRule {
                field: "price".to_owned(),
                domain: RefinementDomainKind::NonNegativeMonetary,
            },
            RefinementFieldRule {
                field: "alt_price".to_owned(),
                domain: RefinementDomainKind::NonNegativeMonetary,
            },
        ],
        ..ShapePolicy::default()
    };
    let rs_hits = run_shape(
        "src/contracts.rs",
        BracesLang::Rust,
        rs_src,
        &policy,
        &["contracts".to_owned()],
    );
    assert!(rs_hits.iter().any(|f| {
        f.rule_id == "shape-leaky-unvalidated-newtype" && f.message.contains("LeakyDecPrice")
    }));
    assert!(rs_hits.iter().any(|f| {
        f.rule_id == "shape-unrefined-seam-primitive" && f.message.contains("PhantomFloatPrice")
    }));

    let go_src = r#"package contracts
import "errors"
type Price int64
type Qty uint64
type SafePrice struct { cents int64 }
func NewSafePrice(v int64) (SafePrice, error) {
    if v < 0 { return SafePrice{}, errors.New("neg") }
    return SafePrice{cents: v}, nil
}
type Order struct {
    Price     Price
    Qty       Qty
    SafePrice SafePrice
}
"#;
    let go_policy = ShapePolicy {
        refinement_rules: vec![
            RefinementFieldRule {
                field: "price".to_owned(),
                domain: RefinementDomainKind::NonNegativeMonetary,
            },
            RefinementFieldRule {
                field: "qty".to_owned(),
                domain: RefinementDomainKind::NonNegativeQuantity,
            },
            RefinementFieldRule {
                field: "safe_price".to_owned(),
                domain: RefinementDomainKind::NonNegativeMonetary,
            },
        ],
        ..ShapePolicy::default()
    };
    let go_hits = run_shape(
        "pkg/contracts.go",
        BracesLang::Go,
        go_src,
        &go_policy,
        &["contracts".to_owned()],
    );
    assert!(
        go_hits
            .iter()
            .any(|f| f.rule_id == "shape-leaky-unvalidated-newtype" && f.message.contains("Price")),
        "Go non-struct `type Price int64` must trigger shape-leaky-unvalidated-newtype: {go_hits:#?}"
    );
    assert!(
        !go_hits
            .iter()
            .any(|f| f.message.contains("Qty") || f.message.contains("SafePrice")),
        "Go `type Qty uint64` and validated struct `SafePrice` must pass: {go_hits:#?}"
    );
}

#[test]
fn p0_5_ts_flipped_brand_intersection_and_alias_chain_cardinality() {
    let ts_flipped = r#"export type FlippedPrice = { readonly __brand: "Price" } & number;
export interface Quote {
    price: FlippedPrice;
}
"#;
    let ts_hits = run_shape(
        "src/contracts.ts",
        BracesLang::TypeScript,
        ts_flipped,
        &monetary_policy("price", RefinementDomainKind::NonNegativeMonetary),
        &["contracts".to_owned()],
    );
    assert!(
        ts_hits
            .iter()
            .any(|f| f.rule_id == "shape-unrefined-seam-primitive"),
        "TS flipped brand intersection `& number` must trigger float refinement check: {ts_hits:#?}"
    );

    let alias_src = r"type Flag = bool;
type FlagAlias = Flag;
pub struct AliasedFlags {
    pub a: FlagAlias,
    pub b: FlagAlias,
    pub c: FlagAlias,
    pub d: FlagAlias,
}
";
    let alias_hits = run_shape(
        "src/models.rs",
        BracesLang::Rust,
        alias_src,
        &ShapePolicy::default(),
        &["models".to_owned()],
    );
    assert!(
        alias_hits
            .iter()
            .any(|f| f.rule_id == "shape-boolean-state-explosion"),
        "cardinality guards must expand type alias chains: {alias_hits:#?}"
    );
}

// ============================================================================
// P1-2: TS Separated `export { ... }` & Kotlin Public Callables
// ============================================================================

#[test]
fn p1_2_ts_bottom_exports_and_kotlin_public_functions_trigger_shape_and_entropy() -> TestResult {
    let ts_src = r"interface BadNullable {
    a?: string;
    b?: string;
    c?: string;
    d?: string;
}

class LeakyCounter {
    public count: number = 0;
    public inc(): void { this.count += 1; }
    public dec(): void { this.count -= 1; }
}

function badClump(a: string, b: string, c: string, d: string): string {
    return a + b + c + d;
}

function thinPass(a: number, b: number): number {
    return innerCompute(a, b);
}

function boolTrap(a: boolean, b: boolean): boolean {
    return a && b;
}

export { BadNullable, LeakyCounter, badClump, thinPass, boolTrap };
";
    let shape_hits = run_shape(
        "src/api.ts",
        BracesLang::TypeScript,
        ts_src,
        &ShapePolicy::default(),
        &["api".to_owned()],
    );
    for expected in [
        "shape-nullable-product-explosion",
        "shape-positional-primitive-clump",
    ] {
        assert!(
            shape_hits.iter().any(|f| f.rule_id == expected),
            "TS bottom export must trigger {expected}: {shape_hits:#?}"
        );
    }

    let svc_hits = run_shape(
        "src/service.ts",
        BracesLang::TypeScript,
        ts_src,
        &ShapePolicy::default(),
        &["api".to_owned()],
    );
    assert!(
        svc_hits
            .iter()
            .any(|f| f.rule_id == "shape-leaky-mutable-state"),
        "TS bottom export in non-seam file must trigger shape-leaky-mutable-state: {svc_hits:#?}"
    );

    let root = AstGrep::new(ts_src, BracesLang::TypeScript);
    let ent = analyze_file_entropy(
        "src/service.ts",
        BracesLang::TypeScript,
        ts_src,
        &root,
        &EntropyLimits::default(),
    )
    .ok_or("missing TS entropy")?;
    assert!(
        ent.functions
            .iter()
            .any(|f| f.qualname.ends_with("thinPass") && f.is_shallow_wrapper),
        "TS bottom-exported thinPass must be detected as shallow wrapper: {:?}",
        ent.functions
    );
    assert!(
        ent.functions
            .iter()
            .any(|f| f.qualname.ends_with("boolTrap") && f.has_boolean_trap),
        "TS bottom-exported boolTrap must be detected as boolean trap: {:?}",
        ent.functions
    );

    let kt_src = r"fun publicClump(a: String, b: String, c: String, d: String): String {
    return a + b + c + d
}

private fun privateClump(a: String, b: String, c: String, d: String): String {
    return a + b + c + d
}
";
    let kt_hits = run_shape(
        "src/api.kt",
        BracesLang::Kotlin,
        kt_src,
        &ShapePolicy::default(),
        &["api".to_owned()],
    );
    assert!(
        kt_hits
            .iter()
            .any(|f| f.rule_id == "shape-positional-primitive-clump" && f.span.start_line == 1),
        "Kotlin public function in seam must trigger shape-positional-primitive-clump: {kt_hits:#?}"
    );
    assert!(
        !kt_hits.iter().any(|f| f.span.start_line >= 5),
        "Kotlin private function must not trigger seam primitive clump: {kt_hits:#?}"
    );
    Ok(())
}

// ============================================================================
// P1-4: Builtin Semantic Rule Pack Precision
// ============================================================================

#[test]
fn p1_4_builtin_semantic_rules_cover_neq_lifetimes_local_go_time_and_ts_for_in() -> TestResult {
    let suite = builtin_suite()?;

    let rs_src = "pub fn cmp<'a>(a: &'a f64, b: &'a f64) -> (bool, bool) {\n    (*a == *b, a != b)\n}\n";
    let rs_hits = scan_with_builtins("src/math.rs", BracesLang::Rust, rs_src, &suite);
    assert!(
        rs_hits
            .iter()
            .filter(|f| f.rule_id == "rs-no-float-equality")
            .count()
            >= 2,
        "Rust &'a f64 must trigger rs-no-float-equality for both == and !=: {rs_hits:#?}"
    );

    let py_src = "def cmp(a: float, b: float) -> tuple[bool, bool]:\n    return (a == b, a != b)\n";
    let py_hits = scan_with_builtins("src/math.py", BracesLang::Python, py_src, &suite);
    assert!(
        py_hits
            .iter()
            .filter(|f| f.rule_id == "py-no-float-equality")
            .count()
            >= 2
    );

    let go_src = r#"package clock
import "time"

type Time struct { Value int }

func cmpFloat(a float64, b float64) (bool, bool) {
    return a == b, a != b
}

func cmpRealTime(a time.Time) (bool, bool) {
    b := time.Now()
    return a == b, a != b
}

func cmpLocalTime(a Time, b Time) bool {
    return a == b
}
"#;
    let go_hits = scan_with_builtins("pkg/clock.go", BracesLang::Go, go_src, &suite);
    assert!(
        go_hits
            .iter()
            .filter(|f| f.rule_id == "go-no-float-equality")
            .count()
            >= 2
    );
    let time_hits: Vec<_> = go_hits
        .iter()
        .filter(|f| f.rule_id == "go-no-time-equality-operator")
        .collect();
    assert_eq!(
        time_hits.len(),
        2,
        "time.Time/time.Now() == and != must hit, while local custom Time struct must NOT hit: {time_hits:#?}"
    );

    let java_src = r"public class EqCheck {
    public boolean same(String a, String b) { return a == b; }
    public boolean diff(String a, String b) { return a != b; }
}
";
    let java_hits = scan_with_builtins("src/EqCheck.java", BracesLang::Java, java_src, &suite);
    assert!(
        java_hits
            .iter()
            .filter(|f| f.rule_id == "java-no-typed-string-equality")
            .count()
            >= 2
    );

    let ts_src = r"interface Order { id: string; }
export function scan(orders: Order[], frozen: readonly Order[]): number {
    let total = 0;
    let k: string;
    for (let i in orders) { total += Number(i); }
    for (var j in frozen) { total += Number(j); }
    for (k in orders) { total += Number(k); }
    return total;
}
";
    let ts_hits = scan_with_builtins("src/scan.ts", BracesLang::TypeScript, ts_src, &suite);
    assert_eq!(
        ts_hits
            .iter()
            .filter(|f| f.rule_id == "ts-no-for-in-array")
            .count(),
        3,
        "ts-no-for-in-array must hit let, var, and undeclared loop var on Order[] and readonly Order[]: {ts_hits:#?}"
    );
    Ok(())
}

// ============================================================================
// P1-5: Bare Expression Inline `--pattern` Auto-Context Wrapping & Fail-Closed
// ============================================================================

