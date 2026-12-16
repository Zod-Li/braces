use std::path::Path;

use ast_grep_core::AstGrep;
use braces_ir::{
    BracesManifest, EntropyLimits, EscapeHatchPolicy, FindingCategory, NewtypeKind,
    RefinementDomainKind, RefinementFieldRule, Severity, ShapePolicy,
};
use braces_syntax::entropy::analyze_file_entropy;
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::type_infer::module_stem_from_path;
use braces_syntax::{
    BracesLang, LoadedRuleSuite, ParsedSourceUnit, ScopedTypeEnv,
    WorkspaceTypeIndex, extract_file_newtypes_and_aliases, load_rule_suite, scan_codebase_shape_with_env, scan_parsed_unit,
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

fn empty_suite() -> Result<LoadedRuleSuite, Box<dyn std::error::Error>> {
    let mut m = BracesManifest::default();
    m.rules.use_builtin_packs = false;
    m.rules.dirs.clear();
    m.rules.test_dirs.clear();
    Ok(load_rule_suite(Path::new("."), &m)?)
}

fn monetary_price_policy() -> ShapePolicy {
    ShapePolicy {
        refinement_rules: vec![RefinementFieldRule {
            field: "price".to_owned(),
            domain: RefinementDomainKind::NonNegativeMonetary,
        }],
        ..ShapePolicy::default()
    }
}

const RUST_NEWTYPE_FIXTURE: &str = r#"use serde::Deserialize;

#[derive(Deserialize)]
#[serde(from = "i64")]
pub struct UncheckedFromSerde(i64);

#[derive(Deserialize)]
#[serde(try_from = "i64")]
pub struct ValidTryFromSerde(i64);

#[derive(Deserialize)]
#[serde(deserialize_with = "parse_price")]
pub struct ValidWithSerde(i64);

pub struct FromImplPrice(i64);
impl From<i64> for FromImplPrice {
    fn from(v: i64) -> Self {
        Self(v)
    }
}

pub struct UnguardedNewPrice(i64);
impl UnguardedNewPrice {
    pub fn new(v: i64) -> Self {
        Self(v)
    }
}

pub struct SafeTryNewPrice(i64);
impl SafeTryNewPrice {
    pub fn try_new(v: i64) -> Result<Self, &'static str> {
        if v < 0 {
            return Err("negative");
        }
        Ok(Self(v))
    }
}

pub struct SafeGuardedNewPrice(i64);
impl SafeGuardedNewPrice {
    pub fn new(v: i64) -> Self {
        assert!(v >= 0);
        Self(v)
    }
}
"#;

// ============================================================================
// 1. Unified Newtype & Constructor Bypass Detection
// ============================================================================

#[test]
fn newtype_rust_serde_from_vs_try_from_and_constructor_bypass_facts() -> TestResult {
    let root = AstGrep::new(RUST_NEWTYPE_FIXTURE, BracesLang::Rust);
    let mut idx = WorkspaceTypeIndex::default();
    idx.extend_from_ast_with_module(Some("pricing"), BracesLang::Rust, &root);

    let unchecked_serde = idx
        .newtypes
        .get("UncheckedFromSerde")
        .ok_or("missing UncheckedFromSerde")?;
    assert!(
        unchecked_serde.has_unvalidated_deserialize,
        "#[serde(from = ...)] + Deserialize must set has_unvalidated_deserialize"
    );

    let try_from_serde = idx
        .newtypes
        .get("ValidTryFromSerde")
        .ok_or("missing ValidTryFromSerde")?;
    assert!(!try_from_serde.has_unvalidated_deserialize);

    let with_serde = idx
        .newtypes
        .get("ValidWithSerde")
        .ok_or("missing ValidWithSerde")?;
    assert!(!with_serde.has_unvalidated_deserialize);

    let from_impl = idx
        .newtypes
        .get("FromImplPrice")
        .ok_or("missing FromImplPrice")?;
    assert!(from_impl.has_unvalidated_constructor);

    let unguarded = idx
        .newtypes
        .get("UnguardedNewPrice")
        .ok_or("missing UnguardedNewPrice")?;
    assert!(unguarded.has_unvalidated_constructor);

    let safe_try = idx
        .newtypes
        .get("SafeTryNewPrice")
        .ok_or("missing SafeTryNewPrice")?;
    assert!(!safe_try.has_unvalidated_constructor);

    let safe_guarded = idx
        .newtypes
        .get("SafeGuardedNewPrice")
        .ok_or("missing SafeGuardedNewPrice")?;
    assert!(!safe_guarded.has_unvalidated_constructor);
    Ok(())
}

#[test]
fn newtype_rust_constructor_and_serde_from_bypasses_trigger_shape_leaky_newtype() {
    let seam_src = format!(
        r"{RUST_NEWTYPE_FIXTURE}
pub struct BadOrderSerde {{
    pub price: UncheckedFromSerde,
}}

pub struct BadOrderFrom {{
    pub price: FromImplPrice,
}}

pub struct BadOrderNew {{
    pub price: UnguardedNewPrice,
}}

pub struct GoodOrderTry {{
    pub price: SafeTryNewPrice,
}}

pub struct GoodOrderGuard {{
    pub price: SafeGuardedNewPrice,
}}
"
    );
    let policy = monetary_price_policy();
    let findings = run_shape(
        "src/contracts.rs",
        BracesLang::Rust,
        &seam_src,
        &policy,
        &["contracts".to_owned()],
    );
    let leaky: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "shape-leaky-unvalidated-newtype")
        .collect();
    for bad in ["UncheckedFromSerde", "FromImplPrice", "UnguardedNewPrice"] {
        assert!(
            leaky.iter().any(|f| f.message.contains(bad)),
            "expected {bad} to trigger shape-leaky-unvalidated-newtype, got: {leaky:#?}"
        );
    }
    for good in ["SafeTryNewPrice", "SafeGuardedNewPrice"] {
        assert!(
            !leaky.iter().any(|f| f.message.contains(good)),
            "{good} must not trigger shape-leaky-unvalidated-newtype: {leaky:#?}"
        );
    }
}

#[test]
fn newtype_go_and_java_constructor_bypasses() {
    let go_src = r"package money

type BadPrice struct {
    v int64
}

func NewBadPrice(v int64) BadPrice {
    return BadPrice{v: v}
}

type GoodPrice struct {
    v int64
}

func NewGoodPrice(v int64) (GoodPrice, error) {
    return GoodPrice{v: v}, nil
}
";
    let go_root = AstGrep::new(go_src, BracesLang::Go);
    let mut go_idx = WorkspaceTypeIndex::default();
    go_idx.extend_from_ast_with_module(Some("money"), BracesLang::Go, &go_root);
    assert!(
        go_idx
            .newtypes
            .get("BadPrice")
            .is_some_and(|f| f.has_unvalidated_constructor),
        "Go unvalidated constructor must flag has_unvalidated_constructor: {:?}",
        go_idx.newtypes
    );
    assert!(
        go_idx
            .newtypes
            .get("GoodPrice")
            .is_some_and(|f| !f.has_unvalidated_constructor),
        "Go fallible (GoodPrice, error) constructor must pass: {:?}",
        go_idx.newtypes
    );

    let java_src = r#"public class MoneyTypes {
    public record RawPrice(long cents) {}

    public record ValidPrice(long cents) {
        public ValidPrice {
            if (cents < 0) throw new IllegalArgumentException("negative");
        }
    }
}
"#;
    let java_root = AstGrep::new(java_src, BracesLang::Java);
    let mut java_idx = WorkspaceTypeIndex::default();
    java_idx.extend_from_ast_with_module(Some("money"), BracesLang::Java, &java_root);
    assert!(
        java_idx
            .newtypes
            .get("RawPrice")
            .is_some_and(|f| f.has_unvalidated_constructor),
        "Java record without compact validation must flag has_unvalidated_constructor: {:?}",
        java_idx.newtypes
    );
    assert!(
        java_idx
            .newtypes
            .get("ValidPrice")
            .is_some_and(|f| !f.has_unvalidated_constructor),
        "Java record with throwing compact constructor must pass: {:?}",
        java_idx.newtypes
    );
}

#[test]
fn newtype_kotlin_value_class_constructor_and_var_field_bypasses() {
    let kt_src = r"@JvmInline
value class RawPrice(val cents: Long)

@JvmInline
value class MutableVarPrice(var cents: Long) {
    init {
        require(cents >= 0)
    }
}

@JvmInline
value class ValidPrice(val cents: Long) {
    init {
        require(cents >= 0)
    }
}

@JvmInline
value class PrivateCtorPrice private constructor(val cents: Long)

data class SeamOrder(
    val price: MutableVarPrice
)
";
    let kt_root = AstGrep::new(kt_src, BracesLang::Kotlin);
    let mut kt_idx = WorkspaceTypeIndex::default();
    kt_idx.extend_from_ast_with_module(Some("money"), BracesLang::Kotlin, &kt_root);
    assert!(
        kt_idx
            .newtypes
            .get("RawPrice")
            .is_some_and(|f| f.has_unvalidated_constructor),
        "Kotlin value class without init/private constructor must flag: {:?}",
        kt_idx.newtypes
    );
    assert!(
        kt_idx
            .newtypes
            .get("MutableVarPrice")
            .is_some_and(|f| f.has_pub_field || f.has_unvalidated_constructor),
        "Kotlin value class with mutable `var` field must flag leaky field/ctor: {:?}",
        kt_idx.newtypes
    );
    assert!(
        kt_idx
            .newtypes
            .get("ValidPrice")
            .is_some_and(|f| !f.has_unvalidated_constructor && !f.has_pub_field),
        "Kotlin value class with init require and val must pass: {:?}",
        kt_idx.newtypes
    );
    assert!(
        kt_idx
            .newtypes
            .get("PrivateCtorPrice")
            .is_some_and(|f| !f.has_unvalidated_constructor && !f.has_pub_field),
        "Kotlin value class with private constructor must pass: {:?}",
        kt_idx.newtypes
    );
    let kt_shape = run_shape(
        "src/contracts.kt",
        BracesLang::Kotlin,
        kt_src,
        &monetary_price_policy(),
        &["contracts".to_owned()],
    );
    assert!(
        kt_shape
            .iter()
            .any(|f| f.rule_id == "shape-leaky-unvalidated-newtype"
                && f.message.contains("MutableVarPrice")),
        "Kotlin MutableVarPrice used on seam `price` must trigger shape-leaky-unvalidated-newtype: {kt_shape:#?}"
    );
}

#[test]
fn newtype_ts_branded_intersection_and_python_newtype_stay_wrappers_out_of_aliases() -> TestResult {
    let ts_src = r"export type OrderId = string & { readonly __brand: unique symbol };
export type PlainAlias = string;
";
    let ts_root = AstGrep::new(ts_src, BracesLang::TypeScript);
    let (ts_newtypes, ts_aliases) =
        extract_file_newtypes_and_aliases(BracesLang::TypeScript, &ts_root);
    let order_id = ts_newtypes.get("OrderId").ok_or("missing TS OrderId")?;
    assert_eq!(order_id.kind, NewtypeKind::Wrapper);
    assert!(
        !ts_aliases.contains_key("OrderId"),
        "TS branded intersection OrderId must not enter aliases map: {ts_aliases:?}"
    );
    assert_eq!(ts_aliases.get("PlainAlias").map(String::as_str), Some("string"));

    let py_src = r#"from typing import NewType

OrderId = NewType("OrderId", str)
"#;
    let py_root = AstGrep::new(py_src, BracesLang::Python);
    let (py_newtypes, py_aliases) = extract_file_newtypes_and_aliases(BracesLang::Python, &py_root);
    let py_order_id = py_newtypes
        .get("OrderId")
        .ok_or("missing Python OrderId NewType")?;
    assert_eq!(py_order_id.kind, NewtypeKind::Wrapper);
    assert_eq!(py_order_id.inner_type, "str");
    assert!(
        !py_aliases.contains_key("OrderId"),
        "Python NewType must not enter aliases map: {py_aliases:?}"
    );
    Ok(())
}

// ============================================================================
// 2. Anti-Goodhart Anonymous Tuple Parameters & Shape Hardening
// ============================================================================

#[test]
fn anti_goodhart_anonymous_tuple_params_expand_entropy_and_trigger_shape_guard() -> TestResult {
    let rs_src = r"pub fn bool_tuple_trap(flags: (bool, bool), x: i32, y: i32, z: i32) -> i32 {
    if flags.0 && flags.1 { x + y } else { z }
}

pub fn six_effective_params(a: (i32, i32, i32), b: (i32, i32, i32)) -> i32 {
    a.0 + a.1 + a.2 + b.0 + b.1 + b.2
}

pub fn wide_tuple(bundle: (i32, String, u64)) -> usize {
    bundle.1.len() + (bundle.0 as usize) + (bundle.2 as usize)
}

pub fn homo_str_tuple(pair: (&str, &str)) -> usize {
    pair.0.len() + pair.1.len()
}

pub fn ok_hetero_pair(entry: (i32, String)) -> usize {
    entry.1.len() + (entry.0 as usize)
}
";
    let root = AstGrep::new(rs_src, BracesLang::Rust);
    let limits = EntropyLimits::default();
    let ent = analyze_file_entropy("src/service.rs", BracesLang::Rust, rs_src, &root, &limits)
        .ok_or("missing entropy report")?;
    let trap_fn = ent
        .functions
        .iter()
        .find(|f| f.qualname.ends_with("bool_tuple_trap"))
        .ok_or("missing bool_tuple_trap metric")?;
    assert!(
        trap_fn.has_boolean_trap,
        "anonymous (bool, bool) tuple must count toward has_boolean_trap: {trap_fn:?}"
    );
    assert_eq!(
        trap_fn.params, 5,
        "anonymous (bool, bool) tuple + 3 params must count 5 effective params: {trap_fn:?}"
    );

    let six_fn = ent
        .functions
        .iter()
        .find(|f| f.qualname.ends_with("six_effective_params"))
        .ok_or("missing six_effective_params metric")?;
    assert_eq!(
        six_fn.params, 6,
        "two 3-tuples must count 6 effective params exceeding default limit 5: {six_fn:?}"
    );
    assert!(six_fn.params > limits.max_params);

    let policy = ShapePolicy::default();
    let findings = run_shape("src/service.rs", BracesLang::Rust, rs_src, &policy, &[]);
    let tuple_hits: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "shape-anonymous-tuple-parameter")
        .collect();
    assert!(
        tuple_hits.len() >= 4,
        "expected >=4 shape-anonymous-tuple-parameter findings, got: {tuple_hits:#?}"
    );
    assert!(
        !tuple_hits
            .iter()
            .any(|f| f.message.contains("ok_hetero_pair") || f.span.start_line >= 17),
        "heterogeneous non-bool 2-tuple ok_hetero_pair must not trigger: {tuple_hits:#?}"
    );

    let mut disabled = ShapePolicy::default();
    disabled.callable_guards.enforce_anonymous_tuple_params = false;
    let suppressed = run_shape("src/service.rs", BracesLang::Rust, rs_src, &disabled, &[]);
    assert!(
        !suppressed
            .iter()
            .any(|f| f.rule_id == "shape-anonymous-tuple-parameter"),
        "disabling enforce_anonymous_tuple_params must suppress finding"
    );
    Ok(())
}

#[test]
fn root_barrels_do_not_shield_shape_leaky_mutable_state() -> TestResult {
    let manifest = BracesManifest::default().resolved();
    let suite = empty_suite()?;

    let rs_leaky = r"pub struct EngineState {
    pub balance: std::sync::Mutex<i64>,
}

impl EngineState {
    pub fn credit(&self, delta: i64) {
        let _ = delta;
    }

    pub fn debit(&self, delta: i64) {
        let _ = delta;
    }
}
";
    for barrel in ["src/lib.rs", "src/mod.rs"] {
        let root = AstGrep::new(rs_leaky, BracesLang::Rust);
        let env = ScopedTypeEnv::build(BracesLang::Rust, &root);
        let unit = ParsedSourceUnit {
            rel_path: barrel,
            lang: BracesLang::Rust,
            source: rs_leaky,
            root: &root,
            type_env: &env,
        };
        let out = scan_parsed_unit(&unit, &manifest, &suite);
        assert!(
            out.findings
                .iter()
                .any(|f| f.rule_id == "shape-leaky-mutable-state"),
            "root barrel `{barrel}` must NOT shield shape-leaky-mutable-state: {:?}",
            out.findings
        );
    }

    let ts_leaky = r"export class SessionState {
    public retries: number = 0;
    public token: string = '';
    public reset(): void {
        this.retries = 0;
    }
    public bump(): void {
        this.retries += 1;
    }
}
";
    let ts_root = AstGrep::new(ts_leaky, BracesLang::TypeScript);
    let ts_env = ScopedTypeEnv::build(BracesLang::TypeScript, &ts_root);
    let ts_unit = ParsedSourceUnit {
        rel_path: "src/index.ts",
        lang: BracesLang::TypeScript,
        source: ts_leaky,
        root: &ts_root,
        type_env: &ts_env,
    };
    let ts_out = scan_parsed_unit(&ts_unit, &manifest, &suite);
    assert!(
        ts_out
            .findings
            .iter()
            .any(|f| f.rule_id == "shape-leaky-mutable-state"),
        "root barrel `src/index.ts` must NOT shield shape-leaky-mutable-state: {:?}",
        ts_out.findings
    );
    Ok(())
}

#[test]
fn shape_hardening_covers_normalized_primitives_and_ts_field_inheritance() {
    let policy = ShapePolicy::default();
    let api_seam = vec!["api".to_owned()];

    let rs_clump = r"pub fn build_key<'a>(a: &'a str, b: &'a str, c: &'a str, d: &'a str) -> usize {
    a.len() + b.len() + c.len() + d.len()
}
";
    let rs_hits = run_shape("src/api.rs", BracesLang::Rust, rs_clump, &policy, &api_seam);
    assert!(
        rs_hits
            .iter()
            .any(|f| f.rule_id == "shape-positional-primitive-clump"),
        "normalized &'a str parameters must trigger shape-positional-primitive-clump: {rs_hits:#?}"
    );

    let java_clump = r"public class Keys {
    public int join(java.lang.String a, java.lang.String b, java.lang.String c, java.lang.String d) {
        return a.length() + b.length() + c.length() + d.length();
    }
}
";
    let java_hits = run_shape(
        "src/api/Keys.java",
        BracesLang::Java,
        java_clump,
        &policy,
        &api_seam,
    );
    assert!(
        java_hits
            .iter()
            .any(|f| f.rule_id == "shape-positional-primitive-clump"),
        "normalized java.lang.String parameters must trigger shape-positional-primitive-clump: {java_hits:#?}"
    );

    let ts_inherit = r"export interface BaseFlags {
    isActive: boolean;
    isVerified: boolean;
}

export interface ChildFlags extends BaseFlags {
    isSuspended: boolean;
}

export type BaseNullable = {
    a: string | null | undefined;
    b: number | null | undefined;
};

export type ExtraNullable = {
    c: string | null | undefined;
    d: boolean | null | undefined;
};

export type CombinedNullable = BaseNullable & ExtraNullable;
";
    let ts_shape = run_shape(
        "src/models.ts",
        BracesLang::TypeScript,
        ts_inherit,
        &policy,
        &["models".to_owned()],
    );
    assert!(
        ts_shape
            .iter()
            .any(|f| f.rule_id == "shape-boolean-state-explosion"),
        "TS ChildFlags extends BaseFlags must inherit bool fields: {ts_shape:#?}"
    );
    assert!(
        ts_shape
            .iter()
            .any(|f| f.rule_id == "shape-nullable-product-explosion"),
        "TS CombinedNullable = BaseNullable & ExtraNullable with `T | null | undefined` must trigger nullable explosion: {ts_shape:#?}"
    );
}

#[test]
fn shape_hardening_covers_python_and_go_leaky_mutable_state() {
    let policy = ShapePolicy::default();

    let py_mut = r"class MutableAccount:
    def __init__(self, balance: int) -> None:
        self.balance = balance
    def credit(self, amount: int) -> None:
        self.balance += amount
    def debit(self, amount: int) -> None:
        self.balance -= amount
";
    assert!(
        run_shape("src/account.py", BracesLang::Python, py_mut, &policy, &[])
            .iter()
            .any(|f| f.rule_id == "shape-leaky-mutable-state")
    );

    let py_frozen = r"from dataclasses import dataclass

@dataclass(frozen=True)
class FrozenAccount:
    balance: int
";
    assert!(
        !run_shape("src/account.py", BracesLang::Python, py_frozen, &policy, &[])
            .iter()
            .any(|f| f.rule_id == "shape-leaky-mutable-state")
    );

    let go_mut = r"package ledger

type Account struct {
    Balance int64
    Active  bool
}

func (a *Account) Credit(n int64) { a.Balance += n }
func (a *Account) Debit(n int64)  { a.Balance -= n }
";
    assert!(
        run_shape("pkg/ledger.go", BracesLang::Go, go_mut, &policy, &[])
            .iter()
            .any(|f| f.rule_id == "shape-leaky-mutable-state")
    );

    let go_encap = r"package ledger

type SafeAccount struct {
    balance int64
}

func (a *SafeAccount) Credit(n int64) { a.balance += n }
";
    assert!(
        !run_shape("pkg/ledger.go", BracesLang::Go, go_encap, &policy, &[])
            .iter()
            .any(|f| f.rule_id == "shape-leaky-mutable-state")
    );
}

// ============================================================================
// 3. Multi-Language Complexity Precision
// ============================================================================

#[test]
fn complexity_accounts_for_kotlin_when_elvis_and_go_switch_select() -> TestResult {
    let limits = EntropyLimits::default();

    let kt_src = r#"fun classify(code: Int?, fallback: String?): String {
    val label = fallback ?: "none"
    return when (code) {
        1 -> label
        2 -> "two"
        else -> "other"
    }
}
"#;
    let kt_root = AstGrep::new(kt_src, BracesLang::Kotlin);
    let kt_ent =
        analyze_file_entropy("src/Classify.kt", BracesLang::Kotlin, kt_src, &kt_root, &limits)
            .ok_or("missing Kotlin entropy")?;
    let kt_fn = kt_ent
        .functions
        .first()
        .ok_or("missing Kotlin function metric")?;
    assert!(
        kt_fn.cyclomatic > 1 && kt_fn.cognitive > 0,
        "Kotlin when + ?: must yield CC > 1 and Cognitive > 0, got: {kt_fn:?}"
    );

    let go_src = r"package worker

func dispatch(kind int, ch1 chan int, ch2 chan int) int {
    switch kind {
    case 1:
        return 10
    case 2:
        return 20
    }
    select {
    case v := <-ch1:
        return v
    case v := <-ch2:
        return v
    }
}
";
    let go_root = AstGrep::new(go_src, BracesLang::Go);
    let go_ent = analyze_file_entropy("pkg/worker.go", BracesLang::Go, go_src, &go_root, &limits)
        .ok_or("missing Go entropy")?;
    let go_fn = go_ent
        .functions
        .first()
        .ok_or("missing Go function metric")?;
    assert!(
        go_fn.cyclomatic >= 5 && go_fn.cognitive >= 2,
        "Go switch + select cases must increment CC and Cognitive, got: {go_fn:?}"
    );
    Ok(())
}

#[test]
fn complexity_accounts_for_ts_loops_nullish_and_java_enhanced_for() -> TestResult {
    let limits = EntropyLimits::default();

    let ts_src = r"export function scanObj(obj: Record<string, number>, fallback?: number): number {
    let sum = fallback ?? 0;
    for (const k in obj) {
        sum += obj[k] ?? 0;
    }
    let tries = 0;
    do {
        tries += 1;
    } while (tries < 2);
    return sum + tries;
}
";
    let ts_root = AstGrep::new(ts_src, BracesLang::TypeScript);
    let ts_ent = analyze_file_entropy(
        "src/scan.ts",
        BracesLang::TypeScript,
        ts_src,
        &ts_root,
        &limits,
    )
    .ok_or("missing TS entropy")?;
    let ts_fn = ts_ent
        .functions
        .first()
        .ok_or("missing TS function metric")?;
    assert!(
        ts_fn.cyclomatic >= 5 && ts_fn.cognitive >= 3,
        "TS for..in + do..while + ?? must increment CC and Cognitive, got: {ts_fn:?}"
    );

    let java_src = r"import java.util.List;

public class Aggregator {
    public int totalLen(List<String> items) {
        int acc = 0;
        for (String item : items) {
            acc += item.length();
        }
        return acc;
    }
}
";
    let java_root = AstGrep::new(java_src, BracesLang::Java);
    let java_ent = analyze_file_entropy(
        "src/Aggregator.java",
        BracesLang::Java,
        java_src,
        &java_root,
        &limits,
    )
    .ok_or("missing Java entropy")?;
    let java_fn = java_ent
        .functions
        .first()
        .ok_or("missing Java method metric")?;
    assert!(
        java_fn.cyclomatic >= 2 && java_fn.cognitive >= 1,
        "Java enhanced_for_statement must increment CC and Cognitive, got: {java_fn:?}"
    );
    Ok(())
}

// ============================================================================
// 4. Async/await Unwrapping, TS Arrow Return Extraction, Cross-Pkg Method Disambiguation & Literal Isolation
// ============================================================================

#[test]
fn async_await_unwraps_promise_future_awaitable_and_coroutine_and_ts_exported_arrows() -> TestResult
{
    let ts_mod = r"export const fetchPrice = async (): Promise<number> => {
    return 12.5;
};
";
    let ts_caller = r"import { fetchPrice } from './pricing';

export async function run(): Promise<boolean> {
    const px = await fetchPrice();
    return px === 12.5;
}
";
    let ts_mod_root = AstGrep::new(ts_mod, BracesLang::TypeScript);
    let mut ts_idx = WorkspaceTypeIndex::default();
    ts_idx.extend_from_ast_with_module(
        module_stem_from_path("src/pricing.ts").as_deref(),
        BracesLang::TypeScript,
        &ts_mod_root,
    );
    let ts_caller_root = AstGrep::new(ts_caller, BracesLang::TypeScript);
    let ts_env = ScopedTypeEnv::build_with_index(
        BracesLang::TypeScript,
        &ts_caller_root,
        Some(&ts_idx),
    );
    let px_use_pos = ts_caller
        .find("return px")
        .ok_or("missing TS return px")?
        + "return ".len();
    let px_node = ts_caller_root
        .root()
        .dfs()
        .find(|n| n.kind() == "identifier" && n.text() == "px" && n.range().start == px_use_pos)
        .ok_or("missing TS px usage")?;
    let ts_px_types = ts_env.resolve_expr_types(&px_node, BracesLang::TypeScript);
    assert!(
        ts_px_types.iter().any(|t| t == "number"),
        "expected `await fetchPrice()` from TS exported arrow fn to unwrap Promise<number> -> number, got: {ts_px_types:?}"
    );

    let rs_src = r"use std::future::Future;

async fn fetch_price() -> impl Future<Output = f64> {
    async { 1.5 }
}

async fn run() -> bool {
    let px = fetch_price().await;
    px == 1.5
}
";
    let rs_root = AstGrep::new(rs_src, BracesLang::Rust);
    let rs_env = ScopedTypeEnv::build(BracesLang::Rust, &rs_root);
    let rs_px_pos = rs_src.find("px == 1.5").ok_or("missing Rust px usage")?;
    let rs_px = rs_root
        .root()
        .dfs()
        .find(|n| n.kind() == "identifier" && n.text() == "px" && n.range().start == rs_px_pos)
        .ok_or("missing Rust px usage")?;
    let rs_px_types = rs_env.resolve_expr_types(&rs_px, BracesLang::Rust);
    assert!(
        rs_px_types.iter().any(|t| t == "f64"),
        "expected Rust `.await` to unwrap Future<Output = f64> -> f64, got: {rs_px_types:?}"
    );

    let py_src = r"from typing import Awaitable, Coroutine

def fetch_awaitable() -> Awaitable[float]:
    raise NotImplementedError

def fetch_coro() -> Coroutine[None, None, float]:
    raise NotImplementedError

async def run() -> bool:
    first = await fetch_awaitable()
    second = await fetch_coro()
    return first == second
";
    let py_root = AstGrep::new(py_src, BracesLang::Python);
    let py_env = ScopedTypeEnv::build(BracesLang::Python, &py_root);
    let py_ret_pos = py_src
        .find("return first == second")
        .ok_or("missing Python return")?;
    let first_pos = py_ret_pos + "return ".len();
    let second_pos = py_ret_pos + "return first == ".len();
    let first_node = py_root
        .root()
        .dfs()
        .find(|n| n.kind() == "identifier" && n.text() == "first" && n.range().start == first_pos)
        .ok_or("missing Python `first` ref")?;
    let second_node = py_root
        .root()
        .dfs()
        .find(|n| n.kind() == "identifier" && n.text() == "second" && n.range().start == second_pos)
        .ok_or("missing Python `second` ref")?;
    let awaitable_types = py_env.resolve_expr_types(&first_node, BracesLang::Python);
    let coroutine_types = py_env.resolve_expr_types(&second_node, BracesLang::Python);
    assert!(
        awaitable_types.iter().any(|t| t == "float"),
        "expected Python Awaitable[float] to unwrap -> float, got: {awaitable_types:?}"
    );
    assert!(
        coroutine_types.iter().any(|t| t == "float"),
        "expected Python Coroutine[None, None, float] to unwrap -> float, got: {coroutine_types:?}"
    );
    Ok(())
}

#[test]
fn cross_pkg_method_returns_disambiguate_and_literals_are_language_isolated() -> TestResult {
    let alpha_src = r"pub struct Client;
impl Client {
    pub fn quote(&self) -> f64 { 1.5 }
}
";
    let beta_src = r"pub struct Client;
impl Client {
    pub fn quote(&self) -> i64 { 100 }
}
";
    let mut ws_idx = WorkspaceTypeIndex::default();
    let alpha_root = AstGrep::new(alpha_src, BracesLang::Rust);
    let beta_root_def = AstGrep::new(beta_src, BracesLang::Rust);
    ws_idx.extend_from_ast_with_module(Some("alpha"), BracesLang::Rust, &alpha_root);
    ws_idx.extend_from_ast_with_module(Some("beta"), BracesLang::Rust, &beta_root_def);

    let use_beta = r"use crate::beta::Client;

pub fn check(c: Client) -> bool {
    let q = c.quote();
    q == 100
}
";
    let caller_root = AstGrep::new(use_beta, BracesLang::Rust);
    let caller_env = ScopedTypeEnv::build_with_index(BracesLang::Rust, &caller_root, Some(&ws_idx));
    let q_node = caller_root
        .root()
        .dfs()
        .find(|n| n.kind() == "identifier" && n.text() == "q" && n.range().start > 75)
        .ok_or("missing q node")?;
    let q_types = caller_env.resolve_expr_types(&q_node, BracesLang::Rust);
    assert!(
        q_types.iter().any(|t| t == "i64") && !q_types.iter().any(|t| t == "f64"),
        "import from beta::Client must disambiguate Client::quote -> i64 (not alpha's f64), got: {q_types:?}"
    );

    let py_lit_root = AstGrep::new("val = 1.5\n", BracesLang::Python);
    let py_lit_env = ScopedTypeEnv::build(BracesLang::Python, &py_lit_root);
    let float_node = py_lit_root
        .root()
        .dfs()
        .find(|n| n.kind() == "float")
        .ok_or("missing Python float literal")?;
    let py_lit_tys = py_lit_env.resolve_expr_types(&float_node, BracesLang::Python);
    assert!(
        py_lit_tys.iter().any(|t| t == "float")
            && !py_lit_tys.iter().any(|t| t == "f64" || t == "number"),
        "Python float literal must be language-isolated (no f64/number pollution), got: {py_lit_tys:?}"
    );

    let rs_lit_root = AstGrep::new("const X: f64 = 1.5;\n", BracesLang::Rust);
    let rs_lit_env = ScopedTypeEnv::build(BracesLang::Rust, &rs_lit_root);
    let rs_float_node = rs_lit_root
        .root()
        .dfs()
        .find(|n| n.kind() == "float_literal")
        .ok_or("missing Rust float_literal")?;
    let rs_lit_tys = rs_lit_env.resolve_expr_types(&rs_float_node, BracesLang::Rust);
    assert!(
        rs_lit_tys.iter().any(|t| t == "f64")
            && !rs_lit_tys.iter().any(|t| t == "float" || t == "number"),
        "Rust float literal must be language-isolated (no float/number pollution), got: {rs_lit_tys:?}"
    );
    Ok(())
}

// ============================================================================
// 5. Production Code Test Pollution Guard
// ============================================================================

#[test]
fn prod_test_pollution_guard_enforces_only_when_enabled_and_exempts_test_paths() {
    let rs_polluted = r"pub struct MockStore;
pub struct InMemoryRepo;
pub struct FakeClock;

impl MockStore {
    pub fn new_for_test() -> Self {
        Self
    }
}

#[test]
fn stray_prod_test() {}

#[cfg(test)]
mod inline_tests {
    #[test]
    fn inside_mod() {}
}
";
    let root = AstGrep::new(rs_polluted, BracesLang::Rust);

    let default_policy = EscapeHatchPolicy::default();
    let default_hits = scan_escape_hatches("src/service.rs", BracesLang::Rust, &root, &default_policy, None);
    assert!(
        !default_hits
            .iter()
            .any(|f| f.rule_id == "escape-prod-inline-test"
                || f.rule_id == "escape-prod-test-double"),
        "default policy must not report test pollution: {default_hits:#?}"
    );

    let strict_policy = EscapeHatchPolicy {
        forbid_inline_tests_and_mocks: Some(true),
        ..EscapeHatchPolicy::default()
    };
    let prod_hits = scan_escape_hatches("src/service.rs", BracesLang::Rust, &root, &strict_policy, None);
    let inline_tests: Vec<_> = prod_hits
        .iter()
        .filter(|f| f.rule_id == "escape-prod-inline-test")
        .collect();
    let test_doubles: Vec<_> = prod_hits
        .iter()
        .filter(|f| f.rule_id == "escape-prod-test-double")
        .collect();
    assert!(
        inline_tests.len() >= 2,
        "expected #[cfg(test)] and #[test] to trigger escape-prod-inline-test, got: {inline_tests:#?}"
    );
    assert!(
        test_doubles.len() >= 4,
        "expected MockStore, InMemoryRepo, FakeClock, new_for_test to trigger escape-prod-test-double, got: {test_doubles:#?}"
    );
    assert!(
        inline_tests
            .iter()
            .chain(test_doubles.iter())
            .all(|f| f.severity == Severity::Error && f.category == FindingCategory::EscapeHatch),
        "all test pollution findings must be Severity::Error EscapeHatch"
    );

    let test_path_hits =
        scan_escape_hatches("tests/service_test.rs", BracesLang::Rust, &root, &strict_policy, None);
    assert!(
        test_path_hits.is_empty(),
        "tests/ paths must not trigger production test-pollution findings: {test_path_hits:#?}"
    );
}

// ============================================================================
// 6. AST Codemod Hardening (`remove_imports`, Hygiene Shadowing, Rollback Report)
// ============================================================================

