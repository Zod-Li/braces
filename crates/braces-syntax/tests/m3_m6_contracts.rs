use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{
    BracesManifest, EntropyLimits, RefinementDomainKind, RefinementFieldRule, ShapePolicy,
};
use braces_syntax::entropy::analyze_file_entropy;
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, WorkspaceTypeIndex,
    load_rule_suite, scan_codebase_shape_with_env, scan_parsed_unit,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "braces-m3m6-syn-{prefix}-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn write(&self, rel: &str, content: &str) -> Result<(), std::io::Error> {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(full, content)
    }

}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn scan_shape(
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

fn build_refinement_policy() -> ShapePolicy {
    ShapePolicy {
        refinement_rules: vec![
            RefinementFieldRule {
                field: "price".to_owned(),
                domain: RefinementDomainKind::NonNegativeMonetary,
            },
            RefinementFieldRule {
                field: "fee".to_owned(),
                domain: RefinementDomainKind::NonNegativeMonetary,
            },
            RefinementFieldRule {
                field: "pnl".to_owned(),
                domain: RefinementDomainKind::SignedMonetary,
            },
            RefinementFieldRule {
                field: "order_id".to_owned(),
                domain: RefinementDomainKind::DomainNewtype,
            },
            RefinementFieldRule {
                field: "account_id".to_owned(),
                domain: RefinementDomainKind::DomainNewtype,
            },
        ],
        ..ShapePolicy::default()
    }
}

#[test]
fn m4_c3_refined_newtype_catches_aliases_pub_fields_binary_float_and_wide_deserialize() {
    let seams = vec!["api".to_owned(), "contracts".to_owned(), "lib".to_owned()];
    let policy = build_refinement_policy();

    // Positive 1: Rust transparent type alias `pub type Price = f64;`
    let rust_alias = "pub type Price = f64;\npub struct Quote { pub price: Price }\n";
    let f_alias = scan_shape("src/api/quote.rs", BracesLang::Rust, rust_alias, &policy, &seams);
    assert!(
        f_alias
            .iter()
            .any(|f| f.rule_id == "shape-unrefined-seam-primitive" && f.message.contains("price")),
        "transparent alias `pub type Price = f64` must be rejected: {f_alias:#?}"
    );

    // Positive 2: Go transparent alias `type Price = float64`
    let go_alias = "package api\ntype Price = float64\ntype Quote struct { Price Price }\n";
    let f_go = scan_shape("pkg/api/quote.go", BracesLang::Go, go_alias, &policy, &seams);
    assert!(
        f_go.iter()
            .any(|f| f.rule_id == "shape-unrefined-seam-primitive"),
        "Go `type Price = float64` transparent alias must be rejected: {f_go:#?}"
    );

    // Positive 3: `pub struct Fee(pub f64)` & `pub struct Price(f64)`
    let rust_leaky =
        "pub struct Fee(pub f64);\npub struct Price(f64);\npub struct Invoice { pub fee: Fee, pub price: Price }\n";
    let f_leaky = scan_shape("src/api/inv.rs", BracesLang::Rust, rust_leaky, &policy, &seams);
    assert!(
        f_leaky
            .iter()
            .any(|f| f.rule_id == "shape-leaky-unvalidated-newtype" && f.message.contains("Fee")),
        "`pub struct Fee(pub f64)` must trigger shape-leaky-unvalidated-newtype: {f_leaky:#?}"
    );
    assert!(
        f_leaky
            .iter()
            .any(|f| f.rule_id == "shape-unrefined-seam-primitive" && f.message.contains("Price")),
        "binary float monetary `pub struct Price(f64)` must trigger shape-unrefined-seam-primitive: {f_leaky:#?}"
    );

    // Positive 4: unvalidated `#[derive(Deserialize)]` over wide domain
    let rust_wide_de = r"
use serde::Deserialize;
#[derive(Deserialize)]
pub struct Price(Decimal);
#[derive(Deserialize)]
pub struct OrderId(u64);
pub struct Fill { pub price: Price, pub order_id: OrderId }
";
    let f_wide = scan_shape("src/api/fill.rs", BracesLang::Rust, rust_wide_de, &policy, &seams);
    assert!(
        f_wide
            .iter()
            .any(|f| f.rule_id == "shape-leaky-unvalidated-newtype" && f.message.contains("Price")),
        "unvalidated `#[derive(Deserialize)] pub struct Price(Decimal)` must trigger: {f_wide:#?}"
    );
    assert!(
        f_wide
            .iter()
            .any(|f| f.rule_id == "shape-leaky-unvalidated-newtype" && f.message.contains("OrderId")),
        "unvalidated `#[derive(Deserialize)] pub struct OrderId(u64)` must trigger: {f_wide:#?}"
    );
}

#[test]
fn m4_c3_refined_newtype_zero_fp_for_whitelisted_and_signed_monetary() {
    let seams = vec!["api".to_owned(), "contracts".to_owned(), "lib".to_owned()];
    let policy = build_refinement_policy();

    let rust_safe = r"
use serde::Deserialize;
#[derive(Deserialize)]
pub struct OrderId(NonZeroU64);
#[derive(Deserialize)]
pub struct AccountId(Uuid);
#[derive(Deserialize)]
pub struct PnL(Decimal);
pub struct SafeFill {
    pub order_id: OrderId,
    pub account_id: AccountId,
    pub pnl: PnL,
}
";
    let f_safe = scan_shape("src/api/safe.rs", BracesLang::Rust, rust_safe, &policy, &seams);
    let refinement_fps: Vec<_> = f_safe
        .iter()
        .filter(|f| {
            matches!(
                f.rule_id.as_str(),
                "shape-unrefined-seam-primitive" | "shape-leaky-unvalidated-newtype"
            )
        })
        .collect();
    assert!(
        refinement_fps.is_empty(),
        "whitelisted/tight newtypes must have zero FP, got: {refinement_fps:#?}"
    );
}

#[test]
fn m4_c3_sum_types_measure_ts_union_and_rust_enum_variants_independently() {
    let seams = vec!["api".to_owned()];
    let policy = ShapePolicy::default();

    // TS product type with 4 booleans -> flagged
    let ts_bad = r"
export type BadFlags = {
  isOpen: boolean;
  isSettled: boolean;
  isCancelled: boolean;
  isExpired: boolean;
};
";
    let ts_bad_findings = scan_shape("src/order.ts", BracesLang::TypeScript, ts_bad, &policy, &seams);
    assert!(
        ts_bad_findings
            .iter()
            .any(|f| f.rule_id == "shape-boolean-state-explosion"),
        "TS export type product with 4 booleans must trigger: {ts_bad_findings:#?}"
    );

    // TS discriminated union with 1 boolean per branch (4 branches total) -> zero FP
    let ts_good = r"
export type GoodOrderState =
  | { kind: 'pending'; isManual: boolean }
  | { kind: 'active'; isPartial: boolean }
  | { kind: 'filled'; isMaker: boolean }
  | { kind: 'cancelled'; isUserInitiated: boolean };
";
    let ts_good_findings =
        scan_shape("src/state.ts", BracesLang::TypeScript, ts_good, &policy, &seams);
    assert!(
        !ts_good_findings
            .iter()
            .any(|f| f.rule_id == "shape-boolean-state-explosion"),
        "TS discriminated union with 1 bool per branch must have zero FP: {ts_good_findings:#?}"
    );

    // Rust enum with 4 variants each having 1 bool -> zero FP
    let rust_good = r"
pub enum OrderEvent {
    Created { is_manual: bool },
    Matched { is_maker: bool },
    Settled { is_instant: bool },
    Closed { is_timeout: bool },
}
";
    let rust_good_findings = scan_shape("src/event.rs", BracesLang::Rust, rust_good, &policy, &seams);
    assert!(
        !rust_good_findings
            .iter()
            .any(|f| f.rule_id == "shape-boolean-state-explosion"),
        "Rust enum with 4 variants of 1 bool each must have zero FP: {rust_good_findings:#?}"
    );

    // Rust enum with a single variant having 4 bools -> flagged
    let rust_bad = r"
pub enum BadEvent {
    Loaded { a: bool, b: bool, c: bool, d: bool },
}
";
    let rust_bad_findings =
        scan_shape("src/bad_event.rs", BracesLang::Rust, rust_bad, &policy, &seams);
    assert!(
        rust_bad_findings
            .iter()
            .any(|f| f.rule_id == "shape-boolean-state-explosion"),
        "Rust single enum variant with 4 bools must trigger: {rust_bad_findings:#?}"
    );
}

#[test]
fn m5_shallow_wrapper_control_flow_precision() -> TestResult {
    let limits = EntropyLimits::default();

    let rust_src = r"
pub fn bad_passthrough(a: i32, b: i32) -> i32 {
    let r = core_compute(a, b);
    r
}

pub fn safe_with_try(a: i32, b: i32) -> Result<i32, String> {
    let v = core_try(a, b)?;
    Ok(v)
}

pub fn safe_with_lock(mu: &std::sync::Mutex<i32>, a: i32, b: i32) -> i32 {
    let _guard = mu.lock();
    core_compute(a, b)
}

pub fn safe_arg_transform(a: &str, b: i64) -> i64 {
    core_apply(sanitize(a), Money::from(b))
}

pub trait Executor {
    fn exec(&self, a: i32, b: i32) -> i32;
}

pub struct Runner;
impl Executor for Runner {
    fn exec(&self, a: i32, b: i32) -> i32 {
        core_compute(a, b)
    }
}
";
    let root = AstGrep::new(rust_src, BracesLang::Rust);
    let rep = analyze_file_entropy("src/service.rs", BracesLang::Rust, rust_src, &root, &limits)
        .ok_or("expected entropy report for Rust file")?;

    let is_shallow = |name: &str| -> bool {
        rep.functions
            .iter()
            .find(|f| f.qualname == name || f.qualname.ends_with(&format!("::{name}")))
            .is_some_and(|f| f.is_shallow_wrapper)
    };
    assert!(
        is_shallow("bad_passthrough"),
        "2-line passthrough wrapper `let r = core(a, b); r` must be flagged shallow: {:#?}",
        rep.functions
    );
    assert!(!is_shallow("safe_with_try"), "wrapper using `?` must not be flagged shallow");
    assert!(!is_shallow("safe_with_lock"), "wrapper acquiring a lock must not be flagged shallow");
    assert!(!is_shallow("safe_arg_transform"), "wrapper transforming args must not be flagged shallow");
    assert!(!is_shallow("exec"), "Trait impl method must not be flagged shallow");
    Ok(())
}

#[test]
fn m5_leaky_mutable_state_vs_immutable_value_record() {
    let policy = ShapePolicy::default();
    let seams = vec!["api".to_owned()];

    let leaky_ts = r"
export class AccountLedger {
  public balance: number = 0;
  deposit(amount: number): void { this.balance += amount; }
  withdraw(amount: number): void { this.balance -= amount; }
}
";
    let ts_leaky_hits =
        scan_shape("src/ledger.ts", BracesLang::TypeScript, leaky_ts, &policy, &seams);
    assert!(
        ts_leaky_hits
            .iter()
            .any(|f| f.rule_id == "shape-leaky-mutable-state"),
        "TS class with business methods and mutable public field must trigger: {ts_leaky_hits:#?}"
    );

    let leaky_rust = r"
pub struct Vault {
    pub cash: std::sync::Mutex<i64>,
}
impl Vault {
    pub fn credit(&self, x: i64) { let _ = x; }
    pub fn debit(&self, x: i64) { let _ = x; }
}
";
    let rust_leaky_hits = scan_shape("src/vault.rs", BracesLang::Rust, leaky_rust, &policy, &seams);
    assert!(
        rust_leaky_hits
            .iter()
            .any(|f| f.rule_id == "shape-leaky-mutable-state"),
        "Rust struct with >=2 business methods and pub Mutex must trigger: {rust_leaky_hits:#?}"
    );

    let safe_value_ts = r"
export class MoneyValue {
  public readonly amount: number = 0;
  public readonly currency: string = 'USD';
  format(): string { return `${this.amount} ${this.currency}`; }
  isZero(): boolean { return this.amount === 0; }
}
";
    let ts_safe_hits = scan_shape(
        "src/money.ts",
        BracesLang::TypeScript,
        safe_value_ts,
        &policy,
        &seams,
    );
    assert!(
        !ts_safe_hits
            .iter()
            .any(|f| f.rule_id == "shape-leaky-mutable-state"),
        "immutable readonly value record must not trigger: {ts_safe_hits:#?}"
    );

    let safe_value_rust = "pub struct Point { pub x: i64, pub y: i64 }\n";
    let rust_safe_hits =
        scan_shape("src/point.rs", BracesLang::Rust, safe_value_rust, &policy, &seams);
    assert!(
        !rust_safe_hits
            .iter()
            .any(|f| f.rule_id == "shape-leaky-mutable-state"),
        "pure data Value Record struct must not trigger: {rust_safe_hits:#?}"
    );
}

#[test]
fn m3_scoped_type_env_infers_binary_ops_destruct_iter_sum_endomorphic_and_isolates_nested_classes()
-> TestResult {
    let tmp = TempDir::new("m3-infer")?;
    tmp.write(
        "rules/float_eq.yml",
        r#"id: rs-float-eq
language: rust
severity: error
message: "Disallow direct float equality"
rule:
  pattern: $A == $B
semantic:
  A:
    type_matches: [f32, f64]
"#,
    )?;

    let mut manifest = BracesManifest::default();
    manifest.rules.dirs = vec!["rules".to_owned()];
    let suite = load_rule_suite(&tmp.path, &manifest)?;

    let rust_src = r"
fn pair() -> (f64, f64) { (1.0, 2.0) }
fn opt_pair() -> Option<(f64, f64)> { Some((1.0, 2.0)) }
fn opt_f64() -> Option<f64> { Some(1.0) }

pub fn check_all(x: f64, y: f64, vals: Vec<f64>) -> bool {
    let zero = 0.0_f64;
    let diff = x - y;
    let c1 = diff == zero;

    let (a, _b) = pair();
    let c2 = a == 0.0;

    let mut c3 = false;
    if let Some((p, q)) = opt_pair() {
        c3 = p == q;
    }

    let mut c3b = false;
    if let (Some(u), Some(v)) = (opt_f64(), opt_f64()) {
        c3b = u == v;
    }

    let total = vals.iter().sum();
    let c4 = total == 0.0;

    let c5 = 0.0_f64.abs() == 0.0;

    c1 && c2 && c3 && c3b && c4 && c5
}
";
    let root = AstGrep::new(rust_src, BracesLang::Rust);
    let mut idx = WorkspaceTypeIndex::default();
    idx.extend_from_ast_with_module(None, BracesLang::Rust, &root);
    let env = ScopedTypeEnv::build_with_index(BracesLang::Rust, &root, Some(&idx));
    let unit = ParsedSourceUnit {
        rel_path: "src/math.rs",
        lang: BracesLang::Rust,
        source: rust_src,
        root: &root,
        type_env: &env,
    };
    let out = scan_parsed_unit(&unit, &manifest, &suite);
    let float_hits: Vec<_> = out
        .findings
        .iter()
        .filter(|f| f.rule_id == "rs-float-eq")
        .collect();
    assert_eq!(
        float_hits.len(),
        6,
        "expected all 6 inferred float comparisons (binary op, tuple let, if-let Some tuple, if-let tuple of Some, Iterator::sum, 0.0_f64.abs()) to fire, got: {float_hits:#?}"
    );

    // Nested class fields must NOT pollute outer class type_fields.
    let java_src = r"
public class Outer {
    public int outerVal;
    public static class Inner {
        public double innerSecret;
    }
}
";
    let jroot = AstGrep::new(java_src, BracesLang::Java);
    let mut jidx = WorkspaceTypeIndex::default();
    jidx.extend_from_ast_with_module(None, BracesLang::Java, &jroot);
    let outer_fields = jidx.type_fields.get("Outer");
    assert!(
        outer_fields.is_some_and(|m| m.contains_key("outerVal") && !m.contains_key("innerSecret")),
        "nested Inner class field must not pollute Outer class fields: {:#?}",
        jidx.type_fields
    );
    let inner_fields = jidx.type_fields.get("Inner");
    assert!(
        inner_fields.is_some_and(|m| m.contains_key("innerSecret")),
        "Inner class must retain its own field: {:#?}",
        jidx.type_fields
    );

    Ok(())
}

#[test]
fn m6_imported_from_predicate_avoids_cross_module_false_positives() -> TestResult {
    let tmp = TempDir::new("m6-imported-from")?;
    tmp.write(
        "rules/imported_clock.yml",
        r#"id: py-legacy-clock
language: python
severity: error
message: "Disallow legacy_time.now"
rule:
  pattern: $FN()
semantic:
  FN:
    imported_from: [legacy_time]
"#,
    )?;
    let mut rule_manifest = BracesManifest::default();
    rule_manifest.rules.dirs = vec!["rules".to_owned()];
    let suite = load_rule_suite(&tmp.path, &rule_manifest)?;

    let bad_py = "from legacy_time import now\nx = now()\n";
    let bad_root = AstGrep::new(bad_py, BracesLang::Python);
    let bad_env = ScopedTypeEnv::build(BracesLang::Python, &bad_root);
    let bad_out = scan_parsed_unit(
        &ParsedSourceUnit {
            rel_path: "src/bad.py",
            lang: BracesLang::Python,
            source: bad_py,
            root: &bad_root,
            type_env: &bad_env,
        },
        &rule_manifest,
        &suite,
    );
    assert!(
        bad_out.findings.iter().any(|f| f.rule_id == "py-legacy-clock"),
        "call imported from `legacy_time` must match `imported_from` predicate: {:#?}",
        bad_out.findings
    );

    let safe_py = "from safe_time import now\nx = now()\n";
    let safe_root = AstGrep::new(safe_py, BracesLang::Python);
    let safe_env = ScopedTypeEnv::build(BracesLang::Python, &safe_root);
    let safe_out = scan_parsed_unit(
        &ParsedSourceUnit {
            rel_path: "src/safe.py",
            lang: BracesLang::Python,
            source: safe_py,
            root: &safe_root,
            type_env: &safe_env,
        },
        &rule_manifest,
        &suite,
    );
    assert!(
        !safe_out.findings.iter().any(|f| f.rule_id == "py-legacy-clock"),
        "same-named call imported from `safe_time` must NOT match `imported_from: [legacy_time]`: {:#?}",
        safe_out.findings
    );

    Ok(())
}
