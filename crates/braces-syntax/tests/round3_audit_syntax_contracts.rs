use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{
    BracesManifest, EscapeHatchPolicy, FindingCategory, RefinementDomainKind, RefinementFieldRule,
    ShapePolicy,
};
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    BracesLang, LoadedRuleSuite, ParsedSourceUnit, ScopedTypeEnv,
    load_rule_suite, scan_codebase_shape_with_env, scan_parsed_unit,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "braces-r3-syn-{prefix}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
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

fn scan_with_suite(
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

// ============================================================================
// P0-6: Codemod Lexical Scope Hygiene (Rust Lifetimes & Member -> Free Fn)
// ============================================================================

// ============================================================================
// P0-7: 11 Escape Hatch Bypasses Sealed
// ============================================================================

#[test]
fn p0_7_escape_hatches_catch_rust_turbofish_expect_and_kotlin_suppress_and_mock_object() {
    let strict = EscapeHatchPolicy {
        forbid_inline_tests_and_mocks: Some(true),
        ..EscapeHatchPolicy::default()
    };

    let rs_src = r#"pub fn run(o: Option<i32>, r: Result<i32, &str>) -> i32 {
    let a = Option::<i32>::unwrap(o);
    let b = Option::expect(Some(1), "m");
    let c = Result::expect(r, "m");
    a + b + c
}
"#;
    let rs_root = AstGrep::new(rs_src, BracesLang::Rust);
    let rs_hits = scan_escape_hatches("src/lib.rs", BracesLang::Rust, &rs_root, &strict, None);
    for line in [2, 3, 4] {
        assert!(
            rs_hits
                .iter()
                .any(|f| f.span.start_line == line && f.category == FindingCategory::EscapeHatch),
            "Rust turbofish unwrap / UFCS expect on line {line} must be caught: {rs_hits:#?}"
        );
    }

    let kt_src = r#"@file:Suppress("UNCHECKED_CAST")
package app

class Holder {
    @get:Suppress("DEPRECATION")
    val legacy: Int = 1
}

object MockRepository
"#;
    let kt_root = AstGrep::new(kt_src, BracesLang::Kotlin);
    let kt_hits = scan_escape_hatches("src/App.kt", BracesLang::Kotlin, &kt_root, &strict, None);
    assert!(
        kt_hits.iter().any(|f| f.span.start_line == 1),
        "Kotlin @file:Suppress must be caught: {kt_hits:#?}"
    );
    assert!(
        kt_hits.iter().any(|f| f.span.start_line == 5),
        "Kotlin @get:Suppress must be caught: {kt_hits:#?}"
    );
    assert!(
        kt_hits
            .iter()
            .any(|f| f.rule_id == "escape-prod-test-double" && f.span.start_line == 9),
        "Kotlin production `object MockRepository` must trigger escape-prod-test-double: {kt_hits:#?}"
    );
}

#[test]
fn p0_7_escape_hatches_catch_python_mid_comments_go_block_staticcheck_and_ts_casts() {
    let strict = EscapeHatchPolicy::default();

    let py_src = concat!(
        "a = 1  # note # noqa\n",
        "b = 2  # note # type: ignore[arg-type]\n",
        "c = 3  # flake8: noqa\n",
        "d = 4  # pylint: disable=too-many-arguments\n",
    );
    let py_root = AstGrep::new(py_src, BracesLang::Python);
    let py_hits = scan_escape_hatches("src/app.py", BracesLang::Python, &py_root, &strict, None);
    for line in [1, 2, 3, 4] {
        assert!(
            py_hits.iter().any(|f| f.span.start_line == line),
            "Python suppression on line {line} must be caught: {py_hits:#?}"
        );
    }

    let go_src = concat!(
        "package app\n",
        "func run() {\n",
        "    _ = 1 /*nolint:errcheck*/\n",
        "    _ = 2 //lint:ignore SA1019\n",
        "}\n",
    );
    let go_root = AstGrep::new(go_src, BracesLang::Go);
    let go_hits = scan_escape_hatches("pkg/app.go", BracesLang::Go, &go_root, &strict, None);
    for line in [3, 4] {
        assert!(
            go_hits.iter().any(|f| f.span.start_line == line),
            "Go suppression on line {line} must be caught: {go_hits:#?}"
        );
    }

    let ts_src = concat!(
        "interface User { id: string; }\n",
        "export function c1(x: unknown): User { return x as never as User; }\n",
        "export function c2(x: unknown): User { return <User><unknown>x; }\n",
    );
    let ts_root = AstGrep::new(ts_src, BracesLang::TypeScript);
    let ts_hits = scan_escape_hatches("src/cast.ts", BracesLang::TypeScript, &ts_root, &strict, None);
    for line in [2, 3] {
        assert!(
            ts_hits
                .iter()
                .any(|f| f.rule_id == "escape-ts-double-cast" && f.span.start_line == line),
            "TS double cast on line {line} must trigger escape-ts-double-cast: {ts_hits:#?}"
        );
    }
}

// ============================================================================
// P1-1: Shape & Newtype Refinement Hardening
// ============================================================================

#[test]
fn p1_1_kotlin_int_byte_unsigned_and_ts_bigint_recognized_as_primitives() {
    let policy = ShapePolicy::default();
    let seams = vec!["api".to_owned()];

    for (name, ty) in [
        ("packInt", "Int"),
        ("packByte", "Byte"),
        ("packUByte", "UByte"),
        ("packUShort", "UShort"),
    ] {
        let kt_src = format!("fun {name}(a: {ty}, b: {ty}, c: {ty}, d: {ty}): {ty} = a\n");
        let hits = run_shape("src/api.kt", BracesLang::Kotlin, &kt_src, &policy, &seams);
        assert!(
            hits.iter()
                .any(|f| f.rule_id == "shape-positional-primitive-clump"),
            "Kotlin `{ty}` must be recognized as primitive: {hits:#?}"
        );
    }

    let ts_clump = "export function sumBig(a: bigint, b: bigint, c: bigint, d: bigint): bigint { return a + b + c + d; }\n";
    let ts_hits = run_shape("src/api.ts", BracesLang::TypeScript, ts_clump, &policy, &seams);
    assert!(
        ts_hits
            .iter()
            .any(|f| f.rule_id == "shape-positional-primitive-clump"),
        "TS bigint must count as primitive: {ts_hits:#?}"
    );
}

#[test]
fn p1_1_qualified_unspaced_nullables_camel_case_monetary_and_compound_serde_default() {
    let policy = ShapePolicy::default();
    let seams = vec!["contracts".to_owned()];

    let rs_opt = r"pub struct QualifiedBag {
    pub a: std::option::Option<f64>,
    pub b: std::option::Option<f64>,
    pub c: std::option::Option<f64>,
    pub d: std::option::Option<f64>,
}
#[serde(default, deny_unknown_fields)]
pub struct CompoundExemptBag {
    pub a: std::option::Option<f64>,
    pub b: std::option::Option<f64>,
    pub c: std::option::Option<f64>,
    pub d: std::option::Option<f64>,
}
";
    let rs_opt_hits = run_shape("src/contracts.rs", BracesLang::Rust, rs_opt, &policy, &seams);
    assert!(rs_opt_hits.iter().any(|f| {
        f.rule_id == "shape-nullable-product-explosion" && f.message.contains("QualifiedBag")
    }));
    assert!(
        !rs_opt_hits
            .iter()
            .any(|f| f.message.contains("CompoundExemptBag")),
        "Rust #[serde(default, deny_unknown_fields)] must exempt optional bag: {rs_opt_hits:#?}"
    );

    let ts_unspaced = r"export interface UnspacedOrder {
    unitPrice: number|null;
    totalFee: number|null;
    orderAmount: number|null;
    accountBalance: number|null;
}
";
    let ts_unspaced_hits = run_shape(
        "src/contracts.ts",
        BracesLang::TypeScript,
        ts_unspaced,
        &policy,
        &seams,
    );
    assert!(
        ts_unspaced_hits
            .iter()
            .any(|f| f.rule_id == "shape-nullable-product-explosion"),
        "TS unspaced `number|null` must count as nullable: {ts_unspaced_hits:#?}"
    );
    assert!(
        ts_unspaced_hits
            .iter()
            .filter(|f| f.rule_id == "shape-unrefined-seam-primitive")
            .count()
            >= 4,
        "camelCase monetary fields (unitPrice/totalFee/orderAmount/accountBalance) must trigger refinement: {ts_unspaced_hits:#?}"
    );

    let py_opt = r"import typing
class PyBag:
    a: typing.Optional[float]
    b: typing.Optional[float]
    c: float|None
    d: float|None
";
    let py_hits = run_shape("src/contracts.py", BracesLang::Python, py_opt, &policy, &seams);
    assert!(
        py_hits
            .iter()
            .any(|f| f.rule_id == "shape-nullable-product-explosion"),
        "Python typing.Optional[float] and float|None must count as nullable: {py_hits:#?}"
    );

    let java_opt = r"public class JavaBag {
    public java.util.Optional<Double> a;
    public java.util.Optional<Double> b;
    public java.util.Optional<Double> c;
    public java.util.Optional<Double> d;
}
";
    let java_hits = run_shape(
        "src/contracts/JavaBag.java",
        BracesLang::Java,
        java_opt,
        &policy,
        &seams,
    );
    assert!(
        java_hits
            .iter()
            .any(|f| f.rule_id == "shape-nullable-product-explosion"),
        "Java java.util.Optional<Double> must count as nullable: {java_hits:#?}"
    );
}

#[test]
fn p1_1_kotlin_single_field_classes_and_python_newtype_trigger_leaky_unvalidated_newtype() {
    let policy = ShapePolicy {
        refinement_rules: vec![RefinementFieldRule {
            field: "price".to_owned(),
            domain: RefinementDomainKind::NonNegativeMonetary,
        }],
        ..ShapePolicy::default()
    };
    let seams = vec!["contracts".to_owned()];

    let kt_src = r"data class RawDataPrice(val cents: Int)
class RawClassPrice(val cents: Int)
class SafeClassPrice(val cents: Int) {
    init {
        require(cents >= 0)
    }
}

data class BadOrderA(val price: RawDataPrice)
data class BadOrderB(val price: RawClassPrice)
data class GoodOrder(val price: SafeClassPrice)
";
    let kt_hits = run_shape("src/contracts.kt", BracesLang::Kotlin, kt_src, &policy, &seams);
    for bad in ["RawDataPrice", "RawClassPrice"] {
        assert!(
            kt_hits.iter().any(|f| {
                f.rule_id == "shape-leaky-unvalidated-newtype" && f.message.contains(bad)
            }),
            "Kotlin unvalidated single-field class `{bad}` must trigger shape-leaky-unvalidated-newtype: {kt_hits:#?}"
        );
    }
    assert!(
        !kt_hits.iter().any(|f| f.message.contains("SafeClassPrice")),
        "Kotlin class with `init {{ require(...) }}` must pass: {kt_hits:#?}"
    );

    let py_src = r#"from typing import NewType
Price = NewType("Price", int)

class PyOrder:
    price: Price
"#;
    let py_hits = run_shape("src/contracts.py", BracesLang::Python, py_src, &policy, &seams);
    assert!(
        py_hits.iter().any(|f| {
            f.rule_id == "shape-leaky-unvalidated-newtype" && f.message.contains("Price")
        }),
        "Python NewType(\"Price\", int) must trigger shape-leaky-unvalidated-newtype: {py_hits:#?}"
    );
}

// ============================================================================
// P1-2: `shape-leaky-mutable-state` Precision (Kotlin Restricted Setter & TS Ctor Params)
// ============================================================================

#[test]
fn p1_2_kotlin_restricted_setters_exempt_and_ts_ctor_public_param_property_caught() {
    let policy = ShapePolicy::default();

    let kt_src = r"class EncapsulatedAccount {
    var balance: Long = 0L
        private set
    var auditCount: Long = 0L
        internal set
    var fee: Long = 0L
        protected set
    fun credit(n: Long) { balance += n }
    fun debit(n: Long) { balance -= n }
}

class LeakyAccount {
    var balance: Long = 0L
    fun credit(n: Long) { balance += n }
    fun debit(n: Long) { balance -= n }
}
";
    let kt_hits = run_shape("src/Account.kt", BracesLang::Kotlin, kt_src, &policy, &[]);
    assert!(
        !kt_hits
            .iter()
            .any(|f| f.rule_id == "shape-leaky-mutable-state"
                && f.message.contains("EncapsulatedAccount")),
        "Kotlin private/internal/protected set must exempt shape-leaky-mutable-state: {kt_hits:#?}"
    );
    assert!(
        kt_hits
            .iter()
            .any(|f| f.rule_id == "shape-leaky-mutable-state" && f.message.contains("LeakyAccount")),
        "Kotlin unrestricted public var must still trigger shape-leaky-mutable-state: {kt_hits:#?}"
    );

    let ts_src = r"export class MutableWallet {
    constructor(public balance: number) {}
    credit(n: number): void { this.balance += n; }
    debit(n: number): void { this.balance -= n; }
}

export class ReadonlyWallet {
    constructor(public readonly id: string) {}
    format(): string { return this.id; }
    len(): number { return this.id.length; }
}
";
    let ts_hits = run_shape("src/wallet.ts", BracesLang::TypeScript, ts_src, &policy, &[]);
    assert!(
        ts_hits.iter().any(|f| {
            f.rule_id == "shape-leaky-mutable-state" && f.message.contains("MutableWallet")
        }),
        "TS `constructor(public balance: number)` must trigger shape-leaky-mutable-state: {ts_hits:#?}"
    );
    assert!(
        !ts_hits
            .iter()
            .any(|f| f.rule_id == "shape-leaky-mutable-state"
                && f.message.contains("ReadonlyWallet")),
        "TS `constructor(public readonly id: string)` must not trigger shape-leaky-mutable-state: {ts_hits:#?}"
    );
}

// ============================================================================
// P1-3: Codemod `remove_imports` Kotlin `import_list` & Grouped Partial Trimming
// ============================================================================

// ============================================================================
// P1-4: Semantic Rule `imported_from` Hyphens / Dots / Version Suffixes
// ============================================================================

#[test]
fn p1_4_imported_from_supports_ts_hyphens_cjs_and_go_versioned_dotted_paths() -> TestResult {
    let tmp = TempDir::new("imported-from-r3")?;
    tmp.write(
        "rules/ts_lodash.yml",
        r#"id: ts-ban-lodash-merge
language: typescript
severity: error
message: "Disallow lodash-es merge"
description: "Counterexample: lodash-es merge mutates nested prototypes; use immutable spread."
rule:
  pattern: $FN($A, $B)
semantic:
  FN:
    imported_from: ["lodash-es"]
"#,
    )?;
    tmp.write(
        "rules/ts_date_utils.yml",
        r#"id: ts-ban-date-utils
language: typescript
severity: error
message: "Disallow legacy date-utils helper"
description: "Counterexample: ./date-utils uses ambient local timezone; inject explicit clock."
rule:
  pattern: $FN($X)
semantic:
  FN:
    imported_from: ["date-utils"]
"#,
    )?;
    tmp.write(
        "rules/go_yaml_v3.yml",
        r#"id: go-ban-yaml-unmarshal
language: go
severity: error
message: "Disallow yaml.v3 Unmarshal"
description: "Counterexample: yaml.v3 Unmarshal allows unknown keys; use strict Decoder."
rule:
  pattern: $PKG.Unmarshal($A, $B)
semantic:
  PKG:
    imported_from: ["gopkg.in/yaml.v3"]
"#,
    )?;
    tmp.write(
        "rules/go_pkg_v2.yml",
        r#"id: go-ban-my-pkg-v2
language: go
severity: error
message: "Disallow my-pkg/v2 Run"
description: "Counterexample: my-pkg/v2 Run bypasses context cancellation; use RunContext."
rule:
  pattern: $PKG.Run($X)
semantic:
  PKG:
    imported_from: ["github.com/my-org/my-pkg/v2"]
"#,
    )?;

    let mut manifest = BracesManifest::default();
    manifest.rules.use_builtin_packs = false;
    manifest.rules.dirs = vec!["rules".to_owned()];
    manifest.rules.test_dirs.clear();
    let suite = load_rule_suite(&tmp.path, &manifest)?;

    let ts_esm = "import { merge } from \"lodash-es\";\nimport { parseDate } from \"./date-utils\";\nexport function f(a: any, b: any) { parseDate(a); return merge(a, b); }\n";
    let ts_esm_hits = scan_with_suite("src/esm.ts", BracesLang::TypeScript, ts_esm, &suite);
    assert!(
        ts_esm_hits.iter().any(|f| f.rule_id == "ts-ban-lodash-merge"),
        "TS lodash-es import must match imported_from: {ts_esm_hits:#?}"
    );
    assert!(
        ts_esm_hits.iter().any(|f| f.rule_id == "ts-ban-date-utils"),
        "TS ./date-utils import must match imported_from: {ts_esm_hits:#?}"
    );

    let ts_cjs = "import parseDate = require(\"./date-utils\");\nexport function g(a: string) { return parseDate(a); }\n";
    let ts_cjs_hits = scan_with_suite("src/cjs.ts", BracesLang::TypeScript, ts_cjs, &suite);
    assert!(
        ts_cjs_hits.iter().any(|f| f.rule_id == "ts-ban-date-utils"),
        "TS CommonJS `import x = require(\"./date-utils\")` must match imported_from: {ts_cjs_hits:#?}"
    );

    let go_src = r#"package svc
import (
    "gopkg.in/yaml.v3"
    mypkg "github.com/my-org/my-pkg/v2"
)
func handle(raw []byte, out any) {
    _ = yaml.Unmarshal(raw, out)
    _ = mypkg.Run(raw)
}
"#;
    let go_hits = scan_with_suite("pkg/svc.go", BracesLang::Go, go_src, &suite);
    assert!(
        go_hits.iter().any(|f| f.rule_id == "go-ban-yaml-unmarshal"),
        "Go gopkg.in/yaml.v3 must match imported_from: {go_hits:#?}"
    );
    assert!(
        go_hits.iter().any(|f| f.rule_id == "go-ban-my-pkg-v2"),
        "Go github.com/my-org/my-pkg/v2 must match imported_from: {go_hits:#?}"
    );
    Ok(())
}

// ============================================================================
// P1-5: Expression Type Inference Strips Rust Lifetimes on Struct Borrow Receivers
// ============================================================================

#[test]
fn p1_5_rust_lifetime_borrowed_struct_receiver_field_triggers_float_equality_rule() -> TestResult {
    let suite = builtin_suite()?;
    let rs_src = r"pub struct Order {
    pub price: f64,
}

pub fn check<'a>(o: &'a Order) -> bool {
    o.price == 1.0
}
";
    let hits = scan_with_suite("src/order.rs", BracesLang::Rust, rs_src, &suite);
    assert!(
        hits.iter().any(|f| f.rule_id == "rs-no-float-equality"),
        "fn check<'a>(o: &'a Order) field `o.price == 1.0` must trigger rs-no-float-equality: {hits:#?}"
    );
    Ok(())
}
