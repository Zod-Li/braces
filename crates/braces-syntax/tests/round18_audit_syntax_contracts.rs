use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{
    BracesManifest, EntropyLimits, RefinementDomainKind, RefinementFieldRule, ShapePolicy,
};
use braces_syntax::entropy::analyze_file_entropy;
use braces_syntax::type_infer::module_stem_from_path;
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, WorkspaceTypeIndex,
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
            "braces-r18-syn-{prefix}-{}-{seq}",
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

fn manifest_with_rules(dir: &str) -> BracesManifest {
    let mut manifest = BracesManifest::default();
    manifest.rules.use_builtin_packs = false;
    manifest.rules.dirs = vec![dir.to_owned()];
    manifest
}

// ============================================================================
// 1d. Rust path-qualified smart pointers & spaceless lifetimes in `type_matches`
// ============================================================================

#[test]
fn round18_audit_rust_smart_pointer_semantic_rule_type_matches() -> TestResult {
    let tmp = TempDir::new("rs-smart-ptr")?;
    tmp.write(
        "rules/rs_charge_float.yml",
        r#"id: rs-no-float-charge
language: rust
severity: error
message: "Disallow float amount in charge()"
rule:
  pattern: charge($AMT)
semantic:
  AMT:
    type_matches: [f64, f32]
"#,
    )?;
    let manifest = manifest_with_rules("rules");
    let suite = load_rule_suite(&tmp.path, &manifest)?;
    let rs_src = concat!(
        "use std::sync::MutexGuard;\n",
        "pub struct Order { pub price: f64, pub cents: i64 }\n",
        "impl Order { pub fn get_price(&self) -> f64 { self.price } }\n",
        "fn charge<T>(_v: T) {}\n",
        "pub fn f_arc(o: std::sync::Arc<Order>) { charge(o.price); charge(o.get_price()); charge(o.cents); }\n",
        "pub fn f_guard(o: MutexGuard<'_,Order>) { charge(o.price); charge(o.get_price()); }\n",
        "pub fn f_cow(o: std::borrow::Cow<'_, Order>) { charge(o.price); charge(o.get_price()); }\n",
        "pub fn f_box(o: alloc::boxed::Box<Order>) { charge(o.price); charge(o.get_price()); }\n",
    );
    let root = AstGrep::new(rs_src, BracesLang::Rust);
    let env = ScopedTypeEnv::build(BracesLang::Rust, &root);
    let unit = ParsedSourceUnit {
        rel_path: "src/billing.rs",
        lang: BracesLang::Rust,
        source: rs_src,
        root: &root,
        type_env: &env,
    };
    let out = scan_parsed_unit(&unit, &manifest, &suite);
    let float_hits: Vec<_> = out
        .findings
        .iter()
        .filter(|f| f.rule_id == "rs-no-float-charge")
        .collect();
    assert_eq!(
        float_hits.len(),
        8,
        "all 8 smart-pointer o.price / o.get_price() calls must hit (and o.cents must not): {float_hits:#?}"
    );
    Ok(())
}

// ============================================================================
// 3a & 3b. Kotlin call/member chains, safe-call, extensions & named args (Kt/Py)
// ============================================================================

#[test]
fn round18_audit_kotlin_call_member_chain_and_safe_call_type_infer() -> TestResult {
    let tmp = TempDir::new("kt-chains")?;
    tmp.write(
        "rules/kt_charge_float.yml",
        r#"id: kt-no-float-charge
language: kotlin
severity: error
message: "Disallow floating-point charge"
rule:
  pattern: charge($AMT)
semantic:
  AMT:
    type_matches: [Double, Float]
"#,
    )?;
    let manifest = manifest_with_rules("rules");
    let suite = load_rule_suite(&tmp.path, &manifest)?;

    let models_kt = concat!(
        "package billing\n",
        "class Order(val price: Double) {\n",
        "    fun getPrice(): Double = price\n",
        "    fun process(): Double = price\n",
        "}\n",
        "class OrderService {\n",
        "    fun getOrder(): Order = Order(1.5)\n",
        "    fun findOrder(): Order? = Order(2.5)\n",
        "}\n",
        "fun String.toPrice(): Double = 9.9\n",
        "fun String.toOrder(): Order = Order(3.5)\n",
        "fun abs(x: Double): Double = x\n",
    );
    let caller_kt = concat!(
        "package app\n",
        "import billing.*\n",
        "fun charge(v: Any?) {}\n",
        "fun run() {\n",
        "    val svc = OrderService()\n",
        "    val o1 = svc.getOrder()\n",
        "    charge(o1.price)\n",
        "    charge(o1.getPrice())\n",
        "    charge(svc.getOrder().price)\n",
        "    charge(\"abc\".toPrice())\n",
        "    val o2 = \"abc\".toOrder()\n",
        "    charge(o2.process())\n",
        "    val opt = svc.findOrder()\n",
        "    charge(opt?.price)\n",
        "    charge(abs(x = o1.price))\n",
        "    charge(42L)\n",
        "}\n",
    );

    let mut idx = WorkspaceTypeIndex::default();
    let models_root = AstGrep::new(models_kt, BracesLang::Kotlin);
    idx.extend_from_ast_with_module(
        module_stem_from_path("src/Models.kt").as_deref(),
        BracesLang::Kotlin,
        &models_root,
    );
    let caller_root = AstGrep::new(caller_kt, BracesLang::Kotlin);
    idx.extend_from_ast_with_module(
        module_stem_from_path("src/Caller.kt").as_deref(),
        BracesLang::Kotlin,
        &caller_root,
    );
    let env = ScopedTypeEnv::build_with_index(BracesLang::Kotlin, &caller_root, Some(&idx));
    let unit = ParsedSourceUnit {
        rel_path: "src/Caller.kt",
        lang: BracesLang::Kotlin,
        source: caller_kt,
        root: &caller_root,
        type_env: &env,
    };
    let out = scan_parsed_unit(&unit, &manifest, &suite);
    let float_hits: Vec<_> = out
        .findings
        .iter()
        .filter(|f| f.rule_id == "kt-no-float-charge")
        .collect();
    assert_eq!(
        float_hits.len(),
        7,
        "all 7 Kotlin double-typed charge() calls must hit and charge(42L) must not: {float_hits:#?}"
    );
    Ok(())
}

#[test]
fn round18_audit_kotlin_named_arg_unwrapping() -> TestResult {
    let tmp = TempDir::new("kt-named-arg-unwrap")?;
    tmp.write(
        "rules/kt_named.yml",
        r#"id: kt-named-type-and-import
language: kotlin
severity: error
message: "Disallow unsafe float"
rule:
  pattern: submit($ARG)
semantic:
  ARG:
    type_matches: [Double]
"#,
    )?;
    tmp.write(
        "rules/kt_named_import.yml",
        r#"id: kt-named-import
language: kotlin
severity: error
message: "Disallow legacy provider arg"
rule:
  pattern: register($ARG)
semantic:
  ARG:
    imported_from: ["com.legacy.provider"]
"#,
    )?;
    let manifest = manifest_with_rules("rules");
    let suite = load_rule_suite(&tmp.path, &manifest)?;

    let kt_src = concat!(
        "import com.legacy.provider.legacyMaker\n",
        "fun run(amt: Double, ok: Long) {\n",
        "    submit(amount = amt)\n",
        "    submit(amount = ok)\n",
        "    register(factory = legacyMaker)\n",
        "}\n",
    );
    let kt_root = AstGrep::new(kt_src, BracesLang::Kotlin);
    let kt_env = ScopedTypeEnv::build(BracesLang::Kotlin, &kt_root);
    let kt_out = scan_parsed_unit(
        &ParsedSourceUnit {
            rel_path: "src/App.kt",
            lang: BracesLang::Kotlin,
            source: kt_src,
            root: &kt_root,
            type_env: &kt_env,
        },
        &manifest,
        &suite,
    );
    assert_eq!(
        kt_out
            .findings
            .iter()
            .filter(|f| f.rule_id == "kt-named-type-and-import")
            .count(),
        1,
        "Kotlin named value_argument must unwrap `amt: Double` (and skip `ok: Long`): {:#?}",
        kt_out.findings
    );
    assert_eq!(
        kt_out
            .findings
            .iter()
            .filter(|f| f.rule_id == "kt-named-import")
            .count(),
        1,
        "Kotlin named value_argument must unwrap imported_from value: {:#?}",
        kt_out.findings
    );
    Ok(())
}

#[test]
fn round18_audit_python_keyword_arg_unwrapping() -> TestResult {
    let tmp = TempDir::new("py-kwarg-unwrap")?;
    tmp.write(
        "rules/py_named_type.yml",
        r#"id: py-kwarg-type
language: python
severity: error
message: "Disallow float kwarg"
rule:
  pattern: submit($ARG)
semantic:
  ARG:
    type_matches: [float]
"#,
    )?;
    tmp.write(
        "rules/py_named_import.yml",
        r#"id: py-kwarg-import
language: python
severity: error
message: "Disallow legacy kwarg import"
rule:
  pattern: register($ARG)
semantic:
  ARG:
    imported_from: ["legacy_pkg"]
"#,
    )?;
    let manifest = manifest_with_rules("rules");
    let suite = load_rule_suite(&tmp.path, &manifest)?;

    let py_src = concat!(
        "from legacy_pkg import legacy_maker\n",
        "def run(amt: float, ok: int):\n",
        "    submit(amount=amt)\n",
        "    submit(amount=ok)\n",
        "    register(factory=legacy_maker)\n",
    );
    let py_root = AstGrep::new(py_src, BracesLang::Python);
    let py_env = ScopedTypeEnv::build(BracesLang::Python, &py_root);
    let py_out = scan_parsed_unit(
        &ParsedSourceUnit {
            rel_path: "src/app.py",
            lang: BracesLang::Python,
            source: py_src,
            root: &py_root,
            type_env: &py_env,
        },
        &manifest,
        &suite,
    );
    assert_eq!(
        py_out
            .findings
            .iter()
            .filter(|f| f.rule_id == "py-kwarg-type")
            .count(),
        1,
        "Python keyword_argument must unwrap `amt: float` (and skip `ok: int`): {:#?}",
        py_out.findings
    );
    assert_eq!(
        py_out
            .findings
            .iter()
            .filter(|f| f.rule_id == "py-kwarg-import")
            .count(),
        1,
        "Python keyword_argument must unwrap imported_from value: {:#?}",
        py_out.findings
    );
    Ok(())
}

// ============================================================================
// 5. Kotlin `value class` with parameterized annotation on `private constructor`
// ============================================================================

#[test]
fn round18_audit_kotlin_value_class_annotated_private_ctor() {
    let kt_src = concat!(
        "package api\n\n",
        "@JvmInline\n",
        "value class Price @Deprecated(\"Use of()\") private constructor(val cents: Long)\n\n",
        "@JvmInline\n",
        "value class BadPrice @Deprecated(\"still public\") constructor(val cents: Long)\n\n",
        "data class SafeOrder(val price: Price)\n",
        "data class LeakyOrder(val price: BadPrice)\n",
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
        !hits
            .iter()
            .any(|f| f.rule_id == "shape-leaky-unvalidated-newtype" && f.message.contains("`Price`")),
        "annotated private constructor on value class Price must NOT false-positive: {hits:#?}"
    );
    assert!(
        hits.iter().any(|f| {
            f.rule_id == "shape-leaky-unvalidated-newtype" && f.message.contains("BadPrice")
        }),
        "annotated public constructor on value class BadPrice without init must trigger: {hits:#?}"
    );
}

// ============================================================================
// 6. Go struct literal key `Config{client: 42}` in codemod same-name migration
// ============================================================================

// ============================================================================
// 8. Kotlin shallow wrapper detection (`enforce_shallow_wrappers = true`)
// ============================================================================

#[test]
fn round18_audit_kotlin_shallow_wrappers() -> TestResult {
    let kt_src = concat!(
        "package svc\n\n",
        "fun purePos(a: Int, b: Int, c: Int): Int {\n",
        "    return target(a, b, c)\n",
        "}\n\n",
        "fun pureNamed(a: Int, b: Int, c: Int): Int {\n",
        "    return target(x = a, y = b, z = c)\n",
        "}\n\n",
        "fun pureExpr(a: Int, b: Int, c: Int): Int = target(a, b, c)\n\n",
        "fun transformedNamed(x: Int, y: Int, z: Int): Int {\n",
        "    return target(x = compute(x), y = compute(y), z = z)\n",
        "}\n\n",
        "fun withTx(a: Int, b: Int, c: Int): Int {\n",
        "    return db.transaction { target(a, b, c) }\n",
        "}\n\n",
        "fun withDefault(a: Int = compute(1)): Int = target(a)\n",
    );
    let limits = EntropyLimits {
        enforce_shallow_wrappers: true,
        ..EntropyLimits::default()
    };
    let root = AstGrep::new(kt_src, BracesLang::Kotlin);
    let rep = analyze_file_entropy("src/svc.kt", BracesLang::Kotlin, kt_src, &root, &limits)
        .ok_or("expected Kotlin entropy report")?;

    for shallow_line in [3_u32, 7, 11] {
        assert!(
            rep.functions
                .iter()
                .any(|f| f.start_line == shallow_line && f.is_shallow_wrapper),
            "Kotlin shallow wrapper on line {shallow_line} must be flagged: {rep:#?}"
        );
    }
    for deep_line in [13_u32, 17, 21] {
        assert!(
            rep.functions
                .iter()
                .any(|f| f.start_line == deep_line && !f.is_shallow_wrapper),
            "Kotlin control function on line {deep_line} must NOT be flagged as shallow wrapper: {rep:#?}"
        );
    }
    Ok(())
}

// ============================================================================
// 9. Go untyped `var` / `const` initializer type inference
// ============================================================================

#[test]
fn round18_audit_go_untyped_var_and_const_type_infer() -> TestResult {
    let tmp = TempDir::new("go-var-const-infer")?;
    tmp.write(
        "rules/go_no_float.yml",
        r#"id: go-no-float
language: go
severity: error
message: "Disallow float argument"
rule:
  pattern: record($AMT)
semantic:
  AMT:
    type_matches: [float64, float32]
"#,
    )?;
    let manifest = manifest_with_rules("rules");
    let suite = load_rule_suite(&tmp.path, &manifest)?;

    let go_src = concat!(
        "package pricing\n\n",
        "func getSingle() float64 { return 1.5 }\n",
        "func getShared() (a, b float64, err error) { return 1.1, 2.2, nil }\n",
        "func getInt() int64 { return 42 }\n",
        "func record(v any) {}\n\n",
        "const rate = 2.5\n",
        "const limit = 10\n\n",
        "func Run() {\n",
        "\tvar z = getSingle()\n",
        "\tvar p, q, _ = getShared()\n",
        "\tvar k = getInt()\n",
        "\trecord(z)\n",
        "\trecord(p)\n",
        "\trecord(q)\n",
        "\trecord(rate)\n",
        "\trecord(k)\n",
        "\trecord(limit)\n",
        "}\n",
    );
    let root = AstGrep::new(go_src, BracesLang::Go);
    let env = ScopedTypeEnv::build(BracesLang::Go, &root);
    let out = scan_parsed_unit(
        &ParsedSourceUnit {
            rel_path: "pkg/pricing.go",
            lang: BracesLang::Go,
            source: go_src,
            root: &root,
            type_env: &env,
        },
        &manifest,
        &suite,
    );
    let float_hits: Vec<_> = out
        .findings
        .iter()
        .filter(|f| f.rule_id == "go-no-float")
        .collect();
    assert_eq!(
        float_hits.len(),
        4,
        "z, p, q, and const rate must hit go-no-float (and k, limit must not): {float_hits:#?}"
    );
    Ok(())
}
