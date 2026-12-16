use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ast_grep_core::AstGrep;
use braces_ir::{
    BracesManifest, EntropyLimits, FindingCategory, RefinementDomainKind, RefinementFieldRule,
    ShapePolicy,
};
use braces_syntax::entropy::analyze_file_entropy;
use braces_syntax::type_infer::module_stem_from_path;
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, WorkspaceTypeIndex,
    load_rule_suite, scan_codebase_shape_with_env,
    scan_parsed_unit,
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
            "braces-l1l2-hard-{prefix}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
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

#[test]
fn shape_parallel_option_result_catches_arbitrary_two_option_structs_and_exempts_serde_default() {
    let rs_src = r"pub struct Pair {
    pub body: Option<String>,
    pub fault: Option<String>,
}

#[serde(default)]
pub struct PartialPatch {
    pub body: Option<String>,
    pub fault: Option<String>,
}
";
    let policy = ShapePolicy::default();
    let findings = run_shape("src/models.rs", BracesLang::Rust, rs_src, &policy, &[]);

    let parallel: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "shape-parallel-option-result")
        .collect();
    assert_eq!(
        parallel.len(),
        1,
        "expected exactly Pair to trigger shape-parallel-option-result (PartialPatch exempted by #[serde(default)]), got: {parallel:#?}"
    );
    assert_eq!(parallel[0].category, FindingCategory::ShapeViolation);
    assert!(parallel[0].span.start_line <= 4);
}

#[test]
fn shape_nullable_product_explosion_flags_dense_option_structs_and_skips_safe_or_patch_types() {
    let rs_src = r"pub struct ExplodingDto {
    pub a: Option<String>,
    pub b: Option<i64>,
    pub c: Option<u64>,
    pub d: Option<bool>,
    pub id: u64,
}

#[serde(default)]
pub struct SerdePatchDto {
    pub a: Option<String>,
    pub b: Option<i64>,
    pub c: Option<u64>,
    pub d: Option<bool>,
}

pub struct BelowThresholdDto {
    pub a: Option<String>,
    pub b: Option<i64>,
    pub c: Option<u64>,
    pub id: u64,
}

pub struct LowRatioDto {
    pub a: Option<String>,
    pub b: Option<i64>,
    pub c: Option<u64>,
    pub d: Option<bool>,
    pub f1: u64,
    pub f2: u64,
    pub f3: u64,
    pub f4: u64,
    pub f5: u64,
}
";
    let policy = ShapePolicy::default();
    let findings = run_shape("src/contracts.rs", BracesLang::Rust, rs_src, &policy, &[]);

    let explosions: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "shape-nullable-product-explosion")
        .collect();
    assert_eq!(
        explosions.len(),
        1,
        "expected only ExplodingDto to trigger shape-nullable-product-explosion, got: {explosions:#?}"
    );
    assert_eq!(explosions[0].category, FindingCategory::ShapeViolation);
    assert!(explosions[0].span.start_line <= 7);
}

fn refinement_test_policy() -> ShapePolicy {
    ShapePolicy {
        refined_seam_fields: vec!["quantity".to_owned(), "leverage".to_owned()],
        refinement_rules: vec![
            RefinementFieldRule {
                field: "unit_price".to_owned(),
                domain: RefinementDomainKind::NonNegativeMonetary,
            },
            RefinementFieldRule {
                field: "net_pnl".to_owned(),
                domain: RefinementDomainKind::SignedMonetary,
            },
            RefinementFieldRule {
                field: "order_qty".to_owned(),
                domain: RefinementDomainKind::NonNegativeQuantity,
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
fn shape_unrefined_seam_primitive_enforces_monetary_configured_fields_and_all_refinement_domains() {
    let bad_seam = r"pub struct BadOrderSeam {
    pub price: i64,
    pub amount: String,
    pub fee: f64,
    pub quantity: i32,
    pub leverage: usize,
    pub unit_price: i64,
    pub net_pnl: f64,
    pub order_qty: i32,
    pub account_id: u64,
}
";
    let policy = refinement_test_policy();
    let seams = vec!["contracts".to_owned()];
    let bad_findings = run_shape("src/contracts.rs", BracesLang::Rust, bad_seam, &policy, &seams);
    let unrefined: Vec<_> = bad_findings
        .iter()
        .filter(|f| f.rule_id == "shape-unrefined-seam-primitive")
        .collect();

    for expected_field in [
        "price",
        "amount",
        "fee",
        "quantity",
        "leverage",
        "unit_price",
        "net_pnl",
        "order_qty",
        "account_id",
    ] {
        assert!(
            unrefined.iter().any(|f| f.message.contains(expected_field)),
            "expected field `{expected_field}` to be rejected by shape-unrefined-seam-primitive, got: {unrefined:#?}"
        );
    }

    // SignedMonetary must also reject raw String while allowing i64/Decimal.
    let bad_signed_str = "pub struct BadPnlStr { pub net_pnl: String }\n";
    let bad_signed_findings =
        run_shape("src/contracts.rs", BracesLang::Rust, bad_signed_str, &policy, &seams);
    assert!(
        bad_signed_findings
            .iter()
            .any(|f| f.rule_id == "shape-unrefined-seam-primitive" && f.message.contains("net_pnl"))
    );

    // Valid refined types, Decimal, u64 (where non-DomainNewtype), and domain newtypes must pass.
    let clean_seam = r"pub struct CleanOrderSeam {
    pub price: Decimal,
    pub amount: PriceTicks,
    pub fee: Decimal,
    pub quantity: PositiveQty,
    pub leverage: LeverageCap,
    pub unit_price: u64,
    pub net_pnl: i64,
    pub order_qty: u64,
    pub account_id: AccountId,
}
";
    let clean_findings =
        run_shape("src/contracts.rs", BracesLang::Rust, clean_seam, &policy, &seams);
    let clean_unrefined: Vec<_> = clean_findings
        .iter()
        .filter(|f| f.rule_id == "shape-unrefined-seam-primitive")
        .collect();
    assert!(
        clean_unrefined.is_empty(),
        "clean refined seam types must not trigger shape-unrefined-seam-primitive, got: {clean_unrefined:#?}"
    );
}

#[test]
fn entropy_marks_shallow_module_when_public_functions_exceed_shallow_ratio_outside_seams()
-> TestResult {
    let limits = EntropyLimits::default();
    let shallow_src = r"pub fn get_a(x: i32) -> i32 {
    inner_a(x)
}

pub fn get_b(x: i32) -> i32 {
    inner_b(x)
}

pub fn get_c(x: i32) -> i32 {
    inner_c(x)
}

pub fn get_d(x: i32) -> i32 {
    inner_d(x)
}
";
    let root = AstGrep::new(shallow_src, BracesLang::Rust);
    let report = analyze_file_entropy("src/service.rs", BracesLang::Rust, shallow_src, &root, &limits)
        .ok_or("expected entropy report for src/service.rs")?;
    assert!(report.public_functions >= 3);
    assert!(report.shallow_public_functions >= 3);
    assert!(
        report.is_shallow_module,
        "expected non-seam module with >= 75% shallow public wrappers to be flagged: {report:#?}"
    );

    // Public seam path must not be flagged as shallow module.
    let seam_report =
        analyze_file_entropy("src/contracts.rs", BracesLang::Rust, shallow_src, &root, &limits)
            .ok_or("expected entropy report for src/contracts.rs")?;
    assert!(
        !seam_report.is_shallow_module,
        "public seam module must be exempt from shallow module detection: {seam_report:#?}"
    );

    // Deep module with substantive public functions must not be flagged.
    let deep_src = r"pub fn compute_a(x: i32) -> i32 {
    let a = x + 1;
    let b = a * 2;
    if b > 10 {
        b - 3
    } else {
        b + 7
    }
}

pub fn compute_b(x: i32) -> i32 {
    let mut total = 0;
    for i in 0..x {
        total += i;
    }
    total
}

pub fn compute_c(x: i32) -> i32 {
    let clamped = x.clamp(0, 100);
    clamped * clamped + 1
}
";
    let deep_root = AstGrep::new(deep_src, BracesLang::Rust);
    let deep_report =
        analyze_file_entropy("src/engine.rs", BracesLang::Rust, deep_src, &deep_root, &limits)
            .ok_or("expected entropy report for src/engine.rs")?;
    assert!(!deep_report.is_shallow_module);
    Ok(())
}

#[test]
fn l2_generic_indexing_try_deref_and_closure_type_propagation_trigger_float_eq() -> TestResult {
    let tmp = TempDir::new("l2-generics-closures")?;
    let manifest = BracesManifest::default().resolved();
    let suite = load_rule_suite(&tmp.path, &manifest)?;

    let bad_src = r#"use std::collections::HashMap;

pub fn vec_index(xs: Vec<f64>) -> bool {
    xs[0] == 0.3
}

pub fn map_index(m: HashMap<String, f64>) -> bool {
    m["k"] == 0.3
}

pub fn result_try(res: Result<f64, String>) -> Result<bool, String> {
    Ok(res? == 0.3)
}

pub fn option_closure(opt: Option<f64>) -> Option<bool> {
    opt.map(|x| x == 0.3)
}

pub fn iter_any_deref(xs: Vec<f64>) -> bool {
    xs.iter().any(|x| *x == 0.3)
}
"#;
    let root = AstGrep::new(bad_src, BracesLang::Rust);
    let env = ScopedTypeEnv::build(BracesLang::Rust, &root);
    let unit = ParsedSourceUnit {
        rel_path: "src/math.rs",
        lang: BracesLang::Rust,
        source: bad_src,
        root: &root,
        type_env: &env,
    };
    let out = scan_parsed_unit(&unit, &manifest, &suite);
    let float_lines: Vec<u32> = out
        .findings
        .iter()
        .filter(|f| f.rule_id == "rs-no-float-equality")
        .map(|f| f.span.start_line)
        .collect();

    assert_eq!(
        float_lines.len(),
        5,
        "expected all 5 float comparisons (Vec index, HashMap index, Result ?, Option::map, iter().any deref) to fire rs-no-float-equality, got lines {float_lines:?} / findings: {:#?}",
        out.findings
    );

    // Safe integer controls must produce zero `rs-no-float-equality` findings.
    let safe_src = r#"use std::collections::HashMap;

pub fn safe_cases(
    xs: Vec<i64>,
    m: HashMap<String, i64>,
    res: Result<i64, String>,
    opt: Option<i64>,
) -> Result<bool, String> {
    let _a = xs[0] == 3;
    let _b = m["k"] == 3;
    let _c = res? == 3;
    let _d = opt.map(|x| x == 3);
    Ok(xs.iter().any(|x| *x == 3))
}
"#;
    let safe_root = AstGrep::new(safe_src, BracesLang::Rust);
    let safe_env = ScopedTypeEnv::build(BracesLang::Rust, &safe_root);
    let safe_unit = ParsedSourceUnit {
        rel_path: "src/safe_math.rs",
        lang: BracesLang::Rust,
        source: safe_src,
        root: &safe_root,
        type_env: &safe_env,
    };
    let safe_out = scan_parsed_unit(&safe_unit, &manifest, &suite);
    let safe_float: Vec<_> = safe_out
        .findings
        .iter()
        .filter(|f| f.rule_id == "rs-no-float-equality")
        .collect();
    assert!(
        safe_float.is_empty(),
        "integer indexing/try/closure comparisons must not trigger rs-no-float-equality, got: {safe_float:#?}"
    );
    Ok(())
}

#[test]
fn l2_cross_file_same_name_function_collision_disambiguates_and_preserves_float_candidate()
-> TestResult {
    let tmp = TempDir::new("l2-fn-collision")?;
    let manifest = BracesManifest::default().resolved();
    let suite = load_rule_suite(&tmp.path, &manifest)?;

    let a_src = "pub fn get_metric() -> f64 { 1.0 }\n";
    let z_src = "pub fn get_metric() -> String { String::new() }\n";
    let a_root = AstGrep::new(a_src, BracesLang::Rust);
    let z_root = AstGrep::new(z_src, BracesLang::Rust);

    let mut index = WorkspaceTypeIndex::default();
    index.extend_from_ast_with_module(
        module_stem_from_path("src/a_collision.rs").as_deref(),
        BracesLang::Rust,
        &a_root,
    );
    index.extend_from_ast_with_module(
        module_stem_from_path("src/z_collision.rs").as_deref(),
        BracesLang::Rust,
        &z_root,
    );

    // Case 1: Explicit `use crate::a_collision::get_metric;` -> f64 -> must fire.
    let lib_explicit_a = r"use crate::a_collision::get_metric;

pub fn check_a() -> bool {
    get_metric() == 0.3
}
";
    let root_a = AstGrep::new(lib_explicit_a, BracesLang::Rust);
    let env_a = ScopedTypeEnv::build_with_index(BracesLang::Rust, &root_a, Some(&index));
    let out_a = scan_parsed_unit(
        &ParsedSourceUnit {
            rel_path: "src/lib.rs",
            lang: BracesLang::Rust,
            source: lib_explicit_a,
            root: &root_a,
            type_env: &env_a,
        },
        &manifest,
        &suite,
    );
    assert!(
        out_a
            .findings
            .iter()
            .any(|f| f.rule_id == "rs-no-float-equality"),
        "explicit import from a_collision must detect rs-no-float-equality, got: {:#?}",
        out_a.findings
    );

    // Case 2: No import calling `get_metric() == 0.3` -> union candidate must NOT be clobbered by z_collision.
    let lib_unqualified = r"pub fn check_unqualified() -> bool {
    get_metric() == 0.3
}
";
    let root_u = AstGrep::new(lib_unqualified, BracesLang::Rust);
    let env_u = ScopedTypeEnv::build_with_index(BracesLang::Rust, &root_u, Some(&index));
    let out_u = scan_parsed_unit(
        &ParsedSourceUnit {
            rel_path: "src/lib.rs",
            lang: BracesLang::Rust,
            source: lib_unqualified,
            root: &root_u,
            type_env: &env_u,
        },
        &manifest,
        &suite,
    );
    assert!(
        out_u
            .findings
            .iter()
            .any(|f| f.rule_id == "rs-no-float-equality"),
        "unqualified get_metric() call must retain f64 candidate despite z_collision String return, got: {:#?}",
        out_u.findings
    );

    // Case 3: Explicit `use crate::z_collision::get_metric;` -> String -> must NOT false-positive.
    let lib_explicit_z = r#"use crate::z_collision::get_metric;

pub fn check_z() -> bool {
    get_metric() == "ok"
}
"#;
    let root_z = AstGrep::new(lib_explicit_z, BracesLang::Rust);
    let env_z = ScopedTypeEnv::build_with_index(BracesLang::Rust, &root_z, Some(&index));
    let out_z = scan_parsed_unit(
        &ParsedSourceUnit {
            rel_path: "src/lib.rs",
            lang: BracesLang::Rust,
            source: lib_explicit_z,
            root: &root_z,
            type_env: &env_z,
        },
        &manifest,
        &suite,
    );
    assert!(
        !out_z
            .findings
            .iter()
            .any(|f| f.rule_id == "rs-no-float-equality"),
        "explicit import from z_collision (String return) must not trigger rs-no-float-equality, got: {:#?}",
        out_z.findings
    );

    Ok(())
}
