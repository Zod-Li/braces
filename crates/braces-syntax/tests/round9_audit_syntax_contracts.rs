
use ast_grep_core::AstGrep;
use braces_ir::{EntropyLimits, EscapeHatchPolicy, ShapePolicy};
use braces_syntax::entropy::analyze_file_entropy;
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, WorkspaceTypeIndex,
    scan_codebase_shape_with_env,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn run_shape(rel_path: &str, lang: BracesLang, source: &str) -> Vec<braces_ir::DiagnosticFinding> {
    let root = AstGrep::new(source, lang);
    let env = ScopedTypeEnv::build(lang, &root);
    let unit = ParsedSourceUnit {
        rel_path,
        lang,
        source,
        root: &root,
        type_env: &env,
    };
    scan_codebase_shape_with_env(&unit, &ShapePolicy::default(), &["api".to_owned()])
}

// ============================================================================
// P0-1: Grouped multi-symbol `ensure_imports` partial diff injection (TS & Rust)
// ============================================================================

// ============================================================================
// P0-2: Unscoped global `type_aliases` do not pollute explicit/local newtypes
// ============================================================================

#[test]
fn round9_audit_p0_2_unscoped_type_aliases_do_not_pollute_explicit_or_local_newtype() {
    let good_src = concat!(
        "pub struct Price(u64);\n",
        "impl Price {\n",
        "    pub fn try_new(v: u64) -> Result<Self, &'static str> {\n",
        "        if v == 0 { return Err(\"zero\"); }\n",
        "        Ok(Self(v))\n",
        "    }\n",
        "}\n",
    );
    let bad_src = "pub type Price = f64;\n";

    let good_root = AstGrep::new(good_src, BracesLang::Rust);
    let bad_root = AstGrep::new(bad_src, BracesLang::Rust);
    let mut index = WorkspaceTypeIndex::default();
    index.extend_from_ast_with_module(Some("good"), BracesLang::Rust, &good_root);
    index.extend_from_ast_with_module(Some("bad"), BracesLang::Rust, &bad_root);

    let policy = ShapePolicy::default();
    let seams = vec!["api".to_owned()];

    let app_good = "use good::Price;\npub struct GoodOrder { pub price: Price }\n";
    let app_local = concat!(
        "pub struct Price(u64);\n",
        "impl Price {\n",
        "    pub fn try_new(v: u64) -> Result<Self, &'static str> {\n",
        "        if v == 0 { return Err(\"zero\"); }\n",
        "        Ok(Self(v))\n",
        "    }\n",
        "}\n",
        "pub struct LocalGoodOrder { pub price: Price }\n",
    );
    let app_bad = "use bad::Price;\npub struct BadOrder { pub price: Price }\n";

    for (rel, src, expect_violation) in [
        ("crates/app/src/api/good.rs", app_good, false),
        ("crates/app/src/api/local.rs", app_local, false),
        ("crates/app/src/api/bad.rs", app_bad, true),
    ] {
        let root = AstGrep::new(src, BracesLang::Rust);
        let env = ScopedTypeEnv::build_with_index(BracesLang::Rust, &root, Some(&index));
        let unit = ParsedSourceUnit {
            rel_path: rel,
            lang: BracesLang::Rust,
            source: src,
            root: &root,
            type_env: &env,
        };
        let findings = scan_codebase_shape_with_env(&unit, &policy, &seams);
        let has_prim = findings
            .iter()
            .any(|f| f.rule_id == "shape-unrefined-seam-primitive");
        assert_eq!(
            has_prim, expect_violation,
            "{rel} expected shape-unrefined-seam-primitive={expect_violation}, got: {findings:#?}"
        );
    }
}

// ============================================================================
// P1-1: Kotlin empty `catch_block` escape hatch detection
// ============================================================================

#[test]
fn round9_audit_p1_1_kotlin_empty_catch_block_escape_hatch() {
    let empty_src = "fun bad(): Int {\n    try { return 1 } catch (e: Exception) {}\n    return 0\n}\n";
    let empty_root = AstGrep::new(empty_src, BracesLang::Kotlin);
    let empty_hits = scan_escape_hatches(
        "src/Bad.kt",
        BracesLang::Kotlin,
        &empty_root,
        &EscapeHatchPolicy::default(),
        None,
    );
    assert!(
        empty_hits
            .iter()
            .any(|f| f.rule_id == "escape-jvm-empty-catch"),
        "Kotlin empty catch block must trigger escape-jvm-empty-catch: {empty_hits:#?}"
    );

    let handled_src = "fun good(): Int {\n    return try { 1 } catch (e: Exception) { 2 }\n}\n";
    let handled_root = AstGrep::new(handled_src, BracesLang::Kotlin);
    let handled_hits = scan_escape_hatches(
        "src/Good.kt",
        BracesLang::Kotlin,
        &handled_root,
        &EscapeHatchPolicy::default(),
        None,
    );
    assert!(
        !handled_hits
            .iter()
            .any(|f| f.rule_id == "escape-jvm-empty-catch"),
        "Kotlin non-empty catch block must produce 0 escape-jvm-empty-catch: {handled_hits:#?}"
    );
}

// ============================================================================
// P1-2: Parenthesized nullable types `(T | null)` / `(T | None)` in Shape
// ============================================================================

#[test]
fn round9_audit_p1_2_parenthesized_nullable_types_ts_and_python_shape() {
    let ts_src = concat!(
        "export interface ParenRecord {\n",
        "  price: (number | null);\n",
        "  status: (string | null);\n",
        "  data: (string | null);\n",
        "  error: (string | null);\n",
        "}\n",
    );
    let ts_findings = run_shape("src/api/paren.ts", BracesLang::TypeScript, ts_src);
    for rule in [
        "shape-unrefined-seam-primitive",
        "shape-stringly-typed-discriminant",
        "shape-parallel-option-result",
    ] {
        assert!(
            ts_findings.iter().any(|f| f.rule_id == rule),
            "TS parenthesized nullable types must trigger {rule}: {ts_findings:#?}"
        );
    }

    let py_src = concat!(
        "from dataclasses import dataclass\n\n",
        "@dataclass\n",
        "class ParenRecord:\n",
        "    price: (float | None)\n",
        "    status: (str | None)\n",
        "    data: (str | None)\n",
        "    error: (str | None)\n",
    );
    let py_findings = run_shape("src/api/paren.py", BracesLang::Python, py_src);
    for rule in [
        "shape-unrefined-seam-primitive",
        "shape-stringly-typed-discriminant",
        "shape-parallel-option-result",
    ] {
        assert!(
            py_findings.iter().any(|f| f.rule_id == rule),
            "Python parenthesized nullable types must trigger {rule}: {py_findings:#?}"
        );
    }
}

// ============================================================================
// P1-3: TS nullable primitive union aliases in Shape
// ============================================================================

#[test]
fn round9_audit_p1_3_ts_nullable_primitive_union_aliases_shape() {
    let ts_src = concat!(
        "type MaybePrice = number | null;\n",
        "type MaybeStatus = string | null;\n",
        "type MaybeStr = string | null;\n",
        "export interface AliasedRecord {\n",
        "  price: MaybePrice;\n",
        "  status: MaybeStatus;\n",
        "  data: MaybeStr;\n",
        "  error: MaybeStr;\n",
        "}\n",
    );
    let findings = run_shape("src/api/aliased.ts", BracesLang::TypeScript, ts_src);
    for rule in [
        "shape-unrefined-seam-primitive",
        "shape-stringly-typed-discriminant",
        "shape-parallel-option-result",
    ] {
        assert!(
            findings.iter().any(|f| f.rule_id == rule),
            "TS nullable primitive union aliases must trigger {rule}: {findings:#?}"
        );
    }
}

// ============================================================================
// P1-6: TS double-cast escape hatch 4 bypass variants + non-escape control
// ============================================================================

#[test]
fn round9_audit_p1_6_ts_double_cast_bypass_variants_and_non_escape_control() {
    let bypass_src = concat!(
        "type U = unknown;\n",
        "type WrapU = U | never;\n",
        "export function b1(x: string): number { return (x as (unknown | string)) as number; }\n",
        "export function b2(x: string): number { return (x as WrapU) as number; }\n",
        "export function b3(x: string): number { return ((x as unknown) satisfies unknown) as number; }\n",
        "export function b4(x: string): number { return (x as unknown)! as number; }\n",
    );
    let bypass_root = AstGrep::new(bypass_src, BracesLang::TypeScript);
    let bypass_env = ScopedTypeEnv::build(BracesLang::TypeScript, &bypass_root);
    let bypass_hits = scan_escape_hatches(
        "src/bypasses.ts",
        BracesLang::TypeScript,
        &bypass_root,
        &EscapeHatchPolicy::default(),
        Some(&bypass_env),
    );
    let double_cast_count = bypass_hits
        .iter()
        .filter(|f| f.rule_id == "escape-ts-double-cast")
        .count();
    assert_eq!(
        double_cast_count, 4,
        "all 4 TS double-cast bypass variants must trigger escape-ts-double-cast: {bypass_hits:#?}"
    );

    let safe_src = "export function ok(x: string): string { return (x as (string | never)) as string; }\n";
    let safe_root = AstGrep::new(safe_src, BracesLang::TypeScript);
    let safe_env = ScopedTypeEnv::build(BracesLang::TypeScript, &safe_root);
    let safe_hits = scan_escape_hatches(
        "src/safe.ts",
        BracesLang::TypeScript,
        &safe_root,
        &EscapeHatchPolicy::default(),
        Some(&safe_env),
    );
    assert!(
        !safe_hits
            .iter()
            .any(|f| f.rule_id == "escape-ts-double-cast"),
        "non-escape `(x as (string | never)) as string` must produce 0 escape-ts-double-cast: {safe_hits:#?}"
    );
}

// ============================================================================
// P1-7: Go grouped `var ( fmt = 42 )` & multi-ident `var a, fmt = 1, 2` conflicts
// ============================================================================

// ============================================================================
// P2-1: Nullable boolean parameters trigger boolean trap
// ============================================================================

#[test]
fn round9_audit_p2_1_nullable_bool_params_trigger_boolean_trap() -> TestResult {
    let limits = EntropyLimits {
        enforce_boolean_traps: true,
        ..EntropyLimits::default()
    };

    let rs_src = "pub fn deploy(dry_run: Option<bool>, force: Option<bool>) {\n    let _ = (dry_run, force);\n}\n";
    let rs_root = AstGrep::new(rs_src, BracesLang::Rust);
    let rs_ent = analyze_file_entropy("src/api.rs", BracesLang::Rust, rs_src, &rs_root, &limits)
        .ok_or("missing Rust entropy")?;
    let rs_fn = rs_ent
        .functions
        .iter()
        .find(|f| f.qualname.ends_with("deploy"))
        .ok_or("missing Rust deploy fn")?;
    assert!(
        rs_fn.has_boolean_trap,
        "Rust `Option<bool>` pair must trigger has_boolean_trap: {rs_fn:?}"
    );

    let ts_src = "export function deploy(dryRun: boolean | null, force: boolean | undefined): void {\n  void dryRun;\n  void force;\n}\n";
    let ts_root = AstGrep::new(ts_src, BracesLang::TypeScript);
    let ts_ent =
        analyze_file_entropy("src/api.ts", BracesLang::TypeScript, ts_src, &ts_root, &limits)
            .ok_or("missing TS entropy")?;
    let ts_fn = ts_ent
        .functions
        .iter()
        .find(|f| f.qualname.ends_with("deploy"))
        .ok_or("missing TS deploy fn")?;
    assert!(
        ts_fn.has_boolean_trap,
        "TS `boolean | null` & `boolean | undefined` must trigger has_boolean_trap: {ts_fn:?}"
    );
    Ok(())
}
