
use ast_grep_core::AstGrep;
use braces_ir::{EntropyLimits, EscapeHatchPolicy, ShapePolicy};
use braces_syntax::entropy::analyze_file_entropy;
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, scan_codebase_shape_with_env,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

// ============================================================================
// P0-1: Grouped trailing multi-symbol `--remove-import` (TS & Python)
// ============================================================================

// ============================================================================
// P1-1: Multipass nested same-name cross-package rebound migration
// ============================================================================

// ============================================================================
// P1-2: Java non-static wildcard vs static wildcard `--ensure-import`
// ============================================================================

// ============================================================================
// P1-9: Go interface `method_elem` entropy, shape & shallow denominator
// ============================================================================

#[test]
fn round16_audit_go_interface_method_elem_governance() -> TestResult {
    let go_iface = concat!(
        "package api\n",
        "type Processor interface {\n",
        "    TooMany(a int, b int, c int, d int, e int, f int) error\n",
        "    BoolTrap(dryRun bool, force bool) error\n",
        "    Clump(a string, b string, c string, d string) error\n",
        "}\n",
    );
    let limits = EntropyLimits {
        enforce_boolean_traps: true,
        ..EntropyLimits::default()
    };
    let root = AstGrep::new(go_iface, BracesLang::Go);
    let ent = analyze_file_entropy("pkg/api/processor.go", BracesLang::Go, go_iface, &root, &limits)
        .ok_or("expected Go interface entropy report")?;

    assert!(
        ent.functions
            .iter()
            .any(|f| f.qualname.ends_with("TooMany") && f.params == 6),
        "Go interface 6-param method_elem must report params == 6: {ent:#?}"
    );
    assert!(
        ent.functions
            .iter()
            .any(|f| f.qualname.ends_with("BoolTrap") && f.has_boolean_trap),
        "Go interface dual-bool method_elem must trigger has_boolean_trap: {ent:#?}"
    );
    assert!(
        !ent.is_shallow_module,
        "pure Go interface file must not falsely trigger is_shallow_module: {ent:#?}"
    );

    let env = ScopedTypeEnv::build(BracesLang::Go, &root);
    let unit = ParsedSourceUnit {
        rel_path: "pkg/api/processor.go",
        lang: BracesLang::Go,
        source: go_iface,
        root: &root,
        type_env: &env,
    };
    let shape_hits = scan_codebase_shape_with_env(&unit, &ShapePolicy::default(), &["api".to_owned()]);
    assert!(
        shape_hits
            .iter()
            .any(|f| f.rule_id == "shape-positional-primitive-clump"),
        "Go interface 4-string method_elem in seam must trigger shape-positional-primitive-clump: {shape_hits:#?}"
    );

    // Mixed file: 3 shallow public wrappers + 5 bodyless interface methods -> still shallow module.
    let mixed_go = concat!(
        "package svc\n",
        "type Ports interface {\n",
        "    P1(x int) int\n",
        "    P2(x int) int\n",
        "    P3(x int) int\n",
        "    P4(x int) int\n",
        "    P5(x int) int\n",
        "}\n",
        "func WrapA(x int) int { return innerA(x) }\n",
        "func WrapB(x int) int { return innerB(x) }\n",
        "func WrapC(x int) int { return innerC(x) }\n",
    );
    let mixed_root = AstGrep::new(mixed_go, BracesLang::Go);
    let mixed_ent =
        analyze_file_entropy("pkg/svc/worker.go", BracesLang::Go, mixed_go, &mixed_root, &limits)
            .ok_or("expected mixed Go entropy report")?;
    assert!(
        mixed_ent.is_shallow_module,
        "bodyless Go interface methods must not dilute is_shallow_module denominator: {mixed_ent:#?}"
    );
    Ok(())
}

// ============================================================================
// P1-11: Python 3.12 `type` alias statement production test-double guard
// ============================================================================

#[test]
fn round16_audit_prod_pollution_python_type_alias_statement() {
    let strict = EscapeHatchPolicy {
        forbid_inline_tests_and_mocks: Some(true),
        ..EscapeHatchPolicy::default()
    };
    let default_policy = EscapeHatchPolicy::default();

    let bad_py = concat!(
        "class RealRepo:\n    pass\n",
        "type MockRepo = RealRepo\n",
        "type FakeClient[T] = list[T]\n",
    );
    let root = AstGrep::new(bad_py, BracesLang::Python);
    let strict_hits = scan_escape_hatches("src/repo.py", BracesLang::Python, &root, &strict, None);
    let prod_double_count = strict_hits
        .iter()
        .filter(|f| f.rule_id == "escape-prod-test-double")
        .count();
    assert_eq!(
        prod_double_count, 2,
        "both `type MockRepo = RealRepo` and `type FakeClient[T] = list[T]` must trigger escape-prod-test-double: {strict_hits:#?}"
    );

    let default_hits =
        scan_escape_hatches("src/repo.py", BracesLang::Python, &root, &default_policy, None);
    assert!(
        !default_hits
            .iter()
            .any(|f| f.rule_id == "escape-prod-test-double"),
        "default policy must not report escape-prod-test-double"
    );

    let test_hits =
        scan_escape_hatches("tests/test_repo.py", BracesLang::Python, &root, &strict, None);
    assert!(
        !test_hits
            .iter()
            .any(|f| f.rule_id == "escape-prod-test-double"),
        "test file must not report escape-prod-test-double"
    );

    let ok_py = "class RealRepo:\n    pass\ntype UserRepo = RealRepo\ntype ClientList[T] = list[T]\n";
    let ok_root = AstGrep::new(ok_py, BracesLang::Python);
    let ok_hits = scan_escape_hatches("src/repo.py", BracesLang::Python, &ok_root, &strict, None);
    assert!(
        !ok_hits
            .iter()
            .any(|f| f.rule_id == "escape-prod-test-double"),
        "non-test-double Python 3.12 type aliases must not false-positive: {ok_hits:#?}"
    );
}

// ============================================================================
// P2-1: Python f-string dynamic format-specifier hygiene (`f"{$X:{WIDTH}}"`)
// ============================================================================

