
use ast_grep_core::AstGrep;
use braces_ir::{EscapeHatchPolicy, ShapePolicy};
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, is_test_path,
    scan_codebase_shape_with_env,
};

// ============================================================================
// P0-1: `is_test_path` applies `test_*` prefix ONLY to Python files
// ============================================================================

#[test]
fn round14_audit_p0_1_is_test_path_test_prefix_python_only() {
    let prod_cases = [
        (
            "src/test_runner.rs",
            BracesLang::Rust,
            "pub fn run(x: Option<i32>) -> i32 { x.unwrap() }\n",
            "escape-rs-unwrap",
        ),
        (
            "src/test_bridge.ts",
            BracesLang::TypeScript,
            "export function run(x: string): number { return x as unknown as number; }\n",
            "escape-ts-double-cast",
        ),
        (
            "src/test_client.go",
            BracesLang::Go,
            "package client\nimport \"unsafe\"\nfunc Ptr(p *int) unsafe.Pointer { return unsafe.Pointer(p) }\n",
            "escape-go-unsafe",
        ),
        (
            "src/test_helper.java",
            BracesLang::Java,
            "public class Helper { void f() { try { g(); } catch (Exception e) {} } }\n",
            "escape-jvm-empty-catch",
        ),
    ];

    let policy = EscapeHatchPolicy::default();
    for (path, lang, src, expected_rule) in prod_cases {
        assert!(
            !is_test_path(path),
            "non-Python `test_*` file `{path}` must be treated as production code"
        );
        let root = AstGrep::new(src, lang);
        let hits = scan_escape_hatches(path, lang, &root, &policy, None);
        assert!(
            hits.iter().any(|f| f.rule_id == expected_rule),
            "production file `{path}` must be scanned and trigger {expected_rule}: {hits:#?}"
        );
    }

    for py_test in ["src/test_auth.py", "src/test_stub.pyi"] {
        assert!(
            is_test_path(py_test),
            "Python test file `{py_test}` must still be classified as test path"
        );
    }
}

// ============================================================================
// P0-2A: Codemod lexical hygiene (Java TWR, Python walrus/comp, Kotlin catch)
// ============================================================================

// ============================================================================
// P0-2B: Top-level `--ensure-import` conflicts (Java record/@interface, TS abstract/namespace)
// ============================================================================

// ============================================================================
// P1-2 (Syntax): TS `abstract_class_declaration` shape & prod mock escape hatch
// ============================================================================

#[test]
fn round14_audit_p1_2_ts_abstract_class_shape_and_prod_mock_escape() {
    let shape_src = concat!(
        "export abstract class MutableEngine {\n",
        "  public balance: number = 0;\n",
        "  abstract start(): void;\n",
        "  abstract stop(): void;\n",
        "}\n\n",
        "export abstract class FlagExplosion {\n",
        "  a: boolean = false;\n",
        "  b: boolean = false;\n",
        "  c: boolean = false;\n",
        "  d: boolean = false;\n",
        "  abstract run(): void;\n",
        "}\n",
    );
    let root = AstGrep::new(shape_src, BracesLang::TypeScript);
    let env = ScopedTypeEnv::build(BracesLang::TypeScript, &root);
    let unit = ParsedSourceUnit {
        rel_path: "src/engine.ts",
        lang: BracesLang::TypeScript,
        source: shape_src,
        root: &root,
        type_env: &env,
    };
    let findings =
        scan_codebase_shape_with_env(&unit, &ShapePolicy::default(), &["api".to_owned()]);
    assert!(
        findings.iter().any(|f| {
            f.rule_id == "shape-leaky-mutable-state" && f.message.contains("MutableEngine")
        }),
        "TS abstract class with >=2 methods & public mutable field must trigger shape-leaky-mutable-state: {findings:#?}"
    );
    assert!(
        findings.iter().any(|f| {
            f.rule_id == "shape-boolean-state-explosion" && f.message.contains("FlagExplosion")
        }),
        "TS abstract class with 4 bool fields must trigger shape-boolean-state-explosion: {findings:#?}"
    );

    let mock_src = "abstract class MockGateway {\n  abstract send(): void;\n}\n";
    let mock_root = AstGrep::new(mock_src, BracesLang::TypeScript);
    let strict = EscapeHatchPolicy {
        forbid_inline_tests_and_mocks: Some(true),
        ..EscapeHatchPolicy::default()
    };
    let mock_hits = scan_escape_hatches(
        "src/gateway.ts",
        BracesLang::TypeScript,
        &mock_root,
        &strict,
        None,
    );
    assert!(
        mock_hits
            .iter()
            .any(|f| f.rule_id == "escape-prod-test-double"),
        "production `abstract class MockGateway` must trigger escape-prod-test-double: {mock_hits:#?}"
    );
}
