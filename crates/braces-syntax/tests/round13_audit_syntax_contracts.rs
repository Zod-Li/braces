
use ast_grep_core::AstGrep;
use braces_ir::{EscapeHatchPolicy};
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    BracesLang, ScopedTypeEnv, TypeEnvContext, TypeEnvImportMode,
    WorkspaceTypeIndex, is_test_path, };

type TestResult = Result<(), Box<dyn std::error::Error>>;

// ============================================================================
// P0-2: `ScopedTypeEnv::build_with_index_and_package` same-name fn disambiguation
// ============================================================================

#[test]
fn round13_audit_p0_2_build_with_index_and_package_disambiguates_same_name_fn_returns()
-> TestResult {
    let modern_src =
        "pub struct ModernClient;\npub fn make_client() -> ModernClient { ModernClient }\n";
    let legacy_src =
        "pub struct LegacyClient;\npub fn make_client() -> LegacyClient { LegacyClient }\n";
    let caller_src = "pub fn run() {\n    let c = make_client();\n    c.send(1);\n}\n";

    let root_a = AstGrep::new(modern_src, BracesLang::Rust);
    let root_z = AstGrep::new(legacy_src, BracesLang::Rust);
    let caller_root = AstGrep::new(caller_src, BracesLang::Rust);

    let mut idx = WorkspaceTypeIndex::default();
    idx.extend_from_ast_with_module(Some("pkg-a"), BracesLang::Rust, &root_a);
    idx.extend_from_ast_with_module(Some("pkg-z"), BracesLang::Rust, &root_z);

    let env_a = ScopedTypeEnv::build_with_context(
        BracesLang::Rust,
        &caller_root,
        &TypeEnvContext {
            workspace_index: Some(&idx),
            current_pkg: Some("pkg-a"),
            import_mode: TypeEnvImportMode::LocalOnly,
        },
    );
    let env_z = ScopedTypeEnv::build_with_context(
        BracesLang::Rust,
        &caller_root,
        &TypeEnvContext {
            workspace_index: Some(&idx),
            current_pkg: Some("pkg-z"),
            import_mode: TypeEnvImportMode::LocalOnly,
        },
    );

    let c_pos = caller_src.find("c.send").ok_or("missing c.send")?;
    let c_node = caller_root
        .root()
        .dfs()
        .find(|n| n.kind() == "identifier" && n.text() == "c" && n.range().start == c_pos)
        .ok_or("missing c identifier node")?;
    let ty_a = env_a.resolve_expr_types(&c_node, BracesLang::Rust);
    let ty_z = env_z.resolve_expr_types(&c_node, BracesLang::Rust);

    assert!(
        ty_a.iter().any(|t| t == "ModernClient") && !ty_a.iter().any(|t| t == "LegacyClient"),
        "pkg-a must resolve `let c = make_client()` strictly to ModernClient, got: {ty_a:?}"
    );
    assert!(
        ty_z.iter().any(|t| t == "LegacyClient") && !ty_z.iter().any(|t| t == "ModernClient"),
        "pkg-z must resolve `let c = make_client()` strictly to LegacyClient, got: {ty_z:?}"
    );
    Ok(())
}

// ============================================================================
// P0-3: Codemod lexical shadowing (Rust match, Go range/type-switch, Java lambda)
// ============================================================================

// ============================================================================
// P0-4: `is_test_path` case-sensitive JVM suffix, `src/main/`, root tests & JS
// ============================================================================

#[test]
fn round13_audit_p0_4_is_test_path_case_sensitive_jvm_src_main_root_tests_and_js() {
    let prod_paths = [
        "core/src/main/java/com/acme/core/Attest.java",
        "src/Latest.kt",
        "Contest.java",
        "Backtest.java",
    ];
    for p in prod_paths {
        assert!(
            !is_test_path(p),
            "production path `{p}` must NOT be classified as test path"
        );
    }

    let test_paths = [
        "src/test/java/com/acme/MockDbFixture.java",
        "__tests__/helper.ts",
        "js/src/math.test.js",
        "ui/App.spec.jsx",
        "FooTest.java",
        "BarTests.kt",
    ];
    for p in test_paths {
        assert!(
            is_test_path(p),
            "test path `{p}` MUST be classified as test path"
        );
    }

    let strict = EscapeHatchPolicy {
        forbid_inline_tests_and_mocks: Some(true),
        ..EscapeHatchPolicy::default()
    };

    // Production `Attest.java` must be scanned normally (empty catch detected).
    let java_bad = "public class Attest {\n    public void run() { try { x(); } catch (Exception e) {} }\n}\n";
    let java_root = AstGrep::new(java_bad, BracesLang::Java);
    let prod_hits = scan_escape_hatches(
        "core/src/main/java/com/acme/core/Attest.java",
        BracesLang::Java,
        &java_root,
        &strict,
        None,
    );
    assert!(
        prod_hits
            .iter()
            .any(|f| f.rule_id == "escape-jvm-empty-catch"),
        "Attest.java under src/main/ must be scanned as prod code: {prod_hits:#?}"
    );

    // Test `src/test/java/com/acme/MockDbFixture.java` must NOT report prod test-double violation.
    let mock_java = "public class MockDbFixture {}\n";
    let mock_root = AstGrep::new(mock_java, BracesLang::Java);
    let test_hits = scan_escape_hatches(
        "src/test/java/com/acme/MockDbFixture.java",
        BracesLang::Java,
        &mock_root,
        &strict,
        None,
    );
    assert!(
        test_hits.is_empty(),
        "src/test/java/com/acme/MockDbFixture.java must NOT emit prod escape-hatch violations: {test_hits:#?}"
    );
}

// ============================================================================
// P1-3: Codemod TS/JS combined `import DefaultVal, * as OldNs from "old";`
// ============================================================================

// ============================================================================
// P2-1: Python backslash line-continuation multiline import partial prune
// ============================================================================

