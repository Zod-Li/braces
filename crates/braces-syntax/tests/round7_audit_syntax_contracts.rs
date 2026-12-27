
use ast_grep_core::AstGrep;
use braces_ir::EscapeHatchPolicy;
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    BracesLang, ScopedTypeEnv,
};

// ============================================================================
// P0-3 & P0-6: Cross-package aliased newtype / alias & same-name isolation
// ============================================================================


// ============================================================================
// P0-4: Codemod hygiene (untyped local, ternary, template, TDZ, top-level, foreign import)
// ============================================================================

// ============================================================================
// P1-4: TS codemod automatically covers `.tsx` files
// ============================================================================

// ============================================================================
// P1-5: Commented import deduplication for `--ensure-import`
// ============================================================================

// ============================================================================
// P1-7: Rust file-level `#![cfg(test)]` in production source
// ============================================================================

#[test]
fn round7_audit_p1_7_rust_file_level_inner_cfg_test_caught_in_prod() {
    let src = "#![cfg(test)]\n\npub fn leaked() -> i32 { 42 }\n";
    let root = AstGrep::new(src, BracesLang::Rust);
    let strict = EscapeHatchPolicy {
        forbid_inline_tests_and_mocks: Some(true),
        ..EscapeHatchPolicy::default()
    };
    let hits = scan_escape_hatches("src/leaked.rs", BracesLang::Rust, &root, &strict, None);
    assert!(
        hits.iter().any(|f| f.rule_id == "escape-prod-inline-test"),
        "file-level #![cfg(test)] in production file must trigger escape-prod-inline-test: {hits:#?}"
    );
}

// ============================================================================
// P1-8: TS type alias expansion detects `as Unsafe` (`type Unsafe = any`)
// ============================================================================

#[test]
fn round7_audit_p1_8_ts_type_alias_expanded_as_any_escape_hatch() {
    let src = concat!(
        "type Unsafe = any;\n",
        "export function f(x: unknown) {\n",
        "  return x as Unsafe;\n",
        "}\n",
    );
    let root = AstGrep::new(src, BracesLang::TypeScript);
    let env = ScopedTypeEnv::build(BracesLang::TypeScript, &root);
    let hits = scan_escape_hatches(
        "src/alias_any.ts",
        BracesLang::TypeScript,
        &root,
        &EscapeHatchPolicy::default(),
        Some(&env),
    );
    assert!(
        hits.iter().any(|f| f.rule_id == "escape-ts-any-type"),
        "`type Unsafe = any; x as Unsafe` must trigger escape-ts-any-type when ScopedTypeEnv is supplied: {hits:#?}"
    );
}
