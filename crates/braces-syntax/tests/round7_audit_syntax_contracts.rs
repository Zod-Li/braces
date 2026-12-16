
use ast_grep_core::AstGrep;
use braces_ir::{EscapeHatchPolicy, ShapePolicy};
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, WorkspaceTypeIndex,
    scan_codebase_shape_with_env,
};

// ============================================================================
// P0-3 & P0-6: Cross-package aliased newtype / alias & same-name isolation
// ============================================================================

#[test]
fn round7_audit_p0_3_p0_6_cross_pkg_aliased_newtype_and_same_name_isolation() {
    let good_src = concat!(
        "pub struct UserId(String);\n",
        "impl UserId {\n",
        "    pub fn try_new(raw: String) -> Result<Self, &'static str> {\n",
        "        if raw.is_empty() { return Err(\"empty\"); }\n",
        "        Ok(Self(raw))\n",
        "    }\n",
        "}\n",
    );
    let bad_src = concat!(
        "pub struct UserId(pub String);\n",
        "pub type RawEmail = String;\n",
    );
    let app_src = concat!(
        "use good::UserId as GoodId;\n",
        "use bad::{UserId as BadId, RawEmail as Email};\n",
        "\n",
        "pub struct SafeAccount {\n",
        "    pub user_id: GoodId,\n",
        "}\n",
        "\n",
        "pub struct LeakyAccount {\n",
        "    pub user_id: BadId,\n",
        "    pub email: Email,\n",
        "}\n",
    );

    let good_root = AstGrep::new(good_src, BracesLang::Rust);
    let bad_root = AstGrep::new(bad_src, BracesLang::Rust);
    let app_root = AstGrep::new(app_src, BracesLang::Rust);

    let mut index = WorkspaceTypeIndex::default();
    index.extend_from_ast_with_module(Some("good"), BracesLang::Rust, &good_root);
    index.extend_from_ast_with_module(Some("bad"), BracesLang::Rust, &bad_root);

    let env = ScopedTypeEnv::build_with_index(BracesLang::Rust, &app_root, Some(&index));
    let unit = ParsedSourceUnit {
        rel_path: "crates/app/src/api.rs",
        lang: BracesLang::Rust,
        source: app_src,
        root: &app_root,
        type_env: &env,
    };
    let policy = ShapePolicy {
        refined_seam_fields: vec!["user_id".to_owned(), "email".to_owned()],
        ..ShapePolicy::default()
    };
    let findings = scan_codebase_shape_with_env(&unit, &policy, &["api".to_owned()]);

    assert!(
        !findings.iter().any(|f| f.message.contains("SafeAccount")),
        "good::UserId as GoodId must produce 0 false positives: {findings:#?}"
    );
    assert!(
        findings.iter().any(|f| {
            f.rule_id == "shape-leaky-unvalidated-newtype"
                && f.message.contains("LeakyAccount")
                && f.message.contains("BadId")
        }),
        "bad::UserId as BadId must trigger shape-leaky-unvalidated-newtype: {findings:#?}"
    );
    assert!(
        findings.iter().any(|f| {
            f.rule_id == "shape-unrefined-seam-primitive"
                && f.message.contains("LeakyAccount")
                && f.message.contains("Email")
        }),
        "bad::RawEmail as Email must trigger shape-unrefined-seam-primitive: {findings:#?}"
    );
}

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
