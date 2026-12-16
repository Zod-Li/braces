
use ast_grep_core::AstGrep;
use braces_ir::{EscapeHatchPolicy, ShapePolicy};
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, scan_codebase_shape_with_env,
};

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

// ============================================================================
// P0-1: Codemod `--remove-import` preserves shorthand / JSX / Go type pkg
// ============================================================================

// ============================================================================
// P0-2: Codemod Rust whole-line `use` deletion cleans attached outer attributes
// ============================================================================

// ============================================================================
// P2-1: Codemod whole-line & Go group spec deletion strips same-line comments
// ============================================================================

// ============================================================================
// P1-5: Codemod `--where-type` cross-extension indexing (TS/TSX & Java/Kotlin)
// ============================================================================

// ============================================================================
// P0-8: Production Rust `#![cfg(test)]` & variant `#[test]` escape hatches
// ============================================================================

#[test]
fn round6_audit_p0_8_rust_inner_cfg_test_and_test_attr_variants_caught_in_prod() {
    let strict = EscapeHatchPolicy {
        forbid_inline_tests_and_mocks: Some(true),
        ..EscapeHatchPolicy::default()
    };

    let top_inner_src = "#![cfg(test)]\n\npub fn leaked_inner() {}\n";
    let f1 = scan_escape_hatches(
        "src/top_inner.rs",
        BracesLang::Rust,
        &AstGrep::new(top_inner_src, BracesLang::Rust),
        &strict,
        None,
    );
    assert!(
        f1.iter().any(|f| f.rule_id == "escape-prod-inline-test"),
        "top-level #![cfg(test)] in prod must trigger escape-prod-inline-test: {f1:#?}"
    );

    let mod_inner_src = "mod hidden {\n    #![cfg(test)]\n    pub fn inside_mod() {}\n}\n";
    let f2 = scan_escape_hatches(
        "src/mod_inner.rs",
        BracesLang::Rust,
        &AstGrep::new(mod_inner_src, BracesLang::Rust),
        &strict,
        None,
    );
    assert!(
        f2.iter().any(|f| f.rule_id == "escape-prod-inline-test"),
        "inline mod #![cfg(test)] in prod must trigger escape-prod-inline-test: {f2:#?}"
    );

    let variants_src = concat!(
        "#[ test ]\nfn spaced_test() {}\n\n",
        "#[cfg_attr(all(), test)]\nfn cfg_attr_test() {}\n\n",
        "#[core::prelude::v1::test ]\nfn qual_test() {}\n\n",
        "#[rstest]\nfn rstest_case() {}\n\n",
        "#[/* cmt */ test]\nfn comment_test() {}\n",
    );
    let f3 = scan_escape_hatches(
        "src/variants.rs",
        BracesLang::Rust,
        &AstGrep::new(variants_src, BracesLang::Rust),
        &strict,
        None,
    );
    let inline_hits = f3
        .iter()
        .filter(|f| f.rule_id == "escape-prod-inline-test")
        .count();
    assert_eq!(
        inline_hits, 5,
        "all 5 variant test attributes in prod must trigger escape-prod-inline-test: {f3:#?}"
    );

    let test_file_hits = scan_escape_hatches(
        "tests/integration.rs",
        BracesLang::Rust,
        &AstGrep::new(variants_src, BracesLang::Rust),
        &strict,
        None,
    );
    assert!(
        !test_file_hits
            .iter()
            .any(|f| f.rule_id == "escape-prod-inline-test"),
        "test files under tests/ must not trigger escape-prod-inline-test: {test_file_hits:#?}"
    );

    let default_hits = scan_escape_hatches(
        "src/top_inner.rs",
        BracesLang::Rust,
        &AstGrep::new(top_inner_src, BracesLang::Rust),
        &EscapeHatchPolicy::default(),
        None,
    );
    assert!(
        !default_hits
            .iter()
            .any(|f| f.rule_id == "escape-prod-inline-test"),
        "default EscapeHatchPolicy (None) must not trigger escape-prod-inline-test: {default_hits:#?}"
    );
}

// ============================================================================
// P1-4 (Shape): TS Omit/Pick/Partial/Required/Readonly `extends` expansion
// ============================================================================

#[test]
fn round6_audit_p1_4_ts_utility_type_extends_omit_pick_partial_required_readonly_shape() {
    let policy = ShapePolicy::default();
    let seams = vec!["api".to_owned()];

    let ts_src = concat!(
        "interface InternalUnsafe {\n",
        "  id: string;\n",
        "  price: number;\n",
        "  flagA: boolean;\n",
        "  flagB: boolean;\n",
        "  flagC: boolean;\n",
        "  flagD: boolean;\n",
        "}\n",
        "export interface SafeDto extends Omit<InternalUnsafe, \"price\" | \"flagA\" | \"flagB\" | \"flagC\" | \"flagD\"> {\n",
        "  label: string;\n",
        "}\n",
        "export interface PickedSafe extends Pick<InternalUnsafe, \"id\"> {\n",
        "  label: string;\n",
        "}\n",
        "export interface ReadonlySafe extends Readonly<Pick<InternalUnsafe, \"id\">> {\n",
        "  label: string;\n",
        "}\n",
        "export interface PickedUnsafe extends Pick<InternalUnsafe, \"price\"> {\n",
        "  label: string;\n",
        "}\n",
        "interface FourRequired {\n",
        "  a: string;\n",
        "  b: string;\n",
        "  c: string;\n",
        "  d: string;\n",
        "}\n",
        "export interface PartialBag extends Partial<FourRequired> {}\n",
        "interface FourOptional {\n",
        "  a?: string;\n",
        "  b?: string;\n",
        "  c?: string;\n",
        "  d?: string;\n",
        "}\n",
        "export interface RequiredFixed extends Required<FourOptional> {}\n",
    );

    let findings = run_shape("src/api/dto.ts", BracesLang::TypeScript, ts_src, &policy, &seams);

    for safe in ["SafeDto", "PickedSafe", "ReadonlySafe", "RequiredFixed"] {
        assert!(
            !findings.iter().any(|f| f.message.contains(safe)),
            "utility-type refined interface `{safe}` must produce 0 shape findings: {findings:#?}"
        );
    }
    assert!(
        findings.iter().any(|f| {
            f.rule_id == "shape-unrefined-seam-primitive" && f.message.contains("PickedUnsafe")
        }),
        "Pick<InternalUnsafe, \"price\"> must still trigger shape-unrefined-seam-primitive: {findings:#?}"
    );
    assert!(
        findings.iter().any(|f| {
            f.rule_id == "shape-nullable-product-explosion" && f.message.contains("PartialBag")
        }),
        "Partial<FourRequired> must trigger shape-nullable-product-explosion: {findings:#?}"
    );
}
