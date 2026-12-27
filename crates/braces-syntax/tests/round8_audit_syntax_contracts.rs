
use ast_grep_core::AstGrep;
use braces_ir::{EscapeHatchPolicy, ShapePolicy};
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv,
    scan_codebase_shape_with_env,
};

// ============================================================================
// P0-2: TS `import type` upgrade to value import (avoid TS1361 & TS2300)
// ============================================================================

// ============================================================================
// P1-5: TS `extends` preserves `?` & inline `Required<{ data?: ... | null }>`
// ============================================================================

#[test]
fn round8_audit_p1_5_ts_extends_preserves_optional_and_inline_required_nullable_parallel_option() {
    let ts_src = concat!(
        "export interface BasePayload {\n",
        "  id: string;\n",
        "  data?: string;\n",
        "}\n",
        "export interface OutcomeResponse extends BasePayload {\n",
        "  error?: string;\n",
        "}\n",
        "export type StrictInline = Required<{ data?: string | null; error?: string | null }>;\n",
    );
    let root = AstGrep::new(ts_src, BracesLang::TypeScript);
    let env = ScopedTypeEnv::build(BracesLang::TypeScript, &root);
    let unit = ParsedSourceUnit {
        rel_path: "src/api/outcome.ts",
        lang: BracesLang::TypeScript,
        source: ts_src,
        root: &root,
        type_env: &env,
    };
    let findings =
        scan_codebase_shape_with_env(&unit, &ShapePolicy::default(), &["api".to_owned()]);

    assert!(
        findings.iter().any(|f| {
            f.rule_id == "shape-parallel-option-result" && f.message.contains("OutcomeResponse")
        }),
        "OutcomeResponse extending BasePayload with data? + error? must trigger shape-parallel-option-result: {findings:#?}"
    );
    assert!(
        findings.iter().any(|f| {
            f.rule_id == "shape-parallel-option-result" && f.message.contains("StrictInline")
        }),
        "StrictInline Required<{{ data?: string | null; error?: string | null }}> must trigger shape-parallel-option-result: {findings:#?}"
    );
}

// ============================================================================
// P1-6: Path-qualified cross-package same-name newtype isolation
// ============================================================================


// ============================================================================
// P1-7: Top-level declaration conflicts (Py/Kt/TS) & Go block-comment dedup
// ============================================================================

// ============================================================================
// P2-9: Rust `?` operator before struct literal has no false hygiene conflict
// ============================================================================

// ============================================================================
// P2-10: TS trivial union escape alias `type UnionUnknown = unknown | never`
// ============================================================================

#[test]
fn round8_audit_p2_10_ts_trivial_union_escape_alias_double_cast_detected() {
    let src = concat!(
        "type UnionUnknown = unknown | never;\n",
        "export function f(x: number) {\n",
        "  return x as UnionUnknown as string;\n",
        "}\n",
    );
    let root = AstGrep::new(src, BracesLang::TypeScript);
    let env = ScopedTypeEnv::build(BracesLang::TypeScript, &root);
    let hits = scan_escape_hatches(
        "src/union_escape.ts",
        BracesLang::TypeScript,
        &root,
        &EscapeHatchPolicy::default(),
        Some(&env),
    );
    assert!(
        hits.iter().any(|f| f.rule_id == "escape-ts-double-cast"),
        "`type UnionUnknown = unknown | never; x as UnionUnknown as string` must trigger escape-ts-double-cast: {hits:#?}"
    );
}
