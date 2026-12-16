
use ast_grep_core::AstGrep;
use braces_ir::{EscapeHatchPolicy, ShapePolicy};
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, scan_codebase_shape_with_env,
};

// ============================================================================
// P1-2: TypeScript 4-value escape lattice for `escape-ts-double-cast`
// ============================================================================

#[test]
fn round10_audit_p1_2_ts_double_cast_escape_lattice() {
    let positives_src = concat!(
        "type U1 = unknown | \"ok\";\n",
        "type U2 = unknown | 1;\n",
        "type U3 = unknown | true;\n",
        "type U4 = unknown | { tag: string };\n",
        "type I1 = never & string;\n",
        "type I2 = unknown & unknown;\n",
        "export function c1(x: string): number { return (x as U1) as number; }\n",
        "export function c2(x: string): number { return (x as U2) as number; }\n",
        "export function c3(x: string): number { return (x as U3) as number; }\n",
        "export function c4(x: string): number { return (x as U4) as number; }\n",
        "export function c5(x: string): number { return (x as I1) as number; }\n",
        "export function c6(x: string): number { return (x as I2) as number; }\n",
        "export function c7(x: string): number { return (x as (never & string)) as number; }\n",
        "export function c8(x: string): number { return (x as (unknown & unknown)) as number; }\n",
    );
    let pos_root = AstGrep::new(positives_src, BracesLang::TypeScript);
    let pos_env = ScopedTypeEnv::build(BracesLang::TypeScript, &pos_root);
    let pos_hits = scan_escape_hatches(
        "src/lattice.ts",
        BracesLang::TypeScript,
        &pos_root,
        &EscapeHatchPolicy::default(),
        Some(&pos_env),
    );
    let double_cast_count = pos_hits
        .iter()
        .filter(|f| f.rule_id == "escape-ts-double-cast")
        .count();
    assert_eq!(
        double_cast_count, 8,
        "all 8 TS escape-lattice union/intersection double casts must be caught: {pos_hits:#?}"
    );

    let safe_src = concat!(
        "type Safe = unknown & string;\n",
        "export function ok(x: string): string { return (x as Safe) as string; }\n",
    );
    let safe_root = AstGrep::new(safe_src, BracesLang::TypeScript);
    let safe_env = ScopedTypeEnv::build(BracesLang::TypeScript, &safe_root);
    let safe_hits = scan_escape_hatches(
        "src/safe_lattice.ts",
        BracesLang::TypeScript,
        &safe_root,
        &EscapeHatchPolicy::default(),
        Some(&safe_env),
    );
    assert!(
        !safe_hits
            .iter()
            .any(|f| f.rule_id == "escape-ts-double-cast"),
        "`type Safe = unknown & string` double cast must produce 0 false positives: {safe_hits:#?}"
    );
}

// ============================================================================
// P1-6: Positional primitive clump via transparent type aliases
// ============================================================================

#[test]
fn round10_audit_p1_6_positional_primitive_clump_via_aliases() {
    let clumped_src = concat!(
        "export type UserId = string;\n",
        "export type AccountId = string;\n",
        "export type TenantId = string;\n",
        "export type RegionId = string;\n",
        "export function assign(u: UserId, a: AccountId, t: TenantId, r: RegionId): void {\n",
        "  void u; void a; void t; void r;\n",
        "}\n",
    );
    let root = AstGrep::new(clumped_src, BracesLang::TypeScript);
    let env = ScopedTypeEnv::build(BracesLang::TypeScript, &root);
    let unit = ParsedSourceUnit {
        rel_path: "src/api/assign.ts",
        lang: BracesLang::TypeScript,
        source: clumped_src,
        root: &root,
        type_env: &env,
    };
    let findings =
        scan_codebase_shape_with_env(&unit, &ShapePolicy::default(), &["api".to_owned()]);
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "shape-positional-primitive-clump"),
        "4 transparent primitive aliases in seam function params must trigger shape-positional-primitive-clump: {findings:#?}"
    );

    let safe_src = concat!(
        "export interface UserRef { id: string; }\n",
        "export interface AccountRef { id: string; }\n",
        "export interface TenantRef { id: string; }\n",
        "export interface RegionRef { id: string; }\n",
        "export function assignSafe(u: UserRef, a: AccountRef, t: TenantRef, r: RegionRef): void {\n",
        "  void u; void a; void t; void r;\n",
        "}\n",
    );
    let safe_root = AstGrep::new(safe_src, BracesLang::TypeScript);
    let safe_env = ScopedTypeEnv::build(BracesLang::TypeScript, &safe_root);
    let safe_unit = ParsedSourceUnit {
        rel_path: "src/api/assign_safe.ts",
        lang: BracesLang::TypeScript,
        source: safe_src,
        root: &safe_root,
        type_env: &safe_env,
    };
    let safe_findings =
        scan_codebase_shape_with_env(&safe_unit, &ShapePolicy::default(), &["api".to_owned()]);
    assert!(
        !safe_findings
            .iter()
            .any(|f| f.rule_id == "shape-positional-primitive-clump"),
        "4 distinct interface params must not trigger shape-positional-primitive-clump: {safe_findings:#?}"
    );
}

// ============================================================================
// P2-2: Go codemod closure-local `var helper` is NOT a top-level conflict
// ============================================================================

// ============================================================================
// P2-3: Python aliased `typing.Any` / `typing_extensions.Any` / `typing as t`
// ============================================================================

#[test]
fn round10_audit_p2_3_python_aliased_typing_any() {
    let cases = [
        (
            "src/a.py",
            "from typing import Any as Dyn\ndef f1(x: Dyn) -> int:\n    return 1\n",
        ),
        (
            "src/b.py",
            "from typing_extensions import Any as AnyAlias\ndef f2(x: AnyAlias) -> int:\n    return 2\n",
        ),
        (
            "src/c.py",
            "import typing as t\ndef f3(x: t.Any) -> int:\n    return 3\n",
        ),
    ];

    for (rel, src) in cases {
        let root = AstGrep::new(src, BracesLang::Python);
        let env = ScopedTypeEnv::build(BracesLang::Python, &root);
        let hits = scan_escape_hatches(
            rel,
            BracesLang::Python,
            &root,
            &EscapeHatchPolicy::default(),
            Some(&env),
        );
        assert!(
            hits.iter().any(|f| f.rule_id == "escape-py-dynamic-any"),
            "{rel} aliased Any annotation must trigger escape-py-dynamic-any: {hits:#?}"
        );
    }

    let clean_src = concat!(
        "from typing import Any as Dyn\n",
        "def clean(x: str, y: int) -> bool:\n",
        "    return len(x) == y\n",
    );
    let clean_root = AstGrep::new(clean_src, BracesLang::Python);
    let clean_env = ScopedTypeEnv::build(BracesLang::Python, &clean_root);
    let clean_hits = scan_escape_hatches(
        "src/clean.py",
        BracesLang::Python,
        &clean_root,
        &EscapeHatchPolicy::default(),
        Some(&clean_env),
    );
    assert!(
        !clean_hits
            .iter()
            .any(|f| f.rule_id == "escape-py-dynamic-any"),
        "non-Any annotations `str` / `int` must produce 0 escape-py-dynamic-any: {clean_hits:#?}"
    );
}
