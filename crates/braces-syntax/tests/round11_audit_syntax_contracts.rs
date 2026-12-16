
use ast_grep_core::AstGrep;
use braces_ir::{EscapeHatchPolicy, ShapePolicy};
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, scan_codebase_shape_with_env,
};

// ============================================================================
// P1-3: Python TypeAlias container & union `Any` escape hatch
// ============================================================================

#[test]
fn round11_audit_p1_3_python_type_alias_container_and_union_any() {
    let pos_cases = [
        (
            "src/dict_any.py",
            concat!(
                "from typing import Any, TypeAlias\n",
                "Payload: TypeAlias = dict[str, Any]\n",
                "def handle(p: Payload) -> Payload:\n",
                "    return p\n",
            ),
        ),
        (
            "src/list_any.py",
            concat!(
                "from typing import Any, TypeAlias\n",
                "Items: TypeAlias = list[Any]\n",
                "def handle(items: Items) -> int:\n",
                "    return len(items)\n",
            ),
        ),
        (
            "src/union_any.py",
            concat!(
                "from typing import Any, TypeAlias\n",
                "Maybe: TypeAlias = Any | None\n",
                "def handle(m: Maybe) -> Maybe:\n",
                "    return m\n",
            ),
        ),
        (
            "src/aliased_dyn.py",
            concat!(
                "from typing import Any as Dyn, TypeAlias\n",
                "Payload: TypeAlias = dict[str, Dyn]\n",
                "def handle(p: Payload) -> int:\n",
                "    return len(p)\n",
            ),
        ),
    ];

    for (rel, src) in pos_cases {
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
            "{rel} TypeAlias containing Any must trigger escape-py-dynamic-any: {hits:#?}"
        );
    }

    let safe_src = concat!(
        "from typing import Literal, TypeAlias\n",
        "SafeTag: TypeAlias = Literal[\"Any\"]\n",
        "def tag(x: SafeTag) -> SafeTag:\n",
        "    return x\n",
    );
    let safe_root = AstGrep::new(safe_src, BracesLang::Python);
    let safe_env = ScopedTypeEnv::build(BracesLang::Python, &safe_root);
    let safe_hits = scan_escape_hatches(
        "src/safe_lit.py",
        BracesLang::Python,
        &safe_root,
        &EscapeHatchPolicy::default(),
        Some(&safe_env),
    );
    assert!(
        !safe_hits
            .iter()
            .any(|f| f.rule_id == "escape-py-dynamic-any"),
        "SafeTag = Literal[\"Any\"] must produce 0 escape-py-dynamic-any: {safe_hits:#?}"
    );
}

// ============================================================================
// P2-1: TS double-cast ignores quoted literals & catches Awaited/Readonly<unknown>
// ============================================================================

#[test]
fn round11_audit_p2_1_ts_double_cast_quoted_literals_and_utility_types() {
    let safe_src = concat!(
        "type Tag = \"foo | any | bar\";\n",
        "export function s1(x: string): string { return (x as Tag) as string; }\n",
        "export function s2(x: string): string { return (x as \"a | unknown | b\") as string; }\n",
    );
    let safe_root = AstGrep::new(safe_src, BracesLang::TypeScript);
    let safe_env = ScopedTypeEnv::build(BracesLang::TypeScript, &safe_root);
    let safe_hits = scan_escape_hatches(
        "src/quoted.ts",
        BracesLang::TypeScript,
        &safe_root,
        &EscapeHatchPolicy::default(),
        Some(&safe_env),
    );
    assert!(
        !safe_hits
            .iter()
            .any(|f| f.rule_id == "escape-ts-double-cast"),
        "quoted string literal types containing `any`/`unknown` must produce 0 escape-ts-double-cast: {safe_hits:#?}"
    );

    let util_src = concat!(
        "export function u1(x: number): string { return (x as Awaited<unknown>) as string; }\n",
        "export function u2(x: number): string { return (x as Readonly<unknown>) as string; }\n",
    );
    let util_root = AstGrep::new(util_src, BracesLang::TypeScript);
    let util_env = ScopedTypeEnv::build(BracesLang::TypeScript, &util_root);
    let util_hits = scan_escape_hatches(
        "src/util_cast.ts",
        BracesLang::TypeScript,
        &util_root,
        &EscapeHatchPolicy::default(),
        Some(&util_env),
    );
    let count = util_hits
        .iter()
        .filter(|f| f.rule_id == "escape-ts-double-cast")
        .count();
    assert_eq!(
        count, 2,
        "Awaited<unknown> and Readonly<unknown> double casts must both trigger escape-ts-double-cast: {util_hits:#?}"
    );
}

// ============================================================================
// P2-3: Codemod same-symbol cross-package import migration & conflict guards
// ============================================================================

// ============================================================================
// P2-4: Python `from inspect import signature, getfullargspec` & alias sniffing
// ============================================================================

#[test]
fn round11_audit_p2_4_python_from_inspect_signature_sniffing() {
    let src = concat!(
        "from inspect import signature, getfullargspec\n",
        "import inspect as ins\n\n",
        "def probe(fn):\n",
        "    a = signature(fn)\n",
        "    b = getfullargspec(fn)\n",
        "    c = ins.signature(fn)\n",
        "    return (a, b, c)\n",
    );
    let root = AstGrep::new(src, BracesLang::Python);
    let env = ScopedTypeEnv::build(BracesLang::Python, &root);
    let hits = scan_escape_hatches(
        "src/sniff.py",
        BracesLang::Python,
        &root,
        &EscapeHatchPolicy::default(),
        Some(&env),
    );
    let sniff_count = hits
        .iter()
        .filter(|f| f.rule_id == "escape-py-signature-sniffing")
        .count();
    assert_eq!(
        sniff_count, 3,
        "all 3 inspect signature/getfullargspec calls must trigger escape-py-signature-sniffing: {hits:#?}"
    );
}

// ============================================================================
// P2-5: Anonymous tuple parameter detected through transparent type alias
// ============================================================================

#[test]
fn round11_audit_p2_5_anonymous_tuple_param_via_alias() {
    let src = concat!(
        "pub type Flag = bool;\n",
        "pub fn bad_tuple_alias(flags: (Flag, Flag)) -> bool {\n",
        "    flags.0 && flags.1\n",
        "}\n",
    );
    let root = AstGrep::new(src, BracesLang::Rust);
    let env = ScopedTypeEnv::build(BracesLang::Rust, &root);
    let unit = ParsedSourceUnit {
        rel_path: "src/api/flags.rs",
        lang: BracesLang::Rust,
        source: src,
        root: &root,
        type_env: &env,
    };
    let findings =
        scan_codebase_shape_with_env(&unit, &ShapePolicy::default(), &["api".to_owned()]);
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "shape-anonymous-tuple-parameter"),
        "`(Flag, Flag)` with `pub type Flag = bool` must trigger shape-anonymous-tuple-parameter: {findings:#?}"
    );
}
