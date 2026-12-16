use std::path::Path;

use ast_grep_core::AstGrep;
use braces_ir::{BracesManifest, EscapeHatchPolicy, ShapePolicy};
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    BracesLang, LoadedRuleSuite, ParsedSourceUnit, ScopedTypeEnv,
    WorkspaceTypeIndex, load_rule_suite, scan_codebase_shape_with_env,
    scan_parsed_unit,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn builtin_suite() -> Result<LoadedRuleSuite, Box<dyn std::error::Error>> {
    let mut manifest = BracesManifest::default();
    manifest.rules.use_builtin_packs = true;
    manifest.rules.dirs.clear();
    manifest.rules.test_dirs.clear();
    Ok(load_rule_suite(Path::new("."), &manifest)?)
}

// ============================================================================
// P0-2: Rust `pub use` re-export conflict protection (avoid E0252)
// ============================================================================

// ============================================================================
// P1-5: Python case-insensitive `# NOQA` / `# RUFF: NOQA` / `# Flake8: NOQA`
// ============================================================================

#[test]
fn round12_audit_p1_5_python_case_insensitive_noqa_suppression() {
    let src = concat!(
        "x = 1  # NOQA\n",
        "y = 2  # RUFF: NOQA\n",
        "z = 3  # Flake8: NOQA\n",
        "ok = 4  # regular explanation about quality\n",
    );
    let root = AstGrep::new(src, BracesLang::Python);
    let hits = scan_escape_hatches(
        "src/noqa_case.py",
        BracesLang::Python,
        &root,
        &EscapeHatchPolicy::default(),
        None,
    );

    for line in [1_u32, 2, 3] {
        assert!(
            hits.iter().any(|f| {
                f.rule_id.starts_with("escape-suppression")
                    && f.span.start_line == line
                    && f.suppression_reason.is_none()
            }),
            "case-insensitive NOQA on line {line} must be detected as unreasoned lint suppression: {hits:#?}"
        );
    }
    assert!(
        !hits.iter().any(|f| f.span.start_line == 4),
        "ordinary comment on line 4 must not false-positive: {hits:#?}"
    );
}

// ============================================================================
// P1-6: Python forward-ref strings, unannotated alias, cross-file `t.Any` & Literal["Any"]
// ============================================================================

#[test]
fn round12_audit_p1_6_python_forward_ref_unannotated_alias_and_literal_any_control() {
    let mod1_src = concat!(
        "import typing as t\n",
        "from typing import TypeAlias\n",
        "CrossPayload: TypeAlias = dict[str, t.Any]\n",
        "UnannotAlias = dict[str, t.Any]\n",
    );
    let mod2_src = concat!(
        "from mod1 import CrossPayload\n",
        "from typing import Any, Literal, Literal as Lit\n\n",
        "def handle(\n",
        "    x: \"Any\",\n",
        "    y: \"dict[str, Any]\",\n",
        "    z: CrossPayload,\n",
        "    a: Literal[\"Any\"],\n",
        "    b: Lit[\"Any\"],\n",
        ") -> int:\n",
        "    return 1\n",
    );

    let root1 = AstGrep::new(mod1_src, BracesLang::Python);
    let root2 = AstGrep::new(mod2_src, BracesLang::Python);

    let mut idx = WorkspaceTypeIndex::default();
    idx.extend_from_ast_with_module(Some("mod1"), BracesLang::Python, &root1);

    let env1 = ScopedTypeEnv::build_with_index(BracesLang::Python, &root1, Some(&idx));
    let hits1 = scan_escape_hatches(
        "mod1.py",
        BracesLang::Python,
        &root1,
        &EscapeHatchPolicy::default(),
        Some(&env1),
    );
    let dyn1 = hits1
        .iter()
        .filter(|f| f.rule_id == "escape-py-dynamic-any")
        .count();
    assert_eq!(
        dyn1, 2,
        "mod1.py CrossPayload and UnannotAlias must both trigger escape-py-dynamic-any: {hits1:#?}"
    );

    let env2 = ScopedTypeEnv::build_with_index(BracesLang::Python, &root2, Some(&idx));
    let hits2 = scan_escape_hatches(
        "mod2.py",
        BracesLang::Python,
        &root2,
        &EscapeHatchPolicy::default(),
        Some(&env2),
    );
    let dyn2: Vec<u32> = hits2
        .iter()
        .filter(|f| f.rule_id == "escape-py-dynamic-any")
        .map(|f| f.span.start_line)
        .collect();
    assert_eq!(
        dyn2,
        vec![5, 6, 7],
        "mod2.py must flag x:\"Any\" (L5), y:\"dict[str, Any]\" (L6), z:CrossPayload (L7), and 0 on Literal/Lit[\"Any\"] (L8/L9): {hits2:#?}"
    );
}

// ============================================================================
// P2-1: TS `readonly [T, U]` & Python `typing.Tuple[T, U]` anonymous tuple params
// ============================================================================

#[test]
fn round12_audit_p2_1_ts_readonly_tuple_and_python_typing_tuple_anonymous_params() {
    let mut policy = ShapePolicy::default();
    policy.callable_guards.enforce_anonymous_tuple_params = true;
    let seams = vec!["api".to_owned()];

    let ts_src = "export function checkFlags(pair: readonly [boolean, boolean]): boolean {\n  return pair[0] && pair[1];\n}\n";
    let ts_root = AstGrep::new(ts_src, BracesLang::TypeScript);
    let ts_env = ScopedTypeEnv::build(BracesLang::TypeScript, &ts_root);
    let ts_hits = scan_codebase_shape_with_env(
        &ParsedSourceUnit {
            rel_path: "src/api/flags.ts",
            lang: BracesLang::TypeScript,
            source: ts_src,
            root: &ts_root,
            type_env: &ts_env,
        },
        &policy,
        &seams,
    );
    assert!(
        ts_hits
            .iter()
            .any(|f| f.rule_id == "shape-anonymous-tuple-parameter"),
        "TS `readonly [boolean, boolean]` param must trigger shape-anonymous-tuple-parameter: {ts_hits:#?}"
    );

    let py_src = "import typing\n\ndef check_flags(pair: typing.Tuple[bool, bool]) -> bool:\n    return pair[0] and pair[1]\n";
    let py_root = AstGrep::new(py_src, BracesLang::Python);
    let py_env = ScopedTypeEnv::build(BracesLang::Python, &py_root);
    let py_hits = scan_codebase_shape_with_env(
        &ParsedSourceUnit {
            rel_path: "src/api/flags.py",
            lang: BracesLang::Python,
            source: py_src,
            root: &py_root,
            type_env: &py_env,
        },
        &policy,
        &seams,
    );
    assert!(
        py_hits
            .iter()
            .any(|f| f.rule_id == "shape-anonymous-tuple-parameter"),
        "Python `typing.Tuple[bool, bool]` param must trigger shape-anonymous-tuple-parameter: {py_hits:#?}"
    );
}

// ============================================================================
// P2-2: Python multi-stmt `pass`/`...` silent swallow & `inspect` gating/shadowing
// ============================================================================

#[test]
fn round12_audit_p2_2_python_multi_stmt_silent_swallow_and_inspect_gating_shadow() {
    let swallow_src = concat!(
        "def risky():\n",
        "    try:\n",
        "        do_work()\n",
        "    except Exception:\n",
        "        pass\n",
        "        ...\n",
    );
    let swallow_root = AstGrep::new(swallow_src, BracesLang::Python);
    let swallow_hits = scan_escape_hatches(
        "src/swallow.py",
        BracesLang::Python,
        &swallow_root,
        &EscapeHatchPolicy::default(),
        None,
    );
    assert!(
        swallow_hits
            .iter()
            .any(|f| f.rule_id == "escape-py-silent-swallow"),
        "multi-stmt pass + ellipsis except block must trigger escape-py-silent-swallow: {swallow_hits:#?}"
    );

    let star_src = "from inspect import *\n\ndef sniff(fn):\n    return signature(fn)\n";
    let star_root = AstGrep::new(star_src, BracesLang::Python);
    let star_hits = scan_escape_hatches(
        "src/star_inspect.py",
        BracesLang::Python,
        &star_root,
        &EscapeHatchPolicy::default(),
        None,
    );
    assert!(
        star_hits
            .iter()
            .any(|f| f.rule_id == "escape-py-signature-sniffing"),
        "`from inspect import *` + `signature(fn)` must trigger escape-py-signature-sniffing: {star_hits:#?}"
    );

    let shadow_src = concat!(
        "from inspect import *\n\n",
        "def safe_shadow(fn):\n",
        "    def signature(x):\n",
        "        return x\n",
        "    return signature(fn)\n",
    );
    let shadow_root = AstGrep::new(shadow_src, BracesLang::Python);
    let shadow_hits = scan_escape_hatches(
        "src/shadow.py",
        BracesLang::Python,
        &shadow_root,
        &EscapeHatchPolicy::default(),
        None,
    );
    assert!(
        !shadow_hits
            .iter()
            .any(|f| f.rule_id == "escape-py-signature-sniffing"),
        "local `def signature` shadow must produce 0 escape-py-signature-sniffing: {shadow_hits:#?}"
    );

    let method_src = "def safe_method(obj):\n    return obj.signature()\n";
    let method_root = AstGrep::new(method_src, BracesLang::Python);
    let method_hits = scan_escape_hatches(
        "src/method.py",
        BracesLang::Python,
        &method_root,
        &EscapeHatchPolicy::default(),
        None,
    );
    assert!(
        !method_hits
            .iter()
            .any(|f| f.rule_id == "escape-py-signature-sniffing"),
        "`obj.signature()` without `inspect` import must produce 0 escape-py-signature-sniffing: {method_hits:#?}"
    );
}

// ============================================================================
// P2-3: JS/TS/Java semicolon-only empty catch `{ ; }` / `{ ; ; }` (exact 1 each)
// ============================================================================

#[test]
fn round12_audit_p2_3_js_ts_java_semicolon_empty_catch_no_duplicates() -> TestResult {
    let suite = builtin_suite()?;
    let mut manifest = BracesManifest::default();
    manifest.rules.use_builtin_packs = true;
    let resolved = manifest.resolved();

    let ts_src = "export function run(): void {\n  try { work(); } catch (e) { ; }\n}\n";
    let ts_root = AstGrep::new(ts_src, BracesLang::TypeScript);
    let ts_env = ScopedTypeEnv::build(BracesLang::TypeScript, &ts_root);
    let ts_out = scan_parsed_unit(
        &ParsedSourceUnit {
            rel_path: "src/run.ts",
            lang: BracesLang::TypeScript,
            source: ts_src,
            root: &ts_root,
            type_env: &ts_env,
        },
        &resolved,
        &suite,
    );
    let ts_catch: Vec<&str> = ts_out
        .findings
        .iter()
        .filter(|f| f.rule_id.contains("empty-catch"))
        .map(|f| f.rule_id.as_str())
        .collect();
    assert_eq!(
        ts_catch,
        vec!["escape-ts-empty-catch"],
        "TS `catch (e) {{ ; }}` must report exact 1 escape-ts-empty-catch: {:#?}",
        ts_out.findings
    );

    let js_src = "export function run() {\n  try { work(); } catch (e) { ; ; }\n}\n";
    let js_root = AstGrep::new(js_src, BracesLang::JavaScript);
    let js_env = ScopedTypeEnv::build(BracesLang::JavaScript, &js_root);
    let js_out = scan_parsed_unit(
        &ParsedSourceUnit {
            rel_path: "src/run.js",
            lang: BracesLang::JavaScript,
            source: js_src,
            root: &js_root,
            type_env: &js_env,
        },
        &resolved,
        &suite,
    );
    let js_catch: Vec<&str> = js_out
        .findings
        .iter()
        .filter(|f| f.rule_id.contains("empty-catch"))
        .map(|f| f.rule_id.as_str())
        .collect();
    assert_eq!(
        js_catch,
        vec!["js-no-empty-catch"],
        "JS `catch (e) {{ ; ; }}` must report exact 1 js-no-empty-catch without duplicates: {:#?}",
        js_out.findings
    );

    let java_src = "public class Run {\n    public void run() {\n        try { work(); } catch (Exception e) { ; }\n    }\n}\n";
    let java_root = AstGrep::new(java_src, BracesLang::Java);
    let java_env = ScopedTypeEnv::build(BracesLang::Java, &java_root);
    let java_out = scan_parsed_unit(
        &ParsedSourceUnit {
            rel_path: "src/Run.java",
            lang: BracesLang::Java,
            source: java_src,
            root: &java_root,
            type_env: &java_env,
        },
        &resolved,
        &suite,
    );
    let java_catch: Vec<&str> = java_out
        .findings
        .iter()
        .filter(|f| f.rule_id.contains("empty-catch"))
        .map(|f| f.rule_id.as_str())
        .collect();
    assert_eq!(
        java_catch,
        vec!["escape-jvm-empty-catch"],
        "Java `catch (Exception e) {{ ; }}` must report exact 1 escape-jvm-empty-catch: {:#?}",
        java_out.findings
    );
    Ok(())
}

// ============================================================================
// P2-4: Python 3.12 `type Payload = dict[str, Any]` deduplicated to exact 1
// ============================================================================

#[test]
fn round12_audit_p2_4_python312_type_alias_statement_dedup() {
    let src = "from typing import Any\ntype Payload = dict[str, Any]\n";
    let root = AstGrep::new(src, BracesLang::Python);
    let env = ScopedTypeEnv::build(BracesLang::Python, &root);
    let hits = scan_escape_hatches(
        "src/py312.py",
        BracesLang::Python,
        &root,
        &EscapeHatchPolicy::default(),
        Some(&env),
    );
    let count = hits
        .iter()
        .filter(|f| f.rule_id == "escape-py-dynamic-any")
        .count();
    assert_eq!(
        count, 1,
        "Python 3.12 `type Payload = dict[str, Any]` must report exact 1 escape-py-dynamic-any: {hits:#?}"
    );
}

// ============================================================================
// P2-5: Cross-package same-symbol partial migration Fail-Closed
// ============================================================================

