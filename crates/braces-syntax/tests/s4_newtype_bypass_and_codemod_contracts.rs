use std::fs;

use ast_grep_core::AstGrep;
use braces_ir::ShapePolicy;
use braces_syntax::{
    BracesLang, CodemodPlanOptions, ParsedSourceUnit, ScopedTypeEnv, plan_codemod_on_repo,
    plan_codemod_on_repo_with_options, resolve_package, resolve_package_with_hint,
    scan_codebase_shape_with_env,
};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn scan_shape(rel_path: &str, lang: BracesLang, src: &str) -> Vec<braces_ir::DiagnosticFinding> {
    let root = AstGrep::new(src, lang);
    let env = ScopedTypeEnv::build(lang, &root);
    let unit = ParsedSourceUnit {
        rel_path,
        lang,
        source: src,
        root: &root,
        type_env: &env,
    };
    scan_codebase_shape_with_env(&unit, &ShapePolicy::default(), &["api".to_owned()])
}

#[test]
fn e03_rust_newtype_bypasses_and_legit_guards() {
    let bad_rust = concat!(
        "pub struct PosInt(i64);\n",
        "impl PosInt {\n",
        "    pub fn try_new(v: i64) -> Result<Self, &'static str> {\n",
        "        if v <= 0 { return Err(\"bad\"); }\n",
        "        Ok(Self(v))\n",
        "    }\n",
        "    pub fn from_raw(v: i64) -> Self { Self { 0: v } }\n",
        "    pub fn new_unchecked(v: i64) -> Self { PosInt { 0: v } }\n",
        "    pub fn from_unchecked(v: i64) -> Self { unsafe { std::mem::transmute(v) } }\n",
        "}\n",
        "impl TryFrom<i64> for PosInt {\n",
        "    type Error = &'static str;\n",
        "    fn try_from(v: i64) -> Result<Self, Self::Error> { Ok(Self(v)) }\n",
        "}\n",
    );
    let hits = scan_shape("crates/core/src/pos.rs", BracesLang::Rust, bad_rust);
    let leaky: Vec<_> = hits
        .iter()
        .filter(|f| f.rule_id == "shape-leaky-unvalidated-newtype")
        .collect();
    assert!(
        leaky.len() >= 4,
        "expected >= 4 leaky newtype bypasses in Rust sample, got {}: {leaky:#?}",
        leaky.len()
    );

    let clean_rust = concat!(
        "pub struct ValidPos(i64);\n",
        "impl ValidPos {\n",
        "    pub fn try_new(v: i64) -> Result<Self, &'static str> {\n",
        "        if v <= 0 { return Err(\"neg\"); }\n",
        "        Ok(Self(v))\n",
        "    }\n",
        "}\n",
        "impl TryFrom<i64> for ValidPos {\n",
        "    type Error = &'static str;\n",
        "    fn try_from(v: i64) -> Result<Self, Self::Error> {\n",
        "        match v > 0 {\n",
        "            true => Ok(Self(v)),\n",
        "            false => Err(\"neg\"),\n",
        "        }\n",
        "    }\n",
        "}\n",
    );
    let clean_hits = scan_shape("crates/core/src/valid.rs", BracesLang::Rust, clean_rust);
    assert!(
        !clean_hits
            .iter()
            .any(|f| f.rule_id == "shape-leaky-unvalidated-newtype"),
        "guarded Rust constructors must not false-positive: {clean_hits:#?}"
    );
}

#[test]
fn e03_typescript_as_and_angle_bracket_brand_bypasses() {
    let ts_src = concat!(
        "export type PriceCents = number & { readonly __brand: 'PriceCents' };\n",
        "export function bypassAs(raw: number): PriceCents { return raw as PriceCents; }\n",
        "export function bypassAngle(raw: number): PriceCents { return <PriceCents>raw; }\n",
    );
    let hits = scan_shape("web/src/price.ts", BracesLang::TypeScript, ts_src);
    let leaky: Vec<_> = hits
        .iter()
        .filter(|f| f.rule_id == "shape-leaky-unvalidated-newtype")
        .collect();
    assert!(
        leaky.len() >= 2,
        "expected both `as Brand` and `<Brand>x` bypasses detected: {leaky:#?}"
    );
}

#[test]
fn e03_python_mutable_dataclass_cast_and_setattr_bypasses() {
    let py_src = concat!(
        "from dataclasses import dataclass\n",
        "from typing import NewType, cast\n",
        "import typing\n",
        "OrderId = NewType('OrderId', str)\n",
        "@dataclass\n",
        "class MutableQty:\n",
        "    amount: int\n",
        "    def __post_init__(self):\n",
        "        if self.amount <= 0:\n",
        "            raise ValueError('bad')\n",
        "def mk1(x: str) -> OrderId:\n",
        "    return cast(OrderId, x)\n",
        "def mk2(x: str) -> OrderId:\n",
        "    return typing.cast(OrderId, x)\n",
        "def mk3(x: str) -> OrderId:\n",
        "    return OrderId(x)\n",
        "def mutate(q: MutableQty, v: int):\n",
        "    object.__setattr__(q, 'amount', v)\n",
    );
    let hits = scan_shape("svc/domain.py", BracesLang::Python, py_src);
    let leaky: Vec<_> = hits
        .iter()
        .filter(|f| f.rule_id == "shape-leaky-unvalidated-newtype")
        .collect();
    assert!(
        leaky.len() >= 3,
        "expected Python mutable dataclass / cast / object.__setattr__ bypasses: {leaky:#?}"
    );
}

#[test]
fn e03_go_direct_type_conversion_bypass_vs_guarded_constructor() {
    let go_src = concat!(
        "package domain\n",
        "import \"errors\"\n",
        "type UserId string\n",
        "func NewUserId(raw string) (UserId, error) {\n",
        "    if raw == \"\" {\n",
        "        return \"\", errors.New(\"empty\")\n",
        "    }\n",
        "    return UserId(raw), nil\n",
        "}\n",
        "func Bypass(raw string) UserId {\n",
        "    return UserId(raw)\n",
        "}\n",
    );
    let hits = scan_shape("pkg/domain/user.go", BracesLang::Go, go_src);
    let leaky: Vec<_> = hits
        .iter()
        .filter(|f| f.rule_id == "shape-leaky-unvalidated-newtype")
        .collect();
    assert_eq!(
        leaky.len(),
        1,
        "only unguarded Bypass conversion should trigger shape-leaky-unvalidated-newtype: {leaky:#?}"
    );
    assert!(leaky[0].span.start_line >= 10);
}

#[test]
fn e04_codemod_plan_options_controls_test_inclusion_and_reexports_exist() -> TestResult {
    let tmp = TempDir::new()?;
    let root = tmp.path();
    fs::create_dir_all(root.join("src"))?;
    fs::create_dir_all(root.join("tests"))?;
    fs::write(root.join("src/lib.rs"), "pub fn f() -> i32 { old_fn() }\n")?;
    fs::write(root.join("tests/t.rs"), "#[test] fn t() { let _ = old_fn(); }\n")?;
    let spec_path = root.join("codemod.yml");
    fs::write(
        &spec_path,
        concat!(
            "id: rename-old-fn\n",
            "language: rust\n",
            "rule:\n",
            "  pattern: old_fn()\n",
            "fix: new_fn()\n",
        ),
    )?;

    let default_plan = plan_codemod_on_repo(root, &spec_path, &[], &[])?;
    assert!(
        default_plan.edits.iter().any(|e| e.file_path == "src/lib.rs")
            && !default_plan.edits.iter().any(|e| e.file_path == "tests/t.rs"),
        "default plan_codemod_on_repo must exclude test files: {:?}",
        default_plan.edits
    );

    let with_tests = plan_codemod_on_repo_with_options(
        root,
        &spec_path,
        CodemodPlanOptions {
            control_plane_globs: &[],
            ignores: &[],
            include_tests: true,
        },
    )?;
    assert!(
        with_tests.edits.iter().any(|e| e.file_path == "src/lib.rs")
            && with_tests.edits.iter().any(|e| e.file_path == "tests/t.rs"),
        "include_tests=true must include tests/t.rs: {:?}",
        with_tests.edits
    );

    // Public re-export compatibility check.
    let dag_cfg = braces_ir::DagConfig::default();
    let _ = resolve_package("crates/core/src/lib.rs", &dag_cfg);
    let _ = resolve_package_with_hint("crates/core/src/lib.rs", None, &dag_cfg);
    Ok(())
}
