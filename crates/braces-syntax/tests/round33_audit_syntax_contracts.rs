use std::path::Path;

use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, Node};
use braces_ir::{BracesManifest, EscapeHatchPolicy, ShapePolicy};
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    AlphaBindingCache, BracesLang, LoadedRuleSuite, ParsedSourceUnit, ScopedTypeEnv,
    load_rule_suite, normalized_subtree_blake3, normalized_subtree_blake3_cached,
    scan_codebase_shape_with_env, scan_parsed_unit,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn builtin_suite() -> Result<LoadedRuleSuite, Box<dyn std::error::Error>> {
    let mut manifest = BracesManifest::default();
    manifest.rules.use_builtin_packs = true;
    manifest.rules.dirs.clear();
    manifest.rules.test_dirs.clear();
    Ok(load_rule_suite(Path::new("."), &manifest)?)
}

fn scan_with_builtins(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    suite: &LoadedRuleSuite,
) -> Vec<braces_ir::DiagnosticFinding> {
    let manifest = BracesManifest::default().resolved();
    let root = AstGrep::new(source, lang);
    let env = ScopedTypeEnv::build(lang, &root);
    let unit = ParsedSourceUnit {
        rel_path,
        lang,
        source,
        root: &root,
        type_env: &env,
    };
    scan_parsed_unit(&unit, &manifest, suite).findings
}

fn scan_shape(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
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
    scan_codebase_shape_with_env(&unit, &ShapePolicy::default(), &["api".to_owned()])
}

fn collect_ident_types_in_order(
    node: &Node<'_, StrDoc<BracesLang>>,
    env: &ScopedTypeEnv,
    lang: BracesLang,
    ident: &str,
    out: &mut Vec<(usize, Vec<String>)>,
) {
    if node.is_named() && node.text() == ident && node.children().next().is_none() {
        out.push((node.start_pos().line() + 1, env.resolve_expr_types(node, lang)));
    }
    for child in node.children() {
        collect_ident_types_in_order(&child, env, lang, ident, out);
    }
}

fn assert_cached_blake3_matches_uncached(
    node: &Node<'_, StrDoc<BracesLang>>,
    cache: &mut AlphaBindingCache,
    checked: &mut usize,
) {
    if node.is_named() {
        let expected = normalized_subtree_blake3(node);
        let actual = normalized_subtree_blake3_cached(node, cache);
        assert_eq!(
            actual,
            expected,
            "normalized_subtree_blake3_cached diverged on kind `{}` at line {}",
            node.kind(),
            node.start_pos().line() + 1
        );
        *checked += 1;
    }
    for child in node.children() {
        assert_cached_blake3_matches_uncached(&child, cache, checked);
    }
}

// ============================================================================
// P0-1: Java primitive literals & arithmetic unboxing
// ============================================================================

#[test]
fn p0_1_java_primitive_literals_and_arithmetic_unboxing_no_false_positives() -> TestResult {
    let suite = builtin_suite()?;
    let safe_java = r"class UnboxingCheck {
    boolean cases(Integer i, Integer n, Integer boxedInt, Integer a, Double d, Boolean flag) {
        boolean c1 = i % 2 == 0;
        boolean c2 = i.intValue() % 2 == 0;
        boolean c3 = ++n % 10 == 0;
        boolean c4 = boxedInt == 0;
        boolean c5 = (a + 1) == 0;
        boolean c6 = (-a) == 0;
        boolean c7 = d == 0.0;
        boolean c8 = flag == true;
        return c1 && c2 && c3 && c4 && c5 && c6 && c7 && c8;
    }
}
";
    let safe_hits: Vec<_> = scan_with_builtins("src/UnboxingCheck.java", BracesLang::Java, safe_java, &suite)
        .into_iter()
        .filter(|f| f.rule_id == "java-no-boxed-primitive-equality")
        .collect();
    assert!(
        safe_hits.is_empty(),
        "Java primitive literals and unboxed arithmetic must NOT trigger java-no-boxed-primitive-equality: {safe_hits:#?}"
    );

    let unsafe_java = r"class BoxedEquality {
    boolean bad() {
        Integer a = 128;
        Integer b = 128;
        return a == b;
    }
}
";
    let unsafe_hits: Vec<_> =
        scan_with_builtins("src/BoxedEquality.java", BracesLang::Java, unsafe_java, &suite)
            .into_iter()
            .filter(|f| f.rule_id == "java-no-boxed-primitive-equality")
            .collect();
    assert_eq!(
        unsafe_hits.len(),
        1,
        "Integer a = 128; Integer b = 128; a == b MUST trigger java-no-boxed-primitive-equality: {unsafe_hits:#?}"
    );
    Ok(())
}

// ============================================================================
// P0-2: ScopedTypeEnv shadowing & rs-no-clone-on-copy-primitive test exemptions
// ============================================================================

#[test]
fn p0_2_rust_shadowing_blocks_outer_type_leak_while_preserving_rhs() -> TestResult {
    let suite = builtin_suite()?;

    let rs_shadow = r#"fn opaque() -> String { String::new() }
fn opaque_iter() -> Vec<String> { Vec::new() }

pub fn same_scope_shadow(checksum: bool) -> Option<String> {
    let checksum = checksum.then_some(String::from("ok"));
    checksum.clone()
}

pub fn inner_and_loop_and_closure_shadow(x: u64) -> Vec<String> {
    let mut out = Vec::new();
    {
        let x = opaque();
        out.push(x.clone());
    }
    for x in opaque_iter() {
        out.push(x.clone());
    }
    let f = |x: String| x.clone();
    let g = |x| {
        let _: String = x;
        String::new()
    };
    let h = |x| x.clone();
    let _ = (f, g, h);
    out
}
"#;
    let hits: Vec<_> = scan_with_builtins("src/shadow.rs", BracesLang::Rust, rs_shadow, &suite)
        .into_iter()
        .filter(|f| f.rule_id == "rs-no-clone-on-copy-primitive")
        .collect();
    assert!(
        hits.is_empty(),
        "shadowed opaque bindings in Rust must NOT trigger rs-no-clone-on-copy-primitive: {hits:#?}"
    );

    // Verify RHS `checksum` on `let checksum = checksum.then_some(...)` still resolves to `bool`,
    // while subsequent `checksum.clone()` resolves to empty (unknown).
    let root = AstGrep::new(rs_shadow, BracesLang::Rust);
    let env = ScopedTypeEnv::build(BracesLang::Rust, &root);
    let mut occurrences = Vec::new();
    collect_ident_types_in_order(&root.root(), &env, BracesLang::Rust, "checksum", &mut occurrences);
    let rhs_types: Vec<_> = occurrences
        .iter()
        .filter(|(line, _)| *line == 5)
        .map(|(_, tys)| tys.clone())
        .collect();
    assert!(
        rhs_types
            .iter()
            .any(|tys| tys.iter().any(|t| t == "bool")),
        "RHS `checksum` in `let checksum = checksum.then_some(...)` must still resolve to `bool`: {occurrences:?}"
    );
    let after_shadow_types: Vec<_> = occurrences
        .iter()
        .filter(|(line, _)| *line == 6)
        .map(|(_, tys)| tys.clone())
        .collect();
    assert!(
        after_shadow_types.iter().all(|tys| !tys.iter().any(|t| t == "bool")),
        "post-shadow `checksum` must NOT inherit outer `bool`: {occurrences:?}"
    );

    // Control: cloning outer `x: u64` outside the shadowing scope must still trigger.
    let rs_control = r"fn opaque() -> String { String::new() }
pub fn control(x: u64) -> u64 {
    {
        let x = opaque();
        let _ = x.clone();
    }
    x.clone()
}
";
    let control_hits: Vec<_> =
        scan_with_builtins("src/control.rs", BracesLang::Rust, rs_control, &suite)
            .into_iter()
            .filter(|f| f.rule_id == "rs-no-clone-on-copy-primitive")
            .collect();
    assert_eq!(
        control_hits.len(),
        1,
        "outer `x.clone()` after inner shadowing block ends must still hit: {control_hits:#?}"
    );
    Ok(())
}

#[test]
fn p0_2_polyglot_shadowing_blocks_outer_type_leak_in_ts_kotlin_python() -> TestResult {
    let suite = builtin_suite()?;

    // TypeScript: inner `const x = opaque()` and unannotated param `(x) => ...` shadow outer `x: number[]`
    let ts_src = r"declare function opaque(): Record<string, string>;
export function outer(x: number[]) {
    {
        const x = opaque();
        for (const k in x) { console.warn(k); }
    }
    const fnRef = (x) => {
        for (const k in x) { console.warn(k); }
    };
    return fnRef;
}
";
    let ts_hits: Vec<_> = scan_with_builtins("src/shadow.ts", BracesLang::TypeScript, ts_src, &suite)
        .into_iter()
        .filter(|f| f.rule_id == "ts-no-for-in-array")
        .collect();
    assert!(
        ts_hits.is_empty(),
        "TS inner unknown binding & unannotated param must shadow outer array type: {ts_hits:#?}"
    );

    // Python: inner unannotated param & `x = opaque()` shadow outer `x: float`
    let py_src = r"def outer(x: float, y: float) -> bool:
    def inner(x):
        return x == y
    x = opaque()
    return x == y
";
    let py_hits: Vec<_> = scan_with_builtins("src/shadow.py", BracesLang::Python, py_src, &suite)
        .into_iter()
        .filter(|f| f.rule_id == "py-no-float-equality")
        .collect();
    assert!(
        py_hits.is_empty(),
        "Python unannotated param and opaque reassignment must shadow outer `float`: {py_hits:#?}"
    );

    // Kotlin: inner `val x = opaque()` shadows outer `val x: Double`
    let kt_src = r"fun outer(x: Double) {
    run {
        val x = opaque()
        println(x)
    }
}
";
    let kt_root = AstGrep::new(kt_src, BracesLang::Kotlin);
    let kt_env = ScopedTypeEnv::build(BracesLang::Kotlin, &kt_root);
    let mut kt_occ = Vec::new();
    collect_ident_types_in_order(&kt_root.root(), &kt_env, BracesLang::Kotlin, "x", &mut kt_occ);
    let line4: Vec<_> = kt_occ
        .iter()
        .filter(|(line, _)| *line == 4)
        .map(|(_, tys)| tys.clone())
        .collect();
    assert!(
        line4.iter().all(|tys| !tys.iter().any(|t| t == "Double")),
        "Kotlin inner `val x = opaque()` must shadow outer `Double`: {kt_occ:?}"
    );
    Ok(())
}

#[test]
fn p0_2_rs_no_clone_on_copy_primitive_exempts_non_prod_paths_and_cfg_test() -> TestResult {
    let suite = builtin_suite()?;
    let clone_src = "fn dup(id: u64) -> u64 { id.clone() }\n";

    for exempt_path in [
        "tests/integration.rs",
        "src/helper_test.rs",
        "benches/perf.rs",
        "examples/demo.rs",
    ] {
        let hits: Vec<_> = scan_with_builtins(exempt_path, BracesLang::Rust, clone_src, &suite)
            .into_iter()
            .filter(|f| f.rule_id == "rs-no-clone-on-copy-primitive")
            .collect();
        assert!(
            hits.is_empty(),
            "non-production path `{exempt_path}` must be exempt from rs-no-clone-on-copy-primitive: {hits:#?}"
        );
    }

    let cfg_test_src = r"pub fn prod(id: u64) -> u64 {
    id.clone()
}

#[cfg(test)]
mod tests {
    #[test]
    fn inside_cfg_test() {
        let id: u64 = 42;
        let _ = id.clone();
    }
}
";
    let hits: Vec<_> = scan_with_builtins("src/lib.rs", BracesLang::Rust, cfg_test_src, &suite)
        .into_iter()
        .filter(|f| f.rule_id == "rs-no-clone-on-copy-primitive")
        .collect();
    assert_eq!(
        hits.len(),
        1,
        "only production `prod` (line 2) should hit, while #[cfg(test)] mod must be exempt: {hits:#?}"
    );
    assert_eq!(hits[0].span.start_line, 2);
    Ok(())
}

// ============================================================================
// P0-3: escape-test-focus-hijack exempts framework `.only` helper wrappers
// ============================================================================

#[test]
fn p0_3_escape_test_focus_hijack_exempts_helper_wrappers_and_catches_real_focus() {
    let policy = EscapeHatchPolicy::default();

    let wrapper_src = r"test.only = (text, fn) => {
    it.only(text, fn);
};

const suite = {
    only(t, fn) {
        it.only(t, fn);
    },
};

function runOnly(name, fn) {
    return it.only(name, fn);
}
";
    let wrapper_root = AstGrep::new(wrapper_src, BracesLang::TypeScript);
    let wrapper_hits: Vec<_> = scan_escape_hatches(
        "tests/framework_helper.test.ts",
        BracesLang::TypeScript,
        &wrapper_root,
        &policy,
        None,
    )
    .into_iter()
    .filter(|f| f.rule_id == "escape-test-focus-hijack")
    .collect();
    assert!(
        wrapper_hits.is_empty(),
        "test framework `.only` wrapper definitions must NOT trigger escape-test-focus-hijack: {wrapper_hits:#?}"
    );

    let real_focus_src = r#"describe("payments", () => {
    it.only("charges card", () => {});
    test.only("refunds card", () => {});
    fit("validates cvv", () => {});
});
fdescribe("focused suite", () => {});
"#;
    let real_root = AstGrep::new(real_focus_src, BracesLang::TypeScript);
    let real_hits: Vec<_> = scan_escape_hatches(
        "tests/payments.test.ts",
        BracesLang::TypeScript,
        &real_root,
        &policy,
        None,
    )
    .into_iter()
    .filter(|f| f.rule_id == "escape-test-focus-hijack")
    .collect();
    assert_eq!(
        real_hits.len(),
        4,
        "all 4 real focus hijack calls (it.only, test.only, fit, fdescribe) MUST be caught: {real_hits:#?}"
    );
}

// ============================================================================
// P1-1: AlphaBindingCache byte-for-byte equivalence with uncached blake3
// ============================================================================

#[test]
fn p1_1_normalized_subtree_blake3_cached_matches_uncached_byte_for_byte() {
    let samples = [
        (
            BracesLang::Rust,
            r"pub fn compute(alpha: i32, beta: i32) -> i32 {
    let acc = alpha + beta;
    let res = {
        let acc = acc * 2;
        acc + beta
    };
    res - alpha
}
pub fn second(x: i32) -> i32 { x + 1 }
",
        ),
        (
            BracesLang::TypeScript,
            r"export function score(a: number, b: number): number {
    const sum = a + b;
    if (sum > 0) {
        const inner = sum * 2;
        return inner - a;
    }
    return b;
}
",
        ),
        (
            BracesLang::Python,
            r"def calc(x, y):
    total = x + y
    for item in range(total):
        total += item
    return total
",
        ),
        (
            BracesLang::Java,
            r"class MathOps {
    int run(int a, int b) {
        int s = a + b;
        return s * 2 + a;
    }
}
",
        ),
    ];

    for (lang, src) in samples {
        let root = AstGrep::new(src, lang);
        let mut cache = AlphaBindingCache::default();
        let mut checked = 0usize;
        assert_cached_blake3_matches_uncached(&root.root(), &mut cache, &mut checked);
        assert!(
            checked >= 10,
            "expected at least 10 named nodes checked for {lang:?}, got {checked}"
        );
    }
}

// ============================================================================
// P1-3: sql-no-select-star exempts EXISTS (SELECT * FROM ...)
// ============================================================================

#[test]
fn p1_3_sql_no_select_star_exempts_exists_subquery_and_catches_outer_or_derived() -> TestResult {
    let suite = builtin_suite()?;

    let valid_sql = "\
SELECT id FROM owners WHERE NOT EXISTS (SELECT * FROM vets WHERE id = 1);\n\
SELECT id FROM users WHERE EXISTS (SELECT * FROM orders WHERE orders.user_id = users.id);\n";
    let valid_hits: Vec<_> = scan_with_builtins("sql/valid.sql", BracesLang::Sql, valid_sql, &suite)
        .into_iter()
        .filter(|f| f.rule_id == "sql-no-select-star")
        .collect();
    assert!(
        valid_hits.is_empty(),
        "EXISTS / NOT EXISTS (SELECT * FROM ...) must NOT trigger sql-no-select-star: {valid_hits:#?}"
    );

    let invalid_sql = "\
SELECT * FROM users WHERE EXISTS (SELECT 1 FROM orders);\n\
SELECT id FROM users WHERE EXISTS (SELECT 1 FROM (SELECT * FROM orders) t);\n";
    let invalid_hits: Vec<_> =
        scan_with_builtins("sql/invalid.sql", BracesLang::Sql, invalid_sql, &suite)
            .into_iter()
            .filter(|f| f.rule_id == "sql-no-select-star")
            .collect();
    assert_eq!(
        invalid_hits.len(),
        2,
        "outer SELECT * and derived-table SELECT * inside EXISTS MUST trigger sql-no-select-star: {invalid_hits:#?}"
    );
    Ok(())
}

// ============================================================================
// P1-4: shape-parallel-option-result tightened to real result/error/Either
// ============================================================================

#[test]
fn p1_4_shape_parallel_option_result_precision_exempts_configs_chains_defaults_trees() {
    let rs_src = r"pub struct HyperlinkEnvironment {
    pub host: Option<String>,
    pub wsl_prefix: Option<String>,
}

pub struct BytesChainBody<T, U> {
    pub first: Option<T>,
    pub second: Option<U>,
}

#[derive(Default)]
pub struct Attrs {
    pub path: Option<String>,
    pub rejection: Option<(u8, String)>,
}

pub struct TreeNode {
    pub left: Option<Box<TreeNode>>,
    pub right: Option<Box<TreeNode>>,
}

pub struct RpcResult<T, E> {
    pub data: Option<T>,
    pub error: Option<E>,
}

pub struct User;
pub struct ApiError;

pub struct FetchOut {
    pub user: Option<User>,
    pub err: Option<ApiError>,
}

pub struct Either<L, R> {
    pub left: Option<L>,
    pub right: Option<R>,
}
";
    let hits: Vec<_> = scan_shape("src/api.rs", BracesLang::Rust, rs_src)
        .into_iter()
        .filter(|f| f.rule_id == "shape-parallel-option-result")
        .collect();

    for exempt in ["HyperlinkEnvironment", "BytesChainBody", "Attrs", "TreeNode"] {
        assert!(
            !hits.iter().any(|f| f.message.contains(exempt)),
            "`{exempt}` must NOT trigger shape-parallel-option-result: {hits:#?}"
        );
    }

    for required in ["RpcResult", "FetchOut", "Either"] {
        assert!(
            hits.iter().any(|f| f.message.contains(required)),
            "`{required}` MUST trigger shape-parallel-option-result: {hits:#?}"
        );
    }
}
