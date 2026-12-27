use ast_grep_core::AstGrep;
use braces_ir::{DiagnosticFinding, EscapeHatchPolicy, ShapePolicy};
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, extract_ts_commonjs_require, has_jvm_modifier_any,
    kotlin_effective_param_type, parse_rust_use_decl, scan_codebase_shape_with_env,
    split_rust_meta_args,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn scan_hatches(rel_path: &str, lang: BracesLang, source: &str) -> Vec<DiagnosticFinding> {
    let root = AstGrep::new(source, lang);
    let policy = EscapeHatchPolicy::default();
    scan_escape_hatches(rel_path, lang, &root, &policy, None)
}

fn resolve_ident_types(
    source: &str,
    lang: BracesLang,
    needle: &str,
    ident: &str,
) -> Result<Vec<String>, String> {
    let root = AstGrep::new(source, lang);
    let env = ScopedTypeEnv::build(lang, &root);
    let needle_pos = source
        .find(needle)
        .ok_or_else(|| format!("missing needle `{needle}`"))?;
    let ident_offset = needle
        .find(ident)
        .ok_or_else(|| format!("missing ident `{ident}` in `{needle}`"))?;
    let target_pos = needle_pos + ident_offset;
    let node = root
        .root()
        .dfs()
        .find(|n| {
            matches!(n.kind().as_ref(), "identifier" | "simple_identifier")
                && n.text() == ident
                && n.range().start == target_pos
        })
        .ok_or_else(|| format!("missing ident node `{ident}` at {target_pos}"))?;
    Ok(env.resolve_expr_types(&node, lang))
}

// ============================================================================
// P0-1 — Rust `unsafe` modifier CST detection across inline block comments
// ============================================================================

#[test]
fn round25_p0_1_rust_unsafe_modifier_cst_with_comments() {
    let src = r#"
pub async/*x*/unsafe fn danger_a() {}
pub unsafe/*x*/extern "C" fn danger_b() {}
pub const /* do not use unsafe */ extern "C" fn safe_c() {}
"#;
    let hits: Vec<_> = scan_hatches("src/ffi.rs", BracesLang::Rust, src)
        .into_iter()
        .filter(|f| f.rule_id == "escape-rs-unsafe")
        .collect();
    let lines: Vec<u32> = hits.iter().map(|f| f.span.start_line).collect();
    assert_eq!(
        hits.len(),
        2,
        "only `danger_a` (line 2) and `danger_b` (line 3) must trigger escape-rs-unsafe (not comment in `safe_c`), got: {hits:#?}"
    );
    assert!(lines.contains(&2) && lines.contains(&3));
}

// ============================================================================
// P1-1 — Kotlin `vararg` modifiers, effective type & ScopedTypeEnv resolution
// ============================================================================

#[test]
fn round25_p1_1_kotlin_vararg_modifiers_and_effective_param_type() {
    let kt_src = r"
class Foo
fun f(prev: Foo, vararg a: Foo, vararg n: Int, vararg b: Byte) {}
class Holder(prev: Foo, vararg val c: Foo)
";
    let root = AstGrep::new(kt_src, BracesLang::Kotlin);

    let fn_params: Vec<_> = root
        .root()
        .dfs()
        .filter(|n| n.kind() == "parameter")
        .collect();
    assert_eq!(fn_params.len(), 4);
    assert!(
        !has_jvm_modifier_any(&fn_params[0], &["vararg"]),
        "preceding `prev: Foo` must not inherit `vararg` across comma"
    );
    assert!(has_jvm_modifier_any(&fn_params[1], &["vararg"]));
    assert!(has_jvm_modifier_any(&fn_params[2], &["vararg"]));
    assert!(has_jvm_modifier_any(&fn_params[3], &["vararg"]));

    assert_eq!(kotlin_effective_param_type(&fn_params[0], "Foo"), "Foo");
    assert_eq!(kotlin_effective_param_type(&fn_params[1], "Foo"), "Array<Foo>");
    assert_eq!(kotlin_effective_param_type(&fn_params[2], "Int"), "IntArray");
    assert_eq!(kotlin_effective_param_type(&fn_params[3], "Byte"), "ByteArray");

    let cls_params: Vec<_> = root
        .root()
        .dfs()
        .filter(|n| n.kind() == "class_parameter")
        .collect();
    assert_eq!(cls_params.len(), 2);
    assert!(!has_jvm_modifier_any(&cls_params[0], &["vararg"]));
    assert!(has_jvm_modifier_any(&cls_params[1], &["vararg"]));
    assert_eq!(kotlin_effective_param_type(&cls_params[1], "Foo"), "Array<Foo>");
}

#[test]
fn round25_p1_1_kotlin_vararg_scoped_type_env_resolution() -> TestResult {
    // ADR-0006: Tier-A retains Kotlin vararg parameter typing (`Array<Foo>`, `IntArray`) and
    // explicit local annotations; indexing/for-loop/this-field propagation is delegated to external linters.
    let kt_src = r"
class Foo
fun useFn(vararg items: Foo, vararg nums: Int, first: Foo, item: Foo) {
    val _1 = items
    val _n = nums
    val _2 = first
    val _3 = item
}
class Box(vararg val c: Foo) {
    fun inspect(arr: Array<Foo>, one: Foo) {
        val _a = arr
        val _c = one
    }
}
";
    assert!(
        resolve_ident_types(kt_src, BracesLang::Kotlin, "val _1 = items", "items")?
            .iter()
            .any(|t| t == "Array<Foo>" || t == "Foo"),
        "vararg param `items` must resolve to `Array<Foo>` or `Foo`"
    );
    assert!(
        resolve_ident_types(kt_src, BracesLang::Kotlin, "val _n = nums", "nums")?
            .iter()
            .any(|t| t == "IntArray" || t == "Int"),
        "vararg param `nums: Int` must resolve to `IntArray` or `Int`"
    );
    assert!(
        resolve_ident_types(kt_src, BracesLang::Kotlin, "val _2 = first", "first")?
            .iter()
            .any(|t| t == "Foo"),
        "explicit `first: Foo` must resolve to `Foo`"
    );
    assert!(
        resolve_ident_types(kt_src, BracesLang::Kotlin, "val _3 = item", "item")?
            .iter()
            .any(|t| t == "Foo"),
        "explicit `item: Foo` must resolve to `Foo`"
    );
    assert!(
        resolve_ident_types(kt_src, BracesLang::Kotlin, "val _a = arr", "arr")?
            .iter()
            .any(|t| t == "Array<Foo>"),
        "explicit `arr: Array<Foo>` must resolve to `Array<Foo>`"
    );
    assert!(
        resolve_ident_types(kt_src, BracesLang::Kotlin, "val _c = one", "one")?
            .iter()
            .any(|t| t == "Foo"),
        "explicit `one: Foo` must resolve to `Foo`"
    );
    Ok(())
}

// ============================================================================
// P1-3 — `shape-parallel-option-result` does not fire on nested union containers
// ============================================================================

#[test]
fn round25_p1_3_shape_parallel_option_result_nested_union_containers() {
    let policy = ShapePolicy::default();
    let seams = vec!["api".to_string()];

    // Python: non-nullable containers holding union elements -> 0 shape-parallel-option-result
    let py_safe = concat!(
        "class SafePayload:\n",
        "    data: dict[str, int | None | str]\n",
        "    error: list[float | None | str]\n",
    );
    let py_root = AstGrep::new(py_safe, BracesLang::Python);
    let py_env = ScopedTypeEnv::build(BracesLang::Python, &py_root);
    let py_findings = scan_codebase_shape_with_env(
        &ParsedSourceUnit {
            rel_path: "app/api.py",
            lang: BracesLang::Python,
            source: py_safe,
            root: &py_root,
            type_env: &py_env,
        },
        &policy,
        &seams,
    );
    assert!(
        !py_findings
            .iter()
            .any(|f| f.rule_id == "shape-parallel-option-result"),
        "Python non-nullable union containers must NOT trigger shape-parallel-option-result, got: {py_findings:#?}"
    );

    // TS: non-nullable Record with nested union value -> 0 shape-parallel-option-result
    let ts_safe = r"
export interface SafeRecord {
    data: Record<string, string | null | number>;
    error: Record<string, string | null | number>;
}
";
    let ts_safe_root = AstGrep::new(ts_safe, BracesLang::TypeScript);
    let ts_safe_env = ScopedTypeEnv::build(BracesLang::TypeScript, &ts_safe_root);
    let ts_safe_findings = scan_codebase_shape_with_env(
        &ParsedSourceUnit {
            rel_path: "src/api.ts",
            lang: BracesLang::TypeScript,
            source: ts_safe,
            root: &ts_safe_root,
            type_env: &ts_safe_env,
        },
        &policy,
        &seams,
    );
    assert!(
        !ts_safe_findings
            .iter()
            .any(|f| f.rule_id == "shape-parallel-option-result"),
        "TS Record<string, string | null | number> must NOT trigger shape-parallel-option-result, got: {ts_safe_findings:#?}"
    );

    // Contrast: genuinely parallel nullable fields -> MUST trigger shape-parallel-option-result
    let ts_bad = r"
export interface BadResult {
    data: string | null;
    error: string | undefined;
}
";
    let ts_bad_root = AstGrep::new(ts_bad, BracesLang::TypeScript);
    let ts_bad_env = ScopedTypeEnv::build(BracesLang::TypeScript, &ts_bad_root);
    let ts_bad_findings = scan_codebase_shape_with_env(
        &ParsedSourceUnit {
            rel_path: "src/api.ts",
            lang: BracesLang::TypeScript,
            source: ts_bad,
            root: &ts_bad_root,
            type_env: &ts_bad_env,
        },
        &policy,
        &seams,
    );
    assert!(
        ts_bad_findings
            .iter()
            .any(|f| f.rule_id == "shape-parallel-option-result"),
        "genuinely parallel nullable `data`/`error` must trigger shape-parallel-option-result, got: {ts_bad_findings:#?}"
    );
}

// ============================================================================
// P1-5 — Java/Kotlin type-use annotation stripping in ScopedTypeEnv
// ============================================================================

#[test]
fn round25_p1_5_java_type_use_annotations_stripped_in_type_env() -> TestResult {
    // ADR-0006: Tier-A strips Java parameter annotations (`@NonNull`, `@Nullable`) on explicit
    // parameter declarations; `var` return/for-each inference is delegated to Error Prone.
    let java_src = r"
public class Repo {
    public void process(@NonNull User u, @Nullable User found, java.util.List<User> list) {
        User val = u;
        User held = found;
        java.util.List<User> copied = list;
    }
}
";
    let u_tys = resolve_ident_types(java_src, BracesLang::Java, "User val = u", "u")?;
    assert!(
        u_tys.iter().any(|t| t == "User") && u_tys.iter().all(|t| !t.contains('@')),
        "`@NonNull User u` must strip `@NonNull` and resolve to `User`, got: {u_tys:?}"
    );

    let found_tys = resolve_ident_types(java_src, BracesLang::Java, "User held = found", "found")?;
    assert!(
        found_tys.iter().any(|t| t == "User" || t == "User?")
            && found_tys.iter().all(|t| !t.contains('@')),
        "`@Nullable User found` must strip `@Nullable`, got: {found_tys:?}"
    );

    let list_tys =
        resolve_ident_types(java_src, BracesLang::Java, "List<User> copied = list", "list")?;
    assert!(
        list_tys.iter().any(|t| t.contains("User")) && list_tys.iter().all(|t| !t.contains('@')),
        "`List<User> list` must resolve cleanly without `@`, got: {list_tys:?}"
    );
    Ok(())
}

// ============================================================================
// P1-6 & P1-7 — TS double casts, comment directive anchoring & Kotlin typealias
// ============================================================================

#[test]
fn round25_p1_6_ts_double_cast_and_comment_suppression_line_start() {
    let cast_src = concat!(
        "export function a(x: unknown): number { return (x as NonNullable<unknown>) as number; }\n",
        "export function b(x: unknown): number { return (x as Object) as number; }\n",
        "export function c(x: unknown): Bar { return (x as object) as Bar; }\n",
    );
    let cast_hits: Vec<_> = scan_hatches("src/casts.ts", BracesLang::TypeScript, cast_src)
        .into_iter()
        .filter(|f| f.rule_id == "escape-ts-double-cast")
        .collect();
    assert_eq!(
        cast_hits.len(),
        3,
        "all 3 TS double-cast variants (NonNullable<unknown>, Object, object) must trigger escape-ts-double-cast, got: {cast_hits:#?}"
    );

    // Prose documentation comments mentioning directives mid-sentence -> 0 findings
    let doc_comments = concat!(
        "// Documentation note: never use @ts-ignore or eslint-disable in production code.\n",
        "// See ast-grep-ignore docs for details.\n",
        "export const safe = 1;\n",
    );
    let doc_hits = scan_hatches("src/docs.ts", BracesLang::TypeScript, doc_comments);
    assert!(
        doc_hits.is_empty(),
        "documentation prose mentioning directives must NOT trigger escape hatches, got: {doc_hits:#?}"
    );

    // Real anchored directives -> all 4 must trigger
    let real_directives = concat!(
        "// @ts-ignore\n",
        "export const v1 = 1;\n",
        "/* eslint-disable-next-line */\n",
        "export const v2 = 2;\n",
        "/**\n * @ts-nocheck\n */\n",
        "export const v3 = 3;\n",
        "// ast-grep-ignore\n",
        "export const v4 = 4;\n",
    );
    let dir_hits = scan_hatches("src/dirs.ts", BracesLang::TypeScript, real_directives);
    assert!(
        dir_hits.len() >= 4,
        "all 4 real TS suppression directives must be detected, got: {dir_hits:#?}"
    );
}

#[test]
fn round25_p1_7_kotlin_typealias_annotation_fqn_fidelity() {
    let safe_kt = concat!(
        "typealias MyCustom = com.acme.Suppress\n",
        "@MyCustom\n",
        "fun ok() {}\n",
    );
    let safe_hits: Vec<_> = scan_hatches("src/Safe.kt", BracesLang::Kotlin, safe_kt)
        .into_iter()
        .filter(|f| f.rule_id == "escape-suppression-kotlin")
        .collect();
    assert!(
        safe_hits.is_empty(),
        "custom `typealias MyCustom = com.acme.Suppress` must NOT trigger escape-suppression-kotlin, got: {safe_hits:#?}"
    );

    let bad_kt = concat!(
        "typealias MyReal = kotlin.Suppress\n",
        "@MyReal(\"ALL\")\n",
        "fun bad() {}\n",
    );
    let bad_hits: Vec<_> = scan_hatches("src/Bad.kt", BracesLang::Kotlin, bad_kt)
        .into_iter()
        .filter(|f| f.rule_id == "escape-suppression-kotlin")
        .collect();
    assert_eq!(
        bad_hits.len(),
        1,
        "`typealias MyReal = kotlin.Suppress` MUST trigger escape-suppression-kotlin, got: {bad_hits:#?}"
    );
}

// ============================================================================
// P2-1 — Rust meta-args & bracket literals + TS CJS `.default` destructuring
// ============================================================================

#[test]
fn round25_p2_1_rust_meta_args_bracket_literals_and_ts_cjs_default() -> TestResult {
    let args = split_rust_meta_args(
        "all(), path = r#\"a,b\"#, bytes = b\"c,d\", cstr = c\"e,f\", ch = ','",
    );
    assert_eq!(
        args,
        vec![
            "all()",
            "path = r#\"a,b\"#",
            "bytes = b\"c,d\"",
            "cstr = c\"e,f\"",
            "ch = ','"
        ]
    );

    let parsed = parse_rust_use_decl("#[doc = r#\"a]b\"#]\npub use crate::foo::Bar;")
        .ok_or("expected ParsedRustUseDecl")?;
    assert_eq!(parsed.vis, "pub");
    assert_eq!(parsed.items.len(), 1);
    assert_eq!(parsed.items[0].canonical_path(), "crate::foo::Bar");

    let ts_src = "const { a, b: c } = require(\"./mod\").default;\n";
    let ts_root = AstGrep::new(ts_src, BracesLang::TypeScript);
    let decl = ts_root
        .root()
        .dfs()
        .find(|n| n.kind() == "variable_declarator")
        .ok_or("missing variable_declarator")?;
    let entries = extract_ts_commonjs_require(&decl);
    assert!(
        entries.iter().any(|e| e.source == "./mod" && e.exported == "a" && e.local == "a"),
        "expected destructured `a` from require(\"./mod\").default, got: {entries:?}"
    );
    assert!(
        entries.iter().any(|e| e.source == "./mod" && e.exported == "b" && e.local == "c"),
        "expected destructured `b: c` from require(\"./mod\").default, got: {entries:?}"
    );
    Ok(())
}
