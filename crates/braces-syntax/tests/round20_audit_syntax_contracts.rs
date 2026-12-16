use std::path::Path;

use ast_grep_core::AstGrep;
use braces_ir::{DagConfig, EntropyLimits};
use braces_syntax::entropy::analyze_file_entropy;
use braces_syntax::{
    BracesLang, GoBuildClass, JvmAnnValue, WorkspacePackageRegistry, clean_jvm_type_text,
    collect_kotlin_local_binding_idents, enclosing_symbol_qualname, extract_jvm_annotations,
    extract_jvm_field_annotations, inspect_kotlin_member, is_kotlin_stored_property,
    kotlin_scope_segment, parse_numeric_str_sign, peek_file_source_header, scan_source_header,
    scan_source_header_bytes,
};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_file(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(full, content)
}

fn entropy_limits() -> EntropyLimits {
    EntropyLimits {
        enforce_shallow_wrappers: true,
        ..EntropyLimits::default()
    }
}

fn find_fn_shallow(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    name_suffix: &str,
) -> Result<bool, String> {
    let root = AstGrep::new(source, lang);
    let report = analyze_file_entropy(rel_path, lang, source, &root, &entropy_limits())
        .ok_or_else(|| format!("expected entropy report for {rel_path}"))?;
    let metric = report
        .functions
        .iter()
        .find(|f| f.qualname == name_suffix || f.qualname.ends_with(&format!(".{name_suffix}")))
        .ok_or_else(|| {
            format!(
                "missing function `{name_suffix}` in {rel_path}; found: {:?}",
                report
                    .functions
                    .iter()
                    .map(|f| &f.qualname)
                    .collect::<Vec<_>>()
            )
        })?;
    Ok(metric.is_shallow_wrapper)
}

// ============================================================================
// S2 — Unified source header lexer (BOM, shebang, nested comments, annotations,
//      Kotlin backticked package segments, Kleene 3-valued Go build tags)
// ============================================================================

#[test]
fn round20_s2_header_lex_bom_shebang_comments_annotations_and_backticks() -> TestResult {
    // Kotlin: UTF-8 BOM + shebang + nested block comments + @file annotation containing `/*` string + backticked package segment
    let kt_src = "\u{feff}#!/usr/bin/env kotlin\n\
        /* outer /* nested /* deep */ still outer */\n\
           package fake.inside.comment\n\
        */\n\
        @file:Suppress(\"/* not a comment */\", \"package fake.in.ann\")\n\
        @file:JvmName(\"AppEntry\")\n\
        package com.`in`.app\n\
        class Demo\n";
    let kt_facts = scan_source_header(BracesLang::Kotlin, kt_src);
    assert_eq!(kt_facts.package_name.as_deref(), Some("com.in.app"));

    // Java: non-nested block comments (first `*/` closes comment) + leading package annotation with parens/strings
    let java_src = "\u{feff}/* outer /* still single comment */\n\
        @Deprecated(since = \"/* not comment */ (paren)\", forRemoval = false)\n\
        package com.acme.billing;\n\
        public class Invoice {}\n";
    let java_facts = scan_source_header(BracesLang::Java, java_src);
    assert_eq!(
        java_facts.package_name.as_deref(),
        Some("com.acme.billing")
    );

    // Non-nested comment contrast: in Java/Go, `/* a /* b */ package real` ends comment at first `*/`
    let go_non_nested = "/* outer /* inner */ package realpkg\n";
    let go_facts = scan_source_header(BracesLang::Go, go_non_nested);
    assert_eq!(go_facts.package_name.as_deref(), Some("realpkg"));

    // Raw bytes entry point matches UTF-8 entry point
    let byte_facts = scan_source_header_bytes(BracesLang::Kotlin, kt_src.as_bytes());
    assert_eq!(byte_facts, kt_facts);

    // peek_file_source_header expands beyond initial 4 KiB chunk across multi-byte UTF-8 comment boundary
    let tmp = TempDir::new()?;
    let mut big_kt = String::from("/* ");
    for _ in 0..2000 {
        big_kt.push_str("中文注释");
    }
    big_kt.push_str(" */\npackage com.acme.deep\nclass Deep\n");
    write_file(tmp.path(), "Deep.kt", &big_kt)?;
    let peeked = peek_file_source_header(BracesLang::Kotlin, &tmp.path().join("Deep.kt"))
        .ok_or("expected peek_file_source_header result")?;
    assert_eq!(peeked.package_name.as_deref(), Some("com.acme.deep"));
    Ok(())
}

#[test]
fn round20_s2_header_lex_go_build_kleene_three_valued_classification() {
    let ignore = scan_source_header(BracesLang::Go, "//go:build ignore\n\npackage main\n");
    assert_eq!(ignore.go_build_class, GoBuildClass::ExcludedAux);
    assert_eq!(ignore.package_name.as_deref(), Some("main"));

    let plus_ignore = scan_source_header(BracesLang::Go, "// +build ignore\n\npackage tools\n");
    assert_eq!(plus_ignore.go_build_class, GoBuildClass::ExcludedAux);

    let linux = scan_source_header(BracesLang::Go, "//go:build linux\n\npackage sys\n");
    assert_eq!(linux.go_build_class, GoBuildClass::Conditional);
    assert_eq!(linux.package_name.as_deref(), Some("sys"));

    let unconstrained = scan_source_header(BracesLang::Go, "// plain comment\npackage core\n");
    assert_eq!(unconstrained.go_build_class, GoBuildClass::Unconstrained);
    assert_eq!(unconstrained.package_name.as_deref(), Some("core"));

    // Negated `ignore` must NOT be classified as ExcludedAux under Kleene 3-valued logic
    let not_ignore = scan_source_header(BracesLang::Go, "//go:build !ignore\n\npackage active\n");
    assert_ne!(
        not_ignore.go_build_class,
        GoBuildClass::ExcludedAux,
        "`//go:build !ignore` must not be classified as ExcludedAux"
    );
    assert_eq!(not_ignore.package_name.as_deref(), Some("active"));

    // Disjunction with non-aux tag must NOT be ExcludedAux
    let ignore_or_linux =
        scan_source_header(BracesLang::Go, "//go:build ignore || linux\n\npackage active\n");
    assert_ne!(ignore_or_linux.go_build_class, GoBuildClass::ExcludedAux);
}

// ============================================================================
// S2 — WorkspacePackageRegistry::discover (Go two-tier dir reduction + go.mod)
// ============================================================================

#[test]
fn round20_s2_workspace_registry_go_two_tier_reduction_and_gomod_parsing() -> TestResult {
    let tmp = TempDir::new()?;

    // Quoted module path with `/v2` suffix + indirect dependency filtering
    write_file(
        tmp.path(),
        "go.mod",
        "module \"example.com/acme/svc/v2\"\n\n\
         go 1.22\n\n\
         require (\n\
             example.com/acme/direct v1.0.0\n\
             example.com/acme/indirectpkg v1.0.0 // indirect\n\
         )\n",
    )?;
    write_file(
        tmp.path(),
        "direct/go.mod",
        "module example.com/acme/direct\ngo 1.22\n",
    )?;
    write_file(
        tmp.path(),
        "indirectpkg/go.mod",
        "module example.com/acme/indirectpkg\ngo 1.22\n",
    )?;

    // Dir 1: Unconstrained beats Conditional; excludes ExcludedAux, main, and *_test.go
    write_file(tmp.path(), "pkg1/core.go", "package realpkg\nfunc A() {}\n")?;
    write_file(
        tmp.path(),
        "pkg1/linux_only.go",
        "//go:build linux\n\npackage condpkg\nfunc B() {}\n",
    )?;
    write_file(
        tmp.path(),
        "pkg1/gen.go",
        "//go:build ignore\n\npackage main\nfunc main() {}\n",
    )?;
    write_file(
        tmp.path(),
        "pkg1/core_test.go",
        "package realpkg_test\nfunc TestA() {}\n",
    )?;

    // Dir 2: Only Conditional + ExcludedAux -> Conditional wins over ExcludedAux
    write_file(
        tmp.path(),
        "pkg2/unix.go",
        "//go:build unix\n\npackage unixutil\nfunc U() {}\n",
    )?;
    write_file(
        tmp.path(),
        "pkg2/tool.go",
        "//go:build ignore\n\npackage auxtool\nfunc T() {}\n",
    )?;

    // Dir 3: Multiple conflicting unconstrained non-test packages -> Ambiguous
    write_file(tmp.path(), "ambig/a.go", "package alpha\nfunc A() {}\n")?;
    write_file(tmp.path(), "ambig/b.go", "package beta\nfunc B() {}\n")?;

    let registry = WorkspacePackageRegistry::discover(tmp.path(), &[], &DagConfig::default());

    // Quoted module + `/v2` short alias: `"svc"` resolves, `"v2"` does NOT hijack alias
    assert_eq!(
        registry.resolve_package_alias("example.com/acme/svc/v2"),
        Some("example.com/acme/svc/v2")
    );
    assert_eq!(
        registry.resolve_package_alias("svc"),
        Some("example.com/acme/svc/v2")
    );
    assert_eq!(
        registry.resolve_package_alias("v2"),
        None,
        "`/v2` major-version segment must not become short package alias"
    );

    // `// indirect` dependency must be filtered out of manifest_edges
    let edges = registry.manifest_edges();
    assert!(
        edges
            .iter()
            .any(|e| e.target_package == "example.com/acme/direct"),
        "direct require must appear in manifest_edges: {edges:?}"
    );
    assert!(
        !edges
            .iter()
            .any(|e| e.target_package == "example.com/acme/indirectpkg"),
        "`// indirect` require must be excluded from manifest_edges: {edges:?}"
    );

    // Two-tier Go directory package resolution
    assert_eq!(
        registry.resolve_go_import_local_name("example.com/acme/svc/v2/pkg1"),
        Some("realpkg")
    );
    assert_eq!(
        registry.resolve_go_import_local_name("example.com/acme/svc/v2/pkg2"),
        Some("unixutil")
    );
    assert_eq!(
        registry.resolve_go_import_local_name("example.com/acme/svc/v2/ambig"),
        None
    );
    assert_eq!(
        registry.resolve_go_import_local_name("github.com/external/lib/v2"),
        None
    );
    Ok(())
}

// ============================================================================
// S3 (syntax) — JVM AST annotations & Kotlin unified AST helpers
// ============================================================================

#[test]
fn round20_s3_jvm_ast_annotations_and_numeric_sign_parsing() -> TestResult {
    // Numeric sign parsing: suffixes, scientific notation, zero, unary minus
    assert_eq!(parse_numeric_str_sign("1L"), Some(1));
    assert_eq!(parse_numeric_str_sign("1e-6"), Some(1));
    assert_eq!(parse_numeric_str_sign("0.0e-5"), Some(0));
    assert_eq!(parse_numeric_str_sign("-0.0"), Some(0));
    assert_eq!(parse_numeric_str_sign("-1L"), Some(-1));
    assert_eq!(parse_numeric_str_sign("-1e-6"), Some(-1));
    assert_eq!(parse_numeric_str_sign("+42.5"), Some(1));

    // Java: comment & string literal decoys + JSR-308 type-use + inner generic non-leakage
    let java_src = r#"
public class OrderDto {
    // @NotBlank @Positive
    /* @NotNull */
    @Deprecated("@NotBlank @Positive")
    private String decoyField;

    private @Nullable String optionalName;

    private List<@NotNull String> tags;

    @DecimalMin(value = "0.0", inclusive = false)
    private BigDecimal amount;
}
"#;
    let jroot = AstGrep::new(java_src, BracesLang::Java);
    let fields: Vec<_> = jroot
        .root()
        .dfs()
        .filter(|n| n.kind() == "field_declaration")
        .collect();
    assert_eq!(fields.len(), 4);

    // Field 0: decoyField has only Deprecated, never NotBlank/Positive/NotNull from comment/string
    let decoy_anns = extract_jvm_field_annotations(&fields[0], fields[0].field("type").as_ref());
    let decoy_names: Vec<&str> = decoy_anns.iter().map(|a| a.short_name.as_str()).collect();
    assert_eq!(decoy_names, vec!["Deprecated"]);

    // Field 1: JSR-308 @Nullable on top-level type IS captured; clean_jvm_type_text strips it
    let opt_ty = fields[1].field("type");
    let opt_anns = extract_jvm_field_annotations(&fields[1], opt_ty.as_ref());
    assert!(
        opt_anns.iter().any(|a| a.short_name == "Nullable"),
        "top-level JSR-308 @Nullable must be captured, got: {opt_anns:?}"
    );
    let clean_opt_ty = clean_jvm_type_text(opt_ty.as_ref().ok_or("missing type")?);
    assert_eq!(clean_opt_ty, "String");

    // Field 2: List<@NotNull String> must NOT leak @NotNull onto the outer field
    let tags_ty = fields[2].field("type");
    let tags_anns = extract_jvm_field_annotations(&fields[2], tags_ty.as_ref());
    assert!(
        !tags_anns.iter().any(|a| a.short_name == "NotNull"),
        "inner generic `@NotNull` must not leak to outer List field, got: {tags_anns:?}"
    );
    let clean_tags_ty = clean_jvm_type_text(tags_ty.as_ref().ok_or("missing type")?);
    assert_eq!(clean_tags_ty, "List<String>");

    // Field 3: @DecimalMin(value = "0.0", inclusive = false)
    let amt_anns = extract_jvm_field_annotations(&fields[3], fields[3].field("type").as_ref());
    let dec_min = amt_anns
        .iter()
        .find(|a| a.short_name == "DecimalMin")
        .ok_or("missing DecimalMin annotation")?;
    assert_eq!(
        dec_min.value_or_named("value").and_then(JvmAnnValue::as_num_sign),
        Some(0)
    );
    assert_eq!(
        dec_min.value_or_named("inclusive").and_then(JvmAnnValue::as_bool),
        Some(false)
    );

    // Kotlin: multi-annotation @field:[NotBlank Pattern(regexp = "^[A-Z]{3}$")] + comment/string decoy
    let kt_src = r#"
class CurrencyDto(
    // @Positive
    @Deprecated("@NotBlank @Positive")
    val decoy: String,
    @field:[NotBlank Pattern(regexp = "^[A-Z]{3}$")]
    val code: String
)
"#;
    let kroot = AstGrep::new(kt_src, BracesLang::Kotlin);
    let params: Vec<_> = kroot
        .root()
        .dfs()
        .filter(|n| n.kind() == "class_parameter")
        .collect();
    assert_eq!(params.len(), 2);

    let kt_decoy = extract_jvm_annotations(&params[0]);
    assert_eq!(
        kt_decoy.iter().map(|a| a.short_name.as_str()).collect::<Vec<_>>(),
        vec!["Deprecated"]
    );

    let kt_code = extract_jvm_annotations(&params[1]);
    assert!(
        kt_code
            .iter()
            .any(|a| a.short_name == "NotBlank" && a.use_site_target.as_deref() == Some("field")),
        "missing expanded NotBlank from @field:[...]: {kt_code:?}"
    );
    let pat = kt_code
        .iter()
        .find(|a| a.short_name == "Pattern")
        .ok_or("missing expanded Pattern from @field:[...]")?;
    assert_eq!(pat.use_site_target.as_deref(), Some("field"));
    assert_eq!(
        pat.value_or_named("regexp").and_then(JvmAnnValue::as_str),
        Some("^[A-Z]{3}$")
    );
    Ok(())
}

#[test]
fn round20_s3_kotlin_ast_helpers_stored_vs_computed_and_scopes() -> TestResult {
    let kt_src = r#"
class Demo {
    val retries: Int = 0
    val computedInline: String get() = "x"
    val computedAsi: String
        get() = "y"

    val Int.extProp: Int
        get() = this + 1

    var counter: Int = 0
        get() = field
        set(value) { field = value }

    init {
        val initLocal = 1
    }

    constructor(seed: Int) {
        val ctorLocal = seed
    }

    fun run(arg: Int) {}

    companion object {
        fun run() {}
    }
}

class NamedCompanionHost {
    companion object Factory {
        fun run() {}
    }
}
"#;
    let root = AstGrep::new(kt_src, BracesLang::Kotlin);

    let mut prop_storage = std::collections::BTreeMap::new();
    let mut prop_ext = std::collections::BTreeMap::new();
    for node in root.root().dfs() {
        if node.kind() == "property_declaration"
            && let Some(member) = inspect_kotlin_member(&node)
        {
            let name = member.name_node.text().trim().to_string();
            prop_storage.insert(name.clone(), is_kotlin_stored_property(&node));
            prop_ext.insert(name, member.is_extension);
        }
    }
    assert_eq!(prop_storage.get("retries"), Some(&true));
    assert_eq!(prop_storage.get("counter"), Some(&true));
    assert_eq!(prop_storage.get("computedInline"), Some(&false));
    assert_eq!(prop_storage.get("computedAsi"), Some(&false));
    assert_eq!(prop_storage.get("extProp"), Some(&false));
    assert_eq!(prop_ext.get("extProp"), Some(&true));

    let fn_qualnames: Vec<String> = root
        .root()
        .dfs()
        .filter(|n| n.kind() == "function_declaration")
        .map(|n| enclosing_symbol_qualname(&n, BracesLang::Kotlin))
        .collect();
    assert!(fn_qualnames.contains(&"Demo.run".to_string()));
    assert!(fn_qualnames.contains(&"Demo.Companion.run".to_string()));
    assert!(fn_qualnames.contains(&"NamedCompanionHost.Factory.run".to_string()));

    let init_node = root
        .root()
        .dfs()
        .find(|n| n.kind() == "anonymous_initializer")
        .ok_or("missing init block")?;
    assert_eq!(kotlin_scope_segment(&init_node).as_deref(), Some("init"));
    assert_eq!(
        enclosing_symbol_qualname(&init_node, BracesLang::Kotlin),
        "Demo.init"
    );

    let ctor_node = root
        .root()
        .dfs()
        .find(|n| n.kind() == "secondary_constructor")
        .ok_or("missing secondary_constructor")?;
    assert_eq!(
        kotlin_scope_segment(&ctor_node).as_deref(),
        Some("constructor")
    );
    assert_eq!(
        enclosing_symbol_qualname(&ctor_node, BracesLang::Kotlin),
        "Demo.constructor"
    );

    let segments: Vec<String> = root
        .root()
        .dfs()
        .filter(|n| matches!(n.kind().as_ref(), "getter" | "setter"))
        .filter_map(|n| kotlin_scope_segment(&n))
        .collect();
    assert!(segments.contains(&"counter.get".to_string()));
    assert!(segments.contains(&"counter.set".to_string()));
    Ok(())
}

#[test]
fn round20_s3_kotlin_ast_helpers_local_bindings_isolation() {
    let kt_src = r"
val topLevelProp: Int = 1

class Demo {
    val retries: Int = 0

    init {
        val initLocal = 1
    }

    constructor(seed: Int) {
        val ctorLocal = seed
    }

    fun run(cb: (fnTypeParam: Int) -> Unit, arg: Int) {
        val localVar = arg
        cb(localVar)
    }
}
";
    let root = AstGrep::new(kt_src, BracesLang::Kotlin);
    let mut collected_locals = Vec::new();
    for node in root.root().dfs() {
        collect_kotlin_local_binding_idents(&node, &mut collected_locals);
    }
    let local_names: Vec<String> = collected_locals
        .iter()
        .map(|n| n.text().trim().to_string())
        .collect();
    for expected in ["localVar", "initLocal", "ctorLocal", "cb", "arg"] {
        assert!(
            local_names.iter().any(|n| n == expected),
            "expected local binding `{expected}` in {local_names:?}"
        );
    }
    for excluded in ["fnTypeParam", "topLevelProp", "retries"] {
        assert!(
            !local_names.iter().any(|n| n == excluded),
            "binding `{excluded}` must be excluded from local bindings: {local_names:?}"
        );
    }
}

// ============================================================================
// S5 — Shallow wrapper single-pass symbolic evaluator (`analyze_file_entropy`)
// ============================================================================

#[test]
fn round20_s5_shallow_wrapper_lock_tx_2d_exemption_and_non_closure_read() -> TestResult {
    let rs_src = r"
impl Store {
    pub fn locked_get(&self, k: &str, opts: Opts) -> Val {
        let _g = self.mutex.lock();
        self.inner.get(k, opts)
    }

    pub fn tx_update(&self, k: &str, v: Val) -> Result<(), Err> {
        self.db.transaction(|tx| self.inner.put(tx, k, v))
    }

    pub fn read_delegate(&self, k: &str, opts: Opts) -> Val {
        self.inner.read(k, opts)
    }
}
";
    assert!(
        !find_fn_shallow("src/store.rs", BracesLang::Rust, rs_src, "locked_get")?,
        "mutex.lock() (0 args) must exempt function from shallow wrapper"
    );
    assert!(
        !find_fn_shallow("src/store.rs", BracesLang::Rust, rs_src, "tx_update")?,
        "db.transaction(|tx| ...) (closure arg) must exempt function from shallow wrapper"
    );
    assert!(
        find_fn_shallow("src/store.rs", BracesLang::Rust, rs_src, "read_delegate")?,
        "self.inner.read(k, opts) (non-closure args) must be flagged as shallow wrapper"
    );
    Ok(())
}

#[test]
fn round20_s5_shallow_wrapper_ts_arrow_discarded_returns_and_param_shadowing() -> TestResult {
    // TS braceless arrow function MUST be detected as shallow wrapper
    let ts_arrow = "export const forward = (a: number, b: number) => inner(a, b);\n";
    assert!(
        find_fn_shallow("src/api.ts", BracesLang::TypeScript, ts_arrow, "forward")?,
        "TS braceless arrow forwarding params must be detected as shallow wrapper"
    );

    // Discarded return values in Rust, TS, Python MUST NOT false-positive
    let rs_discard = r"
pub fn discard_rs(a: i32, b: i32) {
    let res = helper(a, b);
    res;
}
";
    assert!(
        !find_fn_shallow("src/discard.rs", BracesLang::Rust, rs_discard, "discard_rs")?,
        "Rust `let res = helper(a, b); res;` (discarded return) must not be flagged shallow"
    );

    let ts_discard = r"
export function discardTs(a: number, b: number): void {
    const res = inner(a, b);
    res;
}
";
    assert!(
        !find_fn_shallow(
            "src/discard.ts",
            BracesLang::TypeScript,
            ts_discard,
            "discardTs"
        )?,
        "TS `const res = inner(a, b); res;` (discarded return) must not be flagged shallow"
    );

    let py_discard = r"
def discard_py(a: int, b: int) -> None:
    res = inner(a, b)
    res
";
    assert!(
        !find_fn_shallow("src/discard.py", BracesLang::Python, py_discard, "discard_py")?,
        "Python `res = inner(a, b); res` (discarded return) must not be flagged shallow"
    );

    // Parameter shadowing/transformation MUST NOT false-positive
    let rs_shadow = r"
pub fn transform_param(a: i32, b: i32) -> i32 {
    let a = a + 1;
    helper(a, b)
}
";
    assert!(
        !find_fn_shallow(
            "src/shadow.rs",
            BracesLang::Rust,
            rs_shadow,
            "transform_param"
        )?,
        "shadowed transformed parameter `let a = a + 1; helper(a, b)` must not be flagged shallow"
    );
    Ok(())
}

#[test]
fn round20_s5_shallow_wrapper_go_multireturn_higher_order_and_raii() -> TestResult {
    // Go multi-return: direct pass-through -> shallow; swapped order & global write -> NOT shallow
    let go_src = r"
package svc

var globalCount int

func DirectMulti(a int, b int) (int, error) {
    res, err := inner(a, b)
    return res, err
}

func SwappedMulti(a int, b int) (error, int) {
    res, err := inner(a, b)
    return err, res
}

func MutateGlobal(a int, b int) int {
    globalCount = a
    return inner(a, b)
}

func DeferCleanup(a int, b int) int {
    defer cleanup()
    return inner(a, b)
}
";
    assert!(
        find_fn_shallow("pkg/svc.go", BracesLang::Go, go_src, "DirectMulti")?,
        "Go `res, err := inner(a, b); return res, err` must be flagged shallow"
    );
    assert!(
        !find_fn_shallow("pkg/svc.go", BracesLang::Go, go_src, "SwappedMulti")?,
        "Go swapped multi-return `return err, res` must not be flagged shallow"
    );
    assert!(
        !find_fn_shallow("pkg/svc.go", BracesLang::Go, go_src, "MutateGlobal")?,
        "Go function mutating global state must not be flagged shallow"
    );
    assert!(
        !find_fn_shallow("pkg/svc.go", BracesLang::Go, go_src, "DeferCleanup")?,
        "Go function with `defer` RAII cleanup must not be flagged shallow"
    );

    // Higher-order parameter call MUST NOT false-positive
    let rs_hof = "pub fn apply(f: fn(i32) -> i32, x: i32) -> i32 { f(x) }\n";
    assert!(
        !find_fn_shallow("src/hof.rs", BracesLang::Rust, rs_hof, "apply")?,
        "higher-order parameter call `f(x)` must not be flagged shallow"
    );

    // Python `with` RAII
    let py_with = r"
def managed_call(a: int, b: int) -> int:
    with acquire_lock():
        return inner(a, b)
";
    assert!(
        !find_fn_shallow("src/raii.py", BracesLang::Python, py_with, "managed_call")?,
        "Python `with` context manager must not be flagged shallow"
    );

    // Java try-with-resources
    let java_twr = r"
public class Service {
    public int runManaged(int a, int b) {
        try (var scope = openScope()) {
            return inner(a, b);
        }
    }
}
";
    assert!(
        !find_fn_shallow("src/Service.java", BracesLang::Java, java_twr, "runManaged")?,
        "Java try-with-resources must not be flagged shallow"
    );

    // TypeScript `using` resource management
    let ts_using = r"
export function runManaged(a: number, b: number): number {
    using resource = acquire();
    return inner(a, b);
}
";
    assert!(
        !find_fn_shallow(
            "src/raii.ts",
            BracesLang::TypeScript,
            ts_using,
            "runManaged"
        )?,
        "TypeScript `using` resource declaration must not be flagged shallow"
    );

    // Kotlin `throw`
    let kt_throw = r"
class Service {
    fun failWrap(a: Int, b: Int): Int {
        throw makeError(a, b)
    }
}
";
    assert!(
        !find_fn_shallow("src/Service.kt", BracesLang::Kotlin, kt_throw, "failWrap")?,
        "Kotlin `throw` statement must not be flagged shallow"
    );
    Ok(())
}
