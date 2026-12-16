use std::path::Path;

use ast_grep_core::AstGrep;
use braces_ir::{BracesManifest, DagConfig, DiagnosticFinding, EscapeHatchPolicy};
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    BracesLang, ParsedSourceUnit, PyImportStmtFacts, ScopedTypeEnv, TypeEnvContext,
    TypeEnvImportMode, WorkspacePackageRegistry, expand_rust_use_tree_str,
    extract_python_import_node, extract_ts_commonjs_require, extract_ts_import_node,
    load_rule_suite, parse_jvm_annotation_node, parse_rust_use_decl, scan_parsed_unit,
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

fn scan_with_custom_rule(
    repo: &Path,
    rule_yaml: &str,
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    registry: Option<&WorkspacePackageRegistry>,
) -> Result<Vec<DiagnosticFinding>, Box<dyn std::error::Error>> {
    write_file(repo, "rules/custom.yml", rule_yaml)?;
    let mut manifest = BracesManifest::default();
    manifest.rules.dirs = vec!["rules".to_string()];
    let suite = load_rule_suite(repo, &manifest)?;
    let root = AstGrep::new(source, lang);
    let type_env = match registry {
        Some(reg) => ScopedTypeEnv::build_with_context(
            lang,
            &root,
            &TypeEnvContext {
                workspace_index: None,
                current_pkg: None,
                import_mode: TypeEnvImportMode::Workspace {
                    registry: reg,
                    resolve_spec: None,
                },
            },
        ),
        None => ScopedTypeEnv::build(lang, &root),
    };
    let unit = ParsedSourceUnit {
        rel_path,
        lang,
        source,
        root: &root,
        type_env: &type_env,
    };
    Ok(scan_parsed_unit(&unit, &manifest, &suite).findings)
}

fn scan_hatches(rel_path: &str, lang: BracesLang, source: &str) -> Vec<DiagnosticFinding> {
    let root = AstGrep::new(source, lang);
    let policy = EscapeHatchPolicy::default();
    scan_escape_hatches(rel_path, lang, &root, &policy, None)
}

// ============================================================================
// Seam S7 (syntax) — Rust element index vs range slice index
// ============================================================================

#[test]
fn round24_s7_rust_slice_range_index_vs_element_index() -> TestResult {
    let src = r"
pub struct Price;
pub fn inspect(items: &[Price]) {
    let single = items[0];
    let sub = &items[0..2];
    let _a = single;
    let _b = sub;
}
";
    let single_tys = resolve_ident_types(src, BracesLang::Rust, "let _a = single", "single")?;
    assert!(
        single_tys.iter().any(|t| t == "Price"),
        "`items[0]` must unwrap to `Price`, got: {single_tys:?}"
    );

    let sub_tys = resolve_ident_types(src, BracesLang::Rust, "let _b = sub", "sub")?;
    assert!(
        !sub_tys.iter().any(|t| t == "Price"),
        "`&items[0..2]` must remain a slice type (not scalar `Price`), got: {sub_tys:?}"
    );
    Ok(())
}

// ============================================================================
// Seam S8 — Rust/Python/TS AST import primitives & Go 4-quadrant pruning
// ============================================================================

#[test]
fn round24_s8_rust_use_decl_parser_trees_global_wildcards_comments_attrs() -> TestResult {
    let parsed = parse_rust_use_decl(
        "#[allow(unused_imports)]\npub use /* c */ foo::bar::{self, self as BarMod, sub::Leaf};",
    )
    .ok_or("expected ParsedRustUseDecl")?;
    assert_eq!(parsed.vis, "pub");
    assert!(!parsed.leading_global);
    assert_eq!(parsed.items.len(), 3);
    assert_eq!(parsed.items[0].canonical_path(), "foo::bar");
    assert_eq!(parsed.items[0].local_binding_name(), Some("bar"));
    assert_eq!(parsed.items[1].canonical_path(), "foo::bar");
    assert_eq!(parsed.items[1].local_binding_name(), Some("BarMod"));
    assert_eq!(parsed.items[2].canonical_path(), "foo::bar::sub::Leaf");

    let global = parse_rust_use_decl("use ::global::Foo;").ok_or("expected global use")?;
    assert!(global.leading_global);
    assert_eq!(global.items[0].canonical_path(), "global::Foo");

    let wildcards = expand_rust_use_tree_str("crate::{Color::*, Mode::*}");
    assert_eq!(wildcards.len(), 2);
    assert!(wildcards[0].is_wildcard && wildcards[0].canonical_path() == "crate::Color::*");
    assert!(wildcards[1].is_wildcard && wildcards[1].canonical_path() == "crate::Mode::*");
    Ok(())
}

#[test]
fn round24_s8_python_and_ts_ast_import_and_commonjs_require() -> TestResult {
    let py_src = concat!(
        "from ..pkg.sub import (\n",
        "    # comment with import fake\n",
        "    alpha as a,\n",
        "    beta, # trailing\n",
        ")\n",
    );
    let py_root = AstGrep::new(py_src, BracesLang::Python);
    let py_stmt = py_root
        .root()
        .dfs()
        .find(|n| n.kind() == "import_from_statement")
        .ok_or("missing python import_from_statement")?;
    let facts = extract_python_import_node(&py_stmt).ok_or("expected PyImportStmtFacts")?;
    match facts {
        PyImportStmtFacts::From {
            leading_dots,
            bare_module,
            items,
            ..
        } => {
            assert_eq!(leading_dots, 2);
            assert_eq!(bare_module, "pkg.sub");
            assert_eq!(items.len(), 2);
            assert_eq!(items[0].orig, "alpha");
            assert_eq!(items[0].alias.as_deref(), Some("a"));
            assert_eq!(items[1].orig, "beta");
        }
        PyImportStmtFacts::Plain { .. } => return Err("expected From variant".into()),
    }

    let ts_src = concat!(
        "import type { T } from \"./types\";\n",
        "import def, { x as y } from \"./es\";\n",
        "const modObj = require(\"./cjs_a\");\n",
        "const { a, b: c } = require(\"./cjs_b\");\n",
        "const OldFn = require(\"./cjs_c\").Old;\n",
    );
    let ts_root = AstGrep::new(ts_src, BracesLang::TypeScript);
    let mut es_entries = Vec::new();
    let mut cjs_entries = Vec::new();
    for node in ts_root.root().dfs() {
        if node.kind() == "import_statement" {
            es_entries.extend(extract_ts_import_node(&node));
        } else if node.kind() == "variable_declarator" {
            cjs_entries.extend(extract_ts_commonjs_require(&node));
        }
    }
    assert!(es_entries.iter().any(|e| e.local == "T" && e.is_type_only));
    assert!(es_entries.iter().any(|e| e.local == "y" && e.exported == "x"));
    assert!(cjs_entries.iter().any(|e| e.source == "./cjs_a" && e.local == "modObj"));
    assert!(cjs_entries.iter().any(|e| e.source == "./cjs_b" && e.exported == "b" && e.local == "c"));
    assert!(cjs_entries.iter().any(|e| e.source == "./cjs_c" && e.exported == "Old" && e.local == "OldFn"));
    Ok(())
}

#[test]
fn round24_s8_go_two_phase_monotonic_explicit_alias_never_overwritten() -> TestResult {
    let tmp = TempDir::new()?;
    write_file(tmp.path(), "go.mod", "module example.com/app\ngo 1.22\n")?;
    write_file(tmp.path(), "pkga/a.go", "package pkga\nfunc Run() {}\n")?;
    write_file(tmp.path(), "foo/f.go", "package foo\nfunc Run() {}\n")?;
    let registry = WorkspacePackageRegistry::discover(tmp.path(), &[], &DagConfig::default());

    let src = concat!(
        "package app\n\n",
        "import (\n",
        "    foo \"example.com/app/pkga\"\n",
        "    \"example.com/external/foo\"\n",
        ")\n\n",
        "func Main() { foo.Run() }\n",
    );
    let rule_pkga = r#"id: go-ban-pkga
language: go
severity: error
message: "Disallow pkga"
description: "Counterexample: pkga deprecated."
rule:
  pattern: $FN()
semantic:
  FN:
    imported_from: ["example.com/app/pkga"]
"#;
    let hits_pkga: Vec<_> = scan_with_custom_rule(
        tmp.path(),
        rule_pkga,
        "main.go",
        BracesLang::Go,
        src,
        Some(&registry),
    )?
    .into_iter()
    .filter(|f| f.rule_id == "go-ban-pkga")
    .collect();
    assert_eq!(
        hits_pkga.len(),
        1,
        "explicit alias `foo -> pkga` must bind `foo.Run()` to `example.com/app/pkga`, got: {hits_pkga:?}"
    );

    let rule_ext = r#"id: go-ban-ext-foo
language: go
severity: error
message: "Disallow ext foo"
description: "Counterexample: ext foo."
rule:
  pattern: $FN()
semantic:
  FN:
    imported_from: ["example.com/external/foo"]
"#;
    let hits_ext: Vec<_> = scan_with_custom_rule(
        tmp.path(),
        rule_ext,
        "main.go",
        BracesLang::Go,
        src,
        Some(&registry),
    )?
    .into_iter()
    .filter(|f| f.rule_id == "go-ban-ext-foo")
    .collect();
    assert!(
        hits_ext.is_empty(),
        "explicit alias `foo -> pkga` must NOT be overwritten by unaliased heuristic `example.com/external/foo`, got: {hits_ext:?}"
    );
    Ok(())
}

// ============================================================================
// Seam S9 — ActiveSpan non-self-shadowing, if-let isolation & match destructuring
// ============================================================================

#[test]
fn round24_s9_active_span_no_self_shadow_if_let_and_match_destructuring() -> TestResult {
    let tmp = TempDir::new()?;

    // Rust `let run = run(); run();` -> RHS hits imported_from, subsequent call shadowed
    let rs_rule = r#"id: rs-ban-legacy-run
language: rust
severity: error
message: "Disallow legacy::run"
description: "Counterexample: legacy run blocks."
rule:
  pattern: $FN()
semantic:
  FN:
    imported_from: ["legacy"]
"#;
    let rs_src = "use legacy::run;\npub fn f() {\n    let run = run();\n    run();\n}\n";
    let rs_hits: Vec<_> = scan_with_custom_rule(
        tmp.path(),
        rs_rule,
        "src/lib.rs",
        BracesLang::Rust,
        rs_src,
        None,
    )?
    .into_iter()
    .filter(|f| f.rule_id == "rs-ban-legacy-run")
    .collect();
    assert_eq!(rs_hits.len(), 1, "only RHS `run()` must hit: {rs_hits:?}");
    assert_eq!(rs_hits[0].span.start_line, 3);

    // Go `legacy := legacy.Connect(); legacy.Close()` -> RHS hits, subsequent shadowed
    let go_rule = r#"id: go-ban-legacy
language: go
severity: error
message: "Disallow legacy pkg"
description: "Counterexample: legacy driver."
rule:
  pattern: $FN()
semantic:
  FN:
    imported_from: ["example.com/legacy"]
"#;
    let go_src = "package app\nimport \"example.com/legacy\"\nfunc F() {\n    legacy := legacy.Connect()\n    legacy.Close()\n}\n";
    let go_hits: Vec<_> = scan_with_custom_rule(
        tmp.path(),
        go_rule,
        "app.go",
        BracesLang::Go,
        go_src,
        None,
    )?
    .into_iter()
    .filter(|f| f.rule_id == "go-ban-legacy")
    .collect();
    assert_eq!(go_hits.len(), 1, "only RHS `legacy.Connect()` must hit: {go_hits:?}");
    assert_eq!(go_hits[0].span.start_line, 4);

    // Rust `if let Some(x) = opt { ... } else { ... }` & `match` destructuring `Ok((next, sum))`
    let scope_src = r"
pub struct Token;
pub struct Price;
pub fn check(opt: Option<Token>, res: Result<(Token, Price), ()>, x: Price) {
    if let Some(x) = opt {
        let _in_then = x;
    } else {
        let _in_else = x;
    }
    match res {
        Ok((next, sum)) => {
            let _n = next;
            let _s = sum;
        }
        Err(_) => {}
    }
}
";
    assert!(
        resolve_ident_types(scope_src, BracesLang::Rust, "let _in_then = x", "x")?
            .iter()
            .any(|t| t == "Token")
    );
    let else_tys = resolve_ident_types(scope_src, BracesLang::Rust, "let _in_else = x", "x")?;
    assert!(
        else_tys.iter().any(|t| t == "Price") && !else_tys.iter().any(|t| t == "Token"),
        "`if let Some(x)` must not leak into `else` branch, got: {else_tys:?}"
    );
    assert!(
        resolve_ident_types(scope_src, BracesLang::Rust, "let _n = next", "next")?
            .iter()
            .any(|t| t == "Token")
    );
    assert!(
        resolve_ident_types(scope_src, BracesLang::Rust, "let _s = sum", "sum")?
            .iter()
            .any(|t| t == "Price")
    );
    Ok(())
}

// ============================================================================
// Seam S9 Resolution A & B — is_locally_bound_at vs is_import_shadowed_at,
//                            Python class/comprehension, bodyless fn type sigs
// ============================================================================

#[test]
fn round24_s9_resolution_a_import_shadowed_at_module_redef() -> TestResult {
    // Python top-level redefinition after import shadows imported `run` via `is_import_shadowed_at`
    let py_src = concat!(
        "from legacy import run\n",
        "def run():\n",
        "    return 1\n",
        "run()\n",
    );
    let py_root = AstGrep::new(py_src, BracesLang::Python);
    let py_env = ScopedTypeEnv::build(BracesLang::Python, &py_root);
    let py_call_pos = py_src.rfind("run()").ok_or("missing py call")?;
    assert!(
        py_env.is_import_shadowed_at("run", py_call_pos),
        "is_import_shadowed_at must detect module-level `def run()` after import"
    );

    let tmp = TempDir::new()?;
    let py_rule = r#"id: py-ban-legacy-run
language: python
severity: error
message: "Disallow legacy.run"
description: "Counterexample: legacy run."
rule:
  pattern: $FN()
semantic:
  FN:
    imported_from: ["legacy"]
"#;
    let hits: Vec<_> = scan_with_custom_rule(
        tmp.path(),
        py_rule,
        "app/m.py",
        BracesLang::Python,
        py_src,
        None,
    )?
    .into_iter()
    .filter(|f| f.rule_id == "py-ban-legacy-run")
    .collect();
    assert!(
        hits.is_empty(),
        "module-level redefined `run()` after import must NOT fire imported_from, got: {hits:?}"
    );
    Ok(())
}

#[test]
fn round24_s9_resolution_b_python_class_comp_and_bodyless_type_sigs() -> TestResult {
    // Python class body does NOT shadow `run` inside method scope, while `self.field` still resolves
    let py_src = concat!(
        "from legacy import run\n",
        "class C:\n",
        "    run = 123\n",
        "    price: float\n",
        "    def handle(self):\n",
        "        v = self.price\n",
        "        run()\n",
        "        return v\n",
    );
    let tmp = TempDir::new()?;
    let py_rule = r#"id: py-ban-legacy-run
language: python
severity: error
message: "Disallow legacy.run"
description: "Counterexample: legacy run."
rule:
  pattern: $FN()
semantic:
  FN:
    imported_from: ["legacy"]
"#;
    let hits: Vec<_> = scan_with_custom_rule(
        tmp.path(),
        py_rule,
        "app/cls.py",
        BracesLang::Python,
        py_src,
        None,
    )?
    .into_iter()
    .filter(|f| f.rule_id == "py-ban-legacy-run")
    .collect();
    assert_eq!(hits.len(), 1, "class attribute `run = 123` must NOT shadow method call `run()`");
    assert!(
        resolve_ident_types(py_src, BracesLang::Python, "return v", "v")?
            .iter()
            .any(|t| t == "float"),
        "`self.price` must still resolve to `float`"
    );

    // Python comprehension `[x for x in legacy]` evaluates iterable in outer scope
    let comp_src = "from legacy import items\nvals = [items for items in items]\n";
    let comp_root = AstGrep::new(comp_src, BracesLang::Python);
    let comp_env = ScopedTypeEnv::build(BracesLang::Python, &comp_root);
    let iter_pos = comp_src.rfind("items").ok_or("missing iterable items")?;
    assert!(
        !comp_env.is_import_shadowed_at("items", iter_pos),
        "first comprehension iterable must evaluate in outer scope (not self-shadowed)"
    );

    // Bodyless function-type signatures must NOT pollute enclosing scope across TS/Go/Rust/Kotlin
    for (lang, src, needle) in [
        (
            BracesLang::TypeScript,
            "import { legacy } from \"old\";\ntype Fn = (legacy: number) => void;\nlegacy();\n",
            "legacy();",
        ),
        (
            BracesLang::Go,
            "package p\nimport \"old/legacy\"\ntype Cb func(legacy int)\nfunc F() { legacy.Run() }\n",
            "legacy.Run()",
        ),
        (
            BracesLang::Rust,
            "use old::legacy;\ntype F = fn(legacy: i32);\npub fn f() { legacy(); }\n",
            "legacy();",
        ),
        (
            BracesLang::Kotlin,
            "import old.legacy\ntypealias F = (legacy: Int) -> Unit\nfun f() { legacy() }\n",
            "legacy()",
        ),
    ] {
        let root = AstGrep::new(src, lang);
        let env = ScopedTypeEnv::build(lang, &root);
        let pos = src.find(needle).ok_or("missing needle")?;
        assert!(
            !env.is_import_shadowed_at("legacy", pos),
            "bodyless function-type param `legacy` in {lang:?} must NOT shadow enclosing scope"
        );
    }
    Ok(())
}

#[test]
fn round24_s9_js_var_hoist_tdz_java_varargs_instanceof_and_go_variadic_recv_range() -> TestResult {
    // JS `var` hoisted out of inner block to enclosing function vs `let`/`const` block-scoped TDZ
    let js_src = concat!(
        "function demo() {\n",
        "    if (true) {\n",
        "        useTdz(tdz);\n",
        "        var hoisted = 1;\n",
        "        let tdz = 2;\n",
        "    }\n",
        "    useVar(hoisted);\n",
        "    useOuter(tdz);\n",
        "}\n",
    );
    let js_root = AstGrep::new(js_src, BracesLang::JavaScript);
    let js_env = ScopedTypeEnv::build(BracesLang::JavaScript, &js_root);
    let var_pos = js_src.find("hoisted)").ok_or("missing hoisted")?;
    let tdz_inside = js_src.find("tdz)").ok_or("missing inner tdz")?;
    let tdz_outside = js_src.rfind("tdz)").ok_or("missing outer tdz")?;
    assert!(
        js_env.is_import_shadowed_at("hoisted", var_pos),
        "JS `var` declared in inner `if` block must hoist to enclosing function"
    );
    assert!(
        js_env.is_import_shadowed_at("tdz", tdz_inside),
        "JS `let` must shadow enclosing scope from block start (TDZ)"
    );
    assert!(
        !js_env.is_import_shadowed_at("tdz", tdz_outside),
        "JS `let` must NOT hoist out of its declaring block"
    );

    // Java spread_parameter (`double... prices`), `for (var x : xs)`, and `instanceof` pattern
    let java_src = r"
public class Calc {
    public void run(Object obj, double... prices) {
        for (var p : prices) {
            double val = p;
        }
        if (obj instanceof Price matched) {
            Price out = matched;
        }
    }
}
";
    assert!(
        resolve_ident_types(java_src, BracesLang::Java, "double val = p", "p")?
            .iter()
            .any(|t| t == "double"),
        "Java spread_parameter + `for (var p : prices)` must infer `double`"
    );
    assert!(
        resolve_ident_types(java_src, BracesLang::Java, "Price out = matched", "matched")?
            .iter()
            .any(|t| t == "Price"),
        "Java `instanceof Price matched` pattern must bind `matched: Price`"
    );

    // Go variadic param, select receive_statement, and range `=` vs `:=`
    let go_src = r"
package p
func F(ch chan float64, prices ...float64) {
    var outer float64
    for _, outer = range prices {
        _ = outer
    }
    select {
    case v := <-ch:
        _ = v
    }
}
";
    assert!(
        resolve_ident_types(go_src, BracesLang::Go, "_ = v", "v")?
            .iter()
            .any(|t| t == "float64"),
        "Go select `case v := <-ch:` must bind `v: float64`"
    );
    let go_root = AstGrep::new(go_src, BracesLang::Go);
    let go_env = ScopedTypeEnv::build(BracesLang::Go, &go_root);
    let range_use = go_src.find("_ = outer").ok_or("missing outer")?;
    assert!(
        go_env.is_import_shadowed_at("outer", range_use),
        "Go `for _, outer = range prices` must preserve outer binding"
    );
    Ok(())
}

// ============================================================================
// Seam S10 & S11 — JVM AST suppression annotations, Go unsafe & polyglot hatches
// ============================================================================

#[test]
fn round24_s10_jvm_ast_suppression_annotations_and_reason_comments() -> TestResult {
    // parse_jvm_annotation_node populates full_name & short_name
    let kt_ann_src = "@kotlin.Suppress (\"ALL\")\nclass A\n";
    let kt_root = AstGrep::new(kt_ann_src, BracesLang::Kotlin);
    let ann_node = kt_root
        .root()
        .dfs()
        .find(|n| n.kind() == "annotation")
        .ok_or("missing annotation node")?;
    let parsed = parse_jvm_annotation_node(&ann_node);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].short_name, "Suppress");
    assert_eq!(parsed[0].full_name, "kotlin.Suppress");

    // Unjustified suppressions in Kotlin must all be caught (space before `(`, @file:[...], import alias, typealias, backtick)
    let kt_unjustified = concat!(
        "@file:[Suppress(\"A\") JvmName(\"B\")]\n",
        "import kotlin.Suppress as Mute\n",
        "typealias LocalMute = Suppress\n",
        "@Suppress (\"UNCHECKED_CAST\")\n",
        "fun a() {}\n",
        "@Mute(\"reason: fake inside string\")\n",
        "fun b() {}\n",
        "@LocalMute(\"ALL\")\n",
        "fun c() {}\n",
        "@`Suppress`(\"ALL\")\n",
        "fun d() {}\n",
    );
    let findings = scan_hatches("src/Suppress.kt", BracesLang::Kotlin, kt_unjustified);
    assert!(
        findings.len() >= 5,
        "all 5 unjustified Kotlin suppressions (incl. string decoy reason) must be flagged, got: {findings:#?}"
    );
    assert!(
        findings.iter().all(|f| f.suppression_reason.is_none()),
        "string literal `reason:` decoy must NOT populate suppression_reason, got: {findings:#?}"
    );

    // Real AST comment (including inline comment across modifiers) extracts suppression_reason
    let kt_justified = concat!(
        "@Suppress(\"UNCHECKED_CAST\") // reason: verified reified contract\n",
        "fun ok() {}\n",
    );
    let ok_findings = scan_hatches("src/Ok.kt", BracesLang::Kotlin, kt_justified);
    assert_eq!(ok_findings.len(), 1);
    assert_eq!(
        ok_findings[0].suppression_reason.as_deref(),
        Some("verified reified contract"),
        "AST comment with `reason:` across modifiers must populate suppression_reason"
    );
    Ok(())
}

#[test]
fn round24_s11_go_unsafe_escape_hatches_precision() {
    // Local variable shadowing `unsafe` -> 0 findings
    let shadow = r"
package app
type Box struct { Pointer int }
func Safe() int {
    unsafe := Box{Pointer: 1}
    return unsafe.Pointer
}
";
    assert!(
        scan_hatches("pkg/safe_shadow.go", BracesLang::Go, shadow).is_empty(),
        "local var `unsafe := Box{{}}` must produce 0 findings"
    );

    // Full Go file without `import "unsafe"` -> 0 findings
    let no_import = "package app\nfunc Safe(x int) int { return x }\n";
    assert!(
        scan_hatches("pkg/no_imp.go", BracesLang::Go, no_import).is_empty(),
        "Go file without `import \"unsafe\"` must produce 0 findings"
    );

    // Dot-import `import . "unsafe"` calling Sizeof & bare Pointer type -> MUST detect
    let dot_imp = concat!(
        "package app\n",
        "import . \"unsafe\"\n",
        "func Bad(p Pointer) uintptr { return Sizeof(p) }\n",
    );
    let dot_hits = scan_hatches("pkg/dot.go", BracesLang::Go, dot_imp);
    assert!(
        !dot_hits.is_empty(),
        "`import . \"unsafe\"` with Sizeof/Pointer must be flagged"
    );

    // Hex/octal escaped import `"unsafe"` -> MUST detect
    for (name, esc) in [
        ("pkg/hex.go", "package app\nimport \"\\x75nsafe\"\nfunc F(x int) uintptr { return unsafe.Sizeof(x) }\n"),
        ("pkg/oct.go", "package app\nimport \"\\165nsafe\"\nfunc F(x int) uintptr { return unsafe.Sizeof(x) }\n"),
    ] {
        let hits = scan_hatches(name, BracesLang::Go, esc);
        assert!(
            !hits.is_empty(),
            "escaped unsafe import in `{name}` must be detected"
        );
    }
}

#[test]
fn round24_s11_polyglot_escape_hatches_python_ts_rust_kotlin() {
    // Python: typing.cast(Any, x) detected; local class Any 0 findings; `except: "ignored"` detected
    let py_cast = "from typing import Any, cast\ndef f(x):\n    return cast(Any, x)\n";
    assert!(
        !scan_hatches("app/cast.py", BracesLang::Python, py_cast).is_empty(),
        "Python `typing.cast(Any, x)` must be detected"
    );

    let py_local_any = "class Any:\n    pass\ndef f(x: Any) -> Any:\n    return x\n";
    assert!(
        scan_hatches("app/local_any.py", BracesLang::Python, py_local_any).is_empty(),
        "local `class Any:` must produce 0 findings"
    );

    let py_swallow = "def f():\n    try:\n        work()\n    except Exception:\n        \"ignored\"\n";
    assert!(
        !scan_hatches("app/swallow.py", BracesLang::Python, py_swallow).is_empty(),
        "`except: \"ignored\"` silent swallow must be detected"
    );

    // TS `x as {} as T` double cast
    let ts_dbl = "export function castIt(x: unknown): number { return x as {} as number; }\n";
    assert!(
        !scan_hatches("src/cast.ts", BracesLang::TypeScript, ts_dbl).is_empty(),
        "TS `x as {{}} as T` double cast must be detected"
    );

    // Rust `# [test]`, `# [cfg(test)]`, `(opt.unwrap)()`, `<Option<T>>::unwrap`
    let rs_src = concat!(
        "# [test]\nfn t1() {}\n",
        "# [cfg(test)]\nmod m {}\n",
        "pub fn f(opt: Option<i32>) -> i32 { (opt.unwrap)() }\n",
        "pub fn g(opt: Option<i32>) -> i32 { <Option<i32>>::unwrap(opt) }\n",
    );
    let rs_root = AstGrep::new(rs_src, BracesLang::Rust);
    let strict_policy = EscapeHatchPolicy {
        forbid_inline_tests_and_mocks: Some(true),
        ..EscapeHatchPolicy::default()
    };
    let rs_hits = scan_escape_hatches("src/lib.rs", BracesLang::Rust, &rs_root, &strict_policy, None);
    assert!(
        rs_hits.len() >= 4,
        "Rust spaced attrs `# [test]`/`# [cfg(test)]`, `(opt.unwrap)()`, and `<Option<T>>::unwrap` must all be detected, got: {rs_hits:#?}"
    );

    // Kotlin `setAccessible(flag = true)`
    let kt_refl = "fun unlock(f: java.lang.reflect.Field) { f.setAccessible(flag = true) }\n";
    assert!(
        !scan_hatches("src/Refl.kt", BracesLang::Kotlin, kt_refl).is_empty(),
        "Kotlin `setAccessible(flag = true)` must be detected"
    );
}
