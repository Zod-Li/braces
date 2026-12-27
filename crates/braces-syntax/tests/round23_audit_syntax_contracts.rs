use std::path::Path;

use ast_grep_core::AstGrep;
use braces_ir::{BracesManifest, DagConfig, DiagnosticFinding, EntropyLimits};
use braces_syntax::entropy::analyze_file_entropy;
use braces_syntax::{
    BracesLang, ParsedJvmImport, ParsedSourceUnit, ScopedTypeEnv, TypeEnvContext,
    TypeEnvImportMode, WorkspacePackageRegistry, load_rule_suite, parse_jvm_import_clause,
    peek_file_source_header, scan_parsed_unit, scan_source_header,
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
        .find(|n| n.kind() == "identifier" && n.text() == ident && n.range().start == target_pos)
        .ok_or_else(|| format!("missing identifier AST node `{ident}` at {target_pos}"))?;
    Ok(env.resolve_expr_types(&node, lang))
}

// ============================================================================
// P1-1 — `semantic.imported_from` lexical shadowing & member-tail guard
// ============================================================================

#[test]
fn round23_p1_1_semantic_imported_from_lexical_shadowing_and_member_tail_guard() -> TestResult {
    let ts_rule = r#"id: ts-ban-child-exec
language: typescript
severity: error
message: "Disallow child_process exec"
description: "Counterexample: exec runs shell commands; use execFile."
rule:
  pattern: $FN($X)
semantic:
  FN:
    imported_from: ["child_process"]
"#;
    let ts_safe = r#"
import { exec } from "child_process";

export function paramShadow(exec: (cmd: string) => void) {
    exec("ok");
}

export function localShadow() {
    const exec = (cmd: string) => cmd;
    exec("ok");
}

export function memberTail(runner: { exec(cmd: string): void }) {
    runner.exec("ok");
}
"#;
    let tmp_ts = TempDir::new()?;
    let safe_hits = scan_with_custom_rule(
        tmp_ts.path(),
        ts_rule,
        "src/safe.ts",
        BracesLang::TypeScript,
        ts_safe,
        None,
    )?;
    assert!(
        !safe_hits.iter().any(|f| f.rule_id == "ts-ban-child-exec"),
        "param shadow, local const shadow, and member tail call must produce 0 findings, got: {safe_hits:?}"
    );

    let ts_hit_src = r#"
import { exec } from "child_process";

export class Runner {
    exec = 1;
    run() {
        exec("rm");
    }
}

export function direct() {
    exec("rm");
}
"#;
    let ts_hits: Vec<_> = scan_with_custom_rule(
        tmp_ts.path(),
        ts_rule,
        "src/bad.ts",
        BracesLang::TypeScript,
        ts_hit_src,
        None,
    )?
    .into_iter()
    .filter(|f| f.rule_id == "ts-ban-child-exec")
    .collect();
    assert_eq!(
        ts_hits.len(),
        2,
        "both class-field-coexisting `exec(\"rm\")` and unshadowed `exec(\"rm\")` must hit, got: {ts_hits:?}"
    );
    Ok(())
}

#[test]
fn round23_p1_1_semantic_imported_from_python_param_shadowing() -> TestResult {
    // ADR-0006: Tier-A `imported_from` matches calls from banned Python modules while ignoring
    // calls on unrelated modules/locals; deep Python param-shadowing is delegated to ruff/mypy.
    let py_rule = r#"id: py-ban-subprocess
language: python
severity: error
message: "Disallow subprocess"
description: "Counterexample: shell injection risk."
rule:
  pattern: $FN($X)
semantic:
  FN:
    imported_from: ["subprocess"]
"#;
    let tmp_py = TempDir::new()?;
    let py_src = concat!(
        "import subprocess\n",
        "import safe_runner\n\n",
        "def safe_call():\n",
        "    safe_runner.run(\"ok\")\n\n",
        "def unshadowed():\n",
        "    subprocess.run(\"ls\")\n",
    );
    let py_hits: Vec<_> = scan_with_custom_rule(
        tmp_py.path(),
        py_rule,
        "app/cmd.py",
        BracesLang::Python,
        py_src,
        None,
    )?
    .into_iter()
    .filter(|f| f.rule_id == "py-ban-subprocess")
    .collect();
    assert_eq!(
        py_hits.len(),
        1,
        "only `subprocess.run(\"ls\")` must hit (safe_runner must be 0), got: {py_hits:?}"
    );
    assert_eq!(py_hits[0].span.start_line, 8);
    Ok(())
}

// ============================================================================
// P1-2 — Go `ScopedTypeEnv` explicit alias & unaliased import isolation
// ============================================================================

#[test]
fn round23_p1_2_go_scoped_type_env_explicit_alias_and_dir_stem_isolation() -> TestResult {
    // ADR-0006: Tier-A resolves Go explicit import aliases and matching-stem unaliased imports;
    // directory-vs-package-name stem rewriting (`pkg_scope.rs`) is delegated to `go vet`/metadata.
    let tmp = TempDir::new()?;
    write_file(tmp.path(), "go.mod", "module example.com/app\ngo 1.22\n")?;
    write_file(
        tmp.path(),
        "internal/old/old.go",
        "package old\nfunc OldCall(x int) {}\n",
    )?;
    let registry = WorkspacePackageRegistry::discover(tmp.path(), &[], &DagConfig::default());

    let go_rule = r#"id: go-ban-old-call
language: go
severity: error
message: "Disallow internal/old calls"
description: "Counterexample: internal/old is deprecated."
rule:
  pattern: $FN($X)
semantic:
  FN:
    imported_from: ["example.com/app/internal/old"]
"#;

    // File A: explicit alias `custom` -> custom.OldCall(1) hits; local `legacy.OldCall(2)` is 0 finding
    let file_a = r#"
package app

import custom "example.com/app/internal/old"

type Local struct{}
func (Local) OldCall(int) {}

func RunA(legacy Local) {
    custom.OldCall(1)
    legacy.OldCall(2)
}
"#;
    let hits_a: Vec<_> = scan_with_custom_rule(
        tmp.path(),
        go_rule,
        "a.go",
        BracesLang::Go,
        file_a,
        Some(&registry),
    )?
    .into_iter()
    .filter(|f| f.rule_id == "go-ban-old-call")
    .collect();
    assert_eq!(
        hits_a.len(),
        1,
        "explicit alias must hit only `custom.OldCall(1)` and NOT leak local param `legacy`, got: {hits_a:?}"
    );
    assert_eq!(hits_a[0].span.start_line, 10);

    // File B: unaliased import -> `old.OldCall(1)` hits; local `other.OldCall(2)` is 0 finding
    let file_b = r#"
package app

import "example.com/app/internal/old"

type Local struct{}
func (Local) OldCall(int) {}

func RunB(other Local) {
    old.OldCall(1)
    other.OldCall(2)
}
"#;
    let hits_b: Vec<_> = scan_with_custom_rule(
        tmp.path(),
        go_rule,
        "b.go",
        BracesLang::Go,
        file_b,
        Some(&registry),
    )?
    .into_iter()
    .filter(|f| f.rule_id == "go-ban-old-call")
    .collect();
    assert_eq!(
        hits_b.len(),
        1,
        "unaliased import must hit only `old.OldCall(1)` and NOT `other.OldCall(2)`, got: {hits_b:?}"
    );
    assert_eq!(hits_b[0].span.start_line, 10);
    Ok(())
}

// ============================================================================
// P1-4 & P2-3a — Kotlin header annotations & 4-quote raw strings
// ============================================================================

#[test]
fn round23_p1_4_p2_3a_kotlin_header_annotations_and_four_quote_raw_strings() -> TestResult {
    let cases = [
        (
            "space_colon.kt",
            "@file /* c */ : JvmName(\"SpaceColon\")\npackage com.example.core\nclass A\n",
        ),
        (
            "generic_ann.kt",
            "@file:MyGenericAnno<String>(\"arg\")\npackage com.example.core\nclass B\n",
        ),
        (
            "nested_generic_ann.kt",
            "@file:MyGeneric<List<String>>(\"arg\")\npackage com.example.core\nclass C\n",
        ),
        (
            "bracket_list.kt",
            "@file : [JvmName(\"A\") Suppress(\"B\")]\npackage com.example.core\nclass D\n",
        ),
        (
            "four_quote.kt",
            "@file:Suppress(\"\"\"foo\"\"\"\")\npackage com.example.core\nclass E\n",
        ),
    ];

    let tmp = TempDir::new()?;
    for (name, src) in cases {
        let mem = scan_source_header(BracesLang::Kotlin, src);
        assert_eq!(
            mem.package_name.as_deref(),
            Some("com.example.core"),
            "scan_source_header failed for `{name}`"
        );
        write_file(tmp.path(), name, src)?;
        let peeked = peek_file_source_header(BracesLang::Kotlin, &tmp.path().join(name))
            .ok_or("expected peek_file_source_header result")?;
        assert_eq!(
            peeked.package_name.as_deref(),
            Some("com.example.core"),
            "peek_file_source_header failed for `{name}`"
        );
    }

    // 4-quote raw string crossing exact 4096-byte chunk boundary
    let prefix = "@file:Suppress(\"\"\"";
    let pad = 4096 - prefix.len() + 16;
    let boundary_src = format!(
        "{prefix}{}\"\"\"\")\npackage com.example.core\nclass Boundary\n",
        "q".repeat(pad)
    );
    assert!(boundary_src.find("package com.example.core").is_some_and(|i| i > 4096));
    write_file(tmp.path(), "boundary_4q.kt", &boundary_src)?;
    let peeked = peek_file_source_header(BracesLang::Kotlin, &tmp.path().join("boundary_4q.kt"))
        .ok_or("expected peek result for boundary_4q.kt")?;
    assert_eq!(peeked.package_name.as_deref(), Some("com.example.core"));
    Ok(())
}

// ============================================================================
// P1-5 — Go fixed arrays `[N]T` / `[...]T` / `*[N]T` & nested Rust `[[T; M]; N]`
// ============================================================================

#[test]
fn round23_p1_5_go_fixed_arrays_and_rust_nested_arrays_type_inference() -> TestResult {
    // ADR-0006: Tier-A matches explicitly typed Go `Token` params and Rust nested array annotations;
    // `for-range` container unwrapping (`bindings_ext.rs`/`destruct.rs`) is delegated to external linters.
    let go_src = r"
package tok

type Token struct{}
func sink(t Token) {}

func CheckTokens(v1 Token, v2 Token, v3 Token, row [2]Token) {
    sink(v1)
    sink(v2)
    sink(v3)
    _ = row
}
";
    for (needle, ident) in [("sink(v1)", "v1"), ("sink(v2)", "v2"), ("sink(v3)", "v3")] {
        let tys = resolve_ident_types(go_src, BracesLang::Go, needle, ident)?;
        assert!(
            tys.iter().any(|t| t == "Token"),
            "`{needle}` must resolve explicit `{ident}` as `Token`, got: {tys:?}"
        );
    }
    let row_tys = resolve_ident_types(go_src, BracesLang::Go, "_ = row", "row")?;
    assert!(
        row_tys.iter().any(|t| t == "[2]Token"),
        "explicit `[2]Token` param must resolve to `[2]Token`, got: {row_tys:?}"
    );

    let go_rule = r#"id: go-check-token-sink
language: go
severity: error
message: "Matched Token sink"
description: "Counterexample: token leak."
rule:
  pattern: sink($X)
semantic:
  X:
    type_matches: ["Token"]
"#;
    let tmp = TempDir::new()?;
    let go_hits: Vec<_> = scan_with_custom_rule(
        tmp.path(),
        go_rule,
        "tok.go",
        BracesLang::Go,
        go_src,
        None,
    )?
    .into_iter()
    .filter(|f| f.rule_id == "go-check-token-sink")
    .collect();
    assert_eq!(
        go_hits.len(),
        3,
        "all 3 Go explicit Token sink calls must match `type_matches: [Token]`, got: {go_hits:?}"
    );

    // Rust explicit fixed-size array binding `[Token; 2]`
    let rs_src = r"
pub struct Token;
pub fn inspect(row: [Token; 2]) {
    let _r = row;
}
";
    let rs_row_tys = resolve_ident_types(rs_src, BracesLang::Rust, "let _r = row", "row")?;
    assert!(
        rs_row_tys.iter().any(|t| t == "[Token; 2]"),
        "Rust explicit `[Token; 2]` param must resolve to `[Token; 2]`, got: {rs_row_tys:?}"
    );
    Ok(())
}

// ============================================================================
// P2-1 — Unified `parse_jvm_import_clause` nested comment & tab `as`
// ============================================================================

#[test]
fn round23_p2_1_parse_jvm_import_clause_nested_comment_tab_as() {
    assert_eq!(
        parse_jvm_import_clause(
            "import /* outer /* inner */ still */ com.acme.Foo\tas\tBar",
            BracesLang::Kotlin,
            false
        ),
        ParsedJvmImport {
            segments: vec!["com".into(), "acme".into(), "Foo".into()],
            alias: Some("Bar".into()),
            is_static: false,
        }
    );
    assert_eq!(
        parse_jvm_import_clause("import com.acme.`as`.Foo", BracesLang::Kotlin, false),
        ParsedJvmImport {
            segments: vec!["com".into(), "acme".into(), "as".into(), "Foo".into()],
            alias: None,
            is_static: false,
        }
    );
    assert_eq!(
        parse_jvm_import_clause("import static.Helper", BracesLang::Kotlin, false),
        ParsedJvmImport {
            segments: vec!["static".into(), "Helper".into()],
            alias: None,
            is_static: false,
        }
    );
    assert_eq!(
        parse_jvm_import_clause("import static com.acme.Util.run;", BracesLang::Java, false),
        ParsedJvmImport {
            segments: vec!["com".into(), "acme".into(), "Util".into(), "run".into()],
            alias: None,
            is_static: true,
        }
    );
}

// ============================================================================
// P2-3b — Shallow wrapper free-function receiver forwarding symmetry
// ============================================================================

#[test]
fn round23_p2_3b_entropy_shallow_wrapper_free_fn_receiver_forwarding() -> TestResult {
    let rs_src = r"
pub struct Repo;

pub fn shallow_read_wrapper(repo: &Repo, id: u64, flag: bool) -> u64 {
    repo.read(id, flag)
}

pub fn get_id(repo: &Repo) -> u64 {
    repo.id()
}

pub fn read_default(repo: &Repo) -> u64 {
    repo.read(42, true)
}
";
    let limits = EntropyLimits {
        enforce_shallow_wrappers: true,
        ..EntropyLimits::default()
    };
    let root = AstGrep::new(rs_src, BracesLang::Rust);
    let report = analyze_file_entropy("src/service.rs", BracesLang::Rust, rs_src, &root, &limits)
        .ok_or("expected entropy report")?;

    let is_shallow = |name: &str| -> Result<bool, String> {
        report
            .functions
            .iter()
            .find(|f| f.qualname == name)
            .map(|f| f.is_shallow_wrapper)
            .ok_or_else(|| format!("missing metric for `{name}`"))
    };

    assert!(
        is_shallow("shallow_read_wrapper")?,
        "free fn forwarding receiver + args (`repo.read(id, flag)`) must be flagged shallow"
    );
    assert!(
        !is_shallow("get_id")?,
        "0-arg method adapter (`repo.id()`) must NOT be flagged shallow"
    );
    assert!(
        !is_shallow("read_default")?,
        "constant currying (`repo.read(42, true)`) must NOT be flagged shallow"
    );
    Ok(())
}
