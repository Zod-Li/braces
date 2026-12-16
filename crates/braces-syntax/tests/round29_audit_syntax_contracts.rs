use std::path::Path;

use ast_grep_core::AstGrep;
use braces_ir::{BracesManifest, DiagnosticFinding, EscapeHatchPolicy};
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, load_rule_suite, scan_parsed_unit,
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

fn scan_hatches(rel_path: &str, lang: BracesLang, source: &str) -> Vec<DiagnosticFinding> {
    let root = AstGrep::new(source, lang);
    let policy = EscapeHatchPolicy::default();
    scan_escape_hatches(rel_path, lang, &root, &policy, None)
}

// ============================================================================
// S38 — `semantic.imported_from` through TypeScript `<T>expr` type_assertion
// ============================================================================

#[test]
fn round29_s38_semantic_imported_from_ts_angle_bracket_type_assertion() -> TestResult {
    let tmp = TempDir::new()?;
    let rule_yaml = r#"id: ts-ban-legacy-db
language: typescript
severity: error
message: "Disallow legacy-db calls"
description: "Counterexample: legacy-db is deprecated."
rule:
  pattern: $FN($Q)
semantic:
  FN:
    imported_from: ["legacy-db"]
"#;
    write_file(tmp.path(), "rules/legacy_db.yml", rule_yaml)?;
    let mut manifest = BracesManifest::default();
    manifest.rules.dirs = vec!["rules".to_string()];
    let suite = load_rule_suite(tmp.path(), &manifest)?;

    let ts_src = concat!(
        "import { runQuery, client } from \"legacy-db\";\n",
        "import { safeQuery } from \"safe-db\";\n",
        "type Fn = (q: string) => void;\n",
        "type Cli = { exec(q: string): void };\n",
        "export function run(q: string) {\n",
        "  (<Fn>runQuery)(q);\n",
        "  (<Cli>client).exec(q);\n",
        "  (<Fn>safeQuery)(q);\n",
        "}\n",
    );
    let root = AstGrep::new(ts_src, BracesLang::TypeScript);
    let env = ScopedTypeEnv::build(BracesLang::TypeScript, &root);
    let unit = ParsedSourceUnit {
        rel_path: "src/repo.ts",
        lang: BracesLang::TypeScript,
        source: ts_src,
        root: &root,
        type_env: &env,
    };
    let hits: Vec<_> = scan_parsed_unit(&unit, &manifest, &suite)
        .findings
        .into_iter()
        .filter(|f| f.rule_id == "ts-ban-legacy-db")
        .collect();
    let mut lines: Vec<u32> = hits.iter().map(|f| f.span.start_line).collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        vec![6, 7],
        "both `(<Fn>runQuery)(q)` (line 6) and `(<Cli>client).exec(q)` (line 7) must hit `ts-ban-legacy-db`, while `safeQuery` (line 8) must not: {hits:#?}"
    );
    Ok(())
}

// ============================================================================
// S39 — Python parenthesized callees & TS 5.4 `NoInfer` double-cast lattice
// ============================================================================

#[test]
fn round29_s39_python_parenthesized_callees_and_ts_noinfer_double_cast() {
    let py_src = concat!(
        "import builtins\n",
        "import inspect\n",
        "import typing\n",
        "from typing import Any, cast\n",
        "def bad(x, obj, f):\n",
        "    a = (cast)(Any, x)\n",
        "    b = (typing.cast)(val=x, typ=Any)\n",
        "    c = (getattr)(obj, \"price\", 0)\n",
        "    d = (builtins.getattr)(obj, \"price\", 0)\n",
        "    e = (inspect.signature)(f)\n",
        "    return (a, b, c, d, e)\n",
    );
    let py_hits = scan_hatches("app/parens.py", BracesLang::Python, py_src);
    for (line, label) in [
        (6, "(cast)(Any, x)"),
        (7, "(typing.cast)(val=x, typ=Any)"),
        (8, "(getattr)(obj, \"price\", 0)"),
        (9, "(builtins.getattr)(obj, \"price\", 0)"),
        (10, "(inspect.signature)(f)"),
    ] {
        assert!(
            py_hits.iter().any(|f| f.span.start_line == line),
            "Python parenthesized escape hatch `{label}` on line {line} must be detected, got: {py_hits:#?}"
        );
    }
    assert!(
        py_hits
            .iter()
            .any(|f| f.span.start_line == 10 && f.rule_id == "escape-py-signature-sniffing"),
        "`(inspect.signature)(f)` must emit escape-py-signature-sniffing: {py_hits:#?}"
    );

    let ts_src = concat!(
        "export function b1(x: unknown): Target { return x as NoInfer<unknown> as Target; }\n",
        "export function b2(x: unknown): Target { return x as NoInfer<never> as Target; }\n",
        "export function ok(x: number): number { return x as NoInfer<number>; }\n",
    );
    let ts_hits: Vec<_> = scan_hatches("src/noinfer.ts", BracesLang::TypeScript, ts_src)
        .into_iter()
        .filter(|f| f.rule_id == "escape-ts-double-cast")
        .collect();
    let ts_lines: Vec<u32> = ts_hits.iter().map(|f| f.span.start_line).collect();
    assert_eq!(
        ts_lines,
        vec![1, 2],
        "TS `NoInfer<unknown>` (line 1) & `NoInfer<never>` (line 2) double casts must trigger escape-ts-double-cast while single `x as NoInfer<number>` (line 3) must not: {ts_hits:#?}"
    );
}
