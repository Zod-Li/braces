use std::path::Path;

use ast_grep_core::AstGrep;
use braces_ir::{
    DagConfig, FileSemanticFacts, LayerSpec,
};
use braces_semantic::{
    WorkspacePackageRegistry, analyze_architecture_dag_with_extra_edges,
    extract_file_semantic_facts_with_registry,
};
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_file(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(full, content)
}

fn extract_facts(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    dag: &DagConfig,
    reg: Option<&WorkspacePackageRegistry>,
) -> FileSemanticFacts {
    let root = AstGrep::new(source, lang);
    let type_env = ScopedTypeEnv::build(lang, &root);
    let unit = ParsedSourceUnit {
        rel_path,
        lang,
        source,
        root: &root,
        type_env: &type_env,
    };
    extract_file_semantic_facts_with_registry(&unit, dag, reg)
}



// ============================================================================
// P1-3 — Go `import _ "..."` & Rust `extern crate foo as _;` blank imports
// ============================================================================


#[test]
fn round23_p1_3_rust_extern_crate_blank_alias_emits_edge_without_local_binding() {
    let dag = DagConfig::default();
    let rs_src = concat!(
        "extern crate foo as _;\n",
        "use _::Bar;\n",
        "pub fn entry() {}\n",
    );
    let facts = extract_facts("crates/app/src/lib.rs", BracesLang::Rust, rs_src, &dag, None);

    // Dependency edge to `foo` is preserved (exactly once: from `extern crate`, NOT via `use _::Bar`)
    let foo_edges: Vec<_> = facts
        .imports
        .iter()
        .filter(|e| e.target_package == "foo")
        .collect();
    assert_eq!(
        foo_edges.len(),
        1,
        "`extern crate foo as _;` must emit exactly one dependency edge to `foo` (and `use _::Bar` must not resolve `_` -> `foo`), got: {:?}",
        facts.imports
    );
    assert!(
        !facts
            .import_bindings
            .iter()
            .any(|b| b.local_name == "foo" || b.local_name == "_"),
        "`extern crate foo as _;` must NOT bind `foo` or `_` locally, got: {:?}",
        facts.import_bindings
    );
}

// ============================================================================
// P1-4 & P2-3a — Kotlin header variants must not escape JVM DAG firewall
// ============================================================================

#[test]
fn round23_p1_4_p2_3a_kotlin_header_variants_enforced_by_dag_firewall() -> TestResult {
    let tmp = TempDir::new()?;
    let dag = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "core".to_string(),
                rank: 0,
                packages: vec!["com.example.core".to_string()],
            },
            LayerSpec {
                name: "infra".to_string(),
                rank: 1,
                packages: vec!["com.example.infra".to_string()],
            },
        ],
        ..DagConfig::default()
    };

    let files: &[(&str, &str)] = &[
        (
            "src/main/kotlin/com/example/infra/Secret.kt",
            "package com.example.infra\nclass Secret\n",
        ),
        (
            "src/main/kotlin/com/example/core/SpaceColon.kt",
            "@file : JvmName(\"SpaceColon\")\npackage com.example.core\nimport com.example.infra.Secret\nclass A(val s: Secret)\n",
        ),
        (
            "src/main/kotlin/com/example/core/GenericAnno.kt",
            "@file:MyGeneric<List<String>>(\"arg\")\npackage com.example.core\nimport com.example.infra.Secret\nclass B(val s: Secret)\n",
        ),
        (
            "src/main/kotlin/com/example/core/BracketList.kt",
            "@file : [JvmName(\"A\") Suppress(\"B\")]\npackage com.example.core\nimport com.example.infra.Secret\nclass C(val s: Secret)\n",
        ),
        (
            "src/main/kotlin/com/example/core/FourQuote.kt",
            "@file:Suppress(\"\"\"foo\"\"\"\")\npackage com.example.core\nimport com.example.infra.Secret\nclass D(val s: Secret)\n",
        ),
    ];

    for &(rel, content) in files {
        write_file(tmp.path(), rel, content)?;
    }

    let registry = WorkspacePackageRegistry::discover(tmp.path(), &[], &dag);
    let facts: Vec<FileSemanticFacts> = files
        .iter()
        .map(|&(rel, content)| extract_facts(rel, BracesLang::Kotlin, content, &dag, Some(&registry)))
        .collect();

    for f in facts.iter().skip(1) {
        assert_eq!(
            f.package, "com.example.core",
            "Kotlin file `{}` must resolve package `com.example.core`",
            f.file_path
        );
    }

    let report = analyze_architecture_dag_with_extra_edges(&facts, &dag, &[])?;
    for &(rel, _) in &files[1..] {
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.file_path == rel && f.rule_id == "dag-layer-direction-violation"),
            "Kotlin file `{rel}` must not escape DAG firewall, got: {:?}",
            report.findings
        );
    }
    Ok(())
}

// ============================================================================
// P2-2 — Unsigned integer intrinsic NonNegative refinement satisfaction
// ============================================================================


