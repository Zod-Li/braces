use std::collections::BTreeMap;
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
// P1-3 — JVM Java / Kotlin / package-info.java DAG & import extraction
// ============================================================================

#[test]
fn round22_p1_3_jvm_java_kotlin_package_info_dag_and_import_extraction() -> TestResult {
    let tmp = TempDir::new()?;
    let dag = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "domain".to_string(),
                rank: 0,
                packages: vec!["com.acme.domain".into(), "com.acme.in.core".into()],
            },
            LayerSpec {
                name: "infra".to_string(),
                rank: 1,
                packages: vec!["com.acme.infra".into(), "staticdata".into()],
            },
        ],
        ..DagConfig::default()
    };

    let files: &[(&str, BracesLang, &str)] = &[
        (
            "src/main/java/com/acme/infra/Secret.java",
            BracesLang::Java,
            "package com.acme.infra;\npublic class Secret {}\n",
        ),
        (
            "src/main/java/staticdata/StaticSecret.java",
            BracesLang::Java,
            "package staticdata;\npublic class StaticSecret {}\n",
        ),
        (
            "src/main/java/com/acme/domain/package-info.java",
            BracesLang::Java,
            "@Deprecated\npackage com.acme.domain;\n",
        ),
        (
            "src/main/java/com/acme/domain/NewlinePkg.java",
            BracesLang::Java,
            "package\n  com.acme.domain;\nimport /*c*/ com.acme.infra.Secret;\npublic class NewlinePkg { Secret s; }\n",
        ),
        (
            "src/main/java/com/acme/domain/InlineCommentPkg.java",
            BracesLang::Java,
            "package /*c*/ com.acme.domain;\nimport staticdata.StaticSecret;\npublic class InlineCommentPkg { StaticSecret s; }\n",
        ),
        (
            "src/main/kotlin/com/acme/in_core/KtCore.kt",
            BracesLang::Kotlin,
            "package com.acme.`in`.core\nimport /* /* nested */ */ com.acme.infra.Secret\nclass KtCore(val s: Secret)\n",
        ),
    ];
    for &(rel, _, content) in files {
        write_file(tmp.path(), rel, content)?;
    }

    let registry = WorkspacePackageRegistry::discover(tmp.path(), &[], &dag);
    let facts: Vec<FileSemanticFacts> = files
        .iter()
        .map(|&(rel, lang, content)| extract_facts(rel, lang, content, &dag, Some(&registry)))
        .collect();
    let by_path: BTreeMap<&str, &FileSemanticFacts> =
        facts.iter().map(|f| (f.file_path.as_str(), f)).collect();

    assert_eq!(by_path["src/main/java/com/acme/domain/package-info.java"].package, "com.acme.domain");
    assert_eq!(by_path["src/main/java/com/acme/domain/NewlinePkg.java"].package, "com.acme.domain");
    assert_eq!(by_path["src/main/java/com/acme/domain/InlineCommentPkg.java"].package, "com.acme.domain");
    assert_eq!(by_path["src/main/kotlin/com/acme/in_core/KtCore.kt"].package, "com.acme.in.core");

    let staticdata_imports = &by_path["src/main/java/com/acme/domain/InlineCommentPkg.java"].imports;
    assert!(staticdata_imports.iter().any(|e| e.target_package == "staticdata"));
    assert!(!staticdata_imports.iter().any(|e| e.target_package == "data"));

    let report = analyze_architecture_dag_with_extra_edges(&facts, &dag, &[])?;
    for violating_file in [
        "src/main/java/com/acme/domain/NewlinePkg.java",
        "src/main/java/com/acme/domain/InlineCommentPkg.java",
        "src/main/kotlin/com/acme/in_core/KtCore.kt",
    ] {
        assert!(
            report.findings.iter().any(|f| f.file_path == violating_file && f.rule_id == "dag-layer-direction-violation"),
            "expected dag-layer-direction-violation for `{violating_file}`, got: {:?}",
            report.findings
        );
    }
    Ok(())
}

// ============================================================================
// P1-6 — Go `byte`/`rune` and Python `int` <-> Rust unsigned precision checks
// ============================================================================



// ============================================================================
// P1-7 — SQL CHECK CAST precision truncation Fail-Closed
// ============================================================================

