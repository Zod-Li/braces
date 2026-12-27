
use ast_grep_core::AstGrep;
use braces_ir::{
    DagConfig, FileSemanticFacts, LayerSpec,
};
use braces_semantic::{
    analyze_architecture_dag_with_extra_edges, extract_file_semantic_facts_with_registry,
};
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn extract_facts_with_index(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    dag_cfg: &DagConfig,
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
    extract_file_semantic_facts_with_registry(&unit, dag_cfg, None)
}


// ============================================================================
// S37 — Cross-language Contracts with same-file & cross-file generic TS brands
// ============================================================================


// ============================================================================
// S39 — Python parenthesized dynamic imports extracted as DAG dependency edges
// ============================================================================

#[test]
fn round29_s39_python_parenthesized_dynamic_imports_extracted_as_dag_edges() -> TestResult {
    let dag_cfg = DagConfig {
        enabled: Some(true),
        layers: vec![
            LayerSpec {
                name: "L0_app".to_string(),
                rank: 0,
                packages: vec!["app".to_string()],
            },
            LayerSpec {
                name: "L1_pkg".to_string(),
                rank: 1,
                packages: vec!["pkg".to_string()],
            },
        ],
        ..DagConfig::default()
    };

    let py_a = concat!(
        "import importlib\n",
        "def load_a():\n",
        "    return (importlib.import_module)(\"pkg.secret\")\n",
    );
    let py_b = concat!(
        "def load_b():\n",
        "    return (__import__)(\"pkg.secret\")\n",
    );
    let py_pkg = "SECRET = 1\n";

    let facts_a = extract_facts_with_index("app/a.py", BracesLang::Python, py_a, &dag_cfg);
    let facts_b = extract_facts_with_index("app/b.py", BracesLang::Python, py_b, &dag_cfg);
    let facts_pkg =
        extract_facts_with_index("pkg/secret.py", BracesLang::Python, py_pkg, &dag_cfg);

    assert!(
        facts_a
            .imports
            .iter()
            .any(|e| e.target_package == "pkg" && e.target_segments.iter().any(|s| s == "secret")),
        "`(importlib.import_module)(\"pkg.secret\")` must extract ImportEdge to pkg.secret: {:#?}",
        facts_a.imports
    );
    assert!(
        facts_b
            .imports
            .iter()
            .any(|e| e.target_package == "pkg" && e.target_segments.iter().any(|s| s == "secret")),
        "`(__import__)(\"pkg.secret\")` must extract ImportEdge to pkg.secret: {:#?}",
        facts_b.imports
    );

    let report =
        analyze_architecture_dag_with_extra_edges(&[facts_a, facts_b, facts_pkg], &dag_cfg, &[])?;
    let dir_hits: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "dag-layer-direction-violation")
        .collect();
    assert_eq!(
        dir_hits.len(),
        2,
        "both parenthesized dynamic imports from L0_app -> L1_pkg must trigger dag-layer-direction-violation: {dir_hits:#?}"
    );
    Ok(())
}
