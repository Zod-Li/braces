use ast_grep_core::AstGrep;
use braces_ir::{DagConfig, ForbiddenImportRule, Severity};
use braces_semantic::{
    NativePackageGraph, analyze_architecture_dag_with_extra_edges,
    extract_file_semantic_facts_with_registry,
};
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn extract_rs(rel_path: &str, src: &str, cfg: &DagConfig) -> braces_ir::FileSemanticFacts {
    let root = AstGrep::new(src, BracesLang::Rust);
    let env = ScopedTypeEnv::build(BracesLang::Rust, &root);
    let unit = ParsedSourceUnit {
        rel_path,
        lang: BracesLang::Rust,
        source: src,
        root: &root,
        type_env: &env,
    };
    extract_file_semantic_facts_with_registry(&unit, cfg, None)
}

#[test]
fn e07_rust_intra_package_cycle_detected_and_barrel_exempt() -> TestResult {
    let cfg = DagConfig {
        enabled: Some(true),
        deny_imports: vec![ForbiddenImportRule {
            from: "core".to_owned(),
            deny: vec!["core".to_owned()],
            reason: String::new(),
        }],
        ..DagConfig::default()
    };
    let facts = vec![
        extract_rs(
            "crates/core/src/alpha.rs",
            "use crate::beta::b;\npub fn a() { b(); }\n",
            &cfg,
        ),
        extract_rs(
            "crates/core/src/beta.rs",
            "use super::alpha::a;\npub fn b() { a(); }\n",
            &cfg,
        ),
        extract_rs(
            "crates/core/src/lib.rs",
            "pub mod alpha;\npub mod beta;\npub use crate::alpha::a;\n",
            &cfg,
        ),
    ];

    let rep = analyze_architecture_dag_with_extra_edges(&facts, &cfg, &[])?;
    let cycle_hits: Vec<_> = rep
        .findings
        .iter()
        .filter(|f| f.rule_id == "dag-intra-package-cycle")
        .collect();
    assert!(
        !cycle_hits.is_empty(),
        "expected dag-intra-package-cycle between alpha.rs and beta.rs: {:?}",
        rep.findings
    );
    assert!(cycle_hits.iter().all(|f| f.severity == Severity::Error));
    assert!(
        !cycle_hits.iter().any(|f| f.file_path.ends_with("lib.rs")),
        "barrel lib.rs must be exempt from dag-intra-package-cycle: {cycle_hits:?}"
    );
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.rule_id == "dag-forbidden-import"),
        "same-package Rust local edge must not false-positive deny_imports: {:?}",
        rep.findings
    );

    // Public re-export compatibility check.
    let _g = NativePackageGraph::default();
    Ok(())
}
