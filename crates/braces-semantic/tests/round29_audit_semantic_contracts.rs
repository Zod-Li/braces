use std::collections::BTreeMap;

use ast_grep_core::AstGrep;
use braces_ir::{
    ContractBindingSpec, ContractInvariantKind, ContractLang, ContractSourceSpec, ContractsConfig,
    DagConfig, FileSemanticFacts, LayerSpec,
};
use braces_semantic::{
    analyze_architecture_dag_with_extra_edges, extract_file_semantic_facts_with_registry,
    verify_contract_bindings,
};
use braces_syntax::{
    BracesLang, ParsedSourceUnit, ScopedTypeEnv, WorkspaceTypeIndex, module_stem_from_path,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn extract_facts_with_index(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    dag_cfg: &DagConfig,
    idx: Option<&WorkspaceTypeIndex>,
) -> FileSemanticFacts {
    let root = AstGrep::new(source, lang);
    let type_env = ScopedTypeEnv::build_with_index(lang, &root, idx);
    let unit = ParsedSourceUnit {
        rel_path,
        lang,
        source,
        root: &root,
        type_env: &type_env,
    };
    extract_file_semantic_facts_with_registry(&unit, dag_cfg, None)
}

fn check_order_contract(
    label: &str,
    ts_files: &[(&str, &str)],
    order_ts_path: &str,
) {
    let dag = DagConfig::default();
    let rs_src = concat!(
        "pub struct UserId(String);\n",
        "pub struct Order {\n",
        "    pub user_id: UserId,\n",
        "    pub price: Decimal,\n",
        "}\n",
    );

    let mut idx = WorkspaceTypeIndex::default();
    for (rel, src) in ts_files {
        let root = AstGrep::new(src, BracesLang::TypeScript);
        let stem = module_stem_from_path(rel);
        idx.extend_from_ast_with_module(stem.as_deref(), BracesLang::TypeScript, &root);
    }

    let mut facts: Vec<FileSemanticFacts> = ts_files
        .iter()
        .map(|(rel, src)| {
            extract_facts_with_index(rel, BracesLang::TypeScript, src, &dag, Some(&idx))
        })
        .collect();
    facts.push(extract_facts_with_index(
        "src/order.rs",
        BracesLang::Rust,
        rs_src,
        &dag,
        None,
    ));

    let cfg = ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: "Order".to_string(),
            invariants: vec![
                ContractInvariantKind::CompleteFields,
                ContractInvariantKind::AlignedNullability,
                ContractInvariantKind::LosslessNumericPrecision,
                ContractInvariantKind::PreservedRefinements,
            ],
            sources: vec![
                ContractSourceSpec {
                    lang: ContractLang::Rust,
                    path: "src/order.rs".to_string(),
                    symbol: "Order".to_string(),
                },
                ContractSourceSpec {
                    lang: ContractLang::TypeScript,
                    path: order_ts_path.to_string(),
                    symbol: "Order".to_string(),
                },
            ],
            field_aliases: BTreeMap::new(),
        }],
    };

    let findings = verify_contract_bindings(&facts, &cfg).findings;
    assert!(
        !findings
            .iter()
            .any(|f| f.message.contains("$0") || f.message.contains("$1")),
        "[{label}] generic placeholder `$0`/`$1` must NEVER leak into contract diagnostics: {findings:#?}"
    );
    assert!(
        !findings
            .iter()
            .any(|f| f.message.contains("user_id") || f.message.contains("userId")),
        "[{label}] `userId: CustomBrand<string, \"UserId\">` must align cleanly with Rust `UserId` (0 findings): {findings:#?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "contract-precision-loss" && f.message.contains("price")),
        "[{label}] `price: WithTag<\"USD\", number>` vs Rust `Decimal` must emit contract-precision-loss: {findings:#?}"
    );
    assert!(
        !findings
            .iter()
            .any(|f| f.rule_id == "contract-refinement-erased"),
        "[{label}] must NOT falsely emit contract-refinement-erased for Rust Decimal vs TS branded float: {findings:#?}"
    );
}

// ============================================================================
// S37 — Cross-language Contracts with same-file & cross-file generic TS brands
// ============================================================================

#[test]
fn round29_s37_cross_lang_contracts_generic_brands_same_file_and_cross_file() {
    let same_file_ts = concat!(
        "export type CustomBrand<T, B> = T & { readonly __brand: B };\n",
        "export type WithTag<Tag, T> = T & { readonly __tag: Tag };\n",
        "export interface Order {\n",
        "  userId: CustomBrand<string, \"UserId\">;\n",
        "  price: WithTag<\"USD\", number>;\n",
        "}\n",
    );
    check_order_contract(
        "same_file",
        &[("web/order.ts", same_file_ts)],
        "web/order.ts",
    );

    let brands_ts = concat!(
        "export type CustomBrand<T, B> = T & { readonly __brand: B };\n",
        "export type WithTag<Tag, T> = T & { readonly __tag: Tag };\n",
    );
    let cross_file_order_ts = concat!(
        "import type { CustomBrand, WithTag } from \"./brands\";\n",
        "export interface Order {\n",
        "  userId: CustomBrand<string, \"UserId\">;\n",
        "  price: WithTag<\"USD\", number>;\n",
        "}\n",
    );
    check_order_contract(
        "cross_file",
        &[
            ("web/brands.ts", brands_ts),
            ("web/order.ts", cross_file_order_ts),
        ],
        "web/order.ts",
    );
}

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

    let facts_a = extract_facts_with_index("app/a.py", BracesLang::Python, py_a, &dag_cfg, None);
    let facts_b = extract_facts_with_index("app/b.py", BracesLang::Python, py_b, &dag_cfg, None);
    let facts_pkg =
        extract_facts_with_index("pkg/secret.py", BracesLang::Python, py_pkg, &dag_cfg, None);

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
