use std::collections::BTreeMap;

use ast_grep_core::AstGrep;
use braces_ir::{
    ContractBindingSpec, ContractInvariantKind, ContractLang, ContractSourceSpec, ContractsConfig,
    DagConfig, FileSemanticFacts,
};
use braces_semantic::{extract_file_semantic_facts_with_registry, verify_contract_bindings};
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv};

fn extract_facts(rel_path: &str, lang: BracesLang, source: &str) -> FileSemanticFacts {
    let root = AstGrep::new(source, lang);
    let type_env = ScopedTypeEnv::build(lang, &root);
    let unit = ParsedSourceUnit {
        rel_path,
        lang,
        source,
        root: &root,
        type_env: &type_env,
    };
    extract_file_semantic_facts_with_registry(&unit, &DagConfig::default(), None)
}

fn verify_rs_ts_binding(
    symbol: &str,
    rs_path: &str,
    rs_src: &str,
    ts_path: &str,
    ts_src: &str,
) -> Vec<braces_ir::DiagnosticFinding> {
    let cfg = ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: symbol.to_string(),
            invariants: vec![
                ContractInvariantKind::CompleteFields,
                ContractInvariantKind::AlignedNullability,
                ContractInvariantKind::LosslessNumericPrecision,
            ],
            sources: vec![
                ContractSourceSpec {
                    lang: ContractLang::Rust,
                    path: rs_path.to_string(),
                    symbol: symbol.to_string(),
                },
                ContractSourceSpec {
                    lang: ContractLang::TypeScript,
                    path: ts_path.to_string(),
                    symbol: symbol.to_string(),
                },
            ],
            field_aliases: BTreeMap::new(),
        }],
    };
    verify_contract_bindings(
        &[
            extract_facts(rs_path, BracesLang::Rust, rs_src),
            extract_facts(ts_path, BracesLang::TypeScript, ts_src),
        ],
        &cfg,
    )
    .findings
}

// ============================================================================
// S45 — `braces contracts` recursive container resolution (generic & non-generic)
// ============================================================================

#[test]
fn round31_s45_contracts_recursive_container_resolution_generic_and_non_generic_aliases() {
    // 1. Generic aliases inside Vec / HashMap / T[] / Record<K, V>
    let rs_batch = concat!(
        "use std::collections::HashMap;\n",
        "pub type Id<T> = T;\n",
        "pub struct BatchOrder {\n",
        "    pub prices: Vec<Id<i64>>,\n",
        "    pub ids: HashMap<String, Id<String>>,\n",
        "}\n",
    );
    let ts_batch = concat!(
        "export type Id<T> = T;\n",
        "export interface BatchOrder {\n",
        "  prices: Id<number>[];\n",
        "  ids: Record<string, Id<number>>;\n",
        "}\n",
    );
    let batch_findings =
        verify_rs_ts_binding("BatchOrder", "src/batch.rs", rs_batch, "web/batch.ts", ts_batch);
    assert!(
        batch_findings
            .iter()
            .any(|f| f.rule_id == "contract-precision-loss" && f.message.contains("prices")),
        "Vec<Id<i64>> vs Id<number>[] must emit contract-precision-loss on `prices`: {batch_findings:#?}"
    );
    assert!(
        batch_findings
            .iter()
            .any(|f| f.rule_id == "contract-type-mismatch" && f.message.contains("ids")),
        "HashMap<String, Id<String>> vs Record<string, Id<number>> must emit contract-type-mismatch on `ids`: {batch_findings:#?}"
    );

    // 2. Non-generic aliases inside Vec / HashMap / T[] / Record<K, V>
    let rs_port = concat!(
        "use std::collections::HashMap;\n",
        "pub type Cents = i64;\n",
        "pub struct Portfolio {\n",
        "    pub amounts: Vec<Cents>,\n",
        "    pub lookup: HashMap<String, Cents>,\n",
        "}\n",
    );
    let ts_port = concat!(
        "export type Cents = number;\n",
        "export interface Portfolio {\n",
        "  amounts: Cents[];\n",
        "  lookup: Record<string, Cents>;\n",
        "}\n",
    );
    let port_findings = verify_rs_ts_binding(
        "Portfolio",
        "src/portfolio.rs",
        rs_port,
        "web/portfolio.ts",
        ts_port,
    );
    for field in ["amounts", "lookup"] {
        assert!(
            port_findings
                .iter()
                .any(|f| f.rule_id == "contract-precision-loss" && f.message.contains(field)),
            "non-generic alias `Cents` inside container field `{field}` must emit contract-precision-loss: {port_findings:#?}"
        );
    }
}
