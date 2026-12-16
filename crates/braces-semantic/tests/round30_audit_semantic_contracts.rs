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

// ============================================================================
// S44 — Cross-language Contracts with generic transparent TS aliases
// ============================================================================

#[test]
fn round30_s44_ts_generic_transparent_aliases_cross_language_contracts() {
    let ts_src = concat!(
        "export type MaybeNull<T> = T | null;\n",
        "export type Id<T> = T;\n",
        "export interface Item {\n",
        "  label: MaybeNull<string>;\n",
        "  count: Id<number>;\n",
        "}\n",
    );
    let rs_src = concat!(
        "pub struct Item {\n",
        "    pub label: Option<String>,\n",
        "    pub count: i64,\n",
        "}\n",
    );

    let ts_facts = extract_facts("web/item.ts", BracesLang::TypeScript, ts_src);
    let rs_facts = extract_facts("src/item.rs", BracesLang::Rust, rs_src);

    let cfg = ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: "Item".to_string(),
            invariants: vec![
                ContractInvariantKind::CompleteFields,
                ContractInvariantKind::AlignedNullability,
                ContractInvariantKind::LosslessNumericPrecision,
            ],
            sources: vec![
                ContractSourceSpec {
                    lang: ContractLang::TypeScript,
                    path: "web/item.ts".to_string(),
                    symbol: "Item".to_string(),
                },
                ContractSourceSpec {
                    lang: ContractLang::Rust,
                    path: "src/item.rs".to_string(),
                    symbol: "Item".to_string(),
                },
            ],
            field_aliases: BTreeMap::new(),
        }],
    };

    let findings = verify_contract_bindings(&[ts_facts, rs_facts], &cfg).findings;
    assert!(
        !findings
            .iter()
            .any(|f| f.message.contains("label") || f.message.contains("Named(\"T\")")),
        "TS `MaybeNull<string>` must instantiate to `string | null` and align cleanly with Rust `Option<String>` (0 findings on `label`): {findings:#?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "contract-precision-loss" && f.message.contains("count")),
        "TS `Id<number>` vs Rust `i64` must emit contract-precision-loss on `count`: {findings:#?}"
    );
}
