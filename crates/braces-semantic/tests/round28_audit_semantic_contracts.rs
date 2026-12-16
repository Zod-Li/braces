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
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv};

fn extract_facts(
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
// S32 — Cross-language TS Brand precision loss & BrandedNewtype refinement
// ============================================================================

#[test]
fn round28_s32_ts_brand_cross_language_contracts_precision_and_refinement() {
    let dag = DagConfig::default();

    // Case 1: TS Readonly<Brand<number, "Usd">> & number & { __brand: "Usd" } vs Rust Decimal
    //         -> MUST emit `contract-precision-loss` and MUST NOT emit spurious `contract-refinement-erased`.
    let ts_float = concat!(
        "export type Brand<T, B extends string> = T & { readonly __brand: B };\n",
        "export interface Payment {\n",
        "  price: Readonly<Brand<number, \"Usd\">>;\n",
        "  fee: number & { __brand: \"Usd\" };\n",
        "}\n",
    );
    let rs_dec = concat!(
        "pub struct Payment {\n",
        "    pub price: Decimal,\n",
        "    pub fee: Decimal,\n",
        "}\n",
    );
    let ts_pay_facts = extract_facts("web/payment.ts", BracesLang::TypeScript, ts_float, &dag);
    let rust_pay_facts = extract_facts("src/payment.rs", BracesLang::Rust, rs_dec, &dag);
    let cfg_loss = ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: "Payment".to_string(),
            invariants: vec![
                ContractInvariantKind::CompleteFields,
                ContractInvariantKind::AlignedNullability,
                ContractInvariantKind::LosslessNumericPrecision,
                ContractInvariantKind::PreservedRefinements,
            ],
            sources: vec![
                ContractSourceSpec {
                    lang: ContractLang::TypeScript,
                    path: "web/payment.ts".to_string(),
                    symbol: "Payment".to_string(),
                },
                ContractSourceSpec {
                    lang: ContractLang::Rust,
                    path: "src/payment.rs".to_string(),
                    symbol: "Payment".to_string(),
                },
            ],
            field_aliases: BTreeMap::new(),
        }],
    };
    let loss_findings = verify_contract_bindings(&[ts_pay_facts, rust_pay_facts], &cfg_loss).findings;
    assert!(
        loss_findings
            .iter()
            .any(|f| f.rule_id == "contract-precision-loss" && f.message.contains("price")),
        "TS Readonly<Brand<number, \"Usd\">> vs Rust Decimal must emit contract-precision-loss on `price`: {loss_findings:#?}"
    );
    assert!(
        loss_findings
            .iter()
            .any(|f| f.rule_id == "contract-precision-loss" && f.message.contains("fee")),
        "TS `number & {{ __brand: \"Usd\" }}` vs Rust Decimal must emit contract-precision-loss on `fee`: {loss_findings:#?}"
    );
    assert!(
        !loss_findings
            .iter()
            .any(|f| f.rule_id == "contract-refinement-erased"),
        "TS branded float vs Rust Decimal must NOT emit spurious contract-refinement-erased: {loss_findings:#?}"
    );

    // Case 2: TS Readonly<string & { readonly __brand: "OrderId" }> vs Rust OrderId newtype
    //         -> 0 findings under PreservedRefinements.
    let ts_id = concat!(
        "export interface OrderRef {\n",
        "  order_id: Readonly<string & { readonly __brand: \"OrderId\" }>;\n",
        "}\n",
    );
    let rs_id = concat!(
        "pub struct OrderId(String);\n",
        "pub struct OrderRef {\n",
        "    pub order_id: OrderId,\n",
        "}\n",
    );
    let ts_order_facts = extract_facts("web/order.ts", BracesLang::TypeScript, ts_id, &dag);
    let rust_order_facts = extract_facts("src/order.rs", BracesLang::Rust, rs_id, &dag);
    let cfg_id = ContractsConfig {
        bindings: vec![ContractBindingSpec {
            name: "OrderRef".to_string(),
            invariants: vec![
                ContractInvariantKind::CompleteFields,
                ContractInvariantKind::AlignedNullability,
                ContractInvariantKind::PreservedRefinements,
            ],
            sources: vec![
                ContractSourceSpec {
                    lang: ContractLang::TypeScript,
                    path: "web/order.ts".to_string(),
                    symbol: "OrderRef".to_string(),
                },
                ContractSourceSpec {
                    lang: ContractLang::Rust,
                    path: "src/order.rs".to_string(),
                    symbol: "OrderRef".to_string(),
                },
            ],
            field_aliases: BTreeMap::new(),
        }],
    };
    let id_findings = verify_contract_bindings(&[ts_order_facts, rust_order_facts], &cfg_id).findings;
    assert!(
        id_findings.is_empty(),
        "TS Readonly<string & {{ readonly __brand: \"OrderId\" }}> must align cleanly with Rust OrderId newtype (0 findings): {id_findings:#?}"
    );
}

// ============================================================================
// S35 — Rust `#[deprecated]` attribute variants in DAG reachability
// ============================================================================

#[test]
fn round28_s35_rust_deprecated_attr_variants_dag_reachability() -> Result<(), Box<dyn std::error::Error>> {
    let dag_cfg = DagConfig {
        enabled: Some(true),
        enforce_entrypoint_reachability: true,
        layers: vec![
            LayerSpec {
                name: "L0_core".to_string(),
                rank: 0,
                packages: vec!["core_lib".to_string()],
            },
            LayerSpec {
                name: "L1_app".to_string(),
                rank: 1,
                packages: vec!["app".to_string()],
            },
        ],
        ..DagConfig::default()
    };

    let core_src = concat!(
        "#[/* note */ deprecated(since = \"1.0\")]\n",
        "pub fn old_commented() -> i32 { 1 }\n\n",
        "#[cfg_attr(not(test), deprecated = \"legacy\")]\n",
        "pub fn old_cfg_eq() -> i32 { 2 }\n\n",
        "#[cfg_attr(not(test), /* inner */ core::deprecated(note = \"use v2\"))]\n",
        "pub fn old_cfg_core() -> i32 { 3 }\n",
    );
    let app_src = concat!(
        "use core_lib::{old_commented, old_cfg_core};\n\n",
        "pub fn main() {\n",
        "    let _ = old_commented() + old_cfg_core();\n",
        "}\n",
    );

    let core_facts = extract_facts(
        "crates/core_lib/src/lib.rs",
        BracesLang::Rust,
        core_src,
        &dag_cfg,
    );
    let app_facts = extract_facts(
        "crates/app/src/main.rs",
        BracesLang::Rust,
        app_src,
        &dag_cfg,
    );
    let report = analyze_architecture_dag_with_extra_edges(
        &[core_facts, app_facts],
        &dag_cfg,
        &[],
    )?;

    assert!(
        report.findings.iter().any(|f| {
            f.rule_id == "legacy-deprecated-api-usage" && f.message.contains("old_commented")
        }),
        "`#[/* note */ deprecated(since = \"1.0\")]` called from main must trigger legacy-deprecated-api-usage: {:#?}",
        report.findings
    );
    assert!(
        report.findings.iter().any(|f| {
            f.rule_id == "dead-deprecated-legacy-api" && f.message.contains("old_cfg_eq")
        }),
        "uncalled `#[cfg_attr(not(test), deprecated = \"legacy\")]` must trigger dead-deprecated-legacy-api: {:#?}",
        report.findings
    );
    assert!(
        report.findings.iter().any(|f| {
            f.rule_id == "legacy-deprecated-api-usage" && f.message.contains("old_cfg_core")
        }),
        "`#[cfg_attr(not(test), /* inner */ core::deprecated(note = \"use v2\"))]` called from main must trigger legacy-deprecated-api-usage: {:#?}",
        report.findings
    );
    Ok(())
}
