use std::collections::BTreeMap;

use ast_grep_core::AstGrep;
use braces_ir::{
    ContractBindingSpec, ContractInvariantKind, ContractLang, ContractSourceSpec, ContractsConfig,
    DagConfig, FileSemanticFacts, LayerSpec,
};
use braces_semantic::{
    analyze_architecture_dag_with_extra_edges, extract_file_semantic_facts_with_registry,
    resolve_package, verify_contract_bindings,
};
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn extract_facts(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    cfg: &DagConfig,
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
    extract_file_semantic_facts_with_registry(&unit, cfg, None)
}

fn base_dag_cfg() -> DagConfig {
    DagConfig {
        enabled: Some(true),
        public_seam_names: vec![
            "contracts".to_owned(),
            "ports".to_owned(),
            "api".to_owned(),
            "lib".to_owned(),
        ],
        layers: vec![
            LayerSpec {
                name: "L0_ir".to_owned(),
                rank: 0,
                packages: vec!["ir".to_owned()],
            },
            LayerSpec {
                name: "L1_app".to_owned(),
                rank: 1,
                packages: vec!["app".to_owned()],
            },
        ],
        deny_imports: Vec::new(),
        entrypoints: vec!["crates/app/src/main.rs".to_owned()],
        enforce_entrypoint_reachability: false,
        library_roots: Vec::new(),
        public_roots: Vec::new(),
        packages: Vec::new(),
    }
}

#[test]
fn dag_clean_layered_architecture_passes() -> TestResult {
    let mut cfg = base_dag_cfg();
    cfg.enforce_entrypoint_reachability = true;

    let ir_facts = extract_facts(
        "crates/ir/src/contracts.rs",
        BracesLang::Rust,
        "pub struct OrderId(pub i64);\n",
        &cfg,
    );
    let app_facts = extract_facts(
        "crates/app/src/main.rs",
        BracesLang::Rust,
        "use ir::contracts::OrderId;\nfn main() { let _ = OrderId(1); }\n",
        &cfg,
    );

    assert_eq!(resolve_package("crates/ir/src/contracts.rs", &cfg), "ir");
    assert_eq!(resolve_package("crates/app/src/main.rs", &cfg), "app");

    let report = analyze_architecture_dag_with_extra_edges(&[ir_facts, app_facts], &cfg, &[])?;
    assert_eq!(report.cycle_count, 0);
    assert_eq!(report.dead_symbols_count, 0);
    assert_eq!(
        report.findings.len(),
        0,
        "expected clean layered DAG, got: {:#?}",
        report.findings
    );

    Ok(())
}

#[test]
fn dag_detects_cross_package_cycle_and_private_seam() -> TestResult {
    let cfg = base_dag_cfg();

    // Cycle between `ir` and `app`, plus private internal import (`ir` -> `app::internal_impl::secret`).
    let ir_facts = extract_facts(
        "crates/ir/src/contracts.rs",
        BracesLang::Rust,
        "use app::internal_impl::secret;\npub struct Token;\n",
        &cfg,
    );
    let app_lib = extract_facts(
        "crates/app/src/lib.rs",
        BracesLang::Rust,
        "pub mod internal_impl;\n",
        &cfg,
    );
    let app_internal = extract_facts(
        "crates/app/src/internal_impl.rs",
        BracesLang::Rust,
        "pub fn secret() {}\n",
        &cfg,
    );
    let app_facts = extract_facts(
        "crates/app/src/main.rs",
        BracesLang::Rust,
        "use ir::contracts::Token;\nfn main() { let _ = Token; }\n",
        &cfg,
    );

    let report = analyze_architecture_dag_with_extra_edges(
        &[ir_facts, app_lib, app_internal, app_facts],
        &cfg,
        &[],
    )?;
    assert!(report.cycle_count >= 1);

    let rule_ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(
        rule_ids.contains(&"dag-cycle-detected"),
        "expected dag-cycle-detected in {rule_ids:?}"
    );
    assert!(
        rule_ids.contains(&"dag-private-seam-violation"),
        "expected dag-private-seam-violation in {rule_ids:?}"
    );

    Ok(())
}

#[test]
fn dag_detects_layer_direction_violation() -> TestResult {
    let cfg = base_dag_cfg();

    // Acyclic reverse-layer dependency: L0 (`ir`, rank 0) imports L1 (`app`, rank 1).
    let ir_facts = extract_facts(
        "crates/ir/src/lib.rs",
        BracesLang::Rust,
        "use app::api::Service;\npub struct Holder(pub Service);\n",
        &cfg,
    );
    let app_facts = extract_facts(
        "crates/app/src/api.rs",
        BracesLang::Rust,
        "pub struct Service;\n",
        &cfg,
    );

    let report = analyze_architecture_dag_with_extra_edges(&[ir_facts, app_facts], &cfg, &[])?;
    let rule_ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(
        rule_ids.contains(&"dag-layer-direction-violation"),
        "expected dag-layer-direction-violation in {rule_ids:?}, findings: {:#?}",
        report.findings
    );

    Ok(())
}

#[test]
fn dag_detects_dead_unwired_public_symbol_from_entrypoints() -> TestResult {
    let mut cfg = base_dag_cfg();
    cfg.enforce_entrypoint_reachability = true;

    let ir_facts = extract_facts(
        "crates/ir/src/contracts.rs",
        BracesLang::Rust,
        "pub struct WiredPort;\npub fn wired_fn() {}\n",
        &cfg,
    );
    let orphan_facts = extract_facts(
        "crates/app/src/orphan.rs",
        BracesLang::Rust,
        "pub struct DeadUnwiredSymbol;\npub fn dead_unwired_fn() {}\n",
        &cfg,
    );
    let app_facts = extract_facts(
        "crates/app/src/main.rs",
        BracesLang::Rust,
        "use ir::contracts::{WiredPort, wired_fn};\nfn main() { let _ = WiredPort; wired_fn(); }\n",
        &cfg,
    );

    let report = analyze_architecture_dag_with_extra_edges(&[ir_facts.clone(), orphan_facts.clone(), app_facts.clone()], &cfg, &[])?;
    assert!(
        report.dead_symbols_count >= 1,
        "expected dead_symbols_count >= 1, findings: {:#?}, orphan symbols: {:#?}, app symbols: {:#?}",
        report.findings,
        orphan_facts.symbols,
        app_facts.symbols
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "dead-unwired-public-symbol"
                && (f.message.contains("DeadUnwiredSymbol")
                    || f.message.contains("dead_unwired_fn"))),
        "expected dead-unwired-public-symbol for orphan symbols, got: {:#?}",
        report.findings
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id == "dead-unwired-public-symbol" && f.message.contains("WiredPort")),
        "WiredPort is referenced by entrypoint and must not be flagged"
    );

    Ok(())
}

fn build_isomorphic_six_lang_facts(dag: &DagConfig) -> Vec<FileSemanticFacts> {
    vec![
        extract_facts(
            "db/orders.sql",
            BracesLang::Sql,
            "CREATE TABLE orders (\n  order_id BIGINT NOT NULL,\n  qty NUMERIC(18, 8) NOT NULL,\n  created_at_ns BIGINT NOT NULL\n);\n",
            dag,
        ),
        extract_facts(
            "rust/order.rs",
            BracesLang::Rust,
            "pub enum OrderSide { Buy, Sell }\npub struct Order {\n  pub order_id: i64,\n  pub qty: Decimal,\n  pub created_at_ns: i64,\n}\n",
            dag,
        ),
        extract_facts(
            "py/order.py",
            BracesLang::Python,
            "from enum import Enum\nfrom decimal import Decimal\n\nclass OrderSide(Enum):\n    BUY = \"BUY\"\n    SELL = \"SELL\"\n\nclass Order:\n    order_id: int\n    qty: Decimal\n    created_at_ns: int\n",
            dag,
        ),
        extract_facts(
            "go/order.go",
            BracesLang::Go,
            "package order\ntype Order struct {\n  OrderId int64\n  Qty decimal.Decimal\n  CreatedAtNs int64\n}\n",
            dag,
        ),
        extract_facts(
            "ts/order.ts",
            BracesLang::TypeScript,
            "export enum OrderSide {\n  Buy = \"BUY\",\n  Sell = \"SELL\",\n}\nexport interface Order {\n  orderId: bigint;\n  qty: Decimal;\n  createdAtNs: bigint;\n}\n",
            dag,
        ),
        extract_facts(
            "java/Order.java",
            BracesLang::Java,
            "import java.math.BigDecimal;\npublic enum OrderSide { BUY, SELL }\npublic record Order(long orderId, BigDecimal qty, long createdAtNs) {}\n",
            dag,
        ),
    ]
}

#[test]
fn contracts_isomorphic_across_six_languages_passes() {
    let dag = DagConfig::default();
    let facts = build_isomorphic_six_lang_facts(&dag);

    let cfg = ContractsConfig {
        bindings: vec![
            ContractBindingSpec {
                name: "Order".to_owned(),
                invariants: vec![
                    ContractInvariantKind::LosslessNumericPrecision,
                    ContractInvariantKind::AlignedNullability,
                    ContractInvariantKind::CompleteFields,
                    ContractInvariantKind::UnixNanosOnly,
                ],
                sources: vec![
                    ContractSourceSpec {
                        lang: ContractLang::Sql,
                        path: "db/orders.sql".to_owned(),
                        symbol: "orders".to_owned(),
                    },
                    ContractSourceSpec {
                        lang: ContractLang::Rust,
                        path: "rust/order.rs".to_owned(),
                        symbol: "Order".to_owned(),
                    },
                    ContractSourceSpec {
                        lang: ContractLang::Python,
                        path: "py/order.py".to_owned(),
                        symbol: "Order".to_owned(),
                    },
                    ContractSourceSpec {
                        lang: ContractLang::Go,
                        path: "go/order.go".to_owned(),
                        symbol: "Order".to_owned(),
                    },
                    ContractSourceSpec {
                        lang: ContractLang::TypeScript,
                        path: "ts/order.ts".to_owned(),
                        symbol: "Order".to_owned(),
                    },
                    ContractSourceSpec {
                        lang: ContractLang::Java,
                        path: "java/Order.java".to_owned(),
                        symbol: "Order".to_owned(),
                    },
                ],
                field_aliases: BTreeMap::new(),
            },
            ContractBindingSpec {
                name: "OrderSide".to_owned(),
                invariants: vec![ContractInvariantKind::BijectiveEnums],
                sources: vec![
                    ContractSourceSpec {
                        lang: ContractLang::Rust,
                        path: "rust/order.rs".to_owned(),
                        symbol: "OrderSide".to_owned(),
                    },
                    ContractSourceSpec {
                        lang: ContractLang::Python,
                        path: "py/order.py".to_owned(),
                        symbol: "OrderSide".to_owned(),
                    },
                    ContractSourceSpec {
                        lang: ContractLang::TypeScript,
                        path: "ts/order.ts".to_owned(),
                        symbol: "OrderSide".to_owned(),
                    },
                    ContractSourceSpec {
                        lang: ContractLang::Java,
                        path: "java/Order.java".to_owned(),
                        symbol: "OrderSide".to_owned(),
                    },
                ],
                field_aliases: BTreeMap::new(),
            },
        ],
    };

    let report = verify_contract_bindings(&facts, &cfg);
    assert_eq!(report.checked_bindings, 2);
    assert_eq!(
        report.findings.len(),
        0,
        "isomorphic 6-language contracts should have 0 drift findings, got: {:#?}",
        report.findings
    );
}

#[test]
fn contracts_detect_precision_nullability_missing_field_timestamp_and_enum_drifts() {
    let dag = DagConfig::default();

    // Rust drifts: qty -> f64 (precision loss), order_id -> Option<i64> (nullability),
    // side -> String (enum degeneration vs OrderSide), created_at_ms -> i64 (timestamp drift via alias),
    // and missing `extra_note` (complete-fields).
    let sql = extract_facts(
        "db/orders.sql",
        BracesLang::Sql,
        "CREATE TABLE orders (\n  order_id BIGINT NOT NULL,\n  qty NUMERIC(18, 8) NOT NULL,\n  side TEXT NOT NULL,\n  created_at_ns BIGINT NOT NULL,\n  extra_note TEXT NOT NULL\n);\n",
        &dag,
    );
    let rust = extract_facts(
        "rust/order.rs",
        BracesLang::Rust,
        "pub enum OrderSide { Buy }\npub struct Order {\n  pub order_id: Option<i64>,\n  pub qty: f64,\n  pub side: String,\n  pub created_at_ms: i64,\n}\n",
        &dag,
    );
    let java = extract_facts(
        "java/Order.java",
        BracesLang::Java,
        "import java.math.BigDecimal;\npublic enum OrderSide { BUY, SELL }\npublic record Order(long orderId, BigDecimal qty, OrderSide side, long createdAtNs, String extraNote) {}\n",
        &dag,
    );

    let cfg = ContractsConfig {
        bindings: vec![
            ContractBindingSpec {
                name: "Order".to_owned(),
                invariants: vec![
                    ContractInvariantKind::LosslessNumericPrecision,
                    ContractInvariantKind::AlignedNullability,
                    ContractInvariantKind::CompleteFields,
                    ContractInvariantKind::UnixNanosOnly,
                    ContractInvariantKind::BijectiveEnums,
                ],
                sources: vec![
                    ContractSourceSpec {
                        lang: ContractLang::Sql,
                        path: "db/orders.sql".to_owned(),
                        symbol: "orders".to_owned(),
                    },
                    ContractSourceSpec {
                        lang: ContractLang::Rust,
                        path: "rust/order.rs".to_owned(),
                        symbol: "Order".to_owned(),
                    },
                    ContractSourceSpec {
                        lang: ContractLang::Java,
                        path: "java/Order.java".to_owned(),
                        symbol: "Order".to_owned(),
                    },
                ],
                field_aliases: BTreeMap::from([(
                    "created_at_ms".to_owned(),
                    "created_at_ns".to_owned(),
                )]),
            },
            ContractBindingSpec {
                name: "OrderSide".to_owned(),
                invariants: vec![ContractInvariantKind::BijectiveEnums],
                sources: vec![
                    ContractSourceSpec {
                        lang: ContractLang::Rust,
                        path: "rust/order.rs".to_owned(),
                        symbol: "OrderSide".to_owned(),
                    },
                    ContractSourceSpec {
                        lang: ContractLang::Java,
                        path: "java/Order.java".to_owned(),
                        symbol: "OrderSide".to_owned(),
                    },
                ],
                field_aliases: BTreeMap::new(),
            },
        ],
    };

    let report = verify_contract_bindings(&[sql, rust, java], &cfg);
    let rule_ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();

    for expected in [
        "contract-precision-loss",
        "contract-nullability-mismatch",
        "contract-missing-field",
        "contract-timestamp-unit-drift",
        "contract-enum-bijection-drift",
    ] {
        assert!(
            rule_ids.contains(&expected),
            "expected {expected} in contract drift findings, got: {:#?}",
            report.findings
        );
    }
}
