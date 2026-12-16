use braces_ir::{
    BracesManifest, ContractBindingSpec, ContractInvariantKind, ContractLang, ContractSourceSpec,
    ContractsConfig, DagConfig, DaemonConfig, to_canonical_screaming_snake,
    to_canonical_snake_case,
};
use proptest::prelude::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn m1_manifest_parses_daemon_dag_and_contracts_configs() -> TestResult {
    let raw = r#"
schema_version = "2.0"

[project]
name = "m1-trading"
profiles = ["strict-architecture", "blind-tdd"]

[daemon]
enabled = true
idle_timeout_secs = 45
cache_dir = ".braces-cache"

[architecture.dag]
enabled = true
public_seam_names = ["contracts", "ports", "api"]
entrypoints = ["crates/cli/src/main.rs"]
enforce_entrypoint_reachability = true
layers = [
    { name = "L0_domain", rank = 0, packages = ["domain-core"] },
    { name = "L1_app", rank = 1, packages = ["app-service"] },
]

[[contracts.bindings]]
name = "OrderEvent"
invariants = [
    "bijective_enums",
    "lossless_numeric_precision",
    "aligned_nullability",
    "complete_fields",
    "unix_nanos_only",
]
field_aliases = { ts = "created_at_ns" }
sources = [
    { lang = "sql", path = "db/orders.sql", symbol = "orders" },
    { lang = "rust", path = "src/order.rs", symbol = "OrderEvent" },
]
"#;

    let manifest = BracesManifest::parse_toml(raw)?.resolved();

    let daemon: &DaemonConfig = &manifest.daemon;
    assert!(daemon.enabled);
    assert_eq!(daemon.idle_timeout_secs, 45);
    assert_eq!(daemon.cache_dir.as_deref(), Some(".braces-cache"));

    let dag: &DagConfig = &manifest.architecture.dag;
    assert!(dag.is_enabled());
    assert!(dag.enforce_entrypoint_reachability);
    assert_eq!(dag.public_seam_names, vec!["contracts", "ports", "api"]);
    assert_eq!(dag.entrypoints, vec!["crates/cli/src/main.rs"]);
    assert_eq!(dag.layers.len(), 2);
    assert_eq!(dag.layers[0].name, "L0_domain");
    assert_eq!(dag.layers[0].rank, 0);
    assert_eq!(dag.layers[1].rank, 1);

    let contracts: &ContractsConfig = &manifest.contracts;
    assert_eq!(contracts.bindings.len(), 1);
    let binding: &ContractBindingSpec = &contracts.bindings[0];
    assert_eq!(binding.name, "OrderEvent");
    assert_eq!(
        binding.invariants,
        vec![
            ContractInvariantKind::BijectiveEnums,
            ContractInvariantKind::LosslessNumericPrecision,
            ContractInvariantKind::AlignedNullability,
            ContractInvariantKind::CompleteFields,
            ContractInvariantKind::UnixNanosOnly,
        ]
    );
    assert_eq!(
        binding.field_aliases.get("ts").map(String::as_str),
        Some("created_at_ns")
    );
    let first_source: &ContractSourceSpec = &binding.sources[0];
    assert_eq!(first_source.lang, ContractLang::Sql);
    assert_eq!(first_source.path, "db/orders.sql");
    assert_eq!(first_source.symbol, "orders");

    Ok(())
}

#[test]
fn m1_canonical_naming_concrete_cases() {
    assert_eq!(to_canonical_snake_case("orderId"), "order_id");
    assert_eq!(to_canonical_snake_case("OrderID"), "order_id");
    assert_eq!(to_canonical_snake_case("created_at_ns"), "created_at_ns");
    assert_eq!(to_canonical_snake_case("CreatedAt-Ns"), "created_at_ns");

    assert_eq!(to_canonical_screaming_snake("LimitOrder"), "LIMIT_ORDER");
    assert_eq!(to_canonical_screaming_snake("limit_order"), "LIMIT_ORDER");
    assert_eq!(to_canonical_screaming_snake("LIMIT_ORDER"), "LIMIT_ORDER");
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::default()
    })]
    #[test]
    fn canonical_snake_and_screaming_are_idempotent_and_orthogonal(
        s in "[a-zA-Z][a-zA-Z0-9_-]{0,32}"
    ) {
        let snake = to_canonical_snake_case(&s);
        let screaming = to_canonical_screaming_snake(&s);

        // Idempotency
        prop_assert_eq!(to_canonical_snake_case(&snake), snake.clone());
        prop_assert_eq!(to_canonical_screaming_snake(&screaming), screaming.clone());

        // Cross-case orthogonality
        prop_assert_eq!(to_canonical_snake_case(&screaming), snake.clone());
        prop_assert_eq!(to_canonical_screaming_snake(&snake), screaming.clone());
        prop_assert_eq!(snake.to_ascii_uppercase(), screaming);
    }

    #[test]
    fn canonical_naming_handles_arbitrary_unicode_without_panic(s in "\\PC{0,48}") {
        let snake1 = to_canonical_snake_case(&s);
        let snake2 = to_canonical_snake_case(&snake1);
        prop_assert_eq!(snake1, snake2);

        let scream1 = to_canonical_screaming_snake(&s);
        let scream2 = to_canonical_screaming_snake(&scream1);
        prop_assert_eq!(scream1, scream2);
    }
}
