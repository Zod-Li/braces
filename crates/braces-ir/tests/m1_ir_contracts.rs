use braces_ir::{
    BracesManifest, DagConfig, DaemonConfig, generate_manifest_json_schema,
    to_canonical_snake_case,
};
use proptest::prelude::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn m1_manifest_parses_daemon_and_dag_configs() -> TestResult {
    let raw = r#"
schema_version = "2.0"

[project]
name = "m1-trading"
profiles = ["strict-architecture", "blind-tdd"]

[daemon]
enabled = true
cache_dir = ".braces-cache"

[architecture.dag]
enabled = true
public_seam_names = ["contracts", "ports", "api"]
layers = [
    { name = "L0_domain", rank = 0, packages = ["domain-core"] },
    { name = "L1_app", rank = 1, packages = ["app-service"] },
]
"#;

    let manifest = BracesManifest::parse_toml(raw)?.resolved();

    let daemon: &DaemonConfig = &manifest.daemon;
    assert!(daemon.enabled);
    assert!(daemon.cache_dir.is_some());
    assert_eq!(daemon.cache_dir.as_deref(), Some(".braces-cache"));

    let dag: &DagConfig = &manifest.architecture.dag;
    assert!(dag.is_enabled());
    assert_eq!(dag.public_seam_names, vec!["contracts", "ports", "api"]);
    assert_eq!(dag.layers.len(), 2);
    assert_eq!(dag.layers[0].name, "L0_domain");
    assert_eq!(dag.layers[0].rank, 0);
    assert_eq!(dag.layers[1].rank, 1);

    Ok(())
}

#[test]
fn m1_canonical_naming_concrete_cases() {
    assert_eq!(to_canonical_snake_case("orderId"), "order_id");
    assert_eq!(to_canonical_snake_case("OrderID"), "order_id");
    assert_eq!(to_canonical_snake_case("created_at_ns"), "created_at_ns");
    assert_eq!(to_canonical_snake_case("CreatedAt-Ns"), "created_at_ns");
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::default()
    })]
    #[test]
    fn canonical_snake_is_idempotent(
        s in "[a-zA-Z][a-zA-Z0-9_-]{0,32}"
    ) {
        let snake = to_canonical_snake_case(&s);
        prop_assert_eq!(to_canonical_snake_case(&snake), snake);
    }

    #[test]
    fn canonical_naming_handles_arbitrary_unicode_without_panic(s in "\\PC{0,48}") {
        let snake1 = to_canonical_snake_case(&s);
        let snake2 = to_canonical_snake_case(&snake1);
        prop_assert_eq!(snake1, snake2);
    }

    #[test]
    fn prop_deprecated_daemon_idle_timeout_compat_and_schema_sync(
        idle_secs in 0u64..=86_400u64,
        enabled in any::<bool>(),
        unknown_key in "[a-z]{4,12}".prop_filter(
            "must not be a known or deprecated daemon key",
            |k| !matches!(k.as_str(), "enabled" | "cache_dir" | "idle_timeout_secs")
        ),
    ) {
        static SCHEMA_SYNC_OK: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
        let sync_res = SCHEMA_SYNC_OK.get_or_init(|| {
            let generated_raw = generate_manifest_json_schema().map_err(|e| e.to_string())?;
            let schema_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../schema/braces.schema.json");
            let committed_raw = std::fs::read_to_string(&schema_path).map_err(|e| e.to_string())?;
            let generated_json: serde_json::Value =
                serde_json::from_str(&generated_raw).map_err(|e| e.to_string())?;
            let committed_json: serde_json::Value =
                serde_json::from_str(&committed_raw).map_err(|e| e.to_string())?;
            if committed_json != generated_json {
                return Err(
                    "schema/braces.schema.json drifted from generate_manifest_json_schema()"
                        .to_owned(),
                );
            }
            Ok(())
        });
        if let Err(err) = sync_res {
            return Err(TestCaseError::fail(err.clone()));
        }

        let compat_toml = format!(
            "schema_version = \"2.0\"\n\n[daemon]\nenabled = {enabled}\nidle_timeout_secs = {idle_secs}\n"
        );
        let parsed = BracesManifest::parse_toml(&compat_toml)
            .map_err(|e| TestCaseError::fail(format!("legacy daemon.idle_timeout_secs must parse: {e}")))?
            .resolved();
        prop_assert_eq!(parsed.daemon.enabled, enabled);

        let unknown_toml = format!(
            "schema_version = \"2.0\"\n\n[daemon]\nenabled = {enabled}\n{unknown_key} = 1\n"
        );
        let err = BracesManifest::parse_toml(&unknown_toml);
        prop_assert!(
            err.is_err(),
            "unknown daemon key `{unknown_key}` must fail closed"
        );
    }
}

#[test]
fn committed_manifest_schema_matches_generated_schema_exactly() -> TestResult {
    let generated_raw = generate_manifest_json_schema()?;
    let schema_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schema/braces.schema.json");
    let committed_raw = std::fs::read_to_string(&schema_path)?;

    let generated_json: serde_json::Value = serde_json::from_str(&generated_raw)?;
    let committed_json: serde_json::Value = serde_json::from_str(&committed_raw)?;
    assert_eq!(
        committed_json, generated_json,
        "schema/braces.schema.json drifted from generate_manifest_json_schema()"
    );
    assert!(
        committed_json
            .pointer("/definitions/DaemonConfig/properties/idle_timeout_secs")
            .is_none()
            && committed_json
                .pointer("/properties/daemon/default/idle_timeout_secs")
                .is_none(),
        "schema/braces.schema.json must not retain removed daemon.idle_timeout_secs"
    );
    assert!(
        committed_raw.contains("SkillKind"),
        "schema/braces.schema.json must include SkillKind"
    );
    Ok(())
}
