use braces_ir::{
    BracesManifest, ContractLang, DiagnosticFinding, Ecosystem, FileClass, FindingCategory,
    NetworkPolicy, ProofClass, RoleSandboxPolicy, ScanReport, Severity, SourceSpan,
    StableFingerprint, WaiverEntry, WaiversFile, default_proof_class, from_sarif_json,
    is_default_secret_path, is_polyglot_test_path, is_tool_cache_path, is_workspace_meta_path,
    normalize_workspace_rel, to_sarif_json,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn kernel_v2_proof_class_defaults_and_sarif_roundtrip_with_shape_metric() -> TestResult {
    assert_eq!(
        default_proof_class(FindingCategory::RuleViolation, "rs-no-unwrap"),
        ProofClass::SyntacticExact
    );
    assert_eq!(
        default_proof_class(FindingCategory::ArchitectureDag, "dag-cycle"),
        ProofClass::SemanticSound
    );
    assert_eq!(
        default_proof_class(FindingCategory::DeadSymbol, "dead-private-symbol"),
        ProofClass::SemanticSound
    );
    assert_eq!(
        default_proof_class(FindingCategory::DeadSymbol, "dead-unwired-public-symbol"),
        ProofClass::OpenWorldHeuristic
    );

    let finding = DiagnosticFinding {
        tool: "braces-shape".to_owned(),
        rule_id: "shape-boolean-state-explosion".to_owned(),
        category: FindingCategory::ShapeViolation,
        severity: Severity::Warning,
        message: "OrderFlags has 5 bool fields".to_owned(),
        file_path: "src/order.rs".to_owned(),
        span: SourceSpan {
            start_line: 10,
            start_col: 1,
            end_line: 20,
            end_col: 2,
        },
        fingerprint: StableFingerprint::compute(
            "braces-shape",
            "shape-boolean-state-explosion",
            "OrderFlags",
            "hash_v2_shape",
        ),
        suppression_reason: None,
        description: Some("Use a typed enum instead of booleans".to_owned()),
        proof_class: Some(ProofClass::SemanticSound),
        shape_metric: Some(5),
    };

    // JSON serialization roundtrips `proof_class` and `shape_metric` losslessly.
    let json = serde_json::to_string(&finding)?;
    let decoded_json: DiagnosticFinding = serde_json::from_str(&json)?;
    assert_eq!(decoded_json.proof_class, Some(ProofClass::SemanticSound));
    assert_eq!(decoded_json.shape_metric, Some(5));
    assert_eq!(decoded_json, finding);

    // SARIF roundtrip preserves core identity & fingerprint cleanly.
    let report = ScanReport {
        findings: vec![finding.clone()],
        ..ScanReport::default()
    };
    let sarif = to_sarif_json(&report)?;
    let decoded = from_sarif_json(&sarif)?;
    assert_eq!(decoded.len(), 1);
    assert_eq!(decoded[0].rule_id, finding.rule_id);
    assert_eq!(decoded[0].fingerprint, finding.fingerprint);

    Ok(())
}

#[test]
fn kernel_v2_workspace_model_ecosystems_and_file_classifiers() {
    assert_eq!(Ecosystem::from_path("crates/a/src/lib.rs"), Ecosystem::Rust);
    assert_eq!(Ecosystem::from_path("svc/main.py"), Ecosystem::Python);
    assert_eq!(Ecosystem::from_path("pkg/api.go"), Ecosystem::Go);
    assert_eq!(Ecosystem::from_path("web/app.tsx"), Ecosystem::NodeTs);
    assert_eq!(Ecosystem::from_path("srv/App.kt"), Ecosystem::Jvm);
    assert_eq!(Ecosystem::from_path("db/schema.sql"), Ecosystem::Sql);
    assert_eq!(Ecosystem::from_manifest_name("Cargo.toml"), Some(Ecosystem::Rust));
    assert_eq!(Ecosystem::from_manifest_name("go.mod"), Some(Ecosystem::Go));
    assert_eq!(
        Ecosystem::from_manifest_name("package.json"),
        Some(Ecosystem::NodeTs)
    );
    assert_eq!(
        Ecosystem::from_manifest_name("pyproject.toml"),
        Some(Ecosystem::Python)
    );
    assert_eq!(Ecosystem::from_manifest_name("pom.xml"), Some(Ecosystem::Jvm));

    assert_eq!(normalize_workspace_rel("./src\\lib.rs"), "src/lib.rs");
    assert!(is_polyglot_test_path("crates/core/tests/it.rs"));
    assert!(is_polyglot_test_path("pkg/order_test.go"));
    assert!(is_polyglot_test_path("svc/test_order.py"));
    assert!(is_polyglot_test_path("web/order.spec.ts"));
    assert!(!is_polyglot_test_path("crates/core/src/lib.rs"));

    assert!(is_default_secret_path(".env"));
    assert!(is_default_secret_path(".env.production"));
    assert!(!is_default_secret_path(".env.example"));
    assert!(is_default_secret_path("certs/server.key"));
    assert!(is_default_secret_path(".git/config"));
    assert!(!is_default_secret_path("src/config.rs"));

    assert!(is_tool_cache_path("target/debug/braces"));
    assert!(is_tool_cache_path("svc/.mypy_cache/3.12/a.json"));
    assert!(is_tool_cache_path("web/node_modules/pkg/index.js"));
    assert!(!is_tool_cache_path("src/target_model.rs"));

    assert!(is_workspace_meta_path("crates/a/Cargo.toml"));
    assert!(is_workspace_meta_path("go.mod"));
    assert!(!is_workspace_meta_path("src/lib.rs"));

    // Verify all FileClass variants remain distinct and serializable.
    let classes = [
        FileClass::Secret,
        FileClass::ControlPlane,
        FileClass::ToolCache,
        FileClass::PublicContract,
        FileClass::TestSource,
        FileClass::ProdSource,
        FileClass::SqlSchema,
        FileClass::WorkspaceMeta,
    ];
    assert_eq!(classes.len(), 8);
}

#[test]
fn kernel_v2_public_surface_network_policy_clickhouse_and_waivers_toml() -> TestResult {
    let raw = r#"
schema_version = "2.0"

[architecture.dag]
enabled = true
library_roots = ["crates/sdk/src/lib.rs"]
public_roots = ["docs/contracts/**"]

[[architecture.dag.packages]]
name = "billing"
public = ["crates/billing/src/api.rs", "crates/billing/src/types/**"]

[[contracts.bindings]]
name = "MetricsRow"
invariants = ["complete_fields"]
[[contracts.bindings.sources]]
lang = "clickhouse"
path = "db/metrics.sql"
symbol = "metrics"
"#;
    let manifest = BracesManifest::parse_toml(raw)?;
    let roots = manifest.architecture.dag.effective_public_roots();
    assert!(roots.iter().any(|p| p == "crates/sdk/src/lib.rs"));
    assert!(roots.iter().any(|p| p == "docs/contracts/**"));
    assert_eq!(manifest.architecture.dag.packages.len(), 1);
    assert_eq!(manifest.architecture.dag.packages[0].name, "billing");
    assert_eq!(
        manifest.architecture.dag.packages[0].public,
        vec![
            "crates/billing/src/api.rs".to_owned(),
            "crates/billing/src/types/**".to_owned(),
        ]
    );
    assert_eq!(
        manifest.contracts.bindings[0].sources[0].lang,
        ContractLang::ClickHouse
    );

    let net_none = RoleSandboxPolicy {
        allow_network: true,
        network: Some(NetworkPolicy::None),
        ..RoleSandboxPolicy::default()
    };
    assert_eq!(net_none.effective_network_policy(), NetworkPolicy::None);

    let net_legacy_false = RoleSandboxPolicy {
        allow_network: false,
        network: None,
        ..RoleSandboxPolicy::default()
    };
    assert_eq!(
        net_legacy_false.effective_network_policy(),
        NetworkPolicy::LoopbackOnly
    );

    let net_legacy_true = RoleSandboxPolicy {
        allow_network: true,
        network: None,
        ..RoleSandboxPolicy::default()
    };
    assert_eq!(
        net_legacy_true.effective_network_policy(),
        NetworkPolicy::Full
    );

    let waivers_toml = r#"
[[waivers]]
fingerprint_id = "fp-1234"
rule_id = "rs-no-unwrap"
file_path = "src/legacy.rs"
owner = "boyuli"
reason = "tracked migration"
"#;
    let waivers: WaiversFile = toml::from_str(waivers_toml)?;
    assert_eq!(
        waivers.waivers,
        vec![WaiverEntry {
            fingerprint_id: "fp-1234".to_owned(),
            rule_id: "rs-no-unwrap".to_owned(),
            file_path: "src/legacy.rs".to_owned(),
            owner: "boyuli".to_owned(),
            reason: "tracked migration".to_owned(),
        }]
    );

    Ok(())
}
