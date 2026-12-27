use braces_ir::{
    BracesManifest, CodegenContractSpec, ExternalToolsConfig, TypeProvenance, from_sarif_json,
    generate_manifest_json_schema,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};

fn det_cfg(cases: u32, seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases,
        max_shrink_iters: 64,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(det_cfg(24, 0x0000_2026_3001))]

    #[test]
    fn prop_type_provenance_and_external_tools_config_schema_sync(
        prov in prop::sample::select(vec![
            TypeProvenance::ExternalTypedLinter,
            TypeProvenance::CompilerDiagnostic,
            TypeProvenance::AstHeuristic,
            TypeProvenance::Unavailable,
        ]),
        spec_name in "[a-z][a-z0-9_-]{2,10}",
        timeout_secs in 5u64..=120u64,
        bad_path in prop::sample::select(vec![
            "/etc/passwd",
            "../outside.proto",
            "sub/../../escape.rs",
        ]),
    ) {
        // 1. TypeProvenance JSON roundtrip.
        let encoded = serde_json::to_string(&prov)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let decoded: TypeProvenance = serde_json::from_str(&encoded)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert_eq!(decoded, prov);

        // 2. Valid `[external_tools]` + `[[contracts.codegen]]` TOML parses cleanly.
        let valid_toml = format!(
            concat!(
                "schema_version = \"2.0\"\n",
                "[external_tools]\n",
                "enabled = true\n",
                "linters = [\"clippy\", \"ruff\"]\n",
                "dead_code_tools = [\"knip\"]\n",
                "sarif_paths = [\"reports/java.sarif\"]\n",
                "timeout_secs = {timeout}\n",
                "[[contracts.codegen]]\n",
                "name = \"{name}\"\n",
                "schema_path = \"proto/orders.proto\"\n",
                "command = [\"buf\", \"generate\"]\n",
                "output_paths = [\"gen/orders.rs\"]\n",
            ),
            timeout = timeout_secs,
            name = spec_name,
        );
        let parsed = BracesManifest::parse_toml(&valid_toml)
            .map_err(|e| TestCaseError::fail(format!("valid M3 manifest failed: {e}")))?
            .resolved();
        let ext: &ExternalToolsConfig = &parsed.external_tools;
        prop_assert!(ext.enabled);
        prop_assert_eq!(ext.timeout_secs, timeout_secs);
        prop_assert_eq!(parsed.contracts.codegen.len(), 1);
        let cg: &CodegenContractSpec = &parsed.contracts.codegen[0];
        prop_assert_eq!(cg.name.as_str(), spec_name.as_str());

        // 3. Absolute or `..` traversal paths in codegen/sarif_paths MUST fail closed.
        for bad_toml in [
            format!(
                "schema_version = \"2.0\"\n[external_tools]\nsarif_paths = [\"{bad_path}\"]\n"
            ),
            format!(
                concat!(
                    "schema_version = \"2.0\"\n",
                    "[[contracts.codegen]]\n",
                    "name = \"bad\"\n",
                    "schema_path = \"{bad}\"\n",
                    "command = [\"true\"]\n",
                    "output_paths = [\"gen/a.rs\"]\n",
                ),
                bad = bad_path
            ),
            format!(
                concat!(
                    "schema_version = \"2.0\"\n",
                    "[[contracts.codegen]]\n",
                    "name = \"bad\"\n",
                    "schema_path = \"proto/a.proto\"\n",
                    "command = [\"true\"]\n",
                    "output_paths = [\"{bad}\"]\n",
                ),
                bad = bad_path
            ),
        ] {
            prop_assert!(
                BracesManifest::parse_toml(&bad_toml).is_err(),
                "traversal/absolute path `{bad_path}` must fail closed: {bad_toml}"
            );
        }
    }
}

#[test]
fn generated_manifest_schema_includes_m3_external_tools_and_codegen_types()
-> Result<(), Box<dyn std::error::Error>> {
    let schema = generate_manifest_json_schema()?;
    assert!(schema.contains("ExternalToolsConfig"));
    assert!(schema.contains("CodegenContractSpec"));
    assert!(schema.contains("external_tools"));
    Ok(())
}

proptest! {
    #![proptest_config(det_cfg(24, 0x0000_2026_3005))]

    /// M3-fix1 (#138): OASIS SARIF 2.1.0 `PropertyBag` with arbitrary non-string values
    /// (arrays, numbers, booleans, nested objects, null) MUST deserialize cleanly, and
    /// manifest validation MUST reject empty `command`, empty `command[0]`, empty `output_paths`,
    /// empty `schema_path`, or whitespace-only path entries.
    #[test]
    fn prop_sarif_non_string_property_bag_and_empty_codegen_manifest_rejected(
        rule_id in "[a-z][a-z0-9_-]{2,12}",
        tag_a in "[a-z]{3,8}",
        tag_b in "[a-z]{3,8}",
        score in 0.0f64..100.0f64,
        fixable in any::<bool>(),
        line_no in 1u32..500u32,
    ) {
        let sarif_json = serde_json::json!({
            "version": "2.1.0",
            "runs": [{
                "tool": { "driver": { "name": "golangci-lint" } },
                "results": [{
                    "ruleId": rule_id,
                    "level": "error",
                    "message": { "text": "non-string property bag finding" },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "pkg/service.go" },
                            "region": { "startLine": line_no, "startColumn": 2 }
                        }
                    }],
                    "properties": {
                        "tags": [tag_a, tag_b],
                        "score": score,
                        "fixable": fixable,
                        "meta": { "nested": [1, 2, 3] },
                        "optional": null,
                        "braces.exactId": "exact-123"
                    }
                }]
            }]
        })
        .to_string();

        let findings = from_sarif_json(&sarif_json)
            .map_err(|e| TestCaseError::fail(format!("SARIF non-string PropertyBag failed: {e}")))?;
        prop_assert_eq!(findings.len(), 1);
        prop_assert_eq!(findings[0].rule_id.as_str(), rule_id.as_str());
        prop_assert_eq!(findings[0].span.start_line, line_no);

        let invalid_manifests = [
            "schema_version = \"2.0\"\n[[contracts.codegen]]\nname = \"empty-cmd\"\nschema_path = \"proto/a.proto\"\ncommand = []\noutput_paths = [\"gen/a.rs\"]\n",
            "schema_version = \"2.0\"\n[[contracts.codegen]]\nname = \"blank-cmd0\"\nschema_path = \"proto/a.proto\"\ncommand = [\"  \"]\noutput_paths = [\"gen/a.rs\"]\n",
            "schema_version = \"2.0\"\n[[contracts.codegen]]\nname = \"empty-outputs\"\nschema_path = \"proto/a.proto\"\ncommand = [\"buf\", \"generate\"]\noutput_paths = []\n",
            "schema_version = \"2.0\"\n[[contracts.codegen]]\nname = \"blank-output\"\nschema_path = \"proto/a.proto\"\ncommand = [\"buf\", \"generate\"]\noutput_paths = [\"   \"]\n",
            "schema_version = \"2.0\"\n[[contracts.codegen]]\nname = \"empty-schema\"\nschema_path = \"\"\ncommand = [\"buf\", \"generate\"]\noutput_paths = [\"gen/a.rs\"]\n",
        ];
        for bad_toml in invalid_manifests {
            prop_assert!(
                BracesManifest::parse_toml(bad_toml).is_err(),
                "invalid empty codegen config must fail closed: {}",
                bad_toml
            );
        }
    }
}
