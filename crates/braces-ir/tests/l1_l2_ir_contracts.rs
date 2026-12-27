use braces_ir::{
    AgentKind, AttestationFormat, BracesManifest, EntropyLimits, FileEntropyReport,
    RefinementDomainKind, RefinementFieldRule, SeamShapeGuards, ShapePolicy,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn agent_kind_and_attestation_format_are_strongly_typed() -> TestResult {
    assert_eq!(AgentKind::all().len(), 5);
    let expected_wire = [
        (AgentKind::ClaudeCode, "claude-code"),
        (AgentKind::Antigravity, "antigravity"),
        (AgentKind::Cursor, "cursor"),
        (AgentKind::Codex, "codex"),
        (AgentKind::OpenCode, "opencode"),
    ];
    for (kind, wire) in expected_wire {
        assert_eq!(kind.as_str(), wire);
        assert_eq!(serde_json::to_string(&kind)?, format!("\"{wire}\""));
        let decoded: AgentKind = serde_json::from_str(&format!("\"{wire}\""))?;
        assert_eq!(decoded, kind);
    }

    let valid_manifest = r#"
schema_version = "2.0"

[project]
agents = ["claude-code", "antigravity", "cursor", "codex", "opencode"]

[attestation]
format = "in-toto-v1"
"#;
    let parsed = BracesManifest::parse_toml(valid_manifest)?;
    assert_eq!(parsed.project.agents, AgentKind::all());
    assert_eq!(parsed.attestation.format, AttestationFormat::InTotoV1);
    assert_eq!(AttestationFormat::default(), AttestationFormat::InTotoV1);

    let bad_agent = r#"
schema_version = "2.0"

[project]
agents = ["claude-code", "unknown-agent"]
"#;
    assert!(
        BracesManifest::parse_toml(bad_agent).is_err(),
        "unsupported agent must fail at deserialization"
    );

    let bad_attest = r#"
schema_version = "2.0"

[attestation]
format = "spdx-v99"
"#;
    assert!(
        BracesManifest::parse_toml(bad_attest).is_err(),
        "unsupported attestation format must fail at deserialization"
    );
    Ok(())
}

#[test]
fn shape_policy_seam_guards_defaults_flattening_and_validation() -> TestResult {
    let default_policy = ShapePolicy::default();
    assert!(default_policy.seam_guards.enforce_sparse_tag_payload);
    assert!(default_policy.seam_guards.enforce_stringly_typed_discriminants);
    assert!(default_policy.seam_guards.enforce_monetary_seam_refinement);
    assert_eq!(default_policy.max_positional_primitive_run, 4);
    assert_ne!(default_policy.discriminant_fields, Vec::<String>::new());

    let custom_guards = SeamShapeGuards::default();
    assert_eq!(custom_guards, default_policy.seam_guards);

    let toml_ok = r#"
schema_version = "2.0"

[ratchet.shape]
enforce_sparse_tag_payload = false
enforce_stringly_typed_discriminants = true
enforce_monetary_seam_refinement = false
max_positional_primitive_run = 2
discriminant_fields = ["status", "kind"]
"#;
    let parsed = BracesManifest::parse_toml(toml_ok)?;
    assert!(!parsed.ratchet.shape.seam_guards.enforce_sparse_tag_payload);
    assert!(parsed.ratchet.shape.seam_guards.enforce_stringly_typed_discriminants);
    assert!(!parsed.ratchet.shape.seam_guards.enforce_monetary_seam_refinement);
    assert_eq!(parsed.ratchet.shape.max_positional_primitive_run, 2);
    assert_eq!(
        parsed.ratchet.shape.discriminant_fields,
        vec!["status".to_owned(), "kind".to_owned()]
    );

    for invalid_run in [0u32, 1u32] {
        let bad_toml = format!(
            r#"
schema_version = "2.0"

[ratchet.shape]
max_positional_primitive_run = {invalid_run}
"#
        );
        assert!(
            BracesManifest::parse_toml(&bad_toml).is_err(),
            "max_positional_primitive_run = {invalid_run} must be rejected (< 2)"
        );
    }
    Ok(())
}

#[test]
fn manifest_validates_nullable_product_refinement_rules_and_shallow_module_ratio() -> TestResult {
    let default_shape = ShapePolicy::default();
    assert!(default_shape.enforce_nullable_product_explosion);
    assert_eq!(default_shape.max_nullable_fields_per_type, 4);
    assert_eq!(default_shape.refinement_rules, Vec::new());

    let default_entropy = EntropyLimits::default();
    assert!(default_entropy.enforce_shallow_modules);
    assert!((default_entropy.max_module_shallow_ratio - 0.75).abs() < f64::EPSILON);

    let legacy_entropy_json = r#"{
      "file_path": "src/old.rs",
      "language": "rust",
      "code_loc": 25,
      "functions": []
    }"#;
    let decoded_entropy: FileEntropyReport = serde_json::from_str(legacy_entropy_json)?;
    assert_eq!(decoded_entropy.public_functions, 0);
    assert_eq!(decoded_entropy.shallow_public_functions, 0);
    assert!(!decoded_entropy.is_shallow_module);

    let valid_toml = r#"
schema_version = "2.0"

[ratchet.entropy]
enforce_shallow_modules = true
max_module_shallow_ratio = 0.80

[ratchet.shape]
enforce_nullable_product_explosion = true
max_nullable_fields_per_type = 5

[[ratchet.shape.refinement_rules]]
field = "unit_price"
domain = "non-negative-monetary"

[[ratchet.shape.refinement_rules]]
field = "net_pnl"
domain = "signed-monetary"

[[ratchet.shape.refinement_rules]]
field = "order_qty"
domain = "non-negative-quantity"

[[ratchet.shape.refinement_rules]]
field = "account_id"
domain = "domain-newtype"
"#;
    let parsed = BracesManifest::parse_toml(valid_toml)?;
    assert_eq!(parsed.ratchet.shape.max_nullable_fields_per_type, 5);
    assert!((parsed.ratchet.entropy.max_module_shallow_ratio - 0.80).abs() < f64::EPSILON);
    assert_eq!(
        parsed.ratchet.shape.refinement_rules,
        vec![
            RefinementFieldRule {
                field: "unit_price".to_owned(),
                domain: RefinementDomainKind::NonNegativeMonetary,
            },
            RefinementFieldRule {
                field: "net_pnl".to_owned(),
                domain: RefinementDomainKind::SignedMonetary,
            },
            RefinementFieldRule {
                field: "order_qty".to_owned(),
                domain: RefinementDomainKind::NonNegativeQuantity,
            },
            RefinementFieldRule {
                field: "account_id".to_owned(),
                domain: RefinementDomainKind::DomainNewtype,
            },
        ]
    );

    // Boundary max_module_shallow_ratio = 1.0 must be accepted.
    let boundary_toml = r#"
schema_version = "2.0"

[ratchet.entropy]
max_module_shallow_ratio = 1.0
"#;
    assert!(BracesManifest::parse_toml(boundary_toml).is_ok());

    // Fail-closed: max_nullable_fields_per_type < 2.
    for invalid_max in [0u32, 1u32] {
        let bad = format!(
            "schema_version = \"2.0\"\n\n[ratchet.shape]\nmax_nullable_fields_per_type = {invalid_max}\n"
        );
        assert!(
            BracesManifest::parse_toml(&bad).is_err(),
            "max_nullable_fields_per_type = {invalid_max} must fail closed"
        );
    }

    // Fail-closed: empty or whitespace-only refinement_rules[].field.
    for bad_field in ["", "   "] {
        let bad = format!(
            "schema_version = \"2.0\"\n\n[[ratchet.shape.refinement_rules]]\nfield = \"{bad_field}\"\ndomain = \"domain-newtype\"\n"
        );
        assert!(
            BracesManifest::parse_toml(&bad).is_err(),
            "refinement_rules field `{bad_field}` must fail closed"
        );
    }

    // Fail-closed: max_module_shallow_ratio <= 0.0 or > 1.0.
    for bad_ratio in ["-0.1", "0.0", "1.01", "2.0"] {
        let bad = format!(
            "schema_version = \"2.0\"\n\n[ratchet.entropy]\nmax_module_shallow_ratio = {bad_ratio}\n"
        );
        assert!(
            BracesManifest::parse_toml(&bad).is_err(),
            "max_module_shallow_ratio = {bad_ratio} must fail closed"
        );
    }

    Ok(())
}
