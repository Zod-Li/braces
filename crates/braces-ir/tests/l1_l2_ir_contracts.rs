use std::collections::BTreeMap;
use std::str::FromStr;

use braces_ir::{
    AgentKind, AttestationFormat, BracesManifest, ContractLang, EntropyLimits, FileEntropyReport,
    FileSemanticFacts, RefinementDomainKind, RefinementFieldRule, SeamShapeGuards, ShapePolicy,
    SymbolDef, SymbolKind,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn contract_lang_parses_canonical_and_alias_forms_and_rejects_unknown() -> TestResult {
    let cases = [
        ("sql", ContractLang::Sql),
        ("postgres", ContractLang::Sql),
        ("postgresql", ContractLang::Sql),
        ("SQL", ContractLang::Sql),
        ("rust", ContractLang::Rust),
        ("rs", ContractLang::Rust),
        ("python", ContractLang::Python),
        ("py", ContractLang::Python),
        ("go", ContractLang::Go),
        ("golang", ContractLang::Go),
        ("java", ContractLang::Java),
        ("kotlin", ContractLang::Kotlin),
        ("kt", ContractLang::Kotlin),
        ("typescript", ContractLang::TypeScript),
        ("ts", ContractLang::TypeScript),
        ("tsx", ContractLang::Tsx),
        ("javascript", ContractLang::JavaScript),
        ("js", ContractLang::JavaScript),
    ];

    for (raw, expected) in cases {
        let parsed = ContractLang::from_str(raw)?;
        assert_eq!(parsed, expected, "FromStr failed for `{raw}`");

        let json_str = format!("\"{raw}\"");
        let deserialized: ContractLang = serde_json::from_str(&json_str)?;
        assert_eq!(deserialized, expected, "Deserialize failed for `{raw}`");
    }

    assert_eq!(ContractLang::Rust.canonical_name(), "rust");
    assert_eq!(ContractLang::TypeScript.to_string(), "typescript");
    assert!(ContractLang::from_str("cobol").is_err());

    let invalid_toml = r#"
schema_version = "2.0"

[[contracts.bindings]]
name = "Order"
invariants = ["complete_fields"]
sources = [
  { lang = "cobol", path = "db/order.cbl", symbol = "Order" },
]
"#;
    assert!(
        BracesManifest::parse_toml(invalid_toml).is_err(),
        "unknown ContractLang in manifest must fail deserialization"
    );

    let alias_toml = r#"
schema_version = "2.0"

[[contracts.bindings]]
name = "Order"
invariants = ["complete_fields"]
sources = [
  { lang = "postgresql", path = "db/order.sql", symbol = "orders" },
  { lang = "rs", path = "src/order.rs", symbol = "Order" },
  { lang = "py", path = "py/order.py", symbol = "Order" },
  { lang = "golang", path = "go/order.go", symbol = "Order" },
  { lang = "kt", path = "kt/Order.kt", symbol = "Order" },
  { lang = "ts", path = "ts/order.ts", symbol = "Order" },
  { lang = "js", path = "js/order.js", symbol = "Order" },
]
"#;
    let parsed = BracesManifest::parse_toml(alias_toml)?;
    let langs: Vec<ContractLang> = parsed.contracts.bindings[0]
        .sources
        .iter()
        .map(|s| s.lang)
        .collect();
    assert_eq!(
        langs,
        vec![
            ContractLang::Sql,
            ContractLang::Rust,
            ContractLang::Python,
            ContractLang::Go,
            ContractLang::Kotlin,
            ContractLang::TypeScript,
            ContractLang::JavaScript,
        ]
    );
    Ok(())
}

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
fn semantic_ir_new_symbol_kinds_and_file_facts_roundtrip() -> TestResult {
    let def_method = SymbolDef {
        name: "compute".to_owned(),
        qualname: "OrderBook::compute".to_owned(),
        file_path: "src/book.rs".to_owned(),
        package: "core".to_owned(),
        line: 12,
        kind: SymbolKind::Method,
        is_public: true,
        is_entrypoint: false,
        is_in_seam: false,
        owner_type: Some("OrderBook".to_owned()),
        deprecated_note: Some("use compute_v2".to_owned()),
        reexport_target: None,
    };
    let def_variant = SymbolDef {
        name: "Filled".to_owned(),
        qualname: "OrderState::Filled".to_owned(),
        file_path: "src/book.rs".to_owned(),
        package: "core".to_owned(),
        line: 25,
        kind: SymbolKind::EnumVariant,
        is_public: true,
        is_entrypoint: false,
        is_in_seam: false,
        owner_type: Some("OrderState".to_owned()),
        deprecated_note: None,
        reexport_target: None,
    };
    let def_ext_variant = SymbolDef {
        name: "WireBuy".to_owned(),
        qualname: "WireSide::WireBuy".to_owned(),
        file_path: "src/book.rs".to_owned(),
        package: "core".to_owned(),
        line: 30,
        kind: SymbolKind::ExternalEnumVariant,
        is_public: true,
        is_entrypoint: false,
        is_in_seam: true,
        owner_type: Some("WireSide".to_owned()),
        deprecated_note: None,
        reexport_target: None,
    };

    let facts = FileSemanticFacts {
        file_path: "src/book.rs".to_owned(),
        language: "rust".to_owned(),
        package: "core".to_owned(),
        imports: Vec::new(),
        symbols: vec![def_method, def_variant, def_ext_variant],
        referenced_identifiers: vec!["OrderBook".to_owned()],
        qualified_references: vec!["OrderBook::compute".to_owned(), "OrderState::Filled".to_owned()],
        reexports: Vec::new(),
        local_var_types: BTreeMap::new(),
        exported_fn_returns: BTreeMap::from([("OrderBook::compute".to_owned(), "f64".to_owned())]),
        exported_type_fields: BTreeMap::from([(
            "OrderBook".to_owned(),
            BTreeMap::from([("spread".to_owned(), "f64".to_owned())]),
        )]),
        declarations: Vec::new(),
        declaration_errors: Vec::new(),
        ..FileSemanticFacts::default()
    };

    let encoded = serde_json::to_string(&facts)?;
    let decoded: FileSemanticFacts = serde_json::from_str(&encoded)?;
    assert_eq!(decoded, facts);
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
