use std::collections::BTreeMap;

use braces_ir::{
    BracesManifest, CallableShapeGuards, EscapeHatchKind, EscapeHatchPolicy, FileSemanticFacts,
    NewtypeFacts, NewtypeKind, ShapePolicy,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn newtype_facts_kind_and_unvalidated_constructor_roundtrip() -> TestResult {
    let default_facts = NewtypeFacts::default();
    assert_eq!(default_facts.kind, NewtypeKind::Wrapper);
    assert!(!default_facts.is_type_alias());
    assert!(!default_facts.has_unvalidated_constructor);

    let alias_facts = NewtypeFacts {
        inner_type: "f64".to_owned(),
        kind: NewtypeKind::Alias,
        has_pub_field: false,
        has_unvalidated_deserialize: false,
        has_unvalidated_constructor: false,
    };
    assert!(alias_facts.is_type_alias());

    let ctor_bypass = NewtypeFacts {
        inner_type: "i64".to_owned(),
        kind: NewtypeKind::Wrapper,
        has_pub_field: false,
        has_unvalidated_deserialize: true,
        has_unvalidated_constructor: true,
    };
    assert!(!ctor_bypass.is_type_alias());
    assert!(ctor_bypass.has_unvalidated_constructor);

    let json = serde_json::to_string(&ctor_bypass)?;
    let decoded: NewtypeFacts = serde_json::from_str(&json)?;
    assert_eq!(decoded, ctor_bypass);

    // Omitted optional fields default safely on deserialization.
    let minimal_json = r#"{"inner_type":"i64","has_pub_field":false,"has_unvalidated_deserialize":false}"#;
    let minimal: NewtypeFacts = serde_json::from_str(minimal_json)?;
    assert_eq!(minimal.kind, NewtypeKind::Wrapper);
    assert!(!minimal.has_unvalidated_constructor);
    Ok(())
}

#[test]
fn file_semantic_facts_ref_lines_defaults_and_roundtrips() -> TestResult {
    let mut ref_lines = BTreeMap::new();
    ref_lines.insert("old_api".to_owned(), 14);
    ref_lines.insert("legacy::old_api".to_owned(), 14);

    let facts = FileSemanticFacts {
        file_path: "src/app.rs".to_owned(),
        language: "rust".to_owned(),
        package: "app".to_owned(),
        ref_lines: ref_lines.clone(),
        ..FileSemanticFacts::default()
    };
    let json = serde_json::to_string(&facts)?;
    let decoded: FileSemanticFacts = serde_json::from_str(&json)?;
    assert_eq!(decoded.ref_lines, ref_lines);

    let legacy_json = r#"{"file_path":"src/old.rs","language":"rust","package":"app"}"#;
    let legacy_decoded: FileSemanticFacts = serde_json::from_str(legacy_json)?;
    assert!(legacy_decoded.ref_lines.is_empty());
    Ok(())
}

#[test]
fn escape_hatch_test_pollution_and_policy_defaults_roundtrip() -> TestResult {
    let kind_json = serde_json::to_string(&EscapeHatchKind::TestPollution)?;
    assert_eq!(kind_json, "\"test-pollution\"");
    let decoded_kind: EscapeHatchKind = serde_json::from_str(&kind_json)?;
    assert_eq!(decoded_kind, EscapeHatchKind::TestPollution);

    let default_policy = EscapeHatchPolicy::default();
    assert_eq!(default_policy.forbid_inline_tests_and_mocks, None);
    assert!(!default_policy.should_forbid_inline_tests_and_mocks());

    let toml_enabled = r#"
schema_version = "2.0"

[ratchet.escape_hatches]
forbid_inline_tests_and_mocks = true
"#;
    let parsed: BracesManifest = toml::from_str(toml_enabled)?;
    assert_eq!(
        parsed.ratchet.escape_hatches.forbid_inline_tests_and_mocks,
        Some(true)
    );
    assert!(
        parsed
            .ratchet
            .escape_hatches
            .should_forbid_inline_tests_and_mocks()
    );
    Ok(())
}

#[test]
fn shape_policy_callable_guards_and_domain_seam_names_filter_barrels() -> TestResult {
    let default_shape = ShapePolicy::default();
    assert_eq!(
        default_shape.callable_guards,
        CallableShapeGuards {
            enforce_anonymous_tuple_params: true,
        }
    );

    let manifest_toml = r#"
schema_version = "2.0"

[ratchet.shape]
enforce_anonymous_tuple_params = false
"#;
    let manifest: BracesManifest = toml::from_str(manifest_toml)?;
    assert!(
        !manifest
            .ratchet
            .shape
            .callable_guards
            .enforce_anonymous_tuple_params
    );

    let resolved = BracesManifest::default().resolved();
    let domain_seams = resolved.domain_seam_names();
    for barrel in ["lib", "mod", "index", "__init__"] {
        assert!(
            !domain_seams.iter().any(|s| s == barrel),
            "domain_seam_names must exclude root barrel `{barrel}`, got: {domain_seams:?}"
        );
    }
    for expected in ["contracts", "api", "models"] {
        assert!(
            domain_seams.iter().any(|s| s == expected),
            "domain_seam_names must retain `{expected}`, got: {domain_seams:?}"
        );
    }
    Ok(())
}
