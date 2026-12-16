use braces_ir::BracesManifest;

// ============================================================================
// P2-1: `braces.toml` unknown table / unknown field Fail-Closed rejection
// ============================================================================

#[test]
fn round7_audit_p2_1_manifest_rejects_unknown_table_and_unknown_field_fail_closed() {
    let unknown_table = r#"
schema_version = "2.0"

[architecture.dags]
enabled = true
"#;
    let err_table = BracesManifest::parse_toml(unknown_table)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(
        !err_table.is_empty() && err_table.to_lowercase().contains("unknown") && err_table.contains("dags"),
        "unknown table [architecture.dags] must fail-closed with unknown key error, got: {err_table:?}"
    );

    let unknown_top_field = r#"
schema_version = "2.0"
typo_option = true
"#;
    let err_top = BracesManifest::parse_toml(unknown_top_field)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(
        !err_top.is_empty() && err_top.to_lowercase().contains("unknown") && err_top.contains("typo_option"),
        "unknown top-level key must fail-closed with unknown key error, got: {err_top:?}"
    );

    let unknown_nested_field = r#"
schema_version = "2.0"

[rules]
use_builtin_pack = true
"#;
    let err_nested = BracesManifest::parse_toml(unknown_nested_field)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(
        !err_nested.is_empty()
            && err_nested.to_lowercase().contains("unknown")
            && err_nested.contains("use_builtin_pack"),
        "unknown nested key inside [rules] must fail-closed with unknown key error, got: {err_nested:?}"
    );

    let valid = r#"
schema_version = "2.0"

[rules]
use_builtin_packs = false

[architecture.dag]
enabled = true
"#;
    assert!(
        BracesManifest::parse_toml(valid).is_ok(),
        "valid canonical manifest must still parse cleanly"
    );
}
