use braces_ir::{
    BracesManifest, DiagnosticFinding, FindingCategory, ScanReport, Severity, SourceSpan,
    StableFingerprint, from_sarif_json, to_sarif_json,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn manifest_validation_rejects_invalid_globs_in_all_glob_fields() {
    let invalid_glob_manifests = [
        r#"
schema_version = "2.0"
[project]
ignores = ["[unclosed"]
"#,
        r#"
schema_version = "2.0"
[ratchet.escape_hatches]
zero_tolerance_in = ["src/[broken"]
"#,
        r#"
schema_version = "2.0"
[languages.rust]
enabled = true
roots = ["crates/[unclosed/**"]
"#,
    ];

    for (idx, raw) in invalid_glob_manifests.iter().enumerate() {
        let res = BracesManifest::parse_toml(raw);
        assert!(
            res.is_err(),
            "manifest case #{idx} with invalid glob must fail closed"
        );
    }
}

#[test]
fn manifest_validation_rejects_invalid_dag_layer_assignments() {
    let duplicate_pkg = r#"
schema_version = "2.0"
[[architecture.dag.layers]]
name = "L0"
rank = 0
packages = ["core_ir"]

[[architecture.dag.layers]]
name = "L1"
rank = 1
packages = ["core-ir"]
"#;
    assert!(
        BracesManifest::parse_toml(duplicate_pkg).is_err(),
        "duplicate package across DAG layers (even with _ vs -) must fail closed"
    );

    let empty_pkg = r#"
schema_version = "2.0"
[[architecture.dag.layers]]
name = "L0"
rank = 0
packages = ["   "]
"#;
    assert!(
        BracesManifest::parse_toml(empty_pkg).is_err(),
        "empty package name in DAG layer must fail closed"
    );

    let duplicate_layer_name = r#"
schema_version = "2.0"
[[architecture.dag.layers]]
name = "L0"
rank = 0
packages = ["a"]

[[architecture.dag.layers]]
name = "L0"
rank = 1
packages = ["b"]
"#;
    assert!(
        BracesManifest::parse_toml(duplicate_layer_name).is_err(),
        "duplicate DAG layer name must fail closed"
    );

    let empty_layer_name = r#"
schema_version = "2.0"
[[architecture.dag.layers]]
name = "   "
rank = 0
packages = ["a"]
"#;
    assert!(
        BracesManifest::parse_toml(empty_layer_name).is_err(),
        "empty DAG layer name must fail closed"
    );

    let duplicate_layer_rank = r#"
schema_version = "2.0"
[[architecture.dag.layers]]
name = "L0a"
rank = 0
packages = ["a"]

[[architecture.dag.layers]]
name = "L0b"
rank = 0
packages = ["b"]
"#;
    assert!(
        BracesManifest::parse_toml(duplicate_layer_rank).is_err(),
        "duplicate DAG layer rank must fail closed"
    );
}

#[test]
fn manifest_validation_rejects_empty_deny_imports_and_unknown_contract_source_lang() {
    let empty_from = r#"
schema_version = "2.0"
[[architecture.dag.deny_imports]]
from = "  "
deny = ["reqwest"]
"#;
    assert!(
        BracesManifest::parse_toml(empty_from).is_err(),
        "empty deny_imports.from must fail closed"
    );

    let empty_deny_list = r#"
schema_version = "2.0"
[[architecture.dag.deny_imports]]
from = "core"
deny = []
"#;
    assert!(
        BracesManifest::parse_toml(empty_deny_list).is_err(),
        "empty deny_imports.deny list must fail closed"
    );

    let blank_deny_item = r#"
schema_version = "2.0"
[[architecture.dag.deny_imports]]
from = "core"
deny = ["  "]
"#;
    assert!(
        BracesManifest::parse_toml(blank_deny_item).is_err(),
        "blank deny_imports.deny entry must fail closed"
    );

    let unicode_edge = braces_ir::to_canonical_snake_case("-\u{202f}ወ");
    assert_eq!(
        braces_ir::to_canonical_snake_case(&unicode_edge),
        unicode_edge,
        "to_canonical_snake_case must be strictly idempotent across Unicode whitespace"
    );
}

#[test]
fn manifest_validation_rejects_illegal_entropy_and_shape_bounds() -> TestResult {
    let invalid_cases = [
        ("passthrough_ratio = 0.0", "[ratchet.entropy]\npassthrough_ratio = 0.0\n"),
        ("passthrough_ratio = -0.25", "[ratchet.entropy]\npassthrough_ratio = -0.25\n"),
        ("passthrough_ratio = 1.01", "[ratchet.entropy]\npassthrough_ratio = 1.01\n"),
        ("max_cyclomatic = 0", "[ratchet.entropy]\nmax_cyclomatic = 0\n"),
        ("max_cognitive = 0", "[ratchet.entropy]\nmax_cognitive = 0\n"),
        ("max_params = 0", "[ratchet.entropy]\nmax_params = 0\n"),
        ("max_func_loc = 0", "[ratchet.entropy]\nmax_func_loc = 0\n"),
        ("max_file_loc = 0", "[ratchet.entropy]\nmax_file_loc = 0\n"),
        (
            "max_bool_fields_per_type = 0",
            "[ratchet.shape]\nmax_bool_fields_per_type = 0\n",
        ),
        (
            "max_bool_fields_per_type = 1",
            "[ratchet.shape]\nmax_bool_fields_per_type = 1\n",
        ),
    ];

    for (label, section) in invalid_cases {
        let raw = format!("schema_version = \"2.0\"\n{section}");
        assert!(
            BracesManifest::parse_toml(&raw).is_err(),
            "expected manifest validation failure for {label}"
        );
    }

    // Valid inclusive upper boundary passthrough_ratio = 1.0 and min max_bool_fields_per_type = 2.
    let valid_boundary = r#"
schema_version = "2.0"
[ratchet.entropy]
passthrough_ratio = 1.0
[ratchet.shape]
max_bool_fields_per_type = 2
"#;
    let parsed = BracesManifest::parse_toml(valid_boundary)?;
    assert!((parsed.ratchet.entropy.passthrough_ratio - 1.0).abs() < f64::EPSILON);
    assert_eq!(parsed.ratchet.shape.max_bool_fields_per_type, 2);

    Ok(())
}

#[test]
fn sarif_roundtrip_preserves_shape_violation_and_toolchain_gate_categories() -> TestResult {
    let shape_finding = DiagnosticFinding {
        tool: "braces-shape".to_owned(),
        rule_id: "shape-boolean-state-explosion".to_owned(),
        category: FindingCategory::ShapeViolation,
        severity: Severity::Warning,
        message: "type `OrderFlags` has 4 boolean fields".to_owned(),
        file_path: "src/models/order.rs".to_owned(),
        span: SourceSpan {
            start_line: 10,
            start_col: 1,
            end_line: 16,
            end_col: 2,
        },
        fingerprint: StableFingerprint::compute(
            "braces-shape",
            "shape-boolean-state-explosion",
            "OrderFlags",
            "hash_shape_1",
        ),
        suppression_reason: None,
        description: Some("Counterexample: 4 bools permit 16 combinations including illegal states. Remedy: replace with an enum.".to_owned()),
        proof_class: None,
        shape_metric: None,
    };

    let toolchain_finding = DiagnosticFinding {
        tool: "braces-toolchain".to_owned(),
        rule_id: "toolchain-typecheck-failed".to_owned(),
        category: FindingCategory::ToolchainGate,
        severity: Severity::Error,
        message: "external typecheck command exited with status 1".to_owned(),
        file_path: "src/lib.rs".to_owned(),
        span: SourceSpan {
            start_line: 1,
            start_col: 1,
            end_line: 1,
            end_col: 1,
        },
        fingerprint: StableFingerprint::compute(
            "braces-toolchain",
            "toolchain-typecheck-failed",
            "<toolchain>",
            "hash_tc_1",
        ),
        suppression_reason: None,
        description: None,
        proof_class: None,
        shape_metric: None,
    };

    let report = ScanReport {
        findings: vec![shape_finding.clone(), toolchain_finding.clone()],
        ..ScanReport::default()
    };

    let sarif_json = to_sarif_json(&report)?;
    let decoded = from_sarif_json(&sarif_json)?;
    assert_eq!(decoded.len(), 2);

    let decoded_shape = decoded
        .iter()
        .find(|f| f.rule_id == "shape-boolean-state-explosion")
        .ok_or("missing decoded shape finding")?;
    assert_eq!(decoded_shape.category, FindingCategory::ShapeViolation);
    assert_eq!(decoded_shape.tool, "braces-shape");
    assert_eq!(decoded_shape.severity, Severity::Warning);
    assert_eq!(decoded_shape.fingerprint.exact_id, shape_finding.fingerprint.exact_id);
    assert_eq!(decoded_shape.description, shape_finding.description);

    let decoded_tc = decoded
        .iter()
        .find(|f| f.rule_id == "toolchain-typecheck-failed")
        .ok_or("missing decoded toolchain finding")?;
    assert_eq!(decoded_tc.category, FindingCategory::ToolchainGate);
    assert_eq!(decoded_tc.tool, "braces-toolchain");
    assert_eq!(decoded_tc.severity, Severity::Error);
    assert_eq!(decoded_tc.fingerprint.exact_id, toolchain_finding.fingerprint.exact_id);

    Ok(())
}
