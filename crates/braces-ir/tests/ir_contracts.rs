use braces_ir::{
    BracesManifest, DiagnosticFinding, FileEntropyReport, FindingCategory, FunctionEntropyMetric,
    ProfileKind, ScanReport, Severity, SourceSpan, StableFingerprint, TestAssertionFileCount,
    from_sarif_json, generate_manifest_json_schema, to_sarif_json,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn manifest_parse_defaults_and_profiles() -> TestResult {
    let manifest = BracesManifest::parse_toml("")?;
    assert_eq!(manifest.schema_version, "2.0");
    assert_eq!(manifest.project.profiles, vec![ProfileKind::Starter]);
    assert_eq!(manifest.project.prompt_max_lines.get("AGENTS.md"), Some(&80));
    assert_eq!(manifest.ratchet.entropy.max_cyclomatic, 10);
    assert_eq!(manifest.ratchet.entropy.max_cognitive, 12);
    assert_eq!(manifest.ratchet.entropy.max_params, 5);
    assert_eq!(manifest.ratchet.entropy.max_func_loc, 60);
    assert_eq!(manifest.ratchet.entropy.max_file_loc, 600);
    assert_eq!(manifest.ratchet.escape_hatches.forbid_new_without_reason, Some(true));
    assert_eq!(manifest.ratchet.escape_hatches.max_assertion_net_drop, Some(0));

    let raw = r#"
schema_version = "2.0"

[project]
name = "quant-core"
profiles = ["strict-architecture", "blind-tdd", "mission-critical"]
agents = ["claude-code", "antigravity"]
prompt_max_lines = { "AGENTS.md" = 60 }

[ratchet]
baseline_file = "config/custom_baseline.json"

[ratchet.escape_hatches]
zero_tolerance_in = ["domain/**"]
"#;

    let parsed = BracesManifest::parse_toml(raw)?;
    assert_eq!(parsed.project.name, "quant-core");
    assert_eq!(
        parsed.project.profiles,
        vec![
            ProfileKind::StrictArchitecture,
            ProfileKind::BlindTdd,
            ProfileKind::MissionCritical,
        ]
    );
    assert_eq!(parsed.ratchet.baseline_file, "config/custom_baseline.json");
    assert_eq!(parsed.ratchet.escape_hatches.zero_tolerance_in, vec!["domain/**"]);

    let resolved = parsed.resolved();
    assert_eq!(resolved.project.profiles, parsed.project.profiles);
    assert_eq!(resolved.ratchet.baseline_file, "config/custom_baseline.json");
    // Resolving a second time must be idempotent.
    let resolved_twice = resolved.resolved();
    assert_eq!(
        serde_json::to_string(&resolved)?,
        serde_json::to_string(&resolved_twice)?
    );

    Ok(())
}

#[test]
fn manifest_rejects_invalid_toml() {
    let invalid = "schema_version = [unclosed";
    let res = BracesManifest::parse_toml(invalid);
    assert!(res.is_err());

    let unknown_profile = r#"
[project]
profiles = ["nonexistent-profile"]
"#;
    assert!(BracesManifest::parse_toml(unknown_profile).is_err());
}

#[test]
fn generate_schema_outputs_valid_json_schema() -> TestResult {
    let schema_str = generate_manifest_json_schema()?;
    let val: serde_json::Value = serde_json::from_str(&schema_str)?;
    assert!(val.get("$schema").is_some());
    assert_eq!(val.get("title").and_then(|v| v.as_str()), Some("BracesManifest"));
    let defs = val
        .get("$defs")
        .ok_or("missing $defs in generated manifest JSON schema")?;
    for required_def in [
        "ProfileKind",
        "EntropyLimits",
        "EscapeHatchPolicy",
        "RatchetConfig",
        "RulesConfig",
    ] {
        assert!(
            defs.get(required_def).is_some(),
            "missing definition {required_def}"
        );
    }
    Ok(())
}

#[test]
fn stable_fingerprint_is_deterministic_and_path_independent() {
    let fp1 = StableFingerprint::compute(
        "ast-grep",
        "py-no-wallclock-in-domain",
        "risk::compute_var",
        "abcdef0123456789",
    );
    let fp2 = StableFingerprint::compute(
        "ast-grep",
        "py-no-wallclock-in-domain",
        "risk::compute_var",
        "abcdef0123456789",
    );
    assert_eq!(fp1, fp2);
    assert_eq!(fp1.symbol_qualname, "risk::compute_var");
    assert_eq!(fp1.normalized_ast_blake3, "abcdef0123456789");
    assert_ne!(fp1.exact_id, "");

    let diff_tool = StableFingerprint::compute(
        "escape-hatch",
        "py-no-wallclock-in-domain",
        "risk::compute_var",
        "abcdef0123456789",
    );
    let diff_rule = StableFingerprint::compute(
        "ast-grep",
        "other-rule",
        "risk::compute_var",
        "abcdef0123456789",
    );
    let diff_symbol = StableFingerprint::compute(
        "ast-grep",
        "py-no-wallclock-in-domain",
        "risk::other_fn",
        "abcdef0123456789",
    );
    let diff_ast = StableFingerprint::compute(
        "ast-grep",
        "py-no-wallclock-in-domain",
        "risk::compute_var",
        "9999999999999999",
    );

    assert_ne!(fp1.exact_id, diff_tool.exact_id);
    assert_ne!(fp1.exact_id, diff_rule.exact_id);
    assert_ne!(fp1.exact_id, diff_symbol.exact_id);
    assert_ne!(fp1.exact_id, diff_ast.exact_id);
}

fn sample_sarif_findings() -> Vec<DiagnosticFinding> {
    vec![
        DiagnosticFinding {
            tool: "ast-grep".to_owned(),
            rule_id: "py-no-wallclock-in-domain".to_owned(),
            category: FindingCategory::RuleViolation,
            severity: Severity::Error,
            message: "Domain code must not call datetime.now()".to_owned(),
            file_path: "src/domain/pricing.py".to_owned(),
            span: SourceSpan {
                start_line: 14,
                start_col: 11,
                end_line: 14,
                end_col: 25,
            },
            fingerprint: StableFingerprint::compute(
                "ast-grep",
                "py-no-wallclock-in-domain",
                "pricing::price_order",
                "blake3hash_alpha",
            ),
            suppression_reason: None,
            description: Some("Counterexample: datetime.now() breaks deterministic replay. Remedy: pass explicit as_of: datetime.".to_owned()),
            proof_class: None,
            shape_metric: None,
        },
        DiagnosticFinding {
            tool: "escape-hatch".to_owned(),
            rule_id: "eh-ignore-comment".to_owned(),
            category: FindingCategory::EscapeHatch,
            severity: Severity::Warning,
            message: "Suppressed lint directive".to_owned(),
            file_path: "src/adapters/legacy.ts".to_owned(),
            span: SourceSpan {
                start_line: 3,
                start_col: 1,
                end_line: 3,
                end_col: 35,
            },
            fingerprint: StableFingerprint::compute(
                "escape-hatch",
                "eh-ignore-comment",
                "legacy::adapt",
                "blake3hash_beta",
            ),
            suppression_reason: Some("legacy interop".to_owned()),
            description: None,
            proof_class: None,
            shape_metric: None,
        },
        DiagnosticFinding {
            tool: "prompt-budget".to_owned(),
            rule_id: "prompt-max-lines".to_owned(),
            category: FindingCategory::PromptBudget,
            severity: Severity::Note,
            message: "AGENTS.md exceeds 80 lines".to_owned(),
            file_path: "AGENTS.md".to_owned(),
            span: SourceSpan {
                start_line: 1,
                start_col: 1,
                end_line: 95,
                end_col: 1,
            },
            fingerprint: StableFingerprint::compute(
                "prompt-budget",
                "prompt-max-lines",
                "AGENTS.md",
                "blake3hash_gamma",
            ),
            suppression_reason: None,
            description: None,
            proof_class: None,
            shape_metric: None,
        },
    ]
}

#[test]
fn sarif_2_1_0_lossless_roundtrip_and_fingerprint_tag() -> TestResult {
    let findings = sample_sarif_findings();

    let report = ScanReport {
        findings: findings.clone(),
        file_entropy: vec![FileEntropyReport {
            file_path: "src/domain/pricing.py".to_owned(),
            language: "python".to_owned(),
            code_loc: 42,
            functions: vec![FunctionEntropyMetric {
                qualname: "pricing::price_order".to_owned(),
                start_line: 10,
                loc: 12,
                params: 3,
                cyclomatic: 2,
                cognitive: 1,
                is_shallow_wrapper: false,
                has_boolean_trap: false,
            }],
            public_functions: 1,
            shallow_public_functions: 0,
            is_shallow_module: false,
        }],
        test_assertions: vec![TestAssertionFileCount {
            file_path: "tests/test_pricing.py".to_owned(),
            assertion_count: 5,
        }],
        scanned_files_count: 3,
        duration_ms: 17,
        cache_hits: 0,
        cache_misses: 0,
    };

    let sarif_raw = to_sarif_json(&report)?;
    let sarif_json: serde_json::Value = serde_json::from_str(&sarif_raw)?;

    assert_eq!(
        sarif_json.get("version").and_then(|v| v.as_str()),
        Some("2.1.0")
    );
    assert!(
        sarif_raw.contains("bracesStableFingerprint/v2"),
        "SARIF output must embed bracesStableFingerprint/v2"
    );
    assert!(
        !sarif_raw.contains("fixSuggestion"),
        "SARIF output must not contain removed fixSuggestion property"
    );
    assert!(
        sarif_raw.contains("fullDescription"),
        "SARIF rule descriptors must include fullDescription when description is present"
    );
    let result_desc = sarif_json["runs"][0]["results"][0]["properties"]["description"]
        .as_str()
        .ok_or("expected properties.description on SARIF result")?;
    assert!(result_desc.contains("Counterexample:"));

    let restored = from_sarif_json(&sarif_raw)?;
    assert_eq!(restored, findings);

    // Empty report must also round-trip cleanly.
    let empty_report = ScanReport {
        findings: Vec::new(),
        file_entropy: Vec::new(),
        test_assertions: Vec::new(),
        scanned_files_count: 0,
        duration_ms: 0,
        cache_hits: 0,
        cache_misses: 0,
    };
    let empty_sarif = to_sarif_json(&empty_report)?;
    let empty_restored = from_sarif_json(&empty_sarif)?;
    assert_eq!(empty_restored.len(), 0);

    // Malformed SARIF must fail cleanly.
    assert!(from_sarif_json("{not valid sarif").is_err());

    Ok(())
}

#[test]
fn rules_config_disabled_rules_and_language_toggles_roundtrip() -> TestResult {
    let defaults = BracesManifest::parse_toml("")?;
    assert!(defaults.rules.use_builtin_packs);
    assert_eq!(defaults.rules.disabled_rules, Vec::<String>::new());

    let raw = r#"
schema_version = "2.0"

[rules]
use_builtin_packs = true
disabled_rules = ["rs-no-panic-in-lib", "ts-no-console-log"]

[languages.bash]
enabled = false

[languages.py]
enabled = false
"#;
    let parsed = BracesManifest::parse_toml(raw)?;
    assert!(parsed.rules.use_builtin_packs);
    assert_eq!(
        parsed.rules.disabled_rules,
        vec![
            "rs-no-panic-in-lib".to_owned(),
            "ts-no-console-log".to_owned(),
        ]
    );
    assert_eq!(parsed.languages.get("bash").map(|c| c.enabled), Some(false));
    assert_eq!(parsed.languages.get("py").map(|c| c.enabled), Some(false));

    // JSON schema exposes `disabled_rules` on `RulesConfig`.
    let schema_str = generate_manifest_json_schema()?;
    let schema_val: serde_json::Value = serde_json::from_str(&schema_str)?;
    let rules_props = schema_val
        .pointer("/$defs/RulesConfig/properties")
        .ok_or("missing RulesConfig properties in JSON schema")?;
    assert!(
        rules_props.get("disabled_rules").is_some(),
        "RulesConfig schema must include disabled_rules: {rules_props}"
    );

    Ok(())
}
