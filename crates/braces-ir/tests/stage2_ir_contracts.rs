use braces_ir::{BracesManifest, MutationConfig, MutationReportFormat};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn mutation_report_format_kebab_case_serde_roundtrip() -> TestResult {
    let cases = [
        (MutationReportFormat::Auto, "\"auto\""),
        (MutationReportFormat::CargoMutants, "\"cargo-mutants\""),
        (MutationReportFormat::StrykerJson, "\"stryker-json\""),
        (MutationReportFormat::PitestXml, "\"pitest-xml\""),
        (MutationReportFormat::BracesJsonl, "\"braces-jsonl\""),
    ];

    for (variant, expected_json) in cases {
        let encoded = serde_json::to_string(&variant)?;
        assert_eq!(encoded, expected_json);
        let decoded: MutationReportFormat = serde_json::from_str(&encoded)?;
        assert_eq!(decoded, variant);
    }
    Ok(())
}

#[test]
fn mutation_config_defaults_and_manifest_parsing_allow_empty_command() -> TestResult {
    let defaults = MutationConfig::default();
    assert_eq!(defaults.command.len(), 0);
    assert_eq!(defaults.report_format, MutationReportFormat::Auto);
    assert!((defaults.min_kill_ratio - 0.85).abs() < f64::EPSILON);
    assert!(defaults.timeout_secs >= 1);
    assert!(defaults.idle_timeout_secs >= 1);

    let minimal = BracesManifest::parse_toml("schema_version = \"2.0\"\n")?;
    assert_eq!(minimal.mutation.command.len(), 0);
    assert_eq!(minimal.mutation.report_format, MutationReportFormat::Auto);

    let configured = BracesManifest::parse_toml(
        r#"schema_version = "2.0"

[mutation]
command = ["cargo", "mutants", "--in-diff", "{diff_file}", "--output", "{out_dir}"]
report_path = "{out_dir}/outcomes.json"
report_format = "cargo-mutants"
min_kill_ratio = 0.90
timeout_secs = 240
idle_timeout_secs = 45
"#,
    )?;
    assert_eq!(configured.mutation.command.len(), 6);
    assert_eq!(configured.mutation.report_path, "{out_dir}/outcomes.json");
    assert_eq!(
        configured.mutation.report_format,
        MutationReportFormat::CargoMutants
    );
    assert!((configured.mutation.min_kill_ratio - 0.90).abs() < f64::EPSILON);
    assert_eq!(configured.mutation.timeout_secs, 240);
    assert_eq!(configured.mutation.idle_timeout_secs, 45);
    Ok(())
}

#[test]
fn mutation_config_rejects_removed_v1_keys_and_invalid_bounds() {
    let legacy_configs = [
        "schema_version = \"2.0\"\n[mutation]\nmax_mutants = 10\n",
        "schema_version = \"2.0\"\n[mutation]\ntest_command = [\"cargo\", \"test\"]\n",
        "schema_version = \"2.0\"\n[mutation]\nenabled = true\n",
        "schema_version = \"2.0\"\n[mutation]\noperators = [\"relational\"]\n",
    ];
    for raw in legacy_configs {
        assert!(
            BracesManifest::parse_toml(raw).is_err(),
            "legacy v1 [mutation] key must fail closed: {raw}"
        );
    }

    let invalid_bounds = [
        "schema_version = \"2.0\"\n[mutation]\nmin_kill_ratio = 0.0\n",
        "schema_version = \"2.0\"\n[mutation]\nmin_kill_ratio = -0.2\n",
        "schema_version = \"2.0\"\n[mutation]\nmin_kill_ratio = 1.05\n",
        "schema_version = \"2.0\"\n[mutation]\nmin_kill_ratio = nan\n",
        "schema_version = \"2.0\"\n[mutation]\ntimeout_secs = 0\n",
        "schema_version = \"2.0\"\n[mutation]\nidle_timeout_secs = 0\n",
        "schema_version = \"2.0\"\n[mutation]\ntimeout_secs = 30\nidle_timeout_secs = 60\n",
        "schema_version = \"2.0\"\n[mutation]\ncommand = [\"   \"]\n",
        "schema_version = \"2.0\"\n[mutation]\nreport_path = \"../escape.json\"\n",
        "schema_version = \"2.0\"\n[mutation]\nreport_path = \"{out_dir}/../escape.json\"\n",
    ];
    for raw in invalid_bounds {
        assert!(
            BracesManifest::parse_toml(raw).is_err(),
            "out-of-bounds [mutation] config must fail closed: {raw}"
        );
    }
}
