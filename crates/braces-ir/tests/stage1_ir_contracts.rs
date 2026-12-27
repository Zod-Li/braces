use braces_ir::{BracesManifest, EscapeHatchKind, SandboxConfig, Principal};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn escape_hatch_kind_stage1_variants_serde_roundtrip() -> TestResult {
    let cases = [
        (EscapeHatchKind::TestFocusHijack, "\"test-focus-hijack\""),
        (EscapeHatchKind::DisabledTest, "\"disabled-test\""),
        (EscapeHatchKind::MutationSkip, "\"mutation-skip\""),
    ];

    for (variant, expected_json) in cases {
        let encoded = serde_json::to_string(&variant)?;
        assert_eq!(encoded, expected_json);
        let decoded: EscapeHatchKind = serde_json::from_str(&encoded)?;
        assert_eq!(decoded, variant);
    }

    Ok(())
}

#[test]
fn manifest_rejects_removed_release_freeze_windows_key() {
    let legacy_toml = r#"schema_version = "2.0"

[[plugins.release_freeze_windows]]
name = "overnight-freeze"
start_hour_utc = 22
end_hour_utc = 4
reason = "legacy"
"#;

    let parsed = BracesManifest::parse_toml(legacy_toml);
    assert!(
        parsed.is_err(),
        "removed plugins.release_freeze_windows key must fail closed on parse"
    );
}

#[test]
fn sandbox_default_role_boundaries_lock_snapshots_tests_formal_and_mutation_configs() {
    let cfg = SandboxConfig::default();

    let worker = cfg.policy_for_role(Principal::Implementer);
    for required_read in ["**/*.snap", "**/golden/**"] {
        assert!(
            worker.deny_read.iter().any(|p| p == required_read),
            "Worker deny_read missing `{required_read}`: {:?}",
            worker.deny_read
        );
    }
    for required_write in [
        "tests/**",
        "**/tests/**",
        "crates/*/tests/**",
        "**/*.snap",
        "**/golden/**",
        "**/*.tla",
        "**/*.cfg",
        "**/mutants.toml",
        "**/.cargo/mutants.toml",
        "**/stryker.config.*",
        "**/mutmut_config.py",
    ] {
        assert!(
            worker.deny_write.iter().any(|p| p == required_write),
            "Worker deny_write missing `{required_write}`: {:?}",
            worker.deny_write
        );
    }

    for role in [Principal::Orchestrator, Principal::Orchestrator] {
        let policy = cfg.policy_for_role(role);
        assert!(
            policy.deny_write.iter().any(|p| p == "braces.toml"),
            "{role} deny_write must include braces.toml: {:?}",
            policy.deny_write
        );
    }

    let blind_tdd = cfg.policy_for_role(Principal::BlindTester);
    for required_write in [
        "src/**",
        "crates/*/src/**",
        "braces.toml",
        "**/mutants.toml",
        "**/.cargo/mutants.toml",
        "**/mutmut_config.py",
    ] {
        assert!(
            blind_tdd.deny_write.iter().any(|p| p == required_write),
            "BlindTdd deny_write missing `{required_write}`: {:?}",
            blind_tdd.deny_write
        );
    }
}

#[test]
fn sandbox_policy_for_role_fallback_matches_default_role_boundaries() {
    let mut cfg = SandboxConfig::default();
    cfg.roles.clear();

    let worker = cfg.policy_for_role(Principal::Implementer);
    assert!(worker.deny_read.iter().any(|p| p == "**/*.snap"));
    assert!(worker.deny_read.iter().any(|p| p == "**/golden/**"));
    assert!(worker.deny_write.iter().any(|p| p == "**/*.tla"));
    assert!(worker.deny_write.iter().any(|p| p == "**/*.cfg"));
    assert!(worker.deny_write.iter().any(|p| p == "**/mutants.toml"));

    assert!(
        cfg.policy_for_role(Principal::Orchestrator)
            .deny_write
            .iter()
            .any(|p| p == "braces.toml")
    );
    assert!(
        cfg.policy_for_role(Principal::Orchestrator)
            .deny_write
            .iter()
            .any(|p| p == "braces.toml")
    );
    assert!(
        cfg.policy_for_role(Principal::BlindTester)
            .deny_write
            .iter()
            .any(|p| p == "src/**")
    );
}
