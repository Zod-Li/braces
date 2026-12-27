use std::str::FromStr;

use braces_ir::{BracesManifest, ProfileKind, ProjectConfig, SandboxConfig, SandboxMode, Principal};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn sandbox_role_display_as_str_and_from_str_cover_all_canonical_aliases() -> TestResult {
    for (role, label) in [
        (Principal::Orchestrator, "orchestrator"),
        (Principal::Implementer, "implementer"),
        (Principal::BlindTester, "blind-tester"),
    ] {
        assert_eq!(role.as_str(), label);
        assert_eq!(role.to_string(), label);
        assert_eq!(Principal::from_str(label)?, role);
    }
    for (alias, expected) in [
        ("architect", Principal::Orchestrator),
        ("contract", Principal::Orchestrator),
        ("verifier", Principal::Orchestrator),
        ("worker", Principal::Implementer),
        ("blind-tdd", Principal::BlindTester),
        ("blind_tdd", Principal::BlindTester),
        ("blindtdd", Principal::BlindTester),
    ] {
        assert_eq!(Principal::from_str(alias)?, expected);
    }
    assert!(Principal::from_str("unknown-role").is_err());
    assert!(Principal::from_str("").is_err());

    Ok(())
}

#[test]
fn sandbox_config_defaults_and_manifest_validation_enforce_bounds_and_globs() -> TestResult {
    let defaults = SandboxConfig::default();
    assert_eq!(defaults.default_hook_role, None);
    assert_eq!(defaults.max_stop_retries, 3);

    for required in [
        ".git/hooks/**",
        ".githooks/**",
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".agents/hooks.json",
        ".agents/hooks/**",
        ".agents/plugins/braces/**",
        ".cursor/hooks.json",
        ".cursor/mcp.json",
        ".codex/config.toml",
        "opencode.json",
        ".git/braces/**",
    ] {
        assert!(
            defaults.control_plane_paths.iter().any(|p| p == required),
            "expected default control_plane_paths to include {required}"
        );
    }

    let valid_toml = r#"schema_version = "2.0"

[sandbox]
default_hook_role = "blind-tdd"
max_stop_retries = 20
"#;
    let parsed = BracesManifest::parse_toml(valid_toml)?;
    assert_eq!(
        parsed.sandbox.default_hook_role,
        Some(Principal::BlindTester)
    );
    assert_eq!(parsed.sandbox.max_stop_retries, 20);

    let zero_retries = r#"schema_version = "2.0"

[sandbox]
max_stop_retries = 0
"#;
    assert_eq!(
        BracesManifest::parse_toml(zero_retries)?
            .sandbox
            .max_stop_retries,
        0
    );

    let too_many_retries = r#"schema_version = "2.0"

[sandbox]
max_stop_retries = 21
"#;
    assert!(
        BracesManifest::parse_toml(too_many_retries).is_err(),
        "max_stop_retries > 20 must fail manifest validation"
    );

    let bad_glob = r#"schema_version = "2.0"

[sandbox]
control_plane_paths = ["[unclosed-glob"]
"#;
    assert!(
        BracesManifest::parse_toml(bad_glob).is_err(),
        "invalid glob in control_plane_paths must fail validation"
    );

    Ok(())
}

#[test]
fn sandbox_config_effective_default_hook_role_respects_mode_explicit_and_profiles() {
    let disabled = SandboxConfig {
        mode: SandboxMode::Disabled,
        default_hook_role: Some(Principal::Implementer),
        ..SandboxConfig::default()
    };
    assert_eq!(
        disabled.effective_default_hook_role(&[ProfileKind::BlindTdd]),
        None
    );

    let explicit = SandboxConfig {
        mode: SandboxMode::KernelEnforced,
        default_hook_role: Some(Principal::Orchestrator),
        ..SandboxConfig::default()
    };
    assert_eq!(
        explicit.effective_default_hook_role(&[ProfileKind::BlindTdd]),
        Some(Principal::Orchestrator)
    );

    let implicit_blind = SandboxConfig {
        mode: SandboxMode::WorktreeWitness,
        default_hook_role: None,
        ..SandboxConfig::default()
    };
    assert_eq!(
        implicit_blind.effective_default_hook_role(&[ProfileKind::Starter, ProfileKind::BlindTdd]),
        Some(Principal::Implementer)
    );
    assert_eq!(
        implicit_blind.effective_default_hook_role(&[ProfileKind::Starter]),
        Some(Principal::Orchestrator)
    );
    assert_eq!(
        implicit_blind.effective_default_hook_role(&[]),
        Some(Principal::Orchestrator)
    );
}

#[test]
fn project_config_default_ignores_exclude_agent_control_plane_directories() {
    let ignores = ProjectConfig::default().ignores;
    for dir_glob in [
        ".githooks/**",
        ".claude/**",
        ".agents/**",
        ".cursor/**",
        ".codex/**",
    ] {
        assert!(
            ignores.iter().any(|pattern| pattern == dir_glob),
            "expected ProjectConfig::default().ignores to contain {dir_glob}"
        );
    }
}
