use std::str::FromStr;

use braces_ir::{BracesManifest, ProfileKind, ProjectConfig, SandboxConfig, SandboxMode, SandboxRole};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn sandbox_role_display_as_str_and_from_str_cover_all_canonical_aliases() -> TestResult {
    let cases = [
        (SandboxRole::Architect, "architect"),
        (SandboxRole::Contract, "contract"),
        (SandboxRole::Worker, "worker"),
        (SandboxRole::BlindTdd, "blind-tdd"),
        (SandboxRole::Verifier, "verifier"),
    ];
    for (role, label) in cases {
        assert_eq!(role.as_str(), label);
        assert_eq!(role.to_string(), label);
        assert_eq!(SandboxRole::from_str(label)?, role);
    }

    assert_eq!(SandboxRole::from_str("blind_tdd")?, SandboxRole::BlindTdd);
    assert_eq!(SandboxRole::from_str("blindtdd")?, SandboxRole::BlindTdd);
    assert!(SandboxRole::from_str("unknown-role").is_err());
    assert!(SandboxRole::from_str("").is_err());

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
        Some(SandboxRole::BlindTdd)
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
        default_hook_role: Some(SandboxRole::Worker),
        ..SandboxConfig::default()
    };
    assert_eq!(
        disabled.effective_default_hook_role(&[ProfileKind::BlindTdd]),
        None
    );

    let explicit = SandboxConfig {
        mode: SandboxMode::KernelEnforced,
        default_hook_role: Some(SandboxRole::Architect),
        ..SandboxConfig::default()
    };
    assert_eq!(
        explicit.effective_default_hook_role(&[ProfileKind::BlindTdd]),
        Some(SandboxRole::Architect)
    );

    let implicit_blind = SandboxConfig {
        mode: SandboxMode::WorktreeWitness,
        default_hook_role: None,
        ..SandboxConfig::default()
    };
    assert_eq!(
        implicit_blind.effective_default_hook_role(&[ProfileKind::Starter, ProfileKind::BlindTdd]),
        Some(SandboxRole::Worker)
    );
    assert_eq!(
        implicit_blind.effective_default_hook_role(&[ProfileKind::Starter]),
        Some(SandboxRole::Verifier)
    );
    assert_eq!(
        implicit_blind.effective_default_hook_role(&[]),
        Some(SandboxRole::Verifier)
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
