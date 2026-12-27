use braces_ir::{BracesManifest, FormalConfig, FormalProfile, SandboxConfig, Principal};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn formal_profile_kebab_case_serde_roundtrip() -> TestResult {
    for (variant, expected) in [
        (FormalProfile::Smoke, "\"smoke\""),
        (FormalProfile::Deep, "\"deep\""),
    ] {
        let encoded = serde_json::to_string(&variant)?;
        assert_eq!(encoded, expected);
        let decoded: FormalProfile = serde_json::from_str(&encoded)?;
        assert_eq!(decoded, variant);
    }
    Ok(())
}

#[test]
fn formal_config_defaults_and_manifest_parsing() -> TestResult {
    let defaults = FormalConfig::default();
    assert_eq!(defaults.spec_dirs, vec!["specs".to_owned()]);
    assert_eq!(defaults.library_dirs.len(), 0);
    assert_eq!(defaults.default_profile, FormalProfile::Smoke);
    assert!(defaults.require_action_coverage);
    assert_eq!(defaults.timeout_secs, 120);
    assert_eq!(defaults.idle_timeout_secs, 60);

    let parsed = BracesManifest::parse_toml(
        r#"schema_version = "2.0"

[formal]
spec_dirs = ["specs", "formal/models"]
library_dirs = ["specs/lib"]
default_profile = "deep"
require_action_coverage = false
timeout_secs = 240
idle_timeout_secs = 90
"#,
    )?;
    assert_eq!(parsed.formal.spec_dirs, vec!["specs", "formal/models"]);
    assert_eq!(parsed.formal.library_dirs, vec!["specs/lib"]);
    assert_eq!(parsed.formal.default_profile, FormalProfile::Deep);
    assert!(!parsed.formal.require_action_coverage);
    assert_eq!(parsed.formal.timeout_secs, 240);
    assert_eq!(parsed.formal.idle_timeout_secs, 90);
    Ok(())
}

#[test]
fn formal_config_rejects_removed_v1_keys_path_traversal_and_invalid_timeouts() {
    let legacy_keys = [
        "schema_version = \"2.0\"\n[formal]\ninvariant_files = [\"invariants/*.toml\"]\n",
        "schema_version = \"2.0\"\n[formal]\noutput_dir = \"formal/generated\"\n",
        "schema_version = \"2.0\"\n[formal]\ntlc_jar = \"/opt/tla2tools.jar\"\n",
    ];
    for raw in legacy_keys {
        assert!(
            BracesManifest::parse_toml(raw).is_err(),
            "removed v1 [formal] key must fail closed: {raw}"
        );
    }

    let invalid_values = [
        "schema_version = \"2.0\"\n[formal]\nspec_dirs = [\"   \"]\n",
        "schema_version = \"2.0\"\n[formal]\nspec_dirs = [\"../specs\"]\n",
        "schema_version = \"2.0\"\n[formal]\nspec_dirs = [\"specs/../etc\"]\n",
        "schema_version = \"2.0\"\n[formal]\nlibrary_dirs = [\"\"]\n",
        "schema_version = \"2.0\"\n[formal]\nlibrary_dirs = [\"../lib\"]\n",
        "schema_version = \"2.0\"\n[formal]\ntimeout_secs = 0\n",
        "schema_version = \"2.0\"\n[formal]\nidle_timeout_secs = 0\n",
        "schema_version = \"2.0\"\n[formal]\ntimeout_secs = 30\nidle_timeout_secs = 60\n",
        "schema_version = \"2.0\"\n[formal]\nspec_dirs = [\"/etc/specs\"]\n",
        "schema_version = \"2.0\"\n[formal]\nlibrary_dirs = [\"/opt/tla\"]\n",
    ];
    for raw in invalid_values {
        assert!(
            BracesManifest::parse_toml(raw).is_err(),
            "invalid [formal] config must fail closed: {raw}"
        );
    }
}

#[test]
fn sandbox_default_control_plane_and_roles_lock_formal_tools_and_specs() {
    let cfg = SandboxConfig::default();
    for required in [".braces/tools/**", "tools/**/*.jar"] {
        assert!(
            cfg.control_plane_paths.iter().any(|p| p == required),
            "control_plane_paths missing `{required}`"
        );
    }
    let worker = cfg.policy_for_role(Principal::Implementer);
    for required in [".braces/tools/**", "tools/**/*.jar"] {
        assert!(
            worker.deny_write.iter().any(|p| p == required),
            "Worker deny_write missing `{required}`"
        );
    }
    let blind_tdd = cfg.policy_for_role(Principal::BlindTester);
    for required in [".braces/tools/**", "tools/**/*.jar", "**/*.tla", "**/*.cfg"] {
        assert!(
            blind_tdd.deny_write.iter().any(|p| p == required),
            "BlindTdd deny_write missing `{required}`"
        );
    }
}
