#![forbid(unsafe_code)]

use std::str::FromStr;

use braces_ir::{BracesManifest, SkillKind, generate_manifest_json_schema};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn skill_kind_all_and_display_match_canonical_kebab_case() {
    let expected = [
        (SkillKind::BlindTdd, "blind-tdd"),
        (SkillKind::CodeReview, "code-review"),
        (SkillKind::RetroLearn, "retro-learn"),
        (SkillKind::TlaModelCheck, "tla-model-check"),
        (SkillKind::ZenArchitecture, "zen-architecture"),
    ];

    assert_eq!(SkillKind::all().len(), expected.len());
    for (variant, wire) in expected {
        assert!(SkillKind::all().contains(&variant));
        assert_eq!(variant.as_str(), wire);
        assert_eq!(variant.to_string(), wire);
    }
}

#[test]
fn skill_kind_from_str_is_case_insensitive_and_trimmed() -> TestResult {
    let cases = [
        ("blind-tdd", SkillKind::BlindTdd),
        ("BLIND-TDD", SkillKind::BlindTdd),
        ("  Code-Review \t", SkillKind::CodeReview),
        ("\nretro-learn  ", SkillKind::RetroLearn),
        ("Tla-Model-Check", SkillKind::TlaModelCheck),
        ("  ZEN-ARCHITECTURE\n", SkillKind::ZenArchitecture),
    ];

    for (raw, expected) in cases {
        let parsed = SkillKind::from_str(raw)?;
        assert_eq!(parsed, expected);
    }
    Ok(())
}

#[test]
fn skill_kind_from_str_rejects_unknown_values_fail_closed() {
    let invalid = [
        "",
        "   ",
        "unknown-skill",
        "blind_tdd",
        "code review",
        "tla",
        "none",
    ];

    for raw in invalid {
        let parsed = SkillKind::from_str(raw);
        assert!(
            parsed.is_err(),
            "expected FromStr::from_str({raw:?}) to fail closed"
        );
    }
}

#[test]
fn skill_kind_serde_and_json_schema_roundtrip() -> TestResult {
    for &skill in SkillKind::all() {
        let encoded = serde_json::to_string(&skill)?;
        assert_eq!(encoded, format!("\"{}\"", skill.as_str()));
        let decoded: SkillKind = serde_json::from_str(&encoded)?;
        assert_eq!(decoded, skill);
    }

    let bad: Result<SkillKind, _> = serde_json::from_str("\"not-a-skill\"");
    assert!(bad.is_err(), "unknown JSON skill must fail deserialization");

    let skill_schema = serde_json::to_string(&schemars::schema_for!(SkillKind))?;
    for skill in SkillKind::all() {
        assert!(
            skill_schema.contains(skill.as_str()),
            "SkillKind JSON schema missing {}",
            skill.as_str()
        );
    }

    let manifest_schema = generate_manifest_json_schema()?;
    assert!(manifest_schema.contains("\"skills\""));
    assert!(manifest_schema.contains("blind-tdd"));
    assert!(manifest_schema.contains("zen-architecture"));
    Ok(())
}

#[test]
fn manifest_omitted_skills_defaults_to_none_for_backward_compat() -> TestResult {
    let raw = r#"
schema_version = "2.0"

[project]
name = "demo"
agents = ["claude-code"]
"#;

    let manifest = BracesManifest::parse_toml(raw)?;
    assert_eq!(manifest.project.skills, None);
    Ok(())
}

#[test]
fn manifest_parses_explicit_skill_subset_and_empty_list() -> TestResult {
    let subset_toml = r#"
schema_version = "2.0"

[project]
name = "subset-demo"
skills = ["blind-tdd", "code-review"]
"#;
    let subset = BracesManifest::parse_toml(subset_toml)?;
    assert_eq!(
        subset.project.skills,
        Some(vec![SkillKind::BlindTdd, SkillKind::CodeReview])
    );

    let empty_toml = r#"
schema_version = "2.0"

[project]
name = "empty-skills-demo"
skills = []
"#;
    let empty = BracesManifest::parse_toml(empty_toml)?;
    assert_eq!(empty.project.skills, Some(Vec::new()));
    Ok(())
}

#[test]
fn manifest_rejects_unknown_skill_name_fail_closed() {
    let invalid_toml = r#"
schema_version = "2.0"

[project]
name = "bad-skill-demo"
skills = ["blind-tdd", "nonexistent-skill"]
"#;

    let err = BracesManifest::parse_toml(invalid_toml);
    assert!(
        err.is_err(),
        "manifest with unknown skill must fail closed during parse_toml"
    );
}

#[test]
fn manifest_toml_roundtrip_preserves_project_skills() -> TestResult {
    let mut manifest = BracesManifest::default();
    manifest.project.skills = Some(vec![SkillKind::RetroLearn, SkillKind::TlaModelCheck]);
    let serialized = toml::to_string_pretty(&manifest)?;
    let reparsed = BracesManifest::parse_toml(&serialized)?;
    assert_eq!(
        reparsed.project.skills,
        Some(vec![SkillKind::RetroLearn, SkillKind::TlaModelCheck])
    );
    Ok(())
}
