use braces_ir::{BracesManifest, IgnoreMatcher};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn patterns(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn ignore_matcher_ordered_negation_and_re_exclusion() -> TestResult {
    let matcher = IgnoreMatcher::compile(&patterns(&[
        "opensource/**",
        "!opensource/custom/**",
        "opensource/custom/generated/**",
    ]))?;

    assert!(matcher.is_ignored("opensource/upstream/lib.rs"));
    assert!(matcher.is_ignored("opensource/README.md"));
    assert!(!matcher.is_ignored("opensource/custom/mod.rs"));
    assert!(!matcher.is_ignored("opensource/custom/sub/handler.rs"));
    assert!(matcher.is_ignored("opensource/custom/generated/schema.rs"));
    assert!(!matcher.is_ignored("src/main.rs"));
    Ok(())
}

#[test]
fn ignore_matcher_can_prune_dir_preserves_negated_ancestors_and_reinclusions() -> TestResult {
    let matcher = IgnoreMatcher::compile(&patterns(&[
        "opensource/**",
        "backups/**",
        "!opensource/custom/**",
    ]))?;

    assert!(!matcher.can_prune_dir("opensource"));
    assert!(!matcher.can_prune_dir("opensource/custom"));
    assert!(!matcher.can_prune_dir("opensource/custom/deep"));
    assert!(matcher.can_prune_dir("opensource/upstream"));
    assert!(matcher.can_prune_dir("backups"));
    assert!(!matcher.can_prune_dir("src"));
    Ok(())
}

#[test]
fn ignore_matcher_fails_closed_on_empty_bare_bang_and_invalid_glob() {
    let empty_err = IgnoreMatcher::compile(&patterns(&[""]));
    assert!(empty_err.is_err());

    let whitespace_err = IgnoreMatcher::compile(&patterns(&["   "]));
    assert!(whitespace_err.is_err());

    let bare_bang_err = IgnoreMatcher::compile(&patterns(&["!"]));
    assert!(bare_bang_err.is_err());

    let bang_space_err = IgnoreMatcher::compile(&patterns(&["!   "]));
    assert!(bang_space_err.is_err());

    let unclosed_glob_err = IgnoreMatcher::compile(&patterns(&["[unclosed"]));
    assert!(unclosed_glob_err.is_err());

    let negated_unclosed_err = IgnoreMatcher::compile(&patterns(&["![unclosed"]));
    assert!(negated_unclosed_err.is_err());
}

#[test]
fn manifest_parse_toml_accepts_negated_ignores_and_rejects_bare_bang() -> TestResult {
    let valid_toml = r#"
schema_version = "2.0"

[project]
name = "negated-ignores-demo"
ignores = ["opensource/**", "!opensource/custom/**"]
"#;
    let manifest = BracesManifest::parse_toml(valid_toml)?;
    assert!(
        manifest
            .project
            .ignores
            .contains(&"!opensource/custom/**".to_owned())
    );

    let invalid_toml = r#"
schema_version = "2.0"

[project]
name = "invalid-ignore-demo"
ignores = ["opensource/**", "!"]
"#;
    let err = BracesManifest::parse_toml(invalid_toml);
    assert!(err.is_err());
    Ok(())
}
