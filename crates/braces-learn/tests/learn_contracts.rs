use braces_ir::{BracesManifest, Severity};
use braces_learn::{
    LearnRequest, WriteRuleMode, backtest_and_persist_rule, synthesize_rule_from_pair,
};
use braces_syntax::{BracesLang, load_rule_suite, verify_rule_suite};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn synthesize_rule_from_pair_generalizes_metavar_and_generates_tests() -> TestResult {
    let req = LearnRequest {
        rule_id: "learned-java-bigdecimal".to_owned(),
        lang: BracesLang::Java,
        bad_snippet: "new BigDecimal(rate)".to_owned(),
        good_snippet: "BigDecimal.valueOf(rate)".to_owned(),
        message: "Use BigDecimal.valueOf(...) instead of new BigDecimal(...)".to_owned(),
        severity: Severity::Error,
    };

    let bundle = synthesize_rule_from_pair(&req)?;
    assert_eq!(bundle.rule_id, "learned-java-bigdecimal");
    assert!(
        bundle.pattern.contains('$'),
        "expected metavariable generalization in pattern: {}",
        bundle.pattern
    );
    assert!(
        bundle.fix_template.contains('$'),
        "expected metavariable in fix_template: {}",
        bundle.fix_template
    );
    assert!(bundle.test_yaml.contains("valid:"));
    assert!(bundle.test_yaml.contains("invalid:"));

    Ok(())
}

#[test]
fn backtest_and_persist_rule_achieves_perfect_recall_and_passes_self_test() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    std::fs::create_dir_all(root.join("src"))?;
    std::fs::write(
        root.join("src/Bad.java"),
        "import java.math.BigDecimal;\npublic class Bad { BigDecimal f(double amount) { return new BigDecimal(amount); } }\n",
    )?;
    std::fs::write(
        root.join("src/Good.java"),
        "import java.math.BigDecimal;\npublic class Good { BigDecimal f(double amount) { return BigDecimal.valueOf(amount); } }\n",
    )?;

    let req = LearnRequest {
        rule_id: "learned-java-bigdecimal".to_owned(),
        lang: BracesLang::Java,
        bad_snippet: "new BigDecimal(rate)".to_owned(),
        good_snippet: "BigDecimal.valueOf(rate)".to_owned(),
        message: "Use BigDecimal.valueOf(...)".to_owned(),
        severity: Severity::Error,
    };
    let bundle = synthesize_rule_from_pair(&req)?;

    let mut manifest = BracesManifest::default();
    manifest.rules.use_builtin_packs = false;
    manifest.rules.dirs = vec!["lint/rules".to_owned()];
    manifest.rules.test_dirs = vec!["lint/rule-tests".to_owned()];
    let manifest = manifest.resolved();

    let preview = backtest_and_persist_rule(root, &manifest, &bundle, WriteRuleMode::PreviewOnly)?;
    assert!(preview.self_test_passed);
    assert!(preview.written_rule_path.is_none());
    assert!(preview.corpus_hits >= 1);
    assert!((preview.recall - 1.0).abs() < f64::EPSILON);
    assert!((preview.false_positive_rate - 0.0).abs() < f64::EPSILON);

    let persisted = backtest_and_persist_rule(root, &manifest, &bundle, WriteRuleMode::WriteToRepo)?;
    assert!(persisted.self_test_passed);
    assert!((persisted.recall - 1.0).abs() < f64::EPSILON);
    assert!((persisted.false_positive_rate - 0.0).abs() < f64::EPSILON);
    let rule_rel = persisted
        .written_rule_path
        .ok_or("expected written_rule_path")?;
    let test_rel = persisted
        .written_test_path
        .ok_or("expected written_test_path")?;
    assert!(root.join(rule_rel).exists());
    assert!(root.join(test_rel).exists());

    // Persisted rule + self-test must pass braces-syntax rule verification.
    let suite = load_rule_suite(root, &manifest)?;
    let report = verify_rule_suite(&suite);
    assert!(
        report.is_ok(),
        "learned rule suite failed verification: {:?}",
        report.failures
    );

    Ok(())
}
