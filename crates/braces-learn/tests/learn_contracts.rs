use braces_ir::{BracesManifest, Severity};
use braces_learn::{
    LearnRequest, WriteRuleMode, backtest_and_persist_rule, synthesize_rule_from_pair,
};
use braces_syntax::{BracesLang, extract_l2_rule_metadata, load_rule_suite, verify_rule_suite};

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
        bundle.description.trim().len() >= 40,
        "expected rich counterexample description, got: {}",
        bundle.description
    );
    assert!(
        bundle.rule_yaml.contains("description:"),
        "synthesized YAML must include description field:\n{}",
        bundle.rule_yaml
    );
    assert!(
        !bundle.rule_yaml.lines().any(|l| {
            let t = l.trim_start();
            t.starts_with("fix:") || t.starts_with("transform:")
        }),
        "synthesized L2 YAML must never emit fix/transform:\n{}",
        bundle.rule_yaml
    );
    let extracted = extract_l2_rule_metadata(&bundle.rule_yaml)?;
    assert_eq!(
        extracted.descriptions.get(&bundle.rule_id),
        Some(&bundle.description)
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
    assert_eq!(preview.scanned_files, 2);
    assert!((preview.recall - 1.0).abs() < f64::EPSILON);
    assert!(
        (preview.false_positive_rate - 0.5).abs() < 1e-9,
        "expected real false_positive_rate = 1/2 = 0.5, got {}",
        preview.false_positive_rate
    );

    let persisted = backtest_and_persist_rule(root, &manifest, &bundle, WriteRuleMode::WriteToRepo)?;
    assert!(persisted.self_test_passed);
    assert!((persisted.recall - 1.0).abs() < f64::EPSILON);
    assert!(
        (persisted.false_positive_rate - 0.5).abs() < 1e-9,
        "expected persisted false_positive_rate = 1/2 = 0.5, got {}",
        persisted.false_positive_rate
    );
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

#[test]
fn anti_unification_generalizes_multiple_variables_and_computes_real_false_positive_rate()
-> TestResult {
    let req = LearnRequest {
        rule_id: "learned-py-risk-guard".to_owned(),
        lang: BracesLang::Python,
        bad_snippet: "if order.qty > 100:\n    submit_live(PROD_ACCOUNT, order)".to_owned(),
        good_snippet: "if order.qty > 100 and risk_approved:\n    submit_live(PROD_ACCOUNT, order)"
            .to_owned(),
        message: "Require risk_approved before submitting live orders above threshold".to_owned(),
        severity: Severity::Error,
    };

    let bundle = synthesize_rule_from_pair(&req)?;
    assert!(
        !bundle.pattern.contains("order"),
        "expected `order` to be generalized in pattern: {}",
        bundle.pattern
    );
    assert!(
        !bundle.pattern.contains("100"),
        "expected literal `100` to be generalized in pattern: {}",
        bundle.pattern
    );
    assert!(
        !bundle.pattern.contains("PROD_ACCOUNT"),
        "expected `PROD_ACCOUNT` to be generalized in pattern: {}",
        bundle.pattern
    );

    let dir = tempfile::tempdir()?;
    let root = dir.path();
    std::fs::create_dir_all(root.join("src"))?;
    std::fs::write(
        root.join("src/bad_trade.py"),
        "def dispatch(trade):\n    if trade.qty > 50:\n        submit_live(STAGING_ACCOUNT, trade)\n",
    )?;
    std::fs::write(
        root.join("src/good_trade.py"),
        "def dispatch(trade, risk_approved):\n    if trade.qty > 50 and risk_approved:\n        submit_live(STAGING_ACCOUNT, trade)\n",
    )?;
    std::fs::write(
        root.join("src/neutral.py"),
        "def noop():\n    return 42\n",
    )?;

    let mut manifest = BracesManifest::default();
    manifest.rules.use_builtin_packs = false;
    let manifest = manifest.resolved();

    let preview = backtest_and_persist_rule(root, &manifest, &bundle, WriteRuleMode::PreviewOnly)?;
    assert!(preview.self_test_passed, "synthesized rule self-test must pass");
    assert_eq!(preview.scanned_files, 3);
    assert!(
        preview.corpus_hits >= 1,
        "generalized pattern must match renamed trade/50/STAGING_ACCOUNT snippet: pattern={}",
        bundle.pattern
    );
    assert!(
        preview.hit_files.iter().any(|f| f == "src/bad_trade.py"),
        "expected src/bad_trade.py in hit_files, got: {:?}",
        preview.hit_files
    );
    assert!(
        !preview.hit_files.iter().any(|f| f == "src/good_trade.py"),
        "fixed snippet with `and risk_approved` must not match, hit_files={:?}",
        preview.hit_files
    );
    let hit_count = u32::try_from(preview.hit_files.len())?;
    let scanned_count = u32::try_from(preview.scanned_files)?;
    let expected_fpr = f64::from(hit_count) / f64::from(scanned_count);
    assert!(expected_fpr > 0.0);
    assert!(
        (preview.false_positive_rate - expected_fpr).abs() < 1e-9,
        "expected real false_positive_rate={expected_fpr}, got {}",
        preview.false_positive_rate
    );

    Ok(())
}
