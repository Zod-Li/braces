use braces_ir::{BracesManifest, LanguagePackConfig, Severity};
use braces_learn::{
    LearnRequest, SynthesizedRuleBundle, WriteRuleMode, backtest_and_persist_rule,
    synthesize_rule_from_pair,
};
use braces_syntax::{BracesLang, extract_l2_rule_metadata};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn synthesize_rule_from_pair_synthesizes_semantic_type_matches_when_syntax_overlaps() -> TestResult
{
    let req = LearnRequest {
        rule_id: "learned-py-decimal-float".to_owned(),
        lang: BracesLang::Python,
        bad_snippet: "Decimal(0.1)".to_owned(),
        good_snippet: "Decimal(str(0.1))".to_owned(),
        message: "Do not pass float directly to Decimal; convert via str(...)".to_owned(),
        severity: Severity::Error,
    };

    let bundle = synthesize_rule_from_pair(&req)?;
    assert!(
        bundle.rule_yaml.contains("semantic:") && bundle.rule_yaml.contains("type_matches:"),
        "expected semantic type_matches block when generalized pattern overlaps good_snippet:\n{}",
        bundle.rule_yaml
    );

    let meta = extract_l2_rule_metadata(&bundle.rule_yaml)?;
    let sem_block = meta
        .semantic_blocks
        .get(&bundle.rule_id)
        .ok_or("missing synthesized semantic block")?;
    assert!(
        sem_block
            .values()
            .any(|c| c.type_matches.iter().any(|t| t == "float")),
        "expected float type_matches constraint in synthesized semantic block: {sem_block:?}"
    );
    Ok(())
}

#[test]
fn synthesize_rule_from_pair_synthesizes_semantic_type_matches_for_java_bigdecimal_overlap()
-> TestResult {
    let req = LearnRequest {
        rule_id: "learned-java-bigdecimal-double".to_owned(),
        lang: BracesLang::Java,
        bad_snippet: "new BigDecimal(0.1)".to_owned(),
        good_snippet: "new BigDecimal(String.valueOf(0.1))".to_owned(),
        message: "Do not construct BigDecimal from double; pass a String".to_owned(),
        severity: Severity::Error,
    };

    let bundle = synthesize_rule_from_pair(&req)?;
    assert!(
        bundle.rule_yaml.contains("semantic:") && bundle.rule_yaml.contains("type_matches:"),
        "expected semantic type_matches block when generalized pattern overlaps good_snippet:\n{}",
        bundle.rule_yaml
    );
    let meta = extract_l2_rule_metadata(&bundle.rule_yaml)?;
    let sem_block = meta
        .semantic_blocks
        .get(&bundle.rule_id)
        .ok_or("missing synthesized semantic block")?;
    assert!(
        sem_block
            .values()
            .any(|c| c.type_matches.iter().any(|t| t == "double" || t == "float")),
        "expected double/float type_matches constraint in synthesized semantic block: {sem_block:?}"
    );
    Ok(())
}

#[test]
fn backtest_respects_semantic_constraints_language_roots_and_ignores_test_files() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    std::fs::create_dir_all(root.join("services/core"))?;
    std::fs::create_dir_all(root.join("services/ignored"))?;
    std::fs::create_dir_all(root.join("services/core/tests"))?;

    // Matching file inside configured root with matching float type -> MUST hit.
    std::fs::write(
        root.join("services/core/pricing.py"),
        "def same_price(a: float, b: float) -> bool:\n    return a == b\n",
    )?;
    // Non-matching type inside configured root -> MUST NOT hit (semantic constraint respected).
    std::fs::write(
        root.join("services/core/counter.py"),
        "def same_count(a: int, b: int) -> bool:\n    return a == b\n",
    )?;
    // Matching type inside test file -> MUST be ignored by backtest.
    std::fs::write(
        root.join("services/core/tests/test_pricing.py"),
        "def test_float(a: float, b: float) -> bool:\n    return a == b\n",
    )?;
    // Matching type outside configured language root -> MUST be excluded.
    std::fs::write(
        root.join("services/ignored/outside.py"),
        "def outside_float(a: float, b: float) -> bool:\n    return a == b\n",
    )?;

    let bundle = SynthesizedRuleBundle {
        rule_id: "learned-py-float-eq".to_owned(),
        language: "python".to_owned(),
        pattern: "$X == $Y".to_owned(),
        description: "Counterexample: comparing float values with `==` loses precision; use `math.isclose`."
            .to_owned(),
        rule_yaml: r#"id: learned-py-float-eq
language: python
severity: error
message: "Disallow direct float equality"
description: "Counterexample: comparing float values with `==` loses precision; use `math.isclose`."
rule:
  pattern: "$X == $Y"
semantic:
  X:
    type_matches:
      - "float"
"#
        .to_owned(),
        test_yaml: "id: learned-py-float-eq\nvalid:\n  - \"def ok(a: int, b: int): return a == b\"\ninvalid:\n  - \"def bad(a: float, b: float): return a == b\"\n"
            .to_owned(),
    };

    let mut manifest = BracesManifest::default();
    manifest.rules.use_builtin_packs = false;
    manifest.languages.insert(
        "python".to_owned(),
        LanguagePackConfig {
            enabled: true,
            roots: vec!["services/core/**".to_owned()],
            traits: std::collections::BTreeMap::new(),
        },
    );
    let manifest = manifest.resolved();

    let report = backtest_and_persist_rule(root, &manifest, &bundle, WriteRuleMode::PreviewOnly)?;
    assert!(report.self_test_passed);
    assert_eq!(
        report.scanned_files, 2,
        "expected only 2 non-test files inside python root services/core/**, got: {report:?}"
    );
    assert_eq!(
        report.corpus_hits, 1,
        "expected only float pricing.py to hit (not int counter.py, test file, or outside root), got: {report:?}"
    );
    assert_eq!(
        report.hit_files,
        vec!["services/core/pricing.py".to_owned()]
    );
    Ok(())
}
