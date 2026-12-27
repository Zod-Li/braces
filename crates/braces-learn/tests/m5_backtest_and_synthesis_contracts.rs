use std::fs;
use std::path::PathBuf;

use braces_ir::{BracesManifest, Severity};
use braces_learn::{
    LearnRequest, SynthesizedRuleBundle, WriteRuleMode, backtest_and_persist_rule,
    backtest_rule_with_corpora, synthesize_rule_from_pair,
};
use braces_syntax::BracesLang;
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use tempfile::TempDir;

fn det_cfg(cases: u32, seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases,
        max_shrink_iters: 32,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        ..ProptestConfig::default()
    }
}

#[derive(Clone, Debug)]
enum DangerApi {
    YamlLoad,
    PickleLoads,
    Eval,
}

fn arb_danger_api() -> impl Strategy<Value = DangerApi> {
    prop_oneof![
        Just(DangerApi::YamlLoad),
        Just(DangerApi::PickleLoads),
        Just(DangerApi::Eval),
    ]
}

proptest! {
    #![proptest_config(det_cfg(24, 0x0000_2026_5003))]

    #[test]
    fn prop_learn_backtest_true_fpr_recall_and_anchored_synthesis(
        api in arb_danger_api(),
        var_a in "[a-z]{3,6}",
        var_b in "[a-z]{3,6}",
        valid_count in 1usize..=4usize,
        bug_count in 1usize..=4usize,
        missed_count in 0usize..=2usize,
    ) {
        prop_assume!(var_a != var_b);
        let reserved = ["def", "for", "try", "not", "and", "del", "cls", "raw", "str", "int", "len", "map", "set", "sum", "zip", "max", "min", "all", "any", "abs", "chr", "ord", "hex", "oct", "bin", "dir", "pow", "div"];
        prop_assume!(!reserved.contains(&var_a.as_str()) && !reserved.contains(&var_b.as_str()));

        let (rule_id, bad_snippet, good_snippet, expected_anchor, forbidden_overgen, valid_template, bug_template) = match api {
            DangerApi::YamlLoad => (
                "learn-no-yaml-load",
                format!("{var_a} = yaml.load({var_b})"),
                format!("{var_a} = yaml.safe_load({var_b})"),
                "yaml.load",
                "$Z.load(",
                "import yaml\ndef clean_fn(payload):\n    out = yaml.safe_load(payload)\n    return out\n",
                "import yaml\ndef buggy_fn(blob):\n    res = yaml.load(blob)\n    return res\n",
            ),
            DangerApi::PickleLoads => (
                "learn-no-pickle-loads",
                format!("{var_a} = pickle.loads({var_b})"),
                format!("{var_a} = json.loads({var_b})"),
                "pickle.loads",
                "$Z.loads(",
                "import json\ndef clean_fn(payload):\n    out = json.loads(payload)\n    return out\n",
                "import pickle\ndef buggy_fn(blob):\n    item = pickle.loads(blob)\n    return item\n",
            ),
            DangerApi::Eval => (
                "learn-no-eval",
                format!("{var_a} = eval({var_b})"),
                format!("{var_a} = ast.literal_eval({var_b})"),
                "eval(",
                "$Z(",
                "import ast\ndef clean_fn(expr):\n    val = ast.literal_eval(expr)\n    return val\n",
                "def buggy_fn(expr):\n    val = eval(expr)\n    return val\n",
            ),
        };

        let req = LearnRequest {
            rule_id: rule_id.to_owned(),
            lang: BracesLang::Python,
            bad_snippet,
            good_snippet,
            message: format!("avoid {expected_anchor}"),
            severity: Severity::Error,
        };
        let bundle = synthesize_rule_from_pair(&req)
            .map_err(|e| TestCaseError::fail(format!("synthesize failed: {e}")))?;

        // 1. Anchored synthesis: target API/receiver MUST stay anchored, never over-generalized.
        prop_assert!(
            bundle.rule_yaml.contains(expected_anchor),
            "synthesized rule must anchor `{}`:\n{}",
            expected_anchor,
            bundle.rule_yaml
        );
        prop_assert!(
            !bundle.rule_yaml.contains(forbidden_overgen),
            "synthesized rule must not over-generalize to `{}`:\n{}",
            forbidden_overgen,
            bundle.rule_yaml
        );

        // 2. Dual-corpus backtest: separate valid_corpus (FPR) vs bug_seed_corpus (true recall).
        let dir = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let mut valid_files: Vec<PathBuf> = Vec::new();
        for idx in 0..valid_count {
            let p = dir.path().join(format!("valid_{idx}.py"));
            let body = valid_template.replace("clean_fn", &format!("clean_fn_{idx}"));
            fs::write(&p, body).map_err(|e| TestCaseError::fail(e.to_string()))?;
            valid_files.push(p);
        }

        let mut bug_files: Vec<PathBuf> = Vec::new();
        for idx in 0..bug_count {
            let p = dir.path().join(format!("bug_{idx}.py"));
            let body = bug_template
                .replace("buggy_fn", &format!("buggy_fn_{idx}"))
                .replace("blob", &format!("input_{idx}"))
                .replace("expr", &format!("expr_{idx}"));
            fs::write(&p, body).map_err(|e| TestCaseError::fail(e.to_string()))?;
            bug_files.push(p);
        }
        for idx in 0..missed_count {
            let p = dir.path().join(format!("unrelated_bug_{idx}.py"));
            fs::write(&p, format!("def unrelated_{idx}(x):\n    return x + 1\n"))
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            bug_files.push(p);
        }

        let report = backtest_rule_with_corpora(&bundle.rule_yaml, &valid_files, &bug_files)
            .map_err(|e| TestCaseError::fail(format!("dual-corpus backtest failed: {e}")))?;

        prop_assert_eq!(report.valid_scanned, valid_count);
        prop_assert_eq!(report.false_positives, 0);
        prop_assert!(report.passed_zero_fp);
        prop_assert!((report.false_positive_rate - 0.0).abs() < 1e-9);

        let total_seeds = bug_count + missed_count;
        prop_assert_eq!(report.bug_seeds_scanned, total_seeds);
        prop_assert_eq!(report.detected_bugs, bug_count);
        prop_assert_eq!(report.missed_bug_files.len(), missed_count);
        let bug_f = f64::from(u32::try_from(bug_count).unwrap_or(0));
        let total_f = f64::from(u32::try_from(total_seeds).unwrap_or(1));
        let expected_recall = bug_f / total_f;
        prop_assert!(
            (report.recall - expected_recall).abs() < 1e-9,
            "expected recall {} got {}",
            expected_recall,
            report.recall
        );

        // 3. Injecting a buggy pattern into valid_corpus must surface true FP and fail zero-FP gate.
        let contaminated = dir.path().join("contaminated_valid.py");
        fs::write(&contaminated, bug_template).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let mut contaminated_valid = valid_files.clone();
        contaminated_valid.push(contaminated);
        let fp_report =
            backtest_rule_with_corpora(&bundle.rule_yaml, &contaminated_valid, &bug_files)
                .map_err(|e| TestCaseError::fail(format!("fp backtest failed: {e}")))?;
        prop_assert_eq!(fp_report.false_positives, 1);
        prop_assert!(!fp_report.passed_zero_fp);
        prop_assert!(fp_report.false_positive_rate > 0.0);
    }
}

#[test]
fn m5_synthesizer_anchors_declaration_name_and_never_generalizes_to_def_metavar()
-> Result<(), Box<dyn std::error::Error>> {
    let req = LearnRequest {
        rule_id: "learn-anchor-decl-name".to_owned(),
        lang: BracesLang::Python,
        bad_snippet: "def withdraw(account, amount):\n    return account.balance - amount\n"
            .to_owned(),
        good_snippet:
            "def withdraw(account, amount):\n    assert amount > 0\n    return account.balance - amount\n"
                .to_owned(),
        message: "guard withdraw amount".to_owned(),
        severity: Severity::Error,
    };
    let bundle = synthesize_rule_from_pair(&req)?;
    assert!(
        bundle.pattern.contains("def withdraw("),
        "declaration name `withdraw` must remain anchored, got pattern: {}",
        bundle.pattern
    );
    assert!(
        !bundle.pattern.contains("def $"),
        "synthesizer must never over-generalize function declaration name to `def $...`: {}",
        bundle.pattern
    );
    Ok(())
}

fn arb_evil_rule_id() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-z]{2,5}".prop_map(|s| format!("../../outside_{s}")),
        "[a-z]{2,5}".prop_map(|s| format!("../{s}")),
        "[a-z]{2,5}".prop_map(|s| format!("sub/{s}")),
        "[a-z]{2,5}".prop_map(|s| format!("sub\\{s}")),
        Just(String::new()),
        Just(".".to_owned()),
        Just("..".to_owned()),
        Just("bad id with spaces".to_owned()),
        Just("a".repeat(129)),
    ]
}

proptest! {
    #![proptest_config(det_cfg(24, 0x0000_2026_5004))]

    /// M5-fix1 path-traversal & symlink escape guard for `braces learn`:
    /// Any `rule_id` containing `..`, `/`, `\`, spaces, empty string, or >128 chars
    /// must be rejected Fail-Closed by both `synthesize_rule_from_pair` and
    /// `backtest_and_persist_rule(..., WriteToRepo)` with zero files written outside repo.
    #[test]
    fn prop_learn_rule_id_traversal_and_symlink_escape_rejected(
        evil_id in arb_evil_rule_id(),
    ) {
        let req = LearnRequest {
            rule_id: evil_id.clone(),
            lang: BracesLang::Python,
            bad_snippet: "res = yaml.load(raw)".to_owned(),
            good_snippet: "res = yaml.safe_load(raw)".to_owned(),
            message: "avoid yaml.load".to_owned(),
            severity: Severity::Error,
        };
        let synth_res = synthesize_rule_from_pair(&req);
        prop_assert!(
            synth_res.is_err(),
            "synthesize_rule_from_pair must reject evil rule_id `{}`",
            evil_id
        );

        let outer = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let repo = outer.path().join("repo");
        fs::create_dir_all(&repo).map_err(|e| TestCaseError::fail(e.to_string()))?;
        let mut manifest = BracesManifest::default();
        manifest.rules.use_builtin_packs = false;
        manifest.rules.dirs = vec!["lint/rules".to_owned()];
        manifest.rules.test_dirs = vec!["lint/rule-tests".to_owned()];
        let manifest = manifest.resolved();

        // Forge a SynthesizedRuleBundle directly with evil rule_id and verify persist rejects it.
        let forged = SynthesizedRuleBundle {
            rule_id: evil_id.clone(),
            language: "python".to_owned(),
            pattern: "$Y = yaml.load($X)".to_owned(),
            description: "Counterexample: avoid unsafe yaml.load deserialization on untrusted input.".to_owned(),
            rule_yaml: format!(
                "id: {evil_id}\nlanguage: python\nseverity: error\nmessage: avoid yaml.load\ndescription: avoid unsafe yaml.load deserialization\nrule:\n  pattern: \"$Y = yaml.load($X)\"\n"
            ),
            test_yaml: format!(
                "id: {evil_id}\nvalid:\n  - \"a = yaml.safe_load(b)\"\ninvalid:\n  - \"a = yaml.load(b)\"\n"
            ),
        };
        let persist_res =
            backtest_and_persist_rule(&repo, &manifest, &forged, WriteRuleMode::WriteToRepo);
        prop_assert!(
            persist_res.is_err(),
            "backtest_and_persist_rule must reject forged evil rule_id `{}`",
            evil_id
        );

        // Verify zero files leaked into parent `outer` directory outside `repo`.
        let leaked: Vec<_> = fs::read_dir(outer.path())
            .map_err(|e| TestCaseError::fail(e.to_string()))?
            .filter_map(Result::ok)
            .filter(|e| e.file_name() != "repo")
            .collect();
        prop_assert!(
            leaked.is_empty(),
            "evil rule_id `{}` wrote outside repo: {:?}",
            evil_id,
            leaked
        );
    }
}

#[cfg(unix)]
#[test]
fn m5_learn_persist_rejects_symlinked_rules_dir_without_writing_outside()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::symlink;

    let outer = TempDir::new()?;
    let outside = outer.path().join("outside_dir");
    let repo = outer.path().join("repo");
    fs::create_dir_all(&outside)?;
    fs::create_dir_all(repo.join("lint"))?;
    symlink(&outside, repo.join("lint/rules"))?;

    let req = LearnRequest {
        rule_id: "learn-symlink-guard".to_owned(),
        lang: BracesLang::Python,
        bad_snippet: "res = yaml.load(raw)".to_owned(),
        good_snippet: "res = yaml.safe_load(raw)".to_owned(),
        message: "avoid yaml.load".to_owned(),
        severity: Severity::Error,
    };
    let bundle = synthesize_rule_from_pair(&req)?;
    let mut manifest = BracesManifest::default();
    manifest.rules.use_builtin_packs = false;
    manifest.rules.dirs = vec!["lint/rules".to_owned()];
    manifest.rules.test_dirs = vec!["lint/rule-tests".to_owned()];
    let manifest = manifest.resolved();

    let res = backtest_and_persist_rule(&repo, &manifest, &bundle, WriteRuleMode::WriteToRepo);
    assert!(
        res.is_err(),
        "symlinked lint/rules dir must fail closed: {res:?}"
    );
    assert!(
        fs::read_dir(&outside)?.next().is_none(),
        "must not write any rule file through symlinked rules dir"
    );
    Ok(())
}
