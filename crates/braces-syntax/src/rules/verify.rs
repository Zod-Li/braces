use ast_grep_config::{CombinedScan, RuleConfig};
use ast_grep_core::AstGrep;

use crate::rules::{LoadedRuleSuite, RuleTestFailure, RuleTestReport};
use crate::semantic_rules::{ScopedTypeEnv, SemanticBlock, matches_semantic_constraints};

const MIN_BUILTIN_DESCRIPTION_LEN: usize = 40;

/// Verifies every loaded rule has matching `valid`/`invalid` tests and every built-in rule carries a persuasive counterexample `description`.
#[must_use]
pub fn verify_rule_suite(suite: &LoadedRuleSuite) -> RuleTestReport {
    let mut failures = Vec::new();
    let mut passed = 0usize;
    for (rule_id, rule) in &suite.rules_by_id {
        match verify_single_rule(suite, rule_id, rule) {
            Ok(()) => passed += 1,
            Err(reason) => failures.push(RuleTestFailure {
                rule_id: rule_id.clone(),
                reason,
            }),
        }
    }
    RuleTestReport {
        total_rules: suite.rules_by_id.len(),
        passed,
        failures,
    }
}

fn verify_single_rule(
    suite: &LoadedRuleSuite,
    rule_id: &str,
    rule: &RuleConfig<crate::BracesLang>,
) -> Result<(), String> {
    if suite.builtin_rule_ids.contains(rule_id) {
        let desc = suite
            .descriptions
            .get(rule_id)
            .map_or("", String::as_str)
            .trim();
        if desc.len() < MIN_BUILTIN_DESCRIPTION_LEN {
            return Err(format!(
                "built-in rule `{rule_id}` must provide a persuasive counterexample `description` (>= {MIN_BUILTIN_DESCRIPTION_LEN} chars)"
            ));
        }
    }
    let case = suite
        .tests
        .get(rule_id)
        .ok_or_else(|| format!("missing test suite for rule `{rule_id}`"))?;
    if case.valid.is_empty() || case.invalid.is_empty() {
        return Err("rule test must include at least one `valid` and one `invalid` case".into());
    }
    let sem_block = suite.semantic_constraints.get(rule_id);
    let combined = CombinedScan::new(vec![rule]);
    for (idx, snippet) in case.valid.iter().enumerate() {
        if snippet_has_match(rule, &combined, snippet, sem_block) {
            return Err(format!("valid case #{idx} unexpectedly matched `{rule_id}`"));
        }
    }
    for (idx, snippet) in case.invalid.iter().enumerate() {
        if !snippet_has_match(rule, &combined, snippet, sem_block) {
            return Err(format!("invalid case #{idx} failed to match `{rule_id}`"));
        }
    }
    Ok(())
}

fn snippet_has_match(
    rule: &RuleConfig<crate::BracesLang>,
    combined: &CombinedScan<'_, crate::BracesLang>,
    snippet: &str,
    sem_block: Option<&SemanticBlock>,
) -> bool {
    let root = AstGrep::new(snippet, rule.language);
    let res = combined.scan(&root, false);
    if res.matches.is_empty() {
        return false;
    }
    let Some(block) = sem_block else {
        return true;
    };
    let type_env = ScopedTypeEnv::build(rule.language, &root);
    res.matches
        .into_iter()
        .flat_map(|(_, nms)| nms)
        .any(|nm| matches_semantic_constraints(&nm, rule.language, block, &type_env))
}
