use std::collections::{BTreeMap, BTreeSet};

use ast_grep_config::{CombinedScan, GlobalRules, RuleCollection, RuleConfig};
use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, Node};
use braces_ir::Severity;
use braces_syntax::BracesLang;
use serde::{Deserialize, Serialize};

use crate::LearnError;

const METAVARS: &[&str] = &["$X", "$Y", "$Z", "$W", "$ARG0", "$ARG1"];
const KEYWORDS: &[&str] = &[
    "new", "return", "let", "var", "const", "def", "fn", "func", "self", "this", "true", "false",
    "null", "none", "None", "True", "False", "if", "else", "for", "while", "async", "await",
];

/// Input counterexample pair (`bad` violating pattern -> `good` compliant pattern).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LearnRequest {
    pub rule_id: String,
    pub lang: BracesLang,
    pub bad_snippet: String,
    pub good_snippet: String,
    pub message: String,
    pub severity: Severity,
}

/// Self-verified YAML rule and paired `valid`/`invalid` rule tests synthesized from a diff pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SynthesizedRuleBundle {
    pub rule_id: String,
    pub language: String,
    pub pattern: String,
    pub fix_template: String,
    pub rule_yaml: String,
    pub test_yaml: String,
}

/// Synthesizes a generalized `ast-grep` YAML rule + `fix` template + self-tests from a counterexample pair.
pub fn synthesize_rule_from_pair(req: &LearnRequest) -> Result<SynthesizedRuleBundle, LearnError> {
    if req.bad_snippet.trim() == req.good_snippet.trim() {
        return Err(LearnError::Synthesis(
            "bad_snippet and good_snippet must differ".to_string(),
        ));
    }
    let bad_root = AstGrep::new(&req.bad_snippet, req.lang);
    let good_root = AstGrep::new(&req.good_snippet, req.lang);
    if bad_root.root().dfs().any(|n| n.is_error()) {
        return Err(LearnError::Synthesis(
            "bad_snippet failed to parse cleanly under target language".to_string(),
        ));
    }

    let (bad_sub, good_sub) = isolate_target_pair(&bad_root, &good_root);
    let shared_vars = collect_shared_value_idents(&bad_sub, &good_sub);

    let bad_base = bad_sub.range().start;
    let good_base = good_sub.range().start;
    let pattern = generalize_snippet(&bad_sub, bad_base, &shared_vars);
    let fix_template = generalize_snippet(&good_sub, good_base, &shared_vars);

    let lang_name = req.lang.canonical_name().to_string();
    let rule_yaml = render_rule_yaml(req, &lang_name, &pattern, &fix_template);
    let test_yaml = render_test_yaml(&req.rule_id, &req.good_snippet, &req.bad_snippet);

    verify_synthesized_pair(&rule_yaml, req)?;
    Ok(SynthesizedRuleBundle {
        rule_id: req.rule_id.clone(),
        language: lang_name,
        pattern,
        fix_template,
        rule_yaml,
        test_yaml,
    })
}

fn isolate_target_pair<'a>(
    bad_root: &'a AstGrep<StrDoc<BracesLang>>,
    good_root: &'a AstGrep<StrDoc<BracesLang>>,
) -> (Node<'a, StrDoc<BracesLang>>, Node<'a, StrDoc<BracesLang>>) {
    let bad_node = unwrap_single_container(bad_root.root());
    let good_node = unwrap_single_container(good_root.root());
    (bad_node, good_node)
}

fn unwrap_single_container<'a>(mut node: Node<'a, StrDoc<BracesLang>>) -> Node<'a, StrDoc<BracesLang>> {
    loop {
        let named: Vec<Node<'a, StrDoc<BracesLang>>> =
            node.children().filter(Node::is_named).collect();
        if named.len() == 1
            && let Some(only) = named.into_iter().next()
            && !only.text().trim().is_empty()
        {
            node = only;
            continue;
        }
        break;
    }
    node
}

fn collect_shared_value_idents(
    bad: &Node<'_, StrDoc<BracesLang>>,
    good: &Node<'_, StrDoc<BracesLang>>,
) -> BTreeMap<String, String> {
    let bad_counts = count_value_identifiers(bad);
    let good_counts = count_value_identifiers(good);

    let mut shared = Vec::new();
    for ident in bad_counts.keys() {
        if good_counts.contains_key(ident) {
            shared.push(ident.clone());
        }
    }

    let mut mapping = BTreeMap::new();
    for (idx, ident) in shared.into_iter().take(METAVARS.len()).enumerate() {
        mapping.insert(ident, METAVARS[idx].to_string());
    }
    mapping
}

fn count_value_identifiers(node: &Node<'_, StrDoc<BracesLang>>) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    let keyword_set: BTreeSet<&str> = KEYWORDS.iter().copied().collect();
    for cur in node.dfs() {
        if cur.children().count() > 0 {
            continue;
        }
        let kind = cur.kind();
        if !matches!(kind.as_ref(), "identifier" | "simple_identifier") {
            continue;
        }
        let text = cur.text().trim().to_string();
        if text.is_empty() || keyword_set.contains(text.as_str()) {
            continue;
        }
        if !text.chars().next().is_some_and(|c| c.is_ascii_lowercase()) {
            continue;
        }
        if is_callee_or_property(&cur) {
            continue;
        }
        *counts.entry(text).or_insert(0) += 1;
    }
    counts
}

fn is_callee_or_property(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    let pk = parent.kind();
    let text = node.text();
    let trimmed = text.trim();
    if matches!(pk.as_ref(), "call_expression" | "method_invocation" | "call")
        && let Some(func) = parent.field("function").or_else(|| parent.field("name"))
    {
        return func.text().trim() == trimmed;
    }
    if matches!(pk.as_ref(), "attribute" | "field_expression" | "member_expression")
        && let Some(prop) = parent
            .field("attribute")
            .or_else(|| parent.field("field"))
            .or_else(|| parent.field("property"))
    {
        return prop.text().trim() == trimmed;
    }
    false
}

fn generalize_snippet(
    root: &Node<'_, StrDoc<BracesLang>>,
    base_offset: usize,
    mapping: &BTreeMap<String, String>,
) -> String {
    let raw = root.text().to_string();
    if mapping.is_empty() {
        return raw.trim().trim_end_matches(';').to_string();
    }
    let mut edits = Vec::new();
    for cur in root.dfs() {
        if cur.children().count() > 0 || is_callee_or_property(&cur) {
            continue;
        }
        let text = cur.text().trim().to_string();
        if let Some(meta) = mapping.get(&text) {
            let range = cur.range();
            let rel_s = range.start.saturating_sub(base_offset);
            let rel_e = range.end.saturating_sub(base_offset);
            if rel_e <= raw.len() {
                edits.push((rel_s, rel_e, meta.as_str()));
            }
        }
    }
    edits.sort_by_key(|(s, e, _)| (*s, *e));
    let mut out = raw;
    for (s, e, rep) in edits.into_iter().rev() {
        out.replace_range(s..e, rep);
    }
    out.trim().trim_end_matches(';').to_string()
}

fn verify_synthesized_pair(rule_yaml: &str, req: &LearnRequest) -> Result<(), LearnError> {
    let globals = GlobalRules::default();
    let rules: Vec<RuleConfig<BracesLang>> =
        ast_grep_config::from_yaml_string(rule_yaml, &globals)
            .map_err(|e| LearnError::Synthesis(format!("invalid generated YAML: {e}")))?;
    let collection = RuleCollection::try_new(rules)
        .map_err(|e| LearnError::Synthesis(format!("invalid rule collection: {e}")))?;

    let bad_root = AstGrep::new(&req.bad_snippet, req.lang);
    let bad_rules = collection.get_rule_from_lang(std::path::Path::new("probe"), req.lang);
    let bad_combined = CombinedScan::new(bad_rules);
    let bad_hits = bad_combined.scan(&bad_root, false);
    if bad_hits.matches.is_empty() {
        return Err(LearnError::Synthesis(
            "synthesized pattern failed to match bad_snippet".to_string(),
        ));
    }

    let good_root = AstGrep::new(&req.good_snippet, req.lang);
    let good_rules = collection.get_rule_from_lang(std::path::Path::new("probe"), req.lang);
    let good_combined = CombinedScan::new(good_rules);
    let good_hits = good_combined.scan(&good_root, false);
    if !good_hits.matches.is_empty() {
        return Err(LearnError::Synthesis(
            "synthesized pattern falsely matched good_snippet".to_string(),
        ));
    }
    Ok(())
}

fn render_rule_yaml(req: &LearnRequest, lang: &str, pattern: &str, fix: &str) -> String {
    let sev = severity_label(req.severity);
    format!(
        "id: {}\nlanguage: {lang}\nseverity: {sev}\nmessage: {}\nrule:\n  pattern: {}\nfix: {}\nmetadata:\n  origin: \"braces-learn\"\n",
        req.rule_id,
        serde_saphyr_quote(&req.message),
        serde_saphyr_quote(pattern),
        serde_saphyr_quote(fix),
    )
}

fn render_test_yaml(id: &str, valid: &str, invalid: &str) -> String {
    format!(
        "id: {id}\nvalid:\n  - {}\ninvalid:\n  - {}\n",
        serde_saphyr_quote(valid),
        serde_saphyr_quote(invalid),
    )
}

fn serde_saphyr_quote(raw: &str) -> String {
    format!("\"{}\"", raw.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n"))
}

const fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Note => "info",
    }
}
