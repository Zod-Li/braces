use std::collections::{BTreeMap, BTreeSet};

use ast_grep_config::{GlobalRules, RuleCollection, RuleConfig};
use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, Node};
use braces_ir::Severity;
use braces_syntax::{BracesLang, extract_l2_rule_metadata, is_non_comment_named};
use serde::{Deserialize, Serialize};

use crate::LearnError;
pub use crate::semantic_synth::LearnRequest;
use crate::semantic_synth::{
    count_semantic_matches, generalize_differing_leaf, render_semantic_yaml_block,
    render_test_yaml, serde_saphyr_quote, try_synthesize_semantic_block,
};

const METAVARS: &[&str] = &["$X", "$Y", "$Z", "$W", "$V0", "$V1", "$V2", "$V3"];
const KEYWORDS: &[&str] = &[
    "new", "return", "let", "var", "const", "def", "fn", "func", "self", "this", "true", "false",
    "null", "none", "None", "True", "False", "if", "else", "for", "while", "async", "await",
];
const ANCHORED_API_SYMBOLS: &[&str] = &[
    "yaml", "pickle", "marshal", "shelve", "eval", "exec", "subprocess", "os", "shutil",
    "tempfile", "hashlib", "md5", "sha1", "xml", "sqlite3", "child_process", "vm", "fs",
    "transmute", "system", "popen", "loads", "load", "deserialize", "unsafe",
];

/// Self-verified YAML rule and paired `valid`/`invalid` rule tests synthesized from a counterexample pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SynthesizedRuleBundle {
    pub rule_id: String,
    pub language: String,
    pub pattern: String,
    pub description: String,
    pub rule_yaml: String,
    pub test_yaml: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CandidateTier {
    LowerIdent,
    ConstOrLiteral,
}

struct SynthesisMeta<'a> {
    lang_name: &'a str,
    description: &'a str,
}

struct SynthesisCandidates<'a> {
    lower_vars: &'a [String],
    const_lits: &'a [String],
}

/// Synthesizes a sound, anti-unified `ast-grep` YAML rule + persuasive counterexample `description` + self-tests.
pub fn synthesize_rule_from_pair(req: &LearnRequest) -> Result<SynthesizedRuleBundle, LearnError> {
    crate::backtest::validate_rule_id(&req.rule_id)?;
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
    let tier1 = collect_shared_candidates(&bad_sub, &good_sub, CandidateTier::LowerIdent);
    let tier2 = collect_shared_candidates(&bad_sub, &good_sub, CandidateTier::ConstOrLiteral);

    let description = build_counterexample_description(&req.bad_snippet, &req.good_snippet);
    let lang_name = req.lang.canonical_name().to_string();
    let meta = SynthesisMeta {
        lang_name: &lang_name,
        description: &description,
    };
    let candidates = SynthesisCandidates {
        lower_vars: &tier1,
        const_lits: &tier2,
    };
    let (pattern, rule_yaml) =
        synthesize_anti_unified_pattern(req, &bad_sub, &good_sub, &meta, &candidates)?;
    let test_yaml = render_test_yaml(&req.rule_id, &req.good_snippet, &req.bad_snippet);

    Ok(SynthesizedRuleBundle {
        rule_id: req.rule_id.clone(),
        language: lang_name,
        pattern,
        description,
        rule_yaml,
        test_yaml,
    })
}

fn synthesize_anti_unified_pattern(
    req: &LearnRequest,
    bad_sub: &Node<'_, StrDoc<BracesLang>>,
    good_sub: &Node<'_, StrDoc<BracesLang>>,
    meta: &SynthesisMeta<'_>,
    candidates: &SynthesisCandidates<'_>,
) -> Result<(String, String), LearnError> {
    let bad_base = bad_sub.range().start;
    let mut chosen: Vec<String> = Vec::new();
    let mut best_semantic: Option<(String, String)> = None;

    for tok in candidates.lower_vars.iter().chain(candidates.const_lits.iter()) {
        if chosen.len() >= METAVARS.len() || chosen.contains(tok) {
            continue;
        }
        let mut trial = chosen.clone();
        trial.push(tok.clone());
        let pat = generalize_snippet(bad_sub, bad_base, &assign_metavars(&trial));
        let yaml = render_rule_yaml(req, meta.lang_name, &pat, meta.description, None);
        if verify_synthesized_pair(&yaml, req).is_ok() {
            chosen = trial;
        } else if let Some(sem_yaml) = try_semantic_yaml(req, meta, &pat) {
            best_semantic = Some((pat, sem_yaml));
        }
    }

    if chosen.is_empty()
        && let Some(found) = best_semantic
    {
        return Ok(found);
    }
    finalize_synthesized_pattern(req, bad_sub, good_sub, meta, &chosen)
}

fn finalize_synthesized_pattern(
    req: &LearnRequest,
    bad_sub: &Node<'_, StrDoc<BracesLang>>,
    good_sub: &Node<'_, StrDoc<BracesLang>>,
    meta: &SynthesisMeta<'_>,
    chosen: &[String],
) -> Result<(String, String), LearnError> {
    let pattern = generalize_snippet(bad_sub, bad_sub.range().start, &assign_metavars(chosen));
    let rule_yaml = render_rule_yaml(req, meta.lang_name, &pattern, meta.description, None);
    if verify_synthesized_pair(&rule_yaml, req).is_ok() {
        return Ok((pattern, rule_yaml));
    }
    if let Some(diff_pat) = generalize_differing_leaf(bad_sub, good_sub)
        && let Some(sem_yaml) = try_semantic_yaml(req, meta, &diff_pat)
    {
        return Ok((diff_pat, sem_yaml));
    }
    verify_synthesized_pair(&rule_yaml, req)?;
    Ok((pattern, rule_yaml))
}

fn try_semantic_yaml(
    req: &LearnRequest,
    meta: &SynthesisMeta<'_>,
    pat: &str,
) -> Option<String> {
    let sem = try_synthesize_semantic_block(req, pat)?;
    let sem_yaml = render_rule_yaml(req, meta.lang_name, pat, meta.description, Some(&sem));
    verify_synthesized_pair(&sem_yaml, req).ok().map(|()| sem_yaml)
}

fn assign_metavars(tokens: &[String]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (idx, tok) in tokens.iter().take(METAVARS.len()).enumerate() {
        map.insert(tok.clone(), METAVARS[idx].to_string());
    }
    map
}

fn build_counterexample_description(bad: &str, good: &str) -> String {
    let bad_clean = collapse_whitespace(bad);
    let good_clean = collapse_whitespace(good);
    format!(
        "Counterexample: `{bad_clean}` violates the repository invariant; remediate in context following `{good_clean}`."
    )
}

fn collapse_whitespace(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn isolate_target_pair<'a>(
    bad_root: &'a AstGrep<StrDoc<BracesLang>>,
    good_root: &'a AstGrep<StrDoc<BracesLang>>,
) -> (Node<'a, StrDoc<BracesLang>>, Node<'a, StrDoc<BracesLang>>) {
    (
        unwrap_single_container(bad_root.root()),
        unwrap_single_container(good_root.root()),
    )
}

fn unwrap_single_container<'a>(
    mut node: Node<'a, StrDoc<BracesLang>>,
) -> Node<'a, StrDoc<BracesLang>> {
    loop {
        let named: Vec<Node<'a, StrDoc<BracesLang>>> =
            node.children().filter(is_non_comment_named).collect();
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

fn collect_shared_candidates(
    bad: &Node<'_, StrDoc<BracesLang>>,
    good: &Node<'_, StrDoc<BracesLang>>,
    tier: CandidateTier,
) -> Vec<String> {
    let bad_tokens = collect_tier_tokens(bad, tier);
    let good_tokens = collect_tier_tokens(good, tier);
    bad_tokens
        .into_iter()
        .filter(|t| good_tokens.contains(t))
        .collect()
}

fn collect_tier_tokens(
    node: &Node<'_, StrDoc<BracesLang>>,
    tier: CandidateTier,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let keyword_set: BTreeSet<&str> = KEYWORDS.iter().copied().collect();
    for cur in node.dfs() {
        if let Some(tok) = classify_generalizable_node(&cur, tier, &keyword_set) {
            out.insert(tok);
        }
    }
    out
}

fn classify_generalizable_node(
    cur: &Node<'_, StrDoc<BracesLang>>,
    tier: CandidateTier,
    keyword_set: &BTreeSet<&str>,
) -> Option<String> {
    let text = cur.text().trim().to_string();
    if text.is_empty() || keyword_set.contains(text.as_str()) {
        return None;
    }
    match tier {
        CandidateTier::LowerIdent => classify_lower_ident(cur, text),
        CandidateTier::ConstOrLiteral => classify_const_or_literal(cur, text),
    }
}

fn classify_lower_ident(cur: &Node<'_, StrDoc<BracesLang>>, text: String) -> Option<String> {
    let kind = cur.kind();
    let ok = cur.children().count() == 0
        && matches!(kind.as_ref(), "identifier" | "simple_identifier")
        && text.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && !is_anchored_symbol(cur, &text);
    ok.then_some(text)
}

fn classify_const_or_literal(cur: &Node<'_, StrDoc<BracesLang>>, text: String) -> Option<String> {
    let kind = cur.kind();
    if is_scalar_literal_kind(kind.as_ref()) {
        return Some(text);
    }
    let is_const = cur.children().count() == 0
        && matches!(kind.as_ref(), "identifier" | "simple_identifier")
        && is_upper_snake_constant(&text)
        && !is_anchored_symbol(cur, &text);
    is_const.then_some(text)
}

fn is_upper_snake_constant(text: &str) -> bool {
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_uppercase()
        && text.len() >= 2
        && text
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && (text.contains('_') || text.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()))
}

fn is_scalar_literal_kind(kind: &str) -> bool {
    matches!(
        kind,
        "integer"
            | "integer_literal"
            | "decimal_integer_literal"
            | "int_literal"
            | "float"
            | "float_literal"
            | "decimal_floating_point_literal"
            | "number"
            | "string"
            | "string_literal"
            | "interpreted_string_literal"
            | "raw_string_literal"
    )
}

fn is_anchored_symbol(node: &Node<'_, StrDoc<BracesLang>>, trimmed: &str) -> bool {
    if ANCHORED_API_SYMBOLS.contains(&trimmed) {
        return true;
    }
    is_declaration_name(node, trimmed)
        || is_call_target_or_receiver(node, trimmed)
        || is_import_symbol(node)
}

fn is_declaration_name(node: &Node<'_, StrDoc<BracesLang>>, trimmed: &str) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    let is_decl = matches!(
        parent.kind().as_ref(),
        "function_definition"
            | "function_item"
            | "function_declaration"
            | "method_definition"
            | "method_declaration"
            | "class_definition"
            | "class_declaration"
            | "struct_item"
            | "enum_item"
            | "trait_item"
            | "type_spec"
    );
    is_decl
        && parent
            .field("name")
            .is_some_and(|n| n.text().trim() == trimmed)
}

fn is_call_target_or_receiver(node: &Node<'_, StrDoc<BracesLang>>, trimmed: &str) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    let pk = parent.kind();
    if matches!(pk.as_ref(), "call_expression" | "method_invocation" | "call") {
        let is_func = parent
            .field("function")
            .or_else(|| parent.field("name"))
            .is_some_and(|f| f.text().trim() == trimmed);
        let is_obj = parent
            .field("object")
            .is_some_and(|o| o.text().trim() == trimmed);
        return is_func || is_obj;
    }
    if matches!(
        pk.as_ref(),
        "attribute"
            | "field_expression"
            | "member_expression"
            | "selector_expression"
            | "scoped_identifier"
    ) {
        let is_prop = parent
            .field("attribute")
            .or_else(|| parent.field("field"))
            .or_else(|| parent.field("property"))
            .or_else(|| parent.field("name"))
            .is_some_and(|p| p.text().trim() == trimmed);
        if is_prop {
            return true;
        }
        return is_part_of_call_callee(&parent);
    }
    false
}

fn is_part_of_call_callee(member_node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let mut cur = member_node.clone();
    while let Some(parent) = cur.parent() {
        let pk = parent.kind();
        if matches!(pk.as_ref(), "call_expression" | "method_invocation" | "call") {
            return parent
                .field("function")
                .is_some_and(|f| f.range() == cur.range());
        }
        if matches!(
            pk.as_ref(),
            "attribute"
                | "field_expression"
                | "member_expression"
                | "selector_expression"
                | "scoped_identifier"
        ) {
            cur = parent;
            continue;
        }
        break;
    }
    false
}

fn is_import_symbol(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let mut cur = node.parent();
    while let Some(parent) = cur {
        if matches!(
            parent.kind().as_ref(),
            "import_statement"
                | "import_from_statement"
                | "dotted_name"
                | "aliased_import"
                | "use_declaration"
                | "import_declaration"
        ) {
            return true;
        }
        cur = parent.parent();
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
        let kind = cur.kind();
        let text = cur.text().trim().to_string();
        let is_lit = is_scalar_literal_kind(kind.as_ref());
        let is_ident = cur.children().count() == 0
            && matches!(kind.as_ref(), "identifier" | "simple_identifier")
            && !is_anchored_symbol(&cur, &text);
        if !is_lit && !is_ident {
            continue;
        }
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
    let non_overlapping = filter_non_overlapping(edits);
    let mut out = raw;
    for (s, e, rep) in non_overlapping.into_iter().rev() {
        out.replace_range(s..e, rep);
    }
    out.trim().trim_end_matches(';').to_string()
}

fn filter_non_overlapping(sorted: Vec<(usize, usize, &str)>) -> Vec<(usize, usize, &str)> {
    let mut kept = Vec::new();
    let mut last_end = 0usize;
    for (s, e, rep) in sorted {
        if s >= last_end {
            last_end = e;
            kept.push((s, e, rep));
        }
    }
    kept
}

fn verify_synthesized_pair(rule_yaml: &str, req: &LearnRequest) -> Result<(), LearnError> {
    let meta = extract_l2_rule_metadata(rule_yaml)
        .map_err(|e| LearnError::Synthesis(format!("invalid generated YAML: {e}")))?;
    let globals = GlobalRules::default();
    let rules: Vec<RuleConfig<BracesLang>> =
        ast_grep_config::from_yaml_string(&meta.clean_yaml, &globals)
            .map_err(|e| LearnError::Synthesis(format!("invalid generated YAML: {e}")))?;
    let collection = RuleCollection::try_new(rules)
        .map_err(|e| LearnError::Synthesis(format!("invalid rule collection: {e}")))?;

    let bad_root = AstGrep::new(&req.bad_snippet, req.lang);
    let bad_hits =
        count_semantic_matches(&collection, &meta.semantic_blocks, req.lang, "probe", &bad_root);
    if bad_hits == 0 {
        return Err(LearnError::Synthesis(
            "synthesized pattern failed to match bad_snippet".to_string(),
        ));
    }

    let good_root = AstGrep::new(&req.good_snippet, req.lang);
    let good_hits =
        count_semantic_matches(&collection, &meta.semantic_blocks, req.lang, "probe", &good_root);
    if good_hits > 0 {
        return Err(LearnError::Synthesis(
            "synthesized pattern falsely matched good_snippet".to_string(),
        ));
    }
    Ok(())
}

fn render_rule_yaml(
    req: &LearnRequest,
    lang: &str,
    pattern: &str,
    description: &str,
    semantic: Option<&BTreeMap<String, Vec<String>>>,
) -> String {
    let sev = severity_label(req.severity);
    let sem_yaml = semantic.map(render_semantic_yaml_block).unwrap_or_default();
    format!(
        "id: {}\nlanguage: {lang}\nseverity: {sev}\nmessage: {}\ndescription: {}\nrule:\n  pattern: {}\n{sem_yaml}metadata:\n  origin: \"braces-learn\"\n",
        req.rule_id,
        serde_saphyr_quote(&req.message),
        serde_saphyr_quote(description),
        serde_saphyr_quote(pattern),
    )
}

const fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Note => "info",
    }
}
