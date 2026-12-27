use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::path::Path;

use ast_grep_config::{CombinedScan, GlobalRules, RuleCollection, RuleConfig};
use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, Node};
use braces_ir::Severity;
use braces_syntax::{BracesLang, ScopedTypeEnv, SemanticBlock, matches_semantic_constraints};
use serde::{Deserialize, Serialize};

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

const CANDIDATE_METAVARS: &[&str] = &["X", "Y", "Z", "W", "V0", "V1", "V2", "V3"];

/// Counts AST matches in `root` that satisfy all configured `semantic:` blocks.
pub(crate) fn count_semantic_matches(
    collection: &RuleCollection<BracesLang>,
    semantic_blocks: &BTreeMap<String, SemanticBlock>,
    lang: BracesLang,
    rel_path: &str,
    root: &AstGrep<StrDoc<BracesLang>>,
) -> usize {
    let active = collection.get_rule_from_lang(Path::new(rel_path), lang);
    if active.is_empty() {
        return 0;
    }
    let combined = CombinedScan::new(active);
    let res = combined.scan(root, false);
    if res.matches.is_empty() {
        return 0;
    }
    if semantic_blocks.is_empty() {
        return res.matches.iter().map(|(_, nms)| nms.len()).sum();
    }
    let type_env = ScopedTypeEnv::build(lang, root);
    let mut hits = 0usize;
    for (rule, nms) in &res.matches {
        if let Some(block) = semantic_blocks.get(&rule.id) {
            hits += nms
                .iter()
                .filter(|nm| matches_semantic_constraints(nm, lang, block, &type_env))
                .count();
        } else {
            hits += nms.len();
        }
    }
    hits
}

/// Attempts to synthesize `semantic:` `type_matches` predicates when `pattern` matches both `bad` and `good`.
pub(crate) fn try_synthesize_semantic_block(
    req: &LearnRequest,
    pattern: &str,
) -> Option<BTreeMap<String, Vec<String>>> {
    let used_vars: Vec<&str> = CANDIDATE_METAVARS
        .iter()
        .copied()
        .filter(|v| pattern.contains(&format!("${v}")))
        .collect();
    if used_vars.is_empty() {
        return None;
    }
    let probe_yaml = format!(
        "id: probe\nlanguage: {}\nseverity: warning\nmessage: probe\nrule:\n  pattern: {}\n",
        req.lang.canonical_name(),
        serde_saphyr_quote(pattern),
    );
    let globals = GlobalRules::default();
    let rules: Vec<RuleConfig<BracesLang>> =
        ast_grep_config::from_yaml_string(&probe_yaml, &globals).ok()?;
    let collection = RuleCollection::try_new(rules).ok()?;

    let bad_root = AstGrep::new(&req.bad_snippet, req.lang);
    let good_root = AstGrep::new(&req.good_snippet, req.lang);
    let bad_types = collect_metavar_types(&collection, &bad_root, req.lang, &used_vars);
    let good_types = collect_metavar_types(&collection, &good_root, req.lang, &used_vars);

    let mut constraints = BTreeMap::new();
    for var in used_vars {
        let Some(b_set) = bad_types.get(var) else {
            continue;
        };
        let g_set = good_types.get(var);
        let diff: Vec<String> = b_set
            .iter()
            .filter(|ty| g_set.is_none_or(|gs| !gs.contains(*ty)))
            .cloned()
            .collect();
        if !diff.is_empty() {
            constraints.insert(var.to_string(), diff);
        }
    }
    (!constraints.is_empty()).then_some(constraints)
}

/// Attempts to generalize differing literal/identifier operands between `bad_sub` and `good_sub` for semantic synthesis.
pub(crate) fn generalize_differing_leaf(
    bad_sub: &Node<'_, StrDoc<BracesLang>>,
    good_sub: &Node<'_, StrDoc<BracesLang>>,
) -> Option<String> {
    if bad_sub.kind() != good_sub.kind() {
        return None;
    }
    let bad_leaves = collect_replaceable_leaves(bad_sub);
    let good_leaves = collect_replaceable_leaves(good_sub);
    if bad_leaves.is_empty() || bad_leaves.len() != good_leaves.len() {
        return None;
    }
    let base = bad_sub.range().start;
    let raw = bad_sub.text().to_string();
    let mut edits = Vec::new();
    let mut var_idx = 0usize;
    for (bl, gl) in bad_leaves.iter().zip(good_leaves.iter()) {
        if bl.text().trim() != gl.text().trim() && var_idx < CANDIDATE_METAVARS.len() {
            let r = bl.range();
            let s = r.start.saturating_sub(base);
            let e = r.end.saturating_sub(base);
            if e <= raw.len() {
                edits.push((s, e, format!("${}", CANDIDATE_METAVARS[var_idx])));
                var_idx += 1;
            }
        }
    }
    if edits.is_empty() {
        return None;
    }
    edits.sort_by_key(|(s, e, _)| (*s, *e));
    let mut out = raw;
    for (s, e, rep) in edits.into_iter().rev() {
        out.replace_range(s..e, &rep);
    }
    Some(out.trim().trim_end_matches(';').to_string())
}

pub(crate) fn render_test_yaml(id: &str, valid: &str, invalid: &str) -> String {
    format!(
        "id: {id}\nvalid:\n  - {}\ninvalid:\n  - {}\n",
        serde_saphyr_quote(valid),
        serde_saphyr_quote(invalid),
    )
}

pub(crate) fn serde_saphyr_quote(raw: &str) -> String {
    format!(
        "\"{}\"",
        raw.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
    )
}

pub(crate) fn render_semantic_yaml_block(constraints: &BTreeMap<String, Vec<String>>) -> String {
    if constraints.is_empty() {
        return String::new();
    }
    let mut out = String::from("semantic:\n");
    for (var, types) in constraints {
        let _ = writeln!(out, "  {var}:\n    type_matches:");
        for ty in types {
            let _ = writeln!(out, "      - {}", serde_saphyr_quote(ty));
        }
    }
    out
}

fn collect_metavar_types(
    collection: &RuleCollection<BracesLang>,
    root: &AstGrep<StrDoc<BracesLang>>,
    lang: BracesLang,
    vars: &[&str],
) -> BTreeMap<String, BTreeSet<String>> {
    let active = collection.get_rule_from_lang(Path::new("probe"), lang);
    let combined = CombinedScan::new(active);
    let res = combined.scan(root, false);
    let env = ScopedTypeEnv::build(lang, root);
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (_, nms) in &res.matches {
        for nm in nms {
            let match_env = nm.get_env();
            for &var in vars {
                if let Some(node) = match_env.get_match(var) {
                    let tys = env.resolve_expr_types(node, lang);
                    out.entry(var.to_string()).or_default().extend(tys);
                }
            }
        }
    }
    out
}

fn collect_replaceable_leaves<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
) -> Vec<Node<'a, StrDoc<BracesLang>>> {
    node.dfs()
        .filter(|cur| {
            let k = cur.kind();
            let is_leaf_ident = cur.children().count() == 0
                && matches!(k.as_ref(), "identifier" | "simple_identifier");
            let is_lit = matches!(
                k.as_ref(),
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
            );
            is_leaf_ident || is_lit
        })
        .collect()
}
