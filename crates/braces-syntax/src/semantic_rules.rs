use std::collections::BTreeMap;

use ast_grep_core::NodeMatch;
use ast_grep_core::tree_sitter::StrDoc;
use serde::{Deserialize, Serialize};

pub use crate::type_infer::{
    ScopedTypeEnv, TypeEnvContext, TypeEnvImportMode, WorkspaceTypeIndex,
};
use crate::ast_utils::is_non_comment_named;
use crate::{BracesLang, SyntaxError};

/// Per-metavariable semantic type and import-provenance constraints declared in a hybrid YAML rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VarSemanticConstraint {
    #[serde(default)]
    pub type_matches: Vec<String>,
    #[serde(default)]
    pub imported_from: Vec<String>,
}

/// Map from metavariable name (e.g. `X`) to semantic constraint.
pub type SemanticBlock = BTreeMap<String, VarSemanticConstraint>;

/// Extracted Layer 2 rule metadata (`semantic:` predicates and `description:` counterexamples) with clean YAML for `ast-grep-config`.
#[derive(Debug, Clone, Default)]
pub struct ExtractedRuleMetadata {
    pub clean_yaml: String,
    pub semantic_blocks: BTreeMap<String, SemanticBlock>,
    pub descriptions: BTreeMap<String, String>,
}

/// Validates and extracts Layer 2 rule metadata (`description:`, `semantic:`) while failing closed on forbidden `fix:` / `transform:`.
pub fn extract_l2_rule_metadata(raw_yaml: &str) -> Result<ExtractedRuleMetadata, SyntaxError> {
    let docs: Vec<serde_json::Value> = serde_saphyr::from_multiple(raw_yaml)
        .map_err(|err| SyntaxError::RuleConfig(err.to_string()))?;
    let mut cleaned_docs = Vec::with_capacity(docs.len());
    let mut meta = ExtractedRuleMetadata::default();

    for mut doc in docs {
        if let Some(obj) = doc.as_object_mut() {
            extract_single_l2_rule_doc(obj, &mut meta)?;
        }
        let serialized =
            serde_json::to_string(&doc).map_err(|err| SyntaxError::RuleConfig(err.to_string()))?;
        cleaned_docs.push(serialized);
    }

    meta.clean_yaml = cleaned_docs.join("\n---\n");
    Ok(meta)
}

fn extract_single_l2_rule_doc(
    obj: &mut serde_json::Map<String, serde_json::Value>,
    meta: &mut ExtractedRuleMetadata,
) -> Result<(), SyntaxError> {
    let rule_id = obj
        .get("id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("<unknown>")
        .to_string();
    if obj.contains_key("fix") || obj.contains_key("transform") {
        return Err(SyntaxError::RuleConfig(format!(
            "rule `{rule_id}`: declarative `fix`/`transform` is forbidden in braces rules; braces is strictly check-only — provide a persuasive counterexample `description` so the coding agent remediates in context"
        )));
    }
    if let Some(desc_val) = obj.remove("description") {
        let desc = desc_val
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                SyntaxError::RuleConfig(format!(
                    "rule `{rule_id}`: `description` must be a non-empty string"
                ))
            })?;
        meta.descriptions.insert(rule_id.clone(), desc.to_string());
    }
    if let Some(sem_val) = obj.remove("semantic") {
        let parsed: SemanticBlock = serde_json::from_value(sem_val)
            .map_err(|err| SyntaxError::RuleConfig(err.to_string()))?;
        meta.semantic_blocks.insert(rule_id, parsed);
    }
    Ok(())
}

/// Verifies whether a rule match satisfies all lexically scoped semantic type and import predicates on its metavariables.
#[must_use]
pub fn matches_semantic_constraints(
    nm: &NodeMatch<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    block: &SemanticBlock,
    type_env: &ScopedTypeEnv,
) -> bool {
    let env = nm.get_env();
    for (var_name, constraint) in block {
        if constraint.type_matches.is_empty() && constraint.imported_from.is_empty() {
            continue;
        }
        let Some(raw_matched) = env.get_match(var_name) else {
            return false;
        };
        let eff_node = unwrap_matched_arg_node(raw_matched);
        let matched = eff_node.as_ref().unwrap_or(raw_matched);
        if !constraint.type_matches.is_empty() {
            let resolved = type_env.resolve_expr_types(matched, lang);
            let ok = resolved
                .iter()
                .any(|actual| constraint.type_matches.iter().any(|exp| type_eq(exp, actual)));
            if !ok {
                return false;
            }
        }
        if !constraint.imported_from.is_empty()
            && !matches_imported_from(matched, lang, &constraint.imported_from, type_env)
        {
            return false;
        }
    }
    true
}

fn unwrap_matched_arg_node<'a>(
    node: &ast_grep_core::Node<'a, StrDoc<BracesLang>>,
) -> Option<ast_grep_core::Node<'a, StrDoc<BracesLang>>> {
    match node.kind().as_ref() {
        "value_argument" => node
            .children()
            .filter(is_non_comment_named)
            .last(),
        "keyword_argument" => node.field("value"),
        _ => None,
    }
}

fn matches_imported_from(
    matched: &ast_grep_core::Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    expected_modules: &[String],
    type_env: &ScopedTypeEnv,
) -> bool {
    let peeled = peel_import_parens(matched);
    let target = unwrap_import_ref_target(&peeled, lang);
    let node_ref = target.as_ref().unwrap_or(&peeled);
    let (root_ident, has_double_colon) = extract_root_lexical_ident(node_ref);
    if root_ident.is_empty() || matches!(root_ident.as_str(), "self" | "this") {
        return false;
    }
    if type_env.is_import_shadowed_at(&root_ident, matched.range().start) {
        return false;
    }
    let dealiased = type_env.dealias_symbol(&root_ident);
    type_env
        .imported_sources_for(&root_ident)
        .into_iter()
        .any(|actual| {
            let direct = expected_modules
                .iter()
                .any(|exp| import_source_matches(actual, exp.trim()));
            if direct || !has_double_colon {
                return direct;
            }
            let qualified = format!("{actual}::{dealiased}");
            expected_modules
                .iter()
                .any(|exp| import_source_matches(&qualified, exp.trim()))
        })
}

fn peel_import_parens<'a>(
    node: &ast_grep_core::Node<'a, StrDoc<BracesLang>>,
) -> ast_grep_core::Node<'a, StrDoc<BracesLang>> {
    let mut cur = node.clone();
    while cur.kind() == "parenthesized_expression" {
        let Some(inner) = cur.children().find(is_non_comment_named) else {
            break;
        };
        cur = inner;
    }
    cur
}

fn unwrap_import_ref_target<'a>(
    node: &ast_grep_core::Node<'a, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Option<ast_grep_core::Node<'a, StrDoc<BracesLang>>> {
    match node.kind().as_ref() {
        "call_expression" | "call" => node.field("function").or_else(|| {
            (lang == BracesLang::Kotlin)
                .then(|| {
                    node.children()
                        .find(|c| is_non_comment_named(c) && c.kind() != "call_suffix")
                })
                .flatten()
        }),
        "method_invocation" => node.field("object").or_else(|| node.field("name")),
        "new_expression" | "object_creation_expression" => {
            node.field("constructor").or_else(|| node.field("type"))
        }
        "struct_expression" | "composite_literal" => {
            node.field("name").or_else(|| node.field("type"))
        }
        _ => None,
    }
}

fn extract_root_lexical_ident(
    node: &ast_grep_core::Node<'_, StrDoc<BracesLang>>,
) -> (String, bool) {
    let mut cur = node.clone();
    let mut has_double_colon = false;
    for _ in 0..16 {
        if let Some((next, saw_dc)) = step_left_root_node(&cur) {
            has_double_colon |= saw_dc;
            cur = next;
        } else {
            break;
        }
    }
    let raw = cur.text();
    let trimmed = raw.trim();
    if trimmed.contains("::") {
        has_double_colon = true;
    }
    let head = trimmed
        .split(['(', '<', '['])
        .next()
        .unwrap_or(trimmed)
        .trim();
    let root = head
        .split("::")
        .next()
        .unwrap_or(head)
        .split('.')
        .next()
        .unwrap_or(head)
        .trim();
    (root.to_string(), has_double_colon)
}

fn step_left_root_node<'a>(
    node: &ast_grep_core::Node<'a, StrDoc<BracesLang>>,
) -> Option<(ast_grep_core::Node<'a, StrDoc<BracesLang>>, bool)> {
    match node.kind().as_ref() {
        "parenthesized_expression"
        | "non_null_expression"
        | "as_expression"
        | "satisfies_expression"
        | "await_expression"
        | "navigation_expression" => Some((node.children().find(is_non_comment_named)?, false)),
        "type_assertion" => Some((node.children().filter(is_non_comment_named).last()?, false)),
        "member_expression" | "attribute" => Some((node.field("object")?, false)),
        "field_expression" => Some((node.field("value")?, false)),
        "selector_expression" => Some((node.field("operand")?, false)),
        "scoped_identifier" | "scoped_type_identifier" => {
            let next = node.field("path").or_else(|| node.field("scope"))?;
            Some((next, node.text().contains("::")))
        }
        "generic_type" | "generic_function" => {
            let next = node.field("type").or_else(|| node.field("function"))?;
            Some((next, false))
        }
        _ => None,
    }
}

fn import_source_matches(actual: &str, expected: &str) -> bool {
    let a = actual.trim().trim_end_matches('/');
    let e = expected.trim().trim_end_matches('/');
    if a.is_empty() || e.is_empty() {
        return false;
    }
    if segment_bounded_match(a, e) {
        return true;
    }
    let a_unver = strip_go_version_tail(a);
    let e_unver = strip_go_version_tail(e);
    if (a_unver != a || e_unver != e) && segment_bounded_match(a_unver, e_unver) {
        return true;
    }
    !a.contains('/') && a.contains('-') && (a.replace('-', "") == e || a.replace('-', "_") == e)
}

fn segment_bounded_match(actual: &str, expected: &str) -> bool {
    actual == expected
        || actual.ends_with(&format!("/{expected}"))
        || actual.ends_with(&format!(".{expected}"))
        || actual.ends_with(&format!("::{expected}"))
        || actual.starts_with(&format!("{expected}/"))
        || actual.starts_with(&format!("{expected}."))
        || actual.starts_with(&format!("{expected}::"))
        || actual.contains(&format!("/{expected}/"))
        || actual.contains(&format!(".{expected}."))
        || actual.contains(&format!("::{expected}::"))
}

fn strip_go_version_tail(path: &str) -> &str {
    if let Some((head, tail)) = path.rsplit_once('/')
        && !head.is_empty()
        && braces_ir::is_go_major_version_token(tail)
    {
        return head;
    }
    if let Some((head, tail)) = path.rsplit_once('.')
        && !head.is_empty()
        && tail.strip_prefix('v').is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
    {
        return head;
    }
    path
}

fn type_eq(expected: &str, actual: &str) -> bool {
    let clean_exp = expected.trim();
    if clean_exp == "*[]" || clean_exp == "[]" {
        let stripped = strip_ref_and_modifiers(actual);
        return stripped.ends_with("[]");
    }
    if clean_exp.contains(['<', '[']) {
        let norm_actual = normalize_generic_type(actual);
        let norm_exp = normalize_generic_type(clean_exp);
        if norm_actual == norm_exp {
            return true;
        }
    }
    let stripped = strip_ref_and_modifiers(actual);
    let clean_actual = braces_ir::split_outer_generic(stripped)
        .map_or(stripped, |(head, _)| head)
        .trim();
    let exp_base = strip_ref_and_modifiers(clean_exp);
    clean_actual == exp_base
        || clean_actual
            .rsplit_once('.')
            .is_some_and(|(_, short)| short == exp_base)
        || (exp_base.starts_with("java.lang.")
            && exp_base
                .rsplit_once('.')
                .is_some_and(|(_, short)| short == clean_actual))
        || clean_actual
            .rsplit_once("::")
            .is_some_and(|(_, short)| short == exp_base)
}

fn strip_ref_and_modifiers(raw: &str) -> &str {
    braces_ir::peel_type_modifiers(raw.trim().trim_end_matches('?'))
}

fn normalize_generic_type(raw: &str) -> String {
    strip_ref_and_modifiers(raw)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}
