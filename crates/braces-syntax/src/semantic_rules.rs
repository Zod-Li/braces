use std::collections::BTreeMap;

use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, Node, NodeMatch};
use serde::Deserialize;

use crate::{BracesLang, SyntaxError};

/// Per-metavariable semantic type constraint declared in a hybrid YAML rule.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct VarSemanticConstraint {
    #[serde(default)]
    pub type_matches: Vec<String>,
}

/// Map from metavariable name (e.g. `X`) to semantic constraint.
pub type SemanticBlock = BTreeMap<String, VarSemanticConstraint>;

/// Extracts optional `semantic:` blocks keyed by rule `id`, returning clean YAML/JSON for `ast-grep-config`.
pub fn strip_semantic_blocks(
    raw_yaml: &str,
) -> Result<(String, BTreeMap<String, SemanticBlock>), SyntaxError> {
    if !raw_yaml
        .lines()
        .any(|line| line.trim_start().starts_with("semantic:"))
    {
        return Ok((raw_yaml.to_string(), BTreeMap::new()));
    }
    let docs: Vec<serde_json::Value> = serde_saphyr::from_multiple(raw_yaml)
        .map_err(|err| SyntaxError::RuleConfig(err.to_string()))?;
    let mut cleaned_docs = Vec::with_capacity(docs.len());
    let mut blocks = BTreeMap::new();

    for mut doc in docs {
        if let Some(obj) = doc.as_object_mut()
            && let Some(sem_val) = obj.remove("semantic")
        {
            let rule_id = obj
                .get("id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_string();
            let parsed: SemanticBlock = serde_json::from_value(sem_val)
                .map_err(|err| SyntaxError::RuleConfig(err.to_string()))?;
            if !rule_id.is_empty() {
                blocks.insert(rule_id, parsed);
            }
        }
        let serialized =
            serde_json::to_string(&doc).map_err(|err| SyntaxError::RuleConfig(err.to_string()))?;
        cleaned_docs.push(serialized);
    }

    Ok((cleaned_docs.join("\n---\n"), blocks))
}

/// Extracts local variable, parameter, and field type declarations from a parsed source file.
#[must_use]
pub fn extract_local_var_types(
    lang: BracesLang,
    root: &AstGrep<StrDoc<BracesLang>>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for node in root.root().dfs() {
        collect_var_type_from_node(&node, lang, &mut out);
    }
    out
}

/// Verifies whether a rule match satisfies all semantic type predicates on its metavariables.
#[must_use]
pub fn matches_semantic_constraints(
    nm: &NodeMatch<'_, StrDoc<BracesLang>>,
    _lang: BracesLang,
    block: &SemanticBlock,
    local_types: &BTreeMap<String, String>,
) -> bool {
    let env = nm.get_env();
    for (var_name, constraint) in block {
        if constraint.type_matches.is_empty() {
            continue;
        }
        let Some(matched) = env.get_match(var_name) else {
            return false;
        };
        if !node_matches_any_type(matched, &constraint.type_matches, local_types) {
            return false;
        }
    }
    true
}

fn node_matches_any_type(
    node: &Node<'_, StrDoc<BracesLang>>,
    expected: &[String],
    local_types: &BTreeMap<String, String>,
) -> bool {
    if let Some(lit_types) = infer_literal_types(node) {
        return lit_types
            .iter()
            .any(|lt| expected.iter().any(|exp| type_eq(exp, lt)));
    }
    let key = extract_lookup_ident(node);
    let Some(resolved) = local_types.get(&key) else {
        return false;
    };
    expected.iter().any(|exp| type_eq(exp, resolved))
}

fn extract_lookup_ident(node: &Node<'_, StrDoc<BracesLang>>) -> String {
    let raw = node.text();
    let trimmed = raw.trim();
    if let Some((_, tail)) = trimmed.rsplit_once('.') {
        tail.trim().to_string()
    } else {
        trimmed.to_string()
    }
}

fn infer_literal_types(node: &Node<'_, StrDoc<BracesLang>>) -> Option<&'static [&'static str]> {
    let kind = node.kind();
    match kind.as_ref() {
        "decimal_floating_point_literal" | "float_literal" | "float" => {
            Some(&["double", "float", "f64", "f32", "Double", "Float", "number"])
        }
        "decimal_integer_literal" | "integer_literal" | "integer" | "int_literal" => {
            Some(&["int", "long", "i64", "i32", "usize", "number"])
        }
        "string_literal" | "string" | "interpreted_string_literal" | "raw_string_literal" => {
            Some(&["String", "str", "string", "&str"])
        }
        "true" | "false" => Some(&["bool", "boolean", "Boolean"]),
        _ => None,
    }
}

fn type_eq(expected: &str, actual: &str) -> bool {
    let clean_actual = actual
        .split('<')
        .next()
        .unwrap_or(actual)
        .trim()
        .trim_end_matches('?');
    let clean_exp = expected.trim();
    clean_actual == clean_exp
        || clean_actual
            .rsplit_once('.')
            .is_some_and(|(_, short)| short == clean_exp)
        || clean_exp
            .rsplit_once('.')
            .is_some_and(|(_, short)| short == clean_actual)
}

fn collect_var_type_from_node(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    out: &mut BTreeMap<String, String>,
) {
    match lang {
        BracesLang::Java => extract_java_var_type(node, out),
        BracesLang::Rust => extract_rust_var_type(node, out),
        BracesLang::Python => extract_python_var_type(node, out),
        BracesLang::Go => extract_go_var_type(node, out),
        BracesLang::TypeScript | BracesLang::Tsx => extract_ts_var_type(node, out),
        BracesLang::Kotlin => extract_kotlin_var_type(node, out),
        _ => {}
    }
}

fn extract_java_var_type(node: &Node<'_, StrDoc<BracesLang>>, out: &mut BTreeMap<String, String>) {
    match node.kind().as_ref() {
        "formal_parameter" | "spread_parameter" => {
            if let (Some(ty), Some(name)) = (node.field("type"), node.field("name")) {
                insert_clean_type(out, &name.text(), &ty.text());
            }
        }
        "local_variable_declaration" | "field_declaration" => {
            if let Some(ty) = node.field("type") {
                for child in node.children() {
                    if child.kind() == "variable_declarator"
                        && let Some(name) = child.field("name")
                    {
                        insert_clean_type(out, &name.text(), &ty.text());
                    }
                }
            }
        }
        _ => {}
    }
}

fn extract_rust_var_type(node: &Node<'_, StrDoc<BracesLang>>, out: &mut BTreeMap<String, String>) {
    match node.kind().as_ref() {
        "parameter" | "let_declaration" => {
            if let (Some(pat), Some(ty)) = (node.field("pattern"), node.field("type")) {
                insert_clean_type(out, &pat.text(), &ty.text());
            }
        }
        _ => {}
    }
}

fn extract_python_var_type(node: &Node<'_, StrDoc<BracesLang>>, out: &mut BTreeMap<String, String>) {
    match node.kind().as_ref() {
        "typed_parameter" | "typed_default_parameter" => {
            if let Some(ty) = node.field("type")
                && let Some(name) = node.children().find(|c| c.kind() == "identifier")
            {
                insert_clean_type(out, &name.text(), &ty.text());
            }
        }
        "assignment" => {
            if let (Some(left), Some(ty)) = (node.field("left"), node.field("type")) {
                insert_clean_type(out, &left.text(), &ty.text());
            }
        }
        _ => {}
    }
}

fn extract_go_var_type(node: &Node<'_, StrDoc<BracesLang>>, out: &mut BTreeMap<String, String>) {
    match node.kind().as_ref() {
        "parameter_declaration" | "var_spec" => {
            if let Some(ty) = node.field("type")
                && let Some(name) = node.field("name")
            {
                insert_clean_type(out, &name.text(), &ty.text());
            }
        }
        _ => {}
    }
}

fn extract_ts_var_type(node: &Node<'_, StrDoc<BracesLang>>, out: &mut BTreeMap<String, String>) {
    match node.kind().as_ref() {
        "required_parameter" | "optional_parameter" | "variable_declarator" => {
            let name = node
                .field("pattern")
                .or_else(|| node.field("name"))
                .map(|n| n.text().trim().to_string());
            if let (Some(name), Some(ty)) = (name, node.field("type")) {
                insert_clean_type(out, &name, ty.text().trim().trim_start_matches(':'));
            }
        }
        _ => {}
    }
}

fn extract_kotlin_var_type(node: &Node<'_, StrDoc<BracesLang>>, out: &mut BTreeMap<String, String>) {
    if matches!(node.kind().as_ref(), "parameter" | "property_declaration") {
        let name = node.children().find(|c| c.kind() == "simple_identifier");
        let ty = node.children().find(|c| c.kind() == "user_type");
        if let (Some(n), Some(t)) = (name, ty) {
            insert_clean_type(out, &n.text(), &t.text());
        }
    }
}

fn insert_clean_type(out: &mut BTreeMap<String, String>, name: &str, ty: &str) {
    let clean_name = name.trim();
    let clean_ty = ty.trim();
    if !clean_name.is_empty() && !clean_ty.is_empty() {
        out.insert(clean_name.to_string(), clean_ty.to_string());
    }
}
