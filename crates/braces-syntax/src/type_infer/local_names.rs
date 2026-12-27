use std::collections::BTreeMap;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;

use super::span::ActiveSpan;

/// Records a single AST node's locally declared identifier name into `out` (single-pass O(N)).
pub(crate) fn record_node_declared_name(
    node: &Node<'_, StrDoc<BracesLang>>,
    scope_end: usize,
    out: &mut BTreeMap<String, Vec<ActiveSpan>>,
) {
    let name_node = match node.kind().as_ref() {
        "parameter"
        | "typed_parameter"
        | "typed_default_parameter"
        | "required_parameter"
        | "optional_parameter"
        | "formal_parameter"
        | "parameter_declaration"
        | "let_declaration"
        | "variable_declarator"
        | "short_var_declaration"
        | "function_item"
        | "function_definition"
        | "function_declaration"
        | "class_definition"
        | "class_declaration" => node
            .field("name")
            .or_else(|| node.field("pattern"))
            .or_else(|| node.field("left")),
        _ => None,
    };
    if let Some(n) = name_node {
        let raw = n.text();
        let clean = raw.trim().trim_start_matches("mut ").trim();
        if !clean.is_empty()
            && clean
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            out.entry(clean.to_string())
                .or_default()
                .push(ActiveSpan::new(node.range().start, scope_end));
        }
    }
}
