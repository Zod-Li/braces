use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;

/// Inclusive byte span where a local binding or declaration is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ActiveSpan {
    pub start: usize,
    pub end: usize,
}

impl ActiveSpan {
    #[must_use]
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    #[must_use]
    pub const fn contains(self, byte_pos: usize) -> bool {
        byte_pos >= self.start && byte_pos <= self.end
    }
}

/// Returns `(start_byte, end_byte)` if `node` opens a lexical scope for `lang`.
#[must_use]
pub(crate) fn scope_bounds_for_node(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Option<(usize, usize)> {
    let kind = node.kind();
    let is_scope = matches!(
        kind.as_ref(),
        "function_item"
            | "function_definition"
            | "function_declaration"
            | "method_declaration"
            | "method_definition"
            | "arrow_function"
            | "closure_expression"
            | "lambda_literal"
            | "block"
            | "statement_block"
            | "class_definition"
            | "class_declaration"
            | "impl_item"
            | "for_expression"
            | "for_statement"
            | "if_expression"
            | "if_statement"
    ) || (lang == BracesLang::Kotlin
        && matches!(kind.as_ref(), "function_body" | "class_body"));
    if is_scope {
        let r = node.range();
        Some((r.start, r.end))
    } else {
        None
    }
}
