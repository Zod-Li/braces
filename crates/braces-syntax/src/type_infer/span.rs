//! Lexical activation intervals (`ActiveSpan`) and 8-language scope boundary rules.

use std::ops::Range;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;

/// Half-open byte interval `[start, end)` during which a binding or local declaration is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ActiveSpan {
    pub start: usize,
    pub end: usize,
}

impl ActiveSpan {
    pub const WHOLE_SCOPE: Self = Self {
        start: 0,
        end: usize::MAX,
    };

    #[must_use]
    pub const fn from(start: usize) -> Self {
        Self {
            start,
            end: usize::MAX,
        }
    }

    #[must_use]
    pub const fn between(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    #[must_use]
    pub const fn contains(self, byte_pos: usize) -> bool {
        byte_pos >= self.start && byte_pos < self.end
    }
}

/// Structural metadata for a newly entered lexical scope.
#[derive(Debug, Clone)]
pub(crate) struct ScopeBounds {
    pub start_byte: usize,
    pub end_byte: usize,
    pub is_comprehension: bool,
    pub is_py_class: bool,
    pub is_js_var_barrier: bool,
    pub outer_eval_range: Option<Range<usize>>,
}

/// Returns `true` for bodyless type/signature AST nodes whose parameter names do NOT create
/// runtime lexical bindings in any enclosing scope.
pub(crate) fn is_bodyless_type_signature(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> bool {
    let kind = node.kind();
    match lang {
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => matches!(
            kind.as_ref(),
            "function_type"
                | "constructor_type"
                | "function_signature"
                | "method_signature"
                | "call_signature"
                | "construct_signature"
                | "abstract_method_signature"
                | "index_signature"
        ),
        BracesLang::Go => matches!(kind.as_ref(), "function_type" | "method_elem" | "method_spec"),
        BracesLang::Rust => matches!(kind.as_ref(), "function_type" | "function_signature_item"),
        BracesLang::Kotlin => kind == "function_type",
        _ => false,
    }
}

/// Returns `ScopeBounds` when `node` introduces a lexical scope in `lang`.
pub(crate) fn scope_bounds_for_node(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Option<ScopeBounds> {
    let kind = node.kind();
    match lang {
        BracesLang::Python => python_scope_bounds(node, kind.as_ref()),
        BracesLang::Rust => rust_scope_bounds(node, kind.as_ref()),
        BracesLang::Go => go_scope_bounds(node, kind.as_ref()),
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => {
            ts_scope_bounds(node, kind.as_ref())
        }
        BracesLang::Java => java_scope_bounds(node, kind.as_ref()),
        BracesLang::Kotlin => kotlin_scope_bounds(node, kind.as_ref()),
        _ => None,
    }
}

fn plain_scope(range: Range<usize>) -> ScopeBounds {
    ScopeBounds {
        start_byte: range.start,
        end_byte: range.end,
        is_comprehension: false,
        is_py_class: false,
        is_js_var_barrier: false,
        outer_eval_range: None,
    }
}

fn python_scope_bounds(node: &Node<'_, StrDoc<BracesLang>>, kind: &str) -> Option<ScopeBounds> {
    let range = node.range();
    match kind {
        "function_definition" | "lambda" => {
            let start = node
                .field("body")
                .map_or(range.start, |b| b.range().start);
            Some(ScopeBounds {
                start_byte: start,
                end_byte: range.end,
                is_comprehension: false,
                is_py_class: false,
                is_js_var_barrier: false,
                outer_eval_range: None,
            })
        }
        "class_definition" => Some(ScopeBounds {
            start_byte: range.start,
            end_byte: range.end,
            is_comprehension: false,
            is_py_class: true,
            is_js_var_barrier: false,
            outer_eval_range: None,
        }),
        "list_comprehension"
        | "set_comprehension"
        | "dictionary_comprehension"
        | "generator_expression" => {
            let outer_eval_range = node
                .children()
                .find(|c| c.kind() == "for_in_clause")
                .and_then(|fc| fc.field("right"))
                .map(|r| r.range());
            Some(ScopeBounds {
                start_byte: range.start,
                end_byte: range.end,
                is_comprehension: true,
                is_py_class: false,
                is_js_var_barrier: false,
                outer_eval_range,
            })
        }
        _ => None,
    }
}

fn rust_scope_bounds(node: &Node<'_, StrDoc<BracesLang>>, kind: &str) -> Option<ScopeBounds> {
    let opens = match kind {
        "mod_item" => node.field("body").is_some(),
        "block"
        | "function_item"
        | "closure_expression"
        | "impl_item"
        | "trait_item"
        | "for_expression"
        | "if_expression"
        | "while_expression"
        | "match_arm" => true,
        _ => false,
    };
    opens.then(|| plain_scope(node.range()))
}

fn go_scope_bounds(node: &Node<'_, StrDoc<BracesLang>>, kind: &str) -> Option<ScopeBounds> {
    let opens = matches!(
        kind,
        "block"
            | "function_declaration"
            | "method_declaration"
            | "func_literal"
            | "for_statement"
            | "if_statement"
            | "expression_switch_statement"
            | "type_switch_statement"
            | "select_statement"
            | "type_case"
            | "communication_case"
            | "expression_case"
            | "default_case"
    );
    opens.then(|| plain_scope(node.range()))
}

fn ts_scope_bounds(node: &Node<'_, StrDoc<BracesLang>>, kind: &str) -> Option<ScopeBounds> {
    let is_barrier = matches!(
        kind,
        "function_declaration"
            | "generator_function_declaration"
            | "method_definition"
            | "arrow_function"
            | "function_expression"
            | "generator_function"
            | "class_static_block"
    );
    let opens = is_barrier
        || matches!(
            kind,
            "statement_block"
                | "class_declaration"
                | "abstract_class_declaration"
                | "class"
                | "for_statement"
                | "for_in_statement"
                | "catch_clause"
                | "switch_body"
        );
    if !opens {
        return None;
    }
    let mut bounds = plain_scope(node.range());
    bounds.is_js_var_barrier = is_barrier;
    Some(bounds)
}

fn java_scope_bounds(node: &Node<'_, StrDoc<BracesLang>>, kind: &str) -> Option<ScopeBounds> {
    let opens = matches!(
        kind,
        "block"
            | "constructor_body"
            | "method_declaration"
            | "constructor_declaration"
            | "compact_constructor_declaration"
            | "lambda_expression"
            | "class_declaration"
            | "record_declaration"
            | "enum_declaration"
            | "interface_declaration"
            | "annotation_type_declaration"
            | "for_statement"
            | "enhanced_for_statement"
            | "try_with_resources_statement"
            | "catch_clause"
            | "switch_rule"
            | "switch_block_statement_group"
            | "static_initializer"
    );
    opens.then(|| plain_scope(node.range()))
}

fn kotlin_scope_bounds(node: &Node<'_, StrDoc<BracesLang>>, kind: &str) -> Option<ScopeBounds> {
    let opens = matches!(
        kind,
        "function_declaration"
            | "secondary_constructor"
            | "anonymous_function"
            | "lambda_literal"
            | "function_body"
            | "class_declaration"
            | "object_declaration"
            | "class_body"
            | "control_structure_body"
            | "for_statement"
            | "when_expression"
            | "when_entry"
            | "catch_block"
            | "setter"
            | "getter"
            | "anonymous_initializer"
    );
    opens.then(|| plain_scope(node.range()))
}

/// Computes the exact active span for a Rust `let_condition` (`if let` / `while let`),
/// confining bindings to `[cond.end, consequence_or_body.end)` so they never leak into `else`.
pub(crate) fn rust_let_condition_span(cond: &Node<'_, StrDoc<BracesLang>>) -> ActiveSpan {
    let start = cond.range().end;
    let mut cur = cond.parent();
    for _ in 0..4 {
        let Some(p) = cur else { break };
        match p.kind().as_ref() {
            "if_expression" => {
                if let Some(cons) = p.field("consequence") {
                    return ActiveSpan::between(start, cons.range().end);
                }
            }
            "while_expression" => {
                if let Some(body) = p.field("body") {
                    return ActiveSpan::between(start, body.range().end);
                }
            }
            _ => {}
        }
        cur = p.parent();
    }
    ActiveSpan::from(start)
}

/// Computes the exact active span for a Java `try (...)` resource, confining it to `[res.end, try_body.end)`.
pub(crate) fn java_resource_span(res: &Node<'_, StrDoc<BracesLang>>) -> ActiveSpan {
    let start = res.range().end;
    let mut cur = res.parent();
    for _ in 0..3 {
        let Some(p) = cur else { break };
        if p.kind() == "try_with_resources_statement"
            && let Some(body) = p.field("body")
        {
            return ActiveSpan::between(start, body.range().end);
        }
        cur = p.parent();
    }
    ActiveSpan::from(start)
}

/// Returns `true` if a Go `range_clause` or `receive_statement` uses `:=` (short declaration)
/// rather than `=` (reassignment to an existing variable).
pub(crate) fn go_node_uses_short_decl(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    node.children()
        .any(|c| !c.is_named() && c.text().trim() == ":=")
}
