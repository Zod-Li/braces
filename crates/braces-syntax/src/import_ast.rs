//! Pure Tree-sitter AST import extractors for Python and TypeScript/JavaScript (incl. `CommonJS` `require`).

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;

/// Structured facts extracted directly from a Python import AST node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PyImportStmtFacts {
    Plain {
        items: Vec<PyImportEntry>,
    },
    From {
        module_spec: String,
        leading_dots: usize,
        bare_module: String,
        is_future: bool,
        is_wildcard: bool,
        items: Vec<PyImportEntry>,
    },
}

/// One imported item from a Python `import` or `from ... import` statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PyImportEntry {
    pub orig: String,
    pub alias: Option<String>,
}

/// Structured binding extracted from a TS/JS ES import, `import = require`, or `CommonJS` `require`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TsImportEntry {
    pub source: String,
    pub exported: String,
    pub local: String,
    pub is_type_only: bool,
    pub is_side_effect: bool,
}

/// Extracts structured import facts from a Python `import_statement`, `import_from_statement`,
/// or `future_import_statement` AST node (immune to comments, continuations, and compact parens).
#[must_use]
pub fn extract_python_import_node(
    node: &Node<'_, StrDoc<BracesLang>>,
) -> Option<PyImportStmtFacts> {
    match node.kind().as_ref() {
        "import_statement" => extract_python_plain_node(node),
        "import_from_statement" | "future_import_statement" => extract_python_from_node(node),
        _ => None,
    }
}

fn extract_python_plain_node(node: &Node<'_, StrDoc<BracesLang>>) -> Option<PyImportStmtFacts> {
    let mut items = Vec::new();
    for child in node.children() {
        push_py_import_child(&child, &mut items);
    }
    (!items.is_empty()).then_some(PyImportStmtFacts::Plain { items })
}

fn extract_python_from_node(node: &Node<'_, StrDoc<BracesLang>>) -> Option<PyImportStmtFacts> {
    let is_future = node.kind() == "future_import_statement";
    let (module_spec, leading_dots, bare_module) = if is_future {
        ("__future__".to_string(), 0, "__future__".to_string())
    } else {
        extract_py_from_module(node)?
    };
    let mut seen_import_kw = false;
    let mut is_wildcard = false;
    let mut items = Vec::new();
    for child in node.children() {
        if !seen_import_kw {
            if !child.is_named() && child.text().trim() == "import" {
                seen_import_kw = true;
            }
            continue;
        }
        if child.kind() == "wildcard_import" {
            is_wildcard = true;
        } else {
            push_py_import_child(&child, &mut items);
        }
    }
    Some(PyImportStmtFacts::From {
        module_spec,
        leading_dots,
        bare_module,
        is_future,
        is_wildcard,
        items,
    })
}

fn extract_py_from_module(node: &Node<'_, StrDoc<BracesLang>>) -> Option<(String, usize, String)> {
    let mod_node = node
        .field("module_name")
        .or_else(|| node.children().find(|c| c.kind() == "relative_import"))?;
    if mod_node.kind() == "relative_import" {
        let dots = mod_node
            .children()
            .find(|c| c.kind() == "import_prefix")
            .map_or(0, |p| p.text().chars().filter(|&c| c == '.').count());
        let bare = mod_node
            .children()
            .find(|c| c.kind() == "dotted_name")
            .map(|d| canonical_py_dotted_name(&d))
            .unwrap_or_default();
        let spec = format!("{}{bare}", ".".repeat(dots));
        return (!spec.is_empty()).then_some((spec, dots, bare));
    }
    let bare = canonical_py_dotted_name(&mod_node);
    (!bare.is_empty()).then(|| (bare.clone(), 0, bare))
}

fn push_py_import_child(child: &Node<'_, StrDoc<BracesLang>>, out: &mut Vec<PyImportEntry>) {
    match child.kind().as_ref() {
        "dotted_name" => {
            let orig = canonical_py_dotted_name(child);
            if !orig.is_empty() {
                out.push(PyImportEntry { orig, alias: None });
            }
        }
        "aliased_import" => {
            if let Some(name_node) = child.field("name") {
                let orig = canonical_py_dotted_name(&name_node);
                let alias = child
                    .field("alias")
                    .map(|a| a.text().trim().to_string())
                    .filter(|s| !s.is_empty());
                if !orig.is_empty() {
                    out.push(PyImportEntry { orig, alias });
                }
            }
        }
        _ => {}
    }
}

#[must_use]
fn canonical_py_dotted_name(node: &Node<'_, StrDoc<BracesLang>>) -> String {
    if node.kind() == "identifier" {
        return node.text().trim().to_string();
    }
    let parts: Vec<String> = node
        .children()
        .filter(|c| c.kind() == "identifier")
        .map(|c| c.text().trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        node.text()
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '\\')
            .collect()
    } else {
        parts.join(".")
    }
}

/// Extracts ES Module / TS `import = require` bindings from an `import_statement` or `import_require_clause`.
#[must_use]
pub fn extract_ts_import_node(node: &Node<'_, StrDoc<BracesLang>>) -> Vec<TsImportEntry> {
    match node.kind().as_ref() {
        "import_statement" => extract_ts_import_stmt(node),
        "import_require_clause" => extract_ts_import_require(node),
        _ => Vec::new(),
    }
}

fn extract_ts_import_stmt(node: &Node<'_, StrDoc<BracesLang>>) -> Vec<TsImportEntry> {
    if let Some(req) = node
        .children()
        .find(|c| c.kind() == "import_require_clause")
    {
        return extract_ts_import_require(&req);
    }
    let Some(src_node) = node.field("source") else {
        return Vec::new();
    };
    let source = unquote_ts_string(&src_node.text());
    if source.is_empty() {
        return Vec::new();
    }
    let stmt_type_only = node
        .children()
        .any(|c| !c.is_named() && c.text().trim() == "type");
    let Some(clause) = node.children().find(|c| c.kind() == "import_clause") else {
        return vec![TsImportEntry {
            source,
            exported: "side-effect".to_string(),
            local: String::new(),
            is_type_only: stmt_type_only,
            is_side_effect: true,
        }];
    };
    let mut out = Vec::new();
    for child in clause.children() {
        collect_ts_clause_child(&child, &source, stmt_type_only, &mut out);
    }
    out
}

fn collect_ts_clause_child(
    child: &Node<'_, StrDoc<BracesLang>>,
    source: &str,
    stmt_type_only: bool,
    out: &mut Vec<TsImportEntry>,
) {
    match child.kind().as_ref() {
        "identifier" => {
            let local = child.text().trim().to_string();
            if !local.is_empty() {
                out.push(TsImportEntry {
                    source: source.to_string(),
                    exported: "default".to_string(),
                    local,
                    is_type_only: stmt_type_only,
                    is_side_effect: false,
                });
            }
        }
        "namespace_import" => {
            if let Some(id) = child.children().find(|c| c.kind() == "identifier") {
                out.push(TsImportEntry {
                    source: source.to_string(),
                    exported: "*".to_string(),
                    local: id.text().trim().to_string(),
                    is_type_only: stmt_type_only,
                    is_side_effect: false,
                });
            }
        }
        "named_imports" => {
            for spec in child.children().filter(|c| c.kind() == "import_specifier") {
                if let Some(entry) = extract_ts_import_specifier(&spec, source, stmt_type_only) {
                    out.push(entry);
                }
            }
        }
        _ => {}
    }
}

#[must_use]
fn extract_ts_import_specifier(
    spec: &Node<'_, StrDoc<BracesLang>>,
    source: &str,
    stmt_type_only: bool,
) -> Option<TsImportEntry> {
    let orig = spec.field("name")?.text().trim().to_string();
    let local = spec
        .field("alias")
        .map_or_else(|| orig.clone(), |a| a.text().trim().to_string());
    if orig.is_empty() || local.is_empty() {
        return None;
    }
    let spec_type_only = spec
        .children()
        .any(|c| !c.is_named() && c.text().trim() == "type");
    Some(TsImportEntry {
        source: source.to_string(),
        exported: orig,
        local,
        is_type_only: stmt_type_only || spec_type_only,
        is_side_effect: false,
    })
}

fn extract_ts_import_require(node: &Node<'_, StrDoc<BracesLang>>) -> Vec<TsImportEntry> {
    let Some(src_node) = node
        .field("source")
        .or_else(|| node.children().find(|c| c.kind() == "string"))
    else {
        return Vec::new();
    };
    let source = unquote_ts_string(&src_node.text());
    let Some(id) = node.children().find(|c| c.kind() == "identifier") else {
        return Vec::new();
    };
    if source.is_empty() {
        return Vec::new();
    }
    vec![TsImportEntry {
        source,
        exported: "*".to_string(),
        local: id.text().trim().to_string(),
        is_type_only: false,
        is_side_effect: false,
    }]
}

/// Extracts `CommonJS` `const m = require("s")`, `const { a, b: c } = require("s")`,
/// and `const C = require("s").Old` bindings from a JS/TS `variable_declarator`.
#[must_use]
pub fn extract_ts_commonjs_require(
    declarator: &Node<'_, StrDoc<BracesLang>>,
) -> Vec<TsImportEntry> {
    let (Some(lhs), Some(rhs)) = (declarator.field("name"), declarator.field("value")) else {
        return Vec::new();
    };
    if let Some((source, member_prop)) = match_require_rhs(&rhs) {
        let mut out = Vec::new();
        if let Some(prop) = member_prop {
            if lhs.kind() == "identifier" {
                out.push(TsImportEntry {
                    source,
                    exported: prop,
                    local: lhs.text().trim().to_string(),
                    is_type_only: false,
                    is_side_effect: false,
                });
            } else if prop == "default" && lhs.kind() == "object_pattern" {
                collect_cjs_lhs_bindings(&lhs, &source, &mut out);
            }
            return out;
        }
        collect_cjs_lhs_bindings(&lhs, &source, &mut out);
        return out;
    }
    Vec::new()
}

fn match_require_rhs(rhs: &Node<'_, StrDoc<BracesLang>>) -> Option<(String, Option<String>)> {
    if rhs.kind() == "call_expression" {
        return extract_require_call_source(rhs).map(|src| (src, None));
    }
    if rhs.kind() == "member_expression" {
        let obj = rhs.field("object")?;
        let prop = rhs.field("property")?.text().trim().to_string();
        if obj.kind() == "call_expression" && !prop.is_empty() {
            return extract_require_call_source(&obj).map(|src| (src, Some(prop)));
        }
    }
    None
}

fn extract_require_call_source(call: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    let func = call.field("function")?;
    if func.text().trim() != "require" {
        return None;
    }
    let args = call.field("arguments")?;
    let first = args
        .children()
        .find(is_non_comment_named)?;
    if !matches!(first.kind().as_ref(), "string" | "template_string") {
        return None;
    }
    if first.kind() == "template_string"
        && first.children().any(|c| c.kind() == "template_substitution")
    {
        return None;
    }
    let src = unquote_ts_string(&first.text());
    (!src.is_empty()).then_some(src)
}

fn collect_cjs_lhs_bindings(
    lhs: &Node<'_, StrDoc<BracesLang>>,
    source: &str,
    out: &mut Vec<TsImportEntry>,
) {
    match lhs.kind().as_ref() {
        "identifier" => {
            let local = lhs.text().trim().to_string();
            if !local.is_empty() {
                out.push(TsImportEntry {
                    source: source.to_string(),
                    exported: "*".to_string(),
                    local,
                    is_type_only: false,
                    is_side_effect: false,
                });
            }
        }
        "object_pattern" => {
            for child in lhs.children() {
                collect_cjs_object_prop(&child, source, out);
            }
        }
        _ => {}
    }
}

fn collect_cjs_object_prop(
    child: &Node<'_, StrDoc<BracesLang>>,
    source: &str,
    out: &mut Vec<TsImportEntry>,
) {
    match child.kind().as_ref() {
        "shorthand_property_identifier_pattern" => {
            push_cjs_entry(source, child.text().trim(), child.text().trim(), out);
        }
        "object_assignment_pattern" => {
            if let Some(left) = child.field("left") {
                let name = left.text();
                push_cjs_entry(source, name.trim(), name.trim(), out);
            }
        }
        "pair_pattern" => collect_cjs_pair_prop(child, source, out),
        _ => {}
    }
}

fn collect_cjs_pair_prop(
    child: &Node<'_, StrDoc<BracesLang>>,
    source: &str,
    out: &mut Vec<TsImportEntry>,
) {
    let (Some(k), Some(v)) = (child.field("key"), child.field("value")) else {
        return;
    };
    let orig = k.text().trim().trim_matches(['"', '\'']).to_string();
    let target = if v.kind() == "assignment_pattern" {
        v.field("left").unwrap_or(v)
    } else {
        v
    };
    if target.kind() == "identifier" {
        push_cjs_entry(source, &orig, target.text().trim(), out);
    }
}

fn push_cjs_entry(source: &str, exported: &str, local: &str, out: &mut Vec<TsImportEntry>) {
    if !exported.is_empty() && !local.is_empty() {
        out.push(TsImportEntry {
            source: source.to_string(),
            exported: exported.to_string(),
            local: local.to_string(),
            is_type_only: false,
            is_side_effect: false,
        });
    }
}

fn unquote_ts_string(raw: &str) -> String {
    raw.trim().trim_matches(['"', '\'', '`']).trim().to_string()
}
