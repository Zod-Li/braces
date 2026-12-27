use std::collections::BTreeMap;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;
use crate::expr_infer::infer_expr_type;

use super::span::ActiveSpan;

/// Single explicitly-annotated or literal-inferred local variable/parameter binding.
#[derive(Debug, Clone)]
pub(crate) struct BindingEntry {
    pub name: String,
    pub ty: Option<String>,
    pub span: ActiveSpan,
    pub hoist_to_parent: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct SigMaps<'a> {
    pub fns: &'a BTreeMap<String, String>,
    pub methods: &'a BTreeMap<(String, String), String>,
}

/// Extracts direct parameter/variable bindings for a single AST node into `out` (single-pass O(N)).
pub(crate) fn collect_node_bindings(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    scope_end: usize,
    sigs: SigMaps<'_>,
    out: &mut Vec<BindingEntry>,
) {
    match node.kind().as_ref() {
        "parameter"
        | "typed_parameter"
        | "typed_default_parameter"
        | "required_parameter"
        | "optional_parameter"
        | "formal_parameter"
        | "parameter_declaration"
        | "enhanced_for_statement" => {
            if let Some(b) = extract_param_binding(node, scope_end) {
                out.push(b);
            }
        }
        "local_variable_declaration" => {
            let span = ActiveSpan::new(node.range().end, scope_end);
            collect_java_local_var(node, lang, span, sigs, out);
        }
        "field_declaration" => {
            let span = ActiveSpan::new(0, scope_end);
            collect_java_local_var(node, lang, span, sigs, out);
        }
        "property_declaration" => {
            if let Some(b) = extract_kotlin_property(node, lang, scope_end, sigs.fns) {
                out.push(b);
            }
        }
        "let_declaration"
        | "variable_declarator"
        | "lexical_declaration"
        | "short_var_declaration"
        | "var_spec"
        | "assignment"
            if lang != BracesLang::Java =>
        {
            if let Some(b) = extract_var_binding(node, lang, scope_end, sigs.fns) {
                out.push(b);
            }
        }
        _ => {}
    }
}

fn collect_java_local_var(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    span: ActiveSpan,
    sigs: SigMaps<'_>,
    out: &mut Vec<BindingEntry>,
) {
    let explicit_ty = node
        .field("type")
        .map(|t| clean_type(&t.text()))
        .filter(|s| !s.is_empty() && s != "var");
    for child in node.children() {
        if child.kind() != "variable_declarator" {
            continue;
        }
        let Some(name_node) = child.field("name") else {
            continue;
        };
        let Some(name) = clean_ident(&name_node.text()) else {
            continue;
        };
        let ty = explicit_ty.clone().or_else(|| {
            child
                .field("value")
                .and_then(|v| infer_java_rhs_type(&v, lang, sigs.fns, sigs.methods))
        });
        out.push(BindingEntry {
            name,
            ty,
            span,
            hoist_to_parent: false,
        });
    }
}

fn infer_java_rhs_type(
    rhs: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    fn_returns: &BTreeMap<String, String>,
    method_returns: &BTreeMap<(String, String), String>,
) -> Option<String> {
    if let Some(ty) = infer_expr_type(rhs, lang, fn_returns).and_then(|v| v.into_iter().next()) {
        return Some(ty);
    }
    if rhs.kind() == "method_invocation"
        && let Some(name_node) = rhs.field("name")
    {
        let m_name = name_node.text();
        let m = m_name.trim();
        if m == "valueOf"
            && let Some(obj) = rhs.field("object")
        {
            let obj_txt = obj.text();
            let owner = obj_txt.trim().rsplit('.').next().unwrap_or(obj_txt.trim());
            if matches!(
                owner,
                "Integer" | "Long" | "Double" | "Float" | "Short" | "Byte" | "Boolean" | "BigDecimal"
            ) {
                return Some(owner.to_string());
            }
        }
        if let Some(ret) = method_returns
            .iter()
            .find_map(|((_, k), ret)| (k == m).then(|| ret.clone()))
        {
            return Some(ret);
        }
    }
    None
}

fn extract_kotlin_property(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    scope_end: usize,
    fn_returns: &BTreeMap<String, String>,
) -> Option<BindingEntry> {
    let decl = node
        .children()
        .find(|c| c.kind() == "variable_declaration")?;
    let name_node = decl
        .children()
        .find(|c| is_ident_kind(c.kind().as_ref()))?;
    let name = clean_ident(&name_node.text())?;
    let explicit_ty = decl
        .children()
        .find(|c| matches!(c.kind().as_ref(), "user_type" | "nullable_type" | "type_identifier"))
        .map(|t| clean_type(&t.text()))
        .filter(|s| !s.is_empty());
    let rhs = node
        .children()
        .filter(|c| c.kind() != "variable_declaration" && c.kind() != "binding_pattern_kind")
        .last();
    let ty = explicit_ty.or_else(|| {
        rhs.and_then(|v| infer_expr_type(&v, lang, fn_returns)?.into_iter().next())
    });
    Some(BindingEntry {
        name,
        ty,
        span: ActiveSpan::new(node.range().end, scope_end),
        hoist_to_parent: false,
    })
}

fn extract_param_binding(
    node: &Node<'_, StrDoc<BracesLang>>,
    scope_end: usize,
) -> Option<BindingEntry> {
    let name_node = node
        .field("pattern")
        .or_else(|| node.field("name"))
        .or_else(|| node.children().find(|c| is_ident_kind(c.kind().as_ref())))?;
    let name = clean_ident(&name_node.text())?;
    let ty = node
        .field("type")
        .or_else(|| {
            node.children()
                .find(|c| matches!(c.kind().as_ref(), "user_type" | "nullable_type" | "type_identifier"))
        })
        .map(|t| clean_type(&t.text()))
        .filter(|s| !s.is_empty());
    let raw_param = node.text();
    let is_ts_ctor_prop = matches!(
        node.kind().as_ref(),
        "required_parameter" | "optional_parameter"
    ) && (raw_param.contains("private ")
        || raw_param.contains("public ")
        || raw_param.contains("protected ")
        || raw_param.contains("readonly "));
    Some(BindingEntry {
        name,
        ty,
        span: ActiveSpan::new(node.range().start, scope_end),
        hoist_to_parent: is_ts_ctor_prop,
    })
}

fn extract_var_binding(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    scope_end: usize,
    fn_returns: &BTreeMap<String, String>,
) -> Option<BindingEntry> {
    let lhs = node
        .field("pattern")
        .or_else(|| node.field("name"))
        .or_else(|| node.field("left"))?;
    let name = clean_ident(&lhs.text())?;
    let explicit_ty = node
        .field("type")
        .map(|t| clean_type(&t.text()))
        .filter(|s| !s.is_empty());
    let rhs = node
        .field("value")
        .or_else(|| node.field("right"))
        .or_else(|| node.field("initializer"));
    let inferred = explicit_ty.or_else(|| {
        rhs.and_then(|v| infer_expr_type(&v, lang, fn_returns)?.into_iter().next())
    });
    Some(BindingEntry {
        name,
        ty: inferred,
        span: ActiveSpan::new(node.range().end, scope_end),
        hoist_to_parent: false,
    })
}

fn is_ident_kind(kind: &str) -> bool {
    matches!(kind, "identifier" | "simple_identifier" | "property_identifier")
}

fn clean_ident(raw: &str) -> Option<String> {
    let t = raw
        .trim()
        .trim_start_matches("mut ")
        .trim_start_matches('&')
        .trim();
    (!t.is_empty() && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .then(|| t.to_string())
}

fn clean_type(raw: &str) -> String {
    raw.trim().trim_start_matches(':').trim().to_string()
}
