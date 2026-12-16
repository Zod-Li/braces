use std::collections::BTreeSet;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::SymbolKind;
use braces_syntax::{BracesLang, has_jvm_modifier_any};

use super::ClassifiedSym;
use super::deprecation::has_entrypoint_marker;

pub(super) fn collect_js_ts_named_exports(
    root: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if !matches!(lang, BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript) {
        return out;
    }
    for node in root.children().filter(|c| c.kind() == "export_statement") {
        if node.field("source").is_none() {
            collect_export_stmt_names(&node, &mut out);
        }
    }
    out
}

fn collect_export_stmt_names(node: &Node<'_, StrDoc<BracesLang>>, out: &mut BTreeSet<String>) {
    for spec in node.dfs().filter(|n| n.kind() == "export_specifier") {
        if let Some(local) = spec.field("name") {
            let clean = local.text().trim().to_string();
            if !clean.is_empty() {
                out.insert(clean);
            }
        }
    }
    if node.text().trim_start().starts_with("export default ")
        && let Some(val) = node.field("value")
        && val.kind() == "identifier"
    {
        out.insert(val.text().trim().to_string());
    }
}

pub(super) fn collect_python_all_exports(
    root: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Option<BTreeSet<String>> {
    if lang != BracesLang::Python {
        return None;
    }
    for stmt in root.children().filter(|c| c.kind() == "expression_statement") {
        let Some(assign) = stmt.children().find(|c| c.kind() == "assignment") else {
            continue;
        };
        if assign.field("left").map(|n| n.text().trim().to_string()).as_deref() != Some("__all__") {
            continue;
        }
        let Some(rhs) = assign.field("right") else {
            continue;
        };
        let mut names = BTreeSet::new();
        for lit in rhs.dfs().filter(|n| n.kind() == "string") {
            let clean = lit.text().trim().trim_matches(['"', '\'']).trim().to_string();
            if !clean.is_empty() {
                names.insert(clean);
            }
        }
        return Some(names);
    }
    None
}

pub(super) fn classify_python_symbol(
    node: &Node<'_, StrDoc<BracesLang>>,
    enclosing_owner: Option<&str>,
) -> Option<ClassifiedSym> {
    let kind = match node.kind().as_ref() {
        "function_definition" if enclosing_owner.is_some() => SymbolKind::Method,
        "function_definition" => SymbolKind::Function,
        "class_definition" if is_python_protocol_or_abc(node) => SymbolKind::TraitOrInterface,
        "class_definition" => SymbolKind::Type,
        _ => return None,
    };
    let name = node.field("name")?.text().trim().to_string();
    if name.is_empty() {
        return None;
    }
    let is_public = !name.starts_with('_');
    let is_entry = name == "main" || has_entrypoint_marker(node);
    let owner_type = (kind == SymbolKind::Method)
        .then(|| enclosing_owner.map(ToString::to_string))
        .flatten();
    Some(ClassifiedSym {
        name,
        kind,
        is_public,
        is_entry,
        owner_type,
    })
}

fn is_python_protocol_or_abc(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(supers) = node.field("superclasses") else {
        return false;
    };
    supers.dfs().any(|n| {
        n.kind() == "identifier"
            && matches!(n.text().trim(), "Protocol" | "ABC" | "ABCMeta")
    })
}

pub(super) fn classify_go_symbol(node: &Node<'_, StrDoc<BracesLang>>) -> Option<ClassifiedSym> {
    let kind = match node.kind().as_ref() {
        "function_declaration" => SymbolKind::Function,
        "method_declaration" => SymbolKind::Method,
        "type_spec" if node.field("type").is_some_and(|t| t.kind() == "interface_type") => {
            SymbolKind::TraitOrInterface
        }
        "type_spec" => SymbolKind::Type,
        "const_spec" | "var_spec" => SymbolKind::Constant,
        _ => return None,
    };
    let name = node.field("name")?.text().trim().to_string();
    if name.is_empty() {
        return None;
    }
    let is_public = name.chars().next().is_some_and(char::is_uppercase);
    let is_entry = name == "main" || name == "init";
    let owner_type = (kind == SymbolKind::Method)
        .then(|| extract_go_receiver_owner(node))
        .flatten();
    Some(ClassifiedSym {
        name,
        kind,
        is_public,
        is_entry,
        owner_type,
    })
}

fn extract_go_receiver_owner(node: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    let recv = node.field("receiver")?;
    for param in recv.children().filter(|c| c.kind() == "parameter_declaration") {
        if let Some(ty) = param.field("type") {
            let clean = braces_ir::peel_receiver_base_type(&ty.text());
            if !clean.is_empty() {
                return Some(clean);
            }
        }
    }
    None
}

pub(super) fn extract_kotlin_receiver_owner(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Option<String> {
    if lang != BracesLang::Kotlin || node.kind() != "function_declaration" {
        return None;
    }
    let recv = node.children().find(|c| c.kind() == "receiver_type")?;
    let clean = braces_ir::peel_receiver_base_type(recv.text().trim().trim_end_matches('?'));
    (!clean.is_empty()).then_some(clean)
}

pub(super) fn classify_jvm_symbol(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    enclosing_owner: Option<&str>,
) -> Option<ClassifiedSym> {
    let ext_owner = extract_kotlin_receiver_owner(node, lang);
    let eff_owner = ext_owner.as_deref().or(enclosing_owner);
    let kind = jvm_symbol_kind(node, lang, eff_owner)?;
    let name = extract_jvm_sym_name(node)?;
    let is_public = is_jvm_sym_public(node, lang);
    let is_entry = name == "main" || has_entrypoint_marker(node);
    let owner_type = (kind == SymbolKind::Method)
        .then(|| eff_owner.map(ToString::to_string))
        .flatten();
    Some(ClassifiedSym {
        name,
        kind,
        is_public,
        is_entry,
        owner_type,
    })
}

fn jvm_symbol_kind(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    enclosing_owner: Option<&str>,
) -> Option<SymbolKind> {
    match node.kind().as_ref() {
        "method_declaration" => Some(SymbolKind::Method),
        "function_declaration" if enclosing_owner.is_some() => Some(SymbolKind::Method),
        "function_declaration" => Some(SymbolKind::Function),
        "class_declaration"
            if lang == BracesLang::Kotlin
                && node
                    .children()
                    .any(|c| !c.is_named() && c.text().trim() == "interface") =>
        {
            Some(SymbolKind::TraitOrInterface)
        }
        "class_declaration" | "record_declaration" | "enum_declaration" | "object_declaration" => {
            Some(SymbolKind::Type)
        }
        "interface_declaration" | "annotation_type_declaration" => {
            Some(SymbolKind::TraitOrInterface)
        }
        _ => None,
    }
}

fn extract_jvm_sym_name(node: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    let name = node
        .field("name")
        .or_else(|| {
            node.children()
                .find(|c| matches!(c.kind().as_ref(), "type_identifier" | "simple_identifier"))
        })?
        .text()
        .trim()
        .to_string();
    (!name.is_empty()).then_some(name)
}

fn is_jvm_sym_public(node: &Node<'_, StrDoc<BracesLang>>, lang: BracesLang) -> bool {
    match lang {
        BracesLang::Java => {
            let in_interface = node.parent().is_some_and(|p| {
                matches!(p.kind().as_ref(), "interface_body" | "annotation_type_body")
            });
            if in_interface {
                !has_jvm_modifier_any(node, &["private"])
            } else {
                has_jvm_modifier_any(node, &["public"])
            }
        }
        BracesLang::Kotlin => !has_jvm_modifier_any(node, &["private", "protected", "internal"]),
        _ => false,
    }
}

pub(super) fn classify_js_ts_symbol(
    node: &Node<'_, StrDoc<BracesLang>>,
    enclosing_owner: Option<&str>,
    js_named_exports: &BTreeSet<String>,
) -> Option<ClassifiedSym> {
    let kind = js_ts_symbol_kind(node, enclosing_owner)?;
    let name = node.field("name")?.text().trim().to_string();
    if name.is_empty() {
        return None;
    }
    let is_public = if kind == SymbolKind::Method {
        is_js_ts_method_public(node, &name)
    } else {
        is_js_ts_exported(node, &name, js_named_exports)
    };
    if !is_public && kind == SymbolKind::Constant {
        return None;
    }
    let owner_type = (kind == SymbolKind::Method)
        .then(|| enclosing_owner.map(ToString::to_string))
        .flatten();
    Some(ClassifiedSym {
        is_entry: name == "main",
        name,
        kind,
        is_public,
        owner_type,
    })
}

fn js_ts_symbol_kind(
    node: &Node<'_, StrDoc<BracesLang>>,
    enclosing_owner: Option<&str>,
) -> Option<SymbolKind> {
    match node.kind().as_ref() {
        "function_declaration" => Some(SymbolKind::Function),
        "method_definition" | "abstract_method_signature" if enclosing_owner.is_some() => {
            Some(SymbolKind::Method)
        }
        "class_declaration"
        | "abstract_class_declaration"
        | "type_alias_declaration"
        | "enum_declaration" => Some(SymbolKind::Type),
        "interface_declaration" => Some(SymbolKind::TraitOrInterface),
        "variable_declarator"
            if is_module_level_js_ts_var(node)
                && braces_syntax::extract_ts_commonjs_require(node).is_empty() =>
        {
            let is_fn_val = node.field("value").is_some_and(|v| {
                matches!(v.kind().as_ref(), "arrow_function" | "function_expression")
            });
            if is_fn_val {
                Some(SymbolKind::Function)
            } else {
                Some(SymbolKind::Constant)
            }
        }
        _ => None,
    }
}

fn is_module_level_js_ts_var(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(decl) = node.parent() else {
        return false;
    };
    if !matches!(decl.kind().as_ref(), "lexical_declaration" | "variable_declaration") {
        return false;
    }
    let Some(container) = decl.parent() else {
        return false;
    };
    match container.kind().as_ref() {
        "program" => true,
        "export_statement" => container.parent().is_some_and(|p| p.kind() == "program"),
        _ => false,
    }
}

fn is_js_ts_method_public(node: &Node<'_, StrDoc<BracesLang>>, name: &str) -> bool {
    if name.starts_with(['_', '#']) || name == "constructor" {
        return false;
    }
    !node.children().any(|c| {
        c.kind() == "accessibility_modifier" && matches!(c.text().trim(), "private" | "protected")
    })
}

fn is_js_ts_exported(
    node: &Node<'_, StrDoc<BracesLang>>,
    name: &str,
    js_named_exports: &BTreeSet<String>,
) -> bool {
    if node.parent().is_some_and(|p| p.kind() == "export_statement") {
        return true;
    }
    if node.kind() == "variable_declarator"
        && node
            .parent()
            .and_then(|p| p.parent())
            .is_some_and(|gp| gp.kind() == "export_statement")
    {
        return true;
    }
    js_named_exports.contains(name)
}
