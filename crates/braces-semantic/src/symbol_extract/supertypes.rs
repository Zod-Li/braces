use std::collections::BTreeMap;

use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, Node};
use braces_ir::peel_receiver_base_type;
use braces_syntax::{BracesLang, is_non_comment_named};

/// Extracts direct supertype / interface / Go struct-embedding relationships per declared type.
/// Keys are subtype / outer-struct short names; values are deduplicated base / embedded type names.
#[must_use]
pub fn extract_type_supertypes(
    lang: BracesLang,
    root: &AstGrep<StrDoc<BracesLang>>,
) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for node in root.root().dfs() {
        match lang {
            BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => {
                collect_ts_supertypes(&node, &mut out);
            }
            BracesLang::Java => collect_java_supertypes(&node, &mut out),
            BracesLang::Kotlin => collect_kotlin_supertypes(&node, &mut out),
            BracesLang::Python => collect_python_supertypes(&node, &mut out),
            BracesLang::Go => collect_go_embedded_types(&node, &mut out),
            BracesLang::Rust => collect_rust_trait_impl_supertype(&node, &mut out),
            _ => {}
        }
    }
    out
}

fn push_supertype(out: &mut BTreeMap<String, Vec<String>>, sub: &str, raw_base: &str) {
    let sub_clean = sub.trim();
    let base_clean = peel_receiver_base_type(raw_base);
    if sub_clean.is_empty()
        || base_clean.is_empty()
        || base_clean == sub_clean
        || matches!(base_clean.as_str(), "object" | "Generic" | "Object" | "Any")
    {
        return;
    }
    let entry = out.entry(sub_clean.to_string()).or_default();
    if !entry.iter().any(|b| b == &base_clean) {
        entry.push(base_clean);
    }
}

fn collect_ts_supertypes(
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut BTreeMap<String, Vec<String>>,
) {
    if !matches!(
        node.kind().as_ref(),
        "class_declaration" | "abstract_class_declaration" | "interface_declaration"
    ) {
        return;
    }
    let Some(name) = node.field("name").map(|n| n.text().trim().to_string()) else {
        return;
    };
    for child in node.children() {
        match child.kind().as_ref() {
            "class_heritage" => collect_ts_heritage(&name, &child, out),
            "extends_type_clause" => {
                for base in child.children().filter(is_non_comment_named) {
                    push_supertype(out, &name, &base.text());
                }
            }
            _ => {}
        }
    }
}

fn collect_ts_heritage(
    sub_name: &str,
    heritage: &Node<'_, StrDoc<BracesLang>>,
    out: &mut BTreeMap<String, Vec<String>>,
) {
    for clause in heritage.children() {
        match clause.kind().as_ref() {
            "extends_clause" => {
                if let Some(val) = clause.field("value") {
                    push_supertype(out, sub_name, &val.text());
                } else if let Some(first) = clause.children().find(is_non_comment_named) {
                    push_supertype(out, sub_name, &first.text());
                }
            }
            "implements_clause" => {
                for base in clause.children().filter(is_non_comment_named) {
                    push_supertype(out, sub_name, &base.text());
                }
            }
            _ => {}
        }
    }
}

fn collect_java_supertypes(
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut BTreeMap<String, Vec<String>>,
) {
    if !matches!(
        node.kind().as_ref(),
        "class_declaration" | "interface_declaration" | "enum_declaration" | "record_declaration"
    ) {
        return;
    }
    let Some(name) = node.field("name").map(|n| n.text().trim().to_string()) else {
        return;
    };
    if let Some(sup) = node.field("superclass") {
        collect_java_type_clause(&name, &sup, out);
    }
    if let Some(ifaces) = node.field("interfaces") {
        collect_java_type_clause(&name, &ifaces, out);
    }
    for ext in node.children().filter(|c| c.kind() == "extends_interfaces") {
        collect_java_type_clause(&name, &ext, out);
    }
}

fn collect_java_type_clause(
    sub_name: &str,
    clause: &Node<'_, StrDoc<BracesLang>>,
    out: &mut BTreeMap<String, Vec<String>>,
) {
    for child in clause.children().filter(is_non_comment_named) {
        if child.kind() == "type_list" {
            for ty in child.children().filter(is_non_comment_named) {
                push_supertype(out, sub_name, &ty.text());
            }
        } else {
            push_supertype(out, sub_name, &child.text());
        }
    }
}

fn collect_kotlin_supertypes(
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut BTreeMap<String, Vec<String>>,
) {
    let kind = node.kind();
    let name = if kind == "companion_object" {
        node.ancestors()
            .find(|a| a.kind() == "class_declaration")
            .and_then(|cls| {
                cls.children()
                    .find(|c| matches!(c.kind().as_ref(), "type_identifier" | "simple_identifier"))
                    .map(|n| n.text().trim().to_string())
            })
    } else if matches!(kind.as_ref(), "class_declaration" | "object_declaration") {
        node.children()
            .find(|c| matches!(c.kind().as_ref(), "type_identifier" | "simple_identifier"))
            .map(|n| n.text().trim().to_string())
    } else {
        None
    };
    let Some(name) = name.filter(|s| !s.is_empty()) else {
        return;
    };
    for spec in node.children().filter(|c| c.kind() == "delegation_specifier") {
        if let Some(base) = extract_kotlin_delegation_base(&spec) {
            push_supertype(out, &name, &base);
        }
    }
}

fn extract_kotlin_delegation_base(spec: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    for child in spec.children().filter(is_non_comment_named) {
        match child.kind().as_ref() {
            "user_type" => return Some(child.text().trim().to_string()),
            "constructor_invocation" | "explicit_delegation" => {
                if let Some(ut) = child.children().find(|c| c.kind() == "user_type") {
                    return Some(ut.text().trim().to_string());
                }
            }
            _ => {}
        }
    }
    None
}

fn collect_python_supertypes(
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut BTreeMap<String, Vec<String>>,
) {
    if node.kind() != "class_definition" {
        return;
    }
    let (Some(name_node), Some(supers)) = (node.field("name"), node.field("superclasses")) else {
        return;
    };
    let name = name_node.text().trim().to_string();
    for arg in supers.children().filter(is_non_comment_named) {
        if arg.kind() == "keyword_argument" {
            continue;
        }
        let target = if arg.kind() == "subscript" {
            arg.field("value").unwrap_or(arg)
        } else {
            arg
        };
        if matches!(target.kind().as_ref(), "identifier" | "attribute") {
            push_supertype(out, &name, &target.text());
        }
    }
}

const GO_PREDECLARED_NON_INTERFACE_TYPES: &[&str] = &[
    "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64",
    "uintptr", "float32", "float64", "complex64", "complex128", "string", "bool", "byte", "rune",
    "any", "comparable",
];

fn collect_go_embedded_types(
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut BTreeMap<String, Vec<String>>,
) {
    if node.kind() != "type_spec" {
        return;
    }
    let (Some(name_n), Some(ty)) = (node.field("name"), node.field("type")) else {
        return;
    };
    let name = name_n.text().trim().to_string();
    match ty.kind().as_ref() {
        "struct_type" => collect_go_struct_embeds(&ty, &name, out),
        "interface_type" => collect_go_interface_embeds(&ty, &name, out),
        _ => {}
    }
}

fn collect_go_struct_embeds(
    ty: &Node<'_, StrDoc<BracesLang>>,
    name: &str,
    out: &mut BTreeMap<String, Vec<String>>,
) {
    let Some(list) = ty.children().find(|c| c.kind() == "field_declaration_list") else {
        return;
    };
    for decl in list.children().filter(|c| c.kind() == "field_declaration") {
        if decl.field("name").is_none()
            && let Some(ft) = decl.field("type")
        {
            push_supertype(out, name, &ft.text());
        }
    }
}

fn collect_go_interface_embeds(
    ty: &Node<'_, StrDoc<BracesLang>>,
    name: &str,
    out: &mut BTreeMap<String, Vec<String>>,
) {
    for elem in ty.children().filter(|c| c.kind() == "type_elem") {
        if let Some(base) = extract_go_embedded_interface_elem(&elem) {
            push_supertype(out, name, &base);
        }
    }
}

fn extract_go_embedded_interface_elem(elem: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    if elem
        .children()
        .any(|c| !c.is_named() && c.text().trim() == "|")
    {
        return None;
    }
    let inner = peel_go_single_elem_type(elem)?;
    let base = unwrap_go_interface_target(inner)?;
    let raw = base.text().trim().to_string();
    if base.kind() == "type_identifier" && GO_PREDECLARED_NON_INTERFACE_TYPES.contains(&raw.as_str())
    {
        return None;
    }
    (!raw.is_empty()).then_some(raw)
}

fn peel_go_single_elem_type<'a>(
    elem: &Node<'a, StrDoc<BracesLang>>,
) -> Option<Node<'a, StrDoc<BracesLang>>> {
    let mut iter = elem
        .children()
        .filter(is_non_comment_named);
    let mut inner = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    while inner.kind() == "parenthesized_type" {
        let next = inner
            .children()
            .find(is_non_comment_named)?;
        inner = next;
    }
    Some(inner)
}

fn unwrap_go_interface_target(
    inner: Node<'_, StrDoc<BracesLang>>,
) -> Option<Node<'_, StrDoc<BracesLang>>> {
    match inner.kind().as_ref() {
        "type_identifier" | "qualified_type" => Some(inner),
        "generic_type" => {
            let base_ty = inner.field("type")?;
            matches!(base_ty.kind().as_ref(), "type_identifier" | "qualified_type")
                .then_some(base_ty)
        }
        _ => None,
    }
}

fn collect_rust_trait_impl_supertype(
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut BTreeMap<String, Vec<String>>,
) {
    if node.kind() != "impl_item" {
        return;
    }
    if let (Some(tr), Some(ty)) = (node.field("trait"), node.field("type")) {
        let sub = peel_receiver_base_type(&ty.text());
        push_supertype(out, &sub, &tr.text());
    }
}
