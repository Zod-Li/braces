use std::collections::BTreeMap;

use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, Node};
use braces_ir::{AlgebraicDeclaration, ContractField, NewtypeFacts, to_canonical_snake_case};
use braces_syntax::BracesLang;

use crate::jvm_decl::{collect_java_decl, collect_kotlin_decl};
use crate::newtype_extract::{collect_lang_newtypes, unwrap_newtype_with_map};
use crate::py_decl::{
    detect_python_ast_refinement, extract_py_plain_string_raw, merge_refinement_priority,
};
use crate::sql_decl::extract_sql_declarations_with_errors;
use crate::ts_decl::collect_ts_file_decls;
use crate::type_norm::{NormalizedFieldType, normalize_type_rich};
use crate::wire_attrs::{
    apply_serde_rename_all, extract_python_field_alias, extract_rust_serde_attr_value,
    go_json_or_field_name, is_python_field_excluded, rust_field_is_serde_skipped,
};

/// Extracts record/enum declarations, fail-closed parse errors, and per-file [`NewtypeFacts`].
#[must_use]
pub fn extract_declarations_and_newtypes(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    root: &AstGrep<StrDoc<BracesLang>>,
) -> (Vec<AlgebraicDeclaration>, Vec<String>, BTreeMap<String, NewtypeFacts>) {
    if lang == BracesLang::Sql {
        let (decls, errs) = extract_sql_declarations_with_errors(rel_path, source);
        return (decls, errs, BTreeMap::new());
    }
    let newtypes = collect_lang_newtypes(lang, root);
    let mut out = Vec::new();
    if matches!(lang, BracesLang::TypeScript | BracesLang::Tsx) {
        let _ = collect_ts_file_decls(rel_path, &root.root(), &newtypes, &mut out);
        return (out, Vec::new(), newtypes);
    }
    for node in root.root().dfs() {
        dispatch_lang_decl(rel_path, lang, &node, &newtypes, &mut out);
    }
    (out, Vec::new(), newtypes)
}

fn dispatch_lang_decl(
    rel_path: &str,
    lang: BracesLang,
    node: &Node<'_, StrDoc<BracesLang>>,
    newtypes: &BTreeMap<String, NewtypeFacts>,
    out: &mut Vec<AlgebraicDeclaration>,
) {
    match lang {
        BracesLang::Rust => collect_rust_decl(rel_path, node, newtypes, out),
        BracesLang::Java => collect_java_decl(rel_path, node, newtypes, out),
        BracesLang::Kotlin => collect_kotlin_decl(rel_path, node, newtypes, out),
        BracesLang::Python => collect_python_decl(rel_path, node, newtypes, out),
        BracesLang::Go => collect_go_decl(rel_path, node, newtypes, out),
        _ => {}
    }
}

fn collect_rust_decl(
    rel_path: &str,
    node: &Node<'_, StrDoc<BracesLang>>,
    newtypes: &BTreeMap<String, NewtypeFacts>,
    out: &mut Vec<AlgebraicDeclaration>,
) {
    match node.kind().as_ref() {
        "struct_item" => {
            if let Some(name) = node.field("name").map(|n| n.text().trim().to_string()) {
                let fields = extract_rust_struct_fields(node, newtypes);
                if !fields.is_empty() {
                    out.push(AlgebraicDeclaration::Record {
                        name,
                        lang: "rust".to_string(),
                        file_path: rel_path.to_string(),
                        line: node_line(node),
                        fields,
                    });
                }
            }
        }
        "enum_item" => {
            if let Some(name) = node.field("name").map(|n| n.text().trim().to_string()) {
                out.push(AlgebraicDeclaration::Enum {
                    name,
                    lang: "rust".to_string(),
                    file_path: rel_path.to_string(),
                    line: node_line(node),
                    variants: extract_rust_enum_variants(node),
                });
            }
        }
        _ => {}
    }
}

fn extract_rust_struct_fields(
    node: &Node<'_, StrDoc<BracesLang>>,
    newtypes: &BTreeMap<String, NewtypeFacts>,
) -> Vec<ContractField> {
    let Some(body) = node.field("body") else {
        return Vec::new();
    };
    let rename_all = extract_rust_serde_attr_value(node, "rename_all");
    let mut fields = Vec::new();
    for child in body.children().filter(|c| c.kind() == "field_declaration") {
        if rust_field_is_serde_skipped(&child) {
            continue;
        }
        if let (Some(n), Some(t)) = (child.field("name"), child.field("type")) {
            let ident = n.text().trim().to_string();
            let wire_name = extract_rust_serde_attr_value(&child, "rename")
                .unwrap_or_else(|| apply_serde_rename_all(&ident, rename_all.as_deref()));
            let norm = resolve_newtype_norm("rust", t.text().trim(), &wire_name, newtypes);
            fields.push(field_from_norm(wire_name, norm));
        }
    }
    fields
}

fn extract_rust_enum_variants(node: &Node<'_, StrDoc<BracesLang>>) -> Vec<String> {
    let Some(body) = node.field("body") else {
        return Vec::new();
    };
    let rename_all = extract_rust_serde_attr_value(node, "rename_all");
    body.children()
        .filter(|c| c.kind() == "enum_variant" && !rust_field_is_serde_skipped(c))
        .filter_map(|v| {
            let ident = v.field("name")?.text().trim().to_string();
            let wire_name = extract_rust_serde_attr_value(&v, "rename")
                .unwrap_or_else(|| apply_serde_rename_all(&ident, rename_all.as_deref()));
            Some(wire_name)
        })
        .collect()
}

fn collect_python_decl(
    rel_path: &str,
    node: &Node<'_, StrDoc<BracesLang>>,
    newtypes: &BTreeMap<String, NewtypeFacts>,
    out: &mut Vec<AlgebraicDeclaration>,
) {
    if node.kind() != "class_definition" {
        return;
    }
    let (Some(name), Some(body)) = (
        node.field("name").map(|n| n.text().trim().to_string()),
        node.field("body"),
    ) else {
        return;
    };
    let is_enum = node.field("superclasses").is_some_and(|s| s.text().contains("Enum"));
    if is_enum {
        out.push(AlgebraicDeclaration::Enum {
            name,
            lang: "python".to_string(),
            file_path: rel_path.to_string(),
            line: node_line(node),
            variants: extract_python_enum_variants(&body),
        });
    } else {
        out.push(AlgebraicDeclaration::Record {
            name,
            lang: "python".to_string(),
            file_path: rel_path.to_string(),
            line: node_line(node),
            fields: extract_python_class_fields(&body, newtypes),
        });
    }
}

fn extract_python_enum_variants(body: &Node<'_, StrDoc<BracesLang>>) -> Vec<String> {
    let mut variants = Vec::new();
    for stmt in body.children().filter(|s| s.kind() == "expression_statement") {
        if let Some(assign) = stmt.children().find(|c| c.kind() == "assignment")
            && let Some(left) = assign.field("left")
        {
            let name = left.text().trim().to_string();
            if name.starts_with('_') {
                continue;
            }
            let wire = assign
                .field("right")
                .and_then(|rhs| extract_py_enum_string_literal(&rhs));
            variants.push(wire.unwrap_or(name));
        }
    }
    variants
}

fn extract_py_enum_string_literal(node: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    extract_py_plain_string_raw(node)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn extract_python_class_fields(
    body: &Node<'_, StrDoc<BracesLang>>,
    newtypes: &BTreeMap<String, NewtypeFacts>,
) -> Vec<ContractField> {
    let mut fields = Vec::new();
    for stmt in body.children().filter(|s| s.kind() == "expression_statement") {
        if let Some(assign) = stmt.children().find(|c| c.kind() == "assignment")
            && let (Some(left), Some(ty)) = (assign.field("left"), assign.field("type"))
        {
            let raw_ty = ty.text();
            if raw_ty.trim().starts_with("ClassVar[") || is_python_field_excluded(&assign) {
                continue;
            }
            let ident = left.text().trim().to_string();
            let wire_name = extract_python_field_alias(&assign).unwrap_or(ident);
            let mut norm = resolve_newtype_norm("python", raw_ty.trim(), &wire_name, newtypes);
            let ast_ref = detect_python_ast_refinement(&ty, assign.field("right").as_ref());
            norm.refinement = merge_refinement_priority(norm.refinement, ast_ref);
            fields.push(field_from_norm(wire_name, norm));
        }
    }
    fields
}

fn collect_go_decl(
    rel_path: &str,
    node: &Node<'_, StrDoc<BracesLang>>,
    newtypes: &BTreeMap<String, NewtypeFacts>,
    out: &mut Vec<AlgebraicDeclaration>,
) {
    if node.kind() != "type_spec" {
        return;
    }
    let (Some(name), Some(ty)) = (
        node.field("name").map(|n| n.text().trim().to_string()),
        node.field("type"),
    ) else {
        return;
    };
    if ty.kind() != "struct_type" {
        return;
    }
    let Some(list) = ty.children().find(|c| c.kind() == "field_declaration_list") else {
        return;
    };
    let mut fields = Vec::new();
    for decl in list.children().filter(|c| c.kind() == "field_declaration") {
        let Some(ft) = decl.field("type") else {
            continue;
        };
        let ft_txt = ft.text();
        let names = collect_go_field_identifiers(&decl);
        for field_ident in names {
            if !field_ident.chars().next().is_some_and(char::is_uppercase) {
                continue;
            }
            let Some(wire_name) = go_json_or_field_name(&decl, &field_ident) else {
                continue;
            };
            let norm = resolve_newtype_norm("go", ft_txt.trim(), &wire_name, newtypes);
            fields.push(field_from_norm(wire_name, norm));
        }
    }
    out.push(AlgebraicDeclaration::Record {
        name,
        lang: "go".to_string(),
        file_path: rel_path.to_string(),
        line: node_line(node),
        fields,
    });
}

fn collect_go_field_identifiers(decl: &Node<'_, StrDoc<BracesLang>>) -> Vec<String> {
    let mut names: Vec<String> = decl
        .children()
        .filter(|c| c.kind() == "field_identifier")
        .map(|c| c.text().trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if names.is_empty()
        && let Some(n) = decl.field("name")
    {
        let fallback = n.text().trim().to_string();
        if !fallback.is_empty() {
            names.push(fallback);
        }
    }
    names
}

pub(crate) fn resolve_newtype_norm(
    lang: &str,
    raw_ty: &str,
    field_name: &str,
    newtypes: &BTreeMap<String, NewtypeFacts>,
) -> NormalizedFieldType {
    let norm = normalize_type_rich(lang, raw_ty, field_name);
    unwrap_newtype_with_map(lang, field_name, norm, newtypes)
}

pub(crate) fn field_from_norm(orig: String, norm: NormalizedFieldType) -> ContractField {
    ContractField {
        canonical_name: to_canonical_snake_case(&orig),
        ty: norm.ty,
        original_name: orig,
        numeric_meta: norm.numeric_meta,
        refinement: norm.refinement,
    }
}

pub(crate) fn node_line(node: &Node<'_, StrDoc<BracesLang>>) -> u32 {
    u32::try_from(node.start_pos().line() + 1).unwrap_or(u32::MAX)
}
