use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, Node};
use braces_ir::{AlgebraicDeclaration, ContractField, to_canonical_snake_case};
use braces_syntax::BracesLang;
use sqlparser::ast::{ColumnOption, Statement};
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;

use crate::type_norm::{normalize_sql_type, normalize_type_str};

/// Extracts record and enum declarations from source text in any supported contract language.
#[must_use]
pub fn extract_declarations(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    root: &AstGrep<StrDoc<BracesLang>>,
) -> Vec<AlgebraicDeclaration> {
    if lang == BracesLang::Sql {
        return extract_sql_declarations(rel_path, source);
    }
    let mut out = Vec::new();
    for node in root.root().dfs() {
        match lang {
            BracesLang::Rust => collect_rust_decl(rel_path, &node, &mut out),
            BracesLang::Java => collect_java_decl(rel_path, &node, &mut out),
            BracesLang::Python => collect_python_decl(rel_path, &node, &mut out),
            BracesLang::Go => collect_go_decl(rel_path, &node, &mut out),
            BracesLang::TypeScript | BracesLang::Tsx => collect_ts_decl(rel_path, &node, &mut out),
            _ => {}
        }
    }
    out
}

fn extract_sql_declarations(rel_path: &str, source: &str) -> Vec<AlgebraicDeclaration> {
    let dialect = PostgreSqlDialect {};
    let Ok(stmts) = Parser::parse_sql(&dialect, source) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for stmt in stmts {
        if let Statement::CreateTable(ct) = stmt {
            let table_name = ct
                .name
                .0
                .last()
                .map_or_else(|| ct.name.to_string(), ToString::to_string)
                .trim_matches('"')
                .to_string();
            let fields = ct
                .columns
                .iter()
                .map(|col| {
                    let not_null = col.options.iter().any(|opt| {
                        matches!(
                            opt.option,
                            ColumnOption::NotNull | ColumnOption::PrimaryKey(_)
                        )
                    });
                    let orig = col.name.value.clone();
                    ContractField {
                        canonical_name: to_canonical_snake_case(&orig),
                        ty: normalize_sql_type(&col.data_type, not_null, &orig),
                        original_name: orig,
                    }
                })
                .collect();
            out.push(AlgebraicDeclaration::Record {
                name: table_name,
                lang: "sql".to_string(),
                file_path: rel_path.to_string(),
                line: 1,
                fields,
            });
        }
    }
    out
}

fn collect_rust_decl(
    rel_path: &str,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<AlgebraicDeclaration>,
) {
    match node.kind().as_ref() {
        "struct_item" => {
            if let Some(name) = node.field("name").map(|n| n.text().trim().to_string()) {
                let fields = extract_rust_struct_fields(node);
                out.push(AlgebraicDeclaration::Record {
                    name,
                    lang: "rust".to_string(),
                    file_path: rel_path.to_string(),
                    line: node_line(node),
                    fields,
                });
            }
        }
        "enum_item" => {
            if let Some(name) = node.field("name").map(|n| n.text().trim().to_string()) {
                let variants = extract_rust_enum_variants(node);
                out.push(AlgebraicDeclaration::Enum {
                    name,
                    lang: "rust".to_string(),
                    file_path: rel_path.to_string(),
                    line: node_line(node),
                    variants,
                });
            }
        }
        _ => {}
    }
}

fn extract_rust_struct_fields(node: &Node<'_, StrDoc<BracesLang>>) -> Vec<ContractField> {
    let Some(body) = node.field("body") else {
        return Vec::new();
    };
    let mut fields = Vec::new();
    for child in body.children() {
        if child.kind() == "field_declaration"
            && let (Some(n), Some(t)) = (child.field("name"), child.field("type"))
        {
            let orig = n.text().trim().to_string();
            fields.push(ContractField {
                canonical_name: to_canonical_snake_case(&orig),
                ty: normalize_type_str("rust", &t.text(), &orig),
                original_name: orig,
            });
        }
    }
    fields
}

fn extract_rust_enum_variants(node: &Node<'_, StrDoc<BracesLang>>) -> Vec<String> {
    let Some(body) = node.field("body") else {
        return Vec::new();
    };
    body.children()
        .filter(|c| c.kind() == "enum_variant")
        .filter_map(|v| v.field("name").map(|n| n.text().trim().to_string()))
        .collect()
}

fn collect_java_decl(
    rel_path: &str,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<AlgebraicDeclaration>,
) {
    match node.kind().as_ref() {
        "record_declaration" => {
            if let Some(name) = node.field("name").map(|n| n.text().trim().to_string()) {
                let fields = extract_java_record_fields(node);
                out.push(AlgebraicDeclaration::Record {
                    name,
                    lang: "java".to_string(),
                    file_path: rel_path.to_string(),
                    line: node_line(node),
                    fields,
                });
            }
        }
        "class_declaration" => {
            if let Some(name) = node.field("name").map(|n| n.text().trim().to_string()) {
                let fields = extract_java_class_fields(node);
                out.push(AlgebraicDeclaration::Record {
                    name,
                    lang: "java".to_string(),
                    file_path: rel_path.to_string(),
                    line: node_line(node),
                    fields,
                });
            }
        }
        "enum_declaration" => {
            if let Some(name) = node.field("name").map(|n| n.text().trim().to_string()) {
                let variants = extract_java_enum_variants(node);
                out.push(AlgebraicDeclaration::Enum {
                    name,
                    lang: "java".to_string(),
                    file_path: rel_path.to_string(),
                    line: node_line(node),
                    variants,
                });
            }
        }
        _ => {}
    }
}

fn extract_java_record_fields(node: &Node<'_, StrDoc<BracesLang>>) -> Vec<ContractField> {
    let Some(params) = node.field("parameters") else {
        return Vec::new();
    };
    let mut fields = Vec::new();
    for child in params.children() {
        if child.kind() == "formal_parameter"
            && let (Some(n), Some(t)) = (child.field("name"), child.field("type"))
        {
            let orig = n.text().trim().to_string();
            let nullable = child.text().contains("@Nullable");
            let ty_str = if nullable {
                format!("{}?", t.text().trim())
            } else {
                t.text().trim().to_string()
            };
            fields.push(ContractField {
                canonical_name: to_canonical_snake_case(&orig),
                ty: normalize_type_str("java", &ty_str, &orig),
                original_name: orig,
            });
        }
    }
    fields
}

fn extract_java_class_fields(node: &Node<'_, StrDoc<BracesLang>>) -> Vec<ContractField> {
    let Some(body) = node.field("body") else {
        return Vec::new();
    };
    let mut fields = Vec::new();
    for child in body.children() {
        if child.kind() == "field_declaration"
            && let Some(t) = child.field("type")
        {
            append_java_field_declarators(&child, &t.text(), &mut fields);
        }
    }
    fields
}

fn append_java_field_declarators(
    field_node: &Node<'_, StrDoc<BracesLang>>,
    raw_ty: &str,
    fields: &mut Vec<ContractField>,
) {
    let nullable = field_node.text().contains("@Nullable");
    let ty_str = if nullable {
        format!("{}?", raw_ty.trim())
    } else {
        raw_ty.trim().to_string()
    };
    for decl in field_node.children().filter(|c| c.kind() == "variable_declarator") {
        if let Some(n) = decl.field("name") {
            let orig = n.text().trim().to_string();
            fields.push(ContractField {
                canonical_name: to_canonical_snake_case(&orig),
                ty: normalize_type_str("java", &ty_str, &orig),
                original_name: orig,
            });
        }
    }
}

fn extract_java_enum_variants(node: &Node<'_, StrDoc<BracesLang>>) -> Vec<String> {
    let Some(body) = node.field("body") else {
        return Vec::new();
    };
    body.children()
        .filter(|c| c.kind() == "enum_constant")
        .filter_map(|c| c.field("name").map(|n| n.text().trim().to_string()))
        .collect()
}

fn collect_python_decl(
    rel_path: &str,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<AlgebraicDeclaration>,
) {
    if node.kind() != "class_definition" {
        return;
    }
    let Some(name) = node.field("name").map(|n| n.text().trim().to_string()) else {
        return;
    };
    let is_enum = node
        .field("superclasses")
        .is_some_and(|s| s.text().contains("Enum"));
    let Some(body) = node.field("body") else {
        return;
    };
    if is_enum {
        let variants = extract_python_enum_variants(&body);
        out.push(AlgebraicDeclaration::Enum {
            name,
            lang: "python".to_string(),
            file_path: rel_path.to_string(),
            line: node_line(node),
            variants,
        });
    } else {
        let fields = extract_python_class_fields(&body);
        out.push(AlgebraicDeclaration::Record {
            name,
            lang: "python".to_string(),
            file_path: rel_path.to_string(),
            line: node_line(node),
            fields,
        });
    }
}

fn extract_python_enum_variants(body: &Node<'_, StrDoc<BracesLang>>) -> Vec<String> {
    let mut variants = Vec::new();
    for stmt in body.children() {
        if stmt.kind() == "expression_statement"
            && let Some(assign) = stmt.children().find(|c| c.kind() == "assignment")
            && let Some(left) = assign.field("left")
        {
            let name = left.text().trim().to_string();
            if !name.starts_with('_') {
                variants.push(name);
            }
        }
    }
    variants
}

fn extract_python_class_fields(body: &Node<'_, StrDoc<BracesLang>>) -> Vec<ContractField> {
    let mut fields = Vec::new();
    for stmt in body.children() {
        if stmt.kind() == "expression_statement"
            && let Some(assign) = stmt.children().find(|c| c.kind() == "assignment")
            && let (Some(left), Some(ty)) = (assign.field("left"), assign.field("type"))
        {
            let orig = left.text().trim().to_string();
            fields.push(ContractField {
                canonical_name: to_canonical_snake_case(&orig),
                ty: normalize_type_str("python", &ty.text(), &orig),
                original_name: orig,
            });
        }
    }
    fields
}

fn collect_go_decl(
    rel_path: &str,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<AlgebraicDeclaration>,
) {
    if node.kind() != "type_spec" {
        return;
    }
    let Some(name) = node.field("name").map(|n| n.text().trim().to_string()) else {
        return;
    };
    let Some(ty) = node.field("type") else {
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
        if let (Some(n), Some(ft)) = (decl.field("name"), decl.field("type")) {
            let orig = go_json_or_field_name(&decl, &n.text());
            fields.push(ContractField {
                canonical_name: to_canonical_snake_case(&orig),
                ty: normalize_type_str("go", &ft.text(), &orig),
                original_name: orig,
            });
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

fn go_json_or_field_name(decl: &Node<'_, StrDoc<BracesLang>>, fallback: &str) -> String {
    if let Some(tag) = decl.field("tag") {
        let raw = tag.text();
        if let Some((_, after)) = raw.split_once("json:\"") {
            let name = after.split([',', '"']).next().unwrap_or_default().trim();
            if !name.is_empty() && name != "-" {
                return name.to_string();
            }
        }
    }
    fallback.trim().to_string()
}

fn collect_ts_decl(
    rel_path: &str,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<AlgebraicDeclaration>,
) {
    match node.kind().as_ref() {
        "interface_declaration" => {
            if let (Some(n), Some(body)) = (node.field("name"), node.field("body")) {
                out.push(AlgebraicDeclaration::Record {
                    name: n.text().trim().to_string(),
                    lang: "typescript".to_string(),
                    file_path: rel_path.to_string(),
                    line: node_line(node),
                    fields: extract_ts_object_fields(&body),
                });
            }
        }
        "type_alias_declaration" => collect_ts_type_alias(rel_path, node, out),
        "enum_declaration" => collect_ts_enum(rel_path, node, out),
        _ => {}
    }
}

fn collect_ts_type_alias(
    rel_path: &str,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<AlgebraicDeclaration>,
) {
    let Some(name) = node.field("name").map(|n| n.text().trim().to_string()) else {
        return;
    };
    let Some(val) = node.field("value") else {
        return;
    };
    if val.kind() == "object_type" {
        out.push(AlgebraicDeclaration::Record {
            name,
            lang: "typescript".to_string(),
            file_path: rel_path.to_string(),
            line: node_line(node),
            fields: extract_ts_object_fields(&val),
        });
    } else if val.kind() == "union_type" {
        let variants = extract_ts_string_union(&val);
        if !variants.is_empty() {
            out.push(AlgebraicDeclaration::Enum {
                name,
                lang: "typescript".to_string(),
                file_path: rel_path.to_string(),
                line: node_line(node),
                variants,
            });
        }
    }
}

fn collect_ts_enum(
    rel_path: &str,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<AlgebraicDeclaration>,
) {
    let Some(name) = node.field("name").map(|n| n.text().trim().to_string()) else {
        return;
    };
    let Some(body) = node.field("body") else {
        return;
    };
    let variants = body
        .children()
        .filter(|c| matches!(c.kind().as_ref(), "enum_assignment" | "property_identifier"))
        .map(|c| {
            c.field("name")
                .map_or_else(|| c.text().trim().to_string(), |n| n.text().trim().to_string())
        })
        .collect();
    out.push(AlgebraicDeclaration::Enum {
        name,
        lang: "typescript".to_string(),
        file_path: rel_path.to_string(),
        line: node_line(node),
        variants,
    });
}

fn extract_ts_object_fields(body: &Node<'_, StrDoc<BracesLang>>) -> Vec<ContractField> {
    let mut fields = Vec::new();
    for prop in body.children().filter(|c| c.kind() == "property_signature") {
        let Some(n) = prop.field("name") else {
            continue;
        };
        let Some(ty) = prop.field("type") else {
            continue;
        };
        let orig = n.text().trim().to_string();
        let optional_q = prop.children().any(|c| c.text() == "?");
        let raw_ty = ty.text().trim().trim_start_matches(':').trim().to_string();
        let eff_ty = if optional_q && !raw_ty.ends_with('?') {
            format!("{raw_ty}?")
        } else {
            raw_ty
        };
        fields.push(ContractField {
            canonical_name: to_canonical_snake_case(&orig),
            ty: normalize_type_str("typescript", &eff_ty, &orig),
            original_name: orig,
        });
    }
    fields
}

fn extract_ts_string_union(union_node: &Node<'_, StrDoc<BracesLang>>) -> Vec<String> {
    let mut variants = Vec::new();
    for node in union_node.dfs() {
        if node.kind() == "string" {
            let clean = node.text().trim().trim_matches(['"', '\'']).to_string();
            if !clean.is_empty() {
                variants.push(clean);
            }
        }
    }
    variants
}

fn node_line(node: &Node<'_, StrDoc<BracesLang>>) -> u32 {
    u32::try_from(node.start_pos().line() + 1).unwrap_or(u32::MAX)
}
