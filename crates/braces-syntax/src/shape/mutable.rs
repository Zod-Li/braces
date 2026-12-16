use std::collections::BTreeMap;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{
    DiagnosticFinding, Severity, peel_receiver_base_type, unwrap_smart_pointer_or_ref,
};

use crate::BracesLang;
use crate::jvm_modifiers::has_jvm_modifier_any;

use super::ShapeCtx;
use super::helpers::{
    ShapeRuleMeta, is_public_type_record, make_shape_finding, unwrap_nullable_type,
};
use super::mutable_ext::{
    count_python_business_methods, go_public_mutable_fields, python_public_mutable_fields,
};

const RUST_INTERIOR_MUTABILITY_TYPES: &[&str] = &["Mutex", "RwLock", "RefCell", "Cell"];
const RUST_NON_BUSINESS_METHODS: &[&str] = &[
    "new",
    "default",
    "from",
    "try_from",
    "fmt",
    "clone",
    "eq",
    "ne",
    "hash",
    "drop",
];

/// Counts non-constructor Rust methods per `impl` target type in a file AST.
pub(super) fn collect_rust_method_counts(
    root: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    if lang != BracesLang::Rust {
        return counts;
    }
    for node in root.dfs().filter(|n| n.kind() == "impl_item") {
        let Some(ty_node) = node.field("type") else {
            continue;
        };
        let owner = peel_receiver_base_type(ty_node.text().trim());
        let Some(body) = node.field("body") else {
            continue;
        };
        let method_count = body
            .children()
            .filter(|c| c.kind() == "function_item")
            .filter(|f| {
                f.field("name")
                    .map(|n| n.text().trim().to_string())
                    .is_some_and(|name| !RUST_NON_BUSINESS_METHODS.contains(&name.as_str()))
            })
            .count();
        if !owner.is_empty() && method_count > 0 {
            *counts.entry(owner).or_insert(0) += method_count;
        }
    }
    counts
}

/// Checks non-seam exported types with `>= 2` business methods for exposed public mutable state fields.
pub(super) fn check_leaky_mutable_state(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &ShapeCtx<'_>,
    type_name: &str,
    out: &mut Vec<DiagnosticFinding>,
) {
    if ctx.in_seam || !is_public_type_record(node, ctx.lang, &ctx.ts_exported) {
        return;
    }
    let method_count = count_business_methods(node, ctx, type_name);
    if method_count < 2 {
        return;
    }
    let leaky_fields = collect_public_mutable_fields(node, ctx.lang);
    if leaky_fields.is_empty() {
        return;
    }
    let joined = leaky_fields.join(", ");
    let msg = format!(
        "exported type `{type_name}` has {method_count} business methods and exposes public mutable state ({joined}); encapsulate mutable state behind private fields and invariant-preserving methods"
    );
    out.push(make_shape_finding(
        ctx.rel_path,
        node,
        type_name,
        ShapeRuleMeta {
            rule_id: "shape-leaky-mutable-state",
            severity: Severity::Warning,
        },
        msg,
    ));
}

fn count_business_methods(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &ShapeCtx<'_>,
    type_name: &str,
) -> usize {
    match ctx.lang {
        BracesLang::Rust if node.kind() == "struct_item" => {
            ctx.rust_method_counts.get(type_name).copied().unwrap_or(0)
        }
        BracesLang::Java if node.kind() == "class_declaration" => node
            .field("body")
            .map_or(0, |b| b.children().filter(|c| c.kind() == "method_declaration").count()),
        BracesLang::Kotlin if node.kind() == "class_declaration" => node
            .children()
            .find(|c| c.kind() == "class_body")
            .map_or(0, |b| {
                b.children()
                    .filter(|c| c.kind() == "function_declaration")
                    .count()
            }),
        BracesLang::TypeScript | BracesLang::Tsx
            if matches!(
                node.kind().as_ref(),
                "class_declaration" | "abstract_class_declaration"
            ) =>
        {
            node.field("body").map_or(0, |b| {
                b.children()
                    .filter(|c| {
                        matches!(
                            c.kind().as_ref(),
                            "method_definition" | "abstract_method_signature"
                        ) && c
                            .field("name")
                            .is_none_or(|n| n.text().trim() != "constructor")
                    })
                    .count()
            })
        }
        BracesLang::Python if node.kind() == "class_definition" => {
            count_python_business_methods(node)
        }
        BracesLang::Go if node.kind() == "type_spec" => {
            ctx.go_method_counts.get(type_name).copied().unwrap_or(0)
        }
        _ => 0,
    }
}

fn collect_public_mutable_fields(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Vec<String> {
    match lang {
        BracesLang::Java if node.kind() == "class_declaration" => java_public_mutable_fields(node),
        BracesLang::Kotlin if node.kind() == "class_declaration" => {
            kotlin_public_var_fields(node)
        }
        BracesLang::TypeScript | BracesLang::Tsx
            if matches!(
                node.kind().as_ref(),
                "class_declaration" | "abstract_class_declaration"
            ) =>
        {
            ts_public_mutable_fields(node)
        }
        BracesLang::Rust if node.kind() == "struct_item" => rust_pub_interior_mut_fields(node),
        BracesLang::Python if node.kind() == "class_definition" => {
            python_public_mutable_fields(node)
        }
        BracesLang::Go if node.kind() == "type_spec" => go_public_mutable_fields(node),
        _ => Vec::new(),
    }
}

fn java_public_mutable_fields(node: &Node<'_, StrDoc<BracesLang>>) -> Vec<String> {
    let Some(body) = node.field("body") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for field in body.children().filter(|c| c.kind() == "field_declaration") {
        if has_jvm_modifier_any(&field, &["public"]) && !has_jvm_modifier_any(&field, &["final"]) {
            for decl in field.children().filter(|c| c.kind() == "variable_declarator") {
                if let Some(n) = decl.field("name") {
                    out.push(n.text().trim().to_string());
                }
            }
        }
    }
    out
}

fn kotlin_public_var_fields(node: &Node<'_, StrDoc<BracesLang>>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(ctor) = node.children().find(|c| c.kind() == "primary_constructor") {
        for param in ctor.children().filter(|c| c.kind() == "class_parameter") {
            if is_kotlin_public_var(&param)
                && let Some(n) = kotlin_member_name(&param)
            {
                out.push(n);
            }
        }
    }
    if let Some(body) = node.children().find(|c| c.kind() == "class_body") {
        for prop in body.children().filter(|c| c.kind() == "property_declaration") {
            if is_kotlin_public_var(&prop)
                && let Some(n) = kotlin_member_name(&prop)
            {
                out.push(n);
            }
        }
    }
    out
}

fn is_kotlin_public_var(member: &Node<'_, StrDoc<BracesLang>>) -> bool {
    if has_jvm_modifier_any(member, &["private", "protected", "internal"])
        || has_restricted_kotlin_setter(member)
    {
        return false;
    }
    member.children().any(|c| {
        let txt = c.text();
        txt.trim() == "var"
            || (c.kind() == "binding_pattern_kind" && txt.trim() == "var")
    })
}

fn has_restricted_kotlin_setter(member: &Node<'_, StrDoc<BracesLang>>) -> bool {
    crate::kotlin_ast::find_kotlin_property_accessor(member, "setter")
        .is_some_and(|s| has_jvm_modifier_any(&s, &["private", "protected", "internal"]))
}

fn kotlin_member_name(member: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    let holder = member
        .children()
        .find(|c| c.kind() == "variable_declaration")
        .unwrap_or_else(|| member.clone());
    holder
        .children()
        .find(|c| c.kind() == "simple_identifier")
        .map(|n| n.text().trim().to_string())
}

fn ts_public_mutable_fields(node: &Node<'_, StrDoc<BracesLang>>) -> Vec<String> {
    let Some(body) = node.field("body") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for field in body.children().filter(|c| c.kind() == "public_field_definition") {
        let is_restricted = field.children().any(|c| {
            c.kind() == "accessibility_modifier"
                && matches!(c.text().trim(), "private" | "protected")
        });
        let is_readonly = field.children().any(|c| c.text().trim() == "readonly");
        if is_restricted || is_readonly {
            continue;
        }
        if let Some(n) = field.field("name") {
            let name = n.text().trim().to_string();
            if !name.is_empty() && !name.starts_with('#') && !name.starts_with('_') {
                out.push(name);
            }
        }
    }
    collect_ts_ctor_public_param_props(&body, &mut out);
    out
}

fn collect_ts_ctor_public_param_props(body: &Node<'_, StrDoc<BracesLang>>, out: &mut Vec<String>) {
    for ctor in body.children().filter(|c| {
        c.kind() == "method_definition"
            && c.field("name")
                .is_some_and(|n| n.text().trim() == "constructor")
    }) {
        if let Some(params) = ctor.field("parameters") {
            collect_ts_public_mutable_params(&params, out);
        }
    }
}

fn collect_ts_public_mutable_params(params: &Node<'_, StrDoc<BracesLang>>, out: &mut Vec<String>) {
    for param in params
        .children()
        .filter(|c| matches!(c.kind().as_ref(), "required_parameter" | "optional_parameter"))
    {
        if let Some(name) = extract_ts_public_mutable_param_name(&param) {
            out.push(name);
        }
    }
}

fn extract_ts_public_mutable_param_name(param: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    let is_public = param
        .children()
        .any(|c| c.kind() == "accessibility_modifier" && c.text().trim() == "public");
    let is_readonly = param.children().any(|c| c.text().trim() == "readonly");
    if !is_public || is_readonly {
        return None;
    }
    let name = param.field("pattern")?.text().trim().to_string();
    (!name.is_empty() && !name.starts_with('_') && !name.starts_with('#')).then_some(name)
}

fn rust_pub_interior_mut_fields(node: &Node<'_, StrDoc<BracesLang>>) -> Vec<String> {
    let Some(body) = node.field("body") else {
        return Vec::new();
    };
    if body.kind() == "ordered_field_declaration_list" {
        return rust_tuple_pub_interior_mut_fields(&body);
    }
    rust_named_pub_interior_mut_fields(&body)
}

fn rust_tuple_pub_interior_mut_fields(body: &Node<'_, StrDoc<BracesLang>>) -> Vec<String> {
    let mut out = Vec::new();
    let mut next_is_pub = false;
    let mut idx = 0usize;
    for child in body.children() {
        if child.kind() == "visibility_modifier" {
            next_is_pub = child.text().trim() == "pub";
        } else if is_rust_tuple_type_child(&child) {
            if next_is_pub && is_rust_interior_mutable_type(child.text().trim()) {
                out.push(format!("_{idx}"));
            }
            next_is_pub = false;
            idx += 1;
        }
    }
    out
}

fn is_rust_tuple_type_child(child: &Node<'_, StrDoc<BracesLang>>) -> bool {
    crate::ast_utils::is_non_comment_named(child) && child.kind() != "attribute_item"
}

fn rust_named_pub_interior_mut_fields(body: &Node<'_, StrDoc<BracesLang>>) -> Vec<String> {
    let mut out = Vec::new();
    for field in body.children().filter(|c| c.kind() == "field_declaration") {
        let is_pub = field
            .children()
            .any(|c| c.kind() == "visibility_modifier" && c.text().trim() == "pub");
        if is_pub
            && let (Some(n), Some(t)) = (field.field("name"), field.field("type"))
            && is_rust_interior_mutable_type(t.text().trim())
        {
            out.push(n.text().trim().to_string());
        }
    }
    out
}

fn is_rust_interior_mutable_type(raw: &str) -> bool {
    let mut cur = raw.trim().to_string();
    for _ in 0..4 {
        let short = peel_receiver_base_type(&cur);
        if RUST_INTERIOR_MUTABILITY_TYPES.contains(&short.as_str()) || short.starts_with("Atomic") {
            return true;
        }
        let unnull = unwrap_nullable_type(&cur);
        if unnull != cur {
            cur = unnull;
            continue;
        }
        if let Some(inner) = unwrap_smart_pointer_or_ref(&cur) {
            cur = inner;
            continue;
        }
        break;
    }
    false
}
