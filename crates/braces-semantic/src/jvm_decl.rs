use std::collections::BTreeMap;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{AlgebraicDeclaration, ContractField, NewtypeFacts, RefinementKind};
use braces_syntax::{
    BracesLang, JvmAnnValue, KotlinBindingKind, ParsedJvmAnnotation, clean_jvm_type_text,
    extract_jvm_annotations, extract_jvm_field_annotations, has_jvm_modifier_any,
    inspect_kotlin_member, kotlin_effective_param_type,
};

use crate::decl_extract::{field_from_norm, node_line, resolve_newtype_norm};

pub(crate) fn collect_java_decl(
    rel_path: &str,
    node: &Node<'_, StrDoc<BracesLang>>,
    newtypes: &BTreeMap<String, NewtypeFacts>,
    out: &mut Vec<AlgebraicDeclaration>,
) {
    match node.kind().as_ref() {
        "record_declaration" => {
            if let Some(name) = node.field("name").map(|n| n.text().trim().to_string()) {
                out.push(AlgebraicDeclaration::Record {
                    name,
                    lang: "java".to_string(),
                    file_path: rel_path.to_string(),
                    line: node_line(node),
                    fields: extract_java_record_fields(node, newtypes),
                });
            }
        }
        "class_declaration" => {
            if let Some(name) = node.field("name").map(|n| n.text().trim().to_string()) {
                out.push(AlgebraicDeclaration::Record {
                    name,
                    lang: "java".to_string(),
                    file_path: rel_path.to_string(),
                    line: node_line(node),
                    fields: extract_java_class_fields(node, newtypes),
                });
            }
        }
        "enum_declaration" => {
            if let Some(name) = node.field("name").map(|n| n.text().trim().to_string()) {
                out.push(AlgebraicDeclaration::Enum {
                    name,
                    lang: "java".to_string(),
                    file_path: rel_path.to_string(),
                    line: node_line(node),
                    variants: extract_java_enum_variants(node),
                });
            }
        }
        _ => {}
    }
}

pub(crate) fn collect_kotlin_decl(
    rel_path: &str,
    node: &Node<'_, StrDoc<BracesLang>>,
    newtypes: &BTreeMap<String, NewtypeFacts>,
    out: &mut Vec<AlgebraicDeclaration>,
) {
    if node.kind() != "class_declaration" {
        return;
    }
    let Some(name_node) = node
        .children()
        .find(|c| matches!(c.kind().as_ref(), "type_identifier" | "simple_identifier"))
    else {
        return;
    };
    let name = name_node.text().trim().to_string();
    let is_enum = node.children().any(|c| c.kind() == "enum_class_body")
        || has_jvm_modifier_any(node, &["enum"]);
    if is_enum {
        out.push(AlgebraicDeclaration::Enum {
            name,
            lang: "kotlin".to_string(),
            file_path: rel_path.to_string(),
            line: node_line(node),
            variants: extract_kotlin_enum_variants(node),
        });
    } else {
        out.push(AlgebraicDeclaration::Record {
            name,
            lang: "kotlin".to_string(),
            file_path: rel_path.to_string(),
            line: node_line(node),
            fields: extract_kotlin_class_fields(node, newtypes),
        });
    }
}

fn extract_java_record_fields(
    node: &Node<'_, StrDoc<BracesLang>>,
    newtypes: &BTreeMap<String, NewtypeFacts>,
) -> Vec<ContractField> {
    let Some(params) = node.field("parameters") else {
        return Vec::new();
    };
    let mut fields = Vec::new();
    for child in params.children().filter(|c| c.kind() == "formal_parameter") {
        let Some(t) = child.field("type") else {
            continue;
        };
        let anns = extract_jvm_field_annotations(&child, Some(&t));
        if is_jvm_field_ignored(&anns) {
            continue;
        }
        if let Some(n) = child.field("name") {
            let wire_name =
                extract_jvm_wire_name(&anns).unwrap_or_else(|| n.text().trim().to_string());
            let clean_ty = clean_jvm_type_text(&t);
            let ty_str = apply_jvm_nullable_ann(&anns, &clean_ty);
            let mut norm = resolve_newtype_norm("java", &ty_str, &wire_name, newtypes);
            norm.refinement = merge_jvm_refinement(norm.refinement, detect_jvm_refinement(&anns));
            fields.push(field_from_norm(wire_name, norm));
        }
    }
    fields
}

fn extract_java_class_fields(
    node: &Node<'_, StrDoc<BracesLang>>,
    newtypes: &BTreeMap<String, NewtypeFacts>,
) -> Vec<ContractField> {
    let Some(body) = node.field("body") else {
        return Vec::new();
    };
    let mut fields = Vec::new();
    for child in body.children().filter(|c| c.kind() == "field_declaration") {
        if has_jvm_modifier_any(&child, &["static", "transient"]) {
            continue;
        }
        let Some(t) = child.field("type") else {
            continue;
        };
        let anns = extract_jvm_field_annotations(&child, Some(&t));
        if is_jvm_field_ignored(&anns) {
            continue;
        }
        let clean_ty = clean_jvm_type_text(&t);
        append_java_field_declarators(&child, &clean_ty, &anns, newtypes, &mut fields);
    }
    fields
}

fn append_java_field_declarators(
    field_node: &Node<'_, StrDoc<BracesLang>>,
    clean_ty: &str,
    anns: &[ParsedJvmAnnotation],
    newtypes: &BTreeMap<String, NewtypeFacts>,
    fields: &mut Vec<ContractField>,
) {
    let ty_str = apply_jvm_nullable_ann(anns, clean_ty);
    let ref_kind = detect_jvm_refinement(anns);
    let wire_override = extract_jvm_wire_name(anns);
    for decl in field_node
        .children()
        .filter(|c| c.kind() == "variable_declarator")
    {
        if let Some(n) = decl.field("name") {
            let orig = wire_override
                .clone()
                .unwrap_or_else(|| n.text().trim().to_string());
            let mut norm = resolve_newtype_norm("java", &ty_str, &orig, newtypes);
            norm.refinement = merge_jvm_refinement(norm.refinement, ref_kind.clone());
            fields.push(field_from_norm(orig, norm));
        }
    }
}

fn apply_jvm_nullable_ann(anns: &[ParsedJvmAnnotation], clean_ty: &str) -> String {
    let trimmed = clean_ty.trim();
    if !trimmed.ends_with('?') && anns.iter().any(|a| a.short_name == "Nullable") {
        format!("{trimmed}?")
    } else {
        trimmed.to_string()
    }
}

fn is_jvm_field_ignored(anns: &[ParsedJvmAnnotation]) -> bool {
    anns.iter().any(|a| match a.short_name.as_str() {
        "JsonIgnore" => a.value_or_named("value").and_then(JvmAnnValue::as_bool) != Some(false),
        "Transient" => true,
        _ => false,
    })
}

fn extract_jvm_wire_name(anns: &[ParsedJvmAnnotation]) -> Option<String> {
    for ann in anns {
        if matches!(
            ann.short_name.as_str(),
            "JsonProperty" | "SerializedName" | "SerialName"
        ) && let Some(val) = ann.value_or_named("value").and_then(JvmAnnValue::as_str)
        {
            let clean = val.trim();
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
    }
    None
}

fn detect_jvm_refinement(anns: &[ParsedJvmAnnotation]) -> Option<RefinementKind> {
    let mut best: Option<(u8, RefinementKind)> = None;
    for ann in anns {
        let cand = classify_single_jvm_ann(ann);
        if let Some((prio, kind)) = cand
            && best.as_ref().is_none_or(|(cur, _)| prio > *cur)
        {
            best = Some((prio, kind));
        }
    }
    best.map(|(_, k)| k)
}

fn classify_single_jvm_ann(ann: &ParsedJvmAnnotation) -> Option<(u8, RefinementKind)> {
    match ann.short_name.as_str() {
        "Pattern" | "Email" => Some((6, RefinementKind::PatternConstrained)),
        "Positive" => Some((5, RefinementKind::Positive)),
        "NotBlank" | "NotEmpty" => Some((5, RefinementKind::NonEmptyText)),
        "PositiveOrZero" | "NonNegative" => Some((4, RefinementKind::NonNegative)),
        "Max" | "DecimalMax" | "Negative" | "NegativeOrZero" => {
            Some((3, RefinementKind::BoundedRange))
        }
        "Min" | "DecimalMin" => Some(classify_jvm_min_ann(ann)),
        "Size" | "Length" => classify_jvm_size_ann(ann),
        _ => None,
    }
}

fn classify_jvm_min_ann(ann: &ParsedJvmAnnotation) -> (u8, RefinementKind) {
    let inclusive = ann
        .named
        .get("inclusive")
        .and_then(JvmAnnValue::as_bool)
        .unwrap_or(true);
    let Some(sign) = ann.value_or_named("value").and_then(JvmAnnValue::as_num_sign) else {
        return (3, RefinementKind::BoundedRange);
    };
    if !inclusive {
        if sign >= 0 {
            (5, RefinementKind::Positive)
        } else {
            (3, RefinementKind::BoundedRange)
        }
    } else if sign > 0 {
        (5, RefinementKind::Positive)
    } else if sign == 0 {
        (4, RefinementKind::NonNegative)
    } else {
        (3, RefinementKind::BoundedRange)
    }
}

fn classify_jvm_size_ann(ann: &ParsedJvmAnnotation) -> Option<(u8, RefinementKind)> {
    if ann.named.get("min").and_then(JvmAnnValue::as_num_sign) == Some(1) {
        return Some((5, RefinementKind::NonEmptyText));
    }
    if ann.named.contains_key("max") {
        return Some((3, RefinementKind::BoundedRange));
    }
    None
}

pub(crate) fn merge_jvm_refinement(
    base: Option<RefinementKind>,
    ann: Option<RefinementKind>,
) -> Option<RefinementKind> {
    match (base, ann) {
        (Some(b), Some(a)) => {
            if refinement_strength(&a) >= refinement_strength(&b) {
                Some(a)
            } else {
                Some(b)
            }
        }
        (b, a) => b.or(a),
    }
}

const fn refinement_strength(kind: &RefinementKind) -> u8 {
    match kind {
        RefinementKind::PatternConstrained => 6,
        RefinementKind::Positive | RefinementKind::NonEmptyText => 5,
        RefinementKind::NonNegative | RefinementKind::NonZero => 4,
        RefinementKind::BoundedRange | RefinementKind::BrandedNewtype => 3,
        RefinementKind::SqlCheck(_) => 2,
    }
}

fn extract_java_enum_variants(node: &Node<'_, StrDoc<BracesLang>>) -> Vec<String> {
    let Some(body) = node.field("body") else {
        return Vec::new();
    };
    body.children()
        .filter(|c| c.kind() == "enum_constant")
        .filter_map(|c| {
            let anns = extract_jvm_annotations(&c);
            extract_jvm_wire_name(&anns)
                .or_else(|| c.field("name").map(|n| n.text().trim().to_string()))
        })
        .collect()
}

fn extract_kotlin_class_fields(
    node: &Node<'_, StrDoc<BracesLang>>,
    newtypes: &BTreeMap<String, NewtypeFacts>,
) -> Vec<ContractField> {
    let mut fields = Vec::new();
    let mut params = Vec::new();
    collect_direct_kotlin_nodes(node, true, "class_parameter", &mut params);
    for child in params {
        if let Some(field) = build_kotlin_member_field(&child, false, newtypes) {
            fields.push(field);
        }
    }
    if let Some(body) = node.children().find(|c| c.kind() == "class_body") {
        for prop in body
            .children()
            .filter(|c| c.kind() == "property_declaration")
        {
            if let Some(field) = build_kotlin_member_field(&prop, true, newtypes) {
                fields.push(field);
            }
        }
    }
    fields
}

fn build_kotlin_member_field(
    node: &Node<'_, StrDoc<BracesLang>>,
    is_body_prop: bool,
    newtypes: &BTreeMap<String, NewtypeFacts>,
) -> Option<ContractField> {
    let decl = inspect_kotlin_member(node)?;
    if decl.is_extension || decl.binding == KotlinBindingKind::None {
        return None;
    }
    if is_body_prop && has_jvm_modifier_any(node, &["const"]) {
        return None;
    }
    let ty_node = decl.type_node?;
    let anns = extract_jvm_field_annotations(node, Some(&ty_node));
    if is_jvm_field_ignored(&anns) {
        return None;
    }
    let wire_override = extract_jvm_wire_name(&anns);
    if is_body_prop && !decl.has_backing_storage && wire_override.is_none() {
        return None;
    }
    let wire_name = wire_override.unwrap_or_else(|| decl.name_node.text().trim().to_string());
    let clean_raw = clean_jvm_type_text(&ty_node);
    let clean_ty = if node.kind() == "class_parameter" {
        kotlin_effective_param_type(node, &clean_raw)
    } else {
        clean_raw
    };
    let ty_str = apply_jvm_nullable_ann(&anns, &clean_ty);
    let mut norm = resolve_newtype_norm("kotlin", &ty_str, &wire_name, newtypes);
    norm.refinement = merge_jvm_refinement(norm.refinement, detect_jvm_refinement(&anns));
    Some(field_from_norm(wire_name, norm))
}

fn extract_kotlin_enum_variants(node: &Node<'_, StrDoc<BracesLang>>) -> Vec<String> {
    let mut entries = Vec::new();
    collect_direct_kotlin_nodes(node, true, "enum_entry", &mut entries);
    entries
        .into_iter()
        .filter_map(|c| {
            let anns = extract_jvm_annotations(&c);
            extract_jvm_wire_name(&anns).or_else(|| {
                c.children()
                    .find(|k| matches!(k.kind().as_ref(), "simple_identifier" | "identifier"))
                    .map(|id| id.text().trim().to_string())
            })
        })
        .collect()
}

fn collect_direct_kotlin_nodes<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
    is_root: bool,
    target_kind: &str,
    out: &mut Vec<Node<'a, StrDoc<BracesLang>>>,
) {
    let kind = node.kind();
    if !is_root
        && matches!(
            kind.as_ref(),
            "class_declaration"
                | "object_declaration"
                | "companion_object"
                | "function_declaration"
                | "secondary_constructor"
                | "anonymous_initializer"
        )
    {
        return;
    }
    if !is_root && kind == target_kind {
        out.push(node.clone());
        return;
    }
    for child in node.children() {
        collect_direct_kotlin_nodes(&child, false, target_kind, out);
    }
}
