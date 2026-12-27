use std::collections::BTreeMap;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{NewtypeFacts, NewtypeKind};

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;
use crate::jvm_modifiers::{has_jvm_annotation_any, has_jvm_modifier_any};

use super::sig_ctors::node_has_jvm_guard;

pub(super) fn extract_decl_type_params_with_defaults(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Vec<(String, Option<String>)> {
    let Some(params_node) = node
        .field("type_parameters")
        .or_else(|| node.children().find(|c| c.kind() == "type_parameters"))
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for child in params_node.children().filter(is_non_comment_named) {
        collect_type_param_entries(&child, lang, &mut out);
    }
    out
}

fn collect_type_param_entries(
    child: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    out: &mut Vec<(String, Option<String>)>,
) {
    let kind = child.kind();
    if kind == "lifetime_parameter" || kind == "const_parameter" {
        return;
    }
    if lang == BracesLang::Go && kind == "type_parameter_declaration" {
        for id in child.children().filter(|c| c.kind() == "identifier") {
            let name = id.text().trim().to_string();
            if !name.is_empty() {
                out.push((name, None));
            }
        }
        return;
    }
    if let Some(name) = extract_single_type_param_name(child) {
        let default_ty = extract_type_param_default(child);
        out.push((name, default_ty));
    }
}

fn extract_single_type_param_name(child: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    let kind = child.kind();
    if matches!(kind.as_ref(), "type_identifier" | "simple_identifier") {
        return Some(child.text().trim().to_string()).filter(|s| !s.is_empty());
    }
    child
        .field("name")
        .or_else(|| {
            child
                .children()
                .find(|c| matches!(c.kind().as_ref(), "type_identifier" | "simple_identifier"))
        })
        .map(|n| n.text().trim().to_string())
        .filter(|s| !s.is_empty())
}

fn extract_type_param_default(child: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    child
        .field("value")
        .or_else(|| child.field("default_type"))
        .or_else(|| child.children().find(|c| c.kind() == "default_type"))
        .map(|d| d.text().trim().trim_start_matches('=').trim().to_string())
        .filter(|s| !s.is_empty())
}

pub(super) fn collect_ts_newtype_ext(
    node: &Node<'_, StrDoc<BracesLang>>,
    newtypes: &mut BTreeMap<String, NewtypeFacts>,
    aliases: &mut BTreeMap<String, String>,
) {
    if node.kind() != "type_alias_declaration" {
        return;
    }
    let (Some(n), Some(v)) = (node.field("name"), node.field("value")) else {
        return;
    };
    let name = n.text().trim().to_string();
    let params = extract_decl_type_params_with_defaults(node, BracesLang::TypeScript);
    let raw = braces_ir::templatize_type_params_with_defaults(v.text().trim(), &params);
    if name.is_empty() || raw.is_empty() {
        return;
    }
    if v.kind() == "intersection_type" {
        if let Some(base) = extract_ts_branded_intersection(&raw) {
            newtypes.insert(name, branded_facts(base, false));
        } else {
            aliases.insert(name, raw);
        }
        return;
    }
    if let Some(base) = extract_ts_brand_wrapper(&raw) {
        newtypes.insert(name, branded_facts(base, false));
        return;
    }
    if v.kind() == "object_type" {
        return;
    }
    if v.kind() == "union_type" {
        collect_ts_union_newtype(name, raw, newtypes, aliases);
        return;
    }
    aliases.insert(name.clone(), raw.clone());
    newtypes.insert(name, alias_facts(raw));
}

fn collect_ts_union_newtype(
    name: String,
    raw: String,
    newtypes: &mut BTreeMap<String, NewtypeFacts>,
    aliases: &mut BTreeMap<String, String>,
) {
    if let Some(reduced) = reduce_ts_escape_union(&raw) {
        aliases.insert(name, reduced.to_string());
    } else if let Some(is_single_nullable_base) = classify_ts_type_union(&raw) {
        aliases.insert(name.clone(), raw.clone());
        if is_single_nullable_base {
            newtypes.insert(name, alias_facts(raw));
        }
    } else if union_has_non_literal_type_arm(&raw) {
        aliases.insert(name, raw);
    }
}

fn union_has_non_literal_type_arm(raw: &str) -> bool {
    braces_ir::split_top_level_type_union(raw)
        .into_iter()
        .any(|arm| {
            let clean = arm.trim().trim_matches(['(', ')']).trim();
            !clean.is_empty()
                && !clean.starts_with(['"', '\'', '`', '{'])
                && !is_ts_non_type_literal_arm(clean)
        })
}

fn classify_ts_type_union(raw: &str) -> Option<bool> {
    if raw.contains(['"', '\'', '`', '{']) {
        return None;
    }
    let arms: Vec<&str> = braces_ir::split_top_level_type_union(raw)
        .into_iter()
        .map(|a| a.trim().trim_matches(['(', ')']).trim())
        .filter(|a| !a.is_empty())
        .collect();
    if arms.is_empty() || arms.iter().any(|a| is_ts_non_type_literal_arm(a)) {
        return None;
    }
    let non_null_count = arms
        .iter()
        .filter(|a| !matches!(**a, "null" | "undefined"))
        .count();
    Some(non_null_count == 1)
}

fn is_ts_non_type_literal_arm(arm: &str) -> bool {
    matches!(arm, "true" | "false")
        || arm
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit() || c == '-')
}

fn reduce_ts_escape_union(raw: &str) -> Option<&'static str> {
    let arms: Vec<&str> = braces_ir::split_top_level_type_union(raw)
        .into_iter()
        .map(|a| a.trim().trim_matches(['(', ')']).trim())
        .filter(|a| !a.is_empty())
        .collect();
    if arms.is_empty() || !arms.iter().all(|a| matches!(*a, "unknown" | "never" | "any")) {
        return None;
    }
    if arms.contains(&"any") {
        Some("any")
    } else if arms.contains(&"unknown") {
        Some("unknown")
    } else {
        Some("never")
    }
}

fn extract_ts_branded_intersection(raw: &str) -> Option<String> {
    braces_ir::unwrap_ts_brand_intersection(raw).map(ToString::to_string)
}

fn extract_ts_brand_wrapper(raw: &str) -> Option<String> {
    braces_ir::unwrap_ts_brand_generic(raw).map(ToString::to_string)
}

pub(super) fn collect_python_newtype_ext(
    node: &Node<'_, StrDoc<BracesLang>>,
    newtypes: &mut BTreeMap<String, NewtypeFacts>,
    aliases: &mut BTreeMap<String, String>,
) {
    match node.kind().as_ref() {
        "assignment" => collect_python_assignment_newtype(node, newtypes, aliases),
        "type_alias_statement" => collect_python_type_stmt(node, newtypes, aliases),
        _ => {}
    }
}

fn collect_python_assignment_newtype(
    node: &Node<'_, StrDoc<BracesLang>>,
    newtypes: &mut BTreeMap<String, NewtypeFacts>,
    aliases: &mut BTreeMap<String, String>,
) {
    let (Some(left), Some(right)) = (node.field("left"), node.field("right")) else {
        return;
    };
    let name = left.text().trim().to_string();
    let rhs = right.text().trim().to_string();
    if name.is_empty() || rhs.is_empty() {
        return;
    }
    if let Some(inner) = parse_python_newtype_call(&rhs) {
        newtypes.insert(name, branded_facts(inner, true));
        return;
    }
    if let Some(ann) = node.field("type") {
        if ann.text().contains("TypeAlias") {
            let templ = templatize_python_typevars(node, &rhs);
            aliases.insert(name.clone(), templ.clone());
            newtypes.insert(name, alias_facts(templ));
        }
        return;
    }
    if is_unannotated_py_type_alias(node, &left, &right) {
        let templ = templatize_python_typevars(node, &rhs);
        aliases.insert(name.clone(), templ.clone());
        newtypes.insert(name, alias_facts(templ));
    }
}

fn is_unannotated_py_type_alias(
    assign: &Node<'_, StrDoc<BracesLang>>,
    left: &Node<'_, StrDoc<BracesLang>>,
    right: &Node<'_, StrDoc<BracesLang>>,
) -> bool {
    let top_level = assign.parent().and_then(|p| p.parent()).is_some_and(|gp| gp.kind() == "module");
    let pascal = left.kind() == "identifier" && left.text().trim().chars().next().is_some_and(char::is_uppercase);
    top_level && pascal && matches!(right.kind().as_ref(), "subscript" | "binary_operator")
}

fn parse_python_newtype_call(rhs: &str) -> Option<String> {
    let body = rhs
        .strip_prefix("NewType(")
        .or_else(|| rhs.strip_prefix("typing.NewType("))
        .and_then(|s| s.strip_suffix(')'))?;
    let (_, inner_raw) = body.split_once(',')?;
    let inner = inner_raw.trim();
    (!inner.is_empty()).then(|| inner.to_string())
}

fn collect_python_type_stmt(
    node: &Node<'_, StrDoc<BracesLang>>,
    newtypes: &mut BTreeMap<String, NewtypeFacts>,
    aliases: &mut BTreeMap<String, String>,
) {
    let raw = node.text();
    let Some(rest) = raw.trim().strip_prefix("type ") else {
        return;
    };
    let Some((lhs, rhs)) = rest.split_once('=') else {
        return;
    };
    let lhs_trimmed = lhs.trim();
    let (name, params) = match braces_ir::split_outer_generic(lhs_trimmed) {
        Some((head, inner)) => (head.trim().to_string(), parse_python_type_param_list(inner)),
        None => (lhs_trimmed.to_string(), Vec::new()),
    };
    let inner = braces_ir::templatize_type_params_with_defaults(rhs.trim(), &params);
    if !name.is_empty() && !inner.is_empty() {
        aliases.insert(name.clone(), inner.clone());
        newtypes.insert(name, alias_facts(inner));
    }
}

fn parse_python_type_param_list(inner: &str) -> Vec<(String, Option<String>)> {
    braces_ir::split_top_level_type_args(inner)
        .into_iter()
        .filter_map(|raw_p| {
            let (before_eq, default_ty) = match raw_p.split_once('=') {
                Some((l, r)) => (l, Some(r.trim().to_string()).filter(|s| !s.is_empty())),
                None => (raw_p, None),
            };
            let head = before_eq
                .split(':')
                .next()
                .unwrap_or(before_eq)
                .trim()
                .trim_start_matches('*');
            (!head.is_empty()).then(|| (head.to_string(), default_ty))
        })
        .collect()
}

fn templatize_python_typevars(assign: &Node<'_, StrDoc<BracesLang>>, rhs: &str) -> String {
    let declared = collect_preceding_py_typevars(assign);
    if declared.is_empty() {
        return rhs.to_string();
    }
    let ordered = order_referenced_typevars(rhs, &declared);
    braces_ir::templatize_type_params(rhs, &ordered)
}

fn collect_preceding_py_typevars(assign: &Node<'_, StrDoc<BracesLang>>) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = assign.parent().and_then(|p| p.prev());
    while let Some(sib) = cur {
        if let Some(a) = sib.children().find(|c| c.kind() == "assignment")
            && let (Some(l), Some(r)) = (a.field("left"), a.field("right"))
            && r.text().contains("TypeVar(")
        {
            out.push(l.text().trim().to_string());
        }
        cur = sib.prev();
    }
    out
}

fn order_referenced_typevars(rhs: &str, declared: &[String]) -> Vec<String> {
    let mut ordered = Vec::new();
    for tok in rhs.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if !tok.is_empty()
            && declared.iter().any(|d| d == tok)
            && !ordered.iter().any(|seen: &String| seen == tok)
        {
            ordered.push(tok.to_string());
        }
    }
    ordered
}

pub(super) fn collect_java_newtype_ext(
    node: &Node<'_, StrDoc<BracesLang>>,
    newtypes: &mut BTreeMap<String, NewtypeFacts>,
) {
    match node.kind().as_ref() {
        "record_declaration" => collect_java_record(node, newtypes),
        "class_declaration" => collect_java_single_field_class(node, newtypes),
        _ => {}
    }
}

fn collect_java_record(
    node: &Node<'_, StrDoc<BracesLang>>,
    newtypes: &mut BTreeMap<String, NewtypeFacts>,
) {
    let (Some(n), Some(params)) = (node.field("name"), node.field("parameters")) else {
        return;
    };
    let comps: Vec<_> = params
        .children()
        .filter(|c| c.kind() == "formal_parameter")
        .collect();
    if comps.len() != 1 {
        return;
    }
    let Some(ty) = comps[0].field("type") else {
        return;
    };
    let name = n.text().trim().to_string();
    let tparams = extract_decl_type_params_with_defaults(node, BracesLang::Java);
    let inner = braces_ir::templatize_type_params_with_defaults(ty.text().trim(), &tparams);
    if name.is_empty() || inner.is_empty() {
        return;
    }
    let has_validated_ctor = java_record_has_validated_ctor(node);
    newtypes.insert(name, branded_facts(inner, !has_validated_ctor));
}

fn java_record_has_validated_ctor(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(body) = node.field("body") else {
        return false;
    };
    body.children().any(|c| {
        matches!(
            c.kind().as_ref(),
            "compact_constructor_declaration" | "constructor_declaration"
        ) && node_has_jvm_guard(&c)
    })
}

fn collect_java_single_field_class(
    node: &Node<'_, StrDoc<BracesLang>>,
    newtypes: &mut BTreeMap<String, NewtypeFacts>,
) {
    if has_jvm_modifier_any(node, &["abstract"]) || is_java_service_class(node) {
        return;
    }
    let (Some(n), Some(body)) = (node.field("name"), node.field("body")) else {
        return;
    };
    let instance_fields: Vec<_> = body
        .children()
        .filter(|c| c.kind() == "field_declaration" && !has_jvm_modifier_any(c, &["static"]))
        .collect();
    if instance_fields.len() != 1 {
        return;
    }
    let field = &instance_fields[0];
    let declarators = field
        .children()
        .filter(|c| c.kind() == "variable_declarator")
        .count();
    if declarators != 1 {
        return;
    }
    let Some(ty) = field.field("type") else {
        return;
    };
    let name = n.text().trim().to_string();
    let tparams = extract_decl_type_params_with_defaults(node, BracesLang::Java);
    let inner = braces_ir::templatize_type_params_with_defaults(ty.text().trim(), &tparams);
    if name.is_empty() || inner.is_empty() {
        return;
    }
    let has_pub_field = has_jvm_modifier_any(field, &["public"]);
    let has_unval_ctor = java_class_has_unvalidated_pub_ctor(&body);
    newtypes.insert(
        name,
        NewtypeFacts {
            inner_type: inner,
            kind: NewtypeKind::Wrapper,
            has_pub_field,
            has_unvalidated_deserialize: false,
            has_unvalidated_constructor: has_unval_ctor,
        },
    );
}

fn is_java_service_class(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    has_jvm_annotation_any(
        node,
        &["Service", "Component", "Controller", "RestController", "Repository", "Configuration"],
    )
}

fn java_class_has_unvalidated_pub_ctor(body: &Node<'_, StrDoc<BracesLang>>) -> bool {
    body.children().any(|c| {
        c.kind() == "constructor_declaration"
            && has_jvm_modifier_any(&c, &["public"])
            && !node_has_jvm_guard(&c)
    })
}

pub(super) fn kotlin_value_class_facts(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctor: Option<&Node<'_, StrDoc<BracesLang>>>,
    inner: String,
) -> NewtypeFacts {
    let has_pub_var = ctor.is_some_and(|c| {
        c.children()
            .filter(|ch| ch.kind() == "class_parameter")
            .any(|p| {
                p.children()
                    .any(|ch| ch.kind() == "binding_pattern_kind" && ch.text().trim() == "var")
                    && !has_jvm_modifier_any(&p, &["private", "internal", "protected"])
            })
    });
    let has_unvalidated_constructor =
        crate::kotlin_ast::kotlin_newtype_has_unvalidated_ctor(node, ctor, node_has_jvm_guard);
    NewtypeFacts {
        inner_type: inner,
        kind: NewtypeKind::Wrapper,
        has_pub_field: has_pub_var,
        has_unvalidated_deserialize: false,
        has_unvalidated_constructor,
    }
}

fn alias_facts(inner_type: String) -> NewtypeFacts {
    NewtypeFacts {
        inner_type, kind: NewtypeKind::Alias, has_pub_field: false,
        has_unvalidated_deserialize: false, has_unvalidated_constructor: false,
    }
}

fn branded_facts(inner_type: String, has_unvalidated_constructor: bool) -> NewtypeFacts {
    NewtypeFacts {
        inner_type, kind: NewtypeKind::Wrapper, has_pub_field: false,
        has_unvalidated_deserialize: false, has_unvalidated_constructor,
    }
}
