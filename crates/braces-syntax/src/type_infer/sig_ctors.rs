use std::collections::{BTreeMap, BTreeSet};

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::NewtypeFacts;

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;
use crate::escape_hatches::is_rust_cfg_test_item;

const RUST_GUARD_MACROS: &[&str] = &[
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "panic",
    "ensure",
    "bail",
    "unreachable",
];

const RUST_GUARD_CALLEES: &[&str] = &[
    "validate",
    "check",
    "try_from",
    "try_into",
    "clamp",
    "expect",
    "new_checked",
];

const JVM_GUARD_CALLEES: &[&str] = &[
    "require",
    "requireNotNull",
    "check",
    "checkNotNull",
    "requireNonNull",
    "checkArgument",
    "checkState",
    "validate",
];

/// Returns `true` when a Java/Kotlin constructor or `init` block contains an AST-level validation guard.
pub(super) fn node_has_jvm_guard(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    for desc in node.dfs() {
        let kind = desc.kind();
        if kind.contains("comment") {
            continue;
        }
        if matches!(
            kind.as_ref(),
            "if_statement"
                | "if_expression"
                | "when_expression"
                | "throw_statement"
                | "throw_expression"
                | "assert_statement"
        ) {
            return true;
        }
        if matches!(kind.as_ref(), "method_invocation" | "call_expression")
            && jvm_call_is_guard(&desc)
        {
            return true;
        }
    }
    false
}

fn jvm_call_is_guard(call: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let callee_opt = call
        .field("name")
        .or_else(|| call.children().find(is_non_comment_named));
    let Some(callee) = callee_opt else {
        return false;
    };
    let text = callee.text();
    let leaf = text
        .trim()
        .rsplit(['.', ':'])
        .next()
        .unwrap_or(text.trim())
        .split('(')
        .next()
        .unwrap_or("")
        .trim();
    JVM_GUARD_CALLEES
        .iter()
        .any(|g| leaf == *g || leaf.starts_with("validate") || leaf.starts_with("check"))
}

pub(crate) fn annotate_unvalidated_constructors(
    root: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    newtypes: &mut BTreeMap<String, NewtypeFacts>,
) {
    if newtypes.is_empty() {
        return;
    }
    let inputs = collect_unvalidated_ctor_inputs(root, lang);
    for (target, srcs) in &inputs {
        if let Some(facts) = newtypes.get_mut(target)
            && !facts.is_type_alias()
            && srcs.iter().any(|s| ctor_input_matches_inner(s, &facts.inner_type))
        {
            facts.has_unvalidated_constructor = true;
        }
    }
}

/// Extracts candidate unvalidated constructor input types per target type for cross-file newtype validation.
pub(crate) fn collect_unvalidated_ctor_inputs(
    root: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    match lang {
        BracesLang::Rust => collect_rust_unvalidated_ctor_inputs(root, &mut out),
        BracesLang::Go => collect_go_unvalidated_ctor_inputs(root, &mut out),
        _ => {}
    }
    out
}

/// Returns `true` when an unvalidated constructor input `src` matches a newtype's `inner_type`.
pub(crate) fn ctor_input_matches_inner(src: &str, inner_type: &str) -> bool {
    if src == "*" {
        return true;
    }
    let src_ref = braces_ir::parse_qualified_type_ref(src);
    let inner_ref = braces_ir::parse_qualified_type_ref(inner_type);
    if let (Some(sr), Some(ir)) = (src_ref, inner_ref)
        && let (Some(sq), Some(iq)) = (sr.qualifier, ir.qualifier)
        && sq != iq
    {
        return false;
    }
    let src_leaf = braces_ir::strip_type_wrappers_to_leaf(src);
    let inner_leaf = braces_ir::strip_type_wrappers_to_leaf(inner_type);
    !src_leaf.is_empty()
        && (src_leaf == inner_leaf
            || (matches!(inner_leaf, "String" | "str") && src_leaf.eq_ignore_ascii_case("str")))
}

fn collect_rust_unvalidated_ctor_inputs(
    root: &Node<'_, StrDoc<BracesLang>>,
    out: &mut BTreeMap<String, BTreeSet<String>>,
) {
    for node in root.dfs().filter(|n| n.kind() == "impl_item") {
        if is_rust_cfg_test_item(&node) {
            continue;
        }
        let Some(ty_node) = node.field("type") else {
            continue;
        };
        let ty_txt = ty_node.text();
        let target = braces_ir::peel_receiver_base_type(ty_txt.trim());
        if target.is_empty() {
            continue;
        }
        if let Some(tr) = node.field("trait") {
            if let Some(src) = extract_rust_from_source(&tr.text()) {
                out.entry(target).or_default().insert(src);
            }
            continue;
        }
        collect_rust_inherent_unguarded_inputs(&node, &target, out);
    }
}

fn extract_rust_from_source(trait_txt: &str) -> Option<String> {
    let trimmed = trait_txt.trim();
    if trimmed.contains("TryFrom") {
        return None;
    }
    let rest = trimmed
        .strip_prefix("From<")
        .or_else(|| trimmed.split("::From<").nth(1))?;
    let src_clean = braces_ir::strip_type_wrappers_to_leaf(rest.trim_end_matches('>').trim());
    (!src_clean.is_empty()).then(|| src_clean.to_string())
}

fn collect_rust_inherent_unguarded_inputs(
    impl_node: &Node<'_, StrDoc<BracesLang>>,
    target: &str,
    out: &mut BTreeMap<String, BTreeSet<String>>,
) {
    let Some(body) = impl_node.field("body") else {
        return;
    };
    for item in body.children().filter(|c| c.kind() == "function_item") {
        if !is_unguarded_rust_pub_ctor(&item, target) {
            continue;
        }
        let Some(params) = item.field("parameters") else {
            continue;
        };
        for pty in params
            .children()
            .filter(|c| c.kind() == "parameter")
            .filter_map(|p| p.field("type"))
        {
            let p_txt = pty.text();
            let clean = braces_ir::strip_type_wrappers_to_leaf(p_txt.trim());
            if !clean.is_empty() {
                out.entry(target.to_string()).or_default().insert(clean.to_string());
            }
        }
    }
}

fn is_unguarded_rust_pub_ctor(item: &Node<'_, StrDoc<BracesLang>>, target: &str) -> bool {
    let is_pub = item
        .children()
        .any(|c| c.kind() == "visibility_modifier" && c.text().trim() == "pub");
    if !is_pub {
        return false;
    }
    let Some(ret) = item.field("return_type") else {
        return false;
    };
    let ret_txt = ret.text();
    let ret_clean = braces_ir::strip_type_wrappers_to_leaf(ret_txt.trim().trim_start_matches("->").trim());
    if ret_clean != "Self" && ret_clean != target {
        return false;
    }
    let has_self = item
        .field("parameters")
        .is_some_and(|p| p.children().any(|c| c.kind() == "self_parameter"));
    !has_self
        && item
            .field("body")
            .is_some_and(|fn_body| !rust_body_has_validation_guard(&fn_body))
}

fn collect_go_unvalidated_ctor_inputs(
    root: &Node<'_, StrDoc<BracesLang>>,
    out: &mut BTreeMap<String, BTreeSet<String>>,
) {
    for node in root.dfs().filter(|n| n.kind() == "function_declaration") {
        let Some(fn_name) = node.field("name").map(|n| n.text().trim().to_string()) else {
            continue;
        };
        let Some(target) = fn_name
            .strip_prefix("New")
            .filter(|t| t.chars().next().is_some_and(char::is_uppercase))
        else {
            continue;
        };
        let Some(res) = node.field("result") else {
            continue;
        };
        let res_txt = res.text();
        if res_txt.contains("error") || res_txt.trim().trim_start_matches('*') != target {
            continue;
        }
        if !node.field("body").is_some_and(|b| go_body_has_guard(&b)) {
            out.entry(target.to_string()).or_default().insert("*".to_string());
        }
    }
}

fn rust_body_has_validation_guard(body: &Node<'_, StrDoc<BracesLang>>) -> bool {
    body.dfs().any(|desc| is_rust_guard_node(&desc))
}

fn is_rust_guard_node(desc: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let kind = desc.kind();
    if kind.contains("comment") {
        return false;
    }
    match kind.as_ref() {
        "if_expression" | "match_expression" | "try_expression" => true,
        "macro_invocation" => rust_macro_is_guard(desc),
        "call_expression" => rust_call_is_guard(desc),
        "type_identifier" | "identifier" => desc.text().trim().starts_with("NonZero"),
        _ => false,
    }
}

fn rust_macro_is_guard(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(mac) = node.field("macro") else {
        return false;
    };
    let text = mac.text();
    let leaf = text.trim().rsplit("::").next().unwrap_or(text.trim());
    RUST_GUARD_MACROS.contains(&leaf)
}

fn rust_call_is_guard(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(func) = node.field("function") else {
        return false;
    };
    let text = func.text();
    let leaf = text
        .trim()
        .rsplit(['.', ':'])
        .next()
        .unwrap_or(text.trim())
        .split('<')
        .next()
        .unwrap_or("")
        .trim();
    RUST_GUARD_CALLEES.iter().any(|g| leaf.contains(g))
}

fn go_body_has_guard(body: &Node<'_, StrDoc<BracesLang>>) -> bool {
    for desc in body.dfs() {
        let kind = desc.kind();
        if kind.contains("comment") {
            continue;
        }
        if matches!(
            kind.as_ref(),
            "if_statement" | "expression_switch_statement" | "type_switch_statement"
        ) {
            return true;
        }
        if kind == "call_expression"
            && let Some(func) = desc.field("function")
        {
            let text = func.text();
            let leaf = text.trim().rsplit('.').next().unwrap_or(text.trim());
            if leaf == "panic" || leaf.contains("validate") || leaf.contains("Validate") {
                return true;
            }
        }
    }
    false
}

pub(super) fn mark_newtype_if_unvalidated(
    facts: &mut NewtypeFacts,
    srcs: &BTreeSet<String>,
) -> bool {
    if facts.is_type_alias() || facts.has_unvalidated_constructor {
        return false;
    }
    if srcs
        .iter()
        .any(|s| ctor_input_matches_inner(s, &facts.inner_type))
    {
        facts.has_unvalidated_constructor = true;
        return true;
    }
    false
}
