use std::collections::BTreeSet;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{is_known_external_stdlib_type, peel_receiver_base_type};
use braces_syntax::{BracesLang, ScopedTypeEnv};

use super::refs::RefSink;

pub(super) struct DotRefCtx<'a> {
    pub lang: BracesLang,
    pub enclosing_owner: Option<&'a str>,
    pub type_env: Option<&'a ScopedTypeEnv>,
    pub known_types: &'a BTreeSet<String>,
}

/// Resolves receiver types with smart-pointer peeling and positive stdlib short-circuit (C1).
pub(super) fn record_typed_dot_member_ref(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &DotRefCtx<'_>,
    sink: &mut RefSink<'_>,
) {
    let Some((recv_node, member)) = extract_dot_call_target(node) else {
        return;
    };
    let recv = recv_node.text();
    let recv_clean = recv
        .trim()
        .trim_start_matches('&')
        .trim_start_matches("mut ")
        .trim();

    if matches!(recv_clean, "self" | "this")
        && let Some(own) = ctx.enclosing_owner
    {
        record_dual_member(sink, own, &member);
        return;
    }
    if try_resolve_receiver_via_env(&recv_node, &member, ctx, sink)
        || record_uppercase_receiver_ref(recv_clean, &member, ctx, sink)
    {
        return;
    }
    if !recv_clean.is_empty()
        && recv_clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        sink.record_qualified(&format!("{recv_clean}.{member}"));
    }
    sink.record_unresolved_method(&member);
}

fn record_dual_member(sink: &mut RefSink<'_>, owner: &str, member: &str) {
    sink.record_qualified(&format!("{owner}.{member}"));
    sink.record_qualified(&format!("{owner}::{member}"));
}

fn record_uppercase_receiver_ref(
    recv_clean: &str,
    member: &str,
    ctx: &DotRefCtx<'_>,
    sink: &mut RefSink<'_>,
) -> bool {
    let recv_owner = recv_clean
        .strip_suffix(".Companion")
        .or_else(|| recv_clean.strip_suffix("::Companion"))
        .unwrap_or(recv_clean);
    if let Some((outer_raw, _)) = recv_owner.rsplit_once('.') {
        let outer = outer_raw.rsplit('.').next().unwrap_or(outer_raw).trim();
        if outer.chars().next().is_some_and(char::is_uppercase) && ctx.known_types.contains(outer) {
            record_dual_member(sink, outer, member);
        }
    }
    let head = recv_owner.rsplit(['.', ':']).next().unwrap_or_default().trim();
    if !head.chars().next().is_some_and(char::is_uppercase) {
        return false;
    }
    record_dual_member(sink, head, member);
    if !ctx.known_types.contains(head) && !is_known_external_stdlib_type(head) {
        sink.record_unresolved_method(&format!("{head}?{member}"));
    }
    true
}

fn try_resolve_receiver_via_env(
    recv_node: &Node<'_, StrDoc<BracesLang>>,
    member: &str,
    ctx: &DotRefCtx<'_>,
    sink: &mut RefSink<'_>,
) -> bool {
    let Some(env) = ctx.type_env else {
        return false;
    };
    let resolved = env.resolve_expr_types(recv_node, ctx.lang);
    if resolved.is_empty() {
        return false;
    }
    let peeled: Vec<String> = resolved
        .iter()
        .map(|ty| peel_receiver_base_type(ty).trim_end_matches('?').to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if peeled.is_empty() {
        return false;
    }
    let known_hits: Vec<&String> = peeled
        .iter()
        .filter(|s| ctx.known_types.contains(s.as_str()))
        .collect();
    if !known_hits.is_empty() {
        record_qualified_all(sink, &known_hits, member);
        return true;
    }
    if peeled.iter().all(|s| is_known_external_stdlib_type(s)) {
        let refs: Vec<&String> = peeled.iter().collect();
        record_qualified_all(sink, &refs, member);
        return true;
    }
    for short in peeled.iter().filter(|s| !is_known_external_stdlib_type(s)) {
        if short.len() >= 2 && short.chars().next().is_some_and(char::is_uppercase) {
            record_qualified_one(sink, short, member);
            sink.record_unresolved_method(&format!("{short}?{member}"));
        } else {
            sink.record_unresolved_method(member);
        }
    }
    true
}

fn record_qualified_all(sink: &mut RefSink<'_>, owners: &[&String], member: &str) {
    for short in owners {
        record_qualified_one(sink, short, member);
    }
}

fn record_qualified_one(sink: &mut RefSink<'_>, owner: &str, member: &str) {
    sink.record_qualified(&format!("{owner}.{member}"));
    sink.record_qualified(&format!("{owner}::{member}"));
}

/// Records Rust `Owner::Member` or `module::ident` qualified references without leaking `::member` for concrete types.
pub(super) fn record_rust_scoped_ref(
    node: &Node<'_, StrDoc<BracesLang>>,
    enclosing_owner: Option<&str>,
    sink: &mut RefSink<'_>,
) {
    let Some(name_node) = node.field("name") else {
        return;
    };
    let member = name_node.text().trim().to_string();
    if member.is_empty() {
        return;
    }
    if let Some(path_node) = node.field("path") {
        let raw_path = path_node.text();
        let owner_seg = raw_path
            .trim()
            .rsplit("::")
            .next()
            .unwrap_or_default()
            .split('<')
            .next()
            .unwrap_or_default()
            .trim();
        let resolved_owner = if owner_seg == "Self" {
            enclosing_owner.unwrap_or("Self")
        } else {
            owner_seg
        };
        if !resolved_owner.is_empty() {
            sink.record_qualified(&format!("{resolved_owner}::{member}"));
        }
        if resolved_owner.chars().next().is_some_and(char::is_lowercase) {
            sink.record_qualified(&format!("::{member}"));
        }
    } else {
        sink.record_qualified(&format!("::{member}"));
    }
}

fn extract_dot_call_target<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
) -> Option<(Node<'a, StrDoc<BracesLang>>, String)> {
    if node.kind() == "navigation_expression" {
        let mut children = node.children();
        let recv = children.next()?;
        let suffix = children.find(|c| c.kind() == "navigation_suffix")?;
        let member = suffix
            .children()
            .find(|c| c.kind() == "simple_identifier")?
            .text()
            .trim()
            .to_string();
        return (!member.is_empty()).then_some((recv, member));
    }
    if node.kind() == "method_invocation" {
        let member = node.field("name")?.text().trim().to_string();
        if member.is_empty() {
            return None;
        }
        return Some((node.field("object")?, member));
    }
    let member = node
        .field("field")
        .or_else(|| node.field("property"))
        .or_else(|| node.field("attribute"))?
        .text()
        .trim()
        .to_string();
    if member.is_empty() {
        return None;
    }
    let recv = node
        .field("value")
        .or_else(|| node.field("object"))
        .or_else(|| node.field("operand"))?;
    Some((recv, member))
}
