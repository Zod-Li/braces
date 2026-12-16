use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::EscapeHatchKind;

use crate::BracesLang;
use crate::rust_lex::split_rust_meta_args;

use super::cfg_pred::peel_rust_attr_body;
use super::{EscapeScanCtx, EscapeSpec, build_escape_finding};

pub(super) fn is_rust_test_fn(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    if node.kind() != "function_item" {
        return false;
    }
    let mut prev = node.prev();
    while let Some(sib) = prev {
        if sib.kind() == "attribute_item" {
            if rust_attr_is_test_marker(&sib.text()) {
                return true;
            }
        } else if !sib.kind().contains("comment") {
            break;
        }
        prev = sib.prev();
    }
    false
}

fn rust_attr_is_test_marker(raw: &str) -> bool {
    let Some((_, inner)) = peel_rust_attr_body(raw) else {
        return false;
    };
    meta_item_is_test(&inner)
}

fn meta_item_is_test(raw: &str) -> bool {
    let trimmed = raw.trim();
    if let Some(after_cfg) = trimmed.strip_prefix("cfg_attr")
        && let Some(body) = after_cfg
            .trim_start()
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
    {
        return split_rust_meta_args(body)
            .into_iter()
            .skip(1)
            .any(meta_item_is_test);
    }
    let path_part = trimmed.split(['(', '=']).next().unwrap_or(trimmed).trim();
    let leaf = path_part.rsplit("::").next().unwrap_or(path_part).trim();
    matches!(leaf, "test" | "rstest" | "test_case" | "quickcheck" | "proptest")
}

pub(super) fn check_test_double_pollution(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &mut EscapeScanCtx<'_>,
) {
    let kind = node.kind();
    let is_type_decl = matches!(
        kind.as_ref(),
        "struct_item"
            | "enum_item"
            | "class_declaration"
            | "abstract_class_declaration"
            | "class_definition"
            | "record_declaration"
            | "object_declaration"
            | "interface_declaration"
            | "type_spec"
            | "type_alias_declaration"
            | "type_alias_statement"
            | "type_item"
            | "type_alias"
    );
    if is_type_decl
        && let Some(name) = extract_decl_ident(node)
        && is_test_double_type_name(&name)
    {
        let spec = EscapeSpec {
            rule_id: "escape-prod-test-double",
            kind: EscapeHatchKind::TestPollution,
            message: "Disallow test-double types (`Mock*`, `InMemory*`, `Fake*`, `Stub*`) in production source files",
            reason: None,
        };
        ctx.out
            .push(build_escape_finding(ctx.rel_path, ctx.lang, node, &spec));
        return;
    }
    let is_fn_decl = matches!(
        kind.as_ref(),
        "function_item"
            | "function_definition"
            | "function_declaration"
            | "method_declaration"
            | "method_definition"
    );
    if is_fn_decl
        && let Some(name) = extract_decl_ident(node)
        && is_test_hook_fn_name(&name)
    {
        let spec = EscapeSpec {
            rule_id: "escape-prod-test-double",
            kind: EscapeHatchKind::TestPollution,
            message: "Disallow test-only helper constructors (`*_for_test`, `for_test`, `new_for_test`) in production source files",
            reason: None,
        };
        ctx.out
            .push(build_escape_finding(ctx.rel_path, ctx.lang, node, &spec));
    }
}

fn extract_decl_ident(node: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    if node.kind() == "type_alias_statement" {
        let left = node.field("left")?;
        let id = if left.kind() == "identifier" {
            left
        } else {
            left.dfs().find(|c| c.kind() == "identifier")?
        };
        let clean = id.text().trim().to_string();
        return (!clean.is_empty()).then_some(clean);
    }
    node.field("name")
        .or_else(|| {
            node.children()
                .find(|c| matches!(c.kind().as_ref(), "type_identifier" | "simple_identifier"))
        })
        .map(|n| n.text().trim().trim_matches('`').trim().to_string())
        .filter(|s| !s.is_empty())
}

fn is_test_double_type_name(name: &str) -> bool {
    for prefix in ["Mock", "InMemory", "Fake", "Stub"] {
        if name == prefix {
            return true;
        }
        if let Some(rest) = name.strip_prefix(prefix)
            && rest.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        {
            return true;
        }
    }
    false
}

fn is_test_hook_fn_name(name: &str) -> bool {
    matches!(name, "for_test" | "for_tests" | "new_for_test" | "new_test")
        || name.ends_with("_for_test")
        || name.ends_with("_for_tests")
        || name.ends_with("ForTest")
        || name.ends_with("ForTests")
}
