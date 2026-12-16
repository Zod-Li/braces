use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_syntax::BracesLang;

use super::ImportCtx;

const JVM_ALIASED_SUBPKG_TAILS: &[&str] = &[
    "internal", "impl", "private", "detail", "api", "spi", "contracts", "ports", "models",
    "schemas",
];

pub(super) fn is_plausible_jvm_inline_fqn(
    ctx: &ImportCtx<'_>,
    node: &Node<'_, StrDoc<BracesLang>>,
    segs: &[String],
    raw_pkg: &str,
    trailing: &[String],
) -> bool {
    let has_upper_type = trailing
        .iter()
        .any(|t| t.chars().next().is_some_and(char::is_uppercase));
    let valid_pkg_shape = raw_pkg.contains('.')
        || ctx
            .registry
            .is_some_and(|r| r.is_declared_jvm_package(raw_pkg))
        || (ctx.registry.is_none()
            && matches!(segs[0].as_str(), "com" | "org" | "io" | "net" | "dev"));
    has_upper_type && valid_pkg_shape && !is_jvm_ident_bound_in_ancestors(node, &segs[0])
}

fn is_jvm_ident_bound_in_ancestors(node: &Node<'_, StrDoc<BracesLang>>, target: &str) -> bool {
    for anc in node.ancestors() {
        if matches!(
            anc.kind().as_ref(),
            "method_declaration"
                | "constructor_declaration"
                | "class_body"
                | "function_declaration"
                | "lambda_expression"
        ) && ancestor_declares_jvm_name(&anc, target)
        {
            return true;
        }
    }
    false
}

fn ancestor_declares_jvm_name(anc: &Node<'_, StrDoc<BracesLang>>, target: &str) -> bool {
    for desc in anc.dfs() {
        let is_decl = matches!(
            desc.kind().as_ref(),
            "variable_declarator"
                | "formal_parameter"
                | "spread_parameter"
                | "enhanced_for_statement"
                | "catch_formal_parameter"
                | "parameter"
                | "class_parameter"
                | "variable_declaration"
        );
        if is_decl
            && desc
                .field("name")
                .or_else(|| desc.children().find(|c| c.kind() == "simple_identifier"))
                .is_some_and(|n| n.text().trim() == target)
        {
            return true;
        }
    }
    false
}

pub(super) fn restore_aliased_jvm_subpkg_segments(
    ctx: &ImportCtx<'_>,
    raw_pkg: &str,
    resolved_pkg: &str,
    trailing: Vec<String>,
) -> Vec<String> {
    if raw_pkg == resolved_pkg {
        return trailing;
    }
    if let Some(root) = ctx
        .registry
        .and_then(|reg| reg.jvm_root_for_package(resolved_pkg))
        && raw_pkg.len() > root.len()
        && raw_pkg.starts_with(root)
        && raw_pkg.as_bytes()[root.len()] == b'.'
    {
        let mut out: Vec<String> = raw_pkg[root.len() + 1..]
            .split('.')
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        out.extend(trailing);
        return out;
    }
    let segs: Vec<&str> = raw_pkg.split('.').filter(|s| !s.is_empty()).collect();
    if segs.len() < 2 {
        return trailing;
    }
    let mut split_at = segs.len();
    while split_at > 1 {
        let tail = segs[split_at - 1];
        let is_subpkg = JVM_ALIASED_SUBPKG_TAILS
            .iter()
            .any(|k| tail.eq_ignore_ascii_case(k));
        if is_subpkg && !tail.eq_ignore_ascii_case(resolved_pkg) {
            split_at -= 1;
        } else {
            break;
        }
    }
    if split_at == segs.len() {
        return trailing;
    }
    let mut out: Vec<String> = segs[split_at..].iter().map(|s| (*s).to_string()).collect();
    out.extend(trailing);
    out
}
