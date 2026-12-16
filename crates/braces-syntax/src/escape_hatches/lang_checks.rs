use std::collections::BTreeSet;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::EscapeHatchKind;

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;
use crate::rust_lex::split_rust_meta_args;

use super::cfg_pred::peel_rust_attr_body;
use super::{EscapeScanCtx, EscapeSpec, build_escape_finding};

#[derive(Default)]
pub(crate) struct GoUnsafeBindings {
    pub aliases: BTreeSet<String>,
    pub dot_imported: bool,
}

pub(super) fn check_rust_escape(node: &Node<'_, StrDoc<BracesLang>>, ctx: &mut EscapeScanCtx<'_>) {
    let kind = node.kind();
    let spec = if is_rust_unsafe_node(node, kind.as_ref()) {
        Some(EscapeSpec {
            rule_id: "escape-rs-unsafe",
            kind: EscapeHatchKind::UnsafeBlock,
            message: "Disallow new `unsafe` block, fn, impl, trait, or extern in production code",
            reason: None,
        })
    } else if kind == "call_expression" && is_rust_unwrap_call(node) {
        Some(EscapeSpec {
            rule_id: "escape-rs-unwrap",
            kind: EscapeHatchKind::UnsafeBlock,
            message: "Disallow `.unwrap()` panic escape in production code; use `?` or explicit error handling",
            reason: None,
        })
    } else {
        None
    };
    if let Some(found) = spec {
        ctx.out
            .push(build_escape_finding(ctx.rel_path, ctx.lang, node, &found));
    }
}

pub(super) fn check_rust_attr_escape(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &mut EscapeScanCtx<'_>,
) {
    let Some((_, body)) = peel_rust_attr_body(&node.text()) else {
        return;
    };
    if meta_is_rust_unsafe_attr(&body) {
        let spec = EscapeSpec {
            rule_id: "escape-rs-unsafe",
            kind: EscapeHatchKind::UnsafeBlock,
            message: "Disallow `#[unsafe(...)]` attribute in production Rust code",
            reason: None,
        };
        ctx.out
            .push(build_escape_finding(ctx.rel_path, ctx.lang, node, &spec));
    }
}

fn meta_is_rust_unsafe_attr(meta: &str) -> bool {
    let trimmed = meta.trim();
    if let Some((head, _)) = trimmed.split_once('(')
        && head.trim() == "unsafe"
    {
        return true;
    }
    if let Some(after_cfg) = trimmed.strip_prefix("cfg_attr")
        && let Some(body) = after_cfg
            .trim_start()
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
    {
        return split_rust_meta_args(body)
            .into_iter()
            .skip(1)
            .any(meta_is_rust_unsafe_attr);
    }
    false
}

fn is_rust_unsafe_node(node: &Node<'_, StrDoc<BracesLang>>, kind: &str) -> bool {
    if kind == "unsafe_block" {
        return true;
    }
    if matches!(kind, "function_item" | "function_signature_item") {
        return node.children().any(|c| {
            c.kind() == "function_modifiers"
                && c.children()
                    .any(|tok| !tok.is_named() && tok.text().trim() == "unsafe")
        });
    }
    matches!(kind, "impl_item" | "trait_item" | "foreign_mod_item")
        && node
            .children()
            .any(|c| !c.is_named() && c.text().trim() == "unsafe")
}

fn is_rust_unwrap_call(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(mut func) = node.field("function") else {
        return false;
    };
    func = peel_rust_parens(func);
    if func.kind() == "field_expression" {
        return func
            .field("field")
            .is_some_and(|f| matches!(f.text().trim(), "unwrap" | "unwrap_unchecked"));
    }
    let target = if func.kind() == "generic_function" {
        func.field("function").map_or(func, peel_rust_parens)
    } else {
        func
    };
    if target.kind() == "scoped_identifier" {
        return is_rust_scoped_unwrap(&target);
    }
    false
}

fn peel_rust_parens(mut node: Node<'_, StrDoc<BracesLang>>) -> Node<'_, StrDoc<BracesLang>> {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = node.children().find(is_non_comment_named) else {
            break;
        };
        node = inner;
    }
    node
}

fn is_rust_scoped_unwrap(target: &Node<'_, StrDoc<BracesLang>>) -> bool {
    if let Some(path) = target.field("path")
        && path.kind() == "bracketed_type"
        && let Some(method) = target.field("name")
    {
        let clean_path = crate::rust_lex::strip_rust_comments(&path.text());
        let inner = clean_path
            .trim()
            .strip_prefix('<')
            .and_then(|s| s.strip_suffix('>'))
            .unwrap_or(&clean_path);
        let owner = braces_ir::strip_type_wrappers_to_leaf(inner);
        return matches!(method.text().trim(), "unwrap" | "unwrap_unchecked" | "expect")
            && matches!(owner, "Option" | "Result");
    }
    let clean_target = crate::rust_lex::strip_rust_comments(&target.text());
    let stripped = strip_balanced_angle_brackets(&clean_target);
    let segs: Vec<&str> = stripped
        .split("::")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if segs.len() >= 2 {
        let method = segs[segs.len() - 1];
        let owner = segs[segs.len() - 2];
        return matches!(method, "unwrap" | "unwrap_unchecked" | "expect")
            && matches!(owner, "Option" | "Result");
    }
    false
}

fn strip_balanced_angle_brackets(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut depth = 0usize;
    for ch in raw.chars() {
        match ch {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}

/// Collects local identifiers bound to Go's `"unsafe"` package, respecting `package` header
/// presence (full Go file vs snippet mode) and Go interpreted/raw string escape decoding.
pub(super) fn collect_go_unsafe_bindings(root: &Node<'_, StrDoc<BracesLang>>) -> GoUnsafeBindings {
    let has_package_clause = root.children().any(|c| c.kind() == "package_clause");
    let mut bindings = GoUnsafeBindings::default();
    let mut saw_unsafe_import = false;
    for spec in root.dfs().filter(|n| n.kind() == "import_spec") {
        let Some(path) = spec.field("path") else {
            continue;
        };
        let Some(clean) = unquote_go_string_literal(&path.text()) else {
            continue;
        };
        if clean != "unsafe" {
            continue;
        }
        saw_unsafe_import = true;
        match spec.field("name").map(|n| n.text().trim().to_string()) {
            Some(a) if a == "_" => {}
            Some(a) if a == "." => bindings.dot_imported = true,
            Some(a) if !a.is_empty() => {
                bindings.aliases.insert(a);
            }
            _ => {
                bindings.aliases.insert("unsafe".to_string());
            }
        }
    }
    if !saw_unsafe_import && !has_package_clause {
        bindings.aliases.insert("unsafe".to_string());
    }
    bindings
}

fn unquote_go_string_literal(raw: &str) -> Option<String> {
    let t = raw.trim();
    if let Some(inner) = t.strip_prefix('`').and_then(|s| s.strip_suffix('`')) {
        return Some(inner.to_string());
    }
    let inner = t.strip_prefix('"').and_then(|s| s.strip_suffix('"'))?;
    let bytes = inner.as_bytes();
    let mut out = String::with_capacity(inner.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'\\' {
            let ch = inner[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let (decoded, next_i) = decode_go_escape(inner, i + 1)?;
        out.push(decoded);
        i = next_i;
    }
    Some(out)
}

fn decode_go_escape(s: &str, idx: usize) -> Option<(char, usize)> {
    let b = *s.as_bytes().get(idx)?;
    match b {
        b'x' => {
            let hex = s.get(idx + 1..idx + 3)?;
            let val = u32::from_str_radix(hex, 16).ok()?;
            Some((char::from_u32(val)?, idx + 3))
        }
        b'u' => {
            let hex = s.get(idx + 1..idx + 5)?;
            let val = u32::from_str_radix(hex, 16).ok()?;
            Some((char::from_u32(val)?, idx + 5))
        }
        b'U' => {
            let hex = s.get(idx + 1..idx + 9)?;
            let val = u32::from_str_radix(hex, 16).ok()?;
            Some((char::from_u32(val)?, idx + 9))
        }
        b'0'..=b'7' => {
            let oct = s.get(idx..idx + 3)?;
            let val = u32::from_str_radix(oct, 8).ok()?;
            Some((char::from_u32(val)?, idx + 3))
        }
        _ => Some((char::from(b), idx + 1)),
    }
}

const GO_UNSAFE_DOT_CALLS: &[&str] = &[
    "Pointer",
    "Slice",
    "SliceData",
    "String",
    "StringData",
    "Add",
    "Sizeof",
    "Offsetof",
    "Alignof",
];

pub(super) fn check_go_escape(node: &Node<'_, StrDoc<BracesLang>>, ctx: &mut EscapeScanCtx<'_>) {
    if is_go_aliased_unsafe(node, ctx) || is_go_dot_unsafe(node, ctx) {
        let spec = EscapeSpec {
            rule_id: "escape-go-unsafe",
            kind: EscapeHatchKind::UnsafeBlock,
            message: "Disallow `unsafe` package memory-safety escape in production Go code",
            reason: None,
        };
        ctx.out
            .push(build_escape_finding(ctx.rel_path, ctx.lang, node, &spec));
    }
}

fn is_go_aliased_unsafe(node: &Node<'_, StrDoc<BracesLang>>, ctx: &EscapeScanCtx<'_>) -> bool {
    let field_name = match node.kind().as_ref() {
        "selector_expression" => "operand",
        "qualified_type" => "package",
        _ => return false,
    };
    let Some(ident_node) = node.field(field_name) else {
        return false;
    };
    let name = ident_node.text().trim().to_string();
    ctx.go_unsafe.aliases.contains(&name) && !is_go_ident_shadowed(ctx, &name, node.range().start)
}

fn is_go_dot_unsafe(node: &Node<'_, StrDoc<BracesLang>>, ctx: &EscapeScanCtx<'_>) -> bool {
    if !ctx.go_unsafe.dot_imported {
        return false;
    }
    let pos = node.range().start;
    match node.kind().as_ref() {
        "call_expression" => node.field("function").is_some_and(|f| {
            let name = f.text().trim().to_string();
            GO_UNSAFE_DOT_CALLS.contains(&name.as_str()) && !is_go_ident_shadowed(ctx, &name, pos)
        }),
        "type_identifier" => {
            node.text().trim() == "Pointer"
                && node.parent().is_none_or(|p| p.kind() != "qualified_type")
                && !is_go_ident_shadowed(ctx, "Pointer", pos)
        }
        _ => false,
    }
}

fn is_go_ident_shadowed(ctx: &EscapeScanCtx<'_>, ident: &str, pos: usize) -> bool {
    ctx.type_env
        .is_some_and(|env| env.is_import_shadowed_at(ident, pos))
}

pub(super) fn check_jvm_escape(node: &Node<'_, StrDoc<BracesLang>>, ctx: &mut EscapeScanCtx<'_>) {
    let spec = if is_empty_jvm_catch(node, ctx.lang) {
        Some(EscapeSpec {
            rule_id: "escape-jvm-empty-catch",
            kind: EscapeHatchKind::SilentExceptionSwallow,
            message: "Disallow empty `catch` blocks silently swallowing exceptions",
            reason: None,
        })
    } else if is_jvm_reflection_bypass(node, ctx.lang) {
        Some(EscapeSpec {
            rule_id: "escape-jvm-reflection-bypass",
            kind: EscapeHatchKind::ReflectionBypass,
            message: "Disallow bypassing encapsulation via `setAccessible(true)`, `trySetAccessible()`, or `isAccessible = true`",
            reason: None,
        })
    } else {
        None
    };
    if let Some(found) = spec {
        ctx.out
            .push(build_escape_finding(ctx.rel_path, ctx.lang, node, &found));
    }
}

fn is_jvm_reflection_bypass(node: &Node<'_, StrDoc<BracesLang>>, lang: BracesLang) -> bool {
    match (lang, node.kind().as_ref()) {
        (BracesLang::Java, "method_invocation") => is_java_reflection_call(node),
        (BracesLang::Kotlin, "call_expression") => is_kotlin_reflection_call(node),
        (BracesLang::Kotlin, "assignment") => is_kotlin_accessible_assignment(node),
        _ => false,
    }
}

fn is_java_reflection_call(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(name_node) = node.field("name") else {
        return false;
    };
    let name = name_node.text();
    let Some(args) = node.field("arguments") else {
        return false;
    };
    let named_args: Vec<_> = args.children().filter(is_non_comment_named).collect();
    match name.trim() {
        "trySetAccessible" => named_args.is_empty(),
        "setAccessible" => named_args.last().is_some_and(is_jvm_boolean_true_expr),
        _ => false,
    }
}

fn is_kotlin_reflection_call(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(callee) = node.children().find(is_non_comment_named) else {
        return false;
    };
    let Some(method_name) = extract_kotlin_callee_name(&callee) else {
        return false;
    };
    let Some(val_args) = node
        .children()
        .find(|c| c.kind() == "call_suffix")
        .and_then(|s| s.children().find(|c| c.kind() == "value_arguments"))
    else {
        return false;
    };
    let args: Vec<_> = val_args
        .children()
        .filter(|c| c.kind() == "value_argument")
        .collect();
    match method_name.as_str() {
        "trySetAccessible" => args.is_empty(),
        "setAccessible" => args.last().is_some_and(kotlin_arg_is_true),
        _ => false,
    }
}

fn kotlin_arg_is_true(arg: &Node<'_, StrDoc<BracesLang>>) -> bool {
    arg.children()
        .filter(is_non_comment_named)
        .last()
        .is_some_and(|v| is_jvm_boolean_true_expr(&v))
}

fn is_kotlin_accessible_assignment(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let mut named = node.children().filter(is_non_comment_named);
    let (Some(lhs), Some(rhs)) = (named.next(), named.last()) else {
        return false;
    };
    let clean_lhs = peel_jvm_expr_wrappers(&lhs);
    let is_accessible_lhs = extract_kotlin_callee_name(&clean_lhs).as_deref() == Some("isAccessible")
        || crate::jvm_modifiers::clean_jvm_type_text(&clean_lhs)
            .trim()
            .ends_with(".isAccessible");
    is_accessible_lhs && is_jvm_boolean_true_expr(&rhs)
}

fn is_jvm_boolean_true_expr(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let cur = peel_jvm_expr_wrappers(node);
    let clean = crate::jvm_modifiers::clean_jvm_type_text(&cur);
    matches!(clean.trim(), "true" | "Boolean.TRUE" | "java.lang.Boolean.TRUE")
}

fn peel_jvm_expr_wrappers<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
) -> Node<'a, StrDoc<BracesLang>> {
    let mut cur = node.clone();
    for _ in 0..16 {
        let next = match cur.kind().as_ref() {
            "parenthesized_expression" | "annotated_expression" | "as_expression" => {
                cur.children().find(is_non_comment_named)
            }
            "cast_expression" => cur.field("value"),
            _ => None,
        };
        let Some(inner) = next else {
            break;
        };
        cur = inner;
    }
    cur
}

fn extract_kotlin_callee_name(callee: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    if callee.kind() == "simple_identifier" {
        return Some(callee.text().trim().to_string());
    }
    if callee.kind() == "navigation_expression" {
        return callee
            .children()
            .filter(|c| c.kind() == "navigation_suffix")
            .last()
            .and_then(|s| s.children().find(|c| c.kind() == "simple_identifier"))
            .map(|id| id.text().trim().to_string());
    }
    None
}

pub(super) fn peel_text_parens(s: &str) -> &str {
    crate::shape::helpers::peel_non_tuple_parens(s)
}

fn is_empty_jvm_catch(node: &Node<'_, StrDoc<BracesLang>>, lang: BracesLang) -> bool {
    match (lang, node.kind().as_ref()) {
        (BracesLang::Java, "catch_clause") => is_empty_brace_block_child(node),
        (BracesLang::Kotlin, "catch_block") => {
            match node.children().find(|c| c.kind() == "statements") {
                None => true,
                Some(stmts) => !stmts.children().any(|c| {
                    is_non_comment_named(&c) && c.kind() != "empty_statement"
                }),
            }
        }
        _ => false,
    }
}

pub(super) fn is_empty_brace_block_child(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(block) = node
        .children()
        .find(|c| matches!(c.kind().as_ref(), "block" | "statement_block" | "statements"))
    else {
        return false;
    };
    !block
        .children()
        .any(|c| is_non_comment_named(&c) && c.kind() != "empty_statement")
}

pub(super) fn is_python_silent_pass(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(block) = node.children().find(|c| c.kind() == "block") else {
        return false;
    };
    let stmts: Vec<_> = block
        .children()
        .filter(is_non_comment_named)
        .collect();
    !stmts.is_empty() && stmts.iter().all(is_python_noop_stmt)
}

fn is_python_noop_stmt(stmt: &Node<'_, StrDoc<BracesLang>>) -> bool {
    if stmt.kind() == "pass_statement" {
        return true;
    }
    if stmt.kind() != "expression_statement" {
        return false;
    }
    let named: Vec<_> = stmt
        .children()
        .filter(is_non_comment_named)
        .collect();
    named.len() == 1
        && matches!(
            named[0].kind().as_ref(),
            "ellipsis"
                | "string"
                | "concatenated_string"
                | "integer"
                | "float"
                | "true"
                | "false"
                | "none"
        )
}

pub(super) fn is_python_fabricated_domain_default(
    node: &Node<'_, StrDoc<BracesLang>>,
    domain_fields: &[String],
) -> bool {
    let Some(func) = node.field("function") else {
        return false;
    };
    let Some((mod_opt, fn_name)) = crate::ast_utils::extract_python_callee_parts(&func) else {
        return false;
    };
    if fn_name != "getattr" || !matches!(mod_opt.as_deref(), None | Some("builtins")) {
        return false;
    }
    let Some(args) = node.field("arguments") else {
        return false;
    };
    let named_args: Vec<_> = args
        .children()
        .filter(is_non_comment_named)
        .collect();
    if named_args.len() < 3 {
        return false;
    }
    let attr_raw = named_args[1].text();
    let attr = attr_raw.trim().trim_matches(|c| c == '"' || c == '\'');
    let default_val = named_args[2].text();
    if default_val.trim() == "None" {
        return false;
    }
    domain_fields.iter().any(|f| f == attr)
}
