use std::collections::BTreeSet;

use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, Node};
use braces_ir::EscapeHatchKind;

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;
use crate::import_ast::{PyImportStmtFacts, extract_python_import_node};
use crate::type_infer::ScopedTypeEnv;

use super::lang_checks::{is_python_fabricated_domain_default, is_python_silent_pass};
use super::{EscapeScanCtx, EscapeSpec, build_escape_finding};

/// Python `typing.Any`, `typing.cast`, and `inspect` sniffing aliases collected from file imports.
#[derive(Default)]
pub(crate) struct PyAnyAliases {
    pub any_idents: BTreeSet<String>,
    pub literal_idents: BTreeSet<String>,
    pub annotated_idents: BTreeSet<String>,
    pub cast_fns: BTreeSet<String>,
    pub typing_mods: BTreeSet<String>,
    pub inspect_mods: BTreeSet<String>,
    pub inspect_sniff_fns: BTreeSet<String>,
}

const INSPECT_SNIFF_NAMES: &[&str] = &["signature", "getargspec", "getfullargspec"];

pub(super) fn collect_python_any_aliases(root: &Node<'_, StrDoc<BracesLang>>) -> PyAnyAliases {
    let mut out = PyAnyAliases::default();
    out.any_idents.insert("Any".to_string());
    out.literal_idents.insert("Literal".to_string());
    out.annotated_idents.insert("Annotated".to_string());
    out.typing_mods.insert("typing".to_string());
    out.typing_mods.insert("typing_extensions".to_string());
    for node in root.dfs() {
        let Some(facts) = extract_python_import_node(&node) else {
            continue;
        };
        record_py_escape_import_facts(facts, &mut out);
    }
    out
}

fn record_py_escape_import_facts(facts: PyImportStmtFacts, out: &mut PyAnyAliases) {
    match facts {
        PyImportStmtFacts::Plain { items } => record_py_plain_escape_imports(items, out),
        PyImportStmtFacts::From {
            module_spec,
            is_wildcard,
            items,
            ..
        } => {
            if matches!(module_spec.as_str(), "typing" | "typing_extensions") {
                record_py_typing_from_imports(is_wildcard, items, out);
            } else if module_spec == "inspect" {
                record_py_inspect_from_imports(is_wildcard, items, out);
            }
        }
    }
}

fn record_py_plain_escape_imports(
    items: Vec<crate::import_ast::PyImportEntry>,
    out: &mut PyAnyAliases,
) {
    for entry in items {
        let local = entry.alias.unwrap_or_else(|| entry.orig.clone());
        match entry.orig.as_str() {
            "typing" | "typing_extensions" => {
                out.typing_mods.insert(local);
            }
            "inspect" => {
                out.inspect_mods.insert(local);
            }
            _ => {}
        }
    }
}

fn record_py_typing_from_imports(
    is_wildcard: bool,
    items: Vec<crate::import_ast::PyImportEntry>,
    out: &mut PyAnyAliases,
) {
    if is_wildcard {
        out.cast_fns.insert("cast".to_string());
    }
    for entry in items {
        let local = entry.alias.unwrap_or_else(|| entry.orig.clone());
        match entry.orig.as_str() {
            "Any" => {
                out.any_idents.insert(local);
            }
            "Literal" => {
                out.literal_idents.insert(local);
            }
            "Annotated" => {
                out.annotated_idents.insert(local);
            }
            "cast" => {
                out.cast_fns.insert(local);
            }
            _ => {}
        }
    }
}

fn record_py_inspect_from_imports(
    is_wildcard: bool,
    items: Vec<crate::import_ast::PyImportEntry>,
    out: &mut PyAnyAliases,
) {
    if is_wildcard {
        for &name in INSPECT_SNIFF_NAMES {
            out.inspect_sniff_fns.insert(name.to_string());
        }
    }
    for entry in items {
        if INSPECT_SNIFF_NAMES.contains(&entry.orig.as_str()) {
            out.inspect_sniff_fns
                .insert(entry.alias.unwrap_or(entry.orig));
        }
    }
}

pub(super) fn check_python_escape(node: &Node<'_, StrDoc<BracesLang>>, ctx: &mut EscapeScanCtx<'_>) {
    let spec = match node.kind().as_ref() {
        "type"
            if !should_skip_py_type_node(node)
                && is_python_any_type(node, &ctx.py_any_aliases, ctx.type_env) =>
        {
            Some(EscapeSpec {
                rule_id: "escape-py-dynamic-any",
                kind: EscapeHatchKind::DynamicAny,
                message: "Using `Any` type annotation to bypass static type checking",
                reason: None,
            })
        }
        "assignment" if is_python_type_alias_with_any(node, &ctx.py_any_aliases, ctx.type_env) => {
            Some(EscapeSpec {
                rule_id: "escape-py-dynamic-any",
                kind: EscapeHatchKind::DynamicAny,
                message: "Using `Any` in `TypeAlias` definition to bypass static type checking",
                reason: None,
            })
        }
        "call" if is_python_cast_to_any(node, &ctx.py_any_aliases, ctx.type_env) => {
            Some(EscapeSpec {
                rule_id: "escape-py-dynamic-any",
                kind: EscapeHatchKind::DynamicAny,
                message: "Using `typing.cast(Any, ...)` to bypass static type checking",
                reason: None,
            })
        }
        "except_clause" if is_python_silent_pass(node) => Some(EscapeSpec {
            rule_id: "escape-py-silent-swallow",
            kind: EscapeHatchKind::SilentExceptionSwallow,
            message: "Found `except ...: pass` silently swallowing exceptions",
            reason: None,
        }),
        "call" if is_python_fabricated_domain_default(node, &ctx.policy.domain_default_fields) => {
            Some(EscapeSpec {
                rule_id: "escape-py-fabricated-domain-default",
                kind: EscapeHatchKind::FabricatedDomainDefault,
                message: "Disallow fabricating domain field defaults via `getattr(..., literal_default)`",
                reason: None,
            })
        }
        "call" if is_python_signature_sniffing(node, &ctx.py_any_aliases, ctx.type_env) => {
            Some(EscapeSpec {
                rule_id: "escape-py-signature-sniffing",
                kind: EscapeHatchKind::SignatureSniffing,
                message: "Disallow runtime `inspect.signature` / `getargspec` compatibility sniffing in production code",
                reason: None,
            })
        }
        _ => None,
    };
    if let Some(found) = spec {
        ctx.out
            .push(build_escape_finding(ctx.rel_path, ctx.lang, node, &found));
    }
}

fn is_python_cast_to_any(
    node: &Node<'_, StrDoc<BracesLang>>,
    aliases: &PyAnyAliases,
    type_env: Option<&ScopedTypeEnv>,
) -> bool {
    let Some(func) = node.field("function") else {
        return false;
    };
    let Some((mod_opt, fn_name)) = crate::ast_utils::extract_python_callee_parts(&func) else {
        return false;
    };
    let pos = node.range().start;
    let is_cast = match mod_opt.as_deref() {
        Some(m) => {
            fn_name == "cast"
                && aliases.typing_mods.contains(m)
                && !type_env.is_some_and(|env| env.is_import_shadowed_at(m, pos))
        }
        None => {
            aliases.cast_fns.contains(fn_name.as_str())
                && !type_env.is_some_and(|env| env.is_import_shadowed_at(&fn_name, pos))
        }
    };
    if !is_cast {
        return false;
    }
    let Some(args) = node.field("arguments") else {
        return false;
    };
    let named_args: Vec<_> = args.children().filter(is_non_comment_named).collect();
    if let Some(kw_val) = named_args.iter().find_map(|arg| {
        (arg.kind() == "keyword_argument"
            && arg.field("name").is_some_and(|n| n.text().trim() == "typ"))
        .then(|| arg.field("value"))
        .flatten()
    }) {
        return is_python_any_type(&kw_val, aliases, type_env);
    }
    named_args
        .into_iter()
        .find(|arg| arg.kind() != "keyword_argument")
        .is_some_and(|first_arg| is_python_any_type(&first_arg, aliases, type_env))
}

fn should_skip_py_type_node(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    !node.is_named()
        || node.ancestors().any(|a| a.kind() == "type" && a.is_named())
        || node.parent().is_some_and(|p| {
            p.kind() == "type_alias_statement"
                && p.field("left").is_some_and(|left| left.range() == node.range())
        })
}

#[derive(Clone, Copy)]
struct PyTypeEvalCtx<'a> {
    aliases: &'a PyAnyAliases,
    type_env: Option<&'a ScopedTypeEnv>,
    site_byte_pos: Option<usize>,
    from_foreign_alias: bool,
    depth: u8,
}

fn is_python_any_type(
    node: &Node<'_, StrDoc<BracesLang>>,
    aliases: &PyAnyAliases,
    type_env: Option<&ScopedTypeEnv>,
) -> bool {
    let ctx = PyTypeEvalCtx {
        aliases,
        type_env,
        site_byte_pos: None,
        from_foreign_alias: false,
        depth: 0,
    };
    is_python_any_type_with_ctx(node, ctx)
}

fn is_python_any_type_with_ctx(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: PyTypeEvalCtx<'_>,
) -> bool {
    if ctx.depth > 6 || is_py_literal_container(node, ctx.aliases) {
        return false;
    }
    if let Some(first_type_arg) = extract_py_annotated_first_arg(node, ctx.aliases) {
        return is_python_any_type_with_ctx(&first_type_arg, ctx);
    }
    let site_pos = ctx.site_byte_pos.unwrap_or_else(|| node.range().start);
    match node.kind().as_ref() {
        "attribute" => is_typing_mod_any_attr(node, site_pos, ctx),
        "identifier" => !is_attribute_member(node) && is_any_ident(&node.text(), site_pos, ctx),
        "string" => unquote_py_string(&node.text()).is_some_and(|inner| {
            eval_py_type_expr_str(
                inner,
                PyTypeEvalCtx {
                    site_byte_pos: Some(site_pos),
                    depth: ctx.depth + 1,
                    ..ctx
                },
            )
        }),
        _ => node
            .children()
            .any(|child| is_python_any_type_with_ctx(&child, ctx)),
    }
}

fn eval_py_type_expr_str(expr: &str, ctx: PyTypeEvalCtx<'_>) -> bool {
    let trimmed = expr.trim();
    if ctx.depth > 6 || trimmed.is_empty() {
        return false;
    }
    let Some(ast) = parse_py_type_expr_ast(trimmed) else {
        return false;
    };
    let root = ast.root();
    let Some(type_node) = root
        .dfs()
        .find(|n| n.kind() == "assignment")
        .and_then(|a| a.field("type"))
    else {
        return false;
    };
    is_python_any_type_with_ctx(&type_node, ctx)
}

fn parse_py_type_expr_ast(trimmed: &str) -> Option<AstGrep<StrDoc<BracesLang>>> {
    let inline = AstGrep::new(format!("__braces_t__: {trimmed}"), BracesLang::Python);
    let inline_ok = !inline.root().dfs().any(|n| n.is_error());
    if inline_ok {
        return Some(inline);
    }
    let wrapped = AstGrep::new(format!("__braces_t__: (\n{trimmed}\n)"), BracesLang::Python);
    let wrapped_ok = !wrapped.root().dfs().any(|n| n.is_error());
    wrapped_ok.then_some(wrapped)
}

fn extract_py_annotated_first_arg<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
    aliases: &PyAnyAliases,
) -> Option<Node<'a, StrDoc<BracesLang>>> {
    match node.kind().as_ref() {
        "generic_type" => extract_py_annotated_generic_arg(node, aliases),
        "subscript" => extract_py_annotated_subscript_arg(node, aliases),
        _ => None,
    }
}

fn extract_py_annotated_generic_arg<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
    aliases: &PyAnyAliases,
) -> Option<Node<'a, StrDoc<BracesLang>>> {
    let id = node.children().find(|c| c.kind() == "identifier")?;
    if !aliases.annotated_idents.contains(id.text().trim()) {
        return None;
    }
    let tp = node.children().find(|c| c.kind() == "type_parameter")?;
    tp.children().find(is_non_comment_named)
}

fn extract_py_annotated_subscript_arg<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
    aliases: &PyAnyAliases,
) -> Option<Node<'a, StrDoc<BracesLang>>> {
    let val = node.field("value")?;
    let clean = val.text().trim().to_string();
    if !is_py_annotated_head(&clean, aliases) {
        return None;
    }
    let val_range = val.range();
    node.children()
        .find(|c| is_non_comment_named(c) && c.range() != val_range)
}

fn is_py_annotated_head(clean: &str, aliases: &PyAnyAliases) -> bool {
    aliases.annotated_idents.contains(clean)
        || clean
            .rsplit_once('.')
            .is_some_and(|(m, a)| a == "Annotated" && aliases.typing_mods.contains(m.trim()))
}

fn is_py_literal_container(anc: &Node<'_, StrDoc<BracesLang>>, aliases: &PyAnyAliases) -> bool {
    match anc.kind().as_ref() {
        "subscript" => anc.field("value").is_some_and(|v| {
            let txt = v.text();
            let clean = txt.trim();
            aliases.literal_idents.contains(clean)
                || clean
                    .rsplit_once('.')
                    .is_some_and(|(m, a)| a == "Literal" && aliases.typing_mods.contains(m.trim()))
        }),
        "generic_type" => anc
            .children()
            .find(|c| c.kind() == "identifier")
            .is_some_and(|id| aliases.literal_idents.contains(id.text().trim())),
        _ => false,
    }
}

fn unquote_py_string(raw: &str) -> Option<&str> {
    let trimmed = raw
        .trim()
        .trim_start_matches(['r', 'R', 'u', 'U', 'b', 'B', 'f', 'F']);
    for delim in ["\"\"\"", "'''", "\"", "'"] {
        if let Some(inner) = trimmed.strip_prefix(delim).and_then(|s| s.strip_suffix(delim)) {
            return Some(inner);
        }
    }
    None
}

fn is_typing_mod_any_attr(
    node: &Node<'_, StrDoc<BracesLang>>,
    site_pos: usize,
    ctx: PyTypeEvalCtx<'_>,
) -> bool {
    let Some(obj) = node.field("object") else {
        return false;
    };
    let Some(attr) = node.field("attribute") else {
        return false;
    };
    if attr.text().trim() != "Any" {
        return false;
    }
    if ctx.from_foreign_alias {
        return true;
    }
    let mod_name = obj.text().trim().to_string();
    ctx.aliases.typing_mods.contains(&mod_name)
        && !ctx
            .type_env
            .is_some_and(|env| env.is_import_shadowed_at(&mod_name, site_pos))
}

fn is_attribute_member(ident: &Node<'_, StrDoc<BracesLang>>) -> bool {
    ident.parent().is_some_and(|p| {
        p.kind() == "attribute" && p.field("attribute").is_some_and(|a| a.range() == ident.range())
    })
}

fn is_python_type_alias_with_any(
    node: &Node<'_, StrDoc<BracesLang>>,
    aliases: &PyAnyAliases,
    type_env: Option<&ScopedTypeEnv>,
) -> bool {
    let is_ta = node
        .field("type")
        .is_some_and(|t| t.text().trim().rsplit('.').next() == Some("TypeAlias"));
    let is_unannotated = node.field("type").is_none() && is_unannotated_py_type_alias_assign(node);
    (is_ta || is_unannotated)
        && node
            .field("right")
            .is_some_and(|rhs| is_python_any_type(&rhs, aliases, type_env))
}

fn is_unannotated_py_type_alias_assign(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let at_top_level = node
        .parent()
        .and_then(|p| p.parent())
        .is_some_and(|gp| gp.kind() == "module");
    if !at_top_level {
        return false;
    }
    let Some(left) = node.field("left") else {
        return false;
    };
    let is_pascal = left.kind() == "identifier"
        && left.text().trim().chars().next().is_some_and(char::is_uppercase);
    let Some(rhs) = node.field("right") else {
        return false;
    };
    is_pascal
        && matches!(
            rhs.kind().as_ref(),
            "subscript" | "binary_operator" | "identifier" | "attribute"
        )
}

fn is_any_ident(raw: &str, byte_pos: usize, ctx: PyTypeEvalCtx<'_>) -> bool {
    let clean = raw.trim();
    if !ctx.from_foreign_alias
        && let Some(env) = ctx.type_env
    {
        let is_local_class = env.local_declared_types.contains(clean)
            && !env.local_type_aliases.contains_key(clean);
        if is_local_class || env.is_import_shadowed_at(clean, byte_pos) {
            return false;
        }
    }
    if ctx.aliases.any_idents.contains(clean) {
        return true;
    }
    ctx.type_env.is_some_and(|env| {
        let resolved = env.resolve_type_alias_chain(clean);
        let r = resolved.trim();
        let foreign = ctx.from_foreign_alias || !env.local_type_aliases.contains_key(clean);
        r != clean
            && eval_py_type_expr_str(
                r,
                PyTypeEvalCtx {
                    site_byte_pos: Some(byte_pos),
                    from_foreign_alias: foreign,
                    depth: ctx.depth + 1,
                    ..ctx
                },
            )
    })
}

fn is_python_signature_sniffing(
    node: &Node<'_, StrDoc<BracesLang>>,
    aliases: &PyAnyAliases,
    type_env: Option<&ScopedTypeEnv>,
) -> bool {
    let Some(func) = node.field("function") else {
        return false;
    };
    let Some((mod_opt, fn_name)) = crate::ast_utils::extract_python_callee_parts(&func) else {
        return false;
    };
    match mod_opt.as_deref() {
        Some(m) => {
            aliases.inspect_mods.contains(m)
                && INSPECT_SNIFF_NAMES.contains(&fn_name.as_str())
                && !type_env.is_some_and(|env| env.is_import_shadowed_at(m, node.range().start))
        }
        None => {
            aliases.inspect_sniff_fns.contains(fn_name.as_str())
                && !type_env
                    .is_some_and(|env| env.is_import_shadowed_at(&fn_name, node.range().start))
        }
    }
}
