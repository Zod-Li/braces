use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{SymbolDef, SymbolKind};
use braces_syntax::{
    BracesLang, PyImportStmtFacts, expand_rust_use_tree_str, extract_python_import_node,
    is_non_comment_named,
};

use super::SymCtx;

struct ReexportSymMeta {
    name: String,
    qualname: String,
    target: String,
}

pub(super) fn collect_reexport_symbols(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &SymCtx<'_>,
    out: &mut Vec<SymbolDef>,
) {
    match ctx.lang {
        BracesLang::Rust if node.kind() == "use_declaration" => {
            collect_rust_pub_reexports(node, ctx, out);
        }
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript
            if node.kind() == "export_statement" =>
        {
            collect_ts_reexport_symbols(node, ctx, out);
        }
        BracesLang::Python if node.kind() == "import_from_statement" => {
            collect_python_reexports(node, ctx, out);
        }
        _ => {}
    }
}

fn collect_rust_pub_reexports(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &SymCtx<'_>,
    out: &mut Vec<SymbolDef>,
) {
    let is_pub = node
        .children()
        .find(|c| c.kind() == "visibility_modifier")
        .is_some_and(|v| v.text().trim() == "pub");
    let Some(arg) = is_pub.then(|| node.field("argument")).flatten() else {
        return;
    };
    let line = u32::try_from(node.start_pos().line() + 1).unwrap_or(u32::MAX);
    for item in expand_rust_use_tree_str(arg.text().trim()) {
        let target = item.canonical_path();
        if item.is_wildcard {
            push_reexport_sym(
                ctx,
                line,
                ReexportSymMeta {
                    name: "*".to_string(),
                    qualname: target.clone(),
                    target,
                },
                out,
            );
            continue;
        }
        let Some(exported) = item.local_binding_name() else {
            continue;
        };
        push_reexport_sym(
            ctx,
            line,
            ReexportSymMeta {
                name: exported.to_string(),
                qualname: exported.to_string(),
                target,
            },
            out,
        );
    }
}

fn collect_ts_reexport_symbols(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &SymCtx<'_>,
    out: &mut Vec<SymbolDef>,
) {
    let line = u32::try_from(node.start_pos().line() + 1).unwrap_or(u32::MAX);
    let Some(spec) = node
        .field("source")
        .map(|s| s.text().trim().trim_matches(['"', '\'']).to_string())
        .filter(|s| !s.is_empty())
    else {
        collect_ts_local_default_export(node, ctx, line, out);
        return;
    };
    if collect_ts_named_reexports(node, ctx, line, &spec, out) {
        return;
    }
    if let Some(ns) = node.children().find(|c| c.kind() == "namespace_export")
        && let Some(id) = ns.children().find(|c| c.kind() == "identifier")
    {
        let name = id.text().trim().to_string();
        if !name.is_empty() {
            let meta = ReexportSymMeta {
                qualname: format!("*::{name}"),
                name,
                target: format!("{spec}::*"),
            };
            push_reexport_sym(ctx, line, meta, out);
            return;
        }
    }
    if node.children().any(|c| c.text().trim() == "*") {
        let meta = ReexportSymMeta {
            name: "*".to_string(),
            qualname: format!("*::{spec}"),
            target: spec,
        };
        push_reexport_sym(ctx, line, meta, out);
    }
}

fn collect_ts_local_default_export(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &SymCtx<'_>,
    line: u32,
    out: &mut Vec<SymbolDef>,
) {
    for spec in node.dfs().filter(|c| c.kind() == "export_specifier") {
        if spec.field("alias").is_some_and(|a| a.text().trim() == "default")
            && let Some(orig) = spec.field("name").map(|n| n.text().trim().to_string())
            && !orig.is_empty()
        {
            push_default_reexport(ctx, line, &orig, out);
            return;
        }
    }
    if !node.children().any(|c| !c.is_named() && c.text().trim() == "default") {
        return;
    }
    if let Some(target_name) = extract_ts_default_export_target_name(node) {
        push_default_reexport(ctx, line, &target_name, out);
    }
}

fn extract_ts_default_export_target_name(node: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    if let Some(val) = node.field("value")
        && val.kind() == "identifier"
    {
        let name = val.text().trim().to_string();
        if !name.is_empty() {
            return Some(name);
        }
    }
    node.children()
        .filter(is_non_comment_named)
        .find_map(|child| child_default_export_name(&child))
}

fn child_default_export_name(child: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    let raw = match child.kind().as_ref() {
        "identifier" => child.text().trim().to_string(),
        "function_declaration"
        | "class_declaration"
        | "abstract_class_declaration"
        | "interface_declaration" => child.field("name")?.text().trim().to_string(),
        _ => return None,
    };
    (!raw.is_empty()).then_some(raw)
}

fn push_default_reexport(
    ctx: &SymCtx<'_>,
    line: u32,
    target_name: &str,
    out: &mut Vec<SymbolDef>,
) {
    let meta = ReexportSymMeta {
        name: "default".to_string(),
        qualname: "default".to_string(),
        target: format!("self::{target_name}"),
    };
    push_reexport_sym(ctx, line, meta, out);
}

fn collect_ts_named_reexports(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &SymCtx<'_>,
    line: u32,
    spec: &str,
    out: &mut Vec<SymbolDef>,
) -> bool {
    let mut found_named = false;
    for child in node.dfs().filter(|c| c.kind() == "export_specifier") {
        let Some(orig) = child.field("name").map(|n| n.text().trim().to_string()) else {
            continue;
        };
        let exported = child
            .field("alias")
            .map_or_else(|| orig.clone(), |a| a.text().trim().to_string());
        if !orig.is_empty() && !exported.is_empty() {
            found_named = true;
            let meta = ReexportSymMeta {
                name: exported.clone(),
                qualname: exported,
                target: format!("{spec}::{orig}"),
            };
            push_reexport_sym(ctx, line, meta, out);
        }
    }
    found_named
}

fn collect_python_reexports(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &SymCtx<'_>,
    out: &mut Vec<SymbolDef>,
) {
    let Some(PyImportStmtFacts::From {
        module_spec,
        is_wildcard,
        items,
        ..
    }) = extract_python_import_node(node)
    else {
        return;
    };
    let line = u32::try_from(node.start_pos().line() + 1).unwrap_or(u32::MAX);
    if is_wildcard {
        push_reexport_sym(
            ctx,
            line,
            ReexportSymMeta {
                name: "*".to_string(),
                qualname: format!("*::{module_spec}"),
                target: module_spec,
            },
            out,
        );
        return;
    }
    let is_init_barrel =
        ctx.rel_path == "__init__.py" || ctx.rel_path.replace('\\', "/").ends_with("/__init__.py");
    if !is_init_barrel && ctx.py_all_exports.is_none() {
        return;
    }
    for entry in items {
        let exported = entry.alias.unwrap_or_else(|| entry.orig.clone());
        if let Some(all_set) = &ctx.py_all_exports
            && !all_set.contains(&exported)
        {
            continue;
        }
        if exported.starts_with('_') {
            continue;
        }
        push_reexport_sym(
            ctx,
            line,
            ReexportSymMeta {
                name: exported.clone(),
                qualname: exported,
                target: format!("{module_spec}::{}", entry.orig),
            },
            out,
        );
    }
}

fn push_reexport_sym(
    ctx: &SymCtx<'_>,
    line: u32,
    meta: ReexportSymMeta,
    out: &mut Vec<SymbolDef>,
) {
    out.push(SymbolDef {
        name: meta.name,
        qualname: meta.qualname,
        file_path: ctx.rel_path.to_string(),
        package: ctx.package.to_string(),
        line,
        kind: SymbolKind::Reexport,
        is_public: true,
        is_entrypoint: ctx.file_is_entry,
        is_in_seam: ctx.in_seam,
        owner_type: None,
        deprecated_note: None,
        reexport_target: Some(meta.target),
    });
}
