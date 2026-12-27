use std::collections::BTreeSet;
use std::path::Path;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{ImportEdge, ImportSymbolBinding, WildcardReexport};
use braces_syntax::{BracesLang, extract_ts_commonjs_require, extract_ts_import_node};

use braces_syntax::join_lexical;

use super::{ImportCtx, ImportSink, match_prefix_window, match_slash_package};

pub(super) fn collect_ts_import(
    ctx: &ImportCtx<'_>,
    line: u32,
    node: &Node<'_, StrDoc<BracesLang>>,
    sink: &mut ImportSink,
) {
    let kind = node.kind();
    if kind == "variable_declarator" {
        collect_ts_cjs_require_bindings(ctx, node, sink);
        return;
    }
    if kind == "export_statement" {
        collect_ts_reexport_names(node, &mut sink.reexports);
    }
    let Some(clean) = extract_ts_specifier_for_node(node) else {
        return;
    };
    if kind == "export_statement" && is_ts_flat_wildcard_export(node) {
        sink.wildcard_reexports.push(WildcardReexport {
            line,
            target: clean.clone(),
        });
    }
    if clean.starts_with('.') {
        let (pkg, segs) = resolve_ts_relative_import(ctx, line, &clean, &mut sink.edges);
        if kind == "import_statement" {
            collect_ts_import_bindings(node, &pkg, &segs, &mut sink.bindings);
        }
        return;
    }
    if try_resolve_ts_path_alias(ctx, line, node, &clean, sink) {
        return;
    }
    let (pkg, trailing) = resolve_ts_bare_package(ctx, &clean);
    if kind == "import_statement" {
        collect_ts_import_bindings(node, &pkg, &trailing, &mut sink.bindings);
    }
    sink.edges.push(ImportEdge {
        source_file: ctx.rel_path.to_string(),
        source_package: ctx.src_pkg.to_string(),
        target_package: pkg,
        target_segments: trailing,
        line,
    });
}

fn extract_ts_specifier_for_node(node: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    let kind = node.kind();
    let raw = if matches!(kind.as_ref(), "import_statement" | "export_statement") {
        node.field("source")
            .or_else(|| {
                node.children()
                    .find(|c| c.kind() == "import_require_clause")
                    .and_then(|req| {
                        req.field("source")
                            .or_else(|| req.children().find(|c| c.kind() == "string"))
                    })
            })
            .map(|s| s.text().trim().trim_matches(['"', '\'']).to_string())
    } else if kind == "call_expression" {
        extract_ts_require_or_dynamic_import(node)
    } else {
        None
    };
    raw.filter(|s| !s.is_empty())
}

fn try_resolve_ts_path_alias(
    ctx: &ImportCtx<'_>,
    line: u32,
    node: &Node<'_, StrDoc<BracesLang>>,
    specifier: &str,
    sink: &mut ImportSink,
) -> bool {
    let Some(reg) = ctx.registry else {
        return false;
    };
    let targets = reg.ts_resolver().resolve_alias(ctx.rel_path, specifier);
    if targets.is_empty() {
        return false;
    }
    let is_import = node.kind() == "import_statement";
    let mut emitted = false;
    for target_rel in targets {
        if let Some((pkg, segs)) = resolve_repo_rel_ts_target(ctx, &target_rel) {
            if is_import {
                collect_ts_import_bindings(node, &pkg, &segs, &mut sink.bindings);
            }
            sink.edges.push(ImportEdge {
                source_file: ctx.rel_path.to_string(),
                source_package: ctx.src_pkg.to_string(),
                target_package: pkg,
                target_segments: segs,
                line,
            });
            emitted = true;
        }
    }
    emitted
}

fn resolve_repo_rel_ts_target(
    ctx: &ImportCtx<'_>,
    target_rel: &str,
) -> Option<(String, Vec<String>)> {
    let segs: Vec<String> = target_rel
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(ToString::to_string)
        .collect();
    if segs.is_empty() {
        return None;
    }
    let probe = probe_ts_target_path(ctx, target_rel, &segs);
    let pkg = ctx.resolve_path_pkg(&probe);
    if pkg == "<root>" && (ctx.src_pkg == "<root>" || segs.first().is_some_and(|s| s == "node_modules")) {
        return None;
    }
    let trailing = ctx.strip_pkg_prefix_for_probe(&probe, &segs, &pkg);
    Some((pkg, trailing))
}

fn probe_ts_target_path(ctx: &ImportCtx<'_>, normalized: &str, segs: &[String]) -> String {
    if normalized.contains('.') {
        return normalized.to_string();
    }
    if segs.len() == 1 && ctx.registry.is_some_and(|r| r.has_root_ts_stem(&segs[0])) {
        return format!("{normalized}.ts");
    }
    format!("{normalized}/index.ts")
}

fn resolve_ts_bare_package(ctx: &ImportCtx<'_>, clean: &str) -> (String, Vec<String>) {
    let segs: Vec<String> = clean
        .split('/')
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if segs.first().is_some_and(|s| s.starts_with('@')) && segs.len() >= 2 {
        let scoped = format!("{}/{}", segs[0], segs[1]);
        if let Some(reg) = ctx.registry
            && let Some(canon) = reg.resolve_package_alias(&scoped)
        {
            return (canon.to_string(), segs[2..].to_vec());
        }
    }
    if let Some((pkg, trailing)) = match_prefix_window(&segs, "/", ctx.known_pkgs) {
        return (ctx.resolve_pkg_alias(&pkg), trailing);
    }
    let first = segs.first().cloned().unwrap_or_default();
    let target = ctx.resolve_pkg_alias(&first);
    (target, segs.into_iter().skip(1).collect())
}

fn collect_ts_cjs_require_bindings(
    ctx: &ImportCtx<'_>,
    node: &Node<'_, StrDoc<BracesLang>>,
    sink: &mut ImportSink,
) {
    let entries = extract_ts_commonjs_require(node);
    let Some(first) = entries.first() else {
        return;
    };
    let targets = resolve_ts_specifier_targets(ctx, &first.source);
    for (target_pkg, target_segs) in targets {
        for entry in &entries {
            if entry.is_side_effect || entry.local.is_empty() {
                continue;
            }
            sink.bindings.push(ImportSymbolBinding {
                local_name: entry.local.clone(),
                target_package: target_pkg.clone(),
                target_segments: target_segs.clone(),
                exported_name: entry.exported.clone(),
            });
        }
    }
}

fn resolve_ts_specifier_targets(ctx: &ImportCtx<'_>, clean: &str) -> Vec<(String, Vec<String>)> {
    if clean.starts_with('.') {
        return vec![resolve_ts_relative_target(ctx, clean)];
    }
    if let Some(reg) = ctx.registry {
        let targets = reg.ts_resolver().resolve_alias(ctx.rel_path, clean);
        let resolved: Vec<_> = targets
            .iter()
            .filter_map(|rel| resolve_repo_rel_ts_target(ctx, rel))
            .collect();
        if !resolved.is_empty() {
            return resolved;
        }
    }
    vec![resolve_ts_bare_package(ctx, clean)]
}

fn collect_ts_import_bindings(
    node: &Node<'_, StrDoc<BracesLang>>,
    target_pkg: &str,
    target_segs: &[String],
    bindings: &mut Vec<ImportSymbolBinding>,
) {
    for entry in extract_ts_import_node(node) {
        if entry.is_side_effect || entry.local.is_empty() {
            continue;
        }
        bindings.push(ImportSymbolBinding {
            local_name: entry.local,
            target_package: target_pkg.to_string(),
            target_segments: target_segs.to_vec(),
            exported_name: entry.exported,
        });
    }
}

fn is_ts_flat_wildcard_export(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let has_star = node.children().any(|c| c.kind() == "*");
    let has_ns = node.children().any(|c| c.kind() == "namespace_export");
    has_star && !has_ns
}

fn collect_ts_reexport_names(node: &Node<'_, StrDoc<BracesLang>>, reexports: &mut BTreeSet<String>) {
    if node.field("source").is_none() {
        return;
    }
    for child in node.dfs() {
        if child.kind() == "export_specifier" {
            let name = child
                .field("alias")
                .or_else(|| child.field("name"))
                .map(|n| n.text().trim().to_string());
            if let Some(clean) = name.filter(|s| !s.is_empty()) {
                reexports.insert(clean);
            }
        } else if child.kind() == "namespace_export"
            && let Some(id) = child.children().find(|c| c.kind() == "identifier")
        {
            let clean = id.text().trim().to_string();
            if !clean.is_empty() {
                reexports.insert(clean);
            }
        }
    }
}

fn extract_ts_require_or_dynamic_import(node: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    let func = node.field("function")?;
    if !matches!(func.text().trim(), "require" | "import") {
        return None;
    }
    let args = node.field("arguments")?;
    for arg in args.children() {
        if arg.kind() == "string" {
            return Some(arg.text().trim().trim_matches(['"', '\'']).to_string());
        }
        if arg.kind() == "template_string"
            && !arg.children().any(|c| c.kind() == "template_substitution")
        {
            return Some(arg.text().trim().trim_matches('`').to_string());
        }
    }
    None
}

fn resolve_ts_relative_target(ctx: &ImportCtx<'_>, specifier: &str) -> (String, Vec<String>) {
    let base_dir = Path::new(ctx.rel_path)
        .parent()
        .map_or(String::new(), |p| p.to_string_lossy().replace('\\', "/"));
    let normalized = join_lexical(&base_dir, specifier);
    let segs: Vec<String> = normalized
        .split('/')
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    match_slash_package(&segs, ctx.known_pkgs).map_or_else(
        || {
            let probe_path = probe_ts_target_path(ctx, &normalized, &segs);
            let pkg = ctx.resolve_path_pkg(&probe_path);
            let trailing = ctx.strip_pkg_prefix_for_probe(&probe_path, &segs, &pkg);
            (pkg, trailing)
        },
        |(p, t)| (ctx.resolve_pkg_alias(&p), t),
    )
}

fn resolve_ts_relative_import(
    ctx: &ImportCtx<'_>,
    line: u32,
    specifier: &str,
    out: &mut Vec<ImportEdge>,
) -> (String, Vec<String>) {
    let (target_pkg, target_segments) = resolve_ts_relative_target(ctx, specifier);
    out.push(ImportEdge {
        source_file: ctx.rel_path.to_string(),
        source_package: ctx.src_pkg.to_string(),
        target_package: target_pkg.clone(),
        target_segments: target_segments.clone(),
        line,
    });
    (target_pkg, target_segments)
}
