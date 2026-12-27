use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{ImportEdge, ImportSymbolBinding, WildcardReexport};
use braces_syntax::{
    BracesLang, PyImportEntry, PyImportStmtFacts, extract_python_import_node, is_non_comment_named,
};

use super::{
    ImportCtx, ImportSink, PyDynImportAliases, match_prefix_window, match_slash_package,
};

pub(super) fn precollect_python_dyn_aliases(
    root: &Node<'_, StrDoc<BracesLang>>,
    aliases: &mut PyDynImportAliases,
) {
    for node in root.dfs() {
        let Some(facts) = extract_python_import_node(&node) else {
            continue;
        };
        match facts {
            PyImportStmtFacts::Plain { items } => record_py_dyn_plain_aliases(&items, aliases),
            PyImportStmtFacts::From {
                bare_module, items, ..
            } => record_py_dyn_from_aliases(&bare_module, &items, aliases),
        }
    }
}

fn record_py_dyn_plain_aliases(items: &[PyImportEntry], aliases: &mut PyDynImportAliases) {
    for entry in items {
        let Some(local) = entry.alias.as_ref() else {
            continue;
        };
        match entry.orig.as_str() {
            "importlib" => {
                aliases.importlib_mods.insert(local.clone());
            }
            "builtins" => {
                aliases.builtins_mods.insert(local.clone());
            }
            _ => {}
        }
    }
}

fn record_py_dyn_from_aliases(
    mod_name: &str,
    items: &[PyImportEntry],
    aliases: &mut PyDynImportAliases,
) {
    if !matches!(mod_name, "importlib" | "builtins") {
        return;
    }
    for entry in items {
        let Some(local) = entry.alias.as_ref() else {
            continue;
        };
        if mod_name == "importlib" && entry.orig == "import_module" {
            aliases.import_module_fns.insert(local.clone());
        } else if mod_name == "builtins" && entry.orig == "__import__" {
            aliases.dunder_import_fns.insert(local.clone());
        }
    }
}

pub(super) fn collect_python_import(
    ctx: &ImportCtx<'_>,
    line: u32,
    node: &Node<'_, StrDoc<BracesLang>>,
    sink: &mut ImportSink,
) {
    match node.kind().as_ref() {
        "import_from_statement" | "import_statement" | "future_import_statement" => {
            collect_python_ast_import(ctx, line, node, sink);
        }
        "assignment" => collect_python_dunder_all(node, sink),
        "call" => collect_python_dynamic_import(ctx, line, node, sink),
        _ => {}
    }
}

fn collect_python_dynamic_import(
    ctx: &ImportCtx<'_>,
    line: u32,
    node: &Node<'_, StrDoc<BracesLang>>,
    sink: &mut ImportSink,
) {
    let Some(func) = node.field("function") else {
        return;
    };
    let callee = match braces_syntax::extract_python_callee_parts(&func) {
        Some((Some(obj), attr)) => format!("{obj}.{attr}"),
        Some((None, name)) => name,
        None => return,
    };
    if !is_python_dynamic_import_callee(&callee, &sink.py_dyn) {
        return;
    }
    let Some(args_node) = node.field("arguments") else {
        return;
    };
    let (Some(mod_arg), pkg_arg) = extract_python_dyn_import_args(&args_node) else {
        return;
    };
    if mod_arg.starts_with('.') {
        if let Some(pkg_anchor) = pkg_arg {
            let combined = resolve_py_relative_with_package(&mod_arg, &pkg_anchor);
            if !combined.is_empty() {
                push_python_dotted_edge(ctx, line, &combined, &mut sink.edges);
            }
        } else {
            resolve_python_relative_import(ctx, line, &mod_arg, &mut sink.edges);
        }
        return;
    }
    push_python_dotted_edge(ctx, line, &mod_arg, &mut sink.edges);
}

fn is_python_dynamic_import_callee(callee: &str, aliases: &PyDynImportAliases) -> bool {
    if matches!(
        callee,
        "importlib.import_module" | "import_module" | "__import__" | "builtins.__import__"
    ) || aliases.import_module_fns.contains(callee)
        || aliases.dunder_import_fns.contains(callee)
    {
        return true;
    }
    callee.split_once('.').is_some_and(|(head, member)| {
        (member == "import_module" && aliases.importlib_mods.contains(head))
            || (member == "__import__" && aliases.builtins_mods.contains(head))
    })
}

fn extract_python_dyn_import_args(
    args_node: &Node<'_, StrDoc<BracesLang>>,
) -> (Option<String>, Option<String>) {
    let mut positional = Vec::new();
    let mut pkg_kw = None;
    for child in args_node.children().filter(is_non_comment_named) {
        if child.kind() == "keyword_argument" {
            let key = child.field("name").map(|n| n.text().trim().to_string());
            if key.as_deref() == Some("package")
                && let Some(val) = child.field("value").and_then(|v| unquote_py_str_lit(&v))
            {
                pkg_kw = Some(val);
            } else if key.as_deref() == Some("name")
                && let Some(val) = child.field("value").and_then(|v| unquote_py_str_lit(&v))
            {
                positional.insert(0, val);
            }
        } else if let Some(val) = unquote_py_str_lit(&child) {
            positional.push(val);
        }
    }
    let first = positional.first().cloned();
    let second = pkg_kw.or_else(|| positional.get(1).cloned());
    (first, second)
}

fn unquote_py_str_lit(node: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    if node.kind() != "string" {
        return None;
    }
    let raw = node.text();
    let trimmed = raw.trim();
    let stripped = trimmed
        .trim_start_matches(['r', 'R', 'u', 'U'])
        .trim_matches(['"', '\''])
        .trim();
    if trimmed.starts_with(['f', 'F']) || stripped.is_empty() || stripped.contains('{') {
        return None;
    }
    Some(stripped.to_string())
}

fn resolve_py_relative_with_package(rel_mod: &str, pkg_anchor: &str) -> String {
    let tail = rel_mod.trim_start_matches('.');
    let dots = rel_mod.len().saturating_sub(tail.len());
    let mut parts: Vec<&str> = pkg_anchor.split('.').filter(|s| !s.is_empty()).collect();
    for _ in 1..dots {
        parts.pop();
    }
    for seg in tail.split('.').filter(|s| !s.is_empty()) {
        parts.push(seg);
    }
    parts.join(".")
}

#[derive(Clone, Copy)]
struct PyFromImportView<'a> {
    module_spec: &'a str,
    leading_dots: usize,
    is_wildcard: bool,
    items: &'a [PyImportEntry],
}

fn collect_python_ast_import(
    ctx: &ImportCtx<'_>,
    line: u32,
    node: &Node<'_, StrDoc<BracesLang>>,
    sink: &mut ImportSink,
) {
    let Some(facts) = extract_python_import_node(node) else {
        return;
    };
    match facts {
        PyImportStmtFacts::Plain { items } => collect_python_plain_facts(ctx, line, &items, sink),
        PyImportStmtFacts::From {
            module_spec,
            leading_dots,
            bare_module,
            is_wildcard,
            items,
            ..
        } => {
            let view = PyFromImportView {
                module_spec: &module_spec,
                leading_dots,
                is_wildcard,
                items: &items,
            };
            if leading_dots > 0 && bare_module.is_empty() {
                collect_python_bare_rel_from(ctx, line, view, sink);
            } else {
                collect_python_mod_from(ctx, line, view, sink);
            }
        }
    }
}

fn collect_python_plain_facts(
    ctx: &ImportCtx<'_>,
    line: u32,
    items: &[PyImportEntry],
    sink: &mut ImportSink,
) {
    for entry in items {
        let Some((pkg, segs)) = push_python_dotted_edge(ctx, line, &entry.orig, &mut sink.edges)
        else {
            continue;
        };
        let local = entry.alias.clone().unwrap_or_else(|| {
            entry
                .orig
                .rsplit('.')
                .next()
                .unwrap_or("")
                .to_string()
        });
        if !local.is_empty() {
            sink.bindings.push(ImportSymbolBinding {
                local_name: local,
                target_package: pkg,
                target_segments: segs,
                exported_name: "*".to_string(),
            });
        }
    }
}

fn collect_python_mod_from(
    ctx: &ImportCtx<'_>,
    line: u32,
    view: PyFromImportView<'_>,
    sink: &mut ImportSink,
) {
    if view.is_wildcard {
        sink.wildcard_reexports.push(WildcardReexport {
            line,
            target: view.module_spec.to_string(),
        });
    }
    let resolved = if view.module_spec.starts_with('.') {
        Some(resolve_python_relative_import(ctx, line, view.module_spec, &mut sink.edges))
    } else {
        push_python_dotted_edge(ctx, line, view.module_spec, &mut sink.edges)
    };
    let Some((target_pkg, target_segs)) = resolved else {
        return;
    };
    record_py_from_entries(&target_pkg, &target_segs, view, &mut sink.bindings);
}

fn collect_python_bare_rel_from(
    ctx: &ImportCtx<'_>,
    line: u32,
    view: PyFromImportView<'_>,
    sink: &mut ImportSink,
) {
    if view.is_wildcard {
        sink.wildcard_reexports.push(WildcardReexport {
            line,
            target: ".".repeat(view.leading_dots),
        });
    }
    let base_parts = compute_py_rel_parts(ctx.rel_path, view.leading_dots, "");
    let base_target = resolve_py_parts_target(ctx, &base_parts);
    let mut emitted_base = false;
    if view.is_wildcard && let Some((pkg, segs)) = base_target.as_ref() {
        push_py_rel_edge(ctx, line, pkg, segs, &mut sink.edges);
        emitted_base = true;
        sink.bindings.push(ImportSymbolBinding {
            local_name: "*".to_string(),
            target_package: pkg.clone(),
            target_segments: segs.clone(),
            exported_name: "*".to_string(),
        });
    }
    for entry in view.items {
        let local = entry.alias.as_deref().unwrap_or(&entry.orig);
        if let Some((ipkg, isegs)) =
            resolve_bare_rel_child_pkg(ctx, &base_parts, base_target.as_ref(), &entry.orig)
        {
            push_py_rel_edge(ctx, line, &ipkg, &isegs, &mut sink.edges);
            sink.bindings.push(ImportSymbolBinding {
                local_name: local.to_string(),
                target_package: ipkg,
                target_segments: isegs,
                exported_name: "*".to_string(),
            });
            continue;
        }
        if let Some((bpkg, bsegs)) = base_target.as_ref() {
            if !emitted_base {
                push_py_rel_edge(ctx, line, bpkg, bsegs, &mut sink.edges);
                emitted_base = true;
            }
            sink.bindings.push(ImportSymbolBinding {
                local_name: local.to_string(),
                target_package: bpkg.clone(),
                target_segments: bsegs.clone(),
                exported_name: entry.orig.clone(),
            });
        }
    }
}

fn resolve_bare_rel_child_pkg(
    ctx: &ImportCtx<'_>,
    base_parts: &[String],
    base_target: Option<&(String, Vec<String>)>,
    item_orig: &str,
) -> Option<(String, Vec<String>)> {
    let mut item_parts = base_parts.to_vec();
    for seg in item_orig.split('.').filter(|s| !s.is_empty()) {
        item_parts.push(seg.to_string());
    }
    let (ipkg, isegs) = resolve_py_parts_target(ctx, &item_parts)?;
    let same_as_base = base_target.is_some_and(|(bp, _)| bp == &ipkg);
    let known = ctx.known_pkgs.contains(&ipkg) || ctx.deny_roots.contains(&ipkg);
    (!same_as_base && (known || base_target.is_none())).then_some((ipkg, isegs))
}

fn record_py_from_entries(
    target_pkg: &str,
    target_segs: &[String],
    view: PyFromImportView<'_>,
    bindings: &mut Vec<ImportSymbolBinding>,
) {
    if view.is_wildcard {
        bindings.push(ImportSymbolBinding {
            local_name: "*".to_string(),
            target_package: target_pkg.to_string(),
            target_segments: target_segs.to_vec(),
            exported_name: "*".to_string(),
        });
    }
    for entry in view.items {
        let local = entry.alias.as_deref().unwrap_or(&entry.orig);
        if !entry.orig.is_empty() && !local.is_empty() {
            bindings.push(ImportSymbolBinding {
                local_name: local.to_string(),
                target_package: target_pkg.to_string(),
                target_segments: target_segs.to_vec(),
                exported_name: entry.orig.clone(),
            });
        }
    }
}

fn collect_python_dunder_all(node: &Node<'_, StrDoc<BracesLang>>, sink: &mut ImportSink) {
    if node.field("left").is_none_or(|l| l.text().trim() != "__all__") {
        return;
    }
    let Some(right) = node.field("right") else {
        return;
    };
    for child in right.dfs().filter(|c| c.kind() == "string") {
        let name = child.text().trim().trim_matches(['"', '\'']).to_string();
        if !name.is_empty() {
            sink.reexports.insert(name);
        }
    }
}

fn resolve_python_relative_import(
    ctx: &ImportCtx<'_>,
    line: u32,
    raw: &str,
    out: &mut Vec<ImportEdge>,
) -> (String, Vec<String>) {
    let remainder = raw.trim_start_matches('.');
    let dots = raw.len().saturating_sub(remainder.len());
    let parts = compute_py_rel_parts(ctx.rel_path, dots, remainder);
    let Some((target_pkg, target_segments)) = resolve_py_parts_target(ctx, &parts) else {
        return (ctx.src_pkg.to_string(), Vec::new());
    };
    push_py_rel_edge(ctx, line, &target_pkg, &target_segments, out);
    (target_pkg, target_segments)
}

fn compute_py_rel_parts(rel_path: &str, dots: usize, remainder: &str) -> Vec<String> {
    let mut parts: Vec<String> = rel_path
        .replace('\\', "/")
        .split('/')
        .map(ToString::to_string)
        .collect();
    parts.pop();
    for _ in 1..dots {
        parts.pop();
    }
    for seg in remainder.split('.').filter(|s| !s.is_empty()) {
        parts.push(seg.to_string());
    }
    parts
}

fn resolve_py_parts_target(
    ctx: &ImportCtx<'_>,
    parts: &[String],
) -> Option<(String, Vec<String>)> {
    if parts.is_empty() {
        return None;
    }
    Some(match_slash_package(parts, ctx.known_pkgs).unwrap_or_else(|| {
        let resolved_rel = if parts.len() == 1
            && ctx.registry.is_some_and(|r| r.has_root_py_stem(&parts[0]))
        {
            format!("{}.py", parts[0])
        } else {
            format!("{}/__init__.py", parts.join("/"))
        };
        let pkg = ctx.resolve_path_pkg(&resolved_rel);
        let segs = ctx.strip_pkg_prefix_for_probe(&resolved_rel, parts, &pkg);
        (pkg, segs)
    }))
}

fn push_py_rel_edge(
    ctx: &ImportCtx<'_>,
    line: u32,
    target_pkg: &str,
    target_segments: &[String],
    out: &mut Vec<ImportEdge>,
) {
    out.push(ImportEdge {
        source_file: ctx.rel_path.to_string(),
        source_package: ctx.src_pkg.to_string(),
        target_package: target_pkg.to_string(),
        target_segments: target_segments.to_vec(),
        line,
    });
}

fn push_python_dotted_edge(
    ctx: &ImportCtx<'_>,
    line: u32,
    dotted: &str,
    out: &mut Vec<ImportEdge>,
) -> Option<(String, Vec<String>)> {
    let segs: Vec<String> = dotted
        .split('.')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    let (target_pkg, target_segments) = if segs.len() == 1
        && ctx.registry.is_some_and(|r| r.has_root_py_stem(&segs[0]))
    {
        let pkg = ctx.resolve_path_pkg(&format!("{}.py", segs[0]));
        (pkg, segs)
    } else {
        if segs.is_empty() {
            return None;
        }
        let (raw_pkg, segs_tail) = match_prefix_window(&segs, ".", ctx.known_pkgs)
            .unwrap_or_else(|| (segs[0].clone(), segs[1..].to_vec()));
        (ctx.resolve_pkg_alias(&raw_pkg), segs_tail)
    };
    if target_pkg.trim().replace('_', "-") != ctx.src_pkg.trim().replace('_', "-") {
        out.push(ImportEdge {
            source_file: ctx.rel_path.to_string(),
            source_package: ctx.src_pkg.to_string(),
            target_package: target_pkg.clone(),
            target_segments: target_segments.clone(),
            line,
        });
    }
    Some((target_pkg, target_segments))
}
