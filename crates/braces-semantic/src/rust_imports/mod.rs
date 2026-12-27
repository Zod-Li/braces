mod paths;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{ImportEdge, ImportSymbolBinding, WildcardReexport};
use braces_syntax::{BracesLang, RustUseItem, expand_rust_use_tree_str};

use crate::import_extract::{ImportCtx, ImportSink, strip_package_prefix_segments};

use self::paths::{
    collect_rust_inline_path, collect_rust_path_attr_mod, emit_rust_path_edge_from_base,
    emit_rust_path_mod_edge, resolve_local_rust_target_pkg, strip_local_rust_pkg_prefix,
    unquote_rust_str_lit,
};

pub(crate) fn collect_rust_import(
    ctx: &ImportCtx<'_>,
    line: u32,
    node: &Node<'_, StrDoc<BracesLang>>,
    sink: &mut ImportSink,
) {
    match node.kind().as_ref() {
        "use_declaration" => collect_rust_use_tree(ctx, line, node, sink),
        "extern_crate_declaration" => collect_rust_extern_crate(ctx, line, node, sink),
        "mod_item" => collect_rust_path_attr_mod(ctx, line, node, sink),
        "macro_invocation" => collect_rust_include_macro(ctx, line, node, sink),
        "scoped_identifier" | "scoped_type_identifier" => {
            collect_rust_inline_path(ctx, line, node, sink);
        }
        _ => {}
    }
}

fn collect_rust_include_macro(
    ctx: &ImportCtx<'_>,
    line: u32,
    node: &Node<'_, StrDoc<BracesLang>>,
    sink: &mut ImportSink,
) {
    let raw = node.text();
    let Some((callee_raw, rest)) = raw.split_once('!') else {
        return;
    };
    let callee: String = callee_raw.chars().filter(|c| !c.is_whitespace()).collect();
    let clean_callee = callee.trim_start_matches("::");
    if !matches!(clean_callee, "include" | "core::include" | "std::include") {
        return;
    }
    let Some(inner) = strip_rust_macro_delims(rest.trim()) else {
        return;
    };
    if let Some(rel) = unquote_rust_str_lit(inner) {
        emit_rust_path_mod_edge(ctx, line, &rel, &mut sink.edges);
        return;
    }
    if let Some((from_manifest_dir, rel)) = extract_rust_concat_include_path(inner) {
        if from_manifest_dir {
            let base = infer_rust_crate_root_dir(ctx.rel_path);
            emit_rust_path_edge_from_base(ctx, line, &base, &rel, &mut sink.edges);
        } else {
            emit_rust_path_mod_edge(ctx, line, &rel, &mut sink.edges);
        }
    }
}

fn strip_rust_macro_delims(raw: &str) -> Option<&str> {
    let inner = raw
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .or_else(|| raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')))
        .or_else(|| raw.strip_prefix('{').and_then(|s| s.strip_suffix('}')))?;
    Some(inner.trim())
}

fn extract_rust_concat_include_path(inner: &str) -> Option<(bool, String)> {
    let (mac_raw, rest) = inner.split_once('!')?;
    let mac: String = mac_raw.chars().filter(|c| !c.is_whitespace()).collect();
    let clean_mac = mac.trim_start_matches("::");
    if !matches!(clean_mac, "concat" | "core::concat" | "std::concat") {
        return None;
    }
    let body = strip_rust_macro_delims(rest.trim())?;
    let parts: Vec<&str> = body.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return None;
    }
    let from_manifest = parts[0].contains("CARGO_MANIFEST_DIR");
    let start_idx = usize::from(from_manifest);
    let mut joined = String::new();
    for part in &parts[start_idx..] {
        let lit = unquote_rust_str_lit(part)?;
        joined.push_str(&lit);
    }
    let clean = joined.trim_start_matches('/');
    (!clean.is_empty()).then(|| (from_manifest, clean.to_string()))
}

fn infer_rust_crate_root_dir(rel_path: &str) -> String {
    let norm = rel_path.replace('\\', "/");
    if let Some((before_src, _)) = norm.rsplit_once("/src/") {
        return before_src.to_string();
    }
    if norm.starts_with("src/") {
        return String::new();
    }
    std::path::Path::new(&norm)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("")
        .to_string()
}

fn collect_rust_extern_crate(
    ctx: &ImportCtx<'_>,
    line: u32,
    node: &Node<'_, StrDoc<BracesLang>>,
    sink: &mut ImportSink,
) {
    let Some(name_node) = node.field("name") else {
        return;
    };
    let crate_name = name_node.text().trim().to_string();
    if crate_name.is_empty() || crate_name == "self" {
        return;
    }
    let target_pkg = ctx.resolve_pkg_alias(&crate_name);
    let explicit_alias = node.field("alias").map(|a| a.text().trim().to_string());
    if explicit_alias.as_deref() != Some("_") {
        let local_alias = explicit_alias
            .filter(|a| !a.is_empty())
            .unwrap_or_else(|| crate_name.clone());
        sink.rust_extern_aliases
            .insert(local_alias.clone(), target_pkg.clone());
        sink.bindings.push(ImportSymbolBinding {
            local_name: local_alias,
            target_package: target_pkg.clone(),
            target_segments: Vec::new(),
            exported_name: "*".to_string(),
        });
    }
    sink.edges.push(ImportEdge {
        source_file: ctx.rel_path.to_string(),
        source_package: ctx.src_pkg.to_string(),
        target_package: target_pkg,
        target_segments: Vec::new(),
        line,
    });
}

fn collect_rust_use_tree(
    ctx: &ImportCtx<'_>,
    line: u32,
    node: &Node<'_, StrDoc<BracesLang>>,
    sink: &mut ImportSink,
) {
    let is_pub = node
        .children()
        .find(|c| c.kind() == "visibility_modifier")
        .is_some_and(|v| v.text().trim() == "pub");
    let Some(arg) = node.field("argument") else {
        return;
    };
    for item in expand_rust_use_tree_str(arg.text().trim()) {
        if is_pub {
            if item.is_wildcard {
                let target = if item.segments.is_empty() {
                    "*".to_string()
                } else {
                    format!("{}::*", item.segments.join("::"))
                };
                sink.wildcard_reexports.push(WildcardReexport { line, target });
            } else if let Some(local) = item.local_binding_name() {
                sink.reexports.insert(local.to_string());
            }
        }
        record_expanded_rust_use(ctx, line, &item, sink);
    }
}

fn record_expanded_rust_use(
    ctx: &ImportCtx<'_>,
    line: u32,
    item: &RustUseItem,
    sink: &mut ImportSink,
) {
    let Some(first) = item.segments.first().map(String::as_str) else {
        return;
    };
    if first == "Self" {
        return;
    }
    let is_local = !item.leading_global && matches!(first, "crate" | "self" | "super");
    let mut clean_segs: Vec<String> = item.segments.iter().skip(1).cloned().collect();
    if item.is_wildcard {
        clean_segs.push("*".to_string());
    }
    let (target_pkg, is_cross_layer_local) = if is_local {
        resolve_local_rust_target_pkg(ctx, first, &clean_segs)
    } else if let Some(aliased) = sink.rust_extern_aliases.get(first) {
        (aliased.clone(), false)
    } else {
        (ctx.resolve_pkg_alias(first), false)
    };
    let is_stdlib = is_rust_stdlib_crate(first, &target_pkg, ctx, sink);
    let edge_segs = if is_cross_layer_local {
        strip_local_rust_pkg_prefix(&clean_segs, &target_pkg)
    } else {
        clean_segs
    };
    if !is_stdlib
        && let Some(binding) = build_rust_import_binding(item, &target_pkg, &edge_segs)
    {
        sink.bindings.push(binding);
    }
    if is_local && !is_cross_layer_local {
        emit_local_rust_edge(ctx, line, first, edge_segs, &mut sink.edges);
        return;
    }
    sink.edges.push(ImportEdge {
        source_file: ctx.rel_path.to_string(),
        source_package: ctx.src_pkg.to_string(),
        target_package: target_pkg,
        target_segments: edge_segs,
        line,
    });
}

fn emit_local_rust_edge(
    ctx: &ImportCtx<'_>,
    line: u32,
    anchor: &str,
    edge_segs: Vec<String>,
    edges: &mut Vec<ImportEdge>,
) {
    if edge_segs.is_empty() {
        return;
    }
    let mut local_segs = Vec::with_capacity(edge_segs.len() + 1);
    local_segs.push(anchor.to_string());
    local_segs.extend(edge_segs);
    edges.push(ImportEdge {
        source_file: ctx.rel_path.to_string(),
        source_package: ctx.src_pkg.to_string(),
        target_package: ctx.src_pkg.to_string(),
        target_segments: local_segs,
        line,
    });
}

pub(super) fn is_rust_stdlib_crate(
    first: &str,
    target_pkg: &str,
    ctx: &ImportCtx<'_>,
    sink: &ImportSink,
) -> bool {
    let norm_dst = target_pkg.trim().replace('_', "-");
    matches!(first, "std" | "core" | "alloc")
        && !ctx.known_pkgs.contains(&norm_dst)
        && !sink.rust_extern_aliases.contains_key(first)
}

fn build_rust_import_binding(
    item: &RustUseItem,
    target_pkg: &str,
    clean_segs: &[String],
) -> Option<ImportSymbolBinding> {
    let (exported, local) = if item.is_wildcard {
        ("*", "*")
    } else {
        (item.exported_name()?, item.local_binding_name()?)
    };
    let prefix_segs = if clean_segs.len() > 1 {
        clean_segs[..clean_segs.len() - 1].to_vec()
    } else {
        Vec::new()
    };
    Some(ImportSymbolBinding {
        local_name: local.to_string(),
        target_package: target_pkg.to_string(),
        target_segments: prefix_segs,
        exported_name: exported.to_string(),
    })
}

pub(super) fn strip_pkg_and_src_prefix(segs: &[String], target_pkg: &str) -> Vec<String> {
    let mut trailing = strip_package_prefix_segments(segs, target_pkg);
    if trailing.len() >= 2 && trailing[0] == "src" {
        trailing.remove(0);
    }
    trailing
}
