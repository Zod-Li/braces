use std::path::Path;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::ImportEdge;
use braces_syntax::{BracesLang, strip_rust_comments};

use crate::import_extract::{ImportCtx, ImportSink, strip_package_prefix_segments};
use braces_syntax::join_lexical;

use super::{is_rust_stdlib_crate, strip_pkg_and_src_prefix};

pub(super) fn strip_local_rust_pkg_prefix(segs: &[String], target_pkg: &str) -> Vec<String> {
    let no_super: Vec<String> = segs
        .iter()
        .skip_while(|s| s.as_str() == "super")
        .cloned()
        .collect();
    strip_package_prefix_segments(&no_super, target_pkg)
}

pub(super) fn resolve_local_rust_target_pkg(
    ctx: &ImportCtx<'_>,
    anchor: &str,
    clean_segs: &[String],
) -> (String, bool) {
    let Some(probe) = build_local_rust_probe_path(ctx.rel_path, anchor, clean_segs) else {
        return (ctx.src_pkg.to_string(), false);
    };
    let resolved = ctx.resolve_path_pkg(&probe);
    let norm_src = ctx.src_pkg.trim().replace('_', "-");
    let norm_dst = resolved.trim().replace('_', "-");
    let crosses = !norm_dst.is_empty()
        && norm_dst != "<root>"
        && norm_dst != norm_src
        && ctx.known_pkgs.contains(&norm_dst);
    if crosses {
        (resolved, true)
    } else {
        (ctx.src_pkg.to_string(), false)
    }
}

fn build_local_rust_probe_path(
    rel_path: &str,
    anchor: &str,
    clean_segs: &[String],
) -> Option<String> {
    if clean_segs.is_empty() {
        return None;
    }
    let norm = rel_path.replace('\\', "/");
    let extra_supers = if anchor == "super" {
        clean_segs
            .iter()
            .take_while(|s| s.as_str() == "super")
            .count()
    } else {
        0
    };
    let remaining = &clean_segs[extra_supers..];
    if remaining.is_empty() {
        return None;
    }
    let mut joined = resolve_rust_anchor_dir(&norm, anchor, 1 + extra_supers)?;
    for seg in remaining.iter().take(2) {
        if seg == "*" {
            break;
        }
        if !joined.is_empty() {
            joined.push('/');
        }
        joined.push_str(seg);
    }
    (!joined.is_empty()).then(|| format!("{joined}/mod.rs"))
}

fn resolve_rust_anchor_dir(norm: &str, anchor: &str, super_hops: usize) -> Option<String> {
    match anchor {
        "crate" => Some(rust_src_root_prefix(norm)),
        "super" => Some(pop_rust_super_dirs(norm, super_hops)),
        "self" => Some(norm.rsplit_once('/').map_or("", |(d, _)| d).to_string()),
        _ => None,
    }
}

fn pop_rust_super_dirs(norm: &str, super_hops: usize) -> String {
    let parent = norm.rsplit_once('/').map_or("", |(d, _)| d);
    let stem = norm
        .rsplit('/')
        .next()
        .and_then(|f| f.strip_suffix(".rs"))
        .unwrap_or("");
    let pops = if matches!(stem, "mod" | "lib" | "main") {
        super_hops
    } else {
        super_hops.saturating_sub(1)
    };
    let mut parts: Vec<&str> = parent.split('/').filter(|s| !s.is_empty()).collect();
    let keep = parts.len().saturating_sub(pops);
    parts.truncate(keep);
    parts.join("/")
}

fn rust_src_root_prefix(norm_rel: &str) -> String {
    if let Some((prefix, _)) = norm_rel.split_once("/src/") {
        return format!("{prefix}/src");
    }
    if norm_rel.starts_with("src/") {
        return "src".to_string();
    }
    String::new()
}

pub(super) fn collect_rust_inline_path(
    ctx: &ImportCtx<'_>,
    line: u32,
    node: &Node<'_, StrDoc<BracesLang>>,
    sink: &mut ImportSink,
) {
    if is_nested_or_use_path(node) {
        return;
    }
    let cleaned = strip_rust_comments(&node.text());
    let segs: Vec<&str> = cleaned
        .split("::")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if segs.len() < 2 {
        return;
    }
    let first = segs[0];
    if matches!(first, "crate" | "super" | "self") {
        push_local_inline_rust_edge(ctx, line, first, &segs[1..], &mut sink.edges);
        return;
    }
    if first == "Self" || !first.chars().next().is_some_and(|c| c.is_ascii_lowercase()) {
        return;
    }
    if let Some(target_pkg) = resolve_external_inline_rust_pkg(ctx, first, sink) {
        sink.edges.push(ImportEdge {
            source_file: ctx.rel_path.to_string(),
            source_package: ctx.src_pkg.to_string(),
            target_package: target_pkg,
            target_segments: segs.iter().skip(1).map(|s| (*s).to_string()).collect(),
            line,
        });
    }
}

pub(super) fn collect_rust_path_attr_mod(
    ctx: &ImportCtx<'_>,
    line: u32,
    node: &Node<'_, StrDoc<BracesLang>>,
    sink: &mut ImportSink,
) {
    let mut prev = node.prev();
    while let Some(sib) = prev {
        if sib.kind() == "attribute_item" {
            for mod_rel in extract_rust_path_attrs(&sib.text()) {
                emit_rust_path_mod_edge(ctx, line, &mod_rel, &mut sink.edges);
            }
        } else if !sib.kind().contains("comment") {
            break;
        }
        prev = sib.prev();
    }
}

fn extract_rust_path_attrs(raw: &str) -> Vec<String> {
    let clean = strip_rust_comments(raw);
    let Some(inner) = clean
        .trim()
        .strip_prefix("#[")
        .and_then(|s| s.strip_suffix(']'))
        .map(str::trim)
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    collect_path_from_meta(inner, &mut out);
    out
}

fn collect_path_from_meta(meta: &str, out: &mut Vec<String>) {
    let trimmed = meta.trim();
    if let Some(after_cfg) = trimmed.strip_prefix("cfg_attr")
        && let Some(body) = after_cfg
            .trim_start()
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
    {
        let args = braces_syntax::split_rust_meta_args(body);
        if let Some(pred) = args.first()
            && !braces_syntax::rust_attr_is_cfg_test(&format!("#[cfg({pred})]"))
        {
            for nested in args.iter().skip(1) {
                collect_path_from_meta(nested, out);
            }
        }
        return;
    }
    if let Some(rest) = trimmed
        .strip_prefix("path")
        .map(str::trim_start)
        .and_then(|s| s.strip_prefix('='))
        .map(str::trim)
        && let Some(val) = unquote_rust_str_lit(rest)
    {
        out.push(val);
    }
}

pub(super) fn unquote_rust_str_lit(raw: &str) -> Option<String> {
    if let Some(quoted) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return (!quoted.trim().is_empty()).then(|| quoted.trim().to_string());
    }
    let after_r = raw.strip_prefix('r')?;
    let after_hashes = after_r.trim_start_matches('#');
    let hashes = after_r.len().saturating_sub(after_hashes.len());
    let suffix = format!("\"{}", "#".repeat(hashes));
    let inner = after_hashes.strip_prefix('"')?.strip_suffix(&suffix)?;
    (!inner.trim().is_empty()).then(|| inner.trim().to_string())
}

pub(super) fn emit_rust_path_mod_edge(
    ctx: &ImportCtx<'_>,
    line: u32,
    mod_rel: &str,
    out: &mut Vec<ImportEdge>,
) {
    let rel_norm = ctx.rel_path.replace('\\', "/");
    let parent_dir = Path::new(&rel_norm)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("");
    emit_rust_path_edge_from_base(ctx, line, parent_dir, mod_rel, out);
}

pub(super) fn emit_rust_path_edge_from_base(
    ctx: &ImportCtx<'_>,
    line: u32,
    base_dir: &str,
    mod_rel: &str,
    out: &mut Vec<ImportEdge>,
) {
    let resolved = join_lexical(base_dir, mod_rel);
    if resolved.is_empty() {
        return;
    }
    let target_pkg = ctx.resolve_path_pkg(&resolved);
    let norm_src = ctx.src_pkg.trim().replace('_', "-");
    let norm_dst = target_pkg.trim().replace('_', "-");
    if norm_dst.is_empty() || norm_dst == norm_src {
        return;
    }
    let segs: Vec<String> = resolved
        .split('/')
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    let trailing = strip_pkg_and_src_prefix(&segs, &target_pkg);
    out.push(ImportEdge {
        source_file: ctx.rel_path.to_string(),
        source_package: ctx.src_pkg.to_string(),
        target_package: target_pkg,
        target_segments: trailing,
        line,
    });
}

fn push_local_inline_rust_edge(
    ctx: &ImportCtx<'_>,
    line: u32,
    anchor: &str,
    rest_slice: &[&str],
    out: &mut Vec<ImportEdge>,
) {
    let rest: Vec<String> = rest_slice.iter().map(|s| (*s).to_string()).collect();
    let (target_pkg, crosses) = resolve_local_rust_target_pkg(ctx, anchor, &rest);
    if crosses {
        let target_segments = strip_local_rust_pkg_prefix(&rest, &target_pkg);
        out.push(ImportEdge {
            source_file: ctx.rel_path.to_string(),
            source_package: ctx.src_pkg.to_string(),
            target_package: target_pkg,
            target_segments,
            line,
        });
    }
}

fn resolve_external_inline_rust_pkg(
    ctx: &ImportCtx<'_>,
    first: &str,
    sink: &ImportSink,
) -> Option<String> {
    let target_pkg = sink
        .rust_extern_aliases
        .get(first)
        .cloned()
        .unwrap_or_else(|| ctx.resolve_pkg_alias(first));
    let matches_deny = ctx.deny_roots.contains("*")
        || ctx.deny_roots.contains(&first.to_ascii_lowercase())
        || ctx.deny_roots.contains(&target_pkg.to_ascii_lowercase());
    let norm_dst = target_pkg.trim().replace('_', "-");
    let is_known = ctx.known_pkgs.contains(&norm_dst);
    let is_stdlib = is_rust_stdlib_crate(first, &target_pkg, ctx, sink);
    let keep = if is_stdlib { matches_deny } else { is_known || matches_deny };
    keep.then_some(target_pkg)
}

fn is_nested_or_use_path(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    node.parent().is_some_and(|p| {
        matches!(
            p.kind().as_ref(),
            "scoped_identifier"
                | "scoped_type_identifier"
                | "use_declaration"
                | "scoped_use_list"
                | "use_as_clause"
                | "use_wildcard"
        )
    })
}
