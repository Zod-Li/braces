use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{ImportEdge, ImportSymbolBinding};
use braces_syntax::BracesLang;

use super::{ImportCtx, ImportSink, match_prefix_window, match_slash_package};

pub(super) fn collect_go_import(
    ctx: &ImportCtx<'_>,
    line: u32,
    node: &Node<'_, StrDoc<BracesLang>>,
    sink: &mut ImportSink,
) {
    if node.kind() != "import_spec" {
        return;
    }
    let Some(path_node) = node.field("path") else {
        return;
    };
    let clean = path_node.text().trim().trim_matches(['"', '`']).to_string();
    let segs: Vec<String> = clean
        .split('/')
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if segs.is_empty() {
        return;
    }
    let (edge_pkg, edge_segs, binding_pkg, binding_segs) =
        resolve_go_import_targets(ctx, &clean, &segs);
    let explicit_name = node.field("name").map(|n| n.text().trim().to_string());
    if explicit_name.as_deref() != Some("_") {
        let local = explicit_name
            .filter(|s| !s.is_empty())
            .or_else(|| {
                ctx.registry
                    .and_then(|r| r.resolve_go_import_local_name(&clean))
                    .map(ToString::to_string)
            })
            .unwrap_or_else(|| braces_ir::go_default_package_name(&clean).to_string());
        if !local.is_empty() {
            sink.bindings.push(ImportSymbolBinding {
                local_name: if local == "." { "*".to_string() } else { local },
                target_package: binding_pkg,
                target_segments: binding_segs,
                exported_name: "*".to_string(),
            });
        }
    }
    sink.edges.push(ImportEdge {
        source_file: ctx.rel_path.to_string(),
        source_package: ctx.src_pkg.to_string(),
        target_package: edge_pkg,
        target_segments: edge_segs,
        line,
    });
}

fn resolve_go_import_targets(
    ctx: &ImportCtx<'_>,
    clean: &str,
    segs: &[String],
) -> (String, Vec<String>, String, Vec<String>) {
    if let Some((p, t)) = resolve_go_internal_match(ctx, clean, segs) {
        let resolved = ctx.resolve_pkg_alias(&p);
        return (resolved.clone(), t.clone(), resolved, t);
    }
    if segs[0].contains('.') {
        return (segs[0].clone(), segs[1..].to_vec(), segs[0].clone(), segs.to_vec());
    }
    let fallback_pkg = braces_ir::go_default_package_name(clean).to_string();
    let b_pkg = ctx.resolve_pkg_alias(&fallback_pkg);
    (segs[0].clone(), segs[1..].to_vec(), b_pkg, segs.to_vec())
}

fn resolve_go_internal_match(
    ctx: &ImportCtx<'_>,
    clean: &str,
    segs: &[String],
) -> Option<(String, Vec<String>)> {
    if let Some(reg) = ctx.registry {
        if let Some(hit) = reg.resolve_go_import_target(clean, ctx.cfg) {
            return Some(hit);
        }
        return (!reg.has_go_modules())
            .then(|| match_prefix_window(segs, "/", ctx.known_pkgs))
            .flatten();
    }
    if segs[0].contains('.') {
        match_prefix_window(segs, "/", ctx.known_pkgs)
            .or_else(|| match_multi_segment_slash(segs, ctx.known_pkgs))
    } else {
        match_slash_package(segs, ctx.known_pkgs)
    }
}

fn match_multi_segment_slash(
    segs: &[String],
    known_pkgs: &std::collections::BTreeSet<String>,
) -> Option<(String, Vec<String>)> {
    for len in (2..=segs.len()).rev() {
        for start in 0..=(segs.len() - len) {
            let candidate = segs[start..start + len].join("/").replace('_', "-");
            if known_pkgs.contains(&candidate) {
                return Some((candidate, segs[start + len..].to_vec()));
            }
        }
    }
    None
}
