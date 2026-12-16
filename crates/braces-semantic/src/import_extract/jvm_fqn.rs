use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{ImportEdge, ImportSymbolBinding};
use braces_syntax::{BracesLang, is_non_comment_named};

use super::jvm_fqn_guard::{is_plausible_jvm_inline_fqn, restore_aliased_jvm_subpkg_segments};
use super::{
    ImportCtx, ImportSink, match_dotted_package, match_longest_window, match_prefix_window,
};

pub(super) fn collect_jvm_import(
    ctx: &ImportCtx<'_>,
    line: u32,
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    sink: &mut ImportSink,
) {
    if matches!(node.kind().as_ref(), "import_declaration" | "import_header") {
        collect_jvm_import_stmt(ctx, line, node, lang, sink);
        return;
    }
    collect_jvm_inline_fqn(ctx, line, node, lang, sink);
}

fn collect_jvm_import_stmt(
    ctx: &ImportCtx<'_>,
    line: u32,
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    sink: &mut ImportSink,
) {
    let text = node.text();
    let is_static_ast = node
        .children()
        .any(|c| !c.is_named() && c.text().trim() == "static");
    let parsed = braces_syntax::parse_jvm_import_clause(&text, lang, is_static_ast);
    let (segs, alias_opt, is_static) = (parsed.segments, parsed.alias, parsed.is_static);
    let matched = if ctx.registry.is_some() {
        match_prefix_window(&segs, ".", ctx.known_pkgs)
            .or_else(|| (!segs.is_empty()).then(|| (segs[0].clone(), segs[1..].to_vec())))
    } else {
        match_dotted_package(&segs, ctx.known_pkgs)
    };
    if let Some((raw_pkg, trailing)) = matched {
        let pkg = ctx.resolve_pkg_alias(&raw_pkg);
        let mut trailing = restore_aliased_jvm_subpkg_segments(ctx, &raw_pkg, &pkg, trailing);
        if is_static && trailing.len() >= 2 {
            trailing.pop();
        }
        if let Some(leaf) = segs.last() {
            let local = alias_opt.unwrap_or_else(|| leaf.clone());
            sink.bindings.push(ImportSymbolBinding {
                local_name: local,
                target_package: pkg.clone(),
                target_segments: trailing.clone(),
                exported_name: leaf.clone(),
            });
        }
        sink.edges.push(ImportEdge {
            source_file: ctx.rel_path.to_string(),
            source_package: ctx.src_pkg.to_string(),
            target_package: pkg,
            target_segments: trailing,
            line,
        });
    }
}

fn collect_jvm_inline_fqn(
    ctx: &ImportCtx<'_>,
    line: u32,
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    sink: &mut ImportSink,
) {
    let Some(segs) = extract_maximal_jvm_chain(node, lang) else {
        return;
    };
    if segs.len() < 2 || matches!(segs[0].as_str(), "this" | "super") || is_in_import_or_package(node)
    {
        return;
    }
    let matched = match_jvm_inline_pkg(ctx, &segs);
    if let Some((raw_pkg, trailing)) = matched
        && is_plausible_jvm_inline_fqn(ctx, node, &segs, &raw_pkg, &trailing)
    {
        let pkg = ctx.resolve_pkg_alias(&raw_pkg);
        let trailing = restore_aliased_jvm_subpkg_segments(ctx, &raw_pkg, &pkg, trailing);
        if pkg.trim().replace('_', "-") != ctx.src_pkg.trim().replace('_', "-") {
            sink.edges.push(ImportEdge {
                source_file: ctx.rel_path.to_string(),
                source_package: ctx.src_pkg.to_string(),
                target_package: pkg,
                target_segments: trailing,
                line,
            });
        }
        return;
    }
    let head_low = segs[0].to_ascii_lowercase();
    if ctx.deny_roots.contains(&head_low) {
        sink.edges.push(ImportEdge {
            source_file: ctx.rel_path.to_string(),
            source_package: ctx.src_pkg.to_string(),
            target_package: segs[0].clone(),
            target_segments: segs[1..].to_vec(),
            line,
        });
    }
}

fn extract_maximal_jvm_chain(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Option<Vec<String>> {
    match (lang, node.kind().as_ref()) {
        (BracesLang::Java, "method_invocation") => extract_java_method_fqn(node),
        (BracesLang::Java, "field_access") => extract_java_field_fqn(node),
        (BracesLang::Java, "scoped_type_identifier" | "scoped_identifier") => {
            extract_java_scoped_fqn(node)
        }
        (BracesLang::Kotlin, "navigation_expression") => extract_kotlin_nav_fqn(node),
        (BracesLang::Kotlin, "user_type") => extract_kotlin_user_type_fqn(node),
        (BracesLang::Kotlin, "callable_reference") => extract_kotlin_callable_ref_fqn(node),
        _ => None,
    }
}

fn extract_java_method_fqn(node: &Node<'_, StrDoc<BracesLang>>) -> Option<Vec<String>> {
    let obj = node.field("object")?;
    let name = node.field("name")?.text().trim().to_string();
    let mut segs = collect_java_pure_field_chain(&obj)?;
    if is_jvm_ident(&name) {
        segs.push(name);
        return Some(segs);
    }
    None
}

fn extract_java_field_fqn(node: &Node<'_, StrDoc<BracesLang>>) -> Option<Vec<String>> {
    if let Some(parent) = node.parent() {
        let pk = parent.kind();
        if pk == "field_access"
            || (pk == "method_invocation"
                && parent.field("object").is_some_and(|o| o.range() == node.range()))
        {
            return None;
        }
    }
    collect_java_pure_field_chain(node)
}

fn collect_java_pure_field_chain(node: &Node<'_, StrDoc<BracesLang>>) -> Option<Vec<String>> {
    match node.kind().as_ref() {
        "identifier" => {
            let txt = node.text().trim().to_string();
            is_jvm_ident(&txt).then(|| vec![txt])
        }
        "field_access" => {
            let obj = node.field("object")?;
            let fld = node.field("field")?.text().trim().to_string();
            let mut segs = collect_java_pure_field_chain(&obj)?;
            if is_jvm_ident(&fld) {
                segs.push(fld);
                Some(segs)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn extract_java_scoped_fqn(node: &Node<'_, StrDoc<BracesLang>>) -> Option<Vec<String>> {
    if node.parent().is_some_and(|p| {
        matches!(
            p.kind().as_ref(),
            "scoped_type_identifier" | "scoped_identifier"
        )
    }) {
        return None;
    }
    let clean = strip_angle_generics(&node.text());
    let segs: Vec<String> = clean
        .split('.')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    (segs.len() >= 2 && segs.iter().all(|s| is_jvm_ident(s))).then_some(segs)
}

fn extract_kotlin_nav_fqn(node: &Node<'_, StrDoc<BracesLang>>) -> Option<Vec<String>> {
    if node.parent().is_some_and(|p| {
        matches!(
            p.kind().as_ref(),
            "navigation_expression" | "callable_reference"
        )
    }) {
        return None;
    }
    collect_kotlin_pure_nav_chain(node)
}

fn collect_kotlin_pure_nav_chain(node: &Node<'_, StrDoc<BracesLang>>) -> Option<Vec<String>> {
    if node.kind() == "simple_identifier" {
        let txt = node.text().trim().to_string();
        return is_jvm_ident(&txt).then(|| vec![txt]);
    }
    if node.kind() != "navigation_expression" {
        return None;
    }
    let mut named = node.children().filter(is_non_comment_named);
    let left = named.next()?;
    let mut segs = collect_kotlin_pure_nav_chain(&left)?;
    for suffix in named {
        if suffix.kind() != "navigation_suffix" {
            return None;
        }
        if let Some(id_node) = suffix.children().find(|c| c.kind() == "simple_identifier") {
            let id = id_node.text().trim().to_string();
            if !is_jvm_ident(&id) {
                return None;
            }
            segs.push(id);
        } else if !suffix.children().any(|c| c.kind() == "class") {
            return None;
        }
    }
    Some(segs)
}

fn extract_kotlin_user_type_fqn(node: &Node<'_, StrDoc<BracesLang>>) -> Option<Vec<String>> {
    if node
        .parent()
        .is_some_and(|p| matches!(p.kind().as_ref(), "user_type" | "callable_reference"))
    {
        return None;
    }
    let mut segs = Vec::new();
    for child in node.children() {
        if matches!(child.kind().as_ref(), "simple_identifier" | "type_identifier") {
            let txt = child.text().trim().to_string();
            if is_jvm_ident(&txt) {
                segs.push(txt);
            }
        } else if child.kind() == "simple_user_type"
            && let Some(id) = child
                .children()
                .find(|c| matches!(c.kind().as_ref(), "simple_identifier" | "type_identifier"))
        {
            let txt = id.text().trim().to_string();
            if is_jvm_ident(&txt) {
                segs.push(txt);
            }
        }
    }
    (segs.len() >= 2).then_some(segs)
}

fn extract_kotlin_callable_ref_fqn(node: &Node<'_, StrDoc<BracesLang>>) -> Option<Vec<String>> {
    let raw = node.text();
    let (lhs, _) = raw.split_once("::")?;
    let clean = strip_angle_generics(lhs.trim());
    let segs: Vec<String> = clean
        .split('.')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    (segs.len() >= 2 && segs.iter().all(|s| is_jvm_ident(s))).then_some(segs)
}

fn is_in_import_or_package(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let mut cur = node.parent();
    while let Some(p) = cur {
        if matches!(
            p.kind().as_ref(),
            "import_declaration"
                | "import_header"
                | "import_list"
                | "package_declaration"
                | "package_header"
        ) {
            return true;
        }
        cur = p.parent();
    }
    false
}

fn strip_angle_generics(raw: &str) -> String {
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

fn match_jvm_inline_pkg(ctx: &ImportCtx<'_>, segs: &[String]) -> Option<(String, Vec<String>)> {
    if ctx.registry.is_some() {
        return match_prefix_window(segs, ".", ctx.known_pkgs);
    }
    if matches!(segs[0].as_str(), "com" | "org" | "io" | "net" | "dev") {
        match_longest_window(segs, ".", ctx.known_pkgs)
    } else {
        match_prefix_window(segs, ".", ctx.known_pkgs)
    }
}

fn is_jvm_ident(s: &str) -> bool {
    let mut chars = s.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '$')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}
