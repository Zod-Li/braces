use std::collections::BTreeSet;

use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, Node};
use braces_ir::{DagConfig, FileSemanticFacts, ImportEdge, SymbolDef};
use braces_syntax::{BracesLang, extract_local_var_types, is_test_path};

use crate::decl_extract::extract_declarations;

/// Extracts package identity, cross-package import edges, symbols, references, and contract IR from `source`.
#[must_use]
pub fn extract_file_semantic_facts(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    cfg: &DagConfig,
) -> FileSemanticFacts {
    let package = resolve_package(rel_path, cfg);
    let root = AstGrep::new(source, lang);
    let test_file = is_test_path(rel_path);
    let imports = if test_file {
        Vec::new()
    } else {
        extract_imports(rel_path, &package, lang, &root)
    };
    let symbols = if test_file {
        Vec::new()
    } else {
        extract_symbols(rel_path, &package, lang, &root, cfg)
    };
    let referenced_identifiers = if test_file {
        Vec::new()
    } else {
        collect_referenced_identifiers(&root)
    };
    let local_var_types = extract_local_var_types(lang, &root);
    let declarations = extract_declarations(rel_path, lang, source, &root);

    FileSemanticFacts {
        file_path: rel_path.to_string(),
        language: lang.canonical_name().to_string(),
        package,
        imports,
        symbols,
        referenced_identifiers,
        local_var_types,
        declarations,
    }
}

/// Resolves the logical package/crate name owning `rel_path`.
#[must_use]
pub fn resolve_package(rel_path: &str, cfg: &DagConfig) -> String {
    let norm = rel_path.replace('\\', "/");
    for layer in &cfg.layers {
        for pkg in &layer.packages {
            if matches_configured_pkg(&norm, pkg) {
                return pkg.clone();
            }
        }
    }
    let parts: Vec<&str> = norm.split('/').collect();
    if parts.len() >= 3 && parts[0] == "crates" {
        return parts[1].to_string();
    }
    if parts.len() >= 2 {
        return parts[0].to_string();
    }
    "<root>".to_string()
}

fn matches_configured_pkg(norm_path: &str, pkg: &str) -> bool {
    let pkg_norm = pkg.trim_matches('/');
    norm_path.starts_with(&format!("{pkg_norm}/"))
        || norm_path.starts_with(&format!("crates/{pkg_norm}/"))
        || norm_path.contains(&format!("/{pkg_norm}/"))
}

fn extract_imports(
    rel_path: &str,
    src_pkg: &str,
    lang: BracesLang,
    root: &AstGrep<StrDoc<BracesLang>>,
) -> Vec<ImportEdge> {
    let mut edges = Vec::new();
    for node in root.root().dfs() {
        let line = u32::try_from(node.start_pos().line() + 1).unwrap_or(u32::MAX);
        match lang {
            BracesLang::Python => collect_python_import(rel_path, src_pkg, line, &node, &mut edges),
            BracesLang::Rust => collect_rust_import(rel_path, src_pkg, line, &node, &mut edges),
            BracesLang::Go => collect_go_import(rel_path, src_pkg, line, &node, &mut edges),
            BracesLang::Java | BracesLang::Kotlin => {
                collect_jvm_import(rel_path, src_pkg, line, &node, &mut edges);
            }
            BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => {
                collect_ts_import(rel_path, src_pkg, line, &node, &mut edges);
            }
            _ => {}
        }
    }
    edges
}

fn collect_python_import(
    rel_path: &str,
    src_pkg: &str,
    line: u32,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<ImportEdge>,
) {
    let kind = node.kind();
    if kind == "import_from_statement"
        && let Some(module) = node.field("module_name")
    {
        let text = module.text();
        let trimmed = text.trim();
        if !trimmed.starts_with('.') {
            push_dotted_edge(rel_path, src_pkg, line, trimmed, out);
        }
    } else if kind == "import_statement" {
        for child in node.children() {
            if matches!(child.kind().as_ref(), "dotted_name" | "aliased_import") {
                let raw = child
                    .field("name")
                    .map_or_else(|| child.text().to_string(), |n| n.text().to_string());
                push_dotted_edge(rel_path, src_pkg, line, raw.trim(), out);
            }
        }
    }
}

fn push_dotted_edge(
    rel_path: &str,
    src_pkg: &str,
    line: u32,
    dotted: &str,
    out: &mut Vec<ImportEdge>,
) {
    let mut parts = dotted.split('.');
    let Some(target_pkg) = parts.next().map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    let target_segments: Vec<String> = parts.map(|s| s.trim().to_string()).collect();
    out.push(ImportEdge {
        source_file: rel_path.to_string(),
        source_package: src_pkg.to_string(),
        target_package: target_pkg.to_string(),
        target_segments,
        line,
    });
}

fn collect_rust_import(
    rel_path: &str,
    src_pkg: &str,
    line: u32,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<ImportEdge>,
) {
    if node.kind() != "use_declaration" {
        return;
    }
    let Some(arg) = node.field("argument") else {
        return;
    };
    let text = arg.text();
    let head = text.split(['{', ';']).next().unwrap_or(&text).trim();
    let raw_segs: Vec<&str> = head
        .split("::")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let Some(&first) = raw_segs.first() else {
        return;
    };
    if matches!(first, "crate" | "self" | "super" | "std" | "core" | "alloc") {
        return;
    }
    let target_pkg = first.replace('_', "-");
    let target_segments = raw_segs.iter().skip(1).map(|s| (*s).to_string()).collect();
    out.push(ImportEdge {
        source_file: rel_path.to_string(),
        source_package: src_pkg.to_string(),
        target_package: target_pkg,
        target_segments,
        line,
    });
}

fn collect_go_import(
    rel_path: &str,
    src_pkg: &str,
    line: u32,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<ImportEdge>,
) {
    if node.kind() != "import_spec" {
        return;
    }
    let Some(path_node) = node.field("path") else {
        return;
    };
    let clean = path_node.text().trim().trim_matches('"').to_string();
    let segs: Vec<String> = clean.split('/').map(ToString::to_string).collect();
    if let Some(pkg) = segs.last() {
        out.push(ImportEdge {
            source_file: rel_path.to_string(),
            source_package: src_pkg.to_string(),
            target_package: pkg.clone(),
            target_segments: segs,
            line,
        });
    }
}

fn collect_jvm_import(
    rel_path: &str,
    src_pkg: &str,
    line: u32,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<ImportEdge>,
) {
    if !matches!(node.kind().as_ref(), "import_declaration" | "import_header") {
        return;
    }
    let text = node.text();
    let clean = text
        .trim()
        .trim_start_matches("import")
        .trim_start_matches("static")
        .trim_end_matches(';')
        .trim();
    let segs: Vec<String> = clean.split('.').map(ToString::to_string).collect();
    if let Some(pkg) = segs.first() {
        out.push(ImportEdge {
            source_file: rel_path.to_string(),
            source_package: src_pkg.to_string(),
            target_package: pkg.clone(),
            target_segments: segs.into_iter().skip(1).collect(),
            line,
        });
    }
}

fn collect_ts_import(
    rel_path: &str,
    src_pkg: &str,
    line: u32,
    node: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<ImportEdge>,
) {
    if node.kind() != "import_statement" {
        return;
    }
    let Some(source) = node.field("source") else {
        return;
    };
    let clean = source.text().trim().trim_matches(['"', '\'']).to_string();
    if clean.starts_with('.') {
        return;
    }
    let segs: Vec<String> = clean.split('/').map(ToString::to_string).collect();
    if let Some(pkg) = segs.first() {
        out.push(ImportEdge {
            source_file: rel_path.to_string(),
            source_package: src_pkg.to_string(),
            target_package: pkg.clone(),
            target_segments: segs.into_iter().skip(1).collect(),
            line,
        });
    }
}

fn extract_symbols(
    rel_path: &str,
    package: &str,
    lang: BracesLang,
    root: &AstGrep<StrDoc<BracesLang>>,
    cfg: &DagConfig,
) -> Vec<SymbolDef> {
    let in_seam = is_seam_file(rel_path, &cfg.public_seam_names);
    let file_is_entry = cfg.entrypoints.iter().any(|pat| rel_path.ends_with(pat));
    let mut symbols = Vec::new();

    for node in root.root().dfs() {
        if let Some((name, is_pub, is_entry_node)) = classify_symbol_node(&node, lang) {
            symbols.push(SymbolDef {
                qualname: name.clone(),
                name,
                file_path: rel_path.to_string(),
                package: package.to_string(),
                line: u32::try_from(node.start_pos().line() + 1).unwrap_or(u32::MAX),
                is_public: is_pub,
                is_entrypoint: file_is_entry || is_entry_node,
                is_in_seam: in_seam,
            });
        }
    }
    symbols
}

fn classify_symbol_node(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Option<(String, bool, bool)> {
    let kind = node.kind();
    let is_callable = match lang {
        BracesLang::Python => kind == "function_definition",
        BracesLang::Rust => kind == "function_item",
        BracesLang::Go => matches!(kind.as_ref(), "function_declaration" | "method_declaration"),
        BracesLang::Java | BracesLang::Kotlin => {
            matches!(kind.as_ref(), "method_declaration" | "function_declaration")
        }
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => {
            kind == "function_declaration"
        }
        _ => false,
    };
    if !is_callable {
        return None;
    }
    let name = node.field("name")?.text().trim().to_string();
    if name.is_empty() {
        return None;
    }
    let is_pub = is_symbol_public(node, &name, lang);
    let is_entry = name == "main" || has_entrypoint_marker(node);
    Some((name, is_pub, is_entry))
}

fn is_symbol_public(node: &Node<'_, StrDoc<BracesLang>>, name: &str, lang: BracesLang) -> bool {
    match lang {
        BracesLang::Python => !name.starts_with('_'),
        BracesLang::Go => name.chars().next().is_some_and(char::is_uppercase),
        BracesLang::Rust => node.text().trim_start().starts_with("pub "),
        BracesLang::Java | BracesLang::Kotlin => node.text().contains("public "),
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => {
            node.parent().is_some_and(|p| p.kind() == "export_statement")
        }
        _ => false,
    }
}

fn has_entrypoint_marker(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let txt = node.text();
    txt.contains("@app.") || txt.contains("@router.") || txt.contains("@SpringBootApplication")
}

fn is_seam_file(rel_path: &str, seam_names: &[String]) -> bool {
    let norm = rel_path.replace('\\', "/");
    seam_names.iter().any(|s| {
        norm.contains(&format!("/{s}/"))
            || norm.contains(&format!("/{s}."))
            || norm.starts_with(&format!("{s}/"))
            || norm.starts_with(&format!("{s}."))
    })
}

fn collect_referenced_identifiers(root: &AstGrep<StrDoc<BracesLang>>) -> Vec<String> {
    let mut set = BTreeSet::new();
    for node in root.root().dfs() {
        let kind = node.kind();
        if matches!(
            kind.as_ref(),
            "identifier" | "type_identifier" | "field_identifier" | "property_identifier"
        ) && !is_def_name_node(&node)
        {
            let txt = node.text().trim().to_string();
            if txt.len() >= 2 {
                set.insert(txt);
            }
        }
    }
    set.into_iter().collect()
}

fn is_def_name_node(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    node.parent().is_some_and(|p| {
        matches!(
            p.kind().as_ref(),
            "function_definition"
                | "function_item"
                | "function_declaration"
                | "method_declaration"
                | "class_definition"
        ) && p.field("name").is_some_and(|n| n.range() == node.range())
    })
}
