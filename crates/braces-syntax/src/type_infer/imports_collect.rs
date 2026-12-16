use std::collections::{BTreeMap, BTreeSet};

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;
use crate::import_ast::{
    PyImportStmtFacts, TsImportEntry, extract_python_import_node, extract_ts_commonjs_require,
    extract_ts_import_node,
};
use crate::rust_use_lex::parse_rust_use_decl;

#[derive(Debug, Clone)]
pub(crate) struct GoUnaliasedImport {
    pub full_src: String,
    pub default_stem: String,
    pub end_byte: usize,
}

pub(crate) struct CollectedImports {
    pub stems: BTreeMap<String, String>,
    pub sources: BTreeMap<String, String>,
    pub originals: BTreeMap<String, String>,
    pub end_bytes: BTreeMap<String, Vec<usize>>,
    pub wildcard_sources: Vec<String>,
    pub go_unaliased: Vec<GoUnaliasedImport>,
}

#[derive(Clone, Copy)]
struct ImportRecord<'a> {
    local: &'a str,
    orig: Option<&'a str>,
    stem: &'a str,
    full_source: &'a str,
    end_byte: usize,
}

pub(crate) fn collect_file_imported_modules(
    root: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> CollectedImports {
    let mut out = CollectedImports {
        stems: BTreeMap::new(),
        sources: BTreeMap::new(),
        originals: BTreeMap::new(),
        end_bytes: BTreeMap::new(),
        wildcard_sources: Vec::new(),
        go_unaliased: Vec::new(),
    };
    let mut local_rust_mods = BTreeSet::new();
    for node in root.dfs() {
        if lang == BracesLang::Rust
            && node.kind() == "mod_item"
            && let Some(name) = node.field("name")
        {
            let clean = name.text().trim().to_string();
            if is_ident(&clean) {
                local_rust_mods.insert(clean);
            }
        }
        dispatch_import_node(&node, lang, &mut out);
    }
    if !local_rust_mods.is_empty() {
        qualify_local_rust_mod_sources(&local_rust_mods, &mut out);
    }
    out
}

pub(crate) fn go_heuristic_candidates(full_src: &str, default_stem: &str) -> Vec<String> {
    let mut out = Vec::new();
    if is_ident(default_stem) {
        out.push(default_stem.to_string());
        if let Some(raw_leaf) = full_src.rsplit('/').find(|s| !s.is_empty())
            && raw_leaf != default_stem
            && is_ident(raw_leaf)
        {
            out.push(raw_leaf.to_string());
        }
        return out;
    }
    for cand in [
        default_stem.replace('-', ""),
        default_stem.replace('-', "_"),
    ] {
        if is_ident(&cand) && !out.contains(&cand) {
            out.push(cand);
        }
    }
    if let Some(last_part) = default_stem.rsplit('-').next()
        && is_ident(last_part)
        && !out.iter().any(|c| c == last_part)
    {
        out.push(last_part.to_string());
    }
    out
}

fn qualify_local_rust_mod_sources(local_mods: &BTreeSet<String>, out: &mut CollectedImports) {
    let qualify = |src: &mut String| {
        let first = src.split("::").next().unwrap_or("");
        if !matches!(first, "crate" | "self" | "super") && local_mods.contains(first) {
            *src = format!("self::{src}");
        }
    };
    for src in out.sources.values_mut() {
        qualify(src);
    }
    for src in &mut out.wildcard_sources {
        qualify(src);
    }
}

fn dispatch_import_node(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    out: &mut CollectedImports,
) {
    let kind = node.kind();
    let end_byte = node.range().end;
    match lang {
        BracesLang::Rust if kind == "use_declaration" => {
            collect_rust_use_modules(&node.text(), end_byte, out);
        }
        BracesLang::Python => dispatch_python_import(node, kind.as_ref(), end_byte, out),
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => {
            dispatch_ts_import(node, kind.as_ref(), end_byte, out);
        }
        BracesLang::Go if kind == "import_spec" => collect_go_import_spec(node, end_byte, out),
        BracesLang::Java if kind == "import_declaration" => {
            collect_jvm_import(&node.text(), BracesLang::Java, end_byte, out);
        }
        BracesLang::Kotlin if kind == "import_header" => {
            collect_jvm_import(&node.text(), BracesLang::Kotlin, end_byte, out);
        }
        _ => {}
    }
}

fn dispatch_python_import(
    node: &Node<'_, StrDoc<BracesLang>>,
    kind: &str,
    end_byte: usize,
    out: &mut CollectedImports,
) {
    if !matches!(
        kind,
        "import_statement" | "import_from_statement" | "future_import_statement"
    ) {
        return;
    }
    let Some(facts) = extract_python_import_node(node) else {
        return;
    };
    match facts {
        PyImportStmtFacts::Plain { items } => collect_python_plain_facts(&items, end_byte, out),
        PyImportStmtFacts::From {
            module_spec,
            leading_dots,
            bare_module,
            is_wildcard,
            items,
            ..
        } => {
            if is_wildcard {
                push_wildcard_source(out, &module_spec);
            }
            let spec = PyFromSpec {
                module_spec: &module_spec,
                leading_dots,
                bare_module: &bare_module,
            };
            collect_python_from_facts(spec, &items, end_byte, out);
        }
    }
}

#[derive(Clone, Copy)]
struct PyFromSpec<'a> {
    module_spec: &'a str,
    leading_dots: usize,
    bare_module: &'a str,
}

fn collect_python_plain_facts(
    items: &[crate::import_ast::PyImportEntry],
    end_byte: usize,
    out: &mut CollectedImports,
) {
    for entry in items {
        let local = entry
            .alias
            .as_deref()
            .unwrap_or_else(|| entry.orig.split('.').next().unwrap_or(&entry.orig));
        let stem = entry.orig.rsplit('.').next().unwrap_or(&entry.orig);
        if is_ident(stem) {
            record_import(
                out,
                ImportRecord {
                    local,
                    orig: None,
                    stem,
                    full_source: &entry.orig,
                    end_byte,
                },
            );
        }
    }
}

fn collect_python_from_facts(
    spec: PyFromSpec<'_>,
    items: &[crate::import_ast::PyImportEntry],
    end_byte: usize,
    out: &mut CollectedImports,
) {
    let stem = spec.bare_module.rsplit('.').next().unwrap_or_default().trim();
    let is_bare_rel = spec.leading_dots > 0 && stem.is_empty();
    if !is_bare_rel && !is_ident(stem) {
        return;
    }
    for entry in items {
        let local = entry.alias.as_deref().unwrap_or(entry.orig.as_str());
        let eff_stem = if is_bare_rel {
            entry.orig.as_str()
        } else {
            stem
        };
        if is_ident(eff_stem) {
            record_import(
                out,
                ImportRecord {
                    local,
                    orig: Some(entry.orig.as_str()),
                    stem: eff_stem,
                    full_source: spec.module_spec,
                    end_byte,
                },
            );
        }
    }
}

fn dispatch_ts_import(
    node: &Node<'_, StrDoc<BracesLang>>,
    kind: &str,
    end_byte: usize,
    out: &mut CollectedImports,
) {
    let entries = if kind == "import_statement"
        || (kind == "import_require_clause"
            && node.parent().is_none_or(|p| p.kind() != "import_statement"))
    {
        extract_ts_import_node(node)
    } else if kind == "variable_declarator" {
        extract_ts_commonjs_require(node)
    } else {
        return;
    };
    for entry in entries {
        record_ts_entry(&entry, end_byte, out);
    }
}

fn record_ts_entry(entry: &TsImportEntry, end_byte: usize, out: &mut CollectedImports) {
    if entry.is_side_effect {
        return;
    }
    let stem = ts_module_stem(&entry.source);
    if stem.is_empty() {
        return;
    }
    let orig = (!matches!(entry.exported.as_str(), "*" | "default"))
        .then_some(entry.exported.as_str());
    record_import(
        out,
        ImportRecord {
            local: &entry.local,
            orig,
            stem,
            full_source: &entry.source,
            end_byte,
        },
    );
}

fn record_import(out: &mut CollectedImports, rec: ImportRecord<'_>) {
    if !is_ident(rec.local) || rec.stem.is_empty() {
        return;
    }
    out.stems
        .insert(rec.local.to_string(), rec.stem.to_string());
    if !rec.full_source.is_empty() {
        out.sources
            .insert(rec.local.to_string(), rec.full_source.to_string());
    }
    out.end_bytes
        .entry(rec.local.to_string())
        .or_default()
        .push(rec.end_byte);
    if let Some(orig) = rec.orig
        && is_ident(orig)
        && rec.local != orig
    {
        out.originals
            .insert(rec.local.to_string(), orig.to_string());
    }
}

fn push_wildcard_source(out: &mut CollectedImports, src: &str) {
    let trimmed = src.trim();
    if !trimmed.is_empty() && !out.wildcard_sources.iter().any(|s| s == trimmed) {
        out.wildcard_sources.push(trimmed.to_string());
    }
}

fn collect_rust_use_modules(raw: &str, end_byte: usize, out: &mut CollectedImports) {
    let Some(parsed) = parse_rust_use_decl(raw) else {
        return;
    };
    for item in parsed.items {
        if item.is_wildcard {
            push_wildcard_source(out, &item.segments.join("::"));
            continue;
        }
        let Some(local) = item.local_binding_name() else {
            continue;
        };
        let Some((stem, full_src)) = item.module_stem_and_source() else {
            continue;
        };
        if is_ident(stem) {
            record_import(
                out,
                ImportRecord {
                    local,
                    orig: item.exported_name(),
                    stem,
                    full_source: &full_src,
                    end_byte,
                },
            );
        }
    }
}

fn ts_module_stem(clean_src: &str) -> &str {
    const EXTS: &[&str] = &[
        ".d.ts", ".ts", ".tsx", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs",
    ];
    let trimmed = clean_src.trim().trim_end_matches('/');
    let mut parts = trimmed.rsplit('/');
    let tail = parts.next().unwrap_or_default().trim();
    let stripped = EXTS
        .iter()
        .find_map(|ext| tail.strip_suffix(ext))
        .unwrap_or(tail);
    if stripped == "index"
        && let Some(parent) = parts.next().map(str::trim)
        && !parent.is_empty()
        && !matches!(parent, "." | "..")
    {
        return parent;
    }
    stripped
}

fn collect_go_import_spec(
    node: &Node<'_, StrDoc<BracesLang>>,
    end_byte: usize,
    out: &mut CollectedImports,
) {
    let Some(path_node) = node.field("path") else {
        return;
    };
    let full_src = path_node
        .text()
        .trim()
        .trim_matches(['"', '`'])
        .to_string();
    let stem = braces_ir::go_default_package_name(&full_src);
    if stem.is_empty() {
        return;
    }
    if let Some(alias_node) = node.field("name") {
        let local = alias_node.text().trim().to_string();
        if local == "." {
            push_wildcard_source(out, &full_src);
        } else if local != "_" {
            record_import(
                out,
                ImportRecord {
                    local: &local,
                    orig: None,
                    stem,
                    full_source: &full_src,
                    end_byte,
                },
            );
        }
        return;
    }
    let default_stem = stem.to_string();
    out.go_unaliased.push(GoUnaliasedImport {
        full_src,
        default_stem,
        end_byte,
    });
}

fn collect_jvm_import(raw: &str, lang: BracesLang, end_byte: usize, out: &mut CollectedImports) {
    let parsed = crate::parse_jvm_import_clause(raw, lang, false);
    if parsed.segments.len() < 2 {
        return;
    }
    let Some((sym, pkg_segs)) = parsed.segments.split_last() else {
        return;
    };
    let pkg = pkg_segs.join(".");
    let stem = pkg_segs.last().map_or("", String::as_str);
    if sym == "*" {
        push_wildcard_source(out, &pkg);
        return;
    }
    let local = parsed.alias.as_deref().unwrap_or(sym.as_str());
    if is_ident(stem) {
        record_import(
            out,
            ImportRecord {
                local,
                orig: Some(sym.as_str()),
                stem,
                full_source: &pkg,
                end_byte,
            },
        );
    }
}

pub(crate) fn is_ident(s: &str) -> bool {
    if s.is_empty() || s == "_" {
        return false;
    }
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first == '_' || first == '$' || first.is_alphabetic())
        && chars.all(|c| c == '_' || c == '$' || c.is_alphanumeric())
}
