mod caller_scope;
mod deprecation;
mod lang_classify;
mod reexports;
mod ref_macros;
mod ref_types;
mod refs;
mod supertypes;

use std::collections::BTreeSet;

use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, Node};
use braces_ir::{DagConfig, SymbolDef, SymbolKind};
use braces_syntax::BracesLang;
pub(crate) use braces_syntax::is_rust_cfg_test_item;
use globset::Glob;

use self::deprecation::extract_deprecation_note;
use self::lang_classify::{
    classify_go_symbol, classify_js_ts_symbol, classify_jvm_symbol, classify_python_symbol,
    collect_js_ts_named_exports, collect_python_all_exports,
};
use self::reexports::collect_reexport_symbols;
pub use self::refs::{ExtractedRefs, collect_references_with_types};
pub use self::supertypes::extract_type_supertypes;

/// Extracts top-level/exported functions, methods, types, enum variants, and deprecation notes.
#[must_use]
pub fn extract_symbols(
    rel_path: &str,
    package: &str,
    lang: BracesLang,
    root: &AstGrep<StrDoc<BracesLang>>,
    cfg: &DagConfig,
) -> Vec<SymbolDef> {
    let in_seam = is_seam_file(rel_path, &cfg.public_seam_names);
    let norm_path = rel_path.replace('\\', "/");
    let file_is_entry = cfg.entrypoints.iter().any(|pat| {
        norm_path.ends_with(pat)
            || Glob::new(pat).is_ok_and(|g| g.compile_matcher().is_match(&norm_path))
    });
    let root_node = root.root();
    let js_named_exports = collect_js_ts_named_exports(&root_node, lang);
    let py_all_exports = collect_python_all_exports(&root_node, lang);
    let mut symbols = Vec::new();
    walk_symbols(
        &root_node,
        &SymCtx {
            rel_path,
            package,
            lang,
            in_seam,
            file_is_entry,
            js_named_exports,
            py_all_exports,
        },
        None,
        &mut symbols,
    );
    symbols
}

pub(super) struct SymCtx<'a> {
    pub rel_path: &'a str,
    pub package: &'a str,
    pub lang: BracesLang,
    pub in_seam: bool,
    pub file_is_entry: bool,
    pub js_named_exports: BTreeSet<String>,
    pub py_all_exports: Option<BTreeSet<String>>,
}

fn walk_symbols(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &SymCtx<'_>,
    enclosing_owner: Option<&str>,
    out: &mut Vec<SymbolDef>,
) {
    if ctx.lang == BracesLang::Rust && is_rust_cfg_test_item(node) {
        return;
    }
    if let Some(found) = classify_symbol_node(node, ctx, enclosing_owner) {
        out.push(build_symbol_def(node, ctx, found));
    }
    collect_enum_variant_symbols(node, ctx, out);
    collect_reexport_symbols(node, ctx, out);
    if is_non_symbol_scope_boundary(node.kind().as_ref()) {
        return;
    }
    let next_owner = extract_class_owner(node, ctx.lang);
    let child_owner = next_owner.as_deref().or(enclosing_owner);
    for child in node.children() {
        walk_symbols(&child, ctx, child_owner, out);
    }
}

fn build_symbol_def(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &SymCtx<'_>,
    found: ClassifiedSym,
) -> SymbolDef {
    let qualname = match &found.owner_type {
        Some(owner)
            if matches!(
                found.kind,
                SymbolKind::EnumVariant | SymbolKind::ExternalEnumVariant
            ) =>
        {
            format!("{owner}::{}", found.name)
        }
        Some(owner) => format!("{owner}.{}", found.name),
        None => found.name.clone(),
    };
    SymbolDef {
        qualname,
        name: found.name,
        file_path: ctx.rel_path.to_string(),
        package: ctx.package.to_string(),
        line: u32::try_from(node.start_pos().line() + 1).unwrap_or(u32::MAX),
        kind: found.kind,
        is_public: found.is_public,
        is_entrypoint: found.is_entry || (ctx.file_is_entry && found.is_public),
        is_in_seam: ctx.in_seam,
        owner_type: found.owner_type,
        deprecated_note: extract_deprecation_note(node, ctx.lang),
        reexport_target: None,
    }
}

fn is_non_symbol_scope_boundary(kind: &str) -> bool {
    matches!(
        kind,
        "function_item"
            | "function_definition"
            | "function_declaration"
            | "method_declaration"
            | "method_definition"
            | "arrow_function"
            | "function_expression"
            | "constructor_declaration"
            | "compact_constructor_declaration"
            | "secondary_constructor"
            | "anonymous_initializer"
            | "variable_declarator"
    )
}

fn extract_class_owner(node: &Node<'_, StrDoc<BracesLang>>, lang: BracesLang) -> Option<String> {
    if lang == BracesLang::Rust {
        return None;
    }
    if matches!(
        node.kind().as_ref(),
        "class_definition"
            | "class_declaration"
            | "abstract_class_declaration"
            | "interface_declaration"
            | "annotation_type_declaration"
            | "record_declaration"
            | "enum_declaration"
            | "object_declaration"
    ) {
        return node
            .field("name")
            .or_else(|| {
                node.children()
                    .find(|c| matches!(c.kind().as_ref(), "type_identifier" | "simple_identifier"))
            })
            .map(|n| n.text().trim().to_string())
            .filter(|s| !s.is_empty());
    }
    None
}

pub(super) struct ClassifiedSym {
    pub name: String,
    pub kind: SymbolKind,
    pub is_public: bool,
    pub is_entry: bool,
    pub owner_type: Option<String>,
}

fn classify_symbol_node(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &SymCtx<'_>,
    enclosing_owner: Option<&str>,
) -> Option<ClassifiedSym> {
    match ctx.lang {
        BracesLang::Rust => classify_rust_symbol(node),
        BracesLang::Python => classify_python_symbol(node, enclosing_owner),
        BracesLang::Go => classify_go_symbol(node),
        BracesLang::Java | BracesLang::Kotlin => {
            classify_jvm_symbol(node, ctx.lang, enclosing_owner)
        }
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => {
            classify_js_ts_symbol(node, enclosing_owner, &ctx.js_named_exports)
        }
        _ => None,
    }
}

fn classify_rust_symbol(node: &Node<'_, StrDoc<BracesLang>>) -> Option<ClassifiedSym> {
    if node.kind() == "function_item" {
        return classify_rust_fn_item(node);
    }
    let kind = match node.kind().as_ref() {
        "struct_item" | "enum_item" | "type_item" => SymbolKind::Type,
        "trait_item" => SymbolKind::TraitOrInterface,
        "const_item" | "static_item" => SymbolKind::Constant,
        _ => return None,
    };
    let name = node.field("name")?.text().trim().to_string();
    (!name.is_empty()).then(|| ClassifiedSym {
        is_entry: false,
        name,
        kind,
        is_public: is_rust_pub(node),
        owner_type: None,
    })
}

fn classify_rust_fn_item(node: &Node<'_, StrDoc<BracesLang>>) -> Option<ClassifiedSym> {
    if node
        .parent()
        .and_then(|p| p.parent())
        .is_some_and(|gp| gp.kind() == "trait_item")
    {
        return None;
    }
    let name = node.field("name")?.text().trim().to_string();
    if name.is_empty() {
        return None;
    }
    if let Some((owner, is_trait_impl)) = rust_enclosing_impl(node) {
        return (!is_trait_impl).then(|| ClassifiedSym {
            name,
            kind: SymbolKind::Method,
            is_public: is_rust_pub(node),
            is_entry: false,
            owner_type: Some(owner),
        });
    }
    Some(ClassifiedSym {
        is_entry: name == "main",
        name,
        kind: SymbolKind::Function,
        is_public: is_rust_pub(node),
        owner_type: None,
    })
}

fn rust_enclosing_impl(node: &Node<'_, StrDoc<BracesLang>>) -> Option<(String, bool)> {
    let decl_list = node.parent()?;
    if decl_list.kind() != "declaration_list" {
        return None;
    }
    let impl_node = decl_list.parent()?;
    if impl_node.kind() != "impl_item" {
        return None;
    }
    let is_trait_impl = impl_node.field("trait").is_some();
    let owner = impl_node
        .field("type")
        .map(|t| braces_ir::peel_receiver_base_type(&t.text()))
        .filter(|s| !s.is_empty())?;
    Some((owner, is_trait_impl))
}

fn is_rust_pub(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    node.children()
        .find(|c| c.kind() == "visibility_modifier")
        .is_some_and(|v| v.text().trim() == "pub")
}

fn collect_enum_variant_symbols(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &SymCtx<'_>,
    out: &mut Vec<SymbolDef>,
) {
    if ctx.lang != BracesLang::Rust || node.kind() != "enum_item" || !is_rust_pub(node) {
        return;
    }
    let Some(enum_name) = node.field("name").map(|n| n.text().trim().to_string()) else {
        return;
    };
    let Some(body) = node.field("body") else {
        return;
    };
    let enum_external = has_rust_external_enum_marker(node) || ctx.in_seam;
    for child in body.children().filter(|c| c.kind() == "enum_variant") {
        let Some(v_name) = child.field("name").map(|n| n.text().trim().to_string()) else {
            continue;
        };
        if v_name.is_empty() {
            continue;
        }
        let variant_kind = if enum_external || has_rust_from_variant_attr(&child) {
            SymbolKind::ExternalEnumVariant
        } else {
            SymbolKind::EnumVariant
        };
        out.push(SymbolDef {
            qualname: format!("{enum_name}::{v_name}"),
            name: v_name,
            file_path: ctx.rel_path.to_string(),
            package: ctx.package.to_string(),
            line: u32::try_from(child.start_pos().line() + 1).unwrap_or(u32::MAX),
            kind: variant_kind,
            is_public: true,
            is_entrypoint: ctx.file_is_entry,
            is_in_seam: ctx.in_seam,
            owner_type: Some(enum_name.clone()),
            deprecated_note: extract_deprecation_note(&child, ctx.lang),
            reexport_target: None,
        });
    }
}

fn has_rust_from_variant_attr(variant: &Node<'_, StrDoc<BracesLang>>) -> bool {
    if variant.text().contains("#[from]") {
        return true;
    }
    let mut prev = variant.prev();
    while let Some(sib) = prev {
        if sib.kind() == "attribute_item" {
            let txt = sib.text();
            if txt.contains("transparent") || txt.contains("#[from]") {
                return true;
            }
        } else if !sib.kind().contains("comment") {
            break;
        }
        prev = sib.prev();
    }
    false
}

fn has_rust_external_enum_marker(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let mut prev = node.prev();
    while let Some(sib) = prev {
        if sib.kind() == "attribute_item" {
            let txt = sib.text();
            if txt.contains("Deserialize")
                || txt.contains("Subcommand")
                || txt.contains("ValueEnum")
                || txt.contains("FromStr")
            {
                return true;
            }
        } else if !sib.kind().contains("comment") {
            break;
        }
        prev = sib.prev();
    }
    false
}

fn is_seam_file(rel_path: &str, seam_names: &[String]) -> bool {
    let norm = rel_path.replace('\\', "/");
    seam_names
        .iter()
        .filter(|s| !matches!(s.as_str(), "lib" | "mod" | "index" | "__init__"))
        .any(|s| {
            norm.contains(&format!("/{s}/"))
                || norm.contains(&format!("/{s}."))
                || norm.starts_with(&format!("{s}/"))
                || norm.starts_with(&format!("{s}."))
        })
}
