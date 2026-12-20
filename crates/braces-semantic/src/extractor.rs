use std::collections::{BTreeMap, BTreeSet};

use braces_ir::{DagConfig, FileSemanticFacts, SymbolKind, to_canonical_snake_case};
use braces_syntax::{BracesLang, ParsedSourceUnit, is_test_path, resolve_package_with_hint};
pub use braces_syntax::resolve_package;

use crate::decl_extract::extract_declarations_and_newtypes;
use crate::import_extract::{
    ImportExtractTarget, extract_imports_and_reexports_with_registry, extract_jvm_declared_package,
};
use crate::pkg_registry::WorkspacePackageRegistry;
use crate::symbol_extract::{
    collect_references_with_types, extract_symbols, extract_type_supertypes,
};
use crate::ts_decl::collect_ts_file_decls;
use crate::ts_decl_inherit::ts_raw_type_has_explicit_null;

/// Extracts semantic facts using an optional pre-discovered [`WorkspacePackageRegistry`] (zero-rescan TS aliases & nested packages).
#[must_use]
pub fn extract_file_semantic_facts_with_registry(
    unit: &ParsedSourceUnit<'_>,
    cfg: &DagConfig,
    registry: Option<&WorkspacePackageRegistry>,
) -> FileSemanticFacts {
    let jvm_pkg = extract_jvm_declared_package(unit.lang, unit.root);
    let package = match registry {
        Some(reg) => reg.resolve_package_for_path(unit.rel_path, jvm_pkg.as_deref(), cfg),
        None => resolve_package_with_hint(unit.rel_path, jvm_pkg.as_deref(), cfg),
    };
    let (imports, reexports, import_bindings, symbols, refs) =
        extract_prod_graph_facts(unit, &package, cfg, registry);
    let type_supertypes = if is_test_path(unit.rel_path) {
        BTreeMap::new()
    } else {
        extract_type_supertypes(unit.lang, unit.root)
    };
    let declared_types = collect_declared_types(&symbols);
    let direct_imported_pkgs = collect_direct_imported_pkgs(&package, &imports);
    let (declarations, declaration_errors, newtypes) =
        extract_declarations_and_newtypes(unit.rel_path, unit.lang, unit.source, unit.root);
    let sql_mutated_targets = if unit.lang == BracesLang::Sql {
        crate::sql_decl::scan_sql_mutated_targets(unit.source)
    } else {
        Vec::new()
    };
    let mut exported_type_fields = unit.type_env.exported_type_fields();
    if matches!(unit.lang, BracesLang::TypeScript | BracesLang::Tsx) {
        let mut ignored = Vec::new();
        let ts_nulls =
            collect_ts_file_decls(unit.rel_path, &unit.root.root(), &newtypes, &mut ignored);
        merge_ts_resolved_null_fields(&mut exported_type_fields, ts_nulls);
    }

    FileSemanticFacts {
        file_path: unit.rel_path.to_string(),
        language: unit.lang.canonical_name().to_string(),
        package,
        imports,
        symbols,
        referenced_identifiers: refs.identifiers,
        qualified_references: refs.qualified,
        reexports,
        local_var_types: unit.type_env.flat_summary(),
        exported_fn_returns: unit.type_env.exported_fn_returns_for_path(unit.rel_path),
        exported_type_fields,
        declarations,
        declaration_errors,
        declared_types,
        newtypes,
        import_bindings,
        type_supertypes,
        scoped_refs: refs.scoped_refs,
        direct_imported_pkgs,
        ref_lines: refs.ref_lines,
        sql_mutated_targets,
    }
}

fn merge_ts_resolved_null_fields(
    exported_type_fields: &mut BTreeMap<String, BTreeMap<String, String>>,
    ts_null_fields: BTreeMap<String, BTreeSet<String>>,
) {
    for (rec_name, null_set) in ts_null_fields {
        let entry = exported_type_fields.entry(rec_name).or_default();
        for canon_field in null_set {
            let already_null = entry.iter().any(|(k, v)| {
                to_canonical_snake_case(k) == canon_field && ts_raw_type_has_explicit_null(v)
            });
            if !already_null {
                entry.insert(canon_field, "unknown | null".to_string());
            }
        }
    }
}

type ProdGraphFacts = (
    Vec<braces_ir::ImportEdge>,
    Vec<String>,
    Vec<braces_ir::ImportSymbolBinding>,
    Vec<braces_ir::SymbolDef>,
    crate::symbol_extract::ExtractedRefs,
);

fn extract_prod_graph_facts(
    unit: &ParsedSourceUnit<'_>,
    package: &str,
    cfg: &DagConfig,
    registry: Option<&WorkspacePackageRegistry>,
) -> ProdGraphFacts {
    if is_test_path(unit.rel_path) {
        return (
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            crate::symbol_extract::ExtractedRefs::default(),
        );
    }
    let extracted = extract_imports_and_reexports_with_registry(
        ImportExtractTarget {
            rel_path: unit.rel_path,
            src_pkg: package,
        },
        unit.lang,
        unit.root,
        cfg,
        registry,
    );
    let symbols = extract_symbols(unit.rel_path, package, unit.lang, unit.root, cfg);
    let mut known_types = unit.type_env.known_type_names();
    known_types.extend(collect_declared_types(&symbols));
    let refs =
        collect_references_with_types(unit.lang, unit.root, Some(unit.type_env), &known_types);
    (extracted.edges, extracted.reexports, extracted.bindings, symbols, refs)
}

fn collect_direct_imported_pkgs(src_pkg: &str, imports: &[braces_ir::ImportEdge]) -> Vec<String> {
    let src_norm = src_pkg.trim().replace('_', "-");
    let mut set = BTreeSet::new();
    for edge in imports {
        let dst = edge.target_package.trim().replace('_', "-");
        if !dst.is_empty() && dst != src_norm {
            set.insert(dst);
        }
    }
    set.into_iter().collect()
}

fn collect_declared_types(symbols: &[braces_ir::SymbolDef]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for sym in symbols {
        if matches!(sym.kind, SymbolKind::Type | SymbolKind::TraitOrInterface) {
            set.insert(sym.name.clone());
        }
    }
    set.into_iter().collect()
}
