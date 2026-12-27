use std::collections::BTreeSet;

use braces_ir::{DagConfig, FileSemanticFacts};
pub use braces_syntax::resolve_package;
use braces_syntax::{
    BracesLang, ParsedSourceUnit, WorkspacePackageRegistry, extract_file_newtypes_and_aliases,
    is_test_path, resolve_package_with_hint,
};

use crate::import_extract::{
    ImportExtractTarget, extract_imports_and_reexports_with_registry, extract_jvm_declared_package,
};

/// Extracts lightweight per-file import, re-export, and newtype facts using an optional [`WorkspacePackageRegistry`].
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
    let (imports, reexports, wildcard_reexports, import_bindings) = if is_test_path(unit.rel_path) {
        (Vec::new(), Vec::new(), Vec::new(), Vec::new())
    } else {
        let extracted = extract_imports_and_reexports_with_registry(
            ImportExtractTarget {
                rel_path: unit.rel_path,
                src_pkg: &package,
            },
            unit.lang,
            unit.root,
            cfg,
            registry,
        );
        (
            extracted.edges,
            extracted.reexports,
            extracted.wildcard_reexports,
            extracted.bindings,
        )
    };
    let direct_imported_pkgs = collect_direct_imported_pkgs(&package, &imports);
    let newtypes = if matches!(unit.lang, BracesLang::Sql | BracesLang::Bash) {
        std::collections::BTreeMap::new()
    } else {
        extract_file_newtypes_and_aliases(unit.lang, unit.root).0
    };

    FileSemanticFacts {
        file_path: unit.rel_path.to_string(),
        language: unit.lang.canonical_name().to_string(),
        package,
        imports,
        reexports,
        wildcard_reexports,
        local_var_types: unit.type_env.flat_summary(),
        exported_fn_returns: unit.type_env.exported_fn_returns_for_path(unit.rel_path),
        exported_type_fields: unit.type_env.exported_type_fields(),
        declared_types: unit.type_env.exported_declared_types(),
        newtypes,
        import_bindings,
        direct_imported_pkgs,
    }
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
