//! Cross-package import graph, unidirectional layer DAG firewall, external linters, and codegen-first contracts.

pub mod contracts;
pub mod dag;
pub mod error;
pub mod external_linters;
pub mod extractor;
pub mod import_extract;
pub mod pkg_metadata;
mod pkg_metadata_cache;
pub mod rust_imports;

pub use braces_syntax::WorkspacePackageRegistry;
pub use contracts::codegen_drift::{CodegenDriftReport, verify_codegen_contracts};
pub use dag::{DagReport, analyze_architecture_dag_with_extra_edges, detect_cross_package_cycles};
pub use error::SemanticError;
pub use external_linters::{
    ExternalLintersReport, ExternalToolReport, ToolStatus, parse_cargo_machete_findings,
    parse_clippy_json_findings, parse_depcruise_json_findings, parse_eslint_json_findings,
    parse_go_arch_lint_json_findings, parse_go_deadcode_json_findings, parse_go_vet_json_findings,
    parse_knip_json_findings, parse_mypy_output_findings, parse_pyright_json_findings,
    parse_sarif_findings, run_external_tools,
};
pub use extractor::{extract_file_semantic_facts_with_registry, resolve_package};
pub use import_extract::{ImportExtractTarget, extract_imports_and_reexports_with_registry};
pub use pkg_metadata::{NativePackageGraph, discover_native_package_graph};
