//! Cross-file symbol/import graph, unidirectional layer DAG firewall, scoped reachability, and polyglot algebraic contract isomorphism.

pub mod contracts;
pub mod dag;
pub mod decl_extract;
pub mod error;
pub mod extractor;
pub mod import_extract;
pub mod jvm_decl;
mod newtype_extract;
pub mod pkg_registry;
mod py_decl;
pub mod rust_imports;
mod sql_check;
mod sql_check_num;
pub mod sql_decl;
pub mod symbol_extract;
pub mod ts_decl;
mod ts_decl_class;
mod ts_decl_inherit;
mod ts_decl_resolve;
pub mod tsconfig_paths;
pub mod type_norm;
mod wire_attrs;

pub use contracts::{ContractReport, verify_contract_bindings};
pub use dag::{DagReport, analyze_architecture_dag_with_extra_edges};
pub use error::SemanticError;
pub use extractor::{extract_file_semantic_facts_with_registry, resolve_package};
pub use import_extract::{ImportExtractTarget, extract_imports_and_reexports_with_registry};
pub use pkg_registry::WorkspacePackageRegistry;
pub use tsconfig_paths::TsPathResolver;
