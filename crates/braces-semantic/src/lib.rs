//! Cross-file symbol/import graph, unidirectional layer DAG firewall, reachability, and polyglot algebraic contract isomorphism.

pub mod contracts;
pub mod dag;
pub mod decl_extract;
pub mod error;
pub mod extractor;
pub mod type_norm;

pub use contracts::{ContractReport, verify_contract_bindings};
pub use dag::{DagReport, analyze_architecture_dag};
pub use error::SemanticError;
pub use extractor::{extract_file_semantic_facts, resolve_package};
