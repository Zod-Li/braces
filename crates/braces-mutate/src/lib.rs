//! Diff-scoped inner-loop AST mutation engine, impacted test slicer, external normalizer, and metamorphic oracles.

mod cmd_route;
pub mod diff_parser;
pub mod error;
pub mod external;
pub mod mutator;
pub mod oracles;
pub mod runner;

pub use diff_parser::{DiffFileHunk, collect_git_diff_hunks, parse_unified_diff};
pub use error::MutateError;
pub use external::normalize_external_mutation_report;
pub use mutator::{AstMutant, MutantKind, synthesize_diff_mutants};
pub use oracles::{OracleKind, scaffold_metamorphic_oracle};
pub use runner::{MutantOutcome, MutantStatus, MutationReport, run_mutation_campaign, select_impacted_tests};
