//! Unix-protocol diff-scoped external mutation gate, multi-format report ingestor,
//! and role-locked Blind-TDD public-symbol projection.

pub mod diff_scope;
pub mod error;
pub mod exec;
pub mod ingest;
pub mod projection;

pub use diff_scope::{
    DiffFileHunk, LineRange, ScopedDiffBundle, build_production_diff_bundle, parse_unified_diff,
};
pub use error::MutateError;
pub use exec::{MutationExecCtx, run_external_mutation_gate};
pub use ingest::{
    IngestOptions, MutantOutcome, MutantStatus, MutationReport, ingest_mutation_report,
};
pub use projection::{BlindMutationSummary, PublicSymbolGap, project_blind_tdd_summary};
