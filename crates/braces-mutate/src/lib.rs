//! Unix-protocol diff-scoped external mutation gate, multi-format report ingestor,
//! ADR-0009 audited skip validation, and role-locked Blind-TDD public-symbol projection.

pub mod diff_scope;
pub mod error;
pub mod exec;
pub mod ingest;
pub mod projection;
pub mod skip_audit;

pub use diff_scope::{
    DiffFileHunk, LineRange, ScopedDiffBundle, build_production_diff_bundle, parse_unified_diff,
};
pub use error::MutateError;
pub use exec::{MutationExecCtx, augment_native_in_diff_args, run_external_mutation_gate};
pub use ingest::{
    IngestOptions, MutantOutcome, MutantStatus, MutationReport,
    evaluate_mutation_report_with_skips, ingest_mutation_report,
};
pub use projection::{BlindMutationSummary, PublicSymbolGap, project_blind_tdd_summary};
pub use skip_audit::{AuditedSkipContext, today_iso_date_utc};
