//! Single-source invariant projector (TLA+, PBT, Runtime Monitor) and real TLC trace conformance verifier.

pub mod error;
pub mod expr;
pub mod projector;
pub mod trace_verify;

pub use error::FormalError;
pub use expr::{
    BinOp, FormalExpr, eval_bool_expr, eval_formal_expr, parse_formal_expr, render_java_expr,
    render_python_expr, render_rust_expr, render_tla_expr,
};
pub use projector::{
    ProjectionArtifact, ProjectionBundle, WriteDiskMode, load_invariant_suite, project_machine,
};
pub use trace_verify::{TraceReport, verify_jsonl_traces};
