//! Zero-XML native `TLA+ / TLC` model checker, `tree-sitter-tlaplus` + SANY scanner,
//! unified `Json.tla` trace refinement, Apalache inductive driver, Kani/CrossHair harness generator,
//! and Layer-4B `AssuranceLevel` proof drivers (`Kani`, `Verus`, `Aeneas+Lean 4`, `Rocq`).

pub mod apalache;
mod cfg_parser;
pub mod discovery;
pub mod error;
pub mod harness_gen;
pub mod provers;
pub mod scanner;
pub mod tlc_runner;
pub mod trace_refinement;

pub use apalache::{
    ApalacheCheckReport, ApalacheCheckSpec, check_apalache_type_annotations,
    run_apalache_inductive_check,
};
pub use discovery::{
    DiscoveredSpec, DiscoveredSpecSuite, TlcToolchain, discover_spec_suite, discover_tlc_toolchain,
};
pub use error::FormalError;
pub use harness_gen::{GeneratedHarness, HarnessGenReport, generate_refinement_harnesses};
pub use provers::{
    ProverDriver, ProverExecCtx, audit_crosshair_python_source, audit_kani_rust_source,
    audit_lean4_source, audit_rocq_source, audit_verus_source, evaluate_formal_assurance_policies,
    extract_lean4_source_sha256, run_prover_driver, validate_lean4_print_axioms,
    validate_rocq_assumptions, verify_aeneas_lean4, verify_crosshair, verify_kani, verify_rocq,
    verify_verus,
};
pub use scanner::{
    CfgMetadata, ConstantDecl, FormalToolStatus, ParsedTlaModule, SanyCheckReport,
    ScannedTlaModule, SpecClosure, TestExpectation, parse_cfg_metadata, parse_tla_module,
    run_sany_check, scan_spec_closure, scan_tla_module,
};
pub use tlc_runner::{TlcExecCtx, TlcRunVerdict, run_tlc_model_check};
pub use trace_refinement::{
    TraceVerifyReport, parse_jsonl_frames, render_auto_trace_tla, render_unified_trace_data_tla,
    validate_and_normalize_trace_frames, verify_spec_trace,
};
