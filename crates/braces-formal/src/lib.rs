//! Zero-XML native `TLA+ / TLC` model checker, lexical closure scanner, anti-vacuity engine,
//! and JSONL execution trace refinement verifier.

pub mod discovery;
pub mod error;
pub mod scanner;
pub mod tlc_runner;
pub mod trace_refinement;

pub use discovery::{
    DiscoveredSpec, DiscoveredSpecSuite, TlcToolchain, discover_spec_suite, discover_tlc_toolchain,
};
pub use error::FormalError;
pub use scanner::{
    CfgMetadata, ConstantDecl, ParsedTlaModule, SpecClosure, TestExpectation, parse_cfg_metadata,
    parse_tla_module, scan_spec_closure,
};
pub use tlc_runner::{TlcExecCtx, TlcRunVerdict, run_tlc_model_check};
pub use trace_refinement::{TraceVerifyReport, verify_spec_trace};
