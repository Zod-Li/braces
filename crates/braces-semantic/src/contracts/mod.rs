//! Codegen-first cross-language contract verification (`ADR-0007`).

pub mod codegen_drift;

pub use codegen_drift::{CodegenDriftReport, verify_codegen_contracts};
