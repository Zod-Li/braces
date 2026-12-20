//! Semantic `BLAKE3` fingerprint ratchet, monotonic tightening, and test-assertion protection.

pub mod baseline;
pub mod error;
pub mod evaluator;

pub use baseline::{
    BASELINE_SCHEMA_V2, BASELINE_SCHEMA_V3, FingerprintAllowance, FunctionCeiling, RatchetBaseline,
};
pub use error::RatchetError;
pub use evaluator::{
    RatchetVerdict, RatchetViolation, TightenSummary, ViolationKind, evaluate_ratchet,
    evaluate_ratchet_with_waivers, init_baseline, tighten_baseline,
};
