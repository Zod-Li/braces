//! Semantic `BLAKE3` fingerprint ratchet, monotonic tightening, and test-assertion protection.

pub mod baseline;
pub mod error;
pub mod evaluator;
pub mod sharded;
pub mod waivers;

pub use baseline::{
    BASELINE_SCHEMA_V3, FingerprintAllowance, FunctionCeiling, RatchetBaseline,
};
pub use error::RatchetError;
pub use evaluator::{
    RatchetVerdict, RatchetViolation, TightenSummary, ViolationKind, evaluate_ratchet,
    evaluate_ratchet_with_waivers, init_baseline, tighten_baseline,
};
pub use sharded::{
    CEILINGS_FILENAME, MAX_SHARD_BYTES, PruneSummary, SHARDED_BASELINE_SCHEMA_V2,
    SHARDED_CEILINGS_SCHEMA_V1, ShardedCeilings, ShardedRuleQuota, ShardedSuppressionBaseline,
    SuppressionShard, evaluate_sharded_suppressions, evaluate_sharded_suppressions_with_relocation,
    is_unsuppressible_rule, prune_sharded_suppressions, shard_name_for_path, suppress_all_sharded,
    suppress_all_sharded_with_zero_tol,
};
pub use waivers::{
    InlineSuppression, extract_waiver_id, is_suppression_finding, scan_inline_suppressions,
    today_iso_date, validate_finding_waivers, validate_inline_waivers,
};
