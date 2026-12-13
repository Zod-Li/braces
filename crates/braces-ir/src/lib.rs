//! L0 contracts, manifest models, `BLAKE3` semantic fingerprints, and SARIF 2.1.0 codec.

pub mod diagnostic;
pub mod error;
pub mod fingerprint;
pub mod manifest;
pub mod sarif;

pub use diagnostic::{
    DiagnosticFinding, EscapeHatchKind, FileEntropyReport, FindingCategory, FunctionEntropyMetric,
    ScanReport, Severity, SourceSpan, TestAssertionFileCount,
};
pub use error::IrError;
pub use fingerprint::StableFingerprint;
pub use manifest::{
    BracesManifest, EntropyLimits, EscapeHatchPolicy, LanguagePackConfig, ProfileKind,
    ProjectConfig, RatchetConfig, RulesConfig, generate_manifest_json_schema,
};
pub use sarif::{from_sarif_json, to_sarif_json};
