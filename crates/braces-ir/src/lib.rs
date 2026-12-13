//! L0 contracts, manifest models, `BLAKE3` semantic fingerprints, algebraic contract IR, and SARIF 2.1.0 codec.

pub mod contract_ir;
pub mod diagnostic;
pub mod error;
pub mod fingerprint;
pub mod invariant_ir;
pub mod manifest;
pub mod manifest_ext;
pub mod sarif;
pub mod semantic_ir;

pub use contract_ir::{
    AlgebraicDeclaration, AlgebraicType, ContractField, TimeUnit, to_canonical_screaming_snake,
    to_canonical_snake_case,
};
pub use diagnostic::{
    DiagnosticFinding, EscapeHatchKind, FileEntropyReport, FindingCategory, FunctionEntropyMetric,
    ScanReport, Severity, SourceSpan, TestAssertionFileCount,
};
pub use error::IrError;
pub use fingerprint::StableFingerprint;
pub use invariant_ir::{
    InvariantRuleSpec, InvariantSuiteFile, InvariantVarType, StateMachineSpec, StateVarSpec,
    TransitionSpec,
};
pub use manifest::{
    ArchitectureConfig, BracesManifest, ContractBindingSpec, ContractInvariantKind,
    ContractSourceSpec, ContractsConfig, DaemonConfig, DagConfig, EntropyLimits, EscapeHatchPolicy,
    LanguagePackConfig, LayerSpec, ProfileKind, ProjectConfig, RatchetConfig, RulesConfig,
    generate_manifest_json_schema,
};
pub use manifest_ext::{
    AttestationConfig, FormalConfig, FreezeWindowSpec, MutationConfig, PluginsConfig,
    RoleSandboxPolicy, SandboxConfig, SandboxMode, SandboxRole,
};
pub use sarif::{from_sarif_json, to_sarif_json};
pub use semantic_ir::{CachedFileUnit, FileSemanticFacts, ImportEdge, SymbolDef};
