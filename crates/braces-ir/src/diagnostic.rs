use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::StableFingerprint;

/// Diagnostic severity aligned with SARIF 2.1.0 levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    Note,
}

/// High-level category of a diagnostic emitted by `braces`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum FindingCategory {
    RuleViolation,
    EscapeHatch,
    EntropyOutlier,
    PromptBudget,
    ArchitectureDag,
    DeadSymbol,
    ContractDrift,
    FormalViolation,
    PluginFinding,
    ShapeViolation,
    ToolchainGate,
}

/// Exact escape-hatch primitive detected across supported languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum EscapeHatchKind {
    LintSuppression,
    TypeIgnore,
    DynamicAny,
    UnsafeBlock,
    SilentExceptionSwallow,
    FabricatedDomainDefault,
    SignatureSniffing,
    ReflectionBypass,
    TestPollution,
}

/// 1-based inclusive source span inside a UTF-8 source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
pub struct SourceSpan {
    pub start_line: u32,
    pub start_col: u32,
    pub end_line: u32,
    pub end_col: u32,
}

/// Single diagnostic finding normalized into `braces-ir`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DiagnosticFinding {
    pub tool: String,
    pub rule_id: String,
    pub category: FindingCategory,
    pub severity: Severity,
    pub message: String,
    pub file_path: String,
    pub span: SourceSpan,
    pub fingerprint: StableFingerprint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppression_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Structural entropy metrics for a single production function or method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FunctionEntropyMetric {
    pub qualname: String,
    pub start_line: u32,
    pub loc: u32,
    pub params: u32,
    pub cyclomatic: u32,
    pub cognitive: u32,
    pub is_shallow_wrapper: bool,
    pub has_boolean_trap: bool,
}

/// Per-file structural entropy summary produced by `braces-syntax`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FileEntropyReport {
    pub file_path: String,
    pub language: String,
    pub code_loc: u32,
    pub functions: Vec<FunctionEntropyMetric>,
    #[serde(default)]
    pub public_functions: u32,
    #[serde(default)]
    pub shallow_public_functions: u32,
    #[serde(default)]
    pub is_shallow_module: bool,
}

/// Assertion count recorded for a single test file to prevent test-assertion deletion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TestAssertionFileCount {
    pub file_path: String,
    pub assertion_count: u32,
}

/// Complete deterministic scan result for a repository snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScanReport {
    pub findings: Vec<DiagnosticFinding>,
    pub file_entropy: Vec<FileEntropyReport>,
    pub test_assertions: Vec<TestAssertionFileCount>,
    pub scanned_files_count: u64,
    pub duration_ms: u64,
    #[serde(default)]
    pub cache_hits: u64,
    #[serde(default)]
    pub cache_misses: u64,
}
