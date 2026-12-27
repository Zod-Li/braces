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
    TestFocusHijack,
    DisabledTest,
    MutationSkip,
}

/// 1-based inclusive source span inside a UTF-8 source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "RawSourceSpan")]
pub struct SourceSpan {
    pub start_line: u32,
    pub start_col: u32,
    pub end_line: u32,
    pub end_col: u32,
}

#[derive(Deserialize, JsonSchema)]
struct RawSourceSpan {
    start_line: u32,
    start_col: u32,
    end_line: u32,
    end_col: u32,
}

impl TryFrom<RawSourceSpan> for SourceSpan {
    type Error = String;

    fn try_from(raw: RawSourceSpan) -> Result<Self, Self::Error> {
        Self::new(raw.start_line, raw.start_col, raw.end_line, raw.end_col)
    }
}

impl SourceSpan {
    /// Constructs a validated 1-based ordered [`SourceSpan`], rejecting zero coordinates or inverted bounds.
    pub fn new(start_line: u32, start_col: u32, end_line: u32, end_col: u32) -> Result<Self, String> {
        if start_line == 0 || start_col == 0 || end_line == 0 || end_col == 0 {
            return Err("SourceSpan coordinates must be >= 1".to_string());
        }
        if (end_line, end_col) < (start_line, start_col) {
            return Err("SourceSpan end position must be >= start position".to_string());
        }
        Ok(Self {
            start_line,
            start_col,
            end_line,
            end_col,
        })
    }
}

/// Compile-time proof/soundness tier governing deterministic blocking vs advisory semantics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ProofClass {
    #[default]
    SyntacticExact,
    SemanticSound,
    OpenWorldHeuristic,
}

/// Provenance of type information backing a diagnostic (`ADR-0006`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum TypeProvenance {
    ExternalTypedLinter,
    CompilerDiagnostic,
    #[default]
    AstHeuristic,
    Unavailable,
}

/// Returns the deterministic proof tier for a diagnostic category and rule ID.
#[must_use]
pub fn default_proof_class(category: FindingCategory, rule_id: &str) -> ProofClass {
    match category {
        FindingCategory::RuleViolation
        | FindingCategory::EscapeHatch
        | FindingCategory::EntropyOutlier
        | FindingCategory::PromptBudget
        | FindingCategory::ToolchainGate => ProofClass::SyntacticExact,
        FindingCategory::ArchitectureDag
        | FindingCategory::ContractDrift
        | FindingCategory::FormalViolation
        | FindingCategory::ShapeViolation
        | FindingCategory::PluginFinding => ProofClass::SemanticSound,
        FindingCategory::DeadSymbol => {
            if rule_id == "dead-private-symbol" {
                ProofClass::SemanticSound
            } else {
                ProofClass::OpenWorldHeuristic
            }
        }
    }
}

/// Reads a regular, non-symlink UTF-8 file up to `max_bytes`, failing closed on symlinks or oversize.
pub fn read_bounded_regular_file(
    path: &std::path::Path,
    max_bytes: u64,
    label: &str,
) -> Result<String, crate::IrError> {
    use std::io::Read;

    let meta = std::fs::symlink_metadata(path).map_err(|err| {
        crate::IrError::InvalidManifest(format!("cannot stat {label} `{}`: {err}", path.display()))
    })?;
    if meta.file_type().is_symlink() {
        return Err(crate::IrError::InvalidManifest(format!(
            "refusing symlink {label} `{}`",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(crate::IrError::InvalidManifest(format!(
            "{label} path `{}` is not a regular file",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(crate::IrError::InvalidManifest(format!(
            "{label} `{}` size {} exceeds {max_bytes}-byte limit",
            path.display(),
            meta.len()
        )));
    }
    let file = std::fs::File::open(path).map_err(|err| {
        crate::IrError::InvalidManifest(format!("cannot open {label} `{}`: {err}", path.display()))
    })?;
    let mut raw = String::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_string(&mut raw)
        .map_err(|err| {
            crate::IrError::InvalidManifest(format!(
                "cannot read {label} `{}`: {err}",
                path.display()
            ))
        })?;
    if (raw.len() as u64) > max_bytes {
        return Err(crate::IrError::InvalidManifest(format!(
            "{label} `{}` exceeds {max_bytes}-byte limit",
            path.display()
        )));
    }
    Ok(raw)
}

/// Single plain-TOML waiver record in `config/braces_waivers.toml` (`ADR-0008`, zero hardware signing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WaiverRecord {
    pub id: String,
    pub rule: String,
    pub path_glob: String,
    pub owner: String,
    /// Expiration date in ISO-8601 `YYYY-MM-DD` format.
    pub expires: String,
    pub reason: String,
}

/// Plain-TOML waivers ledger (`config/braces_waivers.toml`, `ADR-0008`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct WaiverFile {
    pub waivers: Vec<WaiverRecord>,
}

impl WaiverFile {
    /// Parses and validates a plain-TOML waivers document, failing closed on empty/duplicate IDs or invalid dates.
    pub fn parse_toml(raw: &str) -> Result<Self, crate::IrError> {
        let mut parsed: Self = toml::from_str(raw)?;
        let mut seen_ids = std::collections::BTreeSet::new();
        for record in &mut parsed.waivers {
            normalize_waiver_record(record);
            validate_waiver_record(record, &mut seen_ids)?;
        }
        Ok(parsed)
    }

    /// Loads `braces_waivers.toml` from `path`, failing closed on symlinks or files `> 1 MiB`.
    pub fn load(path: &std::path::Path) -> Result<Self, crate::IrError> {
        let raw = read_bounded_regular_file(path, crate::MAX_MANIFEST_BYTES, "waivers file")?;
        Self::parse_toml(&raw)
    }
}

fn normalize_waiver_record(record: &mut WaiverRecord) {
    record.id = record.id.trim().to_string();
    record.rule = record.rule.trim().to_string();
    record.path_glob = record.path_glob.trim().to_string();
    record.owner = record.owner.trim().to_string();
    record.expires = record.expires.trim().to_string();
    record.reason = record.reason.trim().to_string();
}

fn require_non_empty_field(id: &str, field: &str, value: &str) -> Result<(), crate::IrError> {
    if value.trim().is_empty() {
        return Err(crate::IrError::InvalidManifest(format!(
            "waiver `{id}` `{field}` must not be empty"
        )));
    }
    Ok(())
}

fn validate_waiver_record(
    record: &WaiverRecord,
    seen_ids: &mut std::collections::BTreeSet<String>,
) -> Result<(), crate::IrError> {
    let trimmed_id = record.id.trim();
    if trimmed_id.is_empty() {
        return Err(crate::IrError::InvalidManifest(
            "waiver entry `id` must not be empty".to_string(),
        ));
    }
    if !seen_ids.insert(trimmed_id.to_string()) {
        return Err(crate::IrError::InvalidManifest(format!(
            "duplicate waiver id `{trimmed_id}` in waivers file"
        )));
    }
    require_non_empty_field(trimmed_id, "rule", &record.rule)?;
    require_non_empty_field(trimmed_id, "owner", &record.owner)?;
    require_non_empty_field(trimmed_id, "reason", &record.reason)?;
    let trimmed_glob = record.path_glob.trim();
    require_non_empty_field(trimmed_id, "path_glob", trimmed_glob)?;
    globset::Glob::new(trimmed_glob).map_err(|err| {
        crate::IrError::InvalidManifest(format!(
            "waiver `{trimmed_id}` has invalid `path_glob` `{trimmed_glob}`: {err}"
        ))
    })?;
    if !is_valid_iso_date(record.expires.trim()) {
        return Err(crate::IrError::InvalidManifest(format!(
            "waiver `{trimmed_id}` has invalid `expires` date `{}` (expected YYYY-MM-DD)",
            record.expires
        )));
    }
    Ok(())
}

/// Returns `true` when `raw` is a valid calendar date in `YYYY-MM-DD` format.
#[must_use]
pub fn is_valid_iso_date(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let digits_ok = bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[8..10].iter().all(u8::is_ascii_digit);
    if !digits_ok {
        return false;
    }
    let (Some(y_str), Some(m_str), Some(d_str)) =
        (raw.get(0..4), raw.get(5..7), raw.get(8..10))
    else {
        return false;
    };
    let (Ok(year), Ok(month), Ok(day)) = (
        y_str.parse::<u32>(),
        m_str.parse::<u32>(),
        d_str.parse::<u32>(),
    ) else {
        return false;
    };
    year >= 1970 && days_in_month(year, month).is_some_and(|max| (1..=max).contains(&day))
}

fn days_in_month(year: u32, month: u32) -> Option<u32> {
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100))
                || year.is_multiple_of(400);
            if leap { 29 } else { 28 }
        }
        _ => return None,
    };
    Some(days)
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_class: Option<ProofClass>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shape_metric: Option<u32>,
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

/// Attested execution receipt emitted for a headless or sandboxed agent run (`ADR-0003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "RawAgentExecutionReceipt")]
pub struct AgentExecutionReceipt {
    pub principal: crate::Principal,
    pub agent: String,
    pub isolation_level: crate::IsolationLevel,
    pub min_required_isolation: crate::IsolationLevel,
    pub canary_verified: bool,
    pub network_residual_risk: bool,
    pub view_root: String,
    pub modified_paths: Vec<String>,
    pub audit_passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection_reason: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RawAgentExecutionReceipt {
    principal: crate::Principal,
    agent: String,
    isolation_level: crate::IsolationLevel,
    min_required_isolation: crate::IsolationLevel,
    canary_verified: bool,
    network_residual_risk: bool,
    view_root: String,
    modified_paths: Vec<String>,
    audit_passed: bool,
    #[serde(default)]
    rejection_reason: Option<String>,
}

impl TryFrom<RawAgentExecutionReceipt> for AgentExecutionReceipt {
    type Error = String;

    fn try_from(raw: RawAgentExecutionReceipt) -> Result<Self, Self::Error> {
        let receipt = Self {
            principal: raw.principal,
            agent: raw.agent,
            isolation_level: raw.isolation_level,
            min_required_isolation: raw.min_required_isolation,
            canary_verified: raw.canary_verified,
            network_residual_risk: raw.network_residual_risk,
            view_root: raw.view_root,
            modified_paths: raw.modified_paths,
            audit_passed: raw.audit_passed,
            rejection_reason: raw.rejection_reason,
        };
        receipt.validate()?;
        Ok(receipt)
    }
}

/// Machine-verifiable proof receipt emitted by Layer 4A/4B formal verification drivers (`ADR-0010`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "RawFormalProofReceipt")]
pub struct FormalProofReceipt {
    pub driver: String,
    pub target_path: String,
    pub source_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toolchain_sha256: Option<String>,
    pub status: String,
    pub granted_assurance: crate::AssuranceLevel,
    #[serde(default)]
    pub rejection_reasons: Vec<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RawFormalProofReceipt {
    driver: String,
    target_path: String,
    source_sha256: String,
    #[serde(default)]
    toolchain_sha256: Option<String>,
    status: String,
    granted_assurance: crate::AssuranceLevel,
    #[serde(default)]
    rejection_reasons: Vec<String>,
}

impl TryFrom<RawFormalProofReceipt> for FormalProofReceipt {
    type Error = String;

    fn try_from(raw: RawFormalProofReceipt) -> Result<Self, Self::Error> {
        let receipt = Self {
            driver: raw.driver,
            target_path: raw.target_path,
            source_sha256: raw.source_sha256,
            toolchain_sha256: raw.toolchain_sha256,
            status: raw.status,
            granted_assurance: raw.granted_assurance,
            rejection_reasons: raw.rejection_reasons,
        };
        receipt.validate()?;
        Ok(receipt)
    }
}

impl FormalProofReceipt {
    /// Validates receipt consistency: passing statuses (`passed` or `verified`) MUST pair with a
    /// non-`Unverified` assurance level and empty `rejection_reasons`, while allowlisted non-passing
    /// statuses MUST pair with `AssuranceLevel::Unverified`.
    pub fn validate(&self) -> Result<(), String> {
        self.validate_identity()?;
        let norm_status = self.status.trim().to_ascii_lowercase();
        let is_passing = matches!(norm_status.as_str(), "passed" | "verified");
        let is_known_failing = matches!(
            norm_status.as_str(),
            "rejected"
                | "failed"
                | "unavailable"
                | "error"
                | "unverified"
                | "invalid_proof_artifact"
        );
        if !is_passing && !is_known_failing {
            return Err(format!(
                "illegal FormalProofReceipt state: unknown status `{}`",
                self.status
            ));
        }
        let is_unverified_level = self.granted_assurance == crate::AssuranceLevel::Unverified;
        if is_passing {
            self.validate_passing(is_unverified_level)
        } else if !is_unverified_level {
            Err(format!(
                "illegal FormalProofReceipt state: status `{}` cannot grant `{}` assurance",
                self.status, self.granted_assurance
            ))
        } else {
            Ok(())
        }
    }

    fn validate_passing(&self, is_unverified_level: bool) -> Result<(), String> {
        if is_unverified_level {
            return Err(format!(
                "illegal FormalProofReceipt state: status `{}` cannot grant `unverified` assurance",
                self.status
            ));
        }
        if !self.rejection_reasons.is_empty() {
            return Err(format!(
                "illegal FormalProofReceipt state: status `{}` cannot carry rejection_reasons",
                self.status
            ));
        }
        if self.toolchain_sha256.is_none() {
            return Err(format!(
                "illegal FormalProofReceipt state: status `{}` requires pinned toolchain_sha256",
                self.status
            ));
        }
        Ok(())
    }

    fn validate_identity(&self) -> Result<(), String> {
        if self.driver.trim().is_empty() {
            return Err("illegal FormalProofReceipt state: driver must not be empty".to_string());
        }
        let target = self.target_path.trim();
        if target.is_empty()
            || std::path::Path::new(target)
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(format!(
                "illegal FormalProofReceipt state: invalid target_path `{}`",
                self.target_path
            ));
        }
        if !is_hex_sha256(&self.source_sha256) {
            return Err(format!(
                "illegal FormalProofReceipt state: source_sha256 must be 64 hex chars, got `{}`",
                self.source_sha256
            ));
        }
        if let Some(tc_sha) = &self.toolchain_sha256
            && !is_hex_sha256(tc_sha)
        {
            return Err(format!(
                "illegal FormalProofReceipt state: toolchain_sha256 must be 64 hex chars, got `{tc_sha}`"
            ));
        }
        Ok(())
    }
}

fn is_hex_sha256(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

impl AgentExecutionReceipt {
    /// Validates receipt consistency: `audit_passed` requires achieved isolation >= required minimum,
    /// `< I2` cannot claim `canary_verified` under `>= I2`, and `< I3` must disclose `network_residual_risk`.
    pub fn validate(&self) -> Result<(), String> {
        if self.audit_passed && !self.isolation_level.satisfies(self.min_required_isolation) {
            return Err(format!(
                "illegal AgentExecutionReceipt state: audit_passed=true with isolation {} < required {}",
                self.isolation_level, self.min_required_isolation
            ));
        }
        if !self.isolation_level.satisfies(crate::IsolationLevel::I2)
            && self.min_required_isolation.satisfies(crate::IsolationLevel::I2)
            && self.canary_verified
        {
            return Err(format!(
                "illegal AgentExecutionReceipt state: isolation {} cannot claim canary_verified under >= I2 requirement",
                self.isolation_level
            ));
        }
        if !self.isolation_level.satisfies(crate::IsolationLevel::I3) && !self.network_residual_risk {
            return Err(format!(
                "illegal AgentExecutionReceipt state: isolation {} must report network_residual_risk=true",
                self.isolation_level
            ));
        }
        if !self.audit_passed
            && self
                .rejection_reason
                .as_deref()
                .is_some_and(|r| r.trim().is_empty())
        {
            return Err(
                "illegal AgentExecutionReceipt state: rejection_reason must not be blank when audit_passed=false"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Returns `true` when audit succeeded and achieved `isolation_level >= min_required_isolation`.
    #[must_use]
    pub const fn meets_isolation_policy(&self) -> bool {
        self.audit_passed && self.isolation_level.satisfies(self.min_required_isolation)
    }
}
