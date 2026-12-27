use std::fmt;
use std::str::FromStr;

use crate::workspace_model::PackageSurfaceSpec;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Supported coding-agent integration targets configured under `[project].agents`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum AgentKind {
    ClaudeCode,
    Antigravity,
    Cursor,
    Codex,
    #[serde(rename = "opencode")]
    OpenCode,
}

impl AgentKind {
    /// Returns all supported coding-agent targets in deterministic order.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::ClaudeCode,
            Self::Antigravity,
            Self::Cursor,
            Self::Codex,
            Self::OpenCode,
        ]
    }

    /// Canonical kebab-case wire/config identifier for this agent.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Antigravity => "antigravity",
            Self::Cursor => "cursor",
            Self::Codex => "codex",
            Self::OpenCode => "opencode",
        }
    }
}

impl fmt::Display for AgentKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AgentKind {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude-code" | "claude" => Ok(Self::ClaudeCode),
            "antigravity" | "agy" => Ok(Self::Antigravity),
            "cursor" => Ok(Self::Cursor),
            "codex" => Ok(Self::Codex),
            "opencode" => Ok(Self::OpenCode),
            other => Err(format!(
                "unsupported agent target `{other}` (expected: claude-code, antigravity, cursor, codex, opencode)"
            )),
        }
    }
}

/// Built-in canonical agent workflow skills configurable under `[project].skills`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SkillKind {
    BlindTdd,
    CodeReview,
    RetroLearn,
    TlaModelCheck,
    ZenArchitecture,
}

impl SkillKind {
    /// Returns all built-in workflow skills in deterministic order.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::BlindTdd,
            Self::CodeReview,
            Self::RetroLearn,
            Self::TlaModelCheck,
            Self::ZenArchitecture,
        ]
    }

    /// Canonical kebab-case skill identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BlindTdd => "blind-tdd",
            Self::CodeReview => "code-review",
            Self::RetroLearn => "retro-learn",
            Self::TlaModelCheck => "tla-model-check",
            Self::ZenArchitecture => "zen-architecture",
        }
    }
}

impl fmt::Display for SkillKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SkillKind {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "blind-tdd" => Ok(Self::BlindTdd),
            "code-review" => Ok(Self::CodeReview),
            "retro-learn" => Ok(Self::RetroLearn),
            "tla-model-check" => Ok(Self::TlaModelCheck),
            "zen-architecture" => Ok(Self::ZenArchitecture),
            other => Err(format!(
                "unsupported built-in skill `{other}` (expected: blind-tdd, code-review, retro-learn, tla-model-check, zen-architecture)"
            )),
        }
    }
}

/// Attestation serialization format (`[attestation].format`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
pub enum AttestationFormat {
    #[default]
    #[serde(rename = "in-toto-v1")]
    InTotoV1,
}

impl AttestationFormat {
    /// Canonical wire string for this attestation format.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InTotoV1 => "in-toto-v1",
        }
    }
}

impl fmt::Display for AttestationFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Public-seam shape guards flattened into [`crate::ShapePolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SeamShapeGuards {
    pub enforce_sparse_tag_payload: bool,
    pub enforce_stringly_typed_discriminants: bool,
    pub enforce_monetary_seam_refinement: bool,
}

impl Default for SeamShapeGuards {
    fn default() -> Self {
        Self {
            enforce_sparse_tag_payload: true,
            enforce_stringly_typed_discriminants: true,
            enforce_monetary_seam_refinement: true,
        }
    }
}

/// Callable-signature shape guards flattened into [`crate::ShapePolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct CallableShapeGuards {
    pub enforce_anonymous_tuple_params: bool,
}

impl Default for CallableShapeGuards {
    fn default() -> Self {
        Self {
            enforce_anonymous_tuple_params: true,
        }
    }
}

/// Value-domain refinement class enforced on public seam fields (`[[ratchet.shape.refinement_rules]]`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum RefinementDomainKind {
    /// Non-negative monetary value: forbids raw floats, raw strings, and signed raw integers.
    NonNegativeMonetary,
    /// Signed monetary value (e.g. `PnL`, balance): forbids raw floats and raw strings.
    SignedMonetary,
    /// Non-negative quantity/count: forbids raw floats, raw strings, and signed raw integers.
    NonNegativeQuantity,
    /// Domain-branded newtype required: forbids all raw primitive types (strings, ints, floats, bools).
    DomainNewtype,
}

/// Explicit field-to-refinement domain rule enforced on public seam records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RefinementFieldRule {
    pub field: String,
    pub domain: RefinementDomainKind,
}

/// Top-level architecture verification settings.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ArchitectureConfig {
    pub dag: DagConfig,
}

/// Explicit cross-package or external dependency ban rule (`[architecture.dag.deny_imports]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ForbiddenImportRule {
    pub from: String,
    pub deny: Vec<String>,
    #[serde(default)]
    pub reason: String,
}

/// Cross-language unidirectional layer DAG firewall settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct DagConfig {
    pub enabled: Option<bool>,
    pub public_seam_names: Vec<String>,
    pub layers: Vec<LayerSpec>,
    pub deny_imports: Vec<ForbiddenImportRule>,
    #[serde(default)]
    pub library_roots: Vec<String>,
    #[serde(default)]
    pub public_roots: Vec<String>,
    #[serde(default)]
    pub packages: Vec<PackageSurfaceSpec>,
}

impl DagConfig {
    /// Returns whether DAG enforcement is active.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled
            .unwrap_or(!self.layers.is_empty() || !self.deny_imports.is_empty())
    }

    /// Returns unified public-root globs merging `library_roots` and `public_roots`.
    #[must_use]
    pub fn effective_public_roots(&self) -> Vec<String> {
        let mut out = self.library_roots.clone();
        for pat in &self.public_roots {
            if !out.contains(pat) {
                out.push(pat.clone());
            }
        }
        out
    }
}

impl Default for DagConfig {
    fn default() -> Self {
        Self {
            enabled: None,
            public_seam_names: vec![
                "contracts".to_string(),
                "ports".to_string(),
                "api".to_string(),
                "spi".to_string(),
                "models".to_string(),
                "schemas".to_string(),
                "manifest".to_string(),
                "lib".to_string(),
                "mod".to_string(),
                "index".to_string(),
            ],
            layers: Vec::new(),
            deny_imports: Vec::new(),
            library_roots: Vec::new(),
            public_roots: Vec::new(),
            packages: Vec::new(),
        }
    }
}

/// Architectural layer rank assignment (`rank 0` is deepest foundation layer).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LayerSpec {
    pub name: String,
    pub rank: u32,
    pub packages: Vec<String>,
}

/// Single-source schema + deterministic codegen contract spec (`[[contracts.codegen]]`, `ADR-0007`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct CodegenContractSpec {
    pub name: String,
    pub schema_path: String,
    pub command: Vec<String>,
    pub output_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evolution_tool: Option<String>,
    #[serde(default)]
    pub evolution_args: Vec<String>,
}

/// External typed linter and dead-code tool orchestration settings (`[external_tools]`, `ADR-0006`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ExternalToolsConfig {
    pub enabled: bool,
    pub linters: Vec<String>,
    pub dead_code_tools: Vec<String>,
    pub sarif_paths: Vec<String>,
    pub timeout_secs: u64,
}

impl Default for ExternalToolsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            linters: Vec::new(),
            dead_code_tools: Vec::new(),
            sarif_paths: Vec::new(),
            timeout_secs: 60,
        }
    }
}

/// Codegen-first polyglot contract verification configuration (`ADR-0007`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ContractsConfig {
    #[serde(default)]
    pub codegen: Vec<CodegenContractSpec>,
}

/// External compiler typechecker and formatter gate settings (`[toolchain]`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ToolchainConfig {
    pub enforce_in_check: bool,
    #[serde(default)]
    pub enforce_in_gate: Option<bool>,
    pub typecheck_commands: Vec<Vec<String>>,
    pub format_check_commands: Vec<Vec<String>>,
}

impl ToolchainConfig {
    /// Whether external toolchain checks run during fast `braces check`.
    #[must_use]
    pub const fn should_enforce_in_check(&self) -> bool {
        self.enforce_in_check
    }

    /// Whether external toolchain checks run during full `braces gate`.
    #[must_use]
    pub fn should_enforce_in_gate(&self) -> bool {
        self.enforce_in_gate.unwrap_or(self.enforce_in_check)
    }
}
