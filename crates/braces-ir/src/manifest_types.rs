use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use crate::workspace_model::PackageSurfaceSpec;
use serde::{Deserialize, Deserializer, Serialize};

/// Supported cross-language contract source language (`[[contracts.bindings.sources]]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ContractLang {
    Sql,
    ClickHouse,
    Rust,
    Python,
    Go,
    Java,
    Kotlin,
    TypeScript,
    Tsx,
    JavaScript,
}

impl ContractLang {
    /// Canonical lowercase language identifier.
    #[must_use]
    pub const fn canonical_name(self) -> &'static str {
        match self {
            Self::Sql => "sql",
            Self::ClickHouse => "clickhouse",
            Self::Rust => "rust",
            Self::Python => "python",
            Self::Go => "go",
            Self::Java => "java",
            Self::Kotlin => "kotlin",
            Self::TypeScript => "typescript",
            Self::Tsx => "tsx",
            Self::JavaScript => "javascript",
        }
    }

    /// Alias for [`Self::canonical_name`].
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.canonical_name()
    }
}

impl fmt::Display for ContractLang {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.canonical_name())
    }
}

const CONTRACT_LANG_ALIASES: &[(&[&str], ContractLang)] = &[
    (&["sql", "postgres", "postgresql"], ContractLang::Sql),
    (&["clickhouse", "ch"], ContractLang::ClickHouse),
    (&["rust", "rs"], ContractLang::Rust),
    (&["python", "py"], ContractLang::Python),
    (&["go", "golang"], ContractLang::Go),
    (&["java"], ContractLang::Java),
    (&["kotlin", "kt"], ContractLang::Kotlin),
    (&["typescript", "ts"], ContractLang::TypeScript),
    (&["tsx"], ContractLang::Tsx),
    (&["javascript", "js"], ContractLang::JavaScript),
];

impl FromStr for ContractLang {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let key = raw.trim().to_ascii_lowercase();
        CONTRACT_LANG_ALIASES
            .iter()
            .find(|(aliases, _)| aliases.contains(&key.as_str()))
            .map(|(_, lang)| *lang)
            .ok_or_else(|| format!("unknown contract language `{key}`"))
    }
}

impl<'de> Deserialize<'de> for ContractLang {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::from_str(&raw).map_err(serde::de::Error::custom)
    }
}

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

/// Cross-language unidirectional layer DAG and entrypoint reachability settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct DagConfig {
    pub enabled: Option<bool>,
    pub public_seam_names: Vec<String>,
    pub layers: Vec<LayerSpec>,
    pub deny_imports: Vec<ForbiddenImportRule>,
    pub entrypoints: Vec<String>,
    pub enforce_entrypoint_reachability: bool,
    #[serde(default)]
    pub library_roots: Vec<String>,
    #[serde(default)]
    pub public_roots: Vec<String>,
    #[serde(default)]
    pub packages: Vec<PackageSurfaceSpec>,
}

impl DagConfig {
    /// Returns whether DAG / reachability enforcement is active.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(
            !self.layers.is_empty()
                || !self.deny_imports.is_empty()
                || self.enforce_entrypoint_reachability,
        )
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
            entrypoints: Vec::new(),
            enforce_entrypoint_reachability: false,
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

/// Polyglot algebraic contract binding configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ContractsConfig {
    pub bindings: Vec<ContractBindingSpec>,
}

/// Structural invariants enforced across bound multi-language contracts.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ContractInvariantKind {
    BijectiveEnums,
    LosslessNumericPrecision,
    AlignedNullability,
    CompleteFields,
    UnixNanosOnly,
    PreservedRefinements,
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

/// Concrete source declaration bound into a polyglot contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ContractSourceSpec {
    pub lang: ContractLang,
    pub path: String,
    pub symbol: String,
}

/// Polyglot algebraic contract binding across SQL / Rust / Python / Go / Java / TS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ContractBindingSpec {
    pub name: String,
    #[serde(default)]
    pub invariants: Vec<ContractInvariantKind>,
    pub sources: Vec<ContractSourceSpec>,
    #[serde(default)]
    pub field_aliases: BTreeMap<String, String>,
}
