use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::IrError;

/// Orthogonal engineering strictness profiles activated in `braces.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ProfileKind {
    Starter,
    StrictArchitecture,
    BlindTdd,
    MissionCritical,
}

/// Top-level `braces.toml` manifest schema.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct BracesManifest {
    pub schema_version: String,
    pub project: ProjectConfig,
    pub ratchet: RatchetConfig,
    pub rules: RulesConfig,
    pub languages: BTreeMap<String, LanguagePackConfig>,
}

impl Default for BracesManifest {
    fn default() -> Self {
        Self {
            schema_version: "2.0".to_string(),
            project: ProjectConfig::default(),
            ratchet: RatchetConfig::default(),
            rules: RulesConfig::default(),
            languages: BTreeMap::new(),
        }
    }
}

impl BracesManifest {
    /// Parses a `braces.toml` document and applies active profile defaults.
    pub fn parse_toml(raw: &str) -> Result<Self, IrError> {
        let parsed: Self = toml::from_str(raw)?;
        Ok(parsed.resolved())
    }

    /// Expands `project.profiles` defaults without overriding explicit user settings.
    #[must_use]
    pub fn resolved(&self) -> Self {
        let mut out = self.clone();
        for profile in &self.project.profiles {
            match profile {
                ProfileKind::Starter => {}
                ProfileKind::StrictArchitecture => {
                    out.ratchet.entropy.enforce_shallow_wrappers = true;
                    out.ratchet.entropy.enforce_boolean_traps = true;
                }
                ProfileKind::BlindTdd => {
                    if out.ratchet.escape_hatches.max_assertion_net_drop.is_none() {
                        out.ratchet.escape_hatches.max_assertion_net_drop = Some(0);
                    }
                }
                ProfileKind::MissionCritical => {
                    out.ratchet.entropy.enforce_shallow_wrappers = true;
                    out.ratchet.entropy.enforce_boolean_traps = true;
                    if out.ratchet.escape_hatches.forbid_new_without_reason.is_none() {
                        out.ratchet.escape_hatches.forbid_new_without_reason = Some(true);
                    }
                    if out.ratchet.escape_hatches.max_assertion_net_drop.is_none() {
                        out.ratchet.escape_hatches.max_assertion_net_drop = Some(0);
                    }
                }
            }
        }
        out
    }
}

/// Project-wide metadata, active profiles, prompt budgets, and path ignores.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ProjectConfig {
    pub name: String,
    pub profiles: Vec<ProfileKind>,
    pub agents: Vec<String>,
    pub prompt_max_lines: BTreeMap<String, usize>,
    pub ignores: Vec<String>,
}

impl Default for ProjectConfig {
    fn default() -> Self {
        let mut prompt_max_lines = BTreeMap::new();
        prompt_max_lines.insert("AGENTS.md".to_string(), 80);
        Self {
            name: "braces-project".to_string(),
            profiles: vec![ProfileKind::Starter],
            agents: Vec::new(),
            prompt_max_lines,
            ignores: vec![
                ".git/**".to_string(),
                "target/**".to_string(),
                "node_modules/**".to_string(),
                ".scratch/**".to_string(),
                "build/**".to_string(),
                "__pycache__/**".to_string(),
            ],
        }
    }
}

/// Ratchet baseline configuration and structural entropy limits.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct RatchetConfig {
    pub baseline_file: String,
    pub entropy: EntropyLimits,
    pub escape_hatches: EscapeHatchPolicy,
}

impl Default for RatchetConfig {
    fn default() -> Self {
        Self {
            baseline_file: "config/braces_fingerprints.json".to_string(),
            entropy: EntropyLimits::default(),
            escape_hatches: EscapeHatchPolicy::default(),
        }
    }
}

/// Complexity and module-depth limits enforced monotonically on all files.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct EntropyLimits {
    pub max_cyclomatic: u32,
    pub max_cognitive: u32,
    pub max_params: u32,
    pub max_func_loc: u32,
    pub max_file_loc: u32,
    pub passthrough_ratio: f64,
    pub enforce_shallow_wrappers: bool,
    pub enforce_boolean_traps: bool,
    pub public_seam_segments: Vec<String>,
}

impl Default for EntropyLimits {
    fn default() -> Self {
        Self {
            max_cyclomatic: 10,
            max_cognitive: 12,
            max_params: 5,
            max_func_loc: 60,
            max_file_loc: 600,
            passthrough_ratio: 0.80,
            enforce_shallow_wrappers: true,
            enforce_boolean_traps: true,
            public_seam_segments: vec![
                "contracts".to_string(),
                "ports".to_string(),
                "api".to_string(),
                "spi".to_string(),
                "models".to_string(),
                "schemas".to_string(),
                "manifest".to_string(),
            ],
        }
    }
}

/// Cross-language escape-hatch and test assertion anti-weakening policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct EscapeHatchPolicy {
    pub forbid_new_without_reason: Option<bool>,
    pub zero_tolerance_in: Vec<String>,
    pub max_assertion_net_drop: Option<u32>,
    pub domain_default_fields: Vec<String>,
}

impl EscapeHatchPolicy {
    /// Whether new unreasoned escape hatches must be rejected.
    #[must_use]
    pub fn should_forbid_unreasoned(&self) -> bool {
        self.forbid_new_without_reason.unwrap_or(true)
    }

    /// Maximum allowed net drop in test assertions across tracked files.
    #[must_use]
    pub fn allowed_assertion_drop(&self) -> u32 {
        self.max_assertion_net_drop.unwrap_or(0)
    }
}

impl Default for EscapeHatchPolicy {
    fn default() -> Self {
        Self {
            forbid_new_without_reason: Some(true),
            zero_tolerance_in: Vec::new(),
            max_assertion_net_drop: Some(0),
            domain_default_fields: vec![
                "side".to_string(),
                "order_type".to_string(),
                "status".to_string(),
                "sector".to_string(),
                "category".to_string(),
                "role".to_string(),
                "currency".to_string(),
                "price".to_string(),
                "qty".to_string(),
                "quantity".to_string(),
            ],
        }
    }
}

/// AST rule discovery and built-in pack configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct RulesConfig {
    pub dirs: Vec<String>,
    pub test_dirs: Vec<String>,
    pub use_builtin_packs: bool,
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            dirs: vec!["lint/rules".to_string()],
            test_dirs: vec!["lint/rule-tests".to_string()],
            use_builtin_packs: true,
        }
    }
}

/// Per-language root scoping and feature trait toggles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct LanguagePackConfig {
    pub enabled: bool,
    pub roots: Vec<String>,
    pub traits: BTreeMap<String, bool>,
}

impl Default for LanguagePackConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            roots: Vec::new(),
            traits: BTreeMap::new(),
        }
    }
}

/// Generates the JSON Schema document for `braces.toml`.
pub fn generate_manifest_json_schema() -> Result<String, IrError> {
    let schema = schemars::schema_for!(BracesManifest);
    Ok(serde_json::to_string_pretty(&schema)?)
}
