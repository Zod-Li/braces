use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::IrError;
use crate::manifest_ext::{
    AttestationConfig, FormalConfig, IsolationLevel, MutationConfig, PluginsConfig, SandboxConfig,
};
pub use crate::manifest_types::{
    AgentKind, ArchitectureConfig, AttestationFormat, CallableShapeGuards, CodegenContractSpec,
    ContractsConfig, DagConfig, ExternalToolsConfig, ForbiddenImportRule, LayerSpec,
    RefinementDomainKind, RefinementFieldRule, SeamShapeGuards, SkillKind, ToolchainConfig,
};
pub use crate::workspace_model::PackageSurfaceSpec;
use crate::manifest_validate::{validate_manifest, validate_no_unknown_manifest_keys};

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
    pub daemon: DaemonConfig,
    pub architecture: ArchitectureConfig,
    pub contracts: ContractsConfig,
    pub sandbox: SandboxConfig,
    pub attestation: AttestationConfig,
    pub mutation: MutationConfig,
    pub formal: FormalConfig,
    pub plugins: PluginsConfig,
    pub toolchain: ToolchainConfig,
    pub external_tools: ExternalToolsConfig,
}

impl Default for BracesManifest {
    fn default() -> Self {
        Self {
            schema_version: "2.0".to_string(),
            project: ProjectConfig::default(),
            ratchet: RatchetConfig::default(),
            rules: RulesConfig::default(),
            languages: BTreeMap::new(),
            daemon: DaemonConfig::default(),
            architecture: ArchitectureConfig::default(),
            contracts: ContractsConfig::default(),
            sandbox: SandboxConfig::default(),
            attestation: AttestationConfig::default(),
            mutation: MutationConfig::default(),
            formal: FormalConfig::default(),
            plugins: PluginsConfig::default(),
            toolchain: ToolchainConfig::default(),
            external_tools: ExternalToolsConfig::default(),
        }
    }
}

/// Maximum permitted byte size for a `braces.toml` manifest (`1 MiB`).
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

impl BracesManifest {
    /// Loads and validates `braces.toml` from `path`, failing closed on symlinks or files `> 1 MiB`.
    pub fn load_file(path: &std::path::Path) -> Result<Self, IrError> {
        let raw = crate::read_bounded_regular_file(path, MAX_MANIFEST_BYTES, "manifest")?;
        Self::parse_toml(&raw)
    }

    /// Parses a `braces.toml` document, applies active profile defaults, and validates all invariants.
    pub fn parse_toml(raw: &str) -> Result<Self, IrError> {
        let raw_val: toml::Value = toml::from_str(raw)?;
        let parsed: Self = toml::from_str(raw)?;
        validate_no_unknown_manifest_keys(&raw_val, &parsed)?;
        let resolved = parsed.resolved();
        resolved.validate()?;
        Ok(resolved)
    }

    /// Validates semantic invariants on this manifest, failing closed on illegal configurations.
    pub fn validate(&self) -> Result<(), IrError> {
        validate_manifest(self)
    }

    /// Expands `project.profiles` defaults without overriding explicit user settings.
    #[must_use]
    pub fn resolved(&self) -> Self {
        let mut out = self.clone();
        for profile in &self.project.profiles {
            apply_profile_defaults(&mut out, *profile);
        }
        out
    }

    /// Returns unified, deduplicated public-seam names in deterministic order.
    #[must_use]
    pub fn effective_seam_names(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut merged = Vec::new();
        for name in self
            .architecture
            .dag
            .public_seam_names
            .iter()
            .chain(self.ratchet.entropy.public_seam_segments.iter())
        {
            let trimmed = name.trim();
            if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
                merged.push(trimmed.to_string());
            }
        }
        merged
    }

    /// Returns domain seam names excluding root-barrel stems (`lib`, `mod`, `index`, `__init__`).
    #[must_use]
    pub fn domain_seam_names(&self) -> Vec<String> {
        self.effective_seam_names()
            .into_iter()
            .filter(|name| {
                !matches!(
                    name.to_ascii_lowercase().as_str(),
                    "lib" | "mod" | "index" | "__init__"
                )
            })
            .collect()
    }
}

fn apply_profile_defaults(out: &mut BracesManifest, profile: ProfileKind) {
    match profile {
        ProfileKind::Starter => {}
        ProfileKind::StrictArchitecture => apply_arch_defaults(out),
        ProfileKind::BlindTdd => {
            out.ratchet.escape_hatches.max_assertion_net_drop.get_or_insert(0);
            out.sandbox.min_isolation_level.get_or_insert(IsolationLevel::I2);
        }
        ProfileKind::MissionCritical => {
            apply_arch_defaults(out);
            out.ratchet.escape_hatches.forbid_new_without_reason.get_or_insert(true);
            out.ratchet.escape_hatches.max_assertion_net_drop.get_or_insert(0);
        }
    }
}

fn apply_arch_defaults(out: &mut BracesManifest) {
    out.ratchet.entropy.enforce_shallow_wrappers = true;
    out.ratchet.entropy.enforce_shallow_modules = true;
    out.ratchet.entropy.enforce_boolean_traps = true;
    out.ratchet.shape.enforce_boolean_state_explosion = true;
    out.ratchet.shape.enforce_nullable_product_explosion = true;
    out.ratchet.shape.enforce_parallel_option_result = true;
    out.ratchet.shape.seam_guards.enforce_sparse_tag_payload = true;
    out.ratchet.shape.seam_guards.enforce_stringly_typed_discriminants = true;
    out.ratchet.shape.seam_guards.enforce_monetary_seam_refinement = true;
    if out.architecture.dag.enabled.is_none() && !out.architecture.dag.layers.is_empty() {
        out.architecture.dag.enabled = Some(true);
    }
    out.toolchain.enforce_in_gate.get_or_insert(true);
}

/// Project-wide metadata, active profiles, prompt budgets, and path ignores.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ProjectConfig {
    pub name: String,
    pub profiles: Vec<ProfileKind>,
    pub agents: Vec<AgentKind>,
    pub skills: Option<Vec<SkillKind>>,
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
            skills: None,
            prompt_max_lines,
            ignores: vec![
                ".git/**".to_string(),
                ".githooks/**".to_string(),
                ".claude/**".to_string(),
                ".agents/**".to_string(),
                ".cursor/**".to_string(),
                ".codex/**".to_string(),
                "target/**".to_string(),
                "node_modules/**".to_string(),
                "dist/**".to_string(),
                ".venv/**".to_string(),
                "vendor/**".to_string(),
                "**/*.min.js".to_string(),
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
    pub sharded_baseline_dir: String,
    pub waivers_file: String,
    pub require_waiver_ids: bool,
    pub entropy: EntropyLimits,
    pub shape: ShapePolicy,
    pub escape_hatches: EscapeHatchPolicy,
}

impl Default for RatchetConfig {
    fn default() -> Self {
        Self {
            baseline_file: "config/braces_fingerprints.json".to_string(),
            sharded_baseline_dir: ".braces/baseline".to_string(),
            waivers_file: "config/braces_waivers.toml".to_string(),
            require_waiver_ids: false,
            entropy: EntropyLimits::default(),
            shape: ShapePolicy::default(),
            escape_hatches: EscapeHatchPolicy::default(),
        }
    }
}

/// Codebase-shape illegal-state-unrepresentable and refinement-type policy (`[ratchet.shape]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ShapePolicy {
    pub enforce_boolean_state_explosion: bool,
    pub max_bool_fields_per_type: u32,
    pub enforce_nullable_product_explosion: bool,
    pub max_nullable_fields_per_type: u32,
    pub enforce_parallel_option_result: bool,
    #[serde(flatten)]
    pub callable_guards: CallableShapeGuards,
    #[serde(flatten)]
    pub seam_guards: SeamShapeGuards,
    pub max_positional_primitive_run: u32,
    pub refined_seam_fields: Vec<String>,
    pub refinement_rules: Vec<RefinementFieldRule>,
    pub discriminant_fields: Vec<String>,
}

impl Default for ShapePolicy {
    fn default() -> Self {
        Self {
            enforce_boolean_state_explosion: true,
            max_bool_fields_per_type: 3,
            enforce_nullable_product_explosion: true,
            max_nullable_fields_per_type: 4,
            enforce_parallel_option_result: true,
            callable_guards: CallableShapeGuards::default(),
            seam_guards: SeamShapeGuards::default(),
            max_positional_primitive_run: 4,
            refined_seam_fields: Vec::new(),
            refinement_rules: Vec::new(),
            discriminant_fields: vec![
                "status".to_string(),
                "state".to_string(),
                "kind".to_string(),
                "phase".to_string(),
                "side".to_string(),
                "order_type".to_string(),
                "role".to_string(),
            ],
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
    pub enforce_shallow_modules: bool,
    pub max_module_shallow_ratio: f64,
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
            enforce_shallow_modules: true,
            max_module_shallow_ratio: 0.75,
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
    pub forbid_inline_tests_and_mocks: Option<bool>,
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

    /// Whether inline tests (`#[cfg(test)]`) and test-double types are forbidden in prod sources.
    #[must_use]
    pub fn should_forbid_inline_tests_and_mocks(&self) -> bool {
        self.forbid_inline_tests_and_mocks.unwrap_or(false)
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
            forbid_inline_tests_and_mocks: None,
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
    pub disabled_rules: Vec<String>,
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            dirs: vec!["lint/rules".to_string()],
            test_dirs: vec!["lint/rule-tests".to_string()],
            use_builtin_packs: true,
            disabled_rules: Vec::new(),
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

/// Incremental `redb` cache settings (zero background daemon).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct DaemonConfig {
    pub enabled: bool,
    pub cache_dir: Option<String>,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            cache_dir: None,
        }
    }
}

/// Generates the JSON Schema document for `braces.toml`.
pub fn generate_manifest_json_schema() -> Result<String, IrError> {
    let schema = schemars::schema_for!(BracesManifest);
    Ok(serde_json::to_string_pretty(&schema)?)
}
