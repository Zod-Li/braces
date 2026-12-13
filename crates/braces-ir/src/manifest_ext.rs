use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Sandbox enforcement mechanism configured in `[sandbox]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxMode {
    #[default]
    KernelEnforced,
    WorktreeWitness,
    Disabled,
}

/// Epistemic role executed inside an isolated sandbox boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxRole {
    Architect,
    Contract,
    Worker,
    BlindTdd,
    Verifier,
}

/// Filesystem and network boundary policy for a single [`SandboxRole`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct RoleSandboxPolicy {
    pub deny_read: Vec<String>,
    pub allow_read: Vec<String>,
    pub deny_write: Vec<String>,
    pub allow_network: bool,
}

/// OS kernel / worktree cognitive isolation settings (`[sandbox]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SandboxConfig {
    pub mode: SandboxMode,
    pub roles: BTreeMap<SandboxRole, RoleSandboxPolicy>,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        let mut roles = BTreeMap::new();
        roles.insert(SandboxRole::Worker, default_worker_policy());
        roles.insert(SandboxRole::BlindTdd, default_blind_tdd_policy());
        roles.insert(SandboxRole::Architect, default_architect_policy());
        roles.insert(SandboxRole::Contract, default_contract_policy());
        roles.insert(SandboxRole::Verifier, default_verifier_policy());
        Self {
            mode: SandboxMode::KernelEnforced,
            roles,
        }
    }
}

impl SandboxConfig {
    /// Returns the effective boundary policy for `role`, falling back to built-in role defaults.
    #[must_use]
    pub fn policy_for_role(&self, role: SandboxRole) -> RoleSandboxPolicy {
        if let Some(custom) = self.roles.get(&role) {
            return custom.clone();
        }
        match role {
            SandboxRole::Worker => default_worker_policy(),
            SandboxRole::BlindTdd => default_blind_tdd_policy(),
            SandboxRole::Architect => default_architect_policy(),
            SandboxRole::Contract => default_contract_policy(),
            SandboxRole::Verifier => default_verifier_policy(),
        }
    }
}

fn default_worker_policy() -> RoleSandboxPolicy {
    RoleSandboxPolicy {
        deny_read: vec![
            "tests/**".to_string(),
            "**/tests/**".to_string(),
            "crates/*/tests/**".to_string(),
            "docs/golden_holdout/**".to_string(),
        ],
        allow_read: Vec::new(),
        deny_write: vec![
            "braces.toml".to_string(),
            "config/braces_fingerprints.json".to_string(),
            "**/contracts.*".to_string(),
            "**/ports.*".to_string(),
        ],
        allow_network: true,
    }
}

fn default_blind_tdd_policy() -> RoleSandboxPolicy {
    RoleSandboxPolicy {
        deny_read: vec!["crates/*/src/**".to_string()],
        allow_read: vec![
            "**/contracts.*".to_string(),
            "**/ports.*".to_string(),
            "**/lib.rs".to_string(),
            "**/mod.rs".to_string(),
            "**/manifest*.rs".to_string(),
            "docs/**".to_string(),
            "schema/**".to_string(),
        ],
        deny_write: vec![
            "crates/*/src/**".to_string(),
            "braces.toml".to_string(),
            "config/braces_fingerprints.json".to_string(),
        ],
        allow_network: true,
    }
}

fn default_architect_policy() -> RoleSandboxPolicy {
    RoleSandboxPolicy {
        deny_read: vec!["**/tests/**".to_string(), "crates/*/tests/**".to_string()],
        allow_read: Vec::new(),
        deny_write: vec!["config/braces_fingerprints.json".to_string()],
        allow_network: true,
    }
}

fn default_contract_policy() -> RoleSandboxPolicy {
    RoleSandboxPolicy {
        deny_read: vec!["**/tests/**".to_string(), "crates/*/tests/**".to_string()],
        allow_read: Vec::new(),
        deny_write: vec!["config/braces_fingerprints.json".to_string()],
        allow_network: true,
    }
}

fn default_verifier_policy() -> RoleSandboxPolicy {
    RoleSandboxPolicy {
        deny_read: Vec::new(),
        allow_read: Vec::new(),
        deny_write: vec![
            "braces.toml".to_string(),
            "config/braces_fingerprints.json".to_string(),
        ],
        allow_network: true,
    }
}

/// Proof-carrying In-Toto attestation, 4D router, and L1 human approval settings (`[attestation]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AttestationConfig {
    pub format: String,
    pub store_dir: String,
    pub banned_approver_patterns: Vec<String>,
    pub l1_paths: Vec<String>,
    pub zen_loc_threshold: u32,
    pub zen_domain_threshold: usize,
}

impl Default for AttestationConfig {
    fn default() -> Self {
        Self {
            format: "in-toto-v1".to_string(),
            store_dir: ".git/braces/attestations".to_string(),
            banned_approver_patterns: vec![
                "bot".to_string(),
                "agent".to_string(),
                "auto".to_string(),
                "ci".to_string(),
                "claude".to_string(),
                "gemini".to_string(),
                "codex".to_string(),
                "cursor".to_string(),
                "opencode".to_string(),
            ],
            l1_paths: vec![
                "braces.toml".to_string(),
                "config/braces_fingerprints.json".to_string(),
            ],
            zen_loc_threshold: 200,
            zen_domain_threshold: 3,
        }
    }
}

/// Diff-scoped inner-loop mutation gate configuration (`[mutation]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct MutationConfig {
    pub timeout_secs: u64,
    pub min_kill_ratio: f64,
    pub max_mutants: usize,
    pub test_command: Option<Vec<String>>,
}

impl Default for MutationConfig {
    fn default() -> Self {
        Self {
            timeout_secs: 10,
            min_kill_ratio: 0.80,
            max_mutants: 25,
            test_command: None,
        }
    }
}

/// Unified formal specification and trace conformance settings (`[formal]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct FormalConfig {
    pub invariant_files: Vec<String>,
    pub output_dir: String,
    pub tlc_jar: Option<String>,
}

impl Default for FormalConfig {
    fn default() -> Self {
        Self {
            invariant_files: vec!["invariants/*.toml".to_string()],
            output_dir: "formal/generated".to_string(),
            tlc_jar: None,
        }
    }
}

/// UTC release freeze window rule evaluated by `braces check-release-window`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FreezeWindowSpec {
    pub name: String,
    pub start_hour_utc: u8,
    pub end_hour_utc: u8,
    #[serde(default)]
    pub reason: String,
}

/// Safe-Rust WASM plugin host and release window settings (`[plugins]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct PluginsConfig {
    pub wasm_paths: Vec<String>,
    pub fuel_limit: u64,
    pub release_freeze_windows: Vec<FreezeWindowSpec>,
}

impl Default for PluginsConfig {
    fn default() -> Self {
        Self {
            wasm_paths: Vec::new(),
            fuel_limit: 10_000_000,
            release_freeze_windows: Vec::new(),
        }
    }
}
