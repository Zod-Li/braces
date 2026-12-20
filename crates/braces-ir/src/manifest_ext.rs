use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::ProfileKind;
use crate::manifest_types::AttestationFormat;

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

impl SandboxRole {
    /// Canonical kebab-case identifier for this sandbox role.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Architect => "architect",
            Self::Contract => "contract",
            Self::Worker => "worker",
            Self::BlindTdd => "blind-tdd",
            Self::Verifier => "verifier",
        }
    }
}

impl fmt::Display for SandboxRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SandboxRole {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "architect" => Ok(Self::Architect),
            "contract" => Ok(Self::Contract),
            "worker" => Ok(Self::Worker),
            "blind-tdd" | "blind_tdd" | "blindtdd" => Ok(Self::BlindTdd),
            "verifier" => Ok(Self::Verifier),
            other => Err(format!(
                "unsupported sandbox role `{other}` (expected: architect, contract, worker, blind-tdd, verifier)"
            )),
        }
    }
}

/// 3-state network access boundary inside OS kernel sandboxes.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkPolicy {
    Full,
    #[default]
    LoopbackOnly,
    None,
}

/// Filesystem and network boundary policy for a single [`SandboxRole`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct RoleSandboxPolicy {
    pub deny_read: Vec<String>,
    pub allow_read: Vec<String>,
    pub deny_write: Vec<String>,
    pub allow_network: bool,
    #[serde(default)]
    pub network: Option<NetworkPolicy>,
}

impl RoleSandboxPolicy {
    /// Resolves effective network policy, honoring explicit `network` over legacy `allow_network`.
    #[must_use]
    pub const fn effective_network_policy(&self) -> NetworkPolicy {
        if let Some(n) = self.network {
            return n;
        }
        if self.allow_network {
            NetworkPolicy::Full
        } else {
            NetworkPolicy::LoopbackOnly
        }
    }
}

/// OS kernel / worktree cognitive isolation settings (`[sandbox]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SandboxConfig {
    pub mode: SandboxMode,
    pub default_hook_role: Option<SandboxRole>,
    pub max_stop_retries: u32,
    pub control_plane_paths: Vec<String>,
    #[serde(default = "default_secret_paths")]
    pub secrets: Vec<String>,
    #[serde(default = "default_test_runners")]
    pub test_runners: BTreeMap<String, Vec<String>>,
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    #[serde(default = "default_wall_timeout_secs")]
    pub wall_timeout_secs: u64,
    #[serde(default)]
    pub autonomous: bool,
    pub roles: BTreeMap<SandboxRole, RoleSandboxPolicy>,
}

const fn default_idle_timeout_secs() -> u64 {
    30
}

const fn default_wall_timeout_secs() -> u64 {
    120
}

fn default_secret_paths() -> Vec<String> {
    vec![
        ".env".to_string(),
        ".env.*".to_string(),
        "**/.env".to_string(),
        "**/.env.*".to_string(),
        "**/*.pem".to_string(),
        "**/*.key".to_string(),
        "**/*.p12".to_string(),
        "**/*.pfx".to_string(),
    ]
}

fn default_test_runners() -> BTreeMap<String, Vec<String>> {
    let mut map = BTreeMap::new();
    map.insert(
        "pytest".to_string(),
        vec!["pytest".to_string(), "--tb=short".to_string(), "--no-header".to_string()],
    );
    map.insert(
        "cargo-test".to_string(),
        vec!["cargo".to_string(), "test".to_string()],
    );
    map.insert(
        "go-test".to_string(),
        vec!["go".to_string(), "test".to_string()],
    );
    map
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
            default_hook_role: None,
            max_stop_retries: 3,
            control_plane_paths: default_control_plane_paths(),
            secrets: default_secret_paths(),
            test_runners: default_test_runners(),
            idle_timeout_secs: default_idle_timeout_secs(),
            wall_timeout_secs: default_wall_timeout_secs(),
            autonomous: false,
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

    /// Resolves the effective hook role when neither CLI `--role` nor `BRACES_SANDBOX_ROLE` is set.
    #[must_use]
    pub fn effective_default_hook_role(&self, profiles: &[ProfileKind]) -> Option<SandboxRole> {
        if self.mode == SandboxMode::Disabled {
            return None;
        }
        if let Some(explicit) = self.default_hook_role {
            return Some(explicit);
        }
        if profiles.contains(&ProfileKind::BlindTdd) {
            Some(SandboxRole::Worker)
        } else {
            Some(SandboxRole::Verifier)
        }
    }
}

fn default_control_plane_paths() -> Vec<String> {
    vec![
        "braces.toml".to_string(),
        "config/braces_fingerprints.json".to_string(),
        "config/allowed_signers".to_string(),
        "config/braces_waivers.toml".to_string(),
        ".git/hooks/**".to_string(),
        ".githooks/**".to_string(),
        ".claude/settings.json".to_string(),
        ".claude/settings.local.json".to_string(),
        ".agents/hooks.json".to_string(),
        ".agents/hooks/**".to_string(),
        ".agents/plugins/braces/**".to_string(),
        ".cursor/hooks.json".to_string(),
        ".cursor/mcp.json".to_string(),
        ".codex/config.toml".to_string(),
        "opencode.json".to_string(),
        ".git/braces/**".to_string(),
    ]
}

fn default_worker_policy() -> RoleSandboxPolicy {
    RoleSandboxPolicy {
        deny_read: vec![
            "tests/**".to_string(),
            "**/tests/**".to_string(),
            "crates/*/tests/**".to_string(),
            "**/*_test.go".to_string(),
            "**/test_*.py".to_string(),
            "**/*_test.py".to_string(),
            "**/*_tests.rs".to_string(),
            "**/*.test.ts".to_string(),
            "**/*.spec.ts".to_string(),
            "**/conftest.py".to_string(),
            "docs/golden_holdout/**".to_string(),
        ],
        allow_read: Vec::new(),
        deny_write: vec![
            "braces.toml".to_string(),
            "config/braces_fingerprints.json".to_string(),
            "**/contracts.*".to_string(),
            "**/ports.*".to_string(),
        ],
        allow_network: false,
        network: Some(NetworkPolicy::LoopbackOnly),
    }
}

fn default_blind_tdd_policy() -> RoleSandboxPolicy {
    RoleSandboxPolicy {
        deny_read: vec![
            "**/*.rs".to_string(),
            "**/*.py".to_string(),
            "**/*.go".to_string(),
            "**/*.ts".to_string(),
            "**/*.tsx".to_string(),
            "**/*.js".to_string(),
            "**/*.java".to_string(),
            "**/*.kt".to_string(),
        ],
        allow_read: vec![
            "tests/**".to_string(),
            "**/tests/**".to_string(),
            "**/*_test.go".to_string(),
            "**/test_*.py".to_string(),
            "**/*_test.py".to_string(),
            "**/*_tests.rs".to_string(),
            "**/*.test.ts".to_string(),
            "**/*.spec.ts".to_string(),
            "**/conftest.py".to_string(),
            "**/contracts/**".to_string(),
            "**/contracts.*".to_string(),
            "**/ports/**".to_string(),
            "**/ports.*".to_string(),
            "**/lib.rs".to_string(),
            "**/mod.rs".to_string(),
            "**/__init__.py".to_string(),
            "**/index.ts".to_string(),
            "**/manifest*.rs".to_string(),
            "docs/**".to_string(),
            "schema/**".to_string(),
        ],
        deny_write: vec![
            "crates/*/src/**".to_string(),
            "braces.toml".to_string(),
            "config/braces_fingerprints.json".to_string(),
        ],
        allow_network: false,
        network: Some(NetworkPolicy::LoopbackOnly),
    }
}

fn default_architect_policy() -> RoleSandboxPolicy {
    RoleSandboxPolicy {
        deny_read: vec![
            "tests/**".to_string(),
            "**/tests/**".to_string(),
            "**/*_test.go".to_string(),
            "**/test_*.py".to_string(),
        ],
        allow_read: Vec::new(),
        deny_write: vec!["config/braces_fingerprints.json".to_string()],
        allow_network: true,
        network: Some(NetworkPolicy::Full),
    }
}

fn default_contract_policy() -> RoleSandboxPolicy {
    RoleSandboxPolicy {
        deny_read: vec![
            "tests/**".to_string(),
            "**/tests/**".to_string(),
            "**/*_test.go".to_string(),
            "**/test_*.py".to_string(),
        ],
        allow_read: Vec::new(),
        deny_write: vec!["config/braces_fingerprints.json".to_string()],
        allow_network: false,
        network: Some(NetworkPolicy::LoopbackOnly),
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
        network: Some(NetworkPolicy::Full),
    }
}

/// Proof-carrying In-Toto attestation, 4D router, and L1 human approval settings (`[attestation]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AttestationConfig {
    pub format: AttestationFormat,
    pub store_dir: String,
    pub banned_approver_patterns: Vec<String>,
    pub l1_paths: Vec<String>,
    pub zen_loc_threshold: u32,
    pub zen_domain_threshold: usize,
}

impl Default for AttestationConfig {
    fn default() -> Self {
        Self {
            format: AttestationFormat::InTotoV1,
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
                "config/allowed_signers".to_string(),
                "config/braces_waivers.toml".to_string(),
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
