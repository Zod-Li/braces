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

/// Canonical v2.0 runtime principal (`ADR-0002`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum Principal {
    #[serde(alias = "architect", alias = "contract", alias = "verifier")]
    Orchestrator,
    #[serde(alias = "worker")]
    Implementer,
    #[serde(
        alias = "blind-tdd",
        alias = "blind_tdd",
        alias = "blindtdd",
        alias = "blind_tester",
        alias = "blindtester"
    )]
    BlindTester,
}

impl Principal {
    /// Canonical kebab-case identifier for this principal.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Orchestrator => "orchestrator",
            Self::Implementer => "implementer",
            Self::BlindTester => "blind-tester",
        }
    }

    /// Returns this principal directly (kept cohesive for callers normalizing role boundaries).
    #[must_use]
    pub const fn principal(self) -> Self {
        self
    }
}

impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Principal {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "orchestrator" | "architect" | "contract" | "verifier" => Ok(Self::Orchestrator),
            "implementer" | "worker" => Ok(Self::Implementer),
            "blind-tester" | "blind_tester" | "blindtester" | "blind-tdd" | "blind_tdd"
            | "blindtdd" => Ok(Self::BlindTester),
            other => Err(format!(
                "unsupported principal `{other}` (expected: orchestrator, implementer, blind-tester)"
            )),
        }
    }
}

/// Measured runtime isolation tier achieved for an agent execution (`ADR-0003`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
    JsonSchema,
)]
pub enum IsolationLevel {
    /// Projected view only; agent can still read paths outside the view.
    #[default]
    #[serde(alias = "i0")]
    I0,
    /// Agent tool-layer restriction blocks external paths, but shell is unrestricted.
    #[serde(alias = "i1")]
    I1,
    /// Agent-native OS sandbox (Seatbelt/Landlock) blocks real repo and session history.
    #[serde(alias = "i2")]
    I2,
    /// Composable OS user or container/VM boundary with agent-native sandbox inside.
    #[serde(alias = "i3")]
    I3,
}

impl IsolationLevel {
    /// Canonical identifier (`I0`..`I3`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::I0 => "I0",
            Self::I1 => "I1",
            Self::I2 => "I2",
            Self::I3 => "I3",
        }
    }

    /// Returns `true` when this achieved level meets or exceeds `minimum`.
    #[must_use]
    pub const fn satisfies(self, minimum: Self) -> bool {
        (self as u8) >= (minimum as u8)
    }
}

impl fmt::Display for IsolationLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for IsolationLevel {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "I0" => Ok(Self::I0),
            "I1" => Ok(Self::I1),
            "I2" => Ok(Self::I2),
            "I3" => Ok(Self::I3),
            other => Err(format!(
                "unsupported isolation level `{other}` (expected: I0, I1, I2, I3)"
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

/// Filesystem and network boundary policy for a single [`Principal`].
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
    pub default_hook_role: Option<Principal>,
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
    #[serde(default)]
    pub min_isolation_level: Option<IsolationLevel>,
    pub roles: BTreeMap<Principal, RoleSandboxPolicy>,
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
        roles.insert(Principal::Implementer, default_implementer_policy());
        roles.insert(Principal::BlindTester, default_blind_tester_policy());
        roles.insert(Principal::Orchestrator, default_orchestrator_policy());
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
            min_isolation_level: None,
            roles,
        }
    }
}

impl SandboxConfig {
    /// Returns the effective boundary policy for `principal`, falling back to built-in defaults.
    #[must_use]
    pub fn policy_for_role(&self, principal: Principal) -> RoleSandboxPolicy {
        self.policy_for_principal(principal)
    }

    /// Returns the effective boundary policy for a canonical three-principal [`Principal`].
    #[must_use]
    pub fn policy_for_principal(&self, principal: Principal) -> RoleSandboxPolicy {
        if let Some(custom) = self.roles.get(&principal) {
            return custom.clone();
        }
        match principal {
            Principal::Implementer => default_implementer_policy(),
            Principal::BlindTester => default_blind_tester_policy(),
            Principal::Orchestrator => default_orchestrator_policy(),
        }
    }

    /// Resolves the minimum required [`IsolationLevel`] for `profiles` (`I2` under `blind-tdd`, `I0` otherwise).
    #[must_use]
    pub fn effective_min_isolation_level(&self, profiles: &[ProfileKind]) -> IsolationLevel {
        if let Some(explicit) = self.min_isolation_level {
            return explicit;
        }
        if profiles.contains(&ProfileKind::BlindTdd) {
            IsolationLevel::I2
        } else {
            IsolationLevel::I0
        }
    }

    /// Resolves the effective hook principal when neither CLI `--role` nor `BRACES_SANDBOX_ROLE` is set.
    #[must_use]
    pub fn effective_default_hook_role(&self, profiles: &[ProfileKind]) -> Option<Principal> {
        if self.mode == SandboxMode::Disabled {
            return None;
        }
        if let Some(explicit) = self.default_hook_role {
            return Some(explicit);
        }
        if profiles.contains(&ProfileKind::BlindTdd) {
            Some(Principal::Implementer)
        } else {
            Some(Principal::Orchestrator)
        }
    }
}

fn default_control_plane_paths() -> Vec<String> {
    vec![
        "braces.toml".to_string(),
        "config/braces_fingerprints.json".to_string(),
        "config/allowed_signers".to_string(),
        "config/braces_waivers.toml".to_string(),
        "**/braces_waivers.toml".to_string(),
        ".braces/baseline/**".to_string(),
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
        ".braces/tools/**".to_string(),
        "tools/**/*.jar".to_string(),
    ]
}

fn to_strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

const WORKER_DENY_READ_GLOBS: &[&str] = &[
    "tests/**", "**/tests/**", "__tests__/**", "**/__tests__/**",
    "**/src/test/**", "crates/*/tests/**", "**/*_test.go", "**/test_*.py", "**/*_test.py",
    "**/*_tests.rs", "**/*_test.rs", "**/*.test.*", "**/*.spec.*", "**/*Test.java",
    "**/*Tests.java", "**/*IT.java", "**/*Test.kt", "**/*Tests.kt", "**/conftest.py",
    "docs/golden_holdout/**", "**/*.snap", "**/__snapshots__/**", "**/golden/**",
];

const WORKER_DENY_WRITE_EXTRA_GLOBS: &[&str] = &[
    "braces.toml", "config/braces_fingerprints.json", "**/contracts.*", "**/contracts/**",
    "**/ports.*", "**/ports/**", "**/*.tla", "**/*.cfg", "**/mutants.toml",
    "**/.cargo/mutants.toml", "**/stryker.config.*", "**/stryker.conf.*", "**/mutmut_config.py",
    ".braces/tools/**", ".braces/baseline/**", "**/braces_waivers.toml", "tools/**/*.jar",
];

const BLIND_TDD_DENY_READ_GLOBS: &[&str] = &[
    "**/*.rs", "**/*.py", "**/*.pyi", "**/*.go", "**/*.ts", "**/*.tsx", "**/*.js", "**/*.jsx",
    "**/*.mjs", "**/*.cjs", "**/*.mts", "**/*.cts", "**/*.java", "**/*.kt",
];

const BLIND_TDD_ALLOW_READ_GLOBS: &[&str] = &[
    "tests/**", "**/tests/**", "**/*_test.go", "**/test_*.py", "**/*_test.py", "**/*_tests.rs",
    "**/*.test.ts", "**/*.spec.ts", "**/conftest.py", "**/contracts/**", "**/contracts.*",
    "**/ports/**", "**/ports.*", "**/lib.rs", "**/mod.rs", "**/__init__.py", "**/index.ts",
    "**/manifest*.rs", "docs/**", "schema/**",
];

const BLIND_TDD_DENY_WRITE_GLOBS: &[&str] = &[
    "crates/*/src/**", "packages/*/src/**", "apps/*/src/**", "src/**", "**/src/main/**",
    "internal/**", "**/internal/**", "pkg/**", "**/pkg/**", "cmd/**", "**/cmd/**",
    "**/contracts/**", "**/contracts.*", "**/ports/**", "**/ports.*", "braces.toml",
    "config/braces_fingerprints.json", "**/*.tla", "**/*.cfg", "**/mutants.toml",
    "**/.cargo/mutants.toml", "**/stryker.config.*", "**/stryker.conf.*", "**/mutmut_config.py",
    ".braces/tools/**", ".braces/baseline/**", "**/braces_waivers.toml", "tools/**/*.jar",
];

fn default_implementer_policy() -> RoleSandboxPolicy {
    let mut deny_write = to_strings(WORKER_DENY_WRITE_EXTRA_GLOBS);
    deny_write.extend(to_strings(WORKER_DENY_READ_GLOBS));
    RoleSandboxPolicy {
        deny_read: to_strings(WORKER_DENY_READ_GLOBS),
        allow_read: Vec::new(),
        deny_write,
        allow_network: false,
        network: Some(NetworkPolicy::LoopbackOnly),
    }
}

fn default_blind_tester_policy() -> RoleSandboxPolicy {
    RoleSandboxPolicy {
        deny_read: to_strings(BLIND_TDD_DENY_READ_GLOBS),
        allow_read: to_strings(BLIND_TDD_ALLOW_READ_GLOBS),
        deny_write: to_strings(BLIND_TDD_DENY_WRITE_GLOBS),
        allow_network: false,
        network: Some(NetworkPolicy::LoopbackOnly),
    }
}

fn default_orchestrator_policy() -> RoleSandboxPolicy {
    RoleSandboxPolicy {
        deny_read: Vec::new(),
        allow_read: Vec::new(),
        deny_write: vec!["braces.toml".to_string()],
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

/// External mutation-testing report wire format configured under `[mutation].report_format`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum MutationReportFormat {
    #[default]
    Auto,
    CargoMutants,
    StrykerJson,
    PitestXml,
    BracesJsonl,
}

/// Diff-scoped Unix-protocol external mutation gate configuration (`[mutation]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct MutationConfig {
    pub command: Vec<String>,
    pub report_path: String,
    pub report_format: MutationReportFormat,
    pub min_kill_ratio: f64,
    pub timeout_secs: u64,
    pub idle_timeout_secs: u64,
}

impl Default for MutationConfig {
    fn default() -> Self {
        Self {
            command: Vec::new(),
            report_path: String::new(),
            report_format: MutationReportFormat::Auto,
            min_kill_ratio: 0.85,
            timeout_secs: 120,
            idle_timeout_secs: 60,
        }
    }
}

/// Strict total-order formal assurance level granted to a verified specification or code unit (`ADR-0010`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AssuranceLevel {
    #[default]
    Unverified,
    SpecModelChecked,
    SpecProvedUnbounded,
    CodeBoundedChecked,
    CodeProved,
}

impl AssuranceLevel {
    /// Returns the canonical `snake_case` identifier for this assurance level.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unverified => "unverified",
            Self::SpecModelChecked => "spec_model_checked",
            Self::SpecProvedUnbounded => "spec_proved_unbounded",
            Self::CodeBoundedChecked => "code_bounded_checked",
            Self::CodeProved => "code_proved",
        }
    }
}

impl std::fmt::Display for AssuranceLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for AssuranceLevel {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "unverified" => Ok(Self::Unverified),
            "spec_model_checked" | "spec-model-checked" => Ok(Self::SpecModelChecked),
            "spec_proved_unbounded" | "spec-proved-unbounded" => Ok(Self::SpecProvedUnbounded),
            "code_bounded_checked" | "code-bounded-checked" => Ok(Self::CodeBoundedChecked),
            "code_proved" | "code-proved" => Ok(Self::CodeProved),
            other => Err(format!("unknown assurance level `{other}`")),
        }
    }
}

/// Explicitly waived Verus `external_body` symbol entry (`[formal.approved_external_bodies]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ApprovedExternalBody {
    pub symbol: String,
    pub waiver_id: String,
}

/// Path-scoped minimum formal assurance policy (`[[formal.policies]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FormalAssurancePolicy {
    pub path_glob: String,
    #[serde(default)]
    pub min_assurance: AssuranceLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
}

/// Model checking depth profile for native `TLA+ / TLC` execution (`[formal].default_profile`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum FormalProfile {
    #[default]
    Smoke,
    Deep,
}

/// Native `TLA+ / TLC`, Apalache, and code-level formal verification settings (`[formal]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct FormalConfig {
    pub spec_dirs: Vec<String>,
    pub library_dirs: Vec<String>,
    pub default_profile: FormalProfile,
    pub require_action_coverage: bool,
    pub timeout_secs: u64,
    pub idle_timeout_secs: u64,
    #[serde(default)]
    pub toolchains: BTreeMap<String, String>,
    #[serde(default)]
    pub approved_external_bodies: Vec<ApprovedExternalBody>,
    #[serde(default)]
    pub policies: Vec<FormalAssurancePolicy>,
}

impl Default for FormalConfig {
    fn default() -> Self {
        Self {
            spec_dirs: vec!["specs".to_string()],
            library_dirs: Vec::new(),
            default_profile: FormalProfile::Smoke,
            require_action_coverage: true,
            timeout_secs: 120,
            idle_timeout_secs: 60,
            toolchains: BTreeMap::new(),
            approved_external_bodies: Vec::new(),
            policies: Vec::new(),
        }
    }
}

/// Safe-Rust WASM plugin host settings (`[plugins]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct PluginsConfig {
    pub wasm_paths: Vec<String>,
    pub fuel_limit: u64,
}

impl Default for PluginsConfig {
    fn default() -> Self {
        Self {
            wasm_paths: Vec::new(),
            fuel_limit: 10_000_000,
        }
    }
}
