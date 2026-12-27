mod actions;

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

pub use self::actions::{
    AttestAction, CiProviderArg, CodemodAction, CodemodTxModeArg, ContractsAction,
    DispatchChannelArg, FormalAction, GuardAction, HookPhaseArg, McpAction, MutateAction,
    OutputFormat, RatchetAction, RoleArg, SandboxAction,
};

/// Shared workspace root and manifest override flags.
#[derive(Debug, Args)]
pub struct WorkspaceArgs {
    #[arg(long, default_value = ".")]
    pub path: PathBuf,
    #[arg(long)]
    pub config: Option<PathBuf>,
}

/// Agent identity and optional role override for `braces hook`.
#[derive(Debug, Args)]
pub struct HookTargetArgs {
    #[arg(long)]
    pub agent: String,
    #[arg(long, value_enum)]
    pub role: Option<RoleArg>,
}

/// Execution switches for `braces gate`.
#[derive(Debug, Args)]
pub struct GateModeArgs {
    #[arg(long)]
    pub toolchain: bool,
    #[arg(long)]
    pub ci: bool,
    #[arg(long)]
    pub emit_receipt: bool,
}

/// Optional target selection overrides for `braces onboard`.
#[derive(Debug, Args)]
pub struct OnboardSelectArgs {
    /// Comma-separated agent targets (claude-code,antigravity,cursor,codex,opencode) or `none`.
    #[arg(long)]
    pub agents: Option<String>,
    /// Comma-separated built-in skills (blind-tdd,code-review,retro-learn,tla-model-check,zen-architecture) or `none`.
    #[arg(long)]
    pub skills: Option<String>,
    /// Comma-separated built-in language packs (rust,python,go,java,kotlin,typescript,tsx,javascript,bash,sql) or `none`.
    #[arg(long)]
    pub languages: Option<String>,
}

#[derive(Debug, Parser)]
#[command(
    name = "braces",
    version = crate::provenance::CLI_VERSION_BANNER,
    about = "Deterministic multi-language quality ratchet and agent governance engine"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    Schema {
        #[arg(long)]
        out: Option<PathBuf>,
    },
    TestRules {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    ListRules {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        lang: Option<String>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    Init {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        force: bool,
    },
    Onboard {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        dry_run: bool,
        #[command(flatten)]
        select: OnboardSelectArgs,
    },
    Gate {
        #[arg(long)]
        root: Option<PathBuf>,
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[command(flatten)]
        mode: GateModeArgs,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        #[arg(long)]
        no_cache: bool,
    },
    Scan {
        #[arg(long)]
        root: Option<PathBuf>,
        #[arg(long)]
        path: Vec<PathBuf>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        sarif: Option<PathBuf>,
        #[arg(long)]
        import_sarif: Vec<PathBuf>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        #[arg(long)]
        no_cache: bool,
    },
    Check {
        #[arg(long)]
        root: Option<PathBuf>,
        #[arg(long)]
        path: Vec<PathBuf>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        sarif: Option<PathBuf>,
        #[arg(long)]
        import_sarif: Vec<PathBuf>,
        #[arg(long)]
        toolchain: bool,
        #[arg(long)]
        slice: bool,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        #[arg(long)]
        no_cache: bool,
    },
    Dag {
        #[arg(long)]
        root: Option<PathBuf>,
        #[arg(long)]
        path: Vec<PathBuf>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        #[arg(long)]
        no_cache: bool,
    },
    Contracts {
        #[command(subcommand)]
        action: Option<ContractsAction>,
        #[arg(long, global = true)]
        root: Option<PathBuf>,
        #[arg(long, global = true)]
        path: Vec<PathBuf>,
        #[arg(long, global = true)]
        config: Option<PathBuf>,
        #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        #[arg(long, global = true)]
        no_cache: bool,
    },
    Codemod {
        #[command(subcommand)]
        action: CodemodAction,
        #[arg(long, global = true, default_value = ".")]
        path: PathBuf,
        #[arg(long, global = true)]
        config: Option<PathBuf>,
    },
    Ratchet {
        #[command(subcommand)]
        action: Option<RatchetAction>,
        #[arg(long)]
        suppress_all: bool,
        #[arg(long)]
        prune_suppressions: bool,
        #[arg(long, global = true, default_value = ".")]
        path: PathBuf,
        #[arg(long, global = true)]
        config: Option<PathBuf>,
        #[arg(long, global = true)]
        no_cache: bool,
    },
    Sandbox {
        #[command(subcommand)]
        action: SandboxAction,
        #[arg(long, global = true, default_value = ".")]
        path: PathBuf,
        #[arg(long, global = true)]
        config: Option<PathBuf>,
    },
    SyncAgents {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
    },
    Hook {
        #[arg(value_enum)]
        phase: HookPhaseArg,
        #[arg(long)]
        payload: Option<String>,
        #[command(flatten)]
        target: HookTargetArgs,
        #[command(flatten)]
        ws: WorkspaceArgs,
    },
    Mcp {
        #[command(subcommand)]
        action: McpAction,
        #[arg(long, global = true, default_value = ".")]
        path: PathBuf,
        #[arg(long, global = true)]
        config: Option<PathBuf>,
    },
    AgentExec {
        #[arg(long, value_enum)]
        role: RoleArg,
        #[arg(long)]
        agent: String,
        #[arg(long)]
        prompt: String,
        #[arg(long, value_enum, default_value_t = DispatchChannelArg::Acp)]
        channel: DispatchChannelArg,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        #[command(flatten)]
        ws: WorkspaceArgs,
        #[arg(last = true)]
        cmd: Vec<String>,
    },
    Guard {
        #[command(subcommand)]
        action: GuardAction,
        #[arg(long, global = true, default_value = ".")]
        path: PathBuf,
        #[arg(long, global = true)]
        config: Option<PathBuf>,
    },
    Attest {
        #[command(subcommand)]
        action: AttestAction,
        #[arg(long, global = true, default_value = ".")]
        path: PathBuf,
        #[arg(long, global = true)]
        config: Option<PathBuf>,
    },
    Mutate {
        #[command(subcommand)]
        action: MutateAction,
        #[arg(long, global = true, default_value = ".")]
        path: PathBuf,
        #[arg(long, global = true)]
        config: Option<PathBuf>,
    },
    Formal {
        #[command(subcommand)]
        action: FormalAction,
        #[arg(long, global = true, default_value = ".")]
        path: PathBuf,
        #[arg(long, global = true)]
        config: Option<PathBuf>,
    },
    Learn {
        #[arg(long)]
        id: String,
        #[arg(long)]
        lang: String,
        #[arg(long)]
        before: PathBuf,
        #[arg(long)]
        after: PathBuf,
        #[arg(long, default_value = "Disallow unsafe pattern")]
        message: String,
        #[arg(long)]
        write: bool,
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    Plugin {
        #[arg(long)]
        plugin: PathBuf,
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    InitCi {
        #[arg(long, value_enum)]
        provider: CiProviderArg,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}
