use std::path::PathBuf;

use braces_ir::SandboxRole;
use braces_mutate::OracleKind;
use braces_sandbox::HookPhase;
use braces_wasm_host::CiProvider;
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Text,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RoleArg {
    Architect,
    Contract,
    Worker,
    BlindTdd,
    Verifier,
}

impl From<RoleArg> for SandboxRole {
    fn from(value: RoleArg) -> Self {
        match value {
            RoleArg::Architect => Self::Architect,
            RoleArg::Contract => Self::Contract,
            RoleArg::Worker => Self::Worker,
            RoleArg::BlindTdd => Self::BlindTdd,
            RoleArg::Verifier => Self::Verifier,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookPhaseArg {
    PreTool,
    PostTool,
    Stop,
}

impl From<HookPhaseArg> for HookPhase {
    fn from(value: HookPhaseArg) -> Self {
        match value {
            HookPhaseArg::PreTool => Self::PreTool,
            HookPhaseArg::PostTool => Self::PostTool,
            HookPhaseArg::Stop => Self::Stop,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OracleKindArg {
    NoLookaheadPrefix,
    EventIdempotency,
    CodecRoundtrip,
}

impl From<OracleKindArg> for OracleKind {
    fn from(value: OracleKindArg) -> Self {
        match value {
            OracleKindArg::NoLookaheadPrefix => Self::NoLookaheadPrefix,
            OracleKindArg::EventIdempotency => Self::EventIdempotency,
            OracleKindArg::CodecRoundtrip => Self::CodecRoundtrip,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CiProviderArg {
    GithubActions,
    GitlabCi,
    LocalMergeQueue,
}

impl From<CiProviderArg> for CiProvider {
    fn from(value: CiProviderArg) -> Self {
        match value {
            CiProviderArg::GithubActions => Self::GithubActions,
            CiProviderArg::GitlabCi => Self::GitlabCi,
            CiProviderArg::LocalMergeQueue => Self::LocalMergeQueue,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Subcommand)]
pub enum RatchetAction {
    Init,
    Tighten,
    Stats,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Subcommand)]
pub enum DaemonAction {
    Start,
    Serve,
    Status,
    Stop,
}

#[derive(Debug, Clone, Subcommand)]
pub enum SandboxAction {
    Run {
        #[arg(long, value_enum)]
        role: RoleArg,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    PrintProfile {
        #[arg(long, value_enum)]
        role: RoleArg,
    },
    VerifyWitness {
        #[arg(long)]
        before: PathBuf,
        #[arg(long)]
        after: PathBuf,
        #[arg(long, value_enum)]
        role: RoleArg,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Subcommand)]
pub enum McpAction {
    Serve,
}

#[derive(Debug, Clone, Subcommand)]
pub enum GuardAction {
    Classify {
        #[arg(long)]
        changed: Vec<String>,
        #[arg(long, default_value_t = 0)]
        loc_delta: u32,
        #[arg(long, default_value_t = 0)]
        assertion_drop: i64,
    },
    Accept {
        #[arg(long)]
        spec: PathBuf,
        #[arg(long)]
        approver: String,
        #[arg(long, default_value = "approved")]
        rationale: String,
    },
    LockContracts {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, required = true)]
        files: Vec<String>,
    },
    VerifyStage3 {
        #[arg(long)]
        lock: PathBuf,
    },
}

#[derive(Debug, Clone, Subcommand)]
pub enum AttestAction {
    Sign {
        #[arg(long)]
        diff_file: PathBuf,
        #[arg(long, default_value = "verifier")]
        role: String,
        #[arg(long)]
        kill_ratio: Option<f64>,
    },
    Verify {
        #[arg(long)]
        attestation: PathBuf,
        #[arg(long)]
        diff_file: PathBuf,
    },
}

#[derive(Debug, Clone, Subcommand)]
pub enum MutateAction {
    Diff {
        #[arg(long)]
        diff_file: Option<PathBuf>,
        #[arg(long)]
        base: Option<String>,
    },
    Files {
        #[arg(long, required = true)]
        files: Vec<String>,
    },
    ScaffoldOracle {
        #[arg(long, value_enum)]
        kind: OracleKindArg,
        #[arg(long)]
        lang: String,
        #[arg(long)]
        subject: String,
    },
}

#[derive(Debug, Clone, Subcommand)]
pub enum FormalAction {
    Project {
        #[arg(long)]
        spec: PathBuf,
        #[arg(long)]
        out_dir: Option<PathBuf>,
        #[arg(long)]
        preview: bool,
    },
    VerifyTraces {
        #[arg(long)]
        spec: PathBuf,
        #[arg(long)]
        machine: Option<String>,
        #[arg(long)]
        traces: PathBuf,
        #[arg(long)]
        tlc_jar: Option<PathBuf>,
    },
}

#[derive(Debug, Parser)]
#[command(
    name = "braces",
    version,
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
    Scan {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        sarif: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        #[arg(long)]
        no_cache: bool,
    },
    Check {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        sarif: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        #[arg(long)]
        no_cache: bool,
    },
    Fix {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
    },
    Dag {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        #[arg(long)]
        no_cache: bool,
    },
    Contracts {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        #[arg(long)]
        no_cache: bool,
    },
    Ratchet {
        #[command(subcommand)]
        action: RatchetAction,
        #[arg(long, global = true, default_value = ".")]
        path: PathBuf,
        #[arg(long, global = true)]
        config: Option<PathBuf>,
        #[arg(long, global = true)]
        no_cache: bool,
    },
    Daemon {
        #[command(subcommand)]
        action: DaemonAction,
        #[arg(long, global = true, default_value = ".")]
        path: PathBuf,
        #[arg(long, global = true)]
        config: Option<PathBuf>,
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
        agent: String,
        #[arg(long, value_enum)]
        role: Option<RoleArg>,
        #[arg(long)]
        payload: Option<String>,
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    Mcp {
        #[command(subcommand)]
        action: McpAction,
        #[arg(long, global = true, default_value = ".")]
        path: PathBuf,
        #[arg(long, global = true)]
        config: Option<PathBuf>,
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
        #[arg(long, default_value = "禁止使用不安全模式")]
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
    CheckReleaseWindow {
        #[arg(long, default_value_t = 0)]
        hour_utc: u8,
        #[arg(long)]
        override_receipt: Option<PathBuf>,
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
    },
}
