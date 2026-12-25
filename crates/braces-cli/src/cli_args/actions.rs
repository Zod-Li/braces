use std::path::PathBuf;

use braces_ir::{FormalProfile, MutationReportFormat, SandboxRole};
use braces_sandbox::HookPhase;
use braces_wasm_host::CiProvider;
use clap::{Subcommand, ValueEnum};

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
pub enum MutationFormatArg {
    Auto,
    CargoMutants,
    StrykerJson,
    PitestXml,
    BracesJsonl,
}

impl From<MutationFormatArg> for MutationReportFormat {
    fn from(value: MutationFormatArg) -> Self {
        match value {
            MutationFormatArg::Auto => Self::Auto,
            MutationFormatArg::CargoMutants => Self::CargoMutants,
            MutationFormatArg::StrykerJson => Self::StrykerJson,
            MutationFormatArg::PitestXml => Self::PitestXml,
            MutationFormatArg::BracesJsonl => Self::BracesJsonl,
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
    CaptureWitness {
        #[arg(long)]
        out: PathBuf,
    },
    VerifyWitness {
        #[arg(long)]
        before: PathBuf,
        #[arg(long)]
        after: PathBuf,
        #[arg(long, value_enum)]
        role: RoleArg,
    },
    Test {
        #[arg(long)]
        runner: String,
        #[arg(last = true)]
        args: Vec<String>,
    },
    GitClient {
        #[arg(long)]
        sock: PathBuf,
        #[arg(last = true)]
        args: Vec<String>,
    },
    WorktreeCreate {
        #[arg(long, value_enum)]
        role: RoleArg,
        #[arg(long)]
        dest: PathBuf,
        #[arg(long)]
        branch: Option<String>,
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
        #[arg(long)]
        sig: PathBuf,
        #[arg(long)]
        signers: Option<PathBuf>,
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
        #[arg(long, default_value = "", hide_default_value = true)]
        base: String,
        #[arg(long)]
        no_cache: bool,
    },
    ImportReport {
        #[arg(long)]
        report: PathBuf,
        #[arg(long, value_enum, default_value_t = MutationFormatArg::Auto)]
        format: MutationFormatArg,
        #[arg(long)]
        min_kill_ratio: Option<f64>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FormalProfileArg {
    Smoke,
    Deep,
}

impl From<FormalProfileArg> for FormalProfile {
    fn from(value: FormalProfileArg) -> Self {
        match value {
            FormalProfileArg::Smoke => Self::Smoke,
            FormalProfileArg::Deep => Self::Deep,
        }
    }
}

#[derive(Debug, Clone, Subcommand)]
pub enum FormalAction {
    Inspect {
        #[arg(long)]
        spec: Option<String>,
    },
    Check {
        #[arg(long)]
        spec: Option<String>,
        #[arg(long, value_enum)]
        profile: Option<FormalProfileArg>,
        #[arg(long)]
        tlc_jar: Option<PathBuf>,
        #[arg(long)]
        no_cache: bool,
    },
    Test {
        #[arg(long)]
        spec: Option<String>,
        #[arg(long)]
        tlc_jar: Option<PathBuf>,
        #[arg(long)]
        no_cache: bool,
    },
    VerifyTraces {
        #[arg(long)]
        spec: Option<String>,
        #[arg(long)]
        traces: Option<PathBuf>,
        #[arg(long)]
        tlc_jar: Option<PathBuf>,
        #[arg(long)]
        no_cache: bool,
    },
}
