mod commands;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Text,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Subcommand)]
pub enum RatchetAction {
    /// Snapshot current debt into a monotonic baseline file.
    Init,
    /// Monotonically shrink baseline ceilings (refuses if regressions exist).
    Tighten,
    /// Print baseline summary JSON.
    Stats,
}

#[derive(Debug, Parser)]
#[command(
    name = "braces",
    version,
    about = "Deterministic multi-language quality ratchet and agent governance engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate JSON Schema for `braces.toml`.
    Schema {
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Execute self-tests for all loaded AST rules (`valid` & `invalid` meta-invariant).
    TestRules {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Scan repository for AST rules, escape hatches, entropy, and test assertions.
    Scan {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        sarif: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Evaluate scan report against the monotonic fingerprint ratchet baseline.
    Check {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        sarif: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Manage the monotonic fingerprint and entropy ratchet ledger.
    Ratchet {
        #[command(subcommand)]
        action: RatchetAction,
        #[arg(long, global = true, default_value = ".")]
        path: PathBuf,
        #[arg(long, global = true)]
        config: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let code = match cli.command {
        Command::Schema { out } => commands::cmd_schema(out.as_deref()),
        Command::TestRules { path, config } => {
            commands::cmd_test_rules(&path, config.as_deref())
        }
        Command::Scan {
            path,
            config,
            sarif,
            format,
        } => commands::cmd_scan(&path, config.as_deref(), sarif.as_deref(), format),
        Command::Check {
            path,
            config,
            sarif,
            format,
        } => commands::cmd_check(&path, config.as_deref(), sarif.as_deref(), format),
        Command::Ratchet {
            action,
            path,
            config,
        } => commands::cmd_ratchet(action, &path, config.as_deref()),
    };
    commands::to_exit_code(code)
}
