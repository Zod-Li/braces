mod cli_args;
mod commands;
mod mcp_backend;
mod pipeline;

use std::process::ExitCode;

use clap::Parser;
use cli_args::{Cli, Command};

fn main() -> ExitCode {
    let cli = Cli::parse();
    let code = dispatch(cli.command);
    commands::to_exit_code(code)
}

fn dispatch(cmd: Command) -> u8 {
    match cmd {
        Command::Schema { out } => commands::core_cmds::cmd_schema(out.as_deref()),
        Command::TestRules { path, config } => {
            commands::core_cmds::cmd_test_rules(&path, config.as_deref())
        }
        Command::Scan { path, config, sarif, format, no_cache } => {
            commands::core_cmds::cmd_scan(&path, config.as_deref(), sarif.as_deref(), format, !no_cache)
        }
        Command::Check { path, config, sarif, format, no_cache } => {
            commands::core_cmds::cmd_check(&path, config.as_deref(), sarif.as_deref(), format, !no_cache)
        }
        Command::Fix { path, config, dry_run } => {
            commands::core_cmds::cmd_fix(&path, config.as_deref(), dry_run)
        }
        Command::Dag { path, config, format, no_cache } => {
            commands::core_cmds::cmd_dag(&path, config.as_deref(), format, !no_cache)
        }
        Command::Contracts { path, config, format, no_cache } => {
            commands::core_cmds::cmd_contracts(&path, config.as_deref(), format, !no_cache)
        }
        Command::Ratchet { action, path, config, no_cache } => {
            commands::core_cmds::cmd_ratchet(action, &path, config.as_deref(), !no_cache)
        }
        other => dispatch_governance(other),
    }
}

fn dispatch_governance(cmd: Command) -> u8 {
    match cmd {
        Command::Daemon { action, path, config } => {
            commands::core_cmds::cmd_daemon(action, &path, config.as_deref())
        }
        Command::Sandbox { action, path, config } => {
            commands::sandbox_cmds::cmd_sandbox(action, &path, config.as_deref())
        }
        Command::SyncAgents { path, config, dry_run } => {
            commands::sandbox_cmds::cmd_sync_agents(&path, config.as_deref(), dry_run)
        }
        Command::Hook { phase, agent, role, payload, path, config } => {
            commands::sandbox_cmds::cmd_hook(&commands::sandbox_cmds::HookCliArgs {
                phase,
                agent: &agent,
                role,
                payload_opt: payload.as_deref(),
                repo_root: &path,
                config_opt: config.as_deref(),
            })
        }
        Command::Mcp { action, path, config } => {
            commands::sandbox_cmds::cmd_mcp(action, &path, config.as_deref())
        }
        Command::Guard { action, path, config } => {
            commands::sandbox_cmds::cmd_guard(action, &path, config.as_deref())
        }
        Command::Attest { action, path, config } => {
            commands::sandbox_cmds::cmd_attest(action, &path, config.as_deref())
        }
        other => dispatch_verify_and_learn(other),
    }
}

fn dispatch_verify_and_learn(cmd: Command) -> u8 {
    match cmd {
        Command::Mutate { action, path, config } => {
            commands::mutate_formal_cmds::cmd_mutate(action, &path, config.as_deref())
        }
        Command::Formal { action, path, config } => {
            commands::mutate_formal_cmds::cmd_formal(action, &path, config.as_deref())
        }
        Command::Learn { id, lang, before, after, message, write, path, config } => {
            commands::learn_plugin_cmds::cmd_learn(&commands::learn_plugin_cmds::LearnCliArgs {
                rule_id: &id,
                lang_str: &lang,
                before: &before,
                after: &after,
                message: &message,
                write,
                repo_root: &path,
                config_opt: config.as_deref(),
            })
        }
        Command::Plugin { plugin, path, config } => {
            commands::learn_plugin_cmds::cmd_plugin(&plugin, &path, config.as_deref())
        }
        Command::InitCi { provider, out } => {
            commands::learn_plugin_cmds::cmd_init_ci(provider, out.as_deref())
        }
        Command::CheckReleaseWindow { hour_utc, override_receipt, path, config } => {
            commands::learn_plugin_cmds::cmd_release_window(
                hour_utc,
                override_receipt.as_deref(),
                &path,
                config.as_deref(),
            )
        }
        _ => commands::EXIT_ERROR,
    }
}
