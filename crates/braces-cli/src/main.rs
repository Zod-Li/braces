mod cli_args;
mod commands;
mod mcp_backend;
mod pipeline;
mod provenance;
mod sig_slice;
mod sig_sym_deps;
mod slice_eval;
mod toolchain;
mod workspace_root;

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
        Command::Scan {
            root,
            path,
            config,
            sarif,
            import_sarif,
            format,
            no_cache,
        } => commands::core_cmds::cmd_scan(&commands::core_cmds::ScanCliArgs {
            root_opt: root.as_deref(),
            paths: &path,
            config_opt: config.as_deref(),
            sarif_opt: sarif.as_deref(),
            import_sarif: &import_sarif,
            format,
            use_cache: !no_cache,
        }),
        Command::Check {
            root,
            path,
            config,
            sarif,
            import_sarif,
            toolchain,
            slice,
            format,
            no_cache,
        } => commands::core_cmds::cmd_check(&commands::core_cmds::CheckCliArgs {
            root_opt: root.as_deref(),
            paths: &path,
            config_opt: config.as_deref(),
            sarif_opt: sarif.as_deref(),
            import_sarif: &import_sarif,
            run_toolchain: toolchain,
            slice_mode: slice,
            format,
            use_cache: !no_cache,
        }),
        Command::Gate {
            root,
            path,
            config,
            toolchain,
            ci,
            emit_receipt,
            format,
            no_cache,
        } => commands::gate_cmds::cmd_gate(&commands::gate_cmds::GateCliArgs {
            repo_root: root.as_deref().unwrap_or(&path),
            config_opt: config.as_deref(),
            opts: commands::gate_cmds::GateRunOptions {
                run_toolchain: toolchain,
                use_cache: !no_cache,
            },
            ci_mode: ci,
            emit_receipt,
            format,
        }),
        other => dispatch_analysis(other),
    }
}

fn dispatch_analysis(cmd: Command) -> u8 {
    match cmd {
        Command::Dag { root, path, config, format, no_cache } => {
            commands::core_cmds::cmd_dag(root.as_deref(), &path, config.as_deref(), format, !no_cache)
        }
        Command::Contracts { root, path, config, format, no_cache } => {
            commands::core_cmds::cmd_contracts(root.as_deref(), &path, config.as_deref(), format, !no_cache)
        }
        Command::Ratchet { action, path, config, no_cache } => {
            commands::daemon_ratchet_cmds::cmd_ratchet(action, &path, config.as_deref(), !no_cache)
        }
        other => dispatch_governance(other),
    }
}

fn dispatch_governance(cmd: Command) -> u8 {
    match cmd {
        Command::Sandbox { action, path, config } => {
            commands::sandbox_cmds::cmd_sandbox(action, &path, config.as_deref())
        }
        Command::SyncAgents { path, config, dry_run } => {
            commands::sandbox_cmds::cmd_sync_agents(&path, config.as_deref(), dry_run)
        }
        Command::Hook { phase, payload, target, ws } => {
            commands::sandbox_cmds::cmd_hook(&commands::sandbox_cmds::HookCliArgs {
                phase,
                agent: &target.agent,
                role: target.role,
                payload_opt: payload.as_deref(),
                repo_root: &ws.path,
                config_opt: ws.config.as_deref(),
            })
        }
        Command::Mcp { action, path, config } => {
            commands::sandbox_cmds::cmd_mcp(action, &path, config.as_deref())
        }
        Command::Guard { action, path, config } => {
            commands::attest_cmds::cmd_guard(action, &path, config.as_deref())
        }
        Command::Attest { action, path, config } => {
            commands::attest_cmds::cmd_attest(action, &path, config.as_deref())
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
        other => dispatch_packs(other),
    }
}

fn dispatch_packs(cmd: Command) -> u8 {
    match cmd {
        Command::ListRules { path, config, lang, format } => {
            commands::pack_cmds::cmd_list_rules(&path, config.as_deref(), lang.as_deref(), format)
        }
        Command::Init { path, force } => commands::pack_cmds::cmd_init(&path, force),
        Command::Onboard { path, force, dry_run } => {
            commands::pack_cmds::cmd_onboard(&commands::pack_cmds::OnboardCliArgs {
                repo_root: &path,
                force,
                dry_run,
            })
        }
        _ => commands::EXIT_ERROR,
    }
}
