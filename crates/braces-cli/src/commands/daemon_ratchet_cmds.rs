use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};

use braces_db::{DaemonClient, resolve_socket_path, serve_daemon};
use braces_ir::BracesManifest;
use braces_ratchet::{init_baseline, tighten_baseline};

use crate::cli_args::{DaemonAction, RatchetAction};
use crate::commands::{
    EXIT_ERROR, EXIT_GATE_VIOLATION, EXIT_OK, load_manifest_ok, load_or_empty_baseline,
    resolve_baseline_path,
};
use crate::pipeline::run_full_pipeline;

/// Executes `braces daemon` subcommands (`serve`, `start`, `status`, `stop`).
pub fn cmd_daemon(action: DaemonAction, repo_root: &Path, config_opt: Option<&Path>) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    match action {
        DaemonAction::Serve => {
            println!("READY");
            serve_daemon(repo_root, &manifest.daemon).map_or_else(
                |e| {
                    eprintln!("[bracesd] {e}");
                    EXIT_ERROR
                },
                |()| EXIT_OK,
            )
        }
        DaemonAction::Start => start_background_daemon(repo_root, config_opt, &manifest),
        DaemonAction::Status => check_daemon_status(repo_root, &manifest),
        DaemonAction::Stop => stop_background_daemon(repo_root, &manifest),
    }
}

/// Executes `braces ratchet` subcommands (`stats`, `init`, `tighten`).
pub fn cmd_ratchet(
    action: RatchetAction,
    repo_root: &Path,
    config_opt: Option<&Path>,
    use_cache: bool,
) -> u8 {
    let Ok((manifest, base_dir)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    let baseline_path = resolve_baseline_path(&base_dir, &manifest);
    match action {
        RatchetAction::Stats => print_baseline_stats(&baseline_path),
        RatchetAction::Init => run_ratchet_init(repo_root, &manifest, &baseline_path, use_cache),
        RatchetAction::Tighten => {
            run_ratchet_tighten(repo_root, &manifest, &baseline_path, use_cache)
        }
    }
}

fn run_ratchet_init(
    repo_root: &Path,
    manifest: &BracesManifest,
    baseline_path: &Path,
    use_cache: bool,
) -> u8 {
    let Ok((report, _)) = run_full_pipeline(repo_root, manifest, use_cache)
        .map_err(|m| eprintln!("[braces] scan failed: {m}"))
    else {
        return EXIT_ERROR;
    };
    let baseline = init_baseline(&report, &manifest.ratchet.entropy);
    if let Err(err) = baseline.save(baseline_path) {
        eprintln!("[braces] failed to save baseline: {err}");
        return EXIT_ERROR;
    }
    println!(
        "[braces] initialized baseline `{}`: fingerprints={}, file_outliers={}, func_outliers={}, test_assertions={}",
        baseline_path.display(),
        baseline.fingerprints.len(),
        baseline.file_loc_ceilings.len(),
        baseline.function_entropy_ceilings.len(),
        baseline.total_test_assertions
    );
    EXIT_OK
}

fn run_ratchet_tighten(
    repo_root: &Path,
    manifest: &BracesManifest,
    baseline_path: &Path,
    use_cache: bool,
) -> u8 {
    let Ok(old) = load_or_empty_baseline(baseline_path).map_err(|m| eprintln!("[braces] {m}"))
    else {
        return EXIT_ERROR;
    };
    let Ok((report, _)) = run_full_pipeline(repo_root, manifest, use_cache)
        .map_err(|m| eprintln!("[braces] scan failed: {m}"))
    else {
        return EXIT_ERROR;
    };
    match tighten_baseline(&old, &report, &manifest.ratchet) {
        Ok((next, sum)) => {
            if let Err(err) = next.save(baseline_path) {
                eprintln!("[braces] failed to save tightened baseline: {err}");
                return EXIT_ERROR;
            }
            println!(
                "[braces] tightened `{}`: fingerprints {} -> {}, file_outliers {} -> {}, func_outliers {} -> {}, test_assertions={}",
                baseline_path.display(),
                sum.fingerprints_before,
                sum.fingerprints_after,
                sum.file_outliers_before,
                sum.file_outliers_after,
                sum.func_outliers_before,
                sum.func_outliers_after,
                sum.total_test_assertions
            );
            EXIT_OK
        }
        Err(err) => {
            eprintln!("[braces] tighten refused: {err}");
            EXIT_GATE_VIOLATION
        }
    }
}

fn print_baseline_stats(baseline_path: &Path) -> u8 {
    match load_or_empty_baseline(baseline_path)
        .and_then(|b| serde_json::to_string_pretty(&b).map_err(|e| e.to_string()))
    {
        Ok(json) => {
            println!("{json}");
            EXIT_OK
        }
        Err(msg) => {
            eprintln!("[braces] {msg}");
            EXIT_ERROR
        }
    }
}

fn start_background_daemon(
    repo_root: &Path,
    config_opt: Option<&Path>,
    manifest: &BracesManifest,
) -> u8 {
    if let Some(client) =
        DaemonClient::try_connect(repo_root, manifest.daemon.cache_dir.as_deref())
    {
        println!(
            "[bracesd] already running: {}",
            client
                .status()
                .map_or_else(|_| String::new(), |s| s.socket_path.display().to_string())
        );
        return EXIT_OK;
    }
    let Ok(exe) = std::env::current_exe() else {
        return EXIT_ERROR;
    };
    let mut cmd = Command::new(exe);
    cmd.arg("daemon").arg("serve").arg("--path").arg(repo_root);
    if let Some(cfg) = config_opt {
        cmd.arg("--config").arg(cfg);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::null());
    let Ok(mut child) = cmd.spawn() else {
        return EXIT_ERROR;
    };
    if let Some(stdout) = child.stdout.take() {
        let mut line = String::new();
        let _ = BufReader::new(stdout).read_line(&mut line);
    }
    println!(
        "[bracesd] started at {}",
        resolve_socket_path(repo_root, manifest.daemon.cache_dir.as_deref()).display()
    );
    EXIT_OK
}

fn check_daemon_status(repo_root: &Path, manifest: &BracesManifest) -> u8 {
    if let Some(client) =
        DaemonClient::try_connect(repo_root, manifest.daemon.cache_dir.as_deref())
        && let Ok(st) = client.status()
        && let Ok(json) = serde_json::to_string_pretty(&st)
    {
        println!("{json}");
        return EXIT_OK;
    }
    println!(r#"{{"running": false}}"#);
    EXIT_GATE_VIOLATION
}

fn stop_background_daemon(repo_root: &Path, manifest: &BracesManifest) -> u8 {
    if let Some(client) =
        DaemonClient::try_connect(repo_root, manifest.daemon.cache_dir.as_deref())
    {
        return client.shutdown().map_or(EXIT_ERROR, |()| {
            println!("[bracesd] stopped");
            EXIT_OK
        });
    }
    println!("[bracesd] not running");
    EXIT_OK
}
