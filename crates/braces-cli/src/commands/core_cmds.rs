use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};

use braces_db::{DaemonClient, resolve_socket_path, serve_daemon};
use braces_ir::{BracesManifest, ScanReport, generate_manifest_json_schema, to_sarif_json};
use braces_ratchet::{RatchetVerdict, evaluate_ratchet, init_baseline, tighten_baseline};
use braces_semantic::{analyze_architecture_dag, verify_contract_bindings};
use braces_syntax::{fix_repository, load_rule_suite, verify_rule_suite};

use crate::cli_args::{DaemonAction, OutputFormat, RatchetAction};
use crate::commands::{
    EXIT_ERROR, EXIT_GATE_VIOLATION, EXIT_OK, load_manifest_ok, load_or_empty_baseline,
    resolve_baseline_path,
};
use crate::pipeline::run_full_pipeline;

pub fn cmd_schema(out: Option<&Path>) -> u8 {
    let Ok(schema_json) = generate_manifest_json_schema() else {
        eprintln!("[braces] error generating manifest schema");
        return EXIT_ERROR;
    };
    if let Some(target) = out {
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
            && let Err(err) = fs::create_dir_all(parent)
        {
            eprintln!("[braces] failed to create parent directory: {err}");
            return EXIT_ERROR;
        }
        if let Err(err) = fs::write(target, format!("{schema_json}\n")) {
            eprintln!("[braces] failed to write schema: {err}");
            return EXIT_ERROR;
        }
        println!("wrote manifest schema to {}", target.display());
    } else {
        println!("{schema_json}");
    }
    EXIT_OK
}

pub fn cmd_test_rules(repo_root: &Path, config_opt: Option<&Path>) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    let Ok(suite) = load_rule_suite(repo_root, &manifest).map_err(|e| eprintln!("[braces] failed to load rules: {e}")) else {
        return EXIT_ERROR;
    };
    let report = verify_rule_suite(&suite);
    if report.is_ok() {
        println!("[braces] test-rules PASS: {}/{} rules verified", report.passed, report.total_rules);
        EXIT_OK
    } else {
        for fail in &report.failures {
            eprintln!("[braces] FAIL `{}`: {}", fail.rule_id, fail.reason);
        }
        EXIT_GATE_VIOLATION
    }
}

pub fn cmd_scan(
    repo_root: &Path,
    config_opt: Option<&Path>,
    sarif_opt: Option<&Path>,
    format: OutputFormat,
    use_cache: bool,
) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    let Ok((report, _)) = run_full_pipeline(repo_root, &manifest, use_cache).map_err(|m| eprintln!("[braces] scan failed: {m}")) else {
        return EXIT_ERROR;
    };
    if let Err(code) = maybe_write_sarif(&report, sarif_opt) {
        return code;
    }
    print_scan_report(&report, format);
    EXIT_OK
}

pub fn cmd_check(
    repo_root: &Path,
    config_opt: Option<&Path>,
    sarif_opt: Option<&Path>,
    format: OutputFormat,
    use_cache: bool,
) -> u8 {
    let Ok((manifest, base_dir)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    if let Err(code) = ensure_rule_tests_pass(repo_root, &manifest) {
        return code;
    }
    let baseline_path = resolve_baseline_path(&base_dir, &manifest);
    let Ok(baseline) = load_or_empty_baseline(&baseline_path).map_err(|m| eprintln!("[braces] {m}")) else {
        return EXIT_ERROR;
    };
    let Ok((report, _)) = run_full_pipeline(repo_root, &manifest, use_cache).map_err(|m| eprintln!("[braces] scan failed: {m}")) else {
        return EXIT_ERROR;
    };
    if let Err(code) = maybe_write_sarif(&report, sarif_opt) {
        return code;
    }
    match evaluate_ratchet(&baseline, &report, &manifest.ratchet) {
        Ok(verdict) => {
            print_verdict(&verdict, format);
            if verdict.passed { EXIT_OK } else { EXIT_GATE_VIOLATION }
        }
        Err(err) => {
            eprintln!("[braces] ratchet evaluation failed: {err}");
            EXIT_ERROR
        }
    }
}

pub fn cmd_fix(repo_root: &Path, config_opt: Option<&Path>, dry_run: bool) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    match fix_repository(repo_root, &manifest, dry_run) {
        Ok(rep) => {
            println!(
                "[braces] fix complete (dry_run={dry_run}): files={}, replacements={}",
                rep.modified_files.len(),
                rep.replacements_applied
            );
            EXIT_OK
        }
        Err(err) => {
            eprintln!("[braces] fix failed: {err}");
            EXIT_ERROR
        }
    }
}

pub fn cmd_dag(
    repo_root: &Path,
    config_opt: Option<&Path>,
    format: OutputFormat,
    use_cache: bool,
) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    let Ok((_, facts)) = run_full_pipeline(repo_root, &manifest, use_cache).map_err(|m| eprintln!("[braces] dag scan failed: {m}")) else {
        return EXIT_ERROR;
    };
    let mut cfg = manifest.architecture.dag;
    if cfg.enabled.is_none() {
        cfg.enabled = Some(true);
    }
    let Ok(rep) = analyze_architecture_dag(&facts, &cfg).map_err(|e| eprintln!("[braces] dag evaluation failed: {e}")) else {
        return EXIT_ERROR;
    };
    if format == OutputFormat::Json {
        if let Ok(json) = serde_json::to_string_pretty(&rep.findings) {
            println!("{json}");
        }
    } else {
        println!(
            "[braces] dag: edges={}, cycles={}, dead_symbols={}, findings={}",
            rep.edges_count, rep.cycle_count, rep.dead_symbols_count, rep.findings.len()
        );
        for f in &rep.findings {
            eprintln!("{}:{}: [{}] {}", f.file_path, f.span.start_line, f.rule_id, f.message);
        }
    }
    if rep.findings.is_empty() { EXIT_OK } else { EXIT_GATE_VIOLATION }
}

pub fn cmd_contracts(
    repo_root: &Path,
    config_opt: Option<&Path>,
    format: OutputFormat,
    use_cache: bool,
) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    let Ok((_, facts)) = run_full_pipeline(repo_root, &manifest, use_cache).map_err(|m| eprintln!("[braces] contracts scan failed: {m}")) else {
        return EXIT_ERROR;
    };
    let rep = verify_contract_bindings(&facts, &manifest.contracts);
    if format == OutputFormat::Json {
        if let Ok(json) = serde_json::to_string_pretty(&rep.findings) {
            println!("{json}");
        }
    } else {
        println!("[braces] contracts: bindings={}, findings={}", rep.checked_bindings, rep.findings.len());
        for f in &rep.findings {
            eprintln!("{}:{}: [{}] {}", f.file_path, f.span.start_line, f.rule_id, f.message);
        }
    }
    if rep.findings.is_empty() { EXIT_OK } else { EXIT_GATE_VIOLATION }
}

pub fn cmd_daemon(action: DaemonAction, repo_root: &Path, config_opt: Option<&Path>) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    match action {
        DaemonAction::Serve => {
            println!("READY");
            serve_daemon(repo_root, &manifest.daemon).map_or_else(|e| { eprintln!("[bracesd] {e}"); EXIT_ERROR }, |()| EXIT_OK)
        }
        DaemonAction::Start => start_background_daemon(repo_root, config_opt, &manifest),
        DaemonAction::Status => check_daemon_status(repo_root, &manifest),
        DaemonAction::Stop => stop_background_daemon(repo_root, &manifest),
    }
}

pub fn cmd_ratchet(action: RatchetAction, repo_root: &Path, config_opt: Option<&Path>, use_cache: bool) -> u8 {
    let Ok((manifest, base_dir)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    let baseline_path = resolve_baseline_path(&base_dir, &manifest);
    match action {
        RatchetAction::Stats => print_baseline_stats(&baseline_path),
        RatchetAction::Init => run_ratchet_init(repo_root, &manifest, &baseline_path, use_cache),
        RatchetAction::Tighten => run_ratchet_tighten(repo_root, &manifest, &baseline_path, use_cache),
    }
}

fn ensure_rule_tests_pass(repo_root: &Path, manifest: &BracesManifest) -> Result<(), u8> {
    let suite = load_rule_suite(repo_root, manifest).map_err(|e| { eprintln!("[braces] failed to load rules: {e}"); EXIT_ERROR })?;
    let rep = verify_rule_suite(&suite);
    if rep.is_ok() {
        return Ok(());
    }
    for fail in &rep.failures {
        eprintln!("[braces] rule self-test FAIL `{}`: {}", fail.rule_id, fail.reason);
    }
    Err(EXIT_GATE_VIOLATION)
}

fn run_ratchet_init(repo_root: &Path, manifest: &BracesManifest, baseline_path: &Path, use_cache: bool) -> u8 {
    let Ok((report, _)) = run_full_pipeline(repo_root, manifest, use_cache).map_err(|m| eprintln!("[braces] scan failed: {m}")) else {
        return EXIT_ERROR;
    };
    let baseline = init_baseline(&report, &manifest.ratchet.entropy);
    if let Err(err) = baseline.save(baseline_path) {
        eprintln!("[braces] failed to save baseline: {err}");
        return EXIT_ERROR;
    }
    println!(
        "[braces] initialized baseline `{}`: fingerprints={}, file_outliers={}, func_outliers={}, test_assertions={}",
        baseline_path.display(), baseline.fingerprints.len(), baseline.file_loc_ceilings.len(), baseline.function_entropy_ceilings.len(), baseline.total_test_assertions
    );
    EXIT_OK
}

fn run_ratchet_tighten(repo_root: &Path, manifest: &BracesManifest, baseline_path: &Path, use_cache: bool) -> u8 {
    let Ok(old) = load_or_empty_baseline(baseline_path).map_err(|m| eprintln!("[braces] {m}")) else {
        return EXIT_ERROR;
    };
    let Ok((report, _)) = run_full_pipeline(repo_root, manifest, use_cache).map_err(|m| eprintln!("[braces] scan failed: {m}")) else {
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
                baseline_path.display(), sum.fingerprints_before, sum.fingerprints_after, sum.file_outliers_before, sum.file_outliers_after, sum.func_outliers_before, sum.func_outliers_after, sum.total_test_assertions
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
    match load_or_empty_baseline(baseline_path).and_then(|b| serde_json::to_string_pretty(&b).map_err(|e| e.to_string())) {
        Ok(json) => { println!("{json}"); EXIT_OK }
        Err(msg) => { eprintln!("[braces] {msg}"); EXIT_ERROR }
    }
}

fn start_background_daemon(repo_root: &Path, config_opt: Option<&Path>, manifest: &BracesManifest) -> u8 {
    if let Some(client) = DaemonClient::try_connect(repo_root, manifest.daemon.cache_dir.as_deref()) {
        println!("[bracesd] already running: {}", client.status().map_or_else(|_| String::new(), |s| s.socket_path.display().to_string()));
        return EXIT_OK;
    }
    let Ok(exe) = std::env::current_exe() else { return EXIT_ERROR };
    let mut cmd = Command::new(exe);
    cmd.arg("daemon").arg("serve").arg("--path").arg(repo_root);
    if let Some(cfg) = config_opt {
        cmd.arg("--config").arg(cfg);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::null());
    let Ok(mut child) = cmd.spawn() else { return EXIT_ERROR };
    if let Some(stdout) = child.stdout.take() {
        let mut line = String::new();
        let _ = BufReader::new(stdout).read_line(&mut line);
    }
    println!("[bracesd] started at {}", resolve_socket_path(repo_root, manifest.daemon.cache_dir.as_deref()).display());
    EXIT_OK
}

fn check_daemon_status(repo_root: &Path, manifest: &BracesManifest) -> u8 {
    if let Some(client) = DaemonClient::try_connect(repo_root, manifest.daemon.cache_dir.as_deref())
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
    if let Some(client) = DaemonClient::try_connect(repo_root, manifest.daemon.cache_dir.as_deref()) {
        return client.shutdown().map_or(EXIT_ERROR, |()| { println!("[bracesd] stopped"); EXIT_OK });
    }
    println!("[bracesd] not running");
    EXIT_OK
}

fn maybe_write_sarif(report: &ScanReport, sarif_opt: Option<&Path>) -> Result<(), u8> {
    let Some(path) = sarif_opt else { return Ok(()) };
    let sarif = to_sarif_json(report).map_err(|e| { eprintln!("[braces] SARIF error: {e}"); EXIT_ERROR })?;
    if let Some(parent) = path.parent() && !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent).map_err(|_| EXIT_ERROR)?;
    }
    fs::write(path, format!("{sarif}\n")).map_err(|_| EXIT_ERROR)?;
    Ok(())
}

fn print_scan_report(report: &ScanReport, format: OutputFormat) {
    if format == OutputFormat::Json {
        if let Ok(json) = serde_json::to_string_pretty(report) { println!("{json}"); }
        return;
    }
    println!(
        "[braces] scanned {} files in {}ms (cache hits={}, misses={}): findings={}, entropy_files={}, test_files={}",
        report.scanned_files_count, report.duration_ms, report.cache_hits, report.cache_misses, report.findings.len(), report.file_entropy.len(), report.test_assertions.len()
    );
    for f in &report.findings {
        println!("{}:{}:{}: [{}] {}: {}", f.file_path, f.span.start_line, f.span.start_col, f.rule_id, f.fingerprint.symbol_qualname, f.message);
    }
}

fn print_verdict(verdict: &RatchetVerdict, format: OutputFormat) {
    if format == OutputFormat::Json {
        if let Ok(json) = serde_json::to_string_pretty(verdict) { println!("{json}"); }
        return;
    }
    if verdict.passed {
        println!("[braces] check PASS: 0 ratchet violations (scanned findings={}, test_assertions={})", verdict.total_findings, verdict.total_test_assertions);
        return;
    }
    for v in &verdict.violations {
        eprintln!("{}:{}: [{}] {}", v.file_path, v.line, v.rule_id, v.message);
    }
    eprintln!("[braces] check FAIL: {} ratchet violation(s)", verdict.violations.len());
}
