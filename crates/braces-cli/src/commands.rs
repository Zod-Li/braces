use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use braces_ir::{BracesManifest, ScanReport, generate_manifest_json_schema, to_sarif_json};
use braces_ratchet::{
    RatchetBaseline, RatchetVerdict, evaluate_ratchet, init_baseline, tighten_baseline,
};
use braces_syntax::{load_rule_suite, scan_repository, verify_rule_suite};

use crate::{OutputFormat, RatchetAction};

pub const EXIT_OK: u8 = 0;
pub const EXIT_GATE_VIOLATION: u8 = 1;
pub const EXIT_ERROR: u8 = 2;

pub fn load_manifest_and_base(
    repo_root: &Path,
    config_opt: Option<&Path>,
) -> Result<(BracesManifest, PathBuf), String> {
    let cfg_path = config_opt
        .map(Path::to_path_buf)
        .unwrap_or_else(|| repo_root.join("braces.toml"));
    if cfg_path.is_file() {
        let raw = fs::read_to_string(&cfg_path)
            .map_err(|e| format!("failed to read {}: {e}", cfg_path.display()))?;
        let manifest = BracesManifest::parse_toml(&raw)
            .map_err(|e| format!("invalid {}: {e}", cfg_path.display()))?;
        let base_dir = cfg_path.parent().unwrap_or(repo_root).to_path_buf();
        return Ok((manifest, base_dir));
    }
    if config_opt.is_some() {
        return Err(format!("config file not found: {}", cfg_path.display()));
    }
    Ok((BracesManifest::default().resolved(), repo_root.to_path_buf()))
}

pub fn resolve_baseline_path(base_dir: &Path, manifest: &BracesManifest) -> PathBuf {
    let raw = Path::new(&manifest.ratchet.baseline_file);
    if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        base_dir.join(raw)
    }
}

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
    let (manifest, _) = match load_manifest_and_base(repo_root, config_opt) {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("[braces] {msg}");
            return EXIT_ERROR;
        }
    };
    let suite = match load_rule_suite(repo_root, &manifest) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("[braces] failed to load rules: {err}");
            return EXIT_ERROR;
        }
    };
    let report = verify_rule_suite(&suite);
    if report.is_ok() {
        println!(
            "[braces] test-rules PASS: {}/{} rules verified",
            report.passed, report.total_rules
        );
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
) -> u8 {
    let (manifest, _) = match load_manifest_and_base(repo_root, config_opt) {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("[braces] {msg}");
            return EXIT_ERROR;
        }
    };
    let report = match scan_repository(repo_root, &manifest) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("[braces] scan failed: {err}");
            return EXIT_ERROR;
        }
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
) -> u8 {
    let (manifest, base_dir) = match load_manifest_and_base(repo_root, config_opt) {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("[braces] {msg}");
            return EXIT_ERROR;
        }
    };
    if let Err(code) = ensure_rule_tests_pass(repo_root, &manifest) {
        return code;
    }
    let baseline_path = resolve_baseline_path(&base_dir, &manifest);
    let Ok(baseline) = load_or_empty_baseline(&baseline_path) else {
        return EXIT_ERROR;
    };
    let Ok(report) = run_scan_with_error(repo_root, &manifest) else {
        return EXIT_ERROR;
    };
    if let Err(code) = maybe_write_sarif(&report, sarif_opt) {
        return code;
    }
    let verdict = match evaluate_ratchet(&baseline, &report, &manifest.ratchet) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("[braces] ratchet evaluation failed: {err}");
            return EXIT_ERROR;
        }
    };
    print_verdict(&verdict, format);
    if verdict.passed { EXIT_OK } else { EXIT_GATE_VIOLATION }
}

fn ensure_rule_tests_pass(repo_root: &Path, manifest: &BracesManifest) -> Result<(), u8> {
    let suite = load_rule_suite(repo_root, manifest).map_err(|err| {
        eprintln!("[braces] failed to load rules: {err}");
        EXIT_ERROR
    })?;
    let rule_report = verify_rule_suite(&suite);
    if rule_report.is_ok() {
        return Ok(());
    }
    for fail in &rule_report.failures {
        eprintln!("[braces] rule self-test FAIL `{}`: {}", fail.rule_id, fail.reason);
    }
    Err(EXIT_GATE_VIOLATION)
}

fn run_scan_with_error(repo_root: &Path, manifest: &BracesManifest) -> Result<ScanReport, ()> {
    scan_repository(repo_root, manifest).map_err(|err| {
        eprintln!("[braces] scan failed: {err}");
    })
}

pub fn cmd_ratchet(
    action: RatchetAction,
    repo_root: &Path,
    config_opt: Option<&Path>,
) -> u8 {
    let (manifest, base_dir) = match load_manifest_and_base(repo_root, config_opt) {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("[braces] {msg}");
            return EXIT_ERROR;
        }
    };
    let baseline_path = resolve_baseline_path(&base_dir, &manifest);
    match action {
        RatchetAction::Stats => print_baseline_stats(&baseline_path),
        RatchetAction::Init => run_ratchet_init(repo_root, &manifest, &baseline_path),
        RatchetAction::Tighten => run_ratchet_tighten(repo_root, &manifest, &baseline_path),
    }
}

fn load_or_empty_baseline(path: &Path) -> Result<RatchetBaseline, ()> {
    if !path.is_file() {
        return Ok(RatchetBaseline::default());
    }
    RatchetBaseline::load(path).map_err(|err| {
        eprintln!("[braces] failed to load baseline {}: {err}", path.display());
    })
}

fn run_ratchet_init(repo_root: &Path, manifest: &BracesManifest, baseline_path: &Path) -> u8 {
    let report = match scan_repository(repo_root, manifest) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("[braces] scan failed: {err}");
            return EXIT_ERROR;
        }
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

fn run_ratchet_tighten(repo_root: &Path, manifest: &BracesManifest, baseline_path: &Path) -> u8 {
    let old = match load_or_empty_baseline(baseline_path) {
        Ok(b) => b,
        Err(()) => return EXIT_ERROR,
    };
    let report = match scan_repository(repo_root, manifest) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("[braces] scan failed: {err}");
            return EXIT_ERROR;
        }
    };
    let (next, summary) = match tighten_baseline(&old, &report, &manifest.ratchet) {
        Ok(res) => res,
        Err(err) => {
            eprintln!("[braces] tighten refused: {err}");
            return EXIT_GATE_VIOLATION;
        }
    };
    if let Err(err) = next.save(baseline_path) {
        eprintln!("[braces] failed to save tightened baseline: {err}");
        return EXIT_ERROR;
    }
    println!(
        "[braces] tightened `{}`: fingerprints {} -> {}, file_outliers {} -> {}, func_outliers {} -> {}, test_assertions={}",
        baseline_path.display(),
        summary.fingerprints_before,
        summary.fingerprints_after,
        summary.file_outliers_before,
        summary.file_outliers_after,
        summary.func_outliers_before,
        summary.func_outliers_after,
        summary.total_test_assertions
    );
    EXIT_OK
}

fn print_baseline_stats(baseline_path: &Path) -> u8 {
    let Ok(baseline) = load_or_empty_baseline(baseline_path) else {
        return EXIT_ERROR;
    };
    match serde_json::to_string_pretty(&baseline) {
        Ok(json) => {
            println!("{json}");
            EXIT_OK
        }
        Err(err) => {
            eprintln!("[braces] failed to serialize stats: {err}");
            EXIT_ERROR
        }
    }
}

fn maybe_write_sarif(report: &ScanReport, sarif_opt: Option<&Path>) -> Result<(), u8> {
    let Some(path) = sarif_opt else {
        return Ok(());
    };
    let sarif = to_sarif_json(report).map_err(|err| {
        eprintln!("[braces] failed to serialize SARIF 2.1.0: {err}");
        EXIT_ERROR
    })?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            eprintln!("[braces] failed to create SARIF directory: {err}");
            EXIT_ERROR
        })?;
    }
    fs::write(path, format!("{sarif}\n")).map_err(|err| {
        eprintln!("[braces] failed to write SARIF {}: {err}", path.display());
        EXIT_ERROR
    })?;
    Ok(())
}

fn print_scan_report(report: &ScanReport, format: OutputFormat) {
    if format == OutputFormat::Json {
        if let Ok(json) = serde_json::to_string_pretty(report) {
            println!("{json}");
        }
        return;
    }
    println!(
        "[braces] scanned {} files in {}ms: findings={}, entropy_files={}, test_files={}",
        report.scanned_files_count,
        report.duration_ms,
        report.findings.len(),
        report.file_entropy.len(),
        report.test_assertions.len()
    );
    for f in &report.findings {
        println!(
            "{}:{}:{}: [{}] {}: {}",
            f.file_path, f.span.start_line, f.span.start_col, f.rule_id, f.fingerprint.symbol_qualname, f.message
        );
    }
}

fn print_verdict(verdict: &RatchetVerdict, format: OutputFormat) {
    if format == OutputFormat::Json {
        if let Ok(json) = serde_json::to_string_pretty(verdict) {
            println!("{json}");
        }
        return;
    }
    if verdict.passed {
        println!(
            "[braces] check PASS: 0 ratchet violations (scanned findings={}, test_assertions={})",
            verdict.total_findings, verdict.total_test_assertions
        );
        return;
    }
    for v in &verdict.violations {
        eprintln!("{}:{}: [{}] {}", v.file_path, v.line, v.rule_id, v.message);
    }
    eprintln!(
        "[braces] check FAIL: {} ratchet violation(s)",
        verdict.violations.len()
    );
}

pub fn to_exit_code(code: u8) -> ExitCode {
    ExitCode::from(code)
}
