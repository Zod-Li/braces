use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use braces_ir::{BracesManifest, is_polyglot_test_path, normalize_workspace_rel};
use globset::GlobSet;
use serde::{Deserialize, Serialize};
use tempfile::TempDir;

use crate::SandboxError;
use crate::oracle_guard::{extract_failure_actual_values, record_oracle_failures};
use crate::session::resolve_git_dirs;
use crate::watchdog::run_supervised;

const ALLOWED_TEST_FLAGS: &[&str] = &[
    "-q",
    "--quiet",
    "-v",
    "--verbose",
    "--no-header",
    "--tb=short",
    "--tb=line",
    "--tb=no",
    "-x",
    "--exitfirst",
    "--test",
    "--lib",
    "--bins",
    "--exact",
    "--",
    "-k",
    "-run",
];

const BROKER_SKIP_DIRS: &[&str] = &[
    ".git",
    ".braces",
    "target",
    "node_modules",
    ".venv",
    "__pycache__",
    ".mypy_cache",
    ".ruff_cache",
    ".scratch",
];

/// Coarse test-case execution outcome returned to `BlindTester` (zero free-text leakage).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TestOutcomeStatus {
    Passed,
    Failed,
    Skipped,
    TimedOut,
    Error,
}

/// Coarse failure classification returned to `BlindTester` without panic/assertion strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TestFailureKind {
    None,
    Assertion,
    Panic,
    CompileError,
    Timeout,
    RuntimeError,
}

/// Strict zero-leakage test result record exposed to `BlindTester` (`ADR-0009`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredTestCase {
    pub test_id: String,
    pub outcome: TestOutcomeStatus,
    pub kind: TestFailureKind,
}

/// Structured result emitted by the sandboxed [`run_test_broker`].
/// Free-text `stdout` / `stderr` are always empty to prevent assertion-message exfiltration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestBrokerReport {
    pub runner: String,
    pub exit_code: i32,
    pub redacted_frames: usize,
    #[serde(default)]
    pub structured_results: Vec<StructuredTestCase>,
    pub stdout: String,
    pub stderr: String,
}

/// Executes a manifest-whitelisted test runner inside an isolated `$TMPDIR` copy + OS sandbox,
/// records internal failure `actual_value`s for Oracle Diff Correlation, and returns ONLY
/// structured `{ test_id, outcome, kind }` results to `BlindTester` (zero raw stdout/stderr).
pub fn run_test_broker(
    repo_root: &Path,
    manifest: &BracesManifest,
    runner_id: &str,
    extra_args: &[String],
) -> Result<TestBrokerReport, SandboxError> {
    let Some(base_argv) = manifest.sandbox.test_runners.get(runner_id) else {
        let known: Vec<&str> = manifest.sandbox.test_runners.keys().map(String::as_str).collect();
        return Err(SandboxError::Execution(format!(
            "unknown test runner `{runner_id}` (allowed: {})",
            known.join(", ")
        )));
    };
    let Some((program, prefix_args)) = base_argv.split_first() else {
        return Err(SandboxError::EmptyCommand);
    };
    validate_extra_test_args(extra_args)?;

    let temp_ws = TempDir::new()?;
    copy_workspace_for_broker(repo_root, temp_ws.path())?;
    prepare_broker_scratch_dirs(temp_ws.path())?;
    audit_blind_test_sources(temp_ws.path())?;
    let declared_tests = collect_declared_test_names(temp_ws.path(), temp_ws.path());

    let idle = Duration::from_secs(manifest.sandbox.idle_timeout_secs);
    let wall = Duration::from_secs(manifest.sandbox.wall_timeout_secs);
    let is_cargo_test = is_rust_cargo_test_cmd(program, prefix_args);
    let (raw_exit, combined) = if is_cargo_test {
        let spec = BrokerCargoRun {
            repo_root,
            work_dir: temp_ws.path(),
            program,
            prefix_args,
            extra_args,
            idle,
            wall,
        };
        run_two_phase_cargo_test(&spec)?
    } else {
        let mut cmd = build_broker_command(
            repo_root,
            temp_ws.path(),
            program,
            prefix_args,
            extra_args,
        );
        let out = run_supervised(&mut cmd, idle, wall)?;
        (out.exit_code, format!("{}\n{}", out.stdout, out.stderr))
    };

    let oracle_records = extract_failure_actual_values(&combined);
    record_oracle_failures(repo_root, &oracle_records)?;
    let mut structured_results = parse_structured_test_results(runner_id, raw_exit, &combined);
    filter_to_declared_test_ids(&mut structured_results, runner_id, &declared_tests);

    Ok(TestBrokerReport {
        runner: runner_id.to_string(),
        exit_code: i32::from(raw_exit != 0),
        redacted_frames: 0,
        structured_results,
        stdout: String::new(),
        stderr: String::new(),
    })
}

struct BrokerCargoRun<'a> {
    repo_root: &'a Path,
    work_dir: &'a Path,
    program: &'a str,
    prefix_args: &'a [String],
    extra_args: &'a [String],
    idle: Duration,
    wall: Duration,
}

fn is_rust_cargo_test_cmd(program: &str, prefix_args: &[String]) -> bool {
    let leaf = Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(program);
    leaf == "cargo" && prefix_args.first().is_some_and(|a| a == "test")
}

fn run_two_phase_cargo_test(spec: &BrokerCargoRun<'_>) -> Result<(i32, String), SandboxError> {
    let build_args = build_cargo_no_run_args(spec);
    let mut build_cmd = build_broker_command(
        spec.repo_root,
        spec.work_dir,
        spec.program,
        &build_args,
        spec.extra_args,
    );
    let build_out = run_supervised(&mut build_cmd, spec.idle, spec.wall)?;
    if build_out.exit_code != 0 {
        return Ok((
            1,
            format!("could not compile\n{}\n{}", build_out.stdout, build_out.stderr),
        ));
    }
    let bins = parse_cargo_test_executables(&build_out.stdout, spec.work_dir);
    if bins.is_empty() {
        return Ok((1, format!("could not compile\n{}", build_out.stderr)));
    }
    // Phase 2: recursively strip ALL production `src/` dirs across workspace before running test binaries.
    strip_all_workspace_src_dirs(spec.work_dir)?;
    execute_compiled_test_bins(spec, &bins)
}

fn strip_all_workspace_src_dirs(work_dir: &Path) -> Result<(), SandboxError> {
    let mut to_remove = Vec::new();
    collect_src_dirs(work_dir, work_dir, &mut to_remove);
    for dir in to_remove {
        fs::remove_dir_all(&dir)?;
    }
    Ok(())
}

fn collect_src_dirs(root: &Path, dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if BROKER_SKIP_DIRS.contains(&name_s.as_ref()) || name_s == "tests" {
            continue;
        }
        let p = entry.path();
        if name_s == "src" && p != root {
            out.push(p);
        } else {
            collect_src_dirs(root, &p, out);
        }
    }
}

fn build_cargo_no_run_args(spec: &BrokerCargoRun<'_>) -> Vec<String> {
    let mut build_args = spec.prefix_args.to_vec();
    if spec.work_dir.join("Cargo.lock").is_file()
        && !build_args.iter().any(|a| a == "--offline")
    {
        build_args.push("--offline".to_string());
    }
    for flag in ["--no-run", "--message-format=json"] {
        if !build_args.iter().any(|a| a == flag) {
            build_args.push(flag.to_string());
        }
    }
    build_args
}

fn execute_compiled_test_bins(
    spec: &BrokerCargoRun<'_>,
    bins: &[String],
) -> Result<(i32, String), SandboxError> {
    let mut any_failed = false;
    let mut combined = String::new();
    let run_args: Vec<String> = spec
        .extra_args
        .iter()
        .skip_while(|a| a.as_str() != "--")
        .skip(1)
        .cloned()
        .collect();
    for bin in bins {
        let mut cmd = build_broker_command(spec.repo_root, spec.work_dir, bin, &[], &run_args);
        let out = run_supervised(&mut cmd, spec.idle, spec.wall)?;
        if out.exit_code != 0 {
            any_failed = true;
        }
        let _ = writeln!(combined, "{}\n{}", out.stdout, out.stderr);
    }
    Ok((i32::from(any_failed), combined))
}

fn parse_cargo_test_executables(json_lines: &str, work_dir: &Path) -> Vec<String> {
    let target_root = work_dir.join(".target");
    let canon_target = fs::canonicalize(&target_root).unwrap_or(target_root);
    let mut bins = Vec::new();
    for line in json_lines.lines() {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let is_artifact = val.get("reason").and_then(serde_json::Value::as_str)
            == Some("compiler-artifact");
        let is_test = val
            .get("profile")
            .and_then(|p| p.get("test"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        if is_artifact
            && is_test
            && let Some(exe) = val.get("executable").and_then(serde_json::Value::as_str)
            && is_verified_target_binary(Path::new(exe), &canon_target)
            && !bins.contains(&exe.to_string())
        {
            bins.push(exe.to_string());
        }
    }
    bins
}

fn is_verified_target_binary(exe: &Path, canon_target: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(exe) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    fs::canonicalize(exe).is_ok_and(|c| c.starts_with(canon_target))
}

fn audit_blind_test_sources(work_dir: &Path) -> Result<(), SandboxError> {
    walk_audit_test_sources(work_dir, work_dir)
}

fn walk_audit_test_sources(root: &Path, dir: &Path) -> Result<(), SandboxError> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        audit_single_entry(root, &entry)?;
    }
    Ok(())
}

fn audit_single_entry(root: &Path, entry: &fs::DirEntry) -> Result<(), SandboxError> {
    let Ok(ft) = entry.file_type() else {
        return Ok(());
    };
    if ft.is_symlink() {
        return Ok(());
    }
    let path = entry.path();
    if ft.is_dir() {
        let name = entry.file_name();
        if !name
            .to_str()
            .is_some_and(|s| s.starts_with('.') || BROKER_SKIP_DIRS.contains(&s))
        {
            walk_audit_test_sources(root, &path)?;
        }
        return Ok(());
    }
    if ft.is_file()
        && let Ok(rel) = path.strip_prefix(root)
    {
        let rel_s = rel.to_string_lossy().replace('\\', "/");
        if is_polyglot_test_path(&rel_s)
            && let Ok(src) = fs::read_to_string(&path)
            && let Some(hit) = detect_exfil_in_blind_test(&src)
        {
            return Err(SandboxError::Execution(format!(
                "test-broker rejected blind test `{rel_s}`: forbidden production-source read (`{hit}`)"
            )));
        }
    }
    Ok(())
}

fn detect_exfil_in_blind_test(src: &str) -> Option<&'static str> {
    const READ_APIS: &[&str] = &[
        "include_str!",
        "include_bytes!",
        "include!",
        "fs::read_to_string",
        "fs::read",
        "File::open",
        "OpenOptions",
        "open(",
        "readFileSync(",
        "readFile(",
        "os.ReadFile(",
        "os.Open(",
        "read_text(",
        "read_bytes(",
        "//go:embed",
        "#[path",
    ];
    let compact: String = src
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.starts_with("//") || t.starts_with("//go:embed")
        })
        .collect::<Vec<_>>()
        .join(" ");
    let has_target = compact.contains("src/")
        || compact.contains("../")
        || compact.contains("src\\")
        || compact.contains("..\\");
    if !has_target {
        return None;
    }
    READ_APIS.iter().copied().find(|api| compact.contains(api))
}

fn prepare_broker_scratch_dirs(work_dir: &Path) -> Result<(), SandboxError> {
    for sub in [".tmp", ".home", ".target", ".gocache"] {
        fs::create_dir_all(work_dir.join(sub))?;
    }
    Ok(())
}

fn build_broker_command(
    repo_root: &Path,
    work_dir: &Path,
    program: &str,
    prefix_args: &[String],
    extra_args: &[String],
) -> Command {
    let tmp_dir = work_dir.join(".tmp");
    let home_dir = work_dir.join(".home");
    let target_dir = work_dir.join(".target");
    #[cfg(target_os = "macos")]
    let mut cmd = if Path::new("/usr/bin/sandbox-exec").is_file() {
        let profile = compile_broker_sbpl(repo_root, work_dir);
        let mut c = Command::new("/usr/bin/sandbox-exec");
        c.args(["-p", &profile, program]);
        c
    } else {
        Command::new(program)
    };
    #[cfg(not(target_os = "macos"))]
    let mut cmd = {
        let _ = repo_root;
        Command::new(program)
    };
    cmd.env_clear()
        .args(prefix_args)
        .args(extra_args)
        .current_dir(work_dir)
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("BRACES_TEST_BROKER", "1")
        .env("TMPDIR", &tmp_dir)
        .env("HOME", &home_dir)
        .env("GOCACHE", work_dir.join(".gocache"))
        .env("CARGO_TARGET_DIR", &target_dir);
    if let Some(cargo_home) = resolve_host_toolchain_dir("CARGO_HOME", ".cargo") {
        cmd.env("CARGO_HOME", cargo_home);
    }
    if let Some(rustup_home) = resolve_host_toolchain_dir("RUSTUP_HOME", ".rustup") {
        cmd.env("RUSTUP_HOME", rustup_home);
    }
    cmd
}

fn resolve_host_toolchain_dir(env_var: &str, home_subdir: &str) -> Option<std::path::PathBuf> {
    if let Ok(val) = std::env::var(env_var)
        && !val.trim().is_empty()
    {
        return Some(std::path::PathBuf::from(val));
    }
    let home = std::env::var("HOME").ok()?;
    let cand = std::path::PathBuf::from(home).join(home_subdir);
    cand.is_dir().then_some(cand)
}

#[cfg(target_os = "macos")]
fn compile_broker_sbpl(repo_root: &Path, work_dir: &Path) -> String {
    let work_canon = escape_sbpl_path(work_dir);
    let work_raw = work_dir
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let mut deny_reads = Vec::new();
    deny_reads.push(escape_sbpl_path(repo_root));
    if let Some(dirs) = resolve_git_dirs(repo_root) {
        deny_reads.push(escape_sbpl_path(&dirs.git_dir.join("braces")));
        deny_reads.push(escape_sbpl_path(&dirs.common_dir.join("braces")));
    }
    deny_reads.push(escape_sbpl_path(&repo_root.join(".git").join("braces")));
    deny_reads.push(escape_sbpl_path(&repo_root.join(".braces")));
    deny_reads.push(escape_sbpl_path(&std::env::temp_dir().join("braces-views")));
    deny_reads.sort();
    deny_reads.dedup();

    let mut sbpl = format!(
        "(version 1)\n(allow default)\n(deny network*)\n(deny file-write*)\n(allow file-write* (subpath \"{work_canon}\") (subpath \"{work_raw}\") (literal \"/dev/null\") (literal \"/dev/zero\"))\n"
    );
    for blocked in deny_reads {
        let _ = writeln!(sbpl, "(deny file-read* (subpath \"{blocked}\"))");
    }
    sbpl
}

#[cfg(target_os = "macos")]
fn escape_sbpl_path(path: &Path) -> String {
    let resolved = canonicalize_best_effort(path);
    resolved
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace(['\r', '\n'], "")
}

#[cfg(target_os = "macos")]
fn canonicalize_best_effort(path: &Path) -> std::path::PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut suffix = Vec::new();
    let mut cur = path;
    while let Some(name) = cur.file_name() {
        suffix.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if let Ok(canon) = fs::canonicalize(parent) {
            let mut out = canon;
            for seg in suffix.into_iter().rev() {
                out.push(seg);
            }
            return out;
        }
        cur = parent;
    }
    path.to_path_buf()
}

fn copy_workspace_for_broker(src_dir: &Path, dst_dir: &Path) -> Result<(), SandboxError> {
    for entry in fs::read_dir(src_dir)?.flatten() {
        let name = entry.file_name();
        if name
            .to_str()
            .is_some_and(|s| BROKER_SKIP_DIRS.contains(&s))
        {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst_dir.join(&name);
        if ft.is_dir() {
            fs::create_dir_all(&dst_path)?;
            copy_workspace_for_broker(&src_path, &dst_path)?;
        } else if ft.is_file() {
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

fn collect_declared_test_names(root: &Path, dir: &Path) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return names;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            let sub_name = entry.file_name();
            if sub_name
                .to_str()
                .is_some_and(|s| s.starts_with('.') || BROKER_SKIP_DIRS.contains(&s))
            {
                continue;
            }
            names.extend(collect_declared_test_names(root, &path));
        } else if ft.is_file()
            && let Ok(rel) = path.strip_prefix(root)
            && is_polyglot_test_path(&rel.to_string_lossy().replace('\\', "/"))
            && let Ok(src) = fs::read_to_string(&path)
        {
            extract_declared_test_idents(&src, &mut names);
        }
    }
    names
}

fn extract_declared_test_idents(src: &str, out: &mut BTreeSet<String>) {
    for line in src.lines() {
        let trimmed = line.trim();
        for prefix in ["def ", "async def ", "fn ", "pub fn ", "async fn ", "func "] {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                let ident: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !ident.is_empty() {
                    out.insert(ident);
                }
            }
        }
    }
}

fn filter_to_declared_test_ids(
    cases: &mut [StructuredTestCase],
    runner_id: &str,
    declared: &BTreeSet<String>,
) {
    let runner_clean = sanitize_test_id(runner_id);
    for (idx, case) in cases.iter_mut().enumerate() {
        let stripped = strip_parametrize_suffix(&case.test_id);
        let leaf = stripped
            .rsplit("::")
            .next()
            .unwrap_or(&stripped)
            .rsplit('.')
            .next()
            .unwrap_or(&stripped);
        case.test_id = if stripped == runner_clean {
            runner_clean.clone()
        } else if declared.contains(leaf) {
            leaf.to_string()
        } else {
            format!("case#{idx}")
        };
    }
}

fn strip_parametrize_suffix(raw: &str) -> String {
    let without_param = raw.split('[').next().unwrap_or(raw);
    sanitize_test_id(without_param)
}

/// Parses raw test runner output into zero-leakage `{ test_id, outcome, kind }` records
/// with per-test failure classification.
#[must_use]
pub fn parse_structured_test_results(
    runner_id: &str,
    exit_code: i32,
    raw_output: &str,
) -> Vec<StructuredTestCase> {
    let default_kind = classify_failure_kind(raw_output);
    let per_test_kinds = extract_per_test_failure_kinds(raw_output);
    let mut cases = Vec::new();
    for line in raw_output.lines() {
        if let Some(mut case) = parse_structured_line(line.trim(), default_kind) {
            if case.outcome == TestOutcomeStatus::Failed
                && let Some(&k) = per_test_kinds
                    .get(&case.test_id)
                    .or_else(|| {
                        let leaf = case.test_id.rsplit("::").next().unwrap_or(&case.test_id);
                        per_test_kinds.get(leaf)
                    })
            {
                case.kind = k;
            }
            cases.push(case);
        }
    }
    if cases.is_empty() {
        let (outcome, kind) = if exit_code == 0 {
            (TestOutcomeStatus::Passed, TestFailureKind::None)
        } else {
            (TestOutcomeStatus::Failed, default_kind)
        };
        cases.push(StructuredTestCase {
            test_id: sanitize_test_id(runner_id),
            outcome,
            kind,
        });
    }
    cases
}

fn extract_per_test_failure_kinds(
    raw_output: &str,
) -> std::collections::BTreeMap<String, TestFailureKind> {
    let mut map = std::collections::BTreeMap::new();
    let mut current: Option<String> = None;
    let mut buf = String::new();
    for line in raw_output.lines() {
        let trimmed = line.trim();
        if let Some(id) = parse_failure_section_header(trimmed) {
            flush_failure_section(&mut current, &mut buf, &mut map);
            current = Some(id);
            continue;
        }
        if is_failure_section_terminator(trimmed) {
            flush_failure_section(&mut current, &mut buf, &mut map);
            continue;
        }
        if current.is_some() {
            buf.push_str(line);
            buf.push('\n');
        }
    }
    flush_failure_section(&mut current, &mut buf, &mut map);
    map
}

fn parse_failure_section_header(trimmed: &str) -> Option<String> {
    if let Some(rest) = trimmed.strip_prefix("---- ")
        && let Some(id) = rest.strip_suffix(" stdout ----")
    {
        return Some(strip_parametrize_suffix(id.trim()));
    }
    if let Some(rest) = trimmed.strip_prefix("___ ")
        && let Some(id) = rest.strip_suffix(" ___")
    {
        return Some(strip_parametrize_suffix(id.trim()));
    }
    if let Some(rest) = trimmed.strip_prefix("--- FAIL: ") {
        let id = rest.split_whitespace().next()?;
        return Some(strip_parametrize_suffix(id));
    }
    None
}

fn is_failure_section_terminator(trimmed: &str) -> bool {
    trimmed.starts_with("test result:")
        || trimmed.starts_with("failures:")
        || trimmed.starts_with("--- PASS: ")
        || trimmed == "FAIL"
}

fn flush_failure_section(
    current: &mut Option<String>,
    buf: &mut String,
    map: &mut std::collections::BTreeMap<String, TestFailureKind>,
) {
    if let Some(id) = current.take()
        && !buf.trim().is_empty()
    {
        map.insert(id, classify_failure_kind(buf));
    }
    buf.clear();
}

fn parse_structured_line(trimmed: &str, default_kind: TestFailureKind) -> Option<StructuredTestCase> {
    if let Some(rest) = trimmed.strip_prefix("test ") {
        if let Some(id) = rest.strip_suffix(" ... ok") {
            return Some(make_case(id, TestOutcomeStatus::Passed, TestFailureKind::None));
        }
        if let Some(id) = rest.strip_suffix(" ... FAILED") {
            return Some(make_case(id, TestOutcomeStatus::Failed, default_kind));
        }
        if let Some(id) = rest.strip_suffix(" ... ignored") {
            return Some(make_case(id, TestOutcomeStatus::Skipped, TestFailureKind::None));
        }
    }
    if let Some(rest) = trimmed.strip_prefix("PASSED ") {
        let id = rest.split_whitespace().next()?;
        return Some(make_case(id, TestOutcomeStatus::Passed, TestFailureKind::None));
    }
    if let Some(rest) = trimmed.strip_prefix("FAILED ") {
        let id = rest.split_whitespace().next()?;
        return Some(make_case(id, TestOutcomeStatus::Failed, default_kind));
    }
    if let Some(rest) = trimmed.strip_prefix("--- PASS: ") {
        let id = rest.split_whitespace().next()?;
        return Some(make_case(id, TestOutcomeStatus::Passed, TestFailureKind::None));
    }
    if let Some(rest) = trimmed.strip_prefix("--- FAIL: ") {
        let id = rest.split_whitespace().next()?;
        return Some(make_case(id, TestOutcomeStatus::Failed, default_kind));
    }
    None
}

fn make_case(
    raw_id: &str,
    outcome: TestOutcomeStatus,
    kind: TestFailureKind,
) -> StructuredTestCase {
    StructuredTestCase {
        test_id: strip_parametrize_suffix(raw_id),
        outcome,
        kind,
    }
}

fn sanitize_test_id(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '.' | '/' | '-'))
        .take(160)
        .collect();
    if cleaned.is_empty() {
        "test_case".to_string()
    } else {
        cleaned
    }
}

fn classify_failure_kind(raw_output: &str) -> TestFailureKind {
    let lower = raw_output.to_ascii_lowercase();
    if lower.contains("assertionerror")
        || lower.contains("assertion `")
        || lower.contains("assertion failed")
        || lower.contains("assert ")
    {
        return TestFailureKind::Assertion;
    }
    if lower.contains("panicked at") {
        return TestFailureKind::Panic;
    }
    if lower.contains("syntaxerror") || lower.contains("could not compile") {
        return TestFailureKind::CompileError;
    }
    if lower.contains("timed out") || lower.contains("timeout") {
        return TestFailureKind::Timeout;
    }
    TestFailureKind::RuntimeError
}

fn validate_extra_test_args(args: &[String]) -> Result<(), SandboxError> {
    for arg in args {
        if arg.starts_with('-') {
            if !ALLOWED_TEST_FLAGS.contains(&arg.as_str()) {
                return Err(SandboxError::Execution(format!(
                    "test-broker rejected non-whitelisted runner flag `{arg}`"
                )));
            }
            continue;
        }
        if arg.starts_with('/') || arg.contains("..") {
            return Err(SandboxError::Execution(format!(
                "test-broker rejected unsafe path argument `{arg}`"
            )));
        }
    }
    Ok(())
}

/// Projection operator `O_Broker`: folds source code lines from `ProdSource \ PublicSurface`
/// stack frames while preserving `TestSource`, `PublicSurface`, and contract value diffs.
#[must_use]
pub fn redact_private_impl_frames(
    raw: &str,
    repo_root: &Path,
    public_set: &GlobSet,
) -> (String, usize) {
    let root_prefix = format!("{}/", repo_root.to_string_lossy().trim_end_matches('/'));
    let mut out = String::with_capacity(raw.len());
    let mut in_private_frame = false;
    let mut redacted = 0usize;

    for line in raw.lines() {
        if let Some(frame_path) = extract_frame_path(line, &root_prefix) {
            if is_private_prod_frame(&frame_path, public_set) {
                in_private_frame = true;
                redacted += 1;
                let _ = writeln!(out, "[REDACTED ProdImpl frame: {frame_path}]");
                continue;
            }
            in_private_frame = false;
        } else if in_private_frame {
            if is_indented_source_excerpt(line) {
                continue;
            }
            in_private_frame = false;
        }
        out.push_str(line);
        out.push('\n');
    }
    (out, redacted)
}

fn extract_frame_path(line: &str, root_prefix: &str) -> Option<String> {
    let trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix("File \"")
        && let Some((raw_p, _)) = rest.split_once('"')
    {
        return Some(strip_root_prefix(raw_p, root_prefix));
    }
    if let Some((raw_p, rest)) = trimmed.split_once(':')
        && rest.chars().next().is_some_and(|c| c.is_ascii_digit())
        && looks_like_source_file(raw_p)
    {
        return Some(strip_root_prefix(raw_p, root_prefix));
    }
    None
}

fn strip_root_prefix(raw: &str, root_prefix: &str) -> String {
    let stripped = raw.strip_prefix(root_prefix).unwrap_or(raw);
    normalize_workspace_rel(stripped)
}

fn looks_like_source_file(path: &str) -> bool {
    Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| {
            matches!(
                e.to_ascii_lowercase().as_str(),
                "py" | "rs" | "go" | "ts" | "tsx" | "js" | "java" | "kt"
            )
        })
}

fn is_private_prod_frame(rel_path: &str, public_set: &GlobSet) -> bool {
    if !looks_like_source_file(rel_path)
        || is_polyglot_test_path(rel_path)
        || public_set.is_match(rel_path)
    {
        return false;
    }
    !rel_path.starts_with('/') && !rel_path.starts_with("site-packages/")
}

fn is_indented_source_excerpt(line: &str) -> bool {
    line.starts_with("    ") || line.starts_with('\t') || line.trim().starts_with('^')
}
