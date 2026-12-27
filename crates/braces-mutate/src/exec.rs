use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use braces_db::{CacheTelemetry, SlotCache};
use braces_ir::{DaemonConfig, IgnoreMatcher, MutationConfig, read_bounded_regular_file};
use braces_sandbox::run_supervised;
use braces_syntax::is_test_path;
use tempfile::TempDir;

use crate::MutateError;
use crate::diff_scope::{ScopedDiffBundle, build_production_diff_bundle};
use crate::ingest::{IngestOptions, MutationReport, evaluate_mutation_report_with_skips};
use crate::skip_audit::{
    AuditedSkipContext, load_repo_waivers_opt, load_require_waiver_ids_flag, today_iso_date_utc,
};

const MUTATE_CACHE_SLOT_ID: &str = "braces-mutate-v4";
const MAX_REPORT_BYTES: u64 = 32 * 1024 * 1024;
const MAX_STREAM_HASH_BYTES: u64 = 16 * 1024 * 1024;
const CONFIG_FINGERPRINT_NAMES: &[&str] = &[
    "Cargo.toml", "Cargo.lock", "mutants.toml", ".cargo/mutants.toml",
    "config/braces_waivers.toml", "package.json", "pyproject.toml", "pom.xml",
    "build.gradle", "build.gradle.kts", "stryker.config.json", "stryker.config.mjs",
    "stryker.config.cjs", "stryker.config.js", "mutmut_config.py",
];

/// Execution context for running a diff-scoped external mutation gate.
pub struct MutationExecCtx<'a> {
    pub repo_root: &'a Path,
    pub cfg: &'a MutationConfig,
    pub daemon: &'a DaemonConfig,
    pub ignores: &'a [String],
    pub sources_merkle: &'a str,
    pub explicit_diff: Option<&'a Path>,
    pub base_ref: Option<&'a str>,
    pub use_cache: bool,
}

/// Runs the configured external mutation command against the scoped production diff with
/// sanitized `PATH`, process-group supervision, `SlotCache` pass caching, and fail-closed ingestion.
pub fn run_external_mutation_gate(ctx: &MutationExecCtx<'_>) -> Result<MutationReport, MutateError> {
    let bundle = build_production_diff_bundle(
        ctx.repo_root,
        ctx.ignores,
        ctx.explicit_diff,
        ctx.base_ref,
    )?;
    if !bundle.has_any_mutable_ast {
        return Ok(skipped_report());
    }
    if ctx.cfg.command.is_empty() {
        return Err(MutateError::MissingCommand);
    }

    let safe_path = sanitize_path_env();
    let bin_path = resolve_safe_executable(&ctx.cfg.command[0], &safe_path)?;
    let bin_blake3 = hash_effective_binaries(&bin_path, &ctx.cfg.command, &safe_path)?;
    let extra_merkle = compute_test_and_config_merkle(ctx.repo_root, ctx.ignores);
    let today_iso = today_iso_date_utc();
    let cache = open_cache(ctx);
    let merkle_key =
        compute_mutation_merkle_key(ctx, &bundle, &bin_blake3, &extra_merkle, &today_iso);

    if let Some(c) = cache.as_ref()
        && c.check_toolchain_pass(MUTATE_CACHE_SLOT_ID, &merkle_key)
    {
        return Ok(cached_pass_report());
    }

    let temp = TempDir::new()?;
    let diff_path = temp.path().join("changes.diff");
    let out_dir = temp.path().join("out");
    fs::create_dir_all(&out_dir)?;
    fs::write(&diff_path, &bundle.unified_diff)?;

    let env = ResolvedExecEnv {
        bin_path: &bin_path,
        safe_path: &safe_path,
        diff_path: &diff_path,
        out_dir: &out_dir,
    };
    let report = invoke_and_ingest(ctx, &bundle, &env)?;
    if report.passed
        && let Some(c) = cache.as_ref()
    {
        let mut tel = CacheTelemetry::default();
        c.try_record_toolchain_pass(MUTATE_CACHE_SLOT_ID, &merkle_key, &mut tel);
    }
    Ok(report)
}

struct ResolvedExecEnv<'a> {
    bin_path: &'a Path,
    safe_path: &'a str,
    diff_path: &'a Path,
    out_dir: &'a Path,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    mtime: SystemTime,
    len: u64,
}

fn invoke_and_ingest(
    ctx: &MutationExecCtx<'_>,
    bundle: &ScopedDiffBundle,
    env: &ResolvedExecEnv<'_>,
) -> Result<MutationReport, MutateError> {
    let diff_str = env.diff_path.to_string_lossy();
    let out_str = env.out_dir.to_string_lossy();
    let static_target = resolve_configured_report_path(
        ctx.repo_root,
        &ctx.cfg.report_path,
        &diff_str,
        &out_str,
    );
    let pre_stamp = static_target.as_deref().and_then(file_stamp);
    let mut cmd = build_mutation_command(ctx, bundle, env, &diff_str, &out_str);

    let output = run_supervised(
        &mut cmd,
        Duration::from_secs(ctx.cfg.idle_timeout_secs),
        Duration::from_secs(ctx.cfg.timeout_secs),
    )?;
    if !is_allowed_mutation_exit_code(output.exit_code) {
        return Err(MutateError::CommandFailed {
            code: output.exit_code,
            stderr: summarize_stderr(&output.stderr, &output.stdout),
        });
    }

    let Some(path) = locate_fresh_report_file(static_target.as_deref(), pre_stamp, env.out_dir)
    else {
        return Err(missing_report_error(ctx, env.out_dir, &output));
    };

    let raw = read_bounded_regular_file(&path, MAX_REPORT_BYTES, "mutation report")
        .map_err(|e| MutateError::ReportParse(e.to_string()))?;
    let opts = IngestOptions {
        format: ctx.cfg.report_format,
        min_kill_ratio: ctx.cfg.min_kill_ratio,
        hunks: &bundle.hunks,
        require_non_empty_on_mutable_diff: true,
    };
    let waivers = load_repo_waivers_opt(ctx.repo_root)?;
    let today_iso = today_iso_date_utc();
    let require_waiver_ids = load_require_waiver_ids_flag(ctx.repo_root);
    let skip_ctx = AuditedSkipContext {
        repo_root: ctx.repo_root,
        waivers: waivers.as_ref(),
        today_iso: &today_iso,
        require_waiver_ids,
    };
    evaluate_mutation_report_with_skips(&raw, &opts, &skip_ctx)
}

/// Appends native diff-scoping CLI flags for known external mutation runners
/// (`cargo-mutants --in-diff`, Stryker `--mutate`, PIT `scmMutationCoverage`, `mutmut`).
pub fn augment_native_in_diff_args(
    program: &str,
    args: &mut Vec<String>,
    diff_str: &str,
    changed_files: &[String],
) {
    let prog_leaf = Path::new(program)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(program)
        .to_ascii_lowercase();
    if is_cargo_mutants_cmd(&prog_leaf, args) {
        if !has_cli_flag(args, "--in-diff") {
            args.push("--in-diff".to_string());
            args.push(diff_str.to_string());
        }
        return;
    }
    augment_polyglot_in_diff_args(&prog_leaf, args, changed_files);
}

fn is_cargo_mutants_cmd(prog_leaf: &str, args: &[String]) -> bool {
    prog_leaf == "cargo-mutants"
        || (prog_leaf == "cargo" && args.first().is_some_and(|a| a == "mutants"))
}

fn has_cli_flag(args: &[String], flag: &str) -> bool {
    let prefix = format!("{flag}=");
    args.iter().any(|a| a == flag || a.starts_with(&prefix))
}

fn augment_polyglot_in_diff_args(prog_leaf: &str, args: &mut Vec<String>, changed_files: &[String]) {
    if is_stryker_cmd(prog_leaf, args) {
        if !changed_files.is_empty() && !has_cli_flag(args, "--mutate") {
            args.push("--mutate".to_string());
            args.push(changed_files.join(","));
        }
        return;
    }
    if is_pitest_cmd(prog_leaf, args) {
        if !args.iter().any(|a| a.contains("scmMutationCoverage")) {
            args.push("-DscmMutationCoverage=true".to_string());
        }
        return;
    }
    if prog_leaf == "mutmut" && !changed_files.is_empty() && !has_cli_flag(args, "--paths-to-mutate")
    {
        args.push(format!("--paths-to-mutate={}", changed_files.join(",")));
    }
}

fn is_stryker_cmd(prog_leaf: &str, args: &[String]) -> bool {
    prog_leaf.contains("stryker") || args.iter().any(|a| a.to_ascii_lowercase().contains("stryker"))
}

fn is_pitest_cmd(prog_leaf: &str, args: &[String]) -> bool {
    matches!(prog_leaf, "mvn" | "mvnw" | "gradle" | "gradlew")
        && args.iter().any(|a| a.to_ascii_lowercase().contains("pitest"))
}

fn build_mutation_command(
    ctx: &MutationExecCtx<'_>,
    bundle: &ScopedDiffBundle,
    env: &ResolvedExecEnv<'_>,
    diff_str: &str,
    out_str: &str,
) -> Command {
    let changed_files: Vec<String> = bundle.hunks.iter().map(|h| h.file_path.clone()).collect();
    let changed_csv = changed_files.join(",");
    let mut args: Vec<String> = ctx.cfg.command[1..]
        .iter()
        .map(|a| expand_placeholders(a, diff_str, out_str, &changed_csv))
        .collect();
    augment_native_in_diff_args(&ctx.cfg.command[0], &mut args, diff_str, &changed_files);
    let mut cmd = Command::new(env.bin_path);
    cmd.args(&args)
        .current_dir(ctx.repo_root)
        .env("PATH", env.safe_path)
        .env("BRACES_MUTATE_DIFF_FILE", diff_str)
        .env("BRACES_MUTATE_OUT_DIR", out_str)
        .env("BRACES_MUTATE_CHANGED_FILES", &changed_csv);
    cmd
}

fn missing_report_error(
    ctx: &MutationExecCtx<'_>,
    out_dir: &Path,
    output: &braces_sandbox::SupervisedOutput,
) -> MutateError {
    if output.exit_code != 0 {
        return MutateError::CommandFailed {
            code: output.exit_code,
            stderr: summarize_stderr(&output.stderr, &output.stdout),
        };
    }
    MutateError::ReportNotFound(format!(
        "no fresh report found at configured path `{}` or under `{}`",
        ctx.cfg.report_path,
        out_dir.display()
    ))
}

const fn is_allowed_mutation_exit_code(code: i32) -> bool {
    matches!(code, 0 | 2 | 3)
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    let mtime = meta.modified().ok()?;
    Some(FileStamp {
        mtime,
        len: meta.len(),
    })
}

fn expand_placeholders(template: &str, diff_str: &str, out_str: &str, changed_csv: &str) -> String {
    template
        .replace("{diff_file}", diff_str)
        .replace("{out_dir}", out_str)
        .replace("{changed_files}", changed_csv)
}

fn resolve_configured_report_path(
    repo_root: &Path,
    configured_path: &str,
    diff_str: &str,
    out_str: &str,
) -> Option<PathBuf> {
    let trimmed = configured_path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let expanded = expand_placeholders(trimmed, diff_str, out_str, "");
    let p = PathBuf::from(&expanded);
    Some(if p.is_absolute() { p } else { repo_root.join(p) })
}

fn locate_fresh_report_file(
    static_target: Option<&Path>,
    pre_stamp: Option<FileStamp>,
    out_dir: &Path,
) -> Option<PathBuf> {
    if let Some(target) = static_target
        && fs::symlink_metadata(target).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
    {
        let post_stamp = file_stamp(target);
        if pre_stamp.is_none() || post_stamp != pre_stamp {
            return Some(target.to_path_buf());
        }
    }
    let candidates = [
        out_dir.join("mutants.out").join("outcomes.json"),
        out_dir.join("outcomes.json"),
        out_dir.join("mutation.json"),
        out_dir.join("mutations.xml"),
        out_dir.join("report.jsonl"),
    ];
    candidates.into_iter().find(|p| {
        fs::symlink_metadata(p).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
    })
}

fn sanitize_path_env() -> String {
    let raw = std::env::var_os("PATH").unwrap_or_default();
    let safe_entries: Vec<PathBuf> = std::env::split_paths(&raw)
        .filter(|dir| !is_unsafe_path_dir(dir))
        .collect();
    std::env::join_paths(safe_entries)
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default()
}

const UNSAFE_TMP_PREFIXES: &[&str] = &["/tmp", "/var/tmp", "/private/tmp", "/dev/shm"];

fn is_unsafe_path_dir(dir: &Path) -> bool {
    if !dir.is_absolute() {
        return true;
    }
    let s = dir.to_string_lossy();
    let trimmed = s.trim();
    if trimmed.is_empty()
        || UNSAFE_TMP_PREFIXES
            .iter()
            .any(|p| trimmed == *p || trimmed.starts_with(&format!("{p}/")))
    {
        return true;
    }
    is_world_writable_dir(dir)
}

#[cfg(unix)]
fn is_world_writable_dir(dir: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(dir).is_ok_and(|m| (m.permissions().mode() & 0o002) != 0)
}

#[cfg(not(unix))]
fn is_world_writable_dir(_dir: &Path) -> bool {
    false
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

fn resolve_safe_executable(program: &str, safe_path: &str) -> Result<PathBuf, MutateError> {
    let candidate = Path::new(program);
    let resolved = if candidate.is_absolute() {
        if !is_executable_file(candidate) {
            return Err(MutateError::UnsafeExecutable(format!(
                "configured executable missing or not executable: `{}`",
                candidate.display()
            )));
        }
        candidate.to_path_buf()
    } else if program.contains('/') || program.contains('\\') {
        return Err(MutateError::UnsafeExecutable(format!(
            "refusing relative executable path `{program}`; use absolute path or command on PATH"
        )));
    } else {
        std::env::split_paths(safe_path)
            .map(|dir| dir.join(program))
            .find(|p| is_executable_file(p))
            .ok_or_else(|| {
                MutateError::UnsafeExecutable(format!(
                    "executable `{program}` not found on sanitized PATH"
                ))
            })?
    };
    let canon = fs::canonicalize(&resolved).map_err(|err| {
        MutateError::UnsafeExecutable(format!(
            "failed to canonicalize executable `{}`: {err}",
            resolved.display()
        ))
    })?;
    if canon.parent().is_some_and(is_unsafe_path_dir) {
        return Err(MutateError::UnsafeExecutable(format!(
            "refusing to execute binary inside unsafe/world-writable dir: `{}`",
            canon.display()
        )));
    }
    Ok(canon)
}

fn hash_effective_binaries(
    bin_path: &Path,
    command: &[String],
    safe_path: &str,
) -> Result<String, MutateError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&fs::read(bin_path)?);
    if bin_path.file_name().is_some_and(|n| n == "cargo")
        && let Some(sub) = command.get(1)
        && !sub.starts_with('-')
    {
        let sub_bin = format!("cargo-{sub}");
        if let Ok(resolved_sub) = resolve_safe_executable(&sub_bin, safe_path)
            && let Ok(bytes) = fs::read(resolved_sub)
        {
            hasher.update(b"\0cargo-subcmd\0");
            hasher.update(&bytes);
        }
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn compute_test_and_config_merkle(repo_root: &Path, ignores: &[String]) -> String {
    let matcher = IgnoreMatcher::compile_lossy(ignores);
    let mut rel_paths: BTreeSet<String> = BTreeSet::new();
    for rel in CONFIG_FINGERPRINT_NAMES {
        let abs = repo_root.join(rel);
        if fs::symlink_metadata(&abs).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink()) {
            rel_paths.insert((*rel).to_string());
        }
    }
    collect_test_files_for_merkle(repo_root, repo_root, &matcher, &mut rel_paths);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"braces:mutate-aux:v2\0");
    for rel in rel_paths {
        let abs = repo_root.join(&rel);
        if let Some(digest) = hash_regular_file_streaming(&abs) {
            hasher.update(rel.as_bytes());
            hasher.update(b"\0");
            hasher.update(digest.as_bytes());
            hasher.update(b"\0");
        }
    }
    hasher.finalize().to_hex().to_string()
}

fn hash_regular_file_streaming(path: &Path) -> Option<blake3::Hash> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut hasher = blake3::Hasher::new();
    let _ = hasher.update_reader(&mut file.take(MAX_STREAM_HASH_BYTES)).ok()?;
    Some(hasher.finalize())
}

fn collect_test_files_for_merkle(
    root: &Path,
    dir: &Path,
    matcher: &IgnoreMatcher,
    out: &mut BTreeSet<String>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let norm = rel.to_string_lossy().replace('\\', "/");
        if should_skip_walk_entry(&norm, matcher) {
            continue;
        }
        if ft.is_dir() {
            collect_test_files_for_merkle(root, &path, matcher, out);
        } else if ft.is_file() && is_test_path(&norm) {
            out.insert(norm);
        }
    }
}

fn should_skip_walk_entry(norm: &str, matcher: &IgnoreMatcher) -> bool {
    norm == ".git"
        || norm == "target"
        || norm == "node_modules"
        || norm == ".braces"
        || norm.starts_with(".git/")
        || norm.starts_with("target/")
        || norm.starts_with("node_modules/")
        || matcher.is_ignored(norm)
}

fn compute_mutation_merkle_key(
    ctx: &MutationExecCtx<'_>,
    bundle: &ScopedDiffBundle,
    bin_blake3: &str,
    extra_merkle: &str,
    today_iso: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"braces:mutate-pass:v4\0");
    for arg in &ctx.cfg.command {
        hasher.update(arg.as_bytes());
        hasher.update(b"\x1f");
    }
    hasher.update(b"\0");
    hasher.update(ctx.cfg.report_path.as_bytes());
    hasher.update(b"\0");
    hasher.update(format!("{:?}", ctx.cfg.report_format).as_bytes());
    hasher.update(b"\0");
    hasher.update(bin_blake3.as_bytes());
    hasher.update(b"\0");
    hasher.update(bundle.diff_blake3.as_bytes());
    hasher.update(b"\0");
    hasher.update(ctx.sources_merkle.as_bytes());
    hasher.update(b"\0");
    hasher.update(extra_merkle.as_bytes());
    hasher.update(b"\0");
    hasher.update(today_iso.as_bytes());
    hasher.update(b"\0");
    hasher.update(&ctx.cfg.min_kill_ratio.to_bits().to_le_bytes());
    hasher.finalize().to_hex().to_string()
}

fn open_cache(ctx: &MutationExecCtx<'_>) -> Option<SlotCache> {
    if !ctx.use_cache || !ctx.daemon.enabled {
        return None;
    }
    Some(SlotCache::open_lossy(
        ctx.repo_root,
        ctx.daemon.cache_dir.as_deref(),
    ))
}

fn summarize_stderr(stderr: &str, stdout: &str) -> String {
    let src = if stderr.trim().is_empty() { stdout } else { stderr };
    src.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(6)
        .collect::<Vec<_>>()
        .join(" | ")
}

fn skipped_report() -> MutationReport {
    MutationReport {
        skipped_no_mutable_ast: true,
        cache_hit: false,
        total_viable: 0,
        killed: 0,
        survived: 0,
        no_coverage: 0,
        timed_out: 0,
        suppressed: 0,
        waived_skips: 0,
        unviable: 0,
        kill_ratio: 1.0,
        passed: true,
        outcomes: Vec::new(),
    }
}

fn cached_pass_report() -> MutationReport {
    MutationReport {
        skipped_no_mutable_ast: false,
        cache_hit: true,
        total_viable: 0,
        killed: 0,
        survived: 0,
        no_coverage: 0,
        timed_out: 0,
        suppressed: 0,
        waived_skips: 0,
        unviable: 0,
        kill_ratio: 1.0,
        passed: true,
        outcomes: Vec::new(),
    }
}
