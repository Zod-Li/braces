use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ast_grep_core::tree_sitter::LanguageExt;
use braces_ir::{BracesManifest, Principal, ProfileKind, normalize_workspace_rel};
use braces_sandbox::run_supervised;
use braces_syntax::{
    BracesLang, CodemodApplyReport, CodemodFileEdit, CodemodPlan, CodemodRejection,
    write_plan_to_overlay,
};

use crate::cli_args::{CodemodTxModeArg, OutputFormat};

static OVERLAY_SEQ: AtomicU64 = AtomicU64::new(1);
const MAX_VERIFY_PRUNE_ITERS: usize = 8;
const VERIFY_CMD_TIMEOUT: Duration = Duration::from_secs(120);
const OVERLAY_SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".venv",
    "__pycache__",
    ".mypy_cache",
    ".ruff_cache",
    ".scratch",
    "dist",
    "build",
];

pub(crate) fn next_temp_seq() -> u64 {
    OVERLAY_SEQ.fetch_add(1, Ordering::Relaxed)
}

pub(crate) fn reject_all_remaining(plan: &mut CodemodPlan, reason: &str) {
    for edit in plan.edits.drain(..) {
        plan.rejections.push(CodemodRejection {
            file_path: edit.file_path,
            reason: reason.to_string(),
        });
    }
}

pub(crate) fn verify_plan_in_overlay(
    repo_root: &Path,
    tx_mode: CodemodTxModeArg,
    verify_cmd: Option<&str>,
    plan: &mut CodemodPlan,
) -> Result<(), String> {
    let overlay_root = allocate_overlay_dir()?;
    let res = verify_plan_in_overlay_inner(repo_root, &overlay_root, tx_mode, verify_cmd, plan);
    let _ = fs::remove_dir_all(&overlay_root);
    res
}

fn verify_plan_in_overlay_inner(
    repo_root: &Path,
    overlay_root: &Path,
    tx_mode: CodemodTxModeArg,
    verify_cmd: Option<&str>,
    plan: &mut CodemodPlan,
) -> Result<(), String> {
    copy_workspace_to_overlay(repo_root, overlay_root)?;
    write_plan_to_overlay(overlay_root, plan).map_err(|e| format!("overlay write: {e}"))?;

    let syntax_failing = collect_tree_sitter_syntax_failures(&plan.edits);
    if !syntax_failing.is_empty() {
        if tx_mode == CodemodTxModeArg::Atomic {
            reject_all_remaining(
                plan,
                "atomic verification failed: rewritten source has Tree-sitter syntax errors",
            );
            return Ok(());
        }
        revert_failing_in_overlay(
            overlay_root,
            plan,
            &syntax_failing,
            "rewritten source has Tree-sitter syntax errors",
        )?;
    }

    run_overlay_verify_loop(overlay_root, tx_mode, verify_cmd, plan)
}

fn collect_tree_sitter_syntax_failures(edits: &[CodemodFileEdit]) -> BTreeSet<String> {
    let mut failing = BTreeSet::new();
    for edit in edits {
        let Some(lang) = BracesLang::from_extension(Path::new(&edit.file_path)) else {
            continue;
        };
        let ast = lang.ast_grep(&edit.rewritten_source);
        if ast.root().dfs().any(|n| n.is_error() || n.is_missing()) {
            failing.insert(edit.file_path.clone());
        }
    }
    failing
}

fn run_overlay_verify_loop(
    overlay_root: &Path,
    tx_mode: CodemodTxModeArg,
    verify_cmd: Option<&str>,
    plan: &mut CodemodPlan,
) -> Result<(), String> {
    for _ in 0..MAX_VERIFY_PRUNE_ITERS {
        if plan.edits.is_empty() {
            return Ok(());
        }
        let Some((ok, output)) = run_overlay_verifier(overlay_root, verify_cmd, &plan.edits)? else {
            return Ok(());
        };
        if ok {
            return Ok(());
        }
        if tx_mode == CodemodTxModeArg::Atomic {
            reject_all_remaining(
                plan,
                &format!("atomic verification failed: {}", first_line(&output)),
            );
            return Ok(());
        }
        let failing = extract_failing_edited_paths(&output, overlay_root, &plan.edits);
        if failing.is_empty() {
            reject_all_remaining(
                plan,
                &format!(
                    "verification failed without attributable file path: {}",
                    first_line(&output)
                ),
            );
            return Ok(());
        }
        revert_failing_in_overlay(overlay_root, plan, &failing, &output)?;
    }
    reject_all_remaining(plan, "exceeded max partial-verified compiler pruning iterations");
    Ok(())
}

fn revert_failing_in_overlay(
    overlay_root: &Path,
    plan: &mut CodemodPlan,
    failing: &BTreeSet<String>,
    output: &str,
) -> Result<(), String> {
    let summary = first_line(output);
    let mut kept = Vec::with_capacity(plan.edits.len());
    for edit in plan.edits.drain(..) {
        if failing.contains(&edit.file_path) {
            let dst = overlay_root.join(&edit.file_path);
            fs::write(&dst, &edit.original_source)
                .map_err(|e| format!("failed to revert {} in overlay: {e}", edit.file_path))?;
            plan.rejections.push(CodemodRejection {
                file_path: edit.file_path,
                reason: format!("compiler verification failed: {summary}"),
            });
        } else {
            kept.push(edit);
        }
    }
    plan.edits = kept;
    Ok(())
}

fn run_overlay_verifier(
    overlay_root: &Path,
    verify_cmd: Option<&str>,
    edits: &[CodemodFileEdit],
) -> Result<Option<(bool, String)>, String> {
    if let Some(raw_cmd) = verify_cmd {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", raw_cmd]).current_dir(overlay_root);
        let out = run_supervised(&mut cmd, VERIFY_CMD_TIMEOUT, VERIFY_CMD_TIMEOUT)
            .map_err(|e| format!("failed to run --verify-cmd: {e}"))?;
        let combined = format!("{}\n{}", out.stdout, out.stderr);
        return Ok(Some((out.exit_code == 0, combined)));
    }
    let mut results = Vec::new();
    let has_rs = edits.iter().any(|e| has_ext(&e.file_path, &["rs"]));
    let has_go = edits.iter().any(|e| has_ext(&e.file_path, &["go"]));
    if has_rs && overlay_root.join("Cargo.toml").is_file() {
        results.push(run_probe_verifier(
            overlay_root,
            "cargo",
            &["check", "--workspace", "--all-targets", "--message-format=json"],
        )?);
    }
    if has_go && overlay_root.join("go.mod").is_file() {
        results.push(run_probe_verifier(overlay_root, "go", &["vet", "./..."])?);
    }
    if let Some(res) = try_ts_verifier(overlay_root, edits)? {
        results.push(res);
    }
    if let Some(res) = try_jvm_verifier(overlay_root, edits)? {
        results.push(res);
    }
    let py_files: Vec<String> = edits
        .iter()
        .filter(|e| has_ext(&e.file_path, &["py"]))
        .map(|e| e.file_path.clone())
        .collect();
    if !py_files.is_empty() {
        results.push(run_py_compile_verifier(overlay_root, &py_files)?);
    }
    if results.is_empty() {
        return Ok(None);
    }
    let all_ok = results.iter().all(|(ok, _)| *ok);
    let merged = results
        .into_iter()
        .filter_map(|(ok, msg)| (!ok).then_some(msg))
        .collect::<Vec<_>>()
        .join("\n");
    Ok(Some((all_ok, merged)))
}

fn has_ext(path: &str, exts: &[&str]) -> bool {
    Path::new(path)
        .extension()
        .and_then(|x| x.to_str())
        .is_some_and(|x| exts.iter().any(|e| x.eq_ignore_ascii_case(e)))
}

fn try_ts_verifier(
    overlay_root: &Path,
    edits: &[CodemodFileEdit],
) -> Result<Option<(bool, String)>, String> {
    let has_ts = edits.iter().any(|e| has_ext(&e.file_path, &["ts", "tsx"]));
    if !has_ts || !overlay_root.join("tsconfig.json").is_file() {
        return Ok(None);
    }
    let local_tsc = overlay_root.join("node_modules/.bin/tsc");
    let prog = if local_tsc.is_file() {
        local_tsc.to_string_lossy().to_string()
    } else {
        "tsc".to_string()
    };
    run_probe_verifier(overlay_root, &prog, &["--noEmit"]).map(Some)
}

fn try_jvm_verifier(
    overlay_root: &Path,
    edits: &[CodemodFileEdit],
) -> Result<Option<(bool, String)>, String> {
    let has_jvm = edits.iter().any(|e| has_ext(&e.file_path, &["java", "kt"]));
    if !has_jvm {
        return Ok(None);
    }
    if overlay_root.join("pom.xml").is_file() {
        return run_probe_verifier(
            overlay_root,
            "mvn",
            &["-q", "-DskipTests", "test-compile"],
        )
        .map(Some);
    }
    if overlay_root.join("build.gradle").is_file() || overlay_root.join("build.gradle.kts").is_file()
    {
        return run_probe_verifier(overlay_root, "gradle", &["-q", "testClasses"]).map(Some);
    }
    let java_files: Vec<String> = edits
        .iter()
        .filter(|e| has_ext(&e.file_path, &["java"]))
        .map(|e| e.file_path.clone())
        .collect();
    if java_files.is_empty() {
        return Ok(None);
    }
    if let Some(bad) = java_files.iter().find(|f| f.starts_with('@') || f.starts_with('-')) {
        return Err(format!("refusing unsafe javac argument filename `{bad}`"));
    }
    let out_dir = overlay_root.join(format!(".braces-javac-{}", next_temp_seq()));
    fs::create_dir(&out_dir).map_err(|e| format!("failed to create javac output dir: {e}"))?;
    let mut cmd = Command::new("javac");
    cmd.arg("-d")
        .arg(&out_dir)
        .args(&java_files)
        .current_dir(overlay_root);
    let out = run_supervised(&mut cmd, VERIFY_CMD_TIMEOUT, VERIFY_CMD_TIMEOUT)
        .map_err(|e| format!("required verifier `javac` is unavailable: {e}"))?;
    let _ = fs::remove_dir_all(&out_dir);
    Ok(Some((out.exit_code == 0, format!("{}\n{}", out.stdout, out.stderr))))
}

fn run_probe_verifier(
    overlay_root: &Path,
    prog: &str,
    args: &[&str],
) -> Result<(bool, String), String> {
    let mut cmd = Command::new(prog);
    cmd.args(args).current_dir(overlay_root);
    let out = run_supervised(&mut cmd, VERIFY_CMD_TIMEOUT, VERIFY_CMD_TIMEOUT)
        .map_err(|e| format!("required verifier `{prog}` is unavailable: {e}"))?;
    let combined = format!("{}\n{}", out.stdout, out.stderr);
    Ok((out.exit_code == 0, combined))
}

fn run_py_compile_verifier(
    overlay_root: &Path,
    py_files: &[String],
) -> Result<(bool, String), String> {
    let mut cmd = Command::new("python3");
    cmd.args(["-m", "py_compile", "--"])
        .args(py_files)
        .current_dir(overlay_root);
    let out = run_supervised(&mut cmd, VERIFY_CMD_TIMEOUT, VERIFY_CMD_TIMEOUT)
        .map_err(|e| format!("required verifier `python3` is unavailable: {e}"))?;
    let combined = format!("{}\n{}", out.stdout, out.stderr);
    Ok((out.exit_code == 0, combined))
}

fn extract_failing_edited_paths(
    output: &str,
    overlay_root: &Path,
    edits: &[CodemodFileEdit],
) -> BTreeSet<String> {
    let edited_set: BTreeSet<&str> = edits.iter().map(|e| e.file_path.as_str()).collect();
    let overlay_prefixes = collect_overlay_prefixes(overlay_root);
    let mut failing = BTreeSet::new();
    for line in output.lines() {
        extract_cargo_json_error_paths(line, &edited_set, &mut failing);
        extract_boundary_matched_paths(line, &overlay_prefixes, &edited_set, &mut failing);
    }
    failing
}

fn collect_overlay_prefixes(overlay_root: &Path) -> Vec<String> {
    let mut prefixes = Vec::new();
    let raw = normalize_workspace_rel(&overlay_root.to_string_lossy());
    prefixes.push(format!("{}/", raw.trim_end_matches('/')));
    if let Ok(canon) = fs::canonicalize(overlay_root) {
        let norm = normalize_workspace_rel(&canon.to_string_lossy());
        let with_slash = format!("{}/", norm.trim_end_matches('/'));
        if !prefixes.contains(&with_slash) {
            prefixes.push(with_slash);
        }
    }
    prefixes
}

fn extract_boundary_matched_paths(
    line: &str,
    overlay_prefixes: &[String],
    edited_set: &BTreeSet<&str>,
    failing: &mut BTreeSet<String>,
) {
    for raw_tok in line.split_whitespace() {
        let trimmed = raw_tok.trim_matches(|c: char| {
            matches!(c, '"' | '\'' | '`' | '(' | ')' | '[' | ']' | ',' | ';')
        });
        if trimmed.is_empty() {
            continue;
        }
        let path_part = trimmed.split([':', '(']).next().unwrap_or(trimmed);
        let norm = normalize_candidate_path(path_part, overlay_prefixes);
        if edited_set.contains(norm.as_str()) {
            failing.insert(norm);
        }
    }
}

fn normalize_candidate_path(raw: &str, overlay_prefixes: &[String]) -> String {
    let mut norm = normalize_workspace_rel(raw);
    for prefix in overlay_prefixes {
        if let Some(stripped) = norm.strip_prefix(prefix.as_str()) {
            norm = stripped.to_string();
            break;
        }
    }
    norm.trim_start_matches("./").to_string()
}

fn extract_cargo_json_error_paths(
    line: &str,
    edited_set: &BTreeSet<&str>,
    failing: &mut BTreeSet<String>,
) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
        return;
    };
    if val.get("reason").and_then(serde_json::Value::as_str) != Some("compiler-message") {
        return;
    }
    let Some(msg) = val.get("message") else {
        return;
    };
    if msg.get("level").and_then(serde_json::Value::as_str) != Some("error") {
        return;
    }
    let Some(spans) = msg.get("spans").and_then(serde_json::Value::as_array) else {
        return;
    };
    for span in spans {
        if let Some(fname) = span.get("file_name").and_then(serde_json::Value::as_str) {
            let norm = normalize_workspace_rel(fname);
            if edited_set.contains(norm.as_str()) {
                failing.insert(norm);
            }
        }
    }
}

fn allocate_overlay_dir() -> Result<PathBuf, String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seq = next_temp_seq();
    let dir = std::env::temp_dir().join(format!(
        "braces-codemod-overlay-{}-{nanos}-{seq}",
        std::process::id()
    ));
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(&dir)
        .map_err(|e| format!("failed to create overlay dir: {e}"))?;
    Ok(dir)
}

fn copy_workspace_to_overlay(src_dir: &Path, dst_dir: &Path) -> Result<(), String> {
    let entries = fs::read_dir(src_dir)
        .map_err(|e| format!("failed to read {}: {e}", src_dir.display()))?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name
            .to_str()
            .is_some_and(|s| OVERLAY_SKIP_DIRS.contains(&s))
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
            fs::create_dir_all(&dst_path)
                .map_err(|e| format!("failed to create {}: {e}", dst_path.display()))?;
            copy_workspace_to_overlay(&src_path, &dst_path)?;
        } else if ft.is_file() {
            fs::copy(&src_path, &dst_path)
                .map_err(|e| format!("failed to copy {}: {e}", src_path.display()))?;
        }
    }
    Ok(())
}

fn first_line(raw: &str) -> String {
    raw.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("verification failed")
        .chars()
        .take(200)
        .collect()
}

pub(crate) fn validate_spec_path_inside_repo(
    repo_root: &Path,
    raw_spec: &Path,
) -> Result<PathBuf, String> {
    let repo_canon = fs::canonicalize(repo_root)
        .map_err(|e| format!("failed to canonicalize repo root: {e}"))?;
    let rel = extract_repo_relative_path(repo_root, &repo_canon, raw_spec)?;
    if has_symlink_component(repo_root, &rel)? {
        return Err(format!(
            "refusing codemod spec `{}` with symlink path component",
            raw_spec.display()
        ));
    }
    let candidate = repo_root.join(&rel);
    let spec_canon = fs::canonicalize(&candidate)
        .map_err(|e| format!("failed to resolve codemod spec `{}`: {e}", raw_spec.display()))?;
    if !spec_canon.starts_with(&repo_canon) {
        return Err(format!(
            "codemod spec `{}` escapes repository root",
            raw_spec.display()
        ));
    }
    Ok(candidate)
}

fn extract_repo_relative_path(
    repo_root: &Path,
    repo_canon: &Path,
    raw_path: &Path,
) -> Result<PathBuf, String> {
    let rel = if raw_path.is_absolute() {
        raw_path
            .strip_prefix(repo_root)
            .or_else(|_| raw_path.strip_prefix(repo_canon))
            .map(Path::to_path_buf)
            .map_err(|_| {
                format!(
                    "codemod spec `{}` must reside inside repository root",
                    raw_path.display()
                )
            })?
    } else {
        raw_path.to_path_buf()
    };
    if rel.as_os_str().is_empty() || !is_clean_relative_path(&rel) {
        return Err(format!(
            "codemod spec `{}` contains forbidden traversal component",
            raw_path.display()
        ));
    }
    Ok(rel)
}

fn is_clean_relative_path(rel: &Path) -> bool {
    rel.components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
}

pub(crate) fn resolve_cli_sandbox_role() -> Result<Option<Principal>, String> {
    let Ok(raw) = std::env::var("BRACES_SANDBOX_ROLE") else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("BRACES_SANDBOX_ROLE is set but empty; refusing fail-open execution".to_string());
    }
    trimmed
        .parse::<Principal>()
        .map(Some)
        .map_err(|_| format!("invalid BRACES_SANDBOX_ROLE `{trimmed}`; refusing fail-open execution"))
}

pub(crate) fn should_include_tests_for_codemod(
    manifest: &BracesManifest,
    role: Option<Principal>,
) -> bool {
    let is_blind_tdd = manifest.project.profiles.contains(&ProfileKind::BlindTdd);
    !(is_blind_tdd && role == Some(Principal::Implementer))
}

pub(crate) fn has_symlink_component(root: &Path, rel: &Path) -> Result<bool, String> {
    if !is_clean_relative_path(rel) {
        return Ok(true);
    }
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            continue;
        };
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => return Ok(true),
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
            Err(err) => {
                return Err(format!(
                    "failed to inspect path component `{}`: {err}",
                    cur.display()
                ));
            }
        }
    }
    Ok(false)
}

pub(crate) fn collect_control_plane_globs(
    manifest: &BracesManifest,
    extra_deny: &[String],
) -> Vec<String> {
    let mut globs = manifest.sandbox.control_plane_paths.clone();
    globs.extend(manifest.attestation.l1_paths.iter().cloned());
    globs.extend(manifest.sandbox.secrets.iter().cloned());
    if let Ok(Some(role)) = resolve_cli_sandbox_role() {
        globs.extend(manifest.sandbox.policy_for_role(role).deny_write.iter().cloned());
    }
    globs.extend(extra_deny.iter().cloned());
    let shard_dir = manifest.ratchet.sharded_baseline_dir.trim_end_matches('/');
    if !shard_dir.is_empty() {
        globs.push(format!("{shard_dir}/**"));
    }
    if !manifest.ratchet.waivers_file.is_empty() {
        globs.push(manifest.ratchet.waivers_file.clone());
    }
    if !manifest.ratchet.baseline_file.is_empty() {
        globs.push(manifest.ratchet.baseline_file.clone());
    }
    globs
}

pub(crate) fn print_codemod_report(report: &CodemodApplyReport, format: OutputFormat) {
    if format == OutputFormat::Json {
        if let Ok(json) = serde_json::to_string_pretty(report) {
            println!("{json}");
        }
        return;
    }
    println!(
        "[braces codemod] mode={} applied={} rejected={} total_edits={}",
        report.tx_mode,
        report.applied_files.len(),
        report.rejected.len(),
        report.total_edits
    );
    for rej in &report.rejected {
        eprintln!("[braces codemod] rejected {}: {}", rej.file_path, rej.reason);
    }
}
