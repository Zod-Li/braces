use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use braces_ir::{BracesManifest, Principal};
use braces_syntax::{
    CodemodApplyReport, CodemodFileEdit, CodemodPlanOptions, CodemodRejection,
    plan_codemod_on_repo_with_options,
};

use crate::cli_args::{CodemodAction, CodemodTxModeArg};
use crate::commands::codemod_lsp::{LspRenameArgs, cmd_codemod_rename};
use crate::commands::codemod_verify::{
    collect_control_plane_globs, has_symlink_component, next_temp_seq, print_codemod_report,
    reject_all_remaining, resolve_cli_sandbox_role, should_include_tests_for_codemod,
    validate_spec_path_inside_repo, verify_plan_in_overlay,
};
use crate::commands::{EXIT_ERROR, EXIT_GATE_VIOLATION, EXIT_OK, load_manifest_ok};

/// CLI invocation parameters for `braces codemod apply`.
pub struct CodemodApplyArgs<'a> {
    pub spec: &'a Path,
    pub tx_mode: CodemodTxModeArg,
    pub verify_cmd: Option<&'a str>,
    pub extra_deny_globs: &'a [String],
}

/// Executes `braces codemod` subcommands.
pub fn cmd_codemod(action: CodemodAction, repo_root: &Path, config_opt: Option<&Path>) -> u8 {
    let Ok((manifest, resolved_root)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    match action {
        CodemodAction::Apply {
            spec,
            tx_mode,
            verify_cmd,
            format,
        } => run_codemod_apply_cli(
            &resolved_root,
            &manifest,
            &ApplyCliOpts {
                spec: &spec,
                tx_mode,
                verify_cmd: verify_cmd.as_deref(),
                format,
            },
        ),
        CodemodAction::Rename {
            file,
            line,
            col,
            new_name,
            server,
            format,
        } => cmd_codemod_rename(
            &resolved_root,
            &manifest,
            &LspRenameArgs {
                file: &file,
                line,
                col,
                new_name: &new_name,
                server: server.as_deref(),
                format,
            },
        ),
    }
}

struct ApplyCliOpts<'a> {
    spec: &'a Path,
    tx_mode: CodemodTxModeArg,
    verify_cmd: Option<&'a str>,
    format: crate::cli_args::OutputFormat,
}

fn run_codemod_apply_cli(
    resolved_root: &Path,
    manifest: &BracesManifest,
    opts: &ApplyCliOpts<'_>,
) -> u8 {
    let role = match resolve_cli_sandbox_role() {
        Ok(r) => r,
        Err(msg) => {
            eprintln!("[braces codemod] {msg}");
            return EXIT_ERROR;
        }
    };
    if role == Some(Principal::BlindTester) {
        eprintln!("[braces codemod] denied under `blind-tdd` role");
        return EXIT_ERROR;
    }
    if opts.verify_cmd.is_some() && role == Some(Principal::Implementer) {
        eprintln!("[braces codemod] --verify-cmd is restricted to Orchestrator principal");
        return EXIT_ERROR;
    }
    let args = CodemodApplyArgs {
        spec: opts.spec,
        tx_mode: opts.tx_mode,
        verify_cmd: opts.verify_cmd,
        extra_deny_globs: &[],
    };
    match execute_codemod_apply(resolved_root, manifest, &args) {
        Ok(report) => {
            print_codemod_report(&report, opts.format);
            if opts.tx_mode == CodemodTxModeArg::Atomic && !report.rejected.is_empty() {
                EXIT_GATE_VIOLATION
            } else {
                EXIT_OK
            }
        }
        Err(msg) => {
            eprintln!("[braces codemod] {msg}");
            EXIT_ERROR
        }
    }
}

/// Runs transactional AST codemod planning, `$TMPDIR` overlay verification, optimistic concurrency commit,
/// and writes `codemod-rejections.json` whenever any hunk/file is rejected.
pub fn execute_codemod_apply(
    repo_root: &Path,
    manifest: &BracesManifest,
    args: &CodemodApplyArgs<'_>,
) -> Result<CodemodApplyReport, String> {
    let spec_path = validate_spec_path_inside_repo(repo_root, args.spec)?;
    let role = resolve_cli_sandbox_role()?;
    if role == Some(Principal::BlindTester) {
        return Err("codemod apply is denied under `blind-tdd` role".to_string());
    }
    let cp_globs = collect_control_plane_globs(manifest, args.extra_deny_globs);
    let include_tests = should_include_tests_for_codemod(manifest, role);
    let mut plan = plan_codemod_on_repo_with_options(
        repo_root,
        &spec_path,
        CodemodPlanOptions {
            control_plane_globs: &cp_globs,
            ignores: &manifest.project.ignores,
            include_tests,
        },
    )
    .map_err(|e| format!("codemod plan failed: {e}"))?;

    if args.tx_mode == CodemodTxModeArg::DryRun {
        let total_edits = plan.edits.iter().map(|e| e.edits_count).sum();
        return Ok(CodemodApplyReport {
            tx_mode: args.tx_mode.as_str().to_string(),
            applied_files: plan.edits.into_iter().map(|e| e.file_path).collect(),
            rejected: plan.rejections,
            total_edits,
        });
    }

    if !plan.edits.is_empty() {
        verify_plan_in_overlay(repo_root, args.tx_mode, args.verify_cmd, &mut plan)?;
    }

    let (applied_files, total_edits) = if args.tx_mode == CodemodTxModeArg::Atomic
        && !plan.rejections.is_empty()
    {
        reject_all_remaining(
            &mut plan,
            "aborted by atomic transaction due to sibling rejection",
        );
        (Vec::new(), 0)
    } else {
        commit_edits_with_occ(repo_root, args.tx_mode, &plan.edits, &mut plan.rejections)
    };

    if !plan.rejections.is_empty() {
        write_rejections_file(repo_root, &plan.rejections)?;
    }
    Ok(CodemodApplyReport {
        tx_mode: args.tx_mode.as_str().to_string(),
        applied_files,
        rejected: plan.rejections,
        total_edits,
    })
}

fn verify_single_edit_occ(repo_root: &Path, edit: &CodemodFileEdit) -> Result<PathBuf, String> {
    let rel = Path::new(&edit.file_path);
    if has_symlink_component(repo_root, rel)? {
        return Err("refusing symlink ancestor or target during commit".to_string());
    }
    let target = repo_root.join(rel);
    let meta = fs::symlink_metadata(&target)
        .map_err(|_| "target file disappeared before commit".to_string())?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("refusing symlink or non-regular file during commit".to_string());
    }
    let disk_bytes = braces_ir::read_bounded_regular_file(
        &target,
        16 * 1024 * 1024,
        "codemod target",
    )
    .map_err(|_| "failed to read target file for OCC verification".to_string())?;
    let disk_hash = blake3::hash(disk_bytes.as_bytes()).to_hex().to_string();
    if disk_hash != edit.pre_blake3 {
        return Err(
            "optimistic concurrency conflict: file changed on disk since planning".to_string(),
        );
    }
    Ok(target)
}

fn commit_edits_with_occ(
    repo_root: &Path,
    tx_mode: CodemodTxModeArg,
    edits: &[CodemodFileEdit],
    rejections: &mut Vec<CodemodRejection>,
) -> (Vec<String>, usize) {
    let mut verified: Vec<(&CodemodFileEdit, PathBuf)> = Vec::with_capacity(edits.len());
    let mut occ_failures = Vec::new();
    for edit in edits {
        match verify_single_edit_occ(repo_root, edit) {
            Ok(target) => verified.push((edit, target)),
            Err(reason) => occ_failures.push(CodemodRejection {
                file_path: edit.file_path.clone(),
                reason,
            }),
        }
    }
    if tx_mode == CodemodTxModeArg::Atomic && !occ_failures.is_empty() {
        rejections.extend(occ_failures);
        for (edit, _) in verified {
            rejections.push(CodemodRejection {
                file_path: edit.file_path.clone(),
                reason: "aborted by atomic transaction due to sibling OCC conflict".to_string(),
            });
        }
        return (Vec::new(), 0);
    }
    rejections.extend(occ_failures);
    write_verified_edits(repo_root, &verified, rejections)
}

fn write_verified_edits(
    repo_root: &Path,
    verified: &[(&CodemodFileEdit, PathBuf)],
    rejections: &mut Vec<CodemodRejection>,
) -> (Vec<String>, usize) {
    let mut applied = Vec::new();
    let mut total_edits = 0usize;
    for (edit, target) in verified {
        if let Err(reason) = write_single_edit_atomic(repo_root, edit, target) {
            rejections.push(CodemodRejection {
                file_path: edit.file_path.clone(),
                reason,
            });
            continue;
        }
        applied.push(edit.file_path.clone());
        total_edits = total_edits.saturating_add(edit.edits_count);
    }
    (applied, total_edits)
}

fn write_single_edit_atomic(
    repo_root: &Path,
    edit: &CodemodFileEdit,
    target: &Path,
) -> Result<(), String> {
    let rel = Path::new(&edit.file_path);
    if has_symlink_component(repo_root, rel)? {
        return Err("refusing symlink swap detected immediately before commit".to_string());
    }
    let meta = fs::symlink_metadata(target)
        .map_err(|_| "target file disappeared before commit".to_string())?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("refusing symlink or non-regular file during commit".to_string());
    }
    let disk_bytes = braces_ir::read_bounded_regular_file(target, 16 * 1024 * 1024, "codemod target")
        .map_err(|_| "failed to re-read target before atomic commit".to_string())?;
    if blake3::hash(disk_bytes.as_bytes()).to_hex().as_str() != edit.pre_blake3 {
        return Err("optimistic concurrency conflict detected immediately before commit".to_string());
    }
    let parent = target
        .parent()
        .ok_or_else(|| "target has no parent directory".to_string())?;
    let tmp = parent.join(format!(
        ".braces-codemod-{}-{}.tmp",
        std::process::id(),
        next_temp_seq()
    ));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("failed to create temp commit file: {e}"))?;
    let write_res = f
        .write_all(edit.rewritten_source.as_bytes())
        .and_then(|()| f.set_permissions(meta.permissions()));
    drop(f);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to write committed edit: {e}"));
    }
    if has_symlink_component(repo_root, rel)? {
        let _ = fs::remove_file(&tmp);
        return Err("refusing symlink swap detected immediately before rename".to_string());
    }
    fs::rename(&tmp, target).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed to atomically replace target: {e}")
    })
}

fn write_rejections_file(repo_root: &Path, rejections: &[CodemodRejection]) -> Result<(), String> {
    let rel = Path::new("codemod-rejections.json");
    if has_symlink_component(repo_root, rel)? {
        return Err("refusing to write codemod-rejections.json through symlink".to_string());
    }
    let out_path = repo_root.join(rel);
    if let Ok(meta) = fs::symlink_metadata(&out_path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(
            "refusing to overwrite symlink or non-regular codemod-rejections.json".to_string(),
        );
    }
    let json = serde_json::to_string_pretty(rejections)
        .map_err(|e| format!("failed to serialize codemod-rejections.json: {e}"))?;
    let seq = next_temp_seq();
    let tmp_path = repo_root.join(format!(
        ".braces-codemod-rejections-{}-{seq}.tmp",
        std::process::id()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| format!("failed to create temp rejections file: {e}"))?;
    if let Err(e) = file.write_all(format!("{json}\n").as_bytes()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to write temp rejections file: {e}"));
    }
    drop(file);
    if has_symlink_component(repo_root, rel)? {
        let _ = fs::remove_file(&tmp_path);
        return Err("refusing to replace symlink at codemod-rejections.json".to_string());
    }
    fs::rename(&tmp_path, &out_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("failed to commit {}: {e}", out_path.display())
    })
}
