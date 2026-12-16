use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use braces_ir::{BracesManifest, RoleSandboxPolicy, SandboxMode, SandboxRole};
use globset::GlobSet;
use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};

use crate::SandboxError;
use crate::witness::{MerkleWitness, build_glob_set, verify_protected_unchanged};

/// Enforcement backend used for a sandbox execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EnforcementBackend {
    MacOsSeatbelt,
    WorktreeWitness,
    Disabled,
}

/// Audit summary produced by [`run_in_sandbox`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxRunReport {
    pub role: SandboxRole,
    pub backend: EnforcementBackend,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub pre_witness_root: String,
    pub post_witness_root: String,
    pub protected_paths_verified: bool,
}

/// Compiles a macOS Seatbelt SBPL policy string for `repo_root` and `policy`.
pub fn compile_seatbelt_profile(
    repo_root: &Path,
    policy: &RoleSandboxPolicy,
) -> Result<String, SandboxError> {
    let real_root = fs::canonicalize(repo_root)?;
    let mut lines = vec!["(version 1)".to_string(), "(allow default)".to_string()];

    let deny_read_targets = resolve_glob_targets(&real_root, &policy.deny_read)?;
    for target in deny_read_targets {
        lines.push(format_seatbelt_rule("deny file-read-data", &target));
    }

    let allow_read_targets = resolve_glob_targets(&real_root, &policy.allow_read)?;
    for target in allow_read_targets {
        lines.push(format_seatbelt_rule("allow file-read-data", &target));
    }

    let deny_write_targets = resolve_glob_targets(&real_root, &policy.deny_write)?;
    for target in deny_write_targets {
        lines.push(format_seatbelt_rule("deny file-write*", &target));
    }

    if !policy.allow_network {
        lines.push("(deny network*)".to_string());
    }
    Ok(lines.join("\n"))
}

/// Executes `cmd` inside the role-appropriate sandbox (`Seatbelt` / `Landlock` / `MerkleWitness`).
pub fn run_in_sandbox(
    repo_root: &Path,
    role: SandboxRole,
    manifest: &BracesManifest,
    cmd: &[String],
) -> Result<SandboxRunReport, SandboxError> {
    let Some(program) = cmd.first() else {
        return Err(SandboxError::EmptyCommand);
    };
    let policy = manifest.sandbox.policy_for_role(role);
    let pre = MerkleWitness::capture(repo_root, &manifest.project.ignores)?;

    let exec_ctx = ExecCtx {
        repo_root,
        role,
        mode: manifest.sandbox.mode,
        policy: &policy,
        program,
        args: &cmd[1..],
    };
    let (backend, output) = execute_with_backend(&exec_ctx)?;
    let post = MerkleWitness::capture(repo_root, &manifest.project.ignores)?;

    if manifest.sandbox.mode != SandboxMode::Disabled {
        verify_protected_unchanged(&pre, &post, &policy.deny_write)?;
    }

    Ok(SandboxRunReport {
        role,
        backend,
        exit_code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
        pre_witness_root: pre.root_blake3,
        post_witness_root: post.root_blake3,
        protected_paths_verified: manifest.sandbox.mode != SandboxMode::Disabled,
    })
}

struct ExecCtx<'a> {
    repo_root: &'a Path,
    role: SandboxRole,
    mode: SandboxMode,
    policy: &'a RoleSandboxPolicy,
    program: &'a str,
    args: &'a [String],
}

fn execute_with_backend(ctx: &ExecCtx<'_>) -> Result<(EnforcementBackend, std::process::Output), SandboxError> {
    match ctx.mode {
        SandboxMode::Disabled => {
            let out = spawn_base_command(ctx.repo_root, ctx.role, ctx.program, ctx.args).output()?;
            Ok((EnforcementBackend::Disabled, out))
        }
        SandboxMode::WorktreeWitness => {
            let out = spawn_base_command(ctx.repo_root, ctx.role, ctx.program, ctx.args).output()?;
            Ok((EnforcementBackend::WorktreeWitness, out))
        }
        SandboxMode::KernelEnforced => execute_kernel_or_witness(ctx),
    }
}

fn execute_kernel_or_witness(ctx: &ExecCtx<'_>) -> Result<(EnforcementBackend, std::process::Output), SandboxError> {
    #[cfg(target_os = "macos")]
    if Path::new("/usr/bin/sandbox-exec").is_file() {
        let profile = compile_seatbelt_profile(ctx.repo_root, ctx.policy)?;
        let mut profile_file = tempfile::NamedTempFile::new()?;
        std::io::Write::write_all(&mut profile_file, profile.as_bytes())?;
        let mut command = Command::new("/usr/bin/sandbox-exec");
        command
            .arg("-f")
            .arg(profile_file.path())
            .arg(ctx.program)
            .args(ctx.args)
            .current_dir(ctx.repo_root)
            .env("BRACES_SANDBOX_ROLE", role_label(ctx.role))
            .env("BRACES_AGENT_CONTEXT", "1");
        let out = command.output()?;
        return Ok((EnforcementBackend::MacOsSeatbelt, out));
    }

    let _ = ctx.policy;
    let out = spawn_base_command(ctx.repo_root, ctx.role, ctx.program, ctx.args).output()?;
    Ok((EnforcementBackend::WorktreeWitness, out))
}

fn spawn_base_command(
    repo_root: &Path,
    role: SandboxRole,
    program: &str,
    args: &[String],
) -> Command {
    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(repo_root)
        .env("BRACES_SANDBOX_ROLE", role_label(role))
        .env("BRACES_AGENT_CONTEXT", "1");
    command
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum SeatbeltTarget {
    Subpath(PathBuf),
    Literal(PathBuf),
}

fn resolve_glob_targets(
    real_root: &Path,
    patterns: &[String],
) -> Result<BTreeSet<SeatbeltTarget>, SandboxError> {
    let mut targets = BTreeSet::new();
    if patterns.is_empty() {
        return Ok(targets);
    }
    let glob_set = build_glob_set(patterns)?;
    for pat in patterns {
        collect_static_prefix_target(real_root, pat, &mut targets);
    }
    walk_matching_fs_targets(real_root, &glob_set, &mut targets)?;
    Ok(prune_redundant_children(targets))
}

fn prune_redundant_children(targets: BTreeSet<SeatbeltTarget>) -> BTreeSet<SeatbeltTarget> {
    let subpaths: Vec<PathBuf> = targets
        .iter()
        .filter_map(|t| match t {
            SeatbeltTarget::Subpath(p) => Some(p.clone()),
            SeatbeltTarget::Literal(_) => None,
        })
        .collect();
    targets
        .into_iter()
        .filter(|target| {
            let path = match target {
                SeatbeltTarget::Subpath(p) | SeatbeltTarget::Literal(p) => p,
            };
            !subpaths.iter().any(|sp| sp != path && path.starts_with(sp))
        })
        .collect()
}

fn collect_static_prefix_target(
    real_root: &Path,
    pattern: &str,
    targets: &mut BTreeSet<SeatbeltTarget>,
) {
    let clean = pattern.trim().replace('\\', "/");
    if let Some(dir_pat) = clean.strip_suffix("/**")
        && !dir_pat.contains(['*', '?', '[', '{'])
    {
        let p = real_root.join(dir_pat);
        targets.insert(SeatbeltTarget::Subpath(p));
        return;
    }
    if !clean.contains(['*', '?', '[', '{']) {
        let p = real_root.join(&clean);
        if p.is_dir() {
            targets.insert(SeatbeltTarget::Subpath(p));
        } else {
            targets.insert(SeatbeltTarget::Literal(p));
        }
    }
}

fn walk_matching_fs_targets(
    real_root: &Path,
    glob_set: &GlobSet,
    targets: &mut BTreeSet<SeatbeltTarget>,
) -> Result<(), SandboxError> {
    let mut walker = WalkBuilder::new(real_root);
    walker
        .hidden(false)
        .git_ignore(false)
        .filter_entry(|e| {
            !matches!(
                e.file_name().to_str(),
                Some(".git" | "target" | "node_modules" | ".venv" | "__pycache__" | "dist")
            )
        });
    for entry_res in walker.build() {
        let entry = entry_res?;
        let Ok(rel) = entry.path().strip_prefix(real_root) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if rel_str.is_empty() {
            continue;
        }
        let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());
        let matches = glob_set.is_match(&rel_str)
            || (is_dir && glob_set.is_match(format!("{rel_str}/__braces_probe__")));
        if matches {
            if is_dir {
                targets.insert(SeatbeltTarget::Subpath(entry.path().to_path_buf()));
            } else {
                targets.insert(SeatbeltTarget::Literal(entry.path().to_path_buf()));
            }
        }
    }
    Ok(())
}

fn format_seatbelt_rule(op: &str, target: &SeatbeltTarget) -> String {
    match target {
        SeatbeltTarget::Subpath(p) => format!("({op} (subpath \"{}\"))", escape_sbpl_path(p)),
        SeatbeltTarget::Literal(p) => format!("({op} (literal \"{}\"))", escape_sbpl_path(p)),
    }
}

fn escape_sbpl_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "\\\\").replace('"', "\\\"")
}

/// Maps [`SandboxRole`] to its kebab-case wire/env name.
#[must_use]
pub const fn role_label(role: SandboxRole) -> &'static str {
    match role {
        SandboxRole::Architect => "architect",
        SandboxRole::Contract => "contract",
        SandboxRole::Worker => "worker",
        SandboxRole::BlindTdd => "blind-tdd",
        SandboxRole::Verifier => "verifier",
    }
}
