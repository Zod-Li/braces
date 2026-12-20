use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use braces_ir::{BracesManifest, NetworkPolicy, RoleSandboxPolicy, SandboxMode, SandboxRole};
use serde::{Deserialize, Serialize};

use crate::SandboxError;
use crate::git_proxy::EphemeralGitProxy;
use crate::watchdog::run_supervised;
use crate::witness::{MerkleWitness, verify_protected_unchanged};

const TOOL_CACHE_SUBDIRS: &[&str] = &[
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    "__pycache__",
    "target",
    ".cache",
];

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

/// Compiles a compact `O(patterns)` 4-Stage SBPL profile for `repo_root` and `policy` (zero disk walk).
pub fn compile_seatbelt_profile(
    repo_root: &Path,
    policy: &RoleSandboxPolicy,
) -> Result<String, SandboxError> {
    let manifest = BracesManifest::default().resolved();
    compile_4stage_sbpl(repo_root, policy, &manifest)
}

/// Compiles the full manifest-aware 4-Stage Monotone SBPL profile (`Secrets` + `ControlPlane` + `.git/objects` Final Override).
pub fn compile_seatbelt_profile_for_manifest(
    repo_root: &Path,
    role: SandboxRole,
    manifest: &BracesManifest,
) -> Result<String, SandboxError> {
    let policy = manifest.sandbox.policy_for_role(role);
    compile_4stage_sbpl(repo_root, &policy, manifest)
}

fn compile_4stage_sbpl(
    repo_root: &Path,
    policy: &RoleSandboxPolicy,
    manifest: &BracesManifest,
) -> Result<String, SandboxError> {
    let real_root = fs::canonicalize(repo_root)?;
    let root_str = escape_regex_literal(&real_root.to_string_lossy());
    let mut lines = vec!["(version 1)".to_string(), "(allow default)".to_string()];

    // Stage 1: Network policy (`Full` / `LoopbackOnly` / `None`).
    emit_network_stage(&mut lines, policy.effective_network_policy());

    // Stage 2: Role cognitive read blindness + DIRECTORY vnode traversal + allow_read / PublicSurface.
    let mut deny_read_rules = BTreeSet::new();
    for pat in &policy.deny_read {
        deny_read_rules.insert(glob_to_sbpl_rule("deny file-read-data", &real_root, &root_str, pat));
    }
    lines.extend(deny_read_rules);
    if !policy.deny_read.is_empty() {
        lines.push("(allow file-read-data (vnode-type DIRECTORY))".to_string());
    }
    let mut allow_read_rules = BTreeSet::new();
    for pat in &policy.allow_read {
        allow_read_rules.insert(glob_to_sbpl_rule("allow file-read-data", &real_root, &root_str, pat));
    }
    if !policy.deny_read.is_empty() {
        for pat in manifest.architecture.dag.effective_public_roots() {
            allow_read_rules.insert(glob_to_sbpl_rule(
                "allow file-read-data",
                &real_root,
                &root_str,
                &pat,
            ));
        }
    }
    lines.extend(allow_read_rules);

    // Stage 3: Role write boundaries + ToolCache write exemptions.
    let mut deny_write_rules = BTreeSet::new();
    for pat in &policy.deny_write {
        deny_write_rules.insert(glob_to_sbpl_rule("deny file-write*", &real_root, &root_str, pat));
    }
    lines.extend(deny_write_rules);
    for cache_dir in TOOL_CACHE_SUBDIRS {
        let re = format!("^{root_str}/(.*/)?{}(/.*)?$", escape_regex_literal(cache_dir));
        lines.push(format!("(allow file-write* (regex #\"{re}\"))"));
    }

    // Stage 4 (Final Override — XNU Last-Match-Wins): Secrets, .git/objects, ControlPlane.
    emit_stage4_final_overrides(&mut lines, &real_root, &root_str, policy, manifest);
    Ok(lines.join("\n"))
}

fn emit_network_stage(lines: &mut Vec<String>, net: NetworkPolicy) {
    match net {
        NetworkPolicy::Full => {}
        NetworkPolicy::LoopbackOnly => {
            lines.push("(deny network*)".to_string());
            lines.push("(allow network* (local ip \"localhost:*\"))".to_string());
            lines.push("(allow network* (remote ip \"localhost:*\"))".to_string());
            lines.push("(allow network* (local unix))".to_string());
            lines.push("(allow network* (remote unix))".to_string());
        }
        NetworkPolicy::None => {
            lines.push("(deny network*)".to_string());
            lines.push("(allow network* (local unix))".to_string());
            lines.push("(allow network* (remote unix))".to_string());
        }
    }
}

fn emit_stage4_final_overrides(
    lines: &mut Vec<String>,
    real_root: &Path,
    root_str: &str,
    policy: &RoleSandboxPolicy,
    manifest: &BracesManifest,
) {
    // 4a. Unconditional Secret protection (`.env*`, `*.pem`, `*.key`, `.git/config`).
    for pat in &manifest.sandbox.secrets {
        lines.push(glob_to_sbpl_rule("deny file-read-data", real_root, root_str, pat));
    }
    let (git_dir_opt, common_dir_opt) = resolve_git_dirs(real_root);
    for gdir in [git_dir_opt.as_ref(), common_dir_opt.as_ref()].into_iter().flatten() {
        lines.push(format!(
            "(deny file-read-data (literal \"{}\"))",
            escape_sbpl_path(&gdir.join("config"))
        ));
    }

    // 4b. Blind roles: block `.git/objects`, `index`, `logs` while exposing pure 40-byte SHA refs.
    if !policy.deny_read.is_empty() {
        for gdir in [git_dir_opt.as_ref(), common_dir_opt.as_ref()].into_iter().flatten() {
            lines.push(format!(
                "(deny file-read-data (subpath \"{}\"))",
                escape_sbpl_path(&gdir.join("objects"))
            ));
            lines.push(format!(
                "(deny file-read-data (subpath \"{}\"))",
                escape_sbpl_path(&gdir.join("logs"))
            ));
            lines.push(format!(
                "(deny file-read-data (literal \"{}\"))",
                escape_sbpl_path(&gdir.join("index"))
            ));
            lines.push(format!(
                "(allow file-read-data (literal \"{}\"))",
                escape_sbpl_path(&gdir.join("HEAD"))
            ));
            lines.push(format!(
                "(allow file-read-data (subpath \"{}\"))",
                escape_sbpl_path(&gdir.join("refs"))
            ));
            lines.push(format!(
                "(allow file-read-data (literal \"{}\"))",
                escape_sbpl_path(&gdir.join("packed-refs"))
            ));
        }
        lines.push("(allow file-read-data (vnode-type DIRECTORY))".to_string());
    }

    // 4c. Unconditional ControlPlane + L1 write freeze at final override position.
    let mut cp_rules = BTreeSet::new();
    for pat in manifest
        .sandbox
        .control_plane_paths
        .iter()
        .chain(manifest.attestation.l1_paths.iter())
    {
        cp_rules.insert(glob_to_sbpl_rule("deny file-write*", real_root, root_str, pat));
    }
    lines.extend(cp_rules);
    for gdir in [git_dir_opt.as_ref(), common_dir_opt.as_ref()].into_iter().flatten() {
        lines.push(format!(
            "(deny file-write* (subpath \"{}\"))",
            escape_sbpl_path(&gdir.join("braces"))
        ));
        lines.push(format!(
            "(deny file-write* (subpath \"{}\"))",
            escape_sbpl_path(&gdir.join("hooks"))
        ));
    }
}

/// Executes `cmd` inside the 4-stage OS kernel sandbox with `< 5ms` scoped witness,
/// parent-scoped ephemeral UDS git proxy, and process-group dual watchdog.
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
    let kernel_active = cfg!(target_os = "macos")
        && manifest.sandbox.mode == SandboxMode::KernelEnforced
        && Path::new("/usr/bin/sandbox-exec").is_file();
    let mut protected_write: Vec<String> = Vec::new();
    if !kernel_active {
        protected_write.extend(policy.deny_write.iter().cloned());
    }
    protected_write.extend(manifest.sandbox.control_plane_paths.iter().cloned());
    protected_write.extend(manifest.attestation.l1_paths.iter().cloned());

    let pre = MerkleWitness::capture_protected_with_ignores(
        repo_root,
        &protected_write,
        &manifest.project.ignores,
    )?;
    let exec_ctx = ExecCtx {
        repo_root,
        role,
        manifest,
        policy: &policy,
        program,
        args: &cmd[1..],
    };
    let (backend, output) = execute_with_backend(&exec_ctx)?;
    let post = MerkleWitness::capture_protected_with_ignores(
        repo_root,
        &protected_write,
        &manifest.project.ignores,
    )?;

    if manifest.sandbox.mode != SandboxMode::Disabled {
        verify_protected_unchanged(&pre, &post, &protected_write)?;
    }

    Ok(SandboxRunReport {
        role,
        backend,
        exit_code: output.exit_code,
        stdout: output.stdout,
        stderr: output.stderr,
        pre_witness_root: pre.root_blake3,
        post_witness_root: post.root_blake3,
        protected_paths_verified: manifest.sandbox.mode != SandboxMode::Disabled,
    })
}

struct ExecCtx<'a> {
    repo_root: &'a Path,
    role: SandboxRole,
    manifest: &'a BracesManifest,
    policy: &'a RoleSandboxPolicy,
    program: &'a str,
    args: &'a [String],
}

fn execute_with_backend(
    ctx: &ExecCtx<'_>,
) -> Result<(EnforcementBackend, crate::watchdog::SupervisedOutput), SandboxError> {
    let idle = Duration::from_secs(ctx.manifest.sandbox.idle_timeout_secs);
    let wall = Duration::from_secs(ctx.manifest.sandbox.wall_timeout_secs);
    match ctx.manifest.sandbox.mode {
        SandboxMode::Disabled => {
            let mut cmd = spawn_base_command(ctx.repo_root, ctx.role, ctx.program, ctx.args);
            let out = run_supervised(&mut cmd, idle, wall)?;
            Ok((EnforcementBackend::Disabled, out))
        }
        SandboxMode::WorktreeWitness => {
            if !ctx.policy.deny_read.is_empty() {
                return Err(SandboxError::KernelSandboxUnavailable(
                    role_label(ctx.role).to_string(),
                ));
            }
            let mut cmd = spawn_base_command(ctx.repo_root, ctx.role, ctx.program, ctx.args);
            let out = run_supervised(&mut cmd, idle, wall)?;
            Ok((EnforcementBackend::WorktreeWitness, out))
        }
        SandboxMode::KernelEnforced => execute_kernel_enforced(ctx, idle, wall),
    }
}

fn execute_kernel_enforced(
    ctx: &ExecCtx<'_>,
    idle: Duration,
    wall: Duration,
) -> Result<(EnforcementBackend, crate::watchdog::SupervisedOutput), SandboxError> {
    #[cfg(target_os = "macos")]
    if Path::new("/usr/bin/sandbox-exec").is_file() {
        let profile = compile_4stage_sbpl(ctx.repo_root, ctx.policy, ctx.manifest)?;
        let mut profile_file = tempfile::NamedTempFile::new()?;
        std::io::Write::write_all(&mut profile_file, profile.as_bytes())?;

        let proxy = if ctx.policy.deny_read.is_empty() {
            None
        } else {
            EphemeralGitProxy::start(ctx.repo_root, ctx.policy).ok()
        };
        let mut command = Command::new("/usr/bin/sandbox-exec");
        command
            .arg("-f")
            .arg(profile_file.path())
            .arg(ctx.program)
            .args(ctx.args)
            .current_dir(ctx.repo_root)
            .env("BRACES_SANDBOX_ROLE", role_label(ctx.role))
            .env("BRACES_AGENT_CONTEXT", "1");
        inject_git_env_and_proxy(&mut command, ctx.repo_root, proxy.as_ref());
        let out = run_supervised(&mut command, idle, wall)?;
        drop(proxy);
        return Ok((EnforcementBackend::MacOsSeatbelt, out));
    }

    if !ctx.policy.deny_read.is_empty() {
        return Err(SandboxError::KernelSandboxUnavailable(
            role_label(ctx.role).to_string(),
        ));
    }
    let mut cmd = spawn_base_command(ctx.repo_root, ctx.role, ctx.program, ctx.args);
    let out = run_supervised(&mut cmd, idle, wall)?;
    Ok((EnforcementBackend::WorktreeWitness, out))
}

fn inject_git_env_and_proxy(
    command: &mut Command,
    repo_root: &Path,
    proxy: Option<&EphemeralGitProxy>,
) {
    if let Some(sha) = read_head_sha(repo_root) {
        command.env("GIT_HASH", &sha);
        command.env("BRACES_GIT_HEAD", &sha);
    }
    if let Some(p) = proxy {
        let orig_path = std::env::var("PATH").unwrap_or_default();
        let new_path = if orig_path.is_empty() {
            p.shim_dir.display().to_string()
        } else {
            format!("{}:{orig_path}", p.shim_dir.display())
        };
        command.env("PATH", new_path);
        command.env("BRACES_GIT_SOCK", &p.socket_path);
    }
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

fn resolve_git_dirs(real_root: &Path) -> (Option<PathBuf>, Option<PathBuf>) {
    let dot_git = real_root.join(".git");
    if dot_git.is_dir() {
        let canon = fs::canonicalize(&dot_git).unwrap_or(dot_git);
        return (Some(canon), None);
    }
    if dot_git.is_file()
        && let Ok(raw) = fs::read_to_string(&dot_git)
        && let Some(rest) = raw.trim().strip_prefix("gitdir:")
    {
        let raw_dir = PathBuf::from(rest.trim());
        let git_dir = if raw_dir.is_absolute() {
            raw_dir
        } else {
            real_root.join(raw_dir)
        };
        let canon_git = fs::canonicalize(&git_dir).unwrap_or(git_dir);
        let common = fs::read_to_string(canon_git.join("commondir"))
            .ok()
            .map(|c| {
                let cp = PathBuf::from(c.trim());
                let resolved = if cp.is_absolute() { cp } else { canon_git.join(cp) };
                fs::canonicalize(&resolved).unwrap_or(resolved)
            });
        return (Some(canon_git), common);
    }
    (None, None)
}

fn read_head_sha(repo_root: &Path) -> Option<String> {
    let (git_dir_opt, common_dir_opt) = resolve_git_dirs(repo_root);
    let git_dir = git_dir_opt?;
    let head = fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let trimmed = head.trim();
    if let Some(ref_name) = trimmed.strip_prefix("ref:") {
        let ref_rel = ref_name.trim();
        for base in [Some(&git_dir), common_dir_opt.as_ref()].into_iter().flatten() {
            if let Ok(sha) = fs::read_to_string(base.join(ref_rel)) {
                let s = sha.trim();
                if !s.is_empty() {
                    return Some(s.to_string());
                }
            }
            if let Ok(packed) = fs::read_to_string(base.join("packed-refs")) {
                for line in packed.lines() {
                    if let Some((sha, name)) = line.split_once(' ')
                        && name.trim() == ref_rel
                        && !sha.starts_with('#')
                    {
                        return Some(sha.trim().to_string());
                    }
                }
            }
        }
        return None;
    }
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn glob_to_sbpl_rule(op: &str, real_root: &Path, escaped_root: &str, pattern: &str) -> String {
    let clean = pattern.trim().replace('\\', "/").trim_start_matches('/').to_string();
    if let Some(dir_pat) = clean.strip_suffix("/**")
        && !dir_pat.contains(['*', '?', '[', '{'])
    {
        let p = real_root.join(dir_pat);
        return format!("({op} (subpath \"{}\"))", escape_sbpl_path(&p));
    }
    if !clean.contains(['*', '?', '[', '{']) {
        let p = real_root.join(&clean);
        if p.is_dir() {
            return format!("({op} (subpath \"{}\"))", escape_sbpl_path(&p));
        }
        return format!("({op} (literal \"{}\"))", escape_sbpl_path(&p));
    }
    let regex_body = glob_pattern_to_posix_ere(&clean);
    format!("({op} (regex #\"^{escaped_root}/{regex_body}$\"))")
}

fn glob_pattern_to_posix_ere(glob: &str) -> String {
    let chars: Vec<char> = glob.chars().collect();
    let mut out = String::with_capacity(glob.len() * 2);
    let mut i = 0;
    while i < chars.len() {
        if i + 2 < chars.len() && chars[i] == '*' && chars[i + 1] == '*' && chars[i + 2] == '/' {
            out.push_str("(.*/)?");
            i += 3;
        } else if i + 1 < chars.len() && chars[i] == '*' && chars[i + 1] == '*' {
            out.push_str(".*");
            i += 2;
        } else if chars[i] == '*' {
            out.push_str("[^/]*");
            i += 1;
        } else if chars[i] == '?' {
            out.push_str("[^/]");
            i += 1;
        } else {
            push_escaped_ere_char(&mut out, chars[i]);
            i += 1;
        }
    }
    out
}

fn escape_regex_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        push_escaped_ere_char(&mut out, ch);
    }
    out
}

fn push_escaped_ere_char(out: &mut String, ch: char) {
    if matches!(
        ch,
        '.' | '+' | '*' | '?' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\'
    ) {
        out.push('\\');
    }
    if ch == '"' {
        out.push_str("\\\"");
    } else {
        out.push(ch);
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
