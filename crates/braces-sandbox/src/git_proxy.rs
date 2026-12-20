use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

use braces_ir::{RoleSandboxPolicy, is_default_secret_path, normalize_workspace_rel};
use globset::GlobSet;
use serde::{Deserialize, Serialize};
use tempfile::TempDir;

use crate::SandboxError;
use crate::witness::build_glob_set;

#[derive(Debug, Serialize, Deserialize)]
struct GitProxyRequest {
    args: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct GitProxyResponse {
    exit_code: i32,
    stdout: String,
    stderr: String,
}

/// Parent-scoped ephemeral Unix socket broker + `PATH` `git` shim active only for one sandbox run.
pub struct EphemeralGitProxy {
    _temp_dir: TempDir,
    pub shim_dir: PathBuf,
    pub socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for EphemeralGitProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        #[cfg(unix)]
        let _ = UnixStream::connect(&self.socket_path);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl EphemeralGitProxy {
    /// Spawns a parent-scoped read-only `git` broker filtered by `policy` (zero background daemon).
    #[cfg(unix)]
    pub fn start(repo_root: &Path, policy: &RoleSandboxPolicy) -> Result<Self, SandboxError> {
        let temp_dir = tempfile::tempdir()?;
        let socket_path = temp_dir.path().join("git.sock");
        let shim_dir = temp_dir.path().join("bin");
        fs::create_dir_all(&shim_dir)?;
        write_git_shim(&shim_dir, &socket_path)?;

        let listener = UnixListener::bind(&socket_path)?;
        let deny_read = build_glob_set(&policy.deny_read)?;
        let allow_read = build_glob_set(&policy.allow_read)?;
        let root_buf = repo_root.to_path_buf();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                handle_client(stream, &root_buf, &deny_read, &allow_read);
            }
        });

        Ok(Self {
            _temp_dir: temp_dir,
            shim_dir,
            socket_path,
            stop,
            handle: Some(handle),
        })
    }

    #[cfg(not(unix))]
    pub fn start(_repo_root: &Path, _policy: &RoleSandboxPolicy) -> Result<Self, SandboxError> {
        Err(SandboxError::Execution(
            "ephemeral git proxy requires Unix domain sockets".to_string(),
        ))
    }
}

/// Client entrypoint invoked by the thin `PATH` `git` shim inside a confined sandbox.
#[cfg(unix)]
pub fn run_git_proxy_client(socket_path: &Path, args: &[String]) -> Result<(i32, String, String), SandboxError> {
    let mut stream = UnixStream::connect(socket_path)?;
    let req = serde_json::to_string(&GitProxyRequest {
        args: args.to_vec(),
    })?;
    writeln!(stream, "{req}")?;
    stream.flush()?;
    let mut line = String::new();
    let mut reader = BufReader::new(stream);
    reader.read_line(&mut line)?;
    let resp: GitProxyResponse = serde_json::from_str(line.trim())?;
    Ok((resp.exit_code, resp.stdout, resp.stderr))
}

#[cfg(unix)]
fn write_git_shim(shim_dir: &Path, socket_path: &Path) -> Result<(), SandboxError> {
    let exe = std::env::current_exe()?;
    let shim_path = shim_dir.join("git");
    let script = format!(
        "#!/bin/sh\nexec '{}' sandbox git-client --sock '{}' -- \"$@\"\n",
        exe.display(),
        socket_path.display()
    );
    fs::write(&shim_path, script)?;
    let mut perms = fs::metadata(&shim_path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&shim_path, perms)?;
    Ok(())
}

#[cfg(unix)]
fn handle_client(
    mut stream: UnixStream,
    repo_root: &Path,
    deny_read: &GlobSet,
    allow_read: &GlobSet,
) {
    let mut line = String::new();
    let read_ok = {
        let mut reader = BufReader::new(&stream);
        reader.read_line(&mut line).is_ok()
    };
    if !read_ok || line.trim().is_empty() {
        return;
    }
    let resp = match serde_json::from_str::<GitProxyRequest>(line.trim()) {
        Ok(req) => execute_filtered_git(repo_root, &req.args, deny_read, allow_read),
        Err(e) => GitProxyResponse {
            exit_code: 2,
            stdout: String::new(),
            stderr: format!("[braces git-proxy] invalid request: {e}\n"),
        },
    };
    if let Ok(json) = serde_json::to_string(&resp) {
        let _ = writeln!(stream, "{json}");
        let _ = stream.flush();
    }
}

fn execute_filtered_git(
    repo_root: &Path,
    args: &[String],
    deny_read: &GlobSet,
    allow_read: &GlobSet,
) -> GitProxyResponse {
    let Some(subcmd) = args.first().map(String::as_str) else {
        return denied_resp("empty git invocation");
    };
    let rest = &args[1..];
    if let Some(reason) = validate_git_args(subcmd, rest) {
        return denied_resp(&reason);
    }
    let mut cmd = Command::new("/usr/bin/git");
    cmd.current_dir(repo_root)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args([
            "--no-pager",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "diff.external=",
            "-c",
            "color.ui=false",
            subcmd,
        ]);
    if subcmd == "diff" {
        cmd.args(["--no-ext-diff", "--no-textconv", "--no-renames"]);
    }
    cmd.args(rest);
    let Ok(out) = cmd.output() else {
        return denied_resp("failed to spawn /usr/bin/git");
    };
    let raw_stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let filtered = match subcmd {
        "status" => filter_status_output(&raw_stdout, deny_read, allow_read),
        "diff" => filter_diff_output(&raw_stdout, deny_read, allow_read),
        _ => raw_stdout,
    };
    GitProxyResponse {
        exit_code: out.status.code().unwrap_or(1),
        stdout: filtered,
        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
    }
}

const FORBIDDEN_GIT_FLAGS: &[&str] = &[
    "-c",
    "-S",
    "-G",
    "-p",
    "--patch",
    "--no-index",
    "--ext-diff",
    "--textconv",
    "--find-object",
    "--grep",
    "--git-dir",
    "--work-tree",
    "--exec-path",
];

const FORBIDDEN_GIT_PREFIXES: &[&str] = &["--output", "-S", "-G", "--git-dir=", "--work-tree="];

fn validate_git_args(subcmd: &str, rest: &[String]) -> Option<String> {
    if !matches!(subcmd, "status" | "diff" | "log" | "rev-parse") {
        return Some(format!(
            "subcommand `git {subcmd}` is not permitted under blind isolation (allowed: status, diff, log, rev-parse)"
        ));
    }
    if let Some(err) = rest.iter().find_map(|arg| check_single_git_arg(arg)) {
        return Some(err);
    }
    if subcmd == "log"
        && !rest
            .iter()
            .any(|a| a == "--oneline" || a.starts_with("--format") || a == "-1")
    {
        return Some(
            "blind isolation requires `git log --oneline` or `-1` (no patch/pickaxe body)"
                .to_string(),
        );
    }
    None
}

fn check_single_git_arg(arg: &str) -> Option<String> {
    if arg.contains(':') {
        return Some(format!(
            "colon revision/blob syntax `{arg}` is forbidden under blind isolation"
        ));
    }
    if FORBIDDEN_GIT_FLAGS.contains(&arg)
        || FORBIDDEN_GIT_PREFIXES.iter().any(|p| arg.starts_with(p))
    {
        return Some(format!("flag `{arg}` is forbidden under blind isolation"));
    }
    None
}

fn is_path_denied(path: &str, deny_read: &GlobSet, allow_read: &GlobSet) -> bool {
    let norm = normalize_workspace_rel(path);
    if is_default_secret_path(&norm) {
        return true;
    }
    deny_read.is_match(&norm) && !allow_read.is_match(&norm)
}

fn filter_status_output(raw: &str, deny_read: &GlobSet, allow_read: &GlobSet) -> String {
    raw.lines()
        .filter(|line| {
            let candidate = line.get(3..).unwrap_or(line).trim();
            let path = candidate.rsplit(" -> ").next().unwrap_or(candidate).trim_matches('"');
            !is_path_denied(path, deny_read, allow_read)
        })
        .collect::<Vec<_>>()
        .join("\n")
        + if raw.ends_with('\n') { "\n" } else { "" }
}

fn filter_diff_output(raw: &str, deny_read: &GlobSet, allow_read: &GlobSet) -> String {
    let mut out = String::new();
    let mut keep = true;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("diff --git a/") {
            let path = rest.split(" b/").next().unwrap_or(rest).trim();
            keep = !is_path_denied(path, deny_read, allow_read);
        }
        if keep {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn denied_resp(reason: &str) -> GitProxyResponse {
    GitProxyResponse {
        exit_code: 126,
        stdout: String::new(),
        stderr: format!("[braces git-proxy] blocked: {reason}\n"),
    }
}
