use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use braces_ir::SandboxRole;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::seatbelt::role_label;

const SESSION_ID_KEYS: &[&str] = &[
    "conversationId",
    "conversation_id",
    "session_id",
    "sessionId",
    "trajectory_id",
];

/// Write-once session anchor and epistemic write-exclusion latch stored under `.git/braces/sessions/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSeal {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<SandboxRole>,
    pub base_tree_oid: String,
    #[serde(default)]
    pub read_tests: bool,
    #[serde(default)]
    pub wrote_prod: bool,
    #[serde(default)]
    pub wrote_tests: bool,
}

/// Extracts a stable session/conversation identifier from a host hook JSON payload.
#[must_use]
pub fn extract_session_id(payload_json: &str) -> String {
    if let Ok(val) = serde_json::from_str::<Value>(payload_json) {
        for key in SESSION_ID_KEYS {
            if let Some(id) = val
                .get(*key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return sanitize_session_id(id);
            }
        }
    }
    "default".to_string()
}

/// Loads an existing session `.seal` or atomically initializes one (`O_CREAT | O_EXCL`) with `base_tree_oid`.
#[must_use]
pub fn load_or_init_session_seal(
    repo_root: &Path,
    session_id: &str,
    role: Option<SandboxRole>,
) -> SessionSeal {
    let seal_path = resolve_session_seal_path(repo_root, session_id);
    if let Ok(raw) = fs::read_to_string(&seal_path)
        && let Ok(existing) = serde_json::from_str::<SessionSeal>(&raw)
    {
        return existing;
    }
    let fresh = SessionSeal {
        session_id: sanitize_session_id(session_id),
        role,
        base_tree_oid: capture_worktree_oid(repo_root).unwrap_or_default(),
        read_tests: false,
        wrote_prod: false,
        wrote_tests: false,
    };
    if let Some(parent) = seal_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut file) = OpenOptions::new().write(true).create_new(true).open(&seal_path)
        && let Ok(body) = serde_json::to_string_pretty(&fresh)
    {
        let _ = file.write_all(body.as_bytes());
        return fresh;
    }
    fs::read_to_string(&seal_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<SessionSeal>(&raw).ok())
        .unwrap_or(fresh)
}

/// Monotonic latch flag updates recorded during Coordinator mode evaluation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LatchDelta {
    pub read_tests: bool,
    pub wrote_prod: bool,
    pub wrote_tests: bool,
}

/// Persists updated Coordinator epistemic latch flags without altering write-once `base_tree_oid` or `role`.
pub fn update_session_latch(repo_root: &Path, session_id: &str, delta: LatchDelta) {
    let seal_path = resolve_session_seal_path(repo_root, session_id);
    let mut seal = load_or_init_session_seal(repo_root, session_id, None);
    let changed = (delta.read_tests && !seal.read_tests)
        || (delta.wrote_prod && !seal.wrote_prod)
        || (delta.wrote_tests && !seal.wrote_tests);
    if !changed {
        return;
    }
    seal.read_tests |= delta.read_tests;
    seal.wrote_prod |= delta.wrote_prod;
    seal.wrote_tests |= delta.wrote_tests;
    if let Some(parent) = seal_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = seal_path.with_extension("seal.tmp");
    if let Ok(body) = serde_json::to_string_pretty(&seal)
        && fs::write(&tmp, body).is_ok()
    {
        let _ = fs::rename(&tmp, &seal_path);
    }
}

/// Creates a dedicated git worktree with a write-once `<gitdir>/braces_session.seal` binding `role`.
pub fn create_sealed_worktree(
    repo_root: &Path,
    role: SandboxRole,
    dest_path: &Path,
    branch: Option<&str>,
) -> Result<SessionSeal, String> {
    let mut cmd = Command::new("/usr/bin/git");
    cmd.arg("-C").arg(repo_root).args(["worktree", "add"]);
    if let Some(b) = branch {
        cmd.args(["-b", b]);
    } else {
        cmd.arg("--detach");
    }
    cmd.arg(dest_path);
    let out = cmd
        .output()
        .map_err(|e| format!("failed to spawn git worktree add: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git worktree add failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let sid = format!("worktree-{}", role_label(role));
    Ok(load_or_init_session_seal(dest_path, &sid, Some(role)))
}

/// Captures the exact git tree OID of the current working tree (`HEAD` + unstaged + untracked)
/// using a throwaway `GIT_INDEX_FILE` (`< 15ms`, zero mutation to `.git/index`).
#[must_use]
pub fn capture_worktree_oid(repo_root: &Path) -> Option<String> {
    if !repo_root.join(".git").exists() {
        return None;
    }
    let tmp = tempfile::Builder::new()
        .prefix("braces-idx-")
        .tempfile()
        .ok()?;
    let idx_path = tmp.path().to_path_buf();
    drop(tmp);
    let _ = fs::remove_file(&idx_path);

    let _ = Command::new("/usr/bin/git")
        .arg("-C")
        .arg(repo_root)
        .env("GIT_INDEX_FILE", &idx_path)
        .args(["read-tree", "HEAD"])
        .output();
    let add_ok = Command::new("/usr/bin/git")
        .arg("-C")
        .arg(repo_root)
        .env("GIT_INDEX_FILE", &idx_path)
        .args(["add", "-A"])
        .output()
        .is_ok_and(|o| o.status.success());
    let oid = if add_ok {
        Command::new("/usr/bin/git")
            .arg("-C")
            .arg(repo_root)
            .env("GIT_INDEX_FILE", &idx_path)
            .arg("write-tree")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    let _ = fs::remove_file(&idx_path);
    oid
}

/// Returns the sorted repo-relative paths modified between `base_oid` and `curr_oid`.
/// Returns an empty list in `O(1)` when `base_oid == curr_oid`.
#[must_use]
pub fn diff_worktree_files(repo_root: &Path, base_oid: &str, curr_oid: &str) -> Vec<String> {
    if base_oid.is_empty() || curr_oid.is_empty() || base_oid == curr_oid {
        return Vec::new();
    }
    let Ok(out) = Command::new("/usr/bin/git")
        .arg("-C")
        .arg(repo_root)
        .args(["diff-tree", "-r", "--name-only", base_oid, curr_oid])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| l.replace('\\', "/"))
        .collect()
}

/// Resolves the seal file path: worktrees pin `<gitdir>/braces_session.seal`, normal repos use `.git/braces/sessions/<id>.seal`.
#[must_use]
pub fn resolve_session_seal_path(repo_root: &Path, session_id: &str) -> PathBuf {
    let dot_git = repo_root.join(".git");
    if dot_git.is_file()
        && let Ok(raw) = fs::read_to_string(&dot_git)
        && let Some(rest) = raw.trim().strip_prefix("gitdir:")
    {
        let p = PathBuf::from(rest.trim());
        let gdir = if p.is_absolute() { p } else { repo_root.join(p) };
        return gdir.join("braces_session.seal");
    }
    dot_git
        .join("braces")
        .join("sessions")
        .join(format!("{}.seal", sanitize_session_id(session_id)))
}

/// Shell-quotes `raw` using POSIX single quotes so `PreToolUse` overwrite wrapping cannot break tokenization.
#[must_use]
pub fn shell_single_quote(raw: &str) -> String {
    let escaped = raw.replace('\'', "'\"'\"'");
    format!("'{escaped}'")
}

fn sanitize_session_id(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .take(64)
        .collect();
    if clean.is_empty() {
        "default".to_string()
    } else {
        clean
    }
}
