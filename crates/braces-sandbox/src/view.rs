use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use braces_ir::{
    BracesManifest, IgnoreMatcher, Principal, classify_test_ownership,
    detect_inline_test_marker, is_default_secret_path, is_polyglot_test_path,
};
use globset::GlobSet;
use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};

use crate::SandboxError;
use crate::session::resolve_contracts_lock_path;
use crate::witness::build_glob_set;

static VIEW_TX_COUNTER: AtomicU64 = AtomicU64::new(1);
const MAX_VIEW_PATCH_BYTES: usize = 16 * 1024 * 1024;

const VIEW_SKIP_DIRS: &[&str] = &[
    ".git",
    ".braces",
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

/// Materialized `$TMPDIR/braces-views/<repo_id>/<tx>/` projected workspace with zero main-repo `.git/` touch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedView {
    pub repo_root: PathBuf,
    pub view_root: PathBuf,
    pub role: Principal,
    pub copied_files: Vec<String>,
    pub hidden_files: Vec<String>,
    pub public_api_notes: Vec<String>,
}

impl ProjectedView {
    /// Deletes the ephemeral projected view directory and its external metadata git dir (idempotent).
    pub fn cleanup(&self) -> Result<(), SandboxError> {
        let mut first_err: Option<std::io::Error> = None;
        if self.view_root.exists()
            && let Err(e) = fs::remove_dir_all(&self.view_root)
        {
            first_err = Some(e);
        }
        let git_meta = external_view_git_dir(&self.view_root);
        if git_meta.exists()
            && let Err(e) = fs::remove_dir_all(&git_meta)
            && first_err.is_none()
        {
            first_err = Some(e);
        }
        first_err.map_or(Ok(()), |e| Err(SandboxError::Io(e)))
    }
}

fn external_view_git_dir(view_root: &Path) -> PathBuf {
    let tx_name = view_root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("view");
    let parent = view_root.parent().unwrap_or(view_root);
    parent.join(format!(".{tx_name}.git"))
}

/// Summary of applying a validated projected view patch back to the repository working tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewApplyReport {
    pub applied_files: Vec<String>,
    pub patch_bytes: usize,
    pub view_cleaned: bool,
}

/// Materializes an isolated `$TMPDIR/braces-views/<repo_id>/<tx>/` workspace by directly copying
/// role-visible workspace files (never touching `<repo_root>/.git/`).
pub fn materialize_projected_view(
    repo_root: &Path,
    role: Principal,
    manifest: &BracesManifest,
) -> Result<ProjectedView, SandboxError> {
    let canon_repo = fs::canonicalize(repo_root)?;
    let view_root = allocate_view_dir(&canon_repo)?;
    let policy = manifest.sandbox.policy_for_principal(role);
    let deny_read = build_glob_set(&policy.deny_read)?;
    let allow_read = build_glob_set(&policy.allow_read)?;
    let ignore_matcher = compile_view_ignores(&manifest.project.ignores)?;

    let (copied_files, hidden_files) = copy_visible_files(
        &canon_repo,
        &view_root,
        role,
        &ViewFilterSets {
            deny_read: &deny_read,
            allow_read: &allow_read,
            ignore_matcher: &ignore_matcher,
        },
    )?;

    let public_api_notes = if role == Principal::BlindTester {
        extract_public_api_surface(&canon_repo, &view_root)
    } else {
        Vec::new()
    };

    init_isolated_view_git(&view_root)?;
    Ok(ProjectedView {
        repo_root: canon_repo,
        view_root,
        role,
        copied_files,
        hidden_files,
        public_api_notes,
    })
}

/// Amends any newly written tool-generated policy files into the view's `HEAD` baseline commit
/// so no-op runs emit an empty diff and never leak generated configs back to the main repository.
pub(crate) fn commit_view_baseline_overlay(view_root: &Path) -> Result<(), SandboxError> {
    run_isolated_git(view_root, &["add", "-A"])?;
    run_isolated_git(
        view_root,
        &[
            "-c",
            "user.name=braces",
            "-c",
            "user.email=braces@local",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--amend",
            "--no-edit",
            "--no-gpg-sign",
            "--no-verify",
            "--allow-empty",
            "-q",
        ],
    )?;
    Ok(())
}

/// Captures `(changed_rel_paths, binary_patch_bytes)` from an ephemeral projected view.
///
/// Uses `-z --raw --no-renames` to prevent C-quoted Unicode path bypasses and reject
/// any `120000` symlink or `160000` gitlink/submodule creation or modification.
pub fn extract_view_diff(view: &ProjectedView) -> Result<(Vec<String>, Vec<u8>), SandboxError> {
    run_isolated_git(&view.view_root, &["add", "-A"])?;
    let raw_z = run_isolated_git(
        &view.view_root,
        &["diff", "--cached", "--raw", "-z", "--no-renames", "HEAD"],
    )?;
    let changed = parse_raw_z_and_reject_symlinks(&raw_z)?;
    if changed.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let patch = run_isolated_git_bounded(
        &view.view_root,
        &["diff", "--cached", "--binary", "--no-ext-diff", "--no-textconv", "HEAD"],
        MAX_VIEW_PATCH_BYTES,
    )?;
    Ok((changed, patch))
}

fn parse_raw_z_and_reject_symlinks(raw: &[u8]) -> Result<Vec<String>, SandboxError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut parts = raw.split(|&b| b == 0).filter(|s| !s.is_empty());
    let mut paths = Vec::new();
    let mut violations = Vec::new();
    while let (Some(meta), Some(path_bytes)) = (parts.next(), parts.next()) {
        let meta_str = String::from_utf8_lossy(meta);
        let path = String::from_utf8_lossy(path_bytes).replace('\\', "/");
        let new_mode = meta_str.split_whitespace().nth(1).unwrap_or_default();
        if new_mode == "120000" {
            violations.push(format!("{path} (symlink mode 120000 forbidden)"));
        } else if new_mode == "160000" {
            violations.push(format!("{path} (gitlink/submodule mode 160000 forbidden)"));
        } else {
            paths.push(path);
        }
    }
    if !violations.is_empty() {
        return Err(SandboxError::WitnessWriteViolation(violations));
    }
    Ok(paths)
}

/// Validates that every path modified in a projected view is writable by `role`,
/// outside `control_plane_paths` / `l1_paths`, and within `BlindTester`'s test whitelist.
pub fn validate_view_write_paths(
    repo_root: &Path,
    role: Principal,
    manifest: &BracesManifest,
    changed_paths: &[String],
) -> Result<(), SandboxError> {
    let principal = role;
    let policy = manifest.sandbox.policy_for_principal(principal);
    let mut cp_pats = manifest.sandbox.control_plane_paths.clone();
    let shard_dir = manifest.ratchet.sharded_baseline_dir.trim_end_matches('/');
    if !shard_dir.is_empty() {
        cp_pats.push(format!("{shard_dir}/**"));
    }
    if !manifest.ratchet.waivers_file.is_empty() {
        cp_pats.push(manifest.ratchet.waivers_file.clone());
    }
    if !manifest.ratchet.baseline_file.is_empty() {
        cp_pats.push(manifest.ratchet.baseline_file.clone());
    }
    let checker = WritePathChecker {
        principal,
        deny_write: build_glob_set(&policy.deny_write)?,
        control_plane: build_glob_set(&cp_pats)?,
        l1_paths: build_glob_set(&manifest.attestation.l1_paths)?,
        locked: load_locked_contract_set(repo_root),
        block_l1: principal != Principal::Orchestrator || manifest.sandbox.autonomous,
    };
    let violations: Vec<String> = changed_paths
        .iter()
        .filter_map(|raw| checker.check_path(raw))
        .collect();
    if violations.is_empty() {
        Ok(())
    } else {
        Err(SandboxError::WitnessWriteViolation(violations))
    }
}

struct WritePathChecker {
    principal: Principal,
    deny_write: GlobSet,
    control_plane: GlobSet,
    l1_paths: GlobSet,
    locked: BTreeSet<String>,
    block_l1: bool,
}

impl WritePathChecker {
    fn check_path(&self, raw: &str) -> Option<String> {
        let norm = raw.replace('\\', "/").trim_start_matches("./").to_string();
        if is_invalid_rel_path(&norm) {
            return Some(format!("{norm} (invalid path)"));
        }
        let lower = norm.to_ascii_lowercase();
        if self.is_blocked_by_policy(&norm, &lower) {
            return Some(norm);
        }
        if self.principal == Principal::BlindTester && !is_polyglot_test_path(&norm) {
            return Some(format!("{norm} (outside BlindTester test-file whitelist)"));
        }
        None
    }

    fn is_blocked_by_policy(&self, norm: &str, lower: &str) -> bool {
        let hit_secret = is_default_secret_path(norm) || is_default_secret_path(lower);
        let hit_cp = matches_either_case(&self.control_plane, norm, lower);
        let hit_deny = matches_either_case(&self.deny_write, norm, lower);
        let hit_l1 = self.block_l1 && matches_either_case(&self.l1_paths, norm, lower);
        let hit_lock = self.principal != Principal::Orchestrator && self.locked.contains(norm);
        hit_secret || hit_cp || hit_deny || hit_l1 || hit_lock
    }
}

fn is_invalid_rel_path(norm: &str) -> bool {
    norm.is_empty() || norm.starts_with('/') || norm.split('/').any(|s| s == "..")
}

fn matches_either_case(set: &GlobSet, norm: &str, lower: &str) -> bool {
    set.is_match(norm) || set.is_match(lower)
}

/// Extracts, validates, applies (`git apply --3way`) the view diff into `<repo_root>` working tree,
/// and immediately destroys the ephemeral view directory.
pub fn apply_view_diff_and_cleanup(
    view: &ProjectedView,
    manifest: &BracesManifest,
) -> Result<ViewApplyReport, SandboxError> {
    let res = apply_view_diff_inner(view, manifest);
    let cleaned = view.cleanup().is_ok();
    let mut report = res?;
    report.view_cleaned = cleaned;
    Ok(report)
}

fn apply_view_diff_inner(
    view: &ProjectedView,
    manifest: &BracesManifest,
) -> Result<ViewApplyReport, SandboxError> {
    let (changed, patch) = extract_view_diff(view)?;
    validate_view_write_paths(&view.repo_root, view.role, manifest, &changed)?;
    reject_ancestor_symlinks(&view.repo_root, &changed)?;
    if view.role.principal() == Principal::BlindTester && !patch.is_empty() {
        let diff_text = String::from_utf8_lossy(&patch);
        if diff_text.contains("\nGIT binary patch\n")
            || diff_text.starts_with("GIT binary patch\n")
        {
            return Err(SandboxError::WitnessWriteViolation(vec![
                "GIT binary patch forbidden in BlindTester view (bypasses oracle guard)"
                    .to_string(),
            ]));
        }
        crate::oracle_guard::check_oracle_tautology_for_repo(&view.repo_root, &diff_text)?;
    }
    if patch.is_empty() {
        return Ok(ViewApplyReport {
            applied_files: Vec::new(),
            patch_bytes: 0,
            view_cleaned: false,
        });
    }
    apply_binary_patch_3way(&view.repo_root, &patch)?;
    Ok(ViewApplyReport {
        applied_files: changed,
        patch_bytes: patch.len(),
        view_cleaned: false,
    })
}

/// Best-effort public API surface extractor for `BlindTester` views (degrades cleanly if tools are absent).
#[must_use]
pub fn extract_public_api_surface(repo_root: &Path, view_root: &Path) -> Vec<String> {
    let mut notes = Vec::new();
    let out_dir = view_root.join(".braces_public_api");
    if repo_root.join("Cargo.toml").is_file() {
        notes.push(probe_api_tool(
            "cargo-public-api",
            repo_root,
            &out_dir.join("rust_public_api.txt"),
            &["cargo", "public-api", "--simplified"],
        ));
    }
    if repo_root.join("go.mod").is_file() {
        notes.push(probe_api_tool(
            "go-doc",
            repo_root,
            &out_dir.join("go_public_api.txt"),
            &["go", "doc", "-all", "./..."],
        ));
    }
    if repo_root.join("tsconfig.json").is_file() {
        notes.push(probe_ts_declarations(repo_root, &out_dir.join("ts_dts")));
    }
    if repo_root.join("pyproject.toml").is_file() {
        notes.push(probe_api_tool(
            "stubgen",
            repo_root,
            &out_dir.join("python_stubs.log"),
            &["stubgen", "--version"],
        ));
    }
    notes
}

fn reject_ancestor_symlinks(repo_root: &Path, changed: &[String]) -> Result<(), SandboxError> {
    let mut violations = Vec::new();
    for rel in changed {
        let norm = rel.replace('\\', "/").trim_start_matches("./").to_string();
        let mut cur = repo_root.to_path_buf();
        for seg in norm.split('/').filter(|s| !s.is_empty()) {
            cur.push(seg);
            if let Ok(meta) = fs::symlink_metadata(&cur)
                && meta.file_type().is_symlink()
            {
                violations.push(format!("{norm} (symlink ancestor `{seg}` forbidden on apply)"));
                break;
            }
        }
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(SandboxError::WitnessWriteViolation(violations))
    }
}

fn allocate_view_dir(canon_repo: &Path) -> Result<PathBuf, SandboxError> {
    let repo_hash = blake3::hash(canon_repo.to_string_lossy().as_bytes())
        .to_hex()
        .to_string();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seq = VIEW_TX_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tx = format!("{nanos}-{}-{seq}", std::process::id());
    let repo_short = repo_hash.get(..16).unwrap_or(&repo_hash);
    let base = std::env::temp_dir().join("braces-views");
    create_private_dir_0700(&base)?;
    let repo_dir = base.join(repo_short);
    create_private_dir_0700(&repo_dir)?;
    let dir = repo_dir.join(tx);
    create_private_dir_0700(&dir)?;
    Ok(dir)
}

#[cfg(unix)]
fn create_private_dir_0700(dir: &Path) -> Result<(), SandboxError> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(SandboxError::Execution(format!(
                "refusing symlink or non-directory view path `{}`",
                dir.display()
            )));
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        return Ok(());
    }
    fs::DirBuilder::new()
        .recursive(false)
        .mode(0o700)
        .create(dir)?;
    Ok(())
}

#[cfg(not(unix))]
fn create_private_dir_0700(dir: &Path) -> Result<(), SandboxError> {
    fs::create_dir_all(dir)?;
    Ok(())
}

fn compile_view_ignores(ignores: &[String]) -> Result<IgnoreMatcher, SandboxError> {
    let mut pats: Vec<String> = VIEW_SKIP_DIRS.iter().map(|d| format!("{d}/**")).collect();
    pats.extend(ignores.iter().cloned());
    IgnoreMatcher::compile(&pats).map_err(|e| SandboxError::Execution(e.to_string()))
}

struct ViewFilterSets<'a> {
    deny_read: &'a GlobSet,
    allow_read: &'a GlobSet,
    ignore_matcher: &'a IgnoreMatcher,
}

fn copy_visible_files(
    repo_root: &Path,
    view_root: &Path,
    principal: Principal,
    filters: &ViewFilterSets<'_>,
) -> Result<(Vec<String>, Vec<String>), SandboxError> {
    let mut copied = Vec::new();
    let mut hidden = Vec::new();
    let prune = filters.ignore_matcher.clone();
    let root_buf = repo_root.to_path_buf();
    let mut walker = WalkBuilder::new(repo_root);
    walker
        .hidden(false)
        .follow_links(false)
        .git_ignore(true)
        .git_exclude(true)
        .filter_entry(move |e| filter_view_entry(e, &root_buf, &prune));

    for entry_res in walker.build() {
        let entry = entry_res?;
        if !entry
            .file_type()
            .is_some_and(|ft| ft.is_file() && !ft.is_symlink())
        {
            continue;
        }
        let rel = normalize_rel(repo_root, entry.path());
        if filters.ignore_matcher.is_ignored(&rel) {
            continue;
        }
        if is_hidden_for_view(entry.path(), &rel, principal, filters) {
            hidden.push(rel);
            continue;
        }
        let dst = view_root.join(&rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(entry.path(), &dst)?;
        copied.push(rel);
    }
    copied.sort();
    hidden.sort();
    Ok((copied, hidden))
}

fn filter_view_entry(entry: &ignore::DirEntry, root: &Path, prune: &IgnoreMatcher) -> bool {
    if entry.depth() == 0 {
        return true;
    }
    if entry
        .file_name()
        .to_str()
        .is_some_and(|name| VIEW_SKIP_DIRS.contains(&name))
    {
        return false;
    }
    if entry.file_type().is_some_and(|ft| ft.is_dir()) {
        let rel = normalize_rel(root, entry.path());
        return !prune.can_prune_dir(&rel);
    }
    true
}

fn is_hidden_for_view(
    abs_path: &Path,
    rel: &str,
    principal: Principal,
    filters: &ViewFilterSets<'_>,
) -> bool {
    if is_default_secret_path(rel) {
        return true;
    }
    let lower = rel.to_ascii_lowercase();
    if matches_either_case(filters.deny_read, rel, &lower)
        && !matches_either_case(filters.allow_read, rel, &lower)
    {
        return true;
    }
    if principal == Principal::BlindTester
        && let Ok(src) = fs::read_to_string(abs_path)
        && detect_inline_test_marker(&src).is_some()
        && classify_test_ownership(rel, true).is_some_and(|own| own.owner() != principal)
    {
        return true;
    }
    false
}

fn init_isolated_view_git(view_root: &Path) -> Result<(), SandboxError> {
    let git_meta = external_view_git_dir(view_root);
    create_private_dir_0700(&git_meta)?;
    run_isolated_git(view_root, &["init", "-q"])?;
    run_isolated_git(view_root, &["add", "-A"])?;
    run_isolated_git(
        view_root,
        &[
            "-c",
            "user.name=braces",
            "-c",
            "user.email=braces@local",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--no-gpg-sign",
            "--no-verify",
            "--allow-empty",
            "-qm",
            "base",
        ],
    )?;
    Ok(())
}

fn git_binary_path() -> &'static str {
    if Path::new("/usr/bin/git").is_file() {
        "/usr/bin/git"
    } else {
        "git"
    }
}

fn isolated_git_cmd(view_root: &Path, args: &[&str]) -> Command {
    let git_meta = external_view_git_dir(view_root);
    let mut cmd = Command::new(git_binary_path());
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_DIR", &git_meta)
        .env("GIT_WORK_TREE", view_root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "diff.external=",
            "-c",
            "core.symlinks=false",
            "-c",
            "core.attributesFile=/dev/null",
            "-c",
            "core.pager=cat",
        ])
        .args(args);
    cmd
}

fn run_isolated_git(dir: &Path, args: &[&str]) -> Result<Vec<u8>, SandboxError> {
    let out = isolated_git_cmd(dir, args)
        .output()
        .map_err(|e| SandboxError::Execution(format!("failed to invoke git: {e}")))?;
    if !out.status.success() {
        return Err(SandboxError::Execution(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(out.stdout)
}

fn run_isolated_git_bounded(
    dir: &Path,
    args: &[&str],
    max_bytes: usize,
) -> Result<Vec<u8>, SandboxError> {
    use std::io::Read;

    let mut child = isolated_git_cmd(dir, args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| SandboxError::Execution(format!("failed to spawn git: {e}")))?;
    let mut stdout_buf = Vec::new();
    let cap = u64::try_from(max_bytes).unwrap_or(u64::MAX).saturating_add(1);
    if let Some(out) = child.stdout.take() {
        out.take(cap).read_to_end(&mut stdout_buf)?;
    }
    if stdout_buf.len() > max_bytes {
        let _ = child.kill();
        let _ = child.wait();
        return Err(SandboxError::Execution(format!(
            "projected view patch exceeds {max_bytes}-byte limit"
        )));
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(SandboxError::Execution(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(stdout_buf)
}

fn apply_binary_patch_3way(repo_root: &Path, patch: &[u8]) -> Result<(), SandboxError> {
    let mut tmp = tempfile::Builder::new().prefix("braces-apply-idx-").tempfile()?;
    let has_repo_git = if let Some(dirs) = crate::session::resolve_git_dirs(repo_root) {
        let real_idx = dirs.git_dir.join("index");
        if real_idx.is_file() {
            let bytes = fs::read(&real_idx)?;
            tmp.write_all(&bytes)?;
            tmp.flush()?;
        }
        true
    } else {
        false
    };
    let tmp_idx = tmp.path().to_path_buf();
    run_git_apply_3way_with_index(repo_root, &tmp_idx, has_repo_git, patch)
}

fn run_git_apply_3way_with_index(
    repo_root: &Path,
    tmp_idx: &Path,
    has_repo_git: bool,
    patch: &[u8],
) -> Result<(), SandboxError> {
    // Dry-run check first so conflicts NEVER leave conflict markers or partial writes in repo_root.
    if has_repo_git {
        run_git_apply_cmd(repo_root, tmp_idx, &["apply", "--3way", "--check"], patch)?;
        run_git_apply_cmd(repo_root, tmp_idx, &["apply", "--3way"], patch)
    } else {
        run_git_apply_cmd(repo_root, tmp_idx, &["apply", "--check"], patch)?;
        run_git_apply_cmd(repo_root, tmp_idx, &["apply"], patch)
    }
}

fn run_git_apply_cmd(
    repo_root: &Path,
    tmp_idx: &Path,
    args: &[&str],
    patch: &[u8],
) -> Result<(), SandboxError> {
    let mut child = Command::new(git_binary_path())
        .arg("-C")
        .arg(repo_root)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_INDEX_FILE", tmp_idx)
        .args(["-c", "core.symlinks=false", "-c", "core.hooksPath=/dev/null"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| SandboxError::Execution(format!("failed to spawn git apply: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(patch)?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(SandboxError::Execution(format!(
            "git {} failed (conflicts or invalid patch; main repo untouched): {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

fn load_locked_contract_set(repo_root: &Path) -> BTreeSet<String> {
    let Some(lock_path) = resolve_contracts_lock_path(repo_root) else {
        return BTreeSet::new();
    };
    let Ok(raw) = fs::read_to_string(lock_path) else {
        return BTreeSet::new();
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return BTreeSet::new();
    };
    val.get("contracts")
        .and_then(serde_json::Value::as_object)
        .map(|obj| {
            obj.keys()
                .map(|k| k.replace('\\', "/").trim_start_matches("./").to_string())
                .collect()
        })
        .unwrap_or_default()
}

fn probe_api_tool(label: &str, repo_root: &Path, out_file: &Path, cmd_line: &[&str]) -> String {
    let Some((prog, args)) = cmd_line.split_first() else {
        return format!("{label}: skipped");
    };
    match Command::new(prog).current_dir(repo_root).args(args).output() {
        Ok(out) if out.status.success() => {
            if let Some(parent) = out_file.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(out_file, &out.stdout);
            format!("{label}: extracted")
        }
        Ok(_) | Err(_) => format!("{label}: unavailable (degraded)"),
    }
}

fn probe_ts_declarations(repo_root: &Path, out_dir: &Path) -> String {
    let _ = fs::create_dir_all(out_dir);
    let out = Command::new("tsc")
        .current_dir(repo_root)
        .args(["--emitDeclarationOnly", "--declaration", "--outDir"])
        .arg(out_dir)
        .output();
    match out {
        Ok(o) if o.status.success() => "tsc-dts: extracted".to_string(),
        _ => "tsc-dts: unavailable (degraded)".to_string(),
    }
}

fn normalize_rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}
