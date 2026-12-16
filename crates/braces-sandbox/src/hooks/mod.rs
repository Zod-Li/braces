mod payload;
mod shell_cmds;
mod shell_find;
mod shell_flow;
mod shell_glob;
mod shell_guard;
mod shell_lex;
mod shell_pipe;
mod shell_redir;
mod shell_script_policy;
mod shell_writers;
mod stop_breaker;
mod wire;

use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use braces_ir::{BracesManifest, SandboxRole};
use globset::GlobSet;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::SandboxError;
use crate::witness::build_glob_set;

pub use self::payload::{extract_edited_rel_path, extract_workspace_root_hint};
pub use self::stop_breaker::{
    StopLoopAction, check_and_record_stop_failure, classify_stop_payload, clear_stop_failure_state,
};
pub use self::wire::{HookWireFormat, HookWireResponse, render_hook_wire_response};

use self::payload::{ToolKind, parse_hook_payload};
use self::shell_guard::inspect_shell_command;

/// Lifecycle hook phase invoked by coding agents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookPhase {
    PreTool,
    PostTool,
    Stop,
}

/// Deterministic decision emitted by `braces hook`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookOutcome {
    Allow,
    Block,
    ForceAsk,
}

/// Canonical hook decision before agent-specific wire protocol formatting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookDecision {
    pub outcome: HookOutcome,
    pub reason: String,
    pub agent: String,
    pub phase: HookPhase,
}

/// Request context passed to [`evaluate_hook_event`].
pub struct HookEvalContext<'a> {
    pub repo_root: &'a Path,
    pub manifest: &'a BracesManifest,
    pub phase: HookPhase,
    pub agent: &'a str,
    pub role_opt: Option<SandboxRole>,
    pub payload_json: &'a str,
}

struct CompiledRolePolicy {
    role: SandboxRole,
    deny_read: GlobSet,
    deny_read_raw: Vec<String>,
    allow_read: GlobSet,
    deny_write: GlobSet,
    deny_write_raw: Vec<String>,
}

pub(super) struct PathPolicySet {
    repo_root: PathBuf,
    role_policy: Option<CompiledRolePolicy>,
    control_plane: GlobSet,
    control_plane_raw: Vec<String>,
    l1_paths: GlobSet,
    l1_raw: Vec<String>,
    locked_contracts: BTreeSet<String>,
}

impl PathPolicySet {
    fn compile(
        repo_root: &Path,
        manifest: &BracesManifest,
        role: Option<SandboxRole>,
    ) -> Result<Self, SandboxError> {
        let control_plane = build_glob_set(&manifest.sandbox.control_plane_paths)?;
        let l1_paths = build_glob_set(&manifest.attestation.l1_paths)?;
        let role_policy = match role {
            Some(r) => {
                let pol = manifest.sandbox.policy_for_role(r);
                Some(CompiledRolePolicy {
                    role: r,
                    deny_read: build_glob_set(&pol.deny_read)?,
                    deny_read_raw: pol.deny_read,
                    allow_read: build_glob_set(&pol.allow_read)?,
                    deny_write: build_glob_set(&pol.deny_write)?,
                    deny_write_raw: pol.deny_write,
                })
            }
            None => None,
        };
        let locked_contracts = load_locked_contracts(repo_root);
        Ok(Self {
            repo_root: repo_root.to_path_buf(),
            role_policy,
            control_plane,
            control_plane_raw: manifest.sandbox.control_plane_paths.clone(),
            l1_paths,
            l1_raw: manifest.attestation.l1_paths.clone(),
            locked_contracts,
        })
    }

    pub(super) fn role(&self) -> Option<SandboxRole> {
        self.role_policy.as_ref().map(|p| p.role)
    }

    pub(super) fn has_read_restrictions(&self) -> bool {
        self.role_policy
            .as_ref()
            .is_some_and(|p| !p.deny_read_raw.is_empty())
    }

    pub(super) fn protected_write_probes(&self) -> Vec<String> {
        let mut out = Vec::new();
        push_pattern_probes(&self.control_plane_raw, &mut out);
        push_pattern_probes(&self.l1_raw, &mut out);
        out.extend(self.locked_contracts.iter().cloned());
        if let Some(rp) = &self.role_policy {
            push_pattern_probes(&rp.deny_write_raw, &mut out);
        }
        out
    }

    pub(super) fn protected_read_probes(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(rp) = &self.role_policy {
            push_pattern_probes(&rp.deny_read_raw, &mut out);
        }
        out
    }

    pub(super) fn check_write_path(&self, norm: &str) -> Option<(HookOutcome, String)> {
        if norm.is_empty() {
            return None;
        }
        if matches_path_or_dir(&self.control_plane, norm)
            || overlaps_protected_subtree(&self.control_plane_raw, norm)
        {
            return Some((
                HookOutcome::Block,
                format!(
                    "modifying zero-trust runtime control-plane path `{norm}` is forbidden"
                ),
            ));
        }
        let role = self.role();
        if overlaps_locked_contracts(&self.locked_contracts, norm)
            && !matches!(role, Some(SandboxRole::Architect | SandboxRole::Contract))
        {
            return Some((
                HookOutcome::Block,
                format!("Stage-2 locked contract `{norm}` cannot be modified during implementation"),
            ));
        }
        self.check_l1_or_role_write_path(norm, role)
    }

    fn check_l1_or_role_write_path(
        &self,
        norm: &str,
        role: Option<SandboxRole>,
    ) -> Option<(HookOutcome, String)> {
        if matches_path_or_dir(&self.l1_paths, norm)
            || overlaps_protected_subtree(&self.l1_raw, norm)
        {
            let outcome = if matches!(role, Some(SandboxRole::Worker | SandboxRole::BlindTdd)) {
                HookOutcome::Block
            } else {
                HookOutcome::ForceAsk
            };
            return Some((
                outcome,
                format!(
                    "writing to L1 human-gated path `{norm}` requires `force_ask` confirmation"
                ),
            ));
        }
        if let Some(rp) = &self.role_policy
            && (matches_path_or_dir(&rp.deny_write, norm)
                || overlaps_protected_subtree(&rp.deny_write_raw, norm))
        {
            return Some((
                HookOutcome::Block,
                format!(
                    "role `{}` is forbidden from modifying protected path `{norm}`",
                    rp.role
                ),
            ));
        }
        None
    }

    pub(super) fn check_read_path_with_mode(&self, norm: &str, recursive: bool) -> Option<String> {
        let rp = self.role_policy.as_ref()?;
        if norm.is_empty() {
            return None;
        }
        if matches_path_or_dir(&rp.deny_read, norm) && !rp.allow_read.is_match(norm) {
            return Some(format!(
                "blind isolation active: role `{}` is forbidden from reading `{norm}`",
                rp.role
            ));
        }
        if recursive
            && !rp.allow_read.is_match(norm)
            && (overlaps_protected_subtree(&rp.deny_read_raw, norm)
                || subtree_contains_denied_entry(
                    &self.repo_root,
                    norm,
                    &rp.deny_read,
                    &rp.allow_read,
                ))
        {
            return Some(format!(
                "blind isolation active: role `{}` cannot recursively scan `{norm}` because it overlaps protected read-denied paths; scope the search to an allowed subdirectory",
                rp.role
            ));
        }
        None
    }
}

/// Resolves effective hook role (`CLI --role` > `BRACES_SANDBOX_ROLE` env > manifest profile default).
#[must_use]
pub fn resolve_effective_hook_role(
    manifest: &BracesManifest,
    cli_role: Option<SandboxRole>,
    env_role: Option<&str>,
) -> Option<SandboxRole> {
    if cli_role.is_some() {
        return cli_role;
    }
    if let Some(raw) = env_role
        && let Ok(parsed) = raw.parse::<SandboxRole>()
    {
        return Some(parsed);
    }
    manifest
        .sandbox
        .effective_default_hook_role(&manifest.project.profiles)
}

/// Evaluates an agent tool/stop hook payload against zero-trust sandbox, control-plane, contract-lock, and L1 rules.
pub fn evaluate_hook_event(ctx: &HookEvalContext<'_>) -> Result<HookDecision, SandboxError> {
    let parsed = parse_hook_payload(ctx.repo_root, ctx.payload_json)?;
    let policies = PathPolicySet::compile(ctx.repo_root, ctx.manifest, ctx.role_opt)?;

    if (parsed.tool_kind == ToolKind::Shell || !parsed.command.is_empty())
        && let Some((outcome, reason)) = inspect_shell_command(
            &parsed.command,
            parsed.cwd_hint.as_deref(),
            ctx.repo_root,
            &policies,
        )
    {
        return Ok(make_decision(ctx, outcome, reason));
    }

    if let Some((outcome, reason)) = evaluate_non_shell_paths(
        ctx.repo_root,
        &parsed,
        &policies,
    ) {
        return Ok(make_decision(ctx, outcome, reason));
    }

    Ok(make_decision(ctx, HookOutcome::Allow, "ok".to_string()))
}

fn evaluate_non_shell_paths(
    repo_root: &Path,
    parsed: &self::payload::ParsedHookPayload,
    policies: &PathPolicySet,
) -> Option<(HookOutcome, String)> {
    let cwd = parsed.cwd_hint.as_deref().unwrap_or(repo_root);
    match parsed.tool_kind {
        ToolKind::Write => evaluate_non_shell_writes(repo_root, cwd, &parsed.target_paths, policies),
        ToolKind::Read | ToolKind::Other => evaluate_non_shell_reads(
            repo_root,
            cwd,
            &parsed.target_paths,
            parsed.is_recursive_read,
            policies,
        ),
        ToolKind::Shell => None,
    }
}

fn evaluate_non_shell_writes(
    repo_root: &Path,
    cwd: &Path,
    target_paths: &[String],
    policies: &PathPolicySet,
) -> Option<(HookOutcome, String)> {
    let probes = policies.protected_write_probes();
    for path in target_paths {
        let cands = match shell_glob::expand_path_candidates(repo_root, cwd, path, &probes, true) {
            Ok(c) => c,
            Err(hit) => return Some(hit),
        };
        if let Some(hit) = cands.iter().find_map(|p| policies.check_write_path(p)) {
            return Some(hit);
        }
    }
    None
}

fn evaluate_non_shell_reads(
    repo_root: &Path,
    cwd: &Path,
    target_paths: &[String],
    recursive: bool,
    policies: &PathPolicySet,
) -> Option<(HookOutcome, String)> {
    let probes = policies.protected_read_probes();
    for path in target_paths {
        let Ok(cands) = shell_glob::expand_path_candidates(repo_root, cwd, path, &probes, false)
        else {
            continue;
        };
        if let Some(reason) = cands
            .iter()
            .find_map(|p| policies.check_read_path_with_mode(p, recursive))
        {
            return Some((HookOutcome::Block, reason));
        }
    }
    None
}

fn make_decision(ctx: &HookEvalContext<'_>, outcome: HookOutcome, reason: String) -> HookDecision {
    HookDecision {
        outcome,
        reason,
        agent: ctx.agent.to_string(),
        phase: ctx.phase,
    }
}

fn matches_path_or_dir(glob_set: &GlobSet, norm: &str) -> bool {
    let trimmed = norm.trim_end_matches('/');
    glob_set.is_match(trimmed) || glob_set.is_match(format!("{trimmed}/__braces_probe__"))
}

fn overlaps_protected_subtree(patterns: &[String], norm: &str) -> bool {
    let clean = norm.trim_end_matches('/');
    if clean == "." {
        return !patterns.is_empty();
    }
    let dir_prefix = format!("{clean}/");
    let clean_segs: Vec<&str> = clean.split('/').filter(|s| !s.is_empty()).collect();
    patterns.iter().any(|pat| {
        let lit = literal_pattern_prefix(pat);
        (!lit.is_empty() && (lit == clean || lit.starts_with(&dir_prefix)))
            || dir_matches_pattern_prefix(&clean_segs, pat)
    })
}

fn dir_matches_pattern_prefix(dir_segs: &[&str], pat: &str) -> bool {
    if dir_segs.is_empty() {
        return false;
    }
    let norm = pat.replace('\\', "/");
    let pat_segs: Vec<&str> = norm
        .trim_start_matches("./")
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if pat_segs.first() == Some(&"**") {
        return false;
    }
    for (idx, d) in dir_segs.iter().enumerate() {
        let Some(p) = pat_segs.get(idx) else {
            return false;
        };
        if *p == "**" {
            return true;
        }
        if !globset::Glob::new(p).is_ok_and(|g| g.compile_matcher().is_match(d)) {
            return false;
        }
    }
    true
}

const MAX_RECURSIVE_SUBTREE_SCAN: usize = 2048;

fn subtree_contains_denied_entry(
    repo_root: &Path,
    norm: &str,
    deny_read: &GlobSet,
    allow_read: &GlobSet,
) -> bool {
    let start = repo_root.join(norm.trim_end_matches('/'));
    if !start.is_dir() {
        return false;
    }
    let mut queue = VecDeque::from([start]);
    let mut seen = 0usize;
    while let Some(cur) = queue.pop_front() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            seen += 1;
            if seen > MAX_RECURSIVE_SUBTREE_SCAN {
                return true;
            }
            if inspect_subtree_entry(repo_root, &entry, deny_read, allow_read, &mut queue) {
                return true;
            }
        }
    }
    false
}

fn inspect_subtree_entry(
    repo_root: &Path,
    entry: &fs::DirEntry,
    deny_read: &GlobSet,
    allow_read: &GlobSet,
    queue: &mut VecDeque<PathBuf>,
) -> bool {
    let path = entry.path();
    let rel = path
        .strip_prefix(repo_root)
        .unwrap_or(&path)
        .to_string_lossy()
        .replace('\\', "/");
    if matches_path_or_dir(deny_read, &rel) && !allow_read.is_match(&rel) {
        return true;
    }
    let Ok(ft) = entry.file_type() else {
        return false;
    };
    let name = entry.file_name();
    let skip_dir = matches!(name.to_str(), Some(".git" | "target" | "node_modules"));
    if ft.is_dir() && !skip_dir {
        queue.push_back(path);
    }
    false
}

fn literal_pattern_prefix(pat: &str) -> String {
    let norm = pat.replace('\\', "/");
    let segs: Vec<&str> = norm
        .trim_start_matches("./")
        .split('/')
        .take_while(|seg| !seg.is_empty() && !seg.contains(['*', '?', '[', '{']))
        .collect();
    segs.join("/")
}

fn overlaps_locked_contracts(locked: &BTreeSet<String>, norm: &str) -> bool {
    let clean = norm.trim_end_matches('/');
    if clean == "." {
        return !locked.is_empty();
    }
    let dir_prefix = format!("{clean}/");
    locked
        .iter()
        .any(|c| c == clean || c.starts_with(&dir_prefix))
}

fn push_pattern_probes(patterns: &[String], out: &mut Vec<String>) {
    for pat in patterns {
        let norm = pat.replace('\\', "/");
        let trimmed = norm.trim_start_matches("./");
        let concrete = trimmed
            .replace("**/", "")
            .replace("/**", "/__braces_probe__")
            .replace('*', "__braces_probe__");
        if !concrete.is_empty() && !out.contains(&concrete) {
            out.push(concrete);
        }
        let lit = literal_pattern_prefix(trimmed);
        if !lit.is_empty() && !out.contains(&lit) {
            out.push(lit);
        }
    }
}

fn load_locked_contracts(repo_root: &Path) -> BTreeSet<String> {
    let lock_path = repo_root
        .join(".git")
        .join("braces")
        .join("contracts.lock.json");
    let Ok(raw) = fs::read_to_string(lock_path) else {
        return BTreeSet::new();
    };
    let Ok(parsed) = serde_json::from_str::<Value>(&raw) else {
        return BTreeSet::new();
    };
    parsed
        .get("contracts")
        .and_then(Value::as_object)
        .map(|obj| {
            obj.keys()
                .map(|k| k.replace('\\', "/").trim_start_matches("./").to_string())
                .collect()
        })
        .unwrap_or_default()
}
