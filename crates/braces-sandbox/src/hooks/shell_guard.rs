use std::path::Path;

use crate::hooks::{HookOutcome, PathPolicySet};

const FORBIDDEN_GOVERNANCE_FLAGS: &[(&str, &str)] = &[
    ("--no-verify", "bypassing Git verification hooks via `--no-verify` is forbidden"),
    ("core.hookspath", "overriding `core.hooksPath` to bypass governance hooks is forbidden"),
    ("braces guard accept", "agents must never invoke `braces guard accept` (human SSH signature required)"),
    ("braces ratchet init", "resetting ratchet baseline via `braces ratchet init` is forbidden"),
    ("braces_sandbox_role=", "mutating `BRACES_SANDBOX_ROLE` to self-escalate is forbidden"),
];

const DIRECT_GIT_LEAK_SUBCMDS: &[&str] = &[
    "git cat-file",
    "git archive",
    "git bundle",
    "git fast-export",
    "git show ",
];

/// Lightweight governance-flag and direct-path pre-flight guard (`<= 140` LOC).
///
/// File read/write isolation is enforced unconditionally by the OS kernel sandbox
/// (`Seatbelt` / `Landlock`), never by brittle userspace shell AST guesswork.
pub(super) fn inspect_shell_command(
    command: &str,
    _cwd_hint: Option<&Path>,
    _repo_root: &Path,
    policies: &PathPolicySet,
) -> Option<(HookOutcome, String)> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some((_, reason)) = FORBIDDEN_GOVERNANCE_FLAGS
        .iter()
        .find(|(needle, _)| lower.contains(needle))
    {
        return Some((HookOutcome::Block, (*reason).to_string()));
    }
    if policies.has_read_restrictions()
        && let Some(hit) = check_direct_git_leak(&lower)
    {
        return Some(hit);
    }
    check_explicit_protected_tokens(trimmed, policies)
}

fn check_direct_git_leak(lower: &str) -> Option<(HookOutcome, String)> {
    if let Some(sub) = DIRECT_GIT_LEAK_SUBCMDS.iter().find(|s| lower.contains(*s)) {
        return Some((
            HookOutcome::Block,
            format!(
                "blind isolation active: `{}` can bypass workspace file boundaries via `.git/objects`; use `git status` or `git diff` inside `braces sandbox run`",
                sub.trim()
            ),
        ));
    }
    if lower.contains("git log")
        && [" -s", " -g", " -p"].iter().any(|flag| lower.contains(flag))
    {
        return Some((
            HookOutcome::Block,
            "blind isolation active: `git log -p/-S/-G` is blocked to prevent `.git/objects` side-channel leaks".to_string(),
        ));
    }
    None
}

fn check_explicit_protected_tokens(
    command: &str,
    policies: &PathPolicySet,
) -> Option<(HookOutcome, String)> {
    let tokens: Vec<&str> = command.split_whitespace().collect();
    let is_write_like = tokens.iter().any(|t| {
        matches!(
            *t,
            ">" | ">>" | "tee" | "rm" | "mv" | "cp" | "chmod" | "truncate" | "sed" | "perl"
        ) || t.starts_with('>')
    });
    for raw in &tokens {
        let tok = raw.trim_matches(['\'', '"', ';', '(', ')']);
        if tok.is_empty() || tok.starts_with('-') {
            continue;
        }
        let norm = braces_ir::normalize_workspace_rel(tok);
        if braces_ir::is_default_secret_path(&norm) {
            return Some((
                HookOutcome::Block,
                format!("secret access denied: `{norm}` is protected by FileClass::Secret"),
            ));
        }
        if is_write_like && let Some(dec) = policies.check_write_path(&norm) {
            return Some(dec);
        }
        if policies.has_read_restrictions() && let Some(dec) = policies.check_read_path(&norm) {
            return Some(dec);
        }
    }
    None
}
