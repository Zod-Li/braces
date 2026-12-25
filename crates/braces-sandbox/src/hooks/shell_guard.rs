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
    "cat-file",
    "archive",
    "bundle",
    "fast-export",
    "show",
];

/// Lightweight governance-flag and direct-path pre-flight guard.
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
    let norm_tokens = tokenize_shell_normalized(&lower);
    if let Some(hit) = check_normalized_governance(&norm_tokens) {
        return Some(hit);
    }
    if policies.has_read_restrictions()
        && let Some(hit) = check_direct_git_leak(&norm_tokens)
    {
        return Some(hit);
    }
    check_explicit_protected_tokens(trimmed, policies)
}

fn tokenize_shell_normalized(lower: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut escape = false;
    for ch in lower.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            continue;
        }
        match ch {
            '\\' => escape = true,
            '\'' | '"' => {}
            c if c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')') => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            other => cur.push(other),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn check_normalized_governance(tokens: &[String]) -> Option<(HookOutcome, String)> {
    for (idx, tok) in tokens.iter().enumerate() {
        if tok.starts_with("braces_sandbox_role=")
            || (tok == "unset" && tokens.get(idx + 1).is_some_and(|n| n == "braces_sandbox_role"))
        {
            return Some((
                HookOutcome::Block,
                "mutating or clearing `BRACES_SANDBOX_ROLE` to self-escalate is forbidden"
                    .to_string(),
            ));
        }
    }
    let pos = extract_positional_tokens(tokens);
    for win in pos.windows(3) {
        if let Some(hit) = match_braces_subcmd_triple(win[0], win[1], win[2]) {
            return Some(hit);
        }
    }
    None
}

fn extract_positional_tokens(tokens: &[String]) -> Vec<&str> {
    let mut pos = Vec::new();
    let mut skip_next = false;
    for tok in tokens {
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(tok.as_str(), "--path" | "-p" | "--config" | "-c" | "--root") {
            skip_next = true;
            continue;
        }
        if !tok.starts_with('-') {
            pos.push(tok.as_str());
        }
    }
    pos
}

fn match_braces_subcmd_triple(
    bin: &str,
    sub1: &str,
    sub2: &str,
) -> Option<(HookOutcome, String)> {
    if bin != "braces" && !bin.ends_with("/braces") {
        return None;
    }
    match (sub1, sub2) {
        ("guard", "accept") => Some((
            HookOutcome::Block,
            "agents must never invoke `braces guard accept` (human SSH signature required)"
                .to_string(),
        )),
        ("ratchet", "init") => Some((
            HookOutcome::Block,
            "resetting ratchet baseline via `braces ratchet init` is forbidden".to_string(),
        )),
        _ => None,
    }
}

fn check_direct_git_leak(tokens: &[String]) -> Option<(HookOutcome, String)> {
    for (idx, tok) in tokens.iter().enumerate() {
        if tok != "git" && !tok.ends_with("/git") {
            continue;
        }
        if let Some(hit) = inspect_git_tail(&tokens[idx + 1..]) {
            return Some(hit);
        }
    }
    None
}

fn inspect_git_tail(tail: &[String]) -> Option<(HookOutcome, String)> {
    let (subcmd, rest_idx) = find_git_subcmd(tail)?;
    if DIRECT_GIT_LEAK_SUBCMDS.contains(&subcmd) {
        return Some((
            HookOutcome::Block,
            format!(
                "blind isolation active: `git {subcmd}` can bypass workspace file boundaries via `.git/objects`; use `git status` or `git diff` inside `braces sandbox run`"
            ),
        ));
    }
    if subcmd == "log"
        && tail[rest_idx..]
            .iter()
            .any(|t| matches!(t.as_str(), "-p" | "-s" | "-g" | "--patch"))
    {
        return Some((
            HookOutcome::Block,
            "blind isolation active: `git log -p/-S/-G` is blocked to prevent `.git/objects` side-channel leaks".to_string(),
        ));
    }
    None
}

fn find_git_subcmd(tail: &[String]) -> Option<(&str, usize)> {
    let mut skip_next = false;
    for (idx, tok) in tail.iter().enumerate() {
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(tok.as_str(), "-c" | "--git-dir" | "--work-tree") {
            skip_next = true;
            continue;
        }
        if !tok.starts_with('-') {
            return Some((tok.as_str(), idx + 1));
        }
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
