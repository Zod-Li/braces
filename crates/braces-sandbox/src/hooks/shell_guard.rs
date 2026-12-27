use std::path::Path;

use braces_ir::Principal;

use crate::hooks::{HookOutcome, PathPolicySet};

const FORBIDDEN_GOVERNANCE_FLAGS: &[(&str, &str)] = &[
    ("--no-verify", "bypassing Git verification hooks via `--no-verify` is forbidden"),
    ("core.hookspath", "overriding `core.hooksPath` to bypass governance hooks is forbidden"),
    ("braces guard accept", "agents must never invoke `braces guard accept` (human SSH signature required)"),
    ("braces ratchet init", "resetting ratchet baseline via `braces ratchet init` is forbidden"),
    ("braces ratchet --suppress-all", "suppressing ratchet baseline via `braces ratchet --suppress-all` is forbidden"),
    ("braces ratchet suppress-all", "suppressing ratchet baseline via `braces ratchet suppress-all` is forbidden"),
    ("braces ratchet --prune-suppressions", "mutating ratchet baseline via `braces ratchet --prune-suppressions` is forbidden"),
    ("braces ratchet prune-suppressions", "mutating ratchet baseline via `braces ratchet prune-suppressions` is forbidden"),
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
    if let Some(hit) = check_sandbox_invocation_security(&norm_tokens, policies.role()) {
        return Some(hit);
    }
    if policies.has_read_restrictions()
        && let Some(hit) = check_direct_git_leak(&norm_tokens)
    {
        return Some(hit);
    }
    check_explicit_protected_tokens(trimmed, policies)
}

fn is_config_or_path_override_flag(tok: &str) -> bool {
    matches!(tok, "--config" | "-c" | "--path" | "-p" | "--root")
        || tok.starts_with("--config=")
        || tok.starts_with("--path=")
        || tok.starts_with("--root=")
}

enum SandboxRunFlagErr {
    OverrideFlag,
    DuplicateRole,
}

fn parse_sandbox_run_flags(rest: &[String]) -> Result<Option<(&str, bool)>, SandboxRunFlagErr> {
    let mut role: Option<&str> = None;
    let mut idx = 0;
    while let Some(tok) = rest.get(idx).map(String::as_str) {
        if tok == "--" {
            let has_cmd = rest.get(idx + 1).is_some();
            return Ok(role.map(|r| (r, has_cmd)));
        }
        if is_config_or_path_override_flag(tok) {
            return Err(SandboxRunFlagErr::OverrideFlag);
        }
        if let Some((r, step)) = extract_role_flag_at(rest, idx) {
            if role.is_some() {
                return Err(SandboxRunFlagErr::DuplicateRole);
            }
            role = Some(r);
            idx += step;
            continue;
        }
        idx += 1;
    }
    Ok(role.map(|r| (r, false)))
}

fn extract_role_flag_at(rest: &[String], idx: usize) -> Option<(&str, usize)> {
    let tok = rest.get(idx)?.as_str();
    if matches!(tok, "--role" | "-r") {
        let val = rest.get(idx + 1).map(String::as_str).unwrap_or_default();
        return Some((val, 2));
    }
    tok.strip_prefix("--role=").map(|val| (val, 1))
}

fn parse_any_braces_sandbox_at(tokens: &[String]) -> Option<(&str, &[String], bool)> {
    let bin = tokens.first()?.as_str();
    if bin != "braces" && !bin.ends_with("/braces") {
        return None;
    }
    let mut idx = 1;
    let mut has_override = false;
    while let Some(tok) = tokens.get(idx).map(String::as_str) {
        if matches!(tok, "--path" | "-p" | "--config" | "-c" | "--root") {
            has_override = true;
            idx += 2;
        } else if is_config_or_path_override_flag(tok) {
            has_override = true;
            idx += 1;
        } else {
            break;
        }
    }
    if tokens.get(idx).map(String::as_str) != Some("sandbox") {
        return None;
    }
    let subcmd = tokens.get(idx + 1).map(String::as_str)?;
    Some((subcmd, &tokens[idx + 2..], has_override))
}

fn check_sandbox_invocation_security(
    tokens: &[String],
    active_role: Option<Principal>,
) -> Option<(HookOutcome, String)> {
    for idx in 0..tokens.len() {
        let Some((subcmd, rest, pre_override)) = parse_any_braces_sandbox_at(&tokens[idx..]) else {
            continue;
        };
        if let Some(hit) = inspect_sandbox_subcmd(subcmd, rest, pre_override, active_role) {
            return Some(hit);
        }
    }
    None
}

fn inspect_sandbox_subcmd(
    subcmd: &str,
    rest: &[String],
    pre_override: bool,
    active_role: Option<Principal>,
) -> Option<(HookOutcome, String)> {
    if !matches!(subcmd, "run" | "test") {
        return None;
    }
    let post_override = rest
        .iter()
        .take_while(|t| t.as_str() != "--")
        .any(|t| is_config_or_path_override_flag(t));
    if pre_override || post_override {
        return Some((
            HookOutcome::Block,
            format!(
                "manifest/path override (`--config`/`--path`/`--root`) on `braces sandbox {subcmd}` is forbidden"
            ),
        ));
    }
    let active = active_role?;
    if subcmd == "test" && active == Principal::Implementer {
        return Some((
            HookOutcome::Block,
            "blind isolation active: `worker` role cannot invoke `braces sandbox test`".to_string(),
        ));
    }
    if subcmd == "run" {
        return check_sandbox_run_role(rest, active);
    }
    None
}

fn check_sandbox_run_role(rest: &[String], active: Principal) -> Option<(HookOutcome, String)> {
    match parse_sandbox_run_flags(rest) {
        Err(SandboxRunFlagErr::OverrideFlag) => Some((
            HookOutcome::Block,
            "manifest/path override on `braces sandbox run` is forbidden".to_string(),
        )),
        Err(SandboxRunFlagErr::DuplicateRole) => Some((
            HookOutcome::Block,
            "duplicate `--role` flag on `braces sandbox run` is forbidden".to_string(),
        )),
        Ok(Some((req_role, _))) if req_role.parse::<Principal>().ok() != Some(active) => Some((
            HookOutcome::Block,
            format!(
                "role escalation denied: active session role `{active}` cannot invoke `braces sandbox run --role {req_role}`"
            ),
        )),
        Ok(_) => None,
    }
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
            c if c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '`' | '<' | '>') => {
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
    check_ratchet_flag_abuse(&pos, tokens)
}

fn check_ratchet_flag_abuse(pos: &[&str], tokens: &[String]) -> Option<(HookOutcome, String)> {
    let has_ratchet_flag = tokens
        .iter()
        .any(|t| matches!(t.as_str(), "--suppress-all" | "--prune-suppressions"));
    if !has_ratchet_flag {
        return None;
    }
    let invokes_ratchet = pos
        .windows(2)
        .any(|w| (w[0] == "braces" || w[0].ends_with("/braces")) && w[1] == "ratchet");
    invokes_ratchet.then(|| {
        (
            HookOutcome::Block,
            "mutating ratchet baseline via `braces ratchet --suppress-all/--prune-suppressions` is forbidden".to_string(),
        )
    })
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
        ("ratchet", "init" | "suppress-all" | "prune-suppressions") => Some((
            HookOutcome::Block,
            format!("mutating ratchet baseline via `braces ratchet {sub2}` is forbidden"),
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
    let tokens = tokenize_shell_normalized(command);
    let is_write_like = command.contains('>')
        || tokens.iter().any(|t| {
            matches!(
                t.as_str(),
                "tee" | "rm" | "mv" | "cp" | "chmod" | "truncate" | "sed" | "perl"
            )
        });
    for tok in &tokens {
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
