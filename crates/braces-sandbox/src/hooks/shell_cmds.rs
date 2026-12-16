use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use braces_ir::SandboxRole;

use crate::hooks::HookOutcome;
use crate::hooks::shell_lex::BashWord;

pub(super) const GOVERNANCE_ENV_VARS: &[&str] =
    &["braces_agent_context", "claudecode", "codex_sandbox", "braces_sandbox_role"];
const MUTATING_COMMANDS: &[&str] = &[
    "rm", "mv", "cp", "tee", "touch", "mkdir", "rmdir", "chmod", "chown", "unlink", "truncate",
    "ln", "install", "patch", "rsync",
];
const SUBSHELL_PROGS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh"];

pub(super) struct CommandEnv {
    pub cwd: PathBuf,
    pub cwd_tainted: bool,
    pub vars: BTreeMap<String, String>,
    pub dynamic_vars: BTreeSet<String>,
    pub wrapper_reads: Vec<String>,
    pub split_subshell: Option<String>,
    pub used_xargs_stdin: bool,
    pub xargs_replace_token: Option<String>,
}

pub(super) fn is_shell_interpreter(prog: &str) -> bool {
    SUBSHELL_PROGS.contains(&prog)
}

pub(super) fn is_python_runtime(prog: &str) -> bool {
    prog == "python" || prog.starts_with("python2") || prog.starts_with("python3") || prog.starts_with("pypy")
}

pub(super) fn is_node_runtime(prog: &str) -> bool {
    prog == "node" || prog.starts_with("nodejs") || matches!(prog, "deno" | "bun" | "tsx")
}

pub(super) fn is_perl_or_ruby(prog: &str) -> bool {
    prog == "perl" || prog.starts_with("perl5") || prog == "ruby" || prog.starts_with("ruby2") || prog.starts_with("ruby3")
}

pub(super) fn is_sed_prog(prog: &str) -> bool {
    matches!(prog, "sed" | "gsed")
}

pub(super) fn is_awk_prog(prog: &str) -> bool {
    matches!(prog, "awk" | "gawk" | "mawk" | "nawk")
}

pub(super) fn is_script_runtime(prog: &str) -> bool {
    is_shell_interpreter(prog)
        || is_python_runtime(prog)
        || is_node_runtime(prog)
        || is_perl_or_ruby(prog)
        || matches!(prog, "php" | "lua")
}

pub(super) fn check_forbidden_env_pair(name: &str, val: &str) -> Option<String> {
    let key = name.trim().to_ascii_lowercase();
    let v = val.trim().to_ascii_lowercase();
    if key == "braces_sandbox_role" {
        return Some("modifying or clearing `BRACES_SANDBOX_ROLE` is forbidden".to_string());
    }
    let bad = (key == "braces_skip" && matches!(v.as_str(), "1" | "true" | "yes" | "on"))
        || (key == "husky" && matches!(v.as_str(), "0" | "false"))
        || (key == "pre_commit_allow_no_config" && matches!(v.as_str(), "1" | "true"))
        || (matches!(
            key.as_str(),
            "braces_agent_context" | "claudecode" | "codex_sandbox"
        ) && matches!(v.as_str(), "0" | "" | "false" | "no" | "off"));
    bad.then(|| {
        format!(
            "bypassing deterministic gates or spoofing agent context via `{key}={v}` is forbidden"
        )
    })
}

pub(super) fn detect_decoded_global_bypass(words: &[BashWord]) -> Option<(HookOutcome, String)> {
    for w in words {
        let lower = w.decoded.to_ascii_lowercase();
        if matches!(lower.as_str(), "--no-verify" | "--no-gpg-sign")
            || lower.contains("core.hookspath")
        {
            return Some((
                HookOutcome::Block,
                format!(
                    "bypassing deterministic gates via `{}` is forbidden",
                    w.decoded
                ),
            ));
        }
        if let Some((k, v)) = w.decoded.split_once('=')
            && let Some(reason) = check_forbidden_env_pair(k, v)
        {
            return Some((HookOutcome::Block, reason));
        }
    }
    None
}

pub(super) fn peel_bash_wrappers<'a>(
    words: &'a [BashWord],
    cmd_env: &mut CommandEnv,
) -> Result<&'a [BashWord], (HookOutcome, String)> {
    let mut idx = 0;
    while idx < words.len() {
        let next = step_bash_wrapper(words, idx, cmd_env)?;
        if cmd_env.split_subshell.is_some() || next == idx {
            break;
        }
        idx = next;
    }
    Ok(&words[idx..])
}

fn step_bash_wrapper(
    words: &[BashWord],
    idx: usize,
    cmd_env: &mut CommandEnv,
) -> Result<usize, (HookOutcome, String)> {
    let prog = token_prog_basename(&words[idx].decoded);
    let next = idx + 1;
    match prog.as_str() {
        "env" => peel_env_wrapper(words, next, cmd_env),
        "command" | "time" => Ok(skip_simple_flags(words, next, &["-p", "--"])),
        "builtin" => Ok(skip_simple_flags(words, next, &["--"])),
        "nohup" => Ok(next),
        "exec" => peel_exec_wrapper(words, next),
        "xargs" => Ok(peel_xargs_wrapper(words, next, cmd_env)),
        _ => step_os_wrapper(&prog, words, idx, next),
    }
}

fn step_os_wrapper(
    prog: &str,
    words: &[BashWord],
    idx: usize,
    next: usize,
) -> Result<usize, (HookOutcome, String)> {
    match prog {
        "nice" => Ok(skip_nice_wrapper(words, next)),
        "timeout" => Ok(skip_timeout_wrapper(words, next)),
        "caffeinate" => Ok(skip_valued_wrapper(words, next, &["-t", "-w"])),
        "setsid" => Ok(skip_valued_wrapper(words, next, &[])),
        "stdbuf" => Ok(skip_valued_wrapper(
            words,
            next,
            &["-i", "-o", "-e", "--input", "--output", "--error"],
        )),
        "ionice" => Ok(skip_valued_wrapper(words, next, &["-c", "-n", "-p"])),
        "arch" => peel_arch_wrapper(words, next),
        _ => Ok(idx),
    }
}

enum EnvStep {
    Advance(usize),
    Done(usize),
}

fn peel_env_wrapper(
    words: &[BashWord],
    mut i: usize,
    cmd_env: &mut CommandEnv,
) -> Result<usize, (HookOutcome, String)> {
    while i < words.len() {
        match step_env_option(words, i, cmd_env)? {
            EnvStep::Advance(step) => i += step,
            EnvStep::Done(stop_idx) => return Ok(stop_idx),
        }
    }
    Ok(i)
}

fn step_env_option(
    words: &[BashWord],
    i: usize,
    cmd_env: &mut CommandEnv,
) -> Result<EnvStep, (HookOutcome, String)> {
    let t = words[i].decoded.as_str();
    if t == "--" {
        return Ok(EnvStep::Done(i + 1));
    }
    if matches!(t, "-" | "--ignore-environment") {
        return Err(env_clear_block("env -i"));
    }
    if let Some(step) = step_env_long_option(words, i, cmd_env)? {
        return Ok(step);
    }
    if is_short_opt_cluster(t) {
        return step_env_short_cluster(words, i, cmd_env);
    }
    step_env_assignment(t, i, cmd_env)
}

fn is_short_opt_cluster(t: &str) -> bool {
    t.starts_with('-') && !t.starts_with("--") && t.len() > 1
}

fn step_env_assignment(
    t: &str,
    i: usize,
    cmd_env: &mut CommandEnv,
) -> Result<EnvStep, (HookOutcome, String)> {
    let Some((k, v)) = t.split_once('=') else {
        return Ok(EnvStep::Done(i));
    };
    if let Some(reason) = check_forbidden_env_pair(k, v) {
        return Err((HookOutcome::Block, reason));
    }
    if k.trim() == "CDPATH" && !v.trim().is_empty() {
        cmd_env.cwd_tainted = true;
    }
    Ok(EnvStep::Advance(1))
}

fn step_env_long_option(
    words: &[BashWord],
    i: usize,
    cmd_env: &mut CommandEnv,
) -> Result<Option<EnvStep>, (HookOutcome, String)> {
    if let Some((var, step)) = extract_flag_val(words, i, &["--unset"], &["--unset="]) {
        check_env_unset_var(&var.decoded)?;
        return Ok(Some(EnvStep::Advance(step)));
    }
    if let Some((dir, step)) = extract_flag_val(words, i, &["--chdir"], &["--chdir="]) {
        apply_dir_transition(&dir, &mut cmd_env.cwd, &mut cmd_env.cwd_tainted);
        return Ok(Some(EnvStep::Advance(step)));
    }
    if let Some((cmd_w, step)) = extract_flag_val(words, i, &["--split-string"], &["--split-string="]) {
        cmd_env.split_subshell = Some(join_env_split_tail(&cmd_w.decoded, words, i + step));
        return Ok(Some(EnvStep::Done(i)));
    }
    Ok(None)
}

fn step_env_short_cluster(
    words: &[BashWord],
    i: usize,
    cmd_env: &mut CommandEnv,
) -> Result<EnvStep, (HookOutcome, String)> {
    let cluster = &words[i].decoded[1..];
    for (byte_idx, ch) in cluster.char_indices() {
        let rest = &cluster[byte_idx + ch.len_utf8()..];
        match ch {
            'i' => return Err(env_clear_block("env -i")),
            'u' => {
                let (var, step) = resolve_cluster_arg(words, i, rest);
                check_env_unset_var(&var.decoded)?;
                return Ok(EnvStep::Advance(step));
            }
            'C' => {
                let (dir, step) = resolve_cluster_arg(words, i, rest);
                apply_dir_transition(&dir, &mut cmd_env.cwd, &mut cmd_env.cwd_tainted);
                return Ok(EnvStep::Advance(step));
            }
            'S' => {
                let (cmd_w, step) = resolve_cluster_arg(words, i, rest);
                cmd_env.split_subshell = Some(join_env_split_tail(&cmd_w.decoded, words, i + step));
                return Ok(EnvStep::Done(i));
            }
            _ => {}
        }
    }
    Ok(EnvStep::Advance(1))
}

fn resolve_cluster_arg(words: &[BashWord], i: usize, rest: &str) -> (BashWord, usize) {
    if !rest.is_empty() {
        return (
            BashWord {
                decoded: rest.to_string(),
                has_dynamic: words[i].has_dynamic,
                has_unquoted_brace: false,
            },
            1,
        );
    }
    match words.get(i + 1) {
        Some(w) => (w.clone(), 2),
        None => (
            BashWord {
                decoded: String::new(),
                has_dynamic: false,
                has_unquoted_brace: false,
            },
            1,
        ),
    }
}

fn join_env_split_tail(cmd_head: &str, words: &[BashWord], tail_start: usize) -> String {
    let mut parts = vec![cmd_head.to_string()];
    parts.extend(
        words[tail_start.min(words.len())..]
            .iter()
            .map(|w| w.decoded.clone()),
    );
    parts.join(" ")
}

fn check_env_unset_var(var_name: &str) -> Result<(), (HookOutcome, String)> {
    if GOVERNANCE_ENV_VARS.contains(&var_name.to_ascii_lowercase().as_str()) {
        return Err((
            HookOutcome::Block,
            "unsetting agent governance environment markers via `env -u` is forbidden".to_string(),
        ));
    }
    Ok(())
}

fn env_clear_block(via: &str) -> (HookOutcome, String) {
    (
        HookOutcome::Block,
        format!("clearing agent governance environment via `{via}` is forbidden"),
    )
}

pub(super) fn extract_flag_val(
    words: &[BashWord],
    i: usize,
    exact_flags: &[&str],
    attached_prefixes: &[&str],
) -> Option<(BashWord, usize)> {
    let t = words[i].decoded.as_str();
    if exact_flags.contains(&t) {
        return words.get(i + 1).cloned().map(|w| (w, 2));
    }
    for prefix in attached_prefixes {
        if let Some(rest) = t.strip_prefix(prefix)
            && !rest.is_empty()
        {
            return Some((
                BashWord {
                    decoded: rest.to_string(),
                    has_dynamic: words[i].has_dynamic,
                    has_unquoted_brace: false,
                },
                1,
            ));
        }
    }
    None
}

fn skip_simple_flags(words: &[BashWord], mut i: usize, flags: &[&str]) -> usize {
    while i < words.len() && flags.contains(&words[i].decoded.as_str()) {
        let stop = words[i].decoded == "--";
        i += 1;
        if stop {
            break;
        }
    }
    i
}

fn peel_exec_wrapper(words: &[BashWord], mut i: usize) -> Result<usize, (HookOutcome, String)> {
    while i < words.len() {
        let t = words[i].decoded.as_str();
        if t == "--" {
            return Ok(i + 1);
        }
        if t == "-a" {
            i = (i + 2).min(words.len());
            continue;
        }
        if t.starts_with('-') && !t.starts_with("--") {
            if t[1..].contains('c') {
                return Err(env_clear_block("exec -c"));
            }
            i += 1;
            continue;
        }
        break;
    }
    Ok(i)
}

fn skip_nice_wrapper(words: &[BashWord], mut i: usize) -> usize {
    while i < words.len() {
        let t = words[i].decoded.as_str();
        if matches!(t, "-n" | "--adjustment") {
            i = (i + 2).min(words.len());
            continue;
        }
        if t.starts_with("-n") || t.starts_with("--adjustment=") {
            i += 1;
            continue;
        }
        break;
    }
    i
}

fn skip_timeout_wrapper(words: &[BashWord], mut i: usize) -> usize {
    while i < words.len() {
        let t = words[i].decoded.as_str();
        if matches!(t, "-k" | "-s" | "--kill-after" | "--signal") {
            i = (i + 2).min(words.len());
            continue;
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        return (i + 1).min(words.len());
    }
    i
}

fn skip_valued_wrapper(words: &[BashWord], mut i: usize, valued: &[&str]) -> usize {
    while i < words.len() {
        let t = words[i].decoded.as_str();
        if t == "--" {
            return (i + 1).min(words.len());
        }
        if valued.contains(&t) {
            i = (i + 2).min(words.len());
            continue;
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
    i
}

fn peel_arch_wrapper(words: &[BashWord], mut i: usize) -> Result<usize, (HookOutcome, String)> {
    while i < words.len() {
        let t = words[i].decoded.as_str();
        if t == "--" {
            return Ok((i + 1).min(words.len()));
        }
        if t == "-arch" {
            i = (i + 2).min(words.len());
            continue;
        }
        if t == "-e" {
            if let Some(kv) = words.get(i + 1)
                && let Some((k, v)) = kv.decoded.split_once('=')
                && let Some(reason) = check_forbidden_env_pair(k, v)
            {
                return Err((HookOutcome::Block, reason));
            }
            i = (i + 2).min(words.len());
            continue;
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
    Ok(i)
}

fn peel_xargs_wrapper(words: &[BashWord], mut i: usize, cmd_env: &mut CommandEnv) -> usize {
    let mut has_arg_file = false;
    while i < words.len() {
        let t = words[i].decoded.as_str();
        if t == "--" {
            i += 1;
            break;
        }
        if let Some(step) = step_xargs_flag(words, i, cmd_env, &mut has_arg_file) {
            i = (i + step).min(words.len());
            continue;
        }
        break;
    }
    if !has_arg_file {
        cmd_env.used_xargs_stdin = true;
    }
    i
}

fn step_xargs_flag(
    words: &[BashWord],
    i: usize,
    cmd_env: &mut CommandEnv,
    has_arg_file: &mut bool,
) -> Option<usize> {
    let t = words[i].decoded.as_str();
    if let Some((file, step)) =
        extract_flag_val(words, i, &["-a", "--arg-file"], &["-a", "--arg-file="])
    {
        *has_arg_file = true;
        cmd_env.wrapper_reads.push(file.decoded);
        return Some(step);
    }
    if let Some((pat, step)) =
        extract_flag_val(words, i, &["-I", "-J"], &["-I", "-J", "--replace="])
    {
        cmd_env.xargs_replace_token = Some(pat.decoded);
        return Some(step);
    }
    if matches!(t, "-i" | "--replace") {
        cmd_env.xargs_replace_token = Some("{}".to_string());
        return Some(1);
    }
    if let Some(rest) = t.strip_prefix("-i") {
        cmd_env.xargs_replace_token = Some(rest.to_string());
        return Some(1);
    }
    if is_xargs_valued_flag(t) {
        return Some(2);
    }
    t.starts_with('-').then_some(1)
}

fn is_xargs_valued_flag(t: &str) -> bool {
    matches!(
        t,
        "-I" | "-J"
            | "-L"
            | "-n"
            | "-P"
            | "-s"
            | "-d"
            | "-E"
            | "--delimiter"
            | "--max-args"
            | "--max-lines"
            | "--max-procs"
            | "--max-chars"
            | "--replace"
            | "--eof"
    )
}

pub(super) fn extract_subshell_command_str(
    prog: &str,
    peeled: &[BashWord],
) -> Result<Option<String>, (HookOutcome, String)> {
    if prog == "eval" {
        let rest = &peeled[1..];
        if rest.is_empty() {
            return Ok(None);
        }
        if rest.iter().any(|w| w.has_dynamic) {
            return Err((
                HookOutcome::Block,
                "dynamic expansion in `eval` command cannot be statically verified".to_string(),
            ));
        }
        return Ok(Some(
            rest.iter()
                .map(|w| w.decoded.as_str())
                .collect::<Vec<_>>()
                .join(" "),
        ));
    }
    if !is_shell_interpreter(prog) {
        return Ok(None);
    }
    extract_dash_c_arg(&peeled[1..])
}

fn extract_dash_c_arg(args: &[BashWord]) -> Result<Option<String>, (HookOutcome, String)> {
    let mut i = 0;
    while i < args.len() {
        let t = args[i].decoded.as_str();
        if t == "--" || !t.starts_with(['-', '+']) {
            return Ok(None);
        }
        if t.starts_with('-') && !t.starts_with("--") && t[1..].contains('c') {
            return extract_dash_c_value(args, i + 1);
        }
        i += step_dash_c_flag(t);
    }
    Ok(None)
}

fn step_dash_c_flag(t: &str) -> usize {
    if matches!(t, "--rcfile" | "--init-file") {
        return 2;
    }
    if t.starts_with("--") {
        return 1;
    }
    1 + t[1..].chars().filter(|c| matches!(c, 'o' | 'O')).count()
}

fn extract_dash_c_value(
    args: &[BashWord],
    idx: usize,
) -> Result<Option<String>, (HookOutcome, String)> {
    match args.get(idx) {
        Some(w) if w.has_dynamic => Err((
            HookOutcome::Block,
            "dynamic expansion in shell `-c` command cannot be statically verified".to_string(),
        )),
        Some(w) => Ok(Some(w.decoded.clone())),
        None => Ok(None),
    }
}

pub(super) fn extract_shell_script_operands(prog: &str, peeled: &[BashWord]) -> Vec<BashWord> {
    if matches!(prog, "source" | ".") {
        return peeled.get(1).cloned().into_iter().collect();
    }
    let mut out = Vec::new();
    let mut i = 1;
    while i < peeled.len() {
        let t = peeled[i].decoded.as_str();
        if t == "--" {
            if let Some(w) = peeled.get(i + 1) {
                out.push(w.clone());
            }
            break;
        }
        if let Some((rc, step)) =
            extract_flag_val(peeled, i, &["--rcfile", "--init-file"], &["--rcfile=", "--init-file="])
        {
            out.push(rc);
            i += step;
            continue;
        }
        if t.starts_with(['-', '+']) && t.len() > 1 {
            i += step_script_runtime_flag(prog, peeled, i);
            continue;
        }
        out.push(peeled[i].clone());
        break;
    }
    out
}

fn step_script_runtime_flag(prog: &str, peeled: &[BashWord], i: usize) -> usize {
    let t = peeled[i].decoded.as_str();
    if is_shell_interpreter(prog) && !t.starts_with("--") {
        let extra = t[1..].chars().filter(|c| matches!(c, 'o' | 'O' | 'c')).count();
        return 1 + extra;
    }
    if matches!(t, "-m" | "-c" | "-e" | "-E" | "-r" | "--require" | "-I" | "-W" | "-X") {
        return 2;
    }
    1
}

pub(super) fn apply_dir_transition(dir: &BashWord, cwd: &mut PathBuf, tainted: &mut bool) {
    if dir.has_dynamic || dir.decoded.is_empty() {
        *tainted = true;
        return;
    }
    let p = Path::new(&dir.decoded);
    if p.is_absolute() {
        *cwd = p.to_path_buf();
    } else {
        *cwd = cwd.join(p);
    }
}

pub(super) fn apply_git_cwd_flags(peeled: &[BashWord], cwd: &mut PathBuf, tainted: &mut bool) {
    let mut i = 1;
    while i < peeled.len() {
        let t = peeled[i].decoded.as_str();
        if let Some((dir, step)) =
            extract_flag_val(peeled, i, &["-C", "--work-tree"], &["--work-tree="])
        {
            apply_dir_transition(&dir, cwd, tainted);
            i += step;
            continue;
        }
        if matches!(t, "-c" | "--git-dir") {
            i += 2;
            continue;
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
}

pub(super) fn detect_command_bypass(
    prog: &str,
    peeled: &[BashWord],
    role: Option<SandboxRole>,
) -> Option<(HookOutcome, String)> {
    if prog == "unset" {
        return detect_unset_governance_bypass(&peeled[1..]);
    }
    if prog == "git" && is_git_short_no_verify(peeled) {
        return Some((
            HookOutcome::Block,
            "bypassing git hooks via `-n` (`--no-verify`) is forbidden".to_string(),
        ));
    }
    if prog == "braces" {
        return detect_braces_subcmd_guard(peeled, role);
    }
    None
}

fn detect_unset_governance_bypass(args: &[BashWord]) -> Option<(HookOutcome, String)> {
    for w in args {
        if w.decoded.starts_with('-') {
            continue;
        }
        if GOVERNANCE_ENV_VARS.contains(&w.decoded.to_ascii_lowercase().as_str()) {
            return Some((
                HookOutcome::Block,
                "unsetting agent governance environment markers is forbidden".to_string(),
            ));
        }
    }
    None
}

fn detect_braces_subcmd_guard(
    words: &[BashWord],
    role: Option<SandboxRole>,
) -> Option<(HookOutcome, String)> {
    let sub1 = words.get(1).map(|w| w.decoded.to_ascii_lowercase());
    let sub2 = words.get(2).map(|w| w.decoded.to_ascii_lowercase());
    if sub1.as_deref() == Some("guard") && sub2.as_deref() == Some("accept") {
        return Some((
            HookOutcome::Block,
            "L1 human approval `braces guard accept` cannot be forged inside an agent tool call"
                .to_string(),
        ));
    }
    if sub1.as_deref() == Some("ratchet") && sub2.as_deref() == Some("init") {
        let outcome = if matches!(role, Some(SandboxRole::Worker | SandboxRole::BlindTdd)) {
            HookOutcome::Block
        } else {
            HookOutcome::ForceAsk
        };
        return Some((
            outcome,
            "re-initializing ratchet baseline via `braces ratchet init` overwrites L1 debt history and requires human confirmation"
                .to_string(),
        ));
    }
    None
}

const GIT_COMMIT_LONG_VALUED: &[&str] = &[
    "--message",
    "--file",
    "--reedit-message",
    "--reuse-message",
    "--author",
    "--date",
    "--cleanup",
    "--template",
    "--untracked-files",
    "--gpg-sign",
    "--strategy",
    "--strategy-option",
];

fn is_git_short_no_verify(words: &[BashWord]) -> bool {
    let Some((sub_idx, subcmd)) = find_git_subcommand(words) else {
        return false;
    };
    if !matches!(subcmd.as_str(), "commit" | "merge" | "cherry-pick") {
        return false;
    }
    let mut i = sub_idx + 1;
    while i < words.len() {
        let t = words[i].decoded.as_str();
        if t == "--" {
            break;
        }
        if GIT_COMMIT_LONG_VALUED.contains(&t) {
            i += 2;
            continue;
        }
        if t.starts_with('-') && !t.starts_with("--") {
            let (hit_n, step) = scan_git_short_cluster(t);
            if hit_n {
                return true;
            }
            i += step;
            continue;
        }
        i += 1;
    }
    false
}

fn scan_git_short_cluster(flag: &str) -> (bool, usize) {
    let body = &flag[1..];
    for (idx, ch) in body.char_indices() {
        if ch == 'n' {
            return (true, 1);
        }
        if matches!(ch, 'm' | 'F' | 'c' | 'C' | 't' | 'u' | 'S' | 'X') {
            let has_attached = idx + ch.len_utf8() < body.len();
            return (false, if has_attached { 1 } else { 2 });
        }
    }
    (false, 1)
}

pub(super) fn is_git_worktree_wide_mutation(words: &[BashWord]) -> bool {
    let Some((sub_idx, subcmd)) = find_git_subcommand(words) else {
        return false;
    };
    let tail = &words[sub_idx + 1..];
    match subcmd.as_str() {
        "reset" => tail
            .iter()
            .any(|w| matches!(w.decoded.as_str(), "--hard" | "--merge")),
        "clean" => tail.iter().any(|w| is_short_or_long_force(&w.decoded)),
        "checkout" => tail.iter().any(|w| is_short_or_long_force(&w.decoded)),
        _ => false,
    }
}

fn is_short_or_long_force(t: &str) -> bool {
    t == "--force" || (t.starts_with('-') && !t.starts_with("--") && t[1..].contains('f'))
}

fn find_git_subcommand(words: &[BashWord]) -> Option<(usize, String)> {
    let mut i = 1;
    while i < words.len() {
        let t = words[i].decoded.as_str();
        if matches!(t, "-C" | "-c" | "--git-dir" | "--work-tree") {
            i += 2;
            continue;
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        return Some((i, t.to_ascii_lowercase()));
    }
    None
}

pub(super) fn is_recursive_reader_cmd(prog: &str, words: &[BashWord]) -> bool {
    if matches!(
        prog,
        "find" | "rg" | "ripgrep" | "ag" | "ack" | "fd" | "fdfind" | "rsync" | "tar" | "zip"
    ) {
        return true;
    }
    if prog == "git" && find_git_subcommand(words).is_some_and(|(_, sub)| sub == "grep") {
        return true;
    }
    if matches!(prog, "grep" | "egrep" | "fgrep" | "ugrep" | "diff" | "cp") {
        return has_recursive_flag(words);
    }
    false
}

pub(super) fn is_grep_like_search_cmd(prog: &str, words: &[BashWord]) -> bool {
    matches!(
        prog,
        "grep" | "egrep" | "fgrep" | "ugrep" | "rg" | "ripgrep" | "ag" | "ack"
    ) || (prog == "git" && find_git_subcommand(words).is_some_and(|(_, sub)| sub == "grep"))
}

pub(super) fn is_regex_first_search_cmd(prog: &str, words: &[BashWord]) -> bool {
    if matches!(prog, "fd" | "fdfind") {
        return true;
    }
    if !is_grep_like_search_cmd(prog, words) {
        return false;
    }
    let start = if prog == "git" { 2 } else { 1 };
    !words.iter().skip(start).take_while(|w| w.decoded != "--").any(|w| {
        let t = w.decoded.as_str();
        matches!(t, "-e" | "--regexp" | "-f" | "--file")
            || t.starts_with("-e")
            || t.starts_with("-f")
            || t.starts_with("--regexp=")
            || t.starts_with("--file=")
    })
}

fn has_recursive_flag(words: &[BashWord]) -> bool {
    for w in words.iter().skip(1) {
        let t = w.decoded.as_str();
        if t == "--" {
            break;
        }
        if matches!(t, "--recursive" | "--dereference-recursive" | "--archive") {
            return true;
        }
        if t.starts_with('-') && !t.starts_with("--") && t[1..].contains(['r', 'R', 'a']) {
            return true;
        }
    }
    false
}

pub(super) fn is_mutating_command(prog: &str, words: &[BashWord]) -> bool {
    if MUTATING_COMMANDS.contains(&prog) || has_inplace_edit_flag(prog, words) {
        return true;
    }
    if prog == "git"
        && let Some((_, sub)) = find_git_subcommand(words)
        && matches!(sub.as_str(), "checkout" | "restore" | "rm" | "mv" | "clean" | "reset")
    {
        return true;
    }
    false
}

fn has_inplace_edit_flag(prog: &str, words: &[BashWord]) -> bool {
    if is_sed_prog(prog) {
        return has_sed_inplace_flag(words);
    }
    if is_perl_or_ruby(prog) {
        return has_perl_ruby_inplace_flag(words);
    }
    if is_awk_prog(prog) {
        return has_awk_inplace_flag(words);
    }
    false
}

fn has_sed_inplace_flag(words: &[BashWord]) -> bool {
    let mut i = 1;
    while i < words.len() {
        let t = words[i].decoded.as_str();
        if t == "--" {
            return false;
        }
        if matches!(t, "-e" | "-f" | "--expression" | "--file") {
            i += 2;
            continue;
        }
        if is_sed_inplace_token(t) {
            return true;
        }
        i += 1;
    }
    false
}

fn is_sed_inplace_token(t: &str) -> bool {
    if t.starts_with("-e") || t.starts_with("-f") {
        return false;
    }
    t == "--in-place"
        || t.starts_with("--in-place=")
        || (t.starts_with('-') && !t.starts_with("--") && t[1..].contains(['i', 'I']))
}

fn has_perl_ruby_inplace_flag(words: &[BashWord]) -> bool {
    let mut i = 1;
    while i < words.len() {
        let t = words[i].decoded.as_str();
        if t == "--" {
            return false;
        }
        if matches!(t, "-e" | "-E") {
            i += 2;
            continue;
        }
        if t.starts_with('-') && !t.starts_with("--") && t[1..].contains('i') {
            return true;
        }
        i += 1;
    }
    false
}

fn has_awk_inplace_flag(words: &[BashWord]) -> bool {
    let mut i = 1;
    while i < words.len() {
        let t = words[i].decoded.as_str();
        if t == "--" {
            return false;
        }
        if t == "-iinplace" || t == "--include=inplace" {
            return true;
        }
        if matches!(t, "-i" | "--include")
            && words.get(i + 1).is_some_and(|n| n.decoded == "inplace")
        {
            return true;
        }
        i += 1;
    }
    false
}

pub(super) fn token_prog_basename(decoded: &str) -> String {
    Path::new(decoded)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(decoded)
        .to_ascii_lowercase()
}
