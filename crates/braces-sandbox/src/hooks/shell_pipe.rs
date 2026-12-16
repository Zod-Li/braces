use std::collections::BTreeMap;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_syntax::{BracesLang, is_non_comment_named};

use crate::hooks::HookOutcome;
use crate::hooks::shell_cmds::{
    CommandEnv, is_mutating_command, is_script_runtime, is_shell_interpreter, peel_bash_wrappers,
    token_prog_basename,
};
use crate::hooks::shell_guard::{
    ShellGuardCtx, ShellState, check_raw_path_lists, check_tainted_paths, collect_command_env,
    collect_command_words, inspect_peeled_exec, inspect_shell_ast_depth, walk_bash_node,
};
use crate::hooks::shell_lex::{BashWord, decode_c_escapes, decode_shell_word};
use crate::hooks::shell_redir::collect_attached_stdin_payloads;
use crate::hooks::shell_script_policy::{
    INLINE_FS_CALL_HINTS, INLINE_STDIN_HINTS, collect_inline_script_paths, looks_like_path_literal,
    script_has_write_capability,
};

#[derive(Clone)]
pub(super) enum PipeData {
    None,
    Known(String),
    Opaque,
}

pub(super) fn walk_pipeline_stages(
    node: &Node<'_, StrDoc<BracesLang>>,
    initial_pipe: PipeData,
    state: &ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    let mut prev_pipe = initial_pipe;
    for child in node.children().filter(is_non_comment_named) {
        let mut stage_state = state.clone();
        if let Some(hit) = walk_bash_node(&child, &mut stage_state, ctx) {
            return Some(hit);
        }
        if !matches!(prev_pipe, PipeData::None)
            && let Some(hit) = inspect_piped_stage(&child, &prev_pipe, &stage_state, ctx)
        {
            return Some(hit);
        }
        prev_pipe = compute_stage_pipe_output(&child, &state.vars, prev_pipe);
    }
    None
}

pub(super) fn compute_stage_pipe_output(
    stage: &Node<'_, StrDoc<BracesLang>>,
    vars: &BTreeMap<String, String>,
    prev_pipe: PipeData,
) -> PipeData {
    let Some(cmd) = unwrap_stage_command(stage) else {
        return PipeData::Opaque;
    };
    let words = collect_command_words(&cmd, vars);
    let Some(first) = words.first() else {
        return PipeData::Opaque;
    };
    let prog = token_prog_basename(&first.decoded);
    if prog == "echo" {
        return extract_echo_pipe(&words[1..]);
    }
    if prog == "printf" {
        return extract_printf_pipe(&words[1..]);
    }
    if prog == "cat" {
        return extract_cat_pipe(&cmd, &words[1..], vars, prev_pipe);
    }
    PipeData::Opaque
}

fn extract_echo_pipe(args: &[BashWord]) -> PipeData {
    let (idx, interpret_escapes) = parse_echo_flags(args);
    let mut parts = Vec::new();
    for w in &args[idx..] {
        let Some(part) = decode_echo_arg(w, interpret_escapes) else {
            return PipeData::Opaque;
        };
        parts.push(part);
    }
    PipeData::Known(parts.join(" "))
}

fn parse_echo_flags(args: &[BashWord]) -> (usize, bool) {
    let mut interpret_escapes = false;
    let mut idx = 0;
    while idx < args.len() && is_echo_flag(&args[idx].decoded) {
        if args[idx].decoded.contains('e') {
            interpret_escapes = true;
        }
        idx += 1;
    }
    (idx, interpret_escapes)
}

fn decode_echo_arg(w: &BashWord, interpret_escapes: bool) -> Option<String> {
    if w.has_dynamic {
        return None;
    }
    if !interpret_escapes {
        return Some(w.decoded.clone());
    }
    let (dec, tainted) = decode_c_escapes(&w.decoded);
    (!tainted).then_some(dec)
}

fn is_echo_flag(t: &str) -> bool {
    t.starts_with('-')
        && t.len() > 1
        && t[1..].chars().all(|c| matches!(c, 'n' | 'e' | 'E'))
}

fn extract_printf_pipe(args: &[BashWord]) -> PipeData {
    let mut start = 0;
    if args.first().is_some_and(|w| w.decoded == "--") {
        start = 1;
    }
    let slice = &args[start..];
    if slice.is_empty() || slice.iter().any(|w| w.has_dynamic) {
        return PipeData::Opaque;
    }
    let (fmt, tainted) = decode_c_escapes(&slice[0].decoded);
    if tainted {
        return PipeData::Opaque;
    }
    if slice.len() == 1 {
        return PipeData::Known(fmt);
    }
    format_printf_args(&fmt, &slice[1..])
}

fn format_printf_args(fmt: &str, vals: &[BashWord]) -> PipeData {
    if !fmt.contains('%') {
        let mut all = vec![fmt.to_string()];
        all.extend(vals.iter().map(|w| w.decoded.clone()));
        return PipeData::Known(all.join(" "));
    }
    let mut out = String::new();
    let mut val_idx = 0usize;
    loop {
        let consumed = expand_printf_once(fmt, vals, &mut val_idx, &mut out);
        if !consumed {
            return PipeData::Opaque;
        }
        if val_idx >= vals.len() {
            break;
        }
    }
    PipeData::Known(out)
}

fn expand_printf_once(
    fmt: &str,
    vals: &[BashWord],
    val_idx: &mut usize,
    out: &mut String,
) -> bool {
    let chars: Vec<char> = fmt.chars().collect();
    let mut i = 0;
    let start_idx = *val_idx;
    while i < chars.len() {
        if chars[i] != '%' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        let Some(&spec) = chars.get(i + 1) else {
            return false;
        };
        if spec == '%' {
            out.push('%');
            i += 2;
            continue;
        }
        if !push_printf_spec(spec, vals, val_idx, out) {
            return false;
        }
        i += 2;
    }
    *val_idx > start_idx || *val_idx >= vals.len()
}

fn push_printf_spec(
    spec: char,
    vals: &[BashWord],
    val_idx: &mut usize,
    out: &mut String,
) -> bool {
    let arg = vals.get(*val_idx).map_or("", |w| w.decoded.as_str());
    *val_idx += 1;
    match spec {
        's' | 'q' => {
            out.push_str(arg);
            true
        }
        'b' => {
            let (dec, tainted) = decode_c_escapes(arg);
            if tainted {
                return false;
            }
            out.push_str(&dec);
            true
        }
        _ => false,
    }
}

fn extract_cat_pipe(
    cmd: &Node<'_, StrDoc<BracesLang>>,
    args: &[BashWord],
    vars: &BTreeMap<String, String>,
    prev_pipe: PipeData,
) -> PipeData {
    let has_file_arg = args.iter().any(|w| {
        let t = w.decoded.as_str();
        !t.is_empty() && t != "-" && !t.starts_with('-')
    });
    if has_file_arg {
        return PipeData::Opaque;
    }
    let attached = collect_attached_stdin_payloads(cmd, vars);
    if !attached.is_empty() {
        return PipeData::Known(attached.join("\n"));
    }
    prev_pipe
}

fn unwrap_stage_command<'a>(
    stage: &Node<'a, StrDoc<BracesLang>>,
) -> Option<Node<'a, StrDoc<BracesLang>>> {
    match stage.kind().as_ref() {
        "command" => Some(stage.clone()),
        "redirected_statement" => unwrap_stage_command(&stage.field("body")?),
        "subshell" | "compound_statement" => {
            let cmds: Vec<_> = stage.children().filter(is_non_comment_named).collect();
            (cmds.len() == 1)
                .then(|| unwrap_stage_command(&cmds[0]))
                .flatten()
        }
        _ => None,
    }
}

fn inspect_piped_stage(
    pipe_node: &Node<'_, StrDoc<BracesLang>>,
    prev_pipe: &PipeData,
    state: &ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    let cmd = unwrap_stage_command(pipe_node)?;
    let words = collect_command_words(&cmd, &state.vars);
    let mut cmd_env = collect_command_env(&cmd, state).ok()?;
    let peeled = peel_bash_wrappers(&words, &mut cmd_env).ok()?;
    if cmd_env.used_xargs_stdin {
        return inspect_xargs_piped_input(&cmd, peeled, &cmd_env, prev_pipe, ctx);
    }
    inspect_interpreter_piped_input(&cmd, peeled, &cmd_env, prev_pipe, ctx)
}

fn inspect_xargs_piped_input(
    cmd: &Node<'_, StrDoc<BracesLang>>,
    peeled: &[BashWord],
    cmd_env: &CommandEnv,
    prev_pipe: &PipeData,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    let prog = peeled
        .first()
        .map(|w| token_prog_basename(&w.decoded))
        .unwrap_or_default();
    match prev_pipe {
        PipeData::Known(text) => {
            if cmd_env.xargs_replace_token.is_some() {
                return inspect_xargs_replace_items(cmd, peeled, text, cmd_env, ctx);
            }
            let mut combined = peeled.to_vec();
            for tok in text
                .split(|c: char| c.is_whitespace() || c == '\0')
                .filter(|s| !s.is_empty())
            {
                combined.push(BashWord {
                    decoded: decode_shell_word(tok),
                    has_dynamic: false,
                    has_unquoted_brace: false,
                });
            }
            let mut sub = ShellState::from_cmd_env(cmd_env);
            inspect_peeled_exec(cmd, &combined, cmd_env, &mut sub, ctx)
        }
        PipeData::Opaque
            if is_mutating_command(&prog, peeled)
                || is_script_runtime(&prog)
                || ctx.has_read_restrictions() =>
        {
            Some((
                HookOutcome::Block,
                "piping dynamic command output into `xargs` command cannot be statically verified"
                    .to_string(),
            ))
        }
        _ => None,
    }
}

fn inspect_xargs_replace_items(
    cmd: &Node<'_, StrDoc<BracesLang>>,
    peeled: &[BashWord],
    text: &str,
    cmd_env: &CommandEnv,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    let pat = cmd_env.xargs_replace_token.as_deref()?;
    for raw_item in text.split(['\n', '\0']).map(str::trim).filter(|s| !s.is_empty()) {
        let item = decode_shell_word(raw_item);
        let replaced: Vec<BashWord> = peeled
            .iter()
            .map(|w| BashWord {
                decoded: w.decoded.replace(pat, &item),
                has_dynamic: w.has_dynamic,
                has_unquoted_brace: w.has_unquoted_brace,
            })
            .collect();
        let mut sub = ShellState::from_cmd_env(cmd_env);
        if let Some(hit) = inspect_peeled_exec(cmd, &replaced, cmd_env, &mut sub, ctx) {
            return Some(hit);
        }
    }
    None
}

fn inspect_interpreter_piped_input(
    cmd: &Node<'_, StrDoc<BracesLang>>,
    peeled: &[BashWord],
    cmd_env: &CommandEnv,
    prev_pipe: &PipeData,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    let prog = token_prog_basename(&peeled.first()?.decoded);
    if is_shell_interpreter(&prog) {
        return match prev_pipe {
            PipeData::Known(payload) => {
                let mut sub = ShellState::from_cmd_env(cmd_env);
                inspect_shell_ast_depth(payload, &mut sub, ctx.deeper())
            }
            PipeData::Opaque => Some((
                HookOutcome::Block,
                "piping dynamic output into a shell interpreter cannot be statically verified"
                    .to_string(),
            )),
            PipeData::None => None,
        };
    }
    if is_script_runtime(&prog) {
        return inspect_script_runtime_pipe(&cmd.text(), peeled, cmd_env, prev_pipe, ctx);
    }
    None
}

fn inspect_script_runtime_pipe(
    cmd_text: &str,
    peeled: &[BashWord],
    cmd_env: &CommandEnv,
    prev_pipe: &PipeData,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    let inline = has_inline_script_flag(peeled);
    let lower_cmd = cmd_text.to_ascii_lowercase();
    match prev_pipe {
        PipeData::Known(payload) => {
            inspect_known_script_pipe(&lower_cmd, inline, payload, cmd_env, ctx)
        }
        PipeData::Opaque => inspect_opaque_script_pipe(&lower_cmd, inline, ctx),
        PipeData::None => None,
    }
}

fn inspect_known_script_pipe(
    lower_cmd: &str,
    inline: bool,
    payload: &str,
    cmd_env: &CommandEnv,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    if !inline {
        return inspect_inline_script_text(payload, cmd_env, ctx);
    }
    if !INLINE_STDIN_HINTS.iter().any(|h| lower_cmd.contains(h)) {
        return None;
    }
    let has_write = script_has_write_capability(lower_cmd);
    inspect_known_stdin_paths(payload, has_write, cmd_env, ctx)
}

fn inspect_opaque_script_pipe(
    lower_cmd: &str,
    inline: bool,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    let reads_stdin = INLINE_STDIN_HINTS.iter().any(|h| lower_cmd.contains(h));
    let has_fs = INLINE_FS_CALL_HINTS.iter().any(|h| lower_cmd.contains(h));
    let has_write = script_has_write_capability(lower_cmd);
    let risky = !inline || (reads_stdin && (has_write || (has_fs && ctx.has_read_restrictions())));
    risky.then(|| {
        (
            HookOutcome::Block,
            "piping dynamic output into a script runtime stdin cannot be statically verified"
                .to_string(),
        )
    })
}

fn inspect_known_stdin_paths(
    payload: &str,
    has_write: bool,
    cmd_env: &CommandEnv,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    let mut writes = Vec::new();
    let mut reads = Vec::new();
    for tok in payload
        .split(|c: char| c.is_whitespace() || c == '\0')
        .filter(|s| !s.is_empty())
    {
        let dec = decode_shell_word(tok);
        if looks_like_path_literal(&dec) {
            if has_write {
                writes.push(dec.clone());
            }
            reads.push(dec);
        }
    }
    check_tainted_paths(&writes, &reads, cmd_env.cwd_tainted, ctx.has_read_restrictions())
        .or_else(|| check_raw_path_lists(&writes, &reads, &cmd_env.cwd, ctx))
}

pub(super) fn has_inline_script_flag(peeled: &[BashWord]) -> bool {
    peeled[1..]
        .iter()
        .any(|w| matches!(w.decoded.as_str(), "-c" | "-e" | "-E" | "-m" | "eval"))
}

fn inspect_inline_script_text(
    payload: &str,
    cmd_env: &CommandEnv,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    let mut writes = Vec::new();
    let mut reads = Vec::new();
    if let Some(hit) = collect_inline_script_paths(
        payload,
        ctx.has_read_restrictions(),
        &mut writes,
        &mut reads,
    ) {
        return Some(hit);
    }
    check_tainted_paths(&writes, &reads, cmd_env.cwd_tainted, ctx.has_read_restrictions())
        .or_else(|| check_raw_path_lists(&writes, &reads, &cmd_env.cwd, ctx))
}
