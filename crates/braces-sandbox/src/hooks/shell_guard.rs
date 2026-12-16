use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, Node};
use braces_syntax::{BracesLang, is_non_comment_named};

use crate::hooks::shell_cmds::{
    CommandEnv, GOVERNANCE_ENV_VARS, apply_dir_transition, apply_git_cwd_flags,
    check_forbidden_env_pair, detect_command_bypass, detect_decoded_global_bypass,
    extract_subshell_command_str, is_awk_prog, is_git_worktree_wide_mutation, is_mutating_command,
    is_recursive_reader_cmd, is_script_runtime, is_shell_interpreter, peel_bash_wrappers,
    token_prog_basename,
};
use crate::hooks::shell_find::inspect_find_command;
use crate::hooks::shell_flow::{
    FnSideEffects, apply_fn_call_effects, inspect_case_statement, inspect_function_definition,
    inspect_if_statement, inspect_list_node, inspect_loop_statement,
};
use crate::hooks::shell_glob::{expand_brace_alternatives, expand_path_candidates};
use crate::hooks::shell_lex::{BashWord, decode_bash_word_node};
use crate::hooks::shell_pipe::{
    PipeData, compute_stage_pipe_output, has_inline_script_flag, walk_pipeline_stages,
};
use crate::hooks::shell_redir::{
    collect_attached_stdin_payloads, extract_direct_redirections, extract_single_redirect,
};
use crate::hooks::shell_script_policy::{
    collect_inline_script_paths, inspect_script_file_operands,
};
use crate::hooks::shell_writers::{
    PositionalScanCtx, apply_builtin_var_clobbers, collect_awk_inline_io, collect_positional_paths,
};
use crate::hooks::{HookOutcome, PathPolicySet};

const NON_FILE_READ_PROGS: &[&str] = &[
    "echo", "printf", "true", "false", ":", "test", "[", "[[", "expr", "sleep", "exit", "return",
    "break", "continue", "shift", "wait", "kill", "export", "readonly", "local", "declare",
    "typeset", "read", "mapfile", "readarray", "getopts",
];

#[derive(Clone, Copy)]
pub(super) struct ShellGuardCtx<'a> {
    repo_root: &'a Path,
    policies: &'a PathPolicySet,
    depth: u8,
}

impl ShellGuardCtx<'_> {
    pub(super) fn deeper(self) -> Self {
        Self {
            depth: self.depth + 1,
            ..self
        }
    }

    pub(super) fn has_read_restrictions(self) -> bool {
        self.policies.has_read_restrictions()
    }
}

#[derive(Clone)]
pub(super) struct ShellState {
    pub(super) cwd: PathBuf,
    pub(super) cwd_tainted: bool,
    pub(super) vars: BTreeMap<String, String>,
    pub(super) dynamic_vars: BTreeSet<String>,
    pub(super) fn_effects: BTreeMap<String, FnSideEffects>,
    pub(super) pending_writes: BTreeSet<String>,
}

impl ShellState {
    fn new(repo_root: &Path, cwd_hint: Option<&Path>) -> Self {
        let cwd = cwd_hint.map_or_else(|| repo_root.to_path_buf(), Path::to_path_buf);
        Self {
            cwd,
            cwd_tainted: false,
            vars: BTreeMap::new(),
            dynamic_vars: BTreeSet::new(),
            fn_effects: BTreeMap::new(),
            pending_writes: BTreeSet::new(),
        }
    }

    pub(super) fn from_cmd_env(cmd_env: &CommandEnv) -> Self {
        Self {
            cwd: cmd_env.cwd.clone(),
            cwd_tainted: cmd_env.cwd_tainted,
            vars: cmd_env.vars.clone(),
            dynamic_vars: cmd_env.dynamic_vars.clone(),
            fn_effects: BTreeMap::new(),
            pending_writes: BTreeSet::new(),
        }
    }

    pub(super) fn record_pending_writes(&mut self, cwd: &Path, writes: &[String]) {
        for w in writes {
            if !w.is_empty() {
                self.pending_writes.insert(w.clone());
                let full = if Path::new(w).is_absolute() {
                    PathBuf::from(w)
                } else {
                    cwd.join(w)
                };
                self.pending_writes
                    .insert(full.to_string_lossy().replace('\\', "/"));
            }
        }
    }
}

pub(super) fn inspect_shell_command(
    command: &str,
    cwd_hint: Option<&Path>,
    repo_root: &Path,
    policies: &PathPolicySet,
) -> Option<(HookOutcome, String)> {
    let ctx = ShellGuardCtx {
        repo_root,
        policies,
        depth: 0,
    };
    let mut state = ShellState::new(repo_root, cwd_hint);
    inspect_shell_ast_depth(command, &mut state, ctx)
}

pub(super) fn inspect_shell_ast_depth(
    command: &str,
    state: &mut ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    if command.trim().is_empty() {
        return None;
    }
    if ctx.depth > 4 {
        return Some((
            HookOutcome::Block,
            "nested shell evaluation depth exceeds static verification limit".to_string(),
        ));
    }
    let tree = AstGrep::new(command, BracesLang::Bash);
    walk_bash_node(&tree.root(), state, ctx)
}

pub(super) fn walk_bash_node(
    node: &Node<'_, StrDoc<BracesLang>>,
    state: &mut ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    match node.kind().as_ref() {
        "subshell" | "command_substitution" | "process_substitution" => {
            let mut sub = state.clone();
            walk_children(node, &mut sub, ctx)
        }
        "pipeline" => walk_pipeline_stages(node, PipeData::None, state, ctx),
        "command" => inspect_command_node(node, state, ctx),
        "file_redirect" | "herestring_redirect" | "heredoc_redirect" => {
            inspect_bare_redirect(node, state, ctx)
        }
        _ => walk_statement_node(node, state, ctx),
    }
}

fn walk_statement_node(
    node: &Node<'_, StrDoc<BracesLang>>,
    state: &mut ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    match node.kind().as_ref() {
        "function_definition" => inspect_function_definition(node, state, ctx),
        "if_statement" => inspect_if_statement(node, state, ctx),
        "case_statement" => inspect_case_statement(node, state, ctx),
        "while_statement" | "c_style_for_statement" => inspect_loop_statement(node, state, ctx),
        "list" => inspect_list_node(node, state, ctx),
        _ => walk_simple_statement(node, state, ctx),
    }
}

fn walk_simple_statement(
    node: &Node<'_, StrDoc<BracesLang>>,
    state: &mut ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    match node.kind().as_ref() {
        "for_statement" => inspect_for_statement(node, state, ctx),
        "declaration_command" => inspect_declaration_command(node, state, ctx),
        "unset_command" => inspect_unset_command(node, state, ctx),
        "variable_assignment" => inspect_standalone_assignment(node, state, ctx),
        "redirected_statement" => inspect_redirected_statement(node, state, ctx),
        _ => walk_children(node, state, ctx),
    }
}

fn inspect_for_statement(
    node: &Node<'_, StrDoc<BracesLang>>,
    state: &mut ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    if let Some(hit) = inspect_nested_substitutions(node, state, ctx) {
        return Some(hit);
    }
    let Some(body) = node
        .field("body")
        .or_else(|| node.children().find(|c| c.kind() == "do_group"))
    else {
        return walk_children(node, state, ctx);
    };
    let var_name = node
        .field("variable")
        .or_else(|| node.children().find(|c| c.kind() == "variable_name"))
        .map(|n| n.text().trim().to_string())
        .unwrap_or_default();
    let iter_words = collect_for_iter_words(node, &body, &state.vars);
    let hit = run_for_iterations(&var_name, &iter_words, &body, state, ctx);
    if !var_name.is_empty() {
        state.vars.remove(&var_name);
        state.dynamic_vars.insert(var_name);
    }
    hit
}

fn collect_for_iter_words(
    for_node: &Node<'_, StrDoc<BracesLang>>,
    body: &Node<'_, StrDoc<BracesLang>>,
    vars: &BTreeMap<String, String>,
) -> Vec<BashWord> {
    let body_start = body.range().start;
    let mut out = Vec::new();
    for child in for_node.children().filter(is_non_comment_named) {
        if child.range().start >= body_start || child.kind() == "variable_name" {
            continue;
        }
        let w = decode_bash_word_node(&child, vars);
        if w.has_unquoted_brace
            && let Ok(expanded) = expand_brace_alternatives(&w.decoded)
        {
            for item in expanded {
                out.push(BashWord {
                    decoded: item,
                    has_dynamic: w.has_dynamic,
                    has_unquoted_brace: false,
                });
            }
        } else {
            out.push(w);
        }
    }
    out
}

fn run_for_iterations(
    var_name: &str,
    iter_words: &[BashWord],
    body: &Node<'_, StrDoc<BracesLang>>,
    state: &ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    if var_name.is_empty() || iter_words.is_empty() || iter_words.len() > 16 {
        let mut sub = state.clone();
        if !var_name.is_empty() {
            sub.vars.remove(var_name);
            sub.dynamic_vars.insert(var_name.to_string());
        }
        return walk_bash_node(body, &mut sub, ctx);
    }
    for w in iter_words {
        let mut iter_state = state.clone();
        apply_var_mutation(
            var_name,
            w.clone(),
            false,
            &mut iter_state.vars,
            &mut iter_state.dynamic_vars,
        );
        if let Some(hit) = walk_bash_node(body, &mut iter_state, ctx) {
            return Some(hit);
        }
    }
    None
}

fn inspect_declaration_command(
    node: &Node<'_, StrDoc<BracesLang>>,
    state: &mut ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    for child in node.children().filter(is_non_comment_named) {
        if child.kind() == "variable_name" {
            let name = child.text().trim().to_string();
            state.vars.remove(&name);
            state.dynamic_vars.insert(name);
        } else if let Some(hit) = walk_bash_node(&child, state, ctx) {
            return Some(hit);
        }
    }
    None
}

fn walk_children(
    node: &Node<'_, StrDoc<BracesLang>>,
    state: &mut ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    for child in node.children() {
        let is_bg = child.next().is_some_and(|n| n.text() == "&");
        if is_bg {
            let mut bg = state.clone();
            if let Some(hit) = walk_bash_node(&child, &mut bg, ctx) {
                return Some(hit);
            }
            state.pending_writes.extend(bg.pending_writes);
        } else if let Some(hit) = walk_bash_node(&child, state, ctx) {
            return Some(hit);
        }
    }
    None
}

fn inspect_bare_redirect(
    node: &Node<'_, StrDoc<BracesLang>>,
    state: &ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    let redirs = match extract_single_redirect(node, &state.vars, false, ctx.has_read_restrictions())
    {
        Ok(r) => r,
        Err(hit) => return Some(hit),
    };
    check_tainted_paths(
        &redirs.writes,
        &redirs.reads,
        state.cwd_tainted,
        ctx.has_read_restrictions(),
    )
    .or_else(|| check_raw_path_lists(&redirs.writes, &redirs.reads, &state.cwd, ctx))
}

fn inspect_unset_command(
    node: &Node<'_, StrDoc<BracesLang>>,
    state: &mut ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    if let Some(hit) = inspect_nested_substitutions(node, state, ctx) {
        return Some(hit);
    }
    for child in node.children().filter(is_non_comment_named) {
        let w = decode_bash_word_node(&child, &state.vars);
        if w.decoded.starts_with('-') {
            continue;
        }
        if GOVERNANCE_ENV_VARS.contains(&w.decoded.to_ascii_lowercase().as_str()) {
            return Some((
                HookOutcome::Block,
                "unsetting agent governance environment markers is forbidden".to_string(),
            ));
        }
        state.vars.remove(&w.decoded);
        state.dynamic_vars.remove(&w.decoded);
    }
    None
}

fn inspect_standalone_assignment(
    node: &Node<'_, StrDoc<BracesLang>>,
    state: &mut ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    if let Some(hit) = inspect_nested_substitutions(node, state, ctx) {
        return Some(hit);
    }
    let (name, val, is_append) = extract_assignment_pair(node, &state.vars)?;
    if let Some(reason) = check_forbidden_env_pair(&name, &val.decoded) {
        return Some((HookOutcome::Block, reason));
    }
    apply_var_mutation(
        &name,
        val,
        is_append,
        &mut state.vars,
        &mut state.dynamic_vars,
    );
    if name == "CDPATH" && (state.dynamic_vars.contains("CDPATH") || state.vars.get("CDPATH").is_some_and(|v| !v.is_empty())) {
        state.cwd_tainted = true;
    }
    None
}

fn apply_var_mutation(
    name: &str,
    val: BashWord,
    is_append: bool,
    vars: &mut BTreeMap<String, String>,
    dynamic_vars: &mut BTreeSet<String>,
) {
    if val.has_dynamic || (is_append && dynamic_vars.contains(name)) {
        vars.remove(name);
        dynamic_vars.insert(name.to_string());
        return;
    }
    dynamic_vars.remove(name);
    if is_append {
        let prev = vars.get(name).cloned().unwrap_or_default();
        vars.insert(name.to_string(), format!("{prev}{}", val.decoded));
    } else {
        vars.insert(name.to_string(), val.decoded);
    }
}

fn inspect_redirected_statement(
    node: &Node<'_, StrDoc<BracesLang>>,
    state: &mut ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    if let Some(hit) = inspect_nested_substitutions(node, state, ctx) {
        return Some(hit);
    }
    let body = node.field("body");
    let body_mutating = body
        .as_ref()
        .is_some_and(|b| is_body_mutating_command(b, &state.vars));
    let redirs = match extract_direct_redirections(
        node,
        &state.vars,
        body_mutating,
        ctx.has_read_restrictions(),
    ) {
        Ok(r) => r,
        Err(hit) => return Some(hit),
    };
    if let Some(hit) = check_tainted_paths(
        &redirs.writes,
        &redirs.reads,
        state.cwd_tainted,
        ctx.has_read_restrictions(),
    ) {
        return Some(hit);
    }
    if let Some(hit) = check_raw_path_lists(&redirs.writes, &redirs.reads, &state.cwd, ctx) {
        return Some(hit);
    }
    let cwd_snap = state.cwd.clone();
    state.record_pending_writes(&cwd_snap, &redirs.writes);
    if let Some(body_node) = body
        && let Some(hit) = walk_bash_node(&body_node, state, ctx)
    {
        return Some(hit);
    }
    inspect_heredoc_trailing_clauses(node, state, ctx)
}

fn inspect_heredoc_trailing_clauses(
    redir_stmt: &Node<'_, StrDoc<BracesLang>>,
    state: &mut ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    for child in redir_stmt
        .children()
        .filter(|c| c.kind() == "heredoc_redirect")
    {
        if let Some(hit) = inspect_heredoc_redirect_body(&child, redir_stmt, state, ctx) {
            return Some(hit);
        }
    }
    None
}

fn inspect_heredoc_redirect_body(
    heredoc: &Node<'_, StrDoc<BracesLang>>,
    redir_stmt: &Node<'_, StrDoc<BracesLang>>,
    state: &mut ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    for sub in heredoc.children().filter(is_non_comment_named) {
        if is_heredoc_meta_kind(&sub.kind()) {
            continue;
        }
        let hit = if sub.kind() == "pipeline" {
            let body_pipe = compute_stage_pipe_output(redir_stmt, &state.vars, PipeData::None);
            walk_pipeline_stages(&sub, body_pipe, state, ctx)
        } else {
            walk_bash_node(&sub, state, ctx)
        };
        if hit.is_some() {
            return hit;
        }
    }
    None
}

fn is_heredoc_meta_kind(kind: &str) -> bool {
    matches!(
        kind,
        "file_descriptor"
            | "heredoc_start"
            | "heredoc_body"
            | "heredoc_end"
            | "file_redirect"
            | "herestring_redirect"
            | "heredoc_redirect"
    )
}

pub(super) fn inspect_nested_substitutions(
    node: &Node<'_, StrDoc<BracesLang>>,
    state: &ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    for child in node.children() {
        let k = child.kind();
        if matches!(k.as_ref(), "command_substitution" | "process_substitution") {
            let mut sub = state.clone();
            if let Some(hit) = walk_children(&child, &mut sub, ctx) {
                return Some(hit);
            }
        } else if let Some(hit) = inspect_nested_substitutions(&child, state, ctx) {
            return Some(hit);
        }
    }
    None
}

fn inspect_command_node(
    node: &Node<'_, StrDoc<BracesLang>>,
    state: &mut ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    if let Some(hit) = inspect_nested_substitutions(node, state, ctx) {
        return Some(hit);
    }
    let mut cmd_env = match collect_command_env(node, state) {
        Ok(env) => env,
        Err(hit) => return Some(hit),
    };
    let words = collect_command_words(node, &cmd_env.vars);
    if let Some(hit) = detect_decoded_global_bypass(&words) {
        return Some(hit);
    }
    let peeled = match peel_bash_wrappers(&words, &mut cmd_env) {
        Ok(slice) => slice,
        Err(hit) => return Some(hit),
    };
    inspect_peeled_command(node, peeled, &mut cmd_env, state, ctx)
}

fn inspect_peeled_command(
    node: &Node<'_, StrDoc<BracesLang>>,
    peeled: &[BashWord],
    cmd_env: &mut CommandEnv,
    state: &mut ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    let prog = peeled
        .first()
        .map(|w| token_prog_basename(&w.decoded))
        .unwrap_or_default();
    if prog == "git" {
        apply_git_cwd_flags(peeled, &mut cmd_env.cwd, &mut cmd_env.cwd_tainted);
    }
    let mutating_cmd = is_mutating_command(&prog, peeled);
    let redirs = match extract_direct_redirections(
        node,
        &cmd_env.vars,
        mutating_cmd,
        ctx.has_read_restrictions(),
    ) {
        Ok(r) => r,
        Err(hit) => return Some(hit),
    };
    if let Some(hit) = check_tainted_paths(
        &redirs.writes,
        &redirs.reads,
        cmd_env.cwd_tainted,
        ctx.has_read_restrictions(),
    ) {
        return Some(hit);
    }
    if let Some(hit) =
        check_raw_path_lists(&redirs.writes, &cmd_env.wrapper_reads, &cmd_env.cwd, ctx)
            .or_else(|| check_raw_path_lists(&[], &redirs.reads, &cmd_env.cwd, ctx))
    {
        return Some(hit);
    }
    state.record_pending_writes(&cmd_env.cwd, &redirs.writes);
    if let Some(split_cmd) = cmd_env.split_subshell.take() {
        let mut sub = ShellState::from_cmd_env(cmd_env);
        return inspect_shell_ast_depth(&split_cmd, &mut sub, ctx.deeper());
    }
    inspect_peeled_exec(node, peeled, cmd_env, state, ctx)
}

pub(super) fn inspect_peeled_exec(
    node: &Node<'_, StrDoc<BracesLang>>,
    peeled: &[BashWord],
    cmd_env: &CommandEnv,
    state: &mut ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    let first = peeled.first()?;
    if first.has_dynamic {
        return Some((
            HookOutcome::Block,
            "dynamic variable expansion in shell command name cannot be statically verified"
                .to_string(),
        ));
    }
    let prog = token_prog_basename(&first.decoded);
    apply_fn_call_effects(&prog, state);
    if let Some(hit) = inspect_subshell_inputs(node, peeled, cmd_env, state, ctx) {
        return Some(hit);
    }
    if matches!(prog.as_str(), "cd" | "pushd" | "popd") {
        apply_cd_state_change(&prog, peeled, cmd_env, state);
        return None;
    }
    if let Some(hit) = detect_command_bypass(&prog, peeled, ctx.policies.role()) {
        return Some(hit);
    }
    if prog == "unset" {
        remove_unset_vars(&peeled[1..], state);
        return None;
    }
    if let Some(hit) = apply_builtin_var_clobbers(&prog, &peeled[1..], state) {
        return Some(hit);
    }
    if prog == "find"
        && let Some(hit) = inspect_find_command(peeled, cmd_env, ctx)
    {
        return Some(hit);
    }
    inspect_command_args_and_scripts(node, peeled, cmd_env, state, ctx)
}

fn remove_unset_vars(args: &[BashWord], state: &mut ShellState) {
    for w in args {
        if !w.decoded.starts_with('-') {
            state.vars.remove(&w.decoded);
            state.dynamic_vars.remove(&w.decoded);
        }
    }
}

fn inspect_subshell_inputs(
    node: &Node<'_, StrDoc<BracesLang>>,
    peeled: &[BashWord],
    cmd_env: &CommandEnv,
    state: &ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    let prog = token_prog_basename(&peeled.first()?.decoded);
    match extract_subshell_command_str(&prog, peeled) {
        Ok(Some(inner_cmd)) => {
            let mut sub = ShellState::from_cmd_env(cmd_env);
            sub.pending_writes.clone_from(&state.pending_writes);
            if let Some(hit) = inspect_shell_ast_depth(&inner_cmd, &mut sub, ctx.deeper()) {
                return Some(hit);
            }
        }
        Err(hit) => return Some(hit),
        Ok(None) => {}
    }
    if is_shell_interpreter(&prog) {
        for payload in collect_attached_stdin_payloads(node, &cmd_env.vars) {
            let mut sub = ShellState::from_cmd_env(cmd_env);
            sub.pending_writes.clone_from(&state.pending_writes);
            if let Some(hit) = inspect_shell_ast_depth(&payload, &mut sub, ctx.deeper()) {
                return Some(hit);
            }
        }
    }
    if (is_script_runtime(&prog) || matches!(prog.as_str(), "source" | "."))
        && let Some(hit) =
            inspect_script_file_operands(&prog, peeled, cmd_env, &state.pending_writes, ctx)
    {
        return Some(hit);
    }
    None
}

pub(super) fn collect_command_env(
    node: &Node<'_, StrDoc<BracesLang>>,
    state: &ShellState,
) -> Result<CommandEnv, (HookOutcome, String)> {
    let mut vars = state.vars.clone();
    let mut dynamic_vars = state.dynamic_vars.clone();
    let mut cwd_tainted = state.cwd_tainted;
    for child in node
        .children()
        .filter(|c| c.kind() == "variable_assignment")
    {
        if let Some((name, val, is_append)) = extract_assignment_pair(&child, &vars) {
            if let Some(reason) = check_forbidden_env_pair(&name, &val.decoded) {
                return Err((HookOutcome::Block, reason));
            }
            apply_var_mutation(&name, val, is_append, &mut vars, &mut dynamic_vars);
            if name == "CDPATH" && (dynamic_vars.contains("CDPATH") || vars.get("CDPATH").is_some_and(|v| !v.is_empty())) {
                cwd_tainted = true;
            }
        }
    }
    Ok(CommandEnv {
        cwd: state.cwd.clone(),
        cwd_tainted,
        vars,
        dynamic_vars,
        wrapper_reads: Vec::new(),
        split_subshell: None,
        used_xargs_stdin: false,
        xargs_replace_token: None,
    })
}

pub(super) fn collect_command_words(
    node: &Node<'_, StrDoc<BracesLang>>,
    vars: &BTreeMap<String, String>,
) -> Vec<BashWord> {
    let mut words = Vec::new();
    for child in node.children().filter(is_non_comment_named) {
        let kind = child.kind();
        if matches!(
            kind.as_ref(),
            "variable_assignment"
                | "file_redirect"
                | "herestring_redirect"
                | "heredoc_redirect"
                | "heredoc_body"
        ) {
            continue;
        }
        let target = if kind == "command_name" {
            let inner = child.children().find(is_non_comment_named);
            inner.unwrap_or(child)
        } else {
            child
        };
        words.push(decode_bash_word_node(&target, vars));
    }
    words
}

fn extract_assignment_pair(
    node: &Node<'_, StrDoc<BracesLang>>,
    vars: &BTreeMap<String, String>,
) -> Option<(String, BashWord, bool)> {
    let name_node = node.field("name")?;
    let name = name_node.text().trim().to_string();
    let raw = node.text();
    let after_name = raw.get(name.len()..).unwrap_or("").trim_start();
    let is_append = after_name.starts_with("+=");
    let val = match node.field("value") {
        Some(v) => decode_bash_word_node(&v, vars),
        None => BashWord {
            decoded: String::new(),
            has_dynamic: false,
            has_unquoted_brace: false,
        },
    };
    Some((name, val, is_append))
}

fn apply_cd_state_change(
    prog: &str,
    peeled: &[BashWord],
    cmd_env: &CommandEnv,
    state: &mut ShellState,
) {
    if prog == "popd"
        || cmd_env.cwd_tainted
        || cmd_env.dynamic_vars.contains("CDPATH")
        || cmd_env.vars.get("CDPATH").is_some_and(|v| !v.is_empty())
    {
        state.cwd_tainted = true;
        return;
    }
    let target = peeled[1..].iter().find(|w| {
        let t = w.decoded.as_str();
        !t.is_empty() && !matches!(t, "-L" | "-P" | "-e" | "-@" | "--")
    });
    match target {
        Some(dir) if dir.decoded != "-" => {
            apply_dir_transition(dir, &mut state.cwd, &mut state.cwd_tainted);
        }
        _ => state.cwd_tainted = true,
    }
}

fn is_body_mutating_command(
    body: &Node<'_, StrDoc<BracesLang>>,
    vars: &BTreeMap<String, String>,
) -> bool {
    if body.kind() != "command" {
        return false;
    }
    let words = collect_command_words(body, vars);
    let mut dummy = CommandEnv {
        cwd: PathBuf::new(),
        cwd_tainted: false,
        vars: vars.clone(),
        dynamic_vars: BTreeSet::new(),
        wrapper_reads: Vec::new(),
        split_subshell: None,
        used_xargs_stdin: false,
        xargs_replace_token: None,
    };
    let Ok(peeled) = peel_bash_wrappers(&words, &mut dummy) else {
        return true;
    };
    let prog = peeled
        .first()
        .map(|w| token_prog_basename(&w.decoded))
        .unwrap_or_default();
    is_mutating_command(&prog, peeled)
}

fn inspect_command_args_and_scripts(
    node: &Node<'_, StrDoc<BracesLang>>,
    peeled: &[BashWord],
    cmd_env: &CommandEnv,
    state: &mut ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    let prog = token_prog_basename(&peeled.first()?.decoded);
    let mutating_cmd = is_mutating_command(&prog, peeled);
    let has_read_restrict = ctx.has_read_restrictions();
    let mut writes = Vec::new();
    let mut reads = Vec::new();
    if prog == "git" && is_git_worktree_wide_mutation(peeled) {
        writes.push(".".to_string());
    }
    let scan_ctx = PositionalScanCtx {
        prog: &prog,
        mutating_cmd,
        enforce_read_dynamic: has_read_restrict && !NON_FILE_READ_PROGS.contains(&prog.as_str()),
    };
    if let Some(hit) = collect_positional_paths(peeled, &scan_ctx, &mut writes, &mut reads) {
        return Some(hit);
    }
    if is_script_runtime(&prog) && !is_shell_interpreter(&prog) {
        let mut targets = ScriptInputTargets {
            has_read_restrict,
            writes: &mut writes,
            reads: &mut reads,
        };
        if let Some(hit) = scan_script_runtime_sources(node, peeled, cmd_env, &mut targets) {
            return Some(hit);
        }
    }
    if is_awk_prog(&prog)
        && let Err(hit) = collect_awk_inline_io(peeled, has_read_restrict, &mut writes, &mut reads)
    {
        return Some(hit);
    }
    state.record_pending_writes(&cmd_env.cwd, &writes);
    let check_reads = if NON_FILE_READ_PROGS.contains(&prog.as_str()) {
        &[][..]
    } else {
        reads.as_slice()
    };
    let recursive = is_recursive_reader_cmd(&prog, peeled);
    check_tainted_paths(&writes, check_reads, cmd_env.cwd_tainted, has_read_restrict)
        .or_else(|| check_write_raw_list(&writes, &cmd_env.cwd, ctx))
        .or_else(|| check_read_raw_list_with_mode(check_reads, &cmd_env.cwd, recursive, ctx))
}

struct ScriptInputTargets<'a> {
    has_read_restrict: bool,
    writes: &'a mut Vec<String>,
    reads: &'a mut Vec<String>,
}

fn scan_script_runtime_sources(
    node: &Node<'_, StrDoc<BracesLang>>,
    peeled: &[BashWord],
    cmd_env: &CommandEnv,
    targets: &mut ScriptInputTargets<'_>,
) -> Option<(HookOutcome, String)> {
    if has_inline_script_flag(peeled) {
        for w in peeled.iter().skip(1) {
            if let Some(hit) = collect_inline_script_paths(
                &w.decoded,
                targets.has_read_restrict,
                targets.writes,
                targets.reads,
            ) {
                return Some(hit);
            }
        }
    }
    for payload in collect_attached_stdin_payloads(node, &cmd_env.vars) {
        if let Some(hit) = collect_inline_script_paths(
            &payload,
            targets.has_read_restrict,
            targets.writes,
            targets.reads,
        ) {
            return Some(hit);
        }
    }
    None
}

pub(super) fn check_tainted_paths(
    writes: &[String],
    reads: &[String],
    cwd_tainted: bool,
    has_read_restrictions: bool,
) -> Option<(HookOutcome, String)> {
    if !cwd_tainted {
        return None;
    }
    if !writes.is_empty() {
        return Some((
            HookOutcome::Block,
            "mutating shell operation after dynamic or unresolved directory change is forbidden"
                .to_string(),
        ));
    }
    if has_read_restrictions && !reads.is_empty() {
        return Some((
            HookOutcome::Block,
            "reading files after dynamic or unresolved directory change is forbidden under blind isolation"
                .to_string(),
        ));
    }
    None
}

pub(super) fn check_raw_path_lists(
    write_raws: &[String],
    read_raws: &[String],
    cwd: &Path,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    check_write_raw_list(write_raws, cwd, ctx).or_else(|| check_read_raw_list(read_raws, cwd, ctx))
}

fn check_write_raw_list(
    write_raws: &[String],
    cwd: &Path,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    if write_raws.is_empty() {
        return None;
    }
    let write_probes = ctx.policies.protected_write_probes();
    for raw in write_raws {
        let cands = match expand_path_candidates(ctx.repo_root, cwd, raw, &write_probes, true) {
            Ok(c) => c,
            Err(hit) => return Some(hit),
        };
        for norm in cands {
            if let Some(hit) = ctx.policies.check_write_path(&norm) {
                return Some(hit);
            }
        }
    }
    None
}

fn check_read_raw_list(
    read_raws: &[String],
    cwd: &Path,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    check_read_raw_list_with_mode(read_raws, cwd, false, ctx)
}

pub(super) fn check_read_raw_list_with_mode(
    read_raws: &[String],
    cwd: &Path,
    recursive: bool,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    if read_raws.is_empty() {
        return None;
    }
    let read_probes = ctx.policies.protected_read_probes();
    for raw in read_raws {
        let Ok(cands) = expand_path_candidates(ctx.repo_root, cwd, raw, &read_probes, false) else {
            continue;
        };
        for norm in cands {
            if let Some(reason) = ctx.policies.check_read_path_with_mode(&norm, recursive) {
                return Some((HookOutcome::Block, reason));
            }
        }
    }
    None
}
