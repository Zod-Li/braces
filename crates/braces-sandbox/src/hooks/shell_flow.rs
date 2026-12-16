use std::collections::{BTreeMap, BTreeSet};

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_syntax::{BracesLang, is_non_comment_named};

use crate::hooks::HookOutcome;
use crate::hooks::shell_guard::{
    ShellGuardCtx, ShellState, inspect_nested_substitutions, walk_bash_node,
};

#[derive(Clone, Default)]
pub(super) struct FnSideEffects {
    pub tainted_vars: BTreeSet<String>,
    pub taints_cwd: bool,
}

pub(super) fn join_shell_states(
    base: &ShellState,
    branches: &[ShellState],
    include_base: bool,
) -> ShellState {
    let mut states: Vec<&ShellState> = Vec::with_capacity(branches.len() + 1);
    if include_base || branches.is_empty() {
        states.push(base);
    }
    states.extend(branches.iter());
    let first = states[0];
    let cwd_tainted = states.iter().any(|s| s.cwd_tainted)
        || states.iter().skip(1).any(|s| s.cwd != first.cwd);
    let (vars, dynamic_vars) = join_var_maps(&states);
    let (fn_effects, pending_writes) = join_side_sets(&states);
    ShellState {
        cwd: first.cwd.clone(),
        cwd_tainted,
        vars,
        dynamic_vars,
        fn_effects,
        pending_writes,
    }
}

fn join_var_maps(
    states: &[&ShellState],
) -> (BTreeMap<String, String>, BTreeSet<String>) {
    let mut all_keys = BTreeSet::new();
    for s in states {
        all_keys.extend(s.vars.keys().cloned());
        all_keys.extend(s.dynamic_vars.iter().cloned());
    }
    let mut vars = BTreeMap::new();
    let mut dynamic_vars = BTreeSet::new();
    for key in all_keys {
        let first_val = states[0].vars.get(&key);
        let all_agree = first_val.is_some()
            && states
                .iter()
                .all(|s| !s.dynamic_vars.contains(&key) && s.vars.get(&key) == first_val);
        if all_agree && let Some(v) = first_val {
            vars.insert(key, v.clone());
        } else {
            dynamic_vars.insert(key);
        }
    }
    (vars, dynamic_vars)
}

fn join_side_sets(
    states: &[&ShellState],
) -> (BTreeMap<String, FnSideEffects>, BTreeSet<String>) {
    let mut fn_effects: BTreeMap<String, FnSideEffects> = BTreeMap::new();
    let mut pending_writes = BTreeSet::new();
    for s in states {
        pending_writes.extend(s.pending_writes.iter().cloned());
        for (name, eff) in &s.fn_effects {
            let entry = fn_effects.entry(name.clone()).or_default();
            entry.tainted_vars.extend(eff.tainted_vars.iter().cloned());
            entry.taints_cwd |= eff.taints_cwd;
        }
    }
    (fn_effects, pending_writes)
}

pub(super) fn inspect_function_definition(
    node: &Node<'_, StrDoc<BracesLang>>,
    state: &mut ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    let fn_name = node
        .field("name")
        .map(|n| n.text().trim().to_string())
        .unwrap_or_default();
    let mut fn_state = state.clone();
    if let Some(body) = node.field("body")
        && let Some(hit) = walk_bash_node(&body, &mut fn_state, ctx)
    {
        return Some(hit);
    }
    if !fn_name.is_empty() {
        let eff = compute_fn_side_effects(state, &fn_state);
        state.fn_effects.insert(fn_name, eff);
    }
    state.pending_writes.extend(fn_state.pending_writes);
    None
}

fn compute_fn_side_effects(before: &ShellState, after: &ShellState) -> FnSideEffects {
    let mut tainted_vars = BTreeSet::new();
    let mut all_keys = BTreeSet::new();
    all_keys.extend(before.vars.keys().cloned());
    all_keys.extend(after.vars.keys().cloned());
    all_keys.extend(after.dynamic_vars.iter().cloned());
    for k in all_keys {
        if after.dynamic_vars.contains(&k) || before.vars.get(&k) != after.vars.get(&k) {
            tainted_vars.insert(k);
        }
    }
    let taints_cwd = before.cwd != after.cwd || (!before.cwd_tainted && after.cwd_tainted);
    FnSideEffects {
        tainted_vars,
        taints_cwd,
    }
}

pub(super) fn apply_fn_call_effects(prog: &str, state: &mut ShellState) {
    let Some(eff) = state.fn_effects.get(prog).cloned() else {
        return;
    };
    for var in eff.tainted_vars {
        state.vars.remove(&var);
        state.dynamic_vars.insert(var);
    }
    if eff.taints_cwd {
        state.cwd_tainted = true;
    }
}

pub(super) fn inspect_if_statement(
    node: &Node<'_, StrDoc<BracesLang>>,
    state: &mut ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    let cond = node.field("condition");
    let cond_end = cond.as_ref().map_or(0, |c| c.range().end);
    if let Some(c) = cond
        && let Some(hit) = walk_bash_node(&c, state, ctx)
    {
        return Some(hit);
    }
    let mut then_state = state.clone();
    let mut branches = Vec::new();
    let mut has_else = false;
    for child in node.children().filter(is_non_comment_named) {
        if child.range().end <= cond_end {
            continue;
        }
        let k = child.kind();
        if k == "elif_clause" || k == "else_clause" {
            has_else |= k == "else_clause";
            let mut br = state.clone();
            if let Some(hit) = walk_bash_node(&child, &mut br, ctx) {
                return Some(hit);
            }
            branches.push(br);
        } else if let Some(hit) = walk_bash_node(&child, &mut then_state, ctx) {
            return Some(hit);
        }
    }
    branches.push(then_state);
    *state = join_shell_states(state, &branches, !has_else);
    None
}

pub(super) fn inspect_case_statement(
    node: &Node<'_, StrDoc<BracesLang>>,
    state: &mut ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    if let Some(val) = node.field("value")
        && let Some(hit) = inspect_nested_substitutions(&val, state, ctx)
    {
        return Some(hit);
    }
    let mut branches = Vec::new();
    for item in node.children().filter(|c| c.kind() == "case_item") {
        let mut br = state.clone();
        if let Some(hit) = walk_bash_node(&item, &mut br, ctx) {
            return Some(hit);
        }
        branches.push(br);
    }
    *state = join_shell_states(state, &branches, true);
    None
}

pub(super) fn inspect_loop_statement(
    node: &Node<'_, StrDoc<BracesLang>>,
    state: &mut ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    for _ in 0..2 {
        let mut iter_state = state.clone();
        if let Some(cond) = node.field("condition")
            && let Some(hit) = walk_bash_node(&cond, &mut iter_state, ctx)
        {
            return Some(hit);
        }
        if let Some(body) = node.field("body")
            && let Some(hit) = walk_bash_node(&body, &mut iter_state, ctx)
        {
            return Some(hit);
        }
        *state = join_shell_states(state, &[iter_state], true);
    }
    None
}

pub(super) fn inspect_list_node(
    node: &Node<'_, StrDoc<BracesLang>>,
    state: &mut ShellState,
    ctx: ShellGuardCtx<'_>,
) -> Option<(HookOutcome, String)> {
    let mut stages = Vec::new();
    flatten_list_chain(node, &mut stages);
    if stages.is_empty() {
        return None;
    }
    let mut chain_state = state.clone();
    let mut exits = Vec::with_capacity(stages.len());
    for (op_opt, stmt) in stages {
        if op_opt == Some("||") {
            let mut alt = join_shell_states(state, &exits, false);
            if let Some(hit) = walk_bash_node(&stmt, &mut alt, ctx) {
                return Some(hit);
            }
            exits.push(alt);
            chain_state = join_shell_states(state, &exits, false);
        } else {
            if let Some(hit) = walk_bash_node(&stmt, &mut chain_state, ctx) {
                return Some(hit);
            }
            exits.push(chain_state.clone());
        }
    }
    *state = join_shell_states(state, &exits, false);
    None
}

fn flatten_list_chain<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
    out: &mut Vec<(Option<&'static str>, Node<'a, StrDoc<BracesLang>>)>,
) {
    let (op, mut named) = split_list_op_and_operands(node);
    if named.len() != 2 {
        out.extend(named.into_iter().map(|n| (None, n)));
        return;
    }
    let rhs = named.pop();
    let lhs = named.pop();
    if let Some(l) = lhs {
        if l.kind() == "list" {
            flatten_list_chain(&l, out);
        } else {
            out.push((None, l));
        }
    }
    if let Some(r) = rhs {
        out.push((op, r));
    }
}

fn split_list_op_and_operands<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
) -> (Option<&'static str>, Vec<Node<'a, StrDoc<BracesLang>>>) {
    let mut op: Option<&'static str> = None;
    let mut named = Vec::new();
    for child in node.children() {
        match child.text().as_ref() {
            "&&" => op = Some("&&"),
            "||" => op = Some("||"),
            _ if is_non_comment_named(&child) => named.push(child),
            _ => {}
        }
    }
    (op, named)
}
