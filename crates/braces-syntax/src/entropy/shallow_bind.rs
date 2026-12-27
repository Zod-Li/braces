use std::collections::{BTreeMap, BTreeSet};

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;

pub(super) fn extract_top_level_arg_nodes<'a>(
    call_node: &Node<'a, StrDoc<BracesLang>>,
) -> Vec<Node<'a, StrDoc<BracesLang>>> {
    let Some(args) = call_node
        .field("arguments")
        .or_else(|| {
            call_node
                .children()
                .find(|c| c.kind() == "call_suffix")
                .and_then(|s| s.children().find(|c| c.kind() == "value_arguments"))
        })
        .or_else(|| call_node.children().find(|c| c.kind().contains("argument")))
    else {
        return Vec::new();
    };
    args.children()
        .filter(is_non_comment_named)
        .map(unwrap_arg_wrapper)
        .collect()
}

fn unwrap_arg_wrapper(arg: Node<'_, StrDoc<BracesLang>>) -> Node<'_, StrDoc<BracesLang>> {
    match arg.kind().as_ref() {
        "keyword_argument" => arg.field("value").unwrap_or(arg),
        "value_argument" => arg
            .children()
            .filter(is_non_comment_named)
            .last()
            .unwrap_or(arg),
        _ => arg,
    }
}

pub(super) fn extract_shallow_callee<'a>(
    call: &Node<'a, StrDoc<BracesLang>>,
) -> Option<Node<'a, StrDoc<BracesLang>>> {
    call.field("function").or_else(|| {
        (call.kind() == "call_expression")
            .then(|| {
                call.children()
                    .find(|c| is_non_comment_named(c) && c.kind() != "call_suffix")
            })
            .flatten()
    })
}

pub(super) fn extract_call_receiver_node<'a>(
    call: &Node<'a, StrDoc<BracesLang>>,
) -> Option<Node<'a, StrDoc<BracesLang>>> {
    if call.kind() == "method_invocation" {
        return call.field("object");
    }
    let func = extract_shallow_callee(call)?;
    match func.kind().as_ref() {
        "field_expression" => func.field("value"),
        "member_expression" | "attribute" => func.field("object"),
        "selector_expression" => func.field("operand"),
        "navigation_expression" => func
            .children()
            .find(|c| is_non_comment_named(c) && c.kind() != "navigation_suffix"),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SymVal {
    Param(String),
    CallResult,
    CallResultSlot { index: usize, arity: usize },
    Opaque,
}

pub(super) struct EvalState {
    pub env: BTreeMap<String, SymVal>,
    pub params_orig: BTreeSet<String>,
    pub locals: BTreeSet<String>,
    pub forwarded_params: BTreeSet<String>,
    pub call_executed: bool,
}

impl EvalState {
    pub(super) fn new(param_names: &[String]) -> Self {
        let mut env = BTreeMap::new();
        let mut params_orig = BTreeSet::new();
        for name in param_names {
            env.insert(name.clone(), SymVal::Param(name.clone()));
            params_orig.insert(name.clone());
        }
        Self {
            env,
            params_orig,
            locals: BTreeSet::new(),
            forwarded_params: BTreeSet::new(),
            call_executed: false,
        }
    }

    pub(super) fn record_forwarded_from_call(&mut self, call: &Node<'_, StrDoc<BracesLang>>) {
        for arg in extract_top_level_arg_nodes(call) {
            if let SymVal::Param(orig) = eval_arg_symval(&arg, &self.env) {
                self.forwarded_params.insert(orig);
            }
        }
        if !self.forwarded_params.is_empty()
            && let Some(recv) = extract_call_receiver_node(call)
            && let SymVal::Param(orig) = eval_arg_symval(&recv, &self.env)
        {
            self.forwarded_params.insert(orig);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StmtBindMode {
    Sequential,
    Parallel,
}

struct StmtBindings<'a> {
    entries: Vec<BindingEntry<'a>>,
    mode: StmtBindMode,
}

pub(super) struct BindingEntry<'a> {
    pub targets: Vec<String>,
    pub rhs: Node<'a, StrDoc<BracesLang>>,
    pub is_decl: bool,
}

pub(super) fn step_binding_stmt(
    stmt: &Node<'_, StrDoc<BracesLang>>,
    core_call: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    state: &mut EvalState,
) -> bool {
    let Some(batch) = extract_stmt_bindings(stmt, lang) else {
        return false;
    };
    if batch.entries.is_empty() {
        return false;
    }
    if batch.mode == StmtBindMode::Parallel {
        return apply_parallel_bindings(&batch.entries, core_call, state);
    }
    for entry in batch.entries {
        if !apply_binding_entry(&entry, core_call, state) {
            return false;
        }
    }
    true
}

fn apply_parallel_bindings(
    entries: &[BindingEntry<'_>],
    core_call: &Node<'_, StrDoc<BracesLang>>,
    state: &mut EvalState,
) -> bool {
    let mut seen_targets = BTreeSet::new();
    let pre_env = state.env.clone();
    let mut updates = Vec::with_capacity(entries.len());
    for entry in entries {
        let Some(name) = validate_parallel_entry(entry, core_call, state, &mut seen_targets) else {
            return false;
        };
        updates.push((name, eval_rhs_symval(&entry.rhs, &pre_env), entry.is_decl));
    }
    for (name, val, is_decl) in updates {
        if is_decl {
            state.locals.insert(name.clone());
        }
        state.env.insert(name, val);
    }
    true
}

fn validate_parallel_entry<'a>(
    entry: &'a BindingEntry<'_>,
    core_call: &Node<'_, StrDoc<BracesLang>>,
    state: &EvalState,
    seen: &mut BTreeSet<&'a str>,
) -> Option<String> {
    if entry.targets.len() != 1 || node_contains_range(&entry.rhs, core_call.range()) {
        return None;
    }
    let name = &entry.targets[0];
    if name == "_" || !seen.insert(name.as_str()) {
        return None;
    }
    if !entry.is_decl && !state.locals.contains(name) && !state.params_orig.contains(name) {
        return None;
    }
    Some(name.clone())
}

fn apply_binding_entry(
    entry: &BindingEntry<'_>,
    core_call: &Node<'_, StrDoc<BracesLang>>,
    state: &mut EvalState,
) -> bool {
    if entry.targets.is_empty() || entry.targets.iter().any(|t| t == "_") {
        return false;
    }
    if !entry.is_decl
        && entry
            .targets
            .iter()
            .any(|t| !state.locals.contains(t) && !state.params_orig.contains(t))
    {
        return false;
    }
    let peeled_rhs = peel_await_and_parens(&entry.rhs);
    if peeled_rhs.range() == core_call.range() {
        return apply_call_binding(entry, core_call, state);
    }
    if node_contains_range(&entry.rhs, core_call.range()) || entry.targets.len() != 1 {
        return false;
    }
    let val = eval_rhs_symval(&entry.rhs, &state.env);
    let name = &entry.targets[0];
    if entry.is_decl {
        state.locals.insert(name.clone());
    }
    state.env.insert(name.clone(), val);
    true
}

fn apply_call_binding(
    entry: &BindingEntry<'_>,
    core_call: &Node<'_, StrDoc<BracesLang>>,
    state: &mut EvalState,
) -> bool {
    if state.call_executed || is_bare_param_callee(core_call, &state.env) {
        return false;
    }
    state.record_forwarded_from_call(core_call);
    state.call_executed = true;
    let arity = entry.targets.len();
    if arity == 1 {
        let name = &entry.targets[0];
        if entry.is_decl {
            state.locals.insert(name.clone());
        }
        state.env.insert(name.clone(), SymVal::CallResult);
        return true;
    }
    let unique: BTreeSet<&str> = entry.targets.iter().map(String::as_str).collect();
    if unique.len() != arity {
        return false;
    }
    for (index, name) in entry.targets.iter().enumerate() {
        if entry.is_decl {
            state.locals.insert(name.clone());
        }
        state
            .env
            .insert(name.clone(), SymVal::CallResultSlot { index, arity });
    }
    true
}

pub(super) fn is_bare_param_callee(
    call: &Node<'_, StrDoc<BracesLang>>,
    env: &BTreeMap<String, SymVal>,
) -> bool {
    let Some(callee) = extract_shallow_callee(call) else {
        return false;
    };
    let peeled = peel_await_and_parens(&callee);
    if !matches!(peeled.kind().as_ref(), "identifier" | "simple_identifier") {
        return false;
    }
    matches!(env.get(peeled.text().trim()), Some(SymVal::Param(_)))
}

pub(super) fn is_binding_stmt_kind(stmt: &Node<'_, StrDoc<BracesLang>>) -> bool {
    matches!(
        stmt.kind().as_ref(),
        "let_declaration"
            | "lexical_declaration"
            | "variable_declaration"
            | "local_variable_declaration"
            | "var_declaration"
            | "short_var_declaration"
            | "property_declaration"
            | "assignment"
            | "assignment_statement"
            | "assignment_expression"
    )
}

fn extract_stmt_bindings<'a>(
    stmt: &Node<'a, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Option<StmtBindings<'a>> {
    if stmt.kind() == "expression_statement" {
        let child = stmt
            .children()
            .find(is_non_comment_named)?;
        return extract_stmt_bindings(&child, lang);
    }
    extract_decl_or_assign_bindings(stmt, lang)
}

fn extract_decl_or_assign_bindings<'a>(
    stmt: &Node<'a, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Option<StmtBindings<'a>> {
    match stmt.kind().as_ref() {
        "let_declaration" => extract_rust_let_binding(stmt),
        "lexical_declaration" | "variable_declaration" | "local_variable_declaration" => {
            extract_declarator_list(stmt).map(sequential_batch)
        }
        "var_declaration" => extract_go_var_specs(stmt).map(sequential_batch),
        "short_var_declaration" => extract_go_multi_binding(stmt, true),
        "assignment_statement" => extract_go_assignment_stmt(stmt),
        "assignment" | "assignment_expression" => extract_plain_assignment(stmt, lang),
        "property_declaration" => extract_kotlin_property_binding(stmt).map(sequential_batch),
        _ => None,
    }
}

fn sequential_batch(entries: Vec<BindingEntry<'_>>) -> StmtBindings<'_> {
    StmtBindings {
        entries,
        mode: StmtBindMode::Sequential,
    }
}

fn extract_rust_let_binding<'a>(
    stmt: &Node<'a, StrDoc<BracesLang>>,
) -> Option<StmtBindings<'a>> {
    let targets = extract_lhs_idents(&stmt.field("pattern")?)?;
    let rhs = stmt.field("value")?;
    Some(pair_tuple_or_single(targets, rhs, true))
}

fn extract_declarator_list<'a>(
    decl: &Node<'a, StrDoc<BracesLang>>,
) -> Option<Vec<BindingEntry<'a>>> {
    let mut out = Vec::new();
    for item in decl
        .children()
        .filter(|c| c.kind() == "variable_declarator")
    {
        let targets = extract_lhs_idents(&item.field("name")?)?;
        let rhs = item.field("value")?;
        out.push(BindingEntry {
            targets,
            rhs,
            is_decl: true,
        });
    }
    (!out.is_empty()).then_some(out)
}

fn extract_go_var_specs<'a>(
    decl: &Node<'a, StrDoc<BracesLang>>,
) -> Option<Vec<BindingEntry<'a>>> {
    let mut out = Vec::new();
    for spec in decl.children().filter(|c| c.kind() == "var_spec") {
        let targets: Vec<String> = spec
            .children()
            .filter(|c| c.kind() == "identifier")
            .map(|n| n.text().trim().to_string())
            .collect();
        let rhs = spec.field("value")?;
        if targets.is_empty() {
            return None;
        }
        out.push(BindingEntry {
            targets,
            rhs: unwrap_single_expr_list(rhs),
            is_decl: true,
        });
    }
    (!out.is_empty()).then_some(out)
}

fn extract_go_assignment_stmt<'a>(
    stmt: &Node<'a, StrDoc<BracesLang>>,
) -> Option<StmtBindings<'a>> {
    if !has_strict_eq_operator(stmt) {
        return None;
    }
    extract_go_multi_binding(stmt, false)
}

fn extract_go_multi_binding<'a>(
    stmt: &Node<'a, StrDoc<BracesLang>>,
    is_decl: bool,
) -> Option<StmtBindings<'a>> {
    let targets = extract_lhs_idents(&stmt.field("left")?)?;
    let right = stmt.field("right")?;
    let rhs_items: Vec<_> = if right.kind() == "expression_list" {
        right
            .children()
            .filter(is_non_comment_named)
            .collect()
    } else {
        vec![right]
    };
    if rhs_items.len() == 1 {
        return Some(sequential_batch(vec![BindingEntry {
            targets,
            rhs: rhs_items.into_iter().next()?,
            is_decl,
        }]));
    }
    if rhs_items.len() != targets.len() {
        return None;
    }
    let entries = targets
        .into_iter()
        .zip(rhs_items)
        .map(|(t, rhs)| BindingEntry {
            targets: vec![t],
            rhs,
            is_decl,
        })
        .collect();
    Some(StmtBindings {
        entries,
        mode: StmtBindMode::Parallel,
    })
}

fn extract_plain_assignment<'a>(
    stmt: &Node<'a, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Option<StmtBindings<'a>> {
    if !has_strict_eq_operator(stmt) {
        return None;
    }
    let left = stmt.field("left").or_else(|| {
        stmt.children()
            .find(is_non_comment_named)
    })?;
    let right = stmt.field("right").or_else(|| {
        stmt.children()
            .filter(is_non_comment_named)
            .last()
    })?;
    if left.range() == right.range() {
        return None;
    }
    let targets = extract_lhs_idents(&left)?;
    let is_decl = lang == BracesLang::Python;
    Some(pair_tuple_or_single(targets, right, is_decl))
}

fn pair_tuple_or_single(
    targets: Vec<String>,
    rhs: Node<'_, StrDoc<BracesLang>>,
    is_decl: bool,
) -> StmtBindings<'_> {
    if targets.len() >= 2 {
        let peeled = peel_await_and_parens(&rhs);
        if matches!(
            peeled.kind().as_ref(),
            "tuple" | "tuple_expression" | "expression_list"
        ) {
            let items: Vec<_> = peeled
                .children()
                .filter(is_non_comment_named)
                .collect();
            if items.len() == targets.len() {
                let entries = targets
                    .into_iter()
                    .zip(items)
                    .map(|(t, r)| BindingEntry {
                        targets: vec![t],
                        rhs: r,
                        is_decl,
                    })
                    .collect();
                return StmtBindings {
                    entries,
                    mode: StmtBindMode::Parallel,
                };
            }
        }
    }
    sequential_batch(vec![BindingEntry {
        targets,
        rhs,
        is_decl,
    }])
}

fn extract_kotlin_property_binding<'a>(
    stmt: &Node<'a, StrDoc<BracesLang>>,
) -> Option<Vec<BindingEntry<'a>>> {
    let rhs = crate::expr_infer::extract_kotlin_property_rhs(stmt)?;
    if let Some(multi) = stmt
        .children()
        .find(|c| c.kind() == "multi_variable_declaration")
    {
        let targets: Vec<String> = multi
            .children()
            .filter(|c| c.kind() == "variable_declaration")
            .filter_map(|v| {
                v.children()
                    .find(|c| c.kind() == "simple_identifier")
                    .map(|n| n.text().trim().to_string())
            })
            .collect();
        return (!targets.is_empty()).then_some(vec![BindingEntry {
            targets,
            rhs,
            is_decl: true,
        }]);
    }
    let holder = stmt
        .children()
        .find(|c| c.kind() == "variable_declaration")
        .unwrap_or_else(|| stmt.clone());
    let ident = holder
        .children()
        .find(|c| c.kind() == "simple_identifier")?
        .text()
        .trim()
        .to_string();
    Some(vec![BindingEntry {
        targets: vec![ident],
        rhs,
        is_decl: true,
    }])
}

fn extract_lhs_idents(node: &Node<'_, StrDoc<BracesLang>>) -> Option<Vec<String>> {
    match node.kind().as_ref() {
        "identifier" | "simple_identifier" => {
            let name = node.text().trim().to_string();
            is_clean_ident(&name).then_some(vec![name])
        }
        "mut_pattern" => node
            .children()
            .find(is_non_comment_named)
            .and_then(|inner| extract_lhs_idents(&inner)),
        "directly_assignable_expression" => {
            let children: Vec<_> = node
                .children()
                .filter(is_non_comment_named)
                .collect();
            (children.len() == 1)
                .then(|| extract_lhs_idents(&children[0]))
                .flatten()
        }
        "tuple_pattern" | "pattern_list" | "expression_list" => {
            let mut names = Vec::new();
            for ch in node
                .children()
                .filter(is_non_comment_named)
            {
                let sub = extract_lhs_idents(&ch)?;
                if sub.len() != 1 {
                    return None;
                }
                names.push(sub.into_iter().next()?);
            }
            (!names.is_empty()).then_some(names)
        }
        _ => None,
    }
}

fn has_strict_eq_operator(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    if let Some(op) = node.field("operator") {
        return op.text().trim() == "=";
    }
    let mut saw_eq = false;
    for child in node.children() {
        let txt = child.text();
        let t = txt.trim();
        if matches!(
            t,
            "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | "<<=" | ">>=" | "**=" | "//="
        ) {
            return false;
        }
        if t == "=" {
            saw_eq = true;
        }
    }
    saw_eq
}

fn is_clean_ident(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn unwrap_single_expr_list(
    node: Node<'_, StrDoc<BracesLang>>,
) -> Node<'_, StrDoc<BracesLang>> {
    if node.kind() != "expression_list" {
        return node;
    }
    let items: Vec<_> = node
        .children()
        .filter(is_non_comment_named)
        .collect();
    if items.len() == 1 {
        items.into_iter().next().unwrap_or(node)
    } else {
        node
    }
}

pub(super) fn peel_await_and_parens<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
) -> Node<'a, StrDoc<BracesLang>> {
    let mut cur = node.clone();
    for _ in 0..8 {
        let next = match cur.kind().as_ref() {
            "parenthesized_expression" => cur
                .children()
                .find(is_non_comment_named),
            "await_expression" | "await" => cur
                .field("argument")
                .or_else(|| cur.field("value"))
                .or_else(|| cur.children().find(is_non_comment_named)),
            _ => return cur,
        };
        let Some(n) = next else {
            return cur;
        };
        cur = n;
    }
    cur
}

pub(super) fn eval_arg_symval(
    arg: &Node<'_, StrDoc<BracesLang>>,
    env: &BTreeMap<String, SymVal>,
) -> SymVal {
    let peeled = peel_await_and_parens(arg);
    if matches!(peeled.kind().as_ref(), "identifier" | "simple_identifier") {
        return env
            .get(peeled.text().trim())
            .cloned()
            .unwrap_or(SymVal::Opaque);
    }
    let raw = peeled.text();
    let clean = strip_outer_parens(raw.trim());
    if let Some(val) = env.get(clean) {
        return val.clone();
    }
    lookup_affixed_param(clean, env).unwrap_or(SymVal::Opaque)
}

fn lookup_affixed_param(clean: &str, env: &BTreeMap<String, SymVal>) -> Option<SymVal> {
    const PREFIXES: &[&str] = &["&mut ", "&", "*"];
    const SUFFIXES: &[&str] = &[".clone()", ".as_str()"];
    let mut cur = strip_outer_parens(clean);
    let mut stripped = false;
    for _ in 0..3 {
        let next = PREFIXES
            .iter()
            .find_map(|p| cur.strip_prefix(p))
            .or_else(|| SUFFIXES.iter().find_map(|s| cur.strip_suffix(s)));
        let Some(rest) = next else { break };
        cur = strip_outer_parens(rest.trim());
        stripped = true;
    }
    if !stripped {
        return None;
    }
    match env.get(cur) {
        Some(val @ SymVal::Param(_)) => Some(val.clone()),
        _ => None,
    }
}

pub(super) fn eval_rhs_symval(
    expr: &Node<'_, StrDoc<BracesLang>>,
    env: &BTreeMap<String, SymVal>,
) -> SymVal {
    let peeled = peel_await_and_parens(expr);
    if matches!(peeled.kind().as_ref(), "identifier" | "simple_identifier") {
        return env
            .get(peeled.text().trim())
            .cloned()
            .unwrap_or(SymVal::Opaque);
    }
    match eval_arg_symval(&peeled, env) {
        SymVal::Param(p) => SymVal::Param(p),
        _ => SymVal::Opaque,
    }
}

fn strip_outer_parens(mut s: &str) -> &str {
    while let Some(inner) = s.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
        s = inner.trim();
    }
    s
}

fn node_contains_range(node: &Node<'_, StrDoc<BracesLang>>, target: std::ops::Range<usize>) -> bool {
    let r = node.range();
    r.start <= target.start && target.end <= r.end
}
