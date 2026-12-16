use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::LazyLock;

use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, Node};
use braces_ir::{CallerOwnerKind, ScopedCallerRefs};
use braces_syntax::{BracesLang, ScopedTypeEnv};

use crate::symbol_extract::caller_scope::{
    classify_caller_owner, extract_enclosing_owner, is_definition_or_binding_site,
    is_member_access_name_site, is_ref_scope_node, is_shadowed_local_read, record_local_binding,
    rust_impl_self_type_range,
};
use crate::symbol_extract::is_rust_cfg_test_item;
use crate::symbol_extract::ref_macros::{
    collect_jsx_component_refs, collect_rust_macro_refs, record_rust_serde_attr_refs,
};
use crate::symbol_extract::ref_types::{
    DotRefCtx, record_rust_scoped_ref, record_typed_dot_member_ref,
};

/// Extracted flat and caller-scoped live symbol references for one file.
#[derive(Debug, Default)]
pub struct ExtractedRefs {
    pub identifiers: Vec<String>,
    pub qualified: Vec<String>,
    pub scoped_refs: Vec<ScopedCallerRefs>,
    pub ref_lines: BTreeMap<String, u32>,
}

#[derive(Default)]
struct ScopeAccum {
    identifiers: BTreeSet<String>,
    qualified: BTreeSet<String>,
    unresolved_methods: BTreeSet<String>,
}

pub(super) struct RefSink<'a> {
    line: u32,
    caller: &'a CallerOwnerKind,
    flat_idents: &'a mut BTreeSet<String>,
    flat_qual: &'a mut BTreeSet<String>,
    ref_lines: &'a mut BTreeMap<String, u32>,
    scoped: &'a mut BTreeMap<CallerOwnerKind, ScopeAccum>,
}

impl RefSink<'_> {
    pub(super) fn record_ident(&mut self, ident: &str) {
        if ident.len() < 2 {
            return;
        }
        self.record_ident_unchecked(ident);
    }

    pub(super) fn record_ident_unchecked(&mut self, ident: &str) {
        if ident.is_empty() {
            return;
        }
        self.flat_idents.insert(ident.to_string());
        self.ref_lines
            .entry(ident.to_string())
            .or_insert(self.line);
        self.scoped
            .entry(self.caller.clone())
            .or_default()
            .identifiers
            .insert(ident.to_string());
    }

    pub(super) fn record_qualified(&mut self, qref: &str) {
        self.flat_qual.insert(qref.to_string());
        self.ref_lines
            .entry(qref.to_string())
            .or_insert(self.line);
        self.scoped
            .entry(self.caller.clone())
            .or_default()
            .qualified
            .insert(qref.to_string());
    }

    pub(super) fn record_unresolved_method(&mut self, entry: &str) {
        let bare = entry.rsplit('?').next().unwrap_or(entry);
        let dot_key = format!(".{bare}");
        self.ref_lines.entry(dot_key.clone()).or_insert(self.line);
        self.flat_qual.insert(dot_key);
        self.scoped
            .entry(self.caller.clone())
            .or_default()
            .unresolved_methods
            .insert(entry.to_string());
    }
}

struct RefWalkState<'a> {
    scopes: Vec<BTreeSet<String>>,
    owners: Vec<String>,
    callers: Vec<CallerOwnerKind>,
    skip_self_type_ranges: Vec<Range<usize>>,
    flat_idents: BTreeSet<String>,
    flat_qual: BTreeSet<String>,
    ref_lines: BTreeMap<String, u32>,
    scoped: BTreeMap<CallerOwnerKind, ScopeAccum>,
    type_env: Option<&'a ScopedTypeEnv>,
    known_types: &'a BTreeSet<String>,
}

impl RefWalkState<'_> {
    fn sink(&mut self, line: u32) -> RefSink<'_> {
        let caller = self.callers.last().unwrap_or(&FILE_CALLER);
        RefSink {
            line: line.max(1),
            caller,
            flat_idents: &mut self.flat_idents,
            flat_qual: &mut self.flat_qual,
            ref_lines: &mut self.ref_lines,
            scoped: &mut self.scoped,
        }
    }
}

static FILE_CALLER: LazyLock<CallerOwnerKind> =
    LazyLock::new(|| CallerOwnerKind::Symbol("<file>".to_string()));

/// Collects flat and caller-scoped live references using `type_env` and `known_types`.
#[must_use]
pub fn collect_references_with_types(
    lang: BracesLang,
    root: &AstGrep<StrDoc<BracesLang>>,
    type_env: Option<&ScopedTypeEnv>,
    known_types: &BTreeSet<String>,
) -> ExtractedRefs {
    let mut state = RefWalkState {
        scopes: vec![BTreeSet::new()],
        owners: Vec::new(),
        callers: vec![CallerOwnerKind::Symbol("<file>".to_string())],
        skip_self_type_ranges: Vec::new(),
        flat_idents: BTreeSet::new(),
        flat_qual: BTreeSet::new(),
        ref_lines: BTreeMap::new(),
        scoped: BTreeMap::new(),
        type_env,
        known_types,
    };
    walk_references(&root.root(), lang, &mut state);
    let scoped_refs = state
        .scoped
        .into_iter()
        .filter(|(_, acc)| {
            !acc.identifiers.is_empty()
                || !acc.qualified.is_empty()
                || !acc.unresolved_methods.is_empty()
        })
        .map(|(caller, acc)| ScopedCallerRefs {
            caller,
            identifiers: acc.identifiers.into_iter().collect(),
            qualified: acc.qualified.into_iter().collect(),
            unresolved_methods: acc.unresolved_methods.into_iter().collect(),
        })
        .collect();
    ExtractedRefs {
        identifiers: state.flat_idents.into_iter().collect(),
        qualified: state.flat_qual.into_iter().collect(),
        scoped_refs,
        ref_lines: state.ref_lines,
    }
}

#[derive(Clone, Copy)]
struct WalkMarks {
    callers: usize,
    owners: usize,
    skips: usize,
    scopes: usize,
}

fn walk_references(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    state: &mut RefWalkState<'_>,
) {
    let kind = node.kind();
    if should_skip_ref_subtree(node, kind.as_ref(), lang, state) {
        return;
    }
    let marks = enter_walk_frame(node, kind.as_ref(), lang, state);
    dispatch_node_refs(node, kind.as_ref(), lang, state);
    for child in node.children() {
        walk_references(&child, lang, state);
    }
    exit_walk_frame(node, marks, state);
}

fn enter_walk_frame(
    node: &Node<'_, StrDoc<BracesLang>>,
    kind: &str,
    lang: BracesLang,
    state: &mut RefWalkState<'_>,
) -> WalkMarks {
    let marks = WalkMarks {
        callers: state.callers.len(),
        owners: state.owners.len(),
        skips: state.skip_self_type_ranges.len(),
        scopes: state.scopes.len(),
    };
    let enclosing_owner = state.owners.last().map(String::as_str);
    let in_trait_impl = matches!(state.callers.last(), Some(CallerOwnerKind::TraitImpl { .. }));
    if let Some(c) = classify_caller_owner(node, kind, lang, enclosing_owner, in_trait_impl) {
        state.callers.push(c);
    }
    if let Some(own) = extract_enclosing_owner(node, lang) {
        state.owners.push(own);
    }
    if let Some(range) = rust_impl_self_type_range(node, lang) {
        state.skip_self_type_ranges.push(range);
    }
    if is_ref_scope_node(kind) {
        state.scopes.push(BTreeSet::new());
    }
    marks
}

fn exit_walk_frame(
    node: &Node<'_, StrDoc<BracesLang>>,
    marks: WalkMarks,
    state: &mut RefWalkState<'_>,
) {
    if state.scopes.len() > marks.scopes {
        state.scopes.truncate(marks.scopes);
    } else if let Some(current_scope) = state.scopes.last_mut() {
        record_local_binding(node, current_scope);
    }
    state.owners.truncate(marks.owners);
    state.skip_self_type_ranges.truncate(marks.skips);
    state.callers.truncate(marks.callers);
}

fn dispatch_node_refs(
    node: &Node<'_, StrDoc<BracesLang>>,
    kind: &str,
    lang: BracesLang,
    state: &mut RefWalkState<'_>,
) {
    let line = u32::try_from(node.start_pos().line() + 1).unwrap_or(1);
    if lang == BracesLang::Rust && matches!(kind, "attribute_item" | "inner_attribute_item") {
        record_rust_serde_attr_refs(&node.text(), &mut state.sink(line));
        return;
    }
    if lang == BracesLang::Rust && kind == "macro_invocation" {
        let scopes = state.scopes.clone();
        collect_rust_macro_refs(node, &scopes, &mut state.sink(line));
        return;
    }
    if matches!(lang, BracesLang::Tsx | BracesLang::TypeScript | BracesLang::JavaScript)
        && matches!(kind, "jsx_opening_element" | "jsx_self_closing_element")
    {
        collect_jsx_component_refs(node, &mut state.sink(line));
        return;
    }
    record_qualified_ref(node, kind, lang, state);
    let r = node.range();
    let in_self_hdr = state
        .skip_self_type_ranges
        .iter()
        .any(|skip| r.start >= skip.start && r.end <= skip.end);
    if !in_self_hdr {
        record_ident_if_live(node, kind, state);
    }
}

fn should_skip_ref_subtree(
    node: &Node<'_, StrDoc<BracesLang>>,
    kind: &str,
    lang: BracesLang,
    state: &mut RefWalkState<'_>,
) -> bool {
    if lang == BracesLang::Rust && is_rust_cfg_test_item(node) {
        return true;
    }
    if kind == "use_declaration" {
        record_rust_use_wildcards(node, state);
        return true;
    }
    if kind == "mod_item" {
        return node.field("body").is_none();
    }
    if is_ts_cjs_require_decl(node, kind, lang) {
        return true;
    }
    matches!(
        kind,
        "import_statement"
            | "import_from_statement"
            | "import_declaration"
            | "import_header"
            | "import_spec"
            | "package_declaration"
            | "package_header"
    ) || (kind == "export_statement" && node.field("source").is_some())
}

fn is_ts_cjs_require_decl(
    node: &Node<'_, StrDoc<BracesLang>>,
    kind: &str,
    lang: BracesLang,
) -> bool {
    kind == "variable_declarator"
        && matches!(
            lang,
            BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript
        )
        && !braces_syntax::extract_ts_commonjs_require(node).is_empty()
}

fn record_rust_use_wildcards(
    node: &Node<'_, StrDoc<BracesLang>>,
    state: &mut RefWalkState<'_>,
) {
    let Some(parsed) = braces_syntax::parse_rust_use_decl(&node.text()) else {
        return;
    };
    let line = u32::try_from(node.start_pos().line() + 1).unwrap_or(1);
    for item in parsed.items {
        if item.is_wildcard
            && let Some(owner) = item.segments.last()
            && !owner.is_empty()
        {
            state.sink(line).record_qualified(&format!("{owner}::*"));
        }
    }
}

fn record_qualified_ref(
    node: &Node<'_, StrDoc<BracesLang>>,
    kind: &str,
    lang: BracesLang,
    state: &mut RefWalkState<'_>,
) {
    let line = u32::try_from(node.start_pos().line() + 1).unwrap_or(1);
    let enclosing_owner = state.owners.last().cloned();
    match kind {
        "scoped_identifier" | "scoped_type_identifier" => {
            record_rust_scoped_ref(node, enclosing_owner.as_deref(), &mut state.sink(line));
        }
        "field_expression"
        | "member_expression"
        | "attribute"
        | "selector_expression"
        | "navigation_expression" => {
            let ctx = DotRefCtx {
                lang,
                enclosing_owner: enclosing_owner.as_deref(),
                type_env: state.type_env,
                known_types: state.known_types,
            };
            record_typed_dot_member_ref(node, &ctx, &mut state.sink(line));
        }
        "method_invocation" => record_java_method_invocation(node, lang, enclosing_owner.as_deref(), state),
        "call_expression" if lang == BracesLang::Kotlin => {
            if let Some(own) = enclosing_owner.as_deref()
                && let Some(first) = node.children().next()
                && first.kind() == "simple_identifier"
            {
                let m = first.text().trim().to_string();
                if !m.is_empty() {
                    let mut sink = state.sink(line);
                    sink.record_qualified(&format!("{own}.{m}"));
                    sink.record_qualified(&format!("{own}::{m}"));
                }
            }
        }
        _ => {}
    }
}

fn record_java_method_invocation(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    enclosing_owner: Option<&str>,
    state: &mut RefWalkState<'_>,
) {
    let line = u32::try_from(node.start_pos().line() + 1).unwrap_or(1);
    if node.field("object").is_some() {
        let ctx = DotRefCtx {
            lang,
            enclosing_owner,
            type_env: state.type_env,
            known_types: state.known_types,
        };
        record_typed_dot_member_ref(node, &ctx, &mut state.sink(line));
    } else if let Some(name) = node.field("name") {
        let m = name.text().trim().to_string();
        if !m.is_empty() {
            let mut sink = state.sink(line);
            sink.record_ident(&m);
            if let Some(own) = enclosing_owner {
                sink.record_qualified(&format!("{own}.{m}"));
                sink.record_qualified(&format!("{own}::{m}"));
            } else {
                sink.record_unresolved_method(&m);
            }
        }
    }
}

fn record_ident_if_live(
    node: &Node<'_, StrDoc<BracesLang>>,
    kind: &str,
    state: &mut RefWalkState<'_>,
) {
    if !matches!(
        kind,
        "identifier"
            | "type_identifier"
            | "field_identifier"
            | "property_identifier"
            | "simple_identifier"
            | "shorthand_property_identifier"
            | "package_identifier"
            | "jsx_identifier"
    ) || is_definition_or_binding_site(node)
        || is_member_access_name_site(node)
    {
        return;
    }
    let txt = node.text().trim().to_string();
    if !txt.is_empty() && txt != "_" && !is_shadowed_local_read(node, &txt, &state.scopes) {
        let line = u32::try_from(node.start_pos().line() + 1).unwrap_or(1);
        let is_short_import = txt.len() == 1
            && state
                .type_env
                .is_some_and(|env| env.is_imported_symbol(&txt));
        if is_short_import {
            state.sink(line).record_ident_unchecked(&txt);
        } else {
            state.sink(line).record_ident(&txt);
        }
    }
}
