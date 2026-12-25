pub(crate) mod async_types;
mod bindings;
mod bindings_ext;
mod destruct;
mod field_lookup;
mod generics;
mod imports_collect;
pub mod index;
mod intrinsics;
mod local_names;
mod local_names_ext;
mod lookup;
pub(crate) mod pkg_scope;
mod resolve;
mod sig_ctors;
mod sig_newtypes;
mod sig_newtypes_ext;
mod sig_walk;
mod span;

use std::collections::{BTreeMap, BTreeSet};

use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, Node};
use braces_ir::NewtypeFacts;

use crate::BracesLang;
use crate::expr_infer::infer_expr_type;
use crate::pkg_registry::WorkspacePackageRegistry;

use self::bindings::{BindingEntry, apply_bindings, collect_scope_bindings};
use self::generics::extract_closure_inferred_binding;
use self::imports_collect::{
    CollectedImports, GoUnaliasedImport, collect_file_imported_modules, go_heuristic_candidates,
};
pub use self::index::{WorkspaceTypeIndex, module_stem_from_path};
use self::local_names::{DeclaredLocal, LocalNameCtx, collect_local_declared_names};
use self::lookup::merge_workspace_and_local;
use self::resolve::{
    MemberResolveCtx, resolve_compound_expr, resolve_member_chain, resolve_qualified_call,
};
pub use self::sig_newtypes::extract_file_newtypes_and_aliases;
pub(crate) use self::sig_newtypes::is_rust_phantom_data_type;
use self::sig_walk::extract_owner_type_name;
use self::span::{ActiveSpan, is_bodyless_type_signature, scope_bounds_for_node};

const MAX_RESOLVE_DEPTH: u8 = 16;

/// Single lexical scope spanning a byte range in a source file.
#[derive(Debug, Clone)]
pub(crate) struct LexicalScope {
    pub start_byte: usize,
    pub end_byte: usize,
    pub parent: Option<usize>,
    pub owner_type: Option<String>,
    pub is_comprehension: bool,
    pub is_py_class: bool,
    pub is_js_var_barrier: bool,
    pub outer_eval_range: Option<std::ops::Range<usize>>,
    pub bindings: BTreeMap<String, Vec<(ActiveSpan, Option<String>)>>,
    pub declared_locals: BTreeMap<String, Vec<ActiveSpan>>,
}

/// Lexically scoped per-file AST type environment with optional cross-file workspace index.
#[derive(Debug, Clone, Default)]
pub struct ScopedTypeEnv {
    pub(crate) scopes: Vec<LexicalScope>,
    pub(crate) type_fields: BTreeMap<String, BTreeMap<String, String>>,
    pub(crate) fn_returns: BTreeMap<String, String>,
    pub(crate) fn_return_candidates: BTreeMap<String, BTreeSet<String>>,
    pub(crate) module_fn_returns: BTreeMap<(String, String), String>,
    pub(crate) method_returns: BTreeMap<(String, String), String>,
    pub(crate) type_aliases: BTreeMap<String, String>,
    pub(crate) declared_types: BTreeSet<String>,
    pub(crate) newtypes: BTreeMap<String, NewtypeFacts>,
    pub(crate) pkg_type_fields: BTreeMap<(String, String), BTreeMap<String, String>>,
    pub(crate) pkg_newtypes: BTreeMap<(String, String), NewtypeFacts>,
    pub(crate) pkg_type_aliases: BTreeMap<(String, String), String>,
    pub(crate) pkg_method_returns: BTreeMap<(String, String, String), String>,
    pub(crate) pkg_declared_types: BTreeMap<String, BTreeSet<String>>,
    pub(crate) imported_fn_modules: BTreeMap<String, String>,
    pub(crate) imported_fn_sources: BTreeMap<String, String>,
    pub(crate) imported_originals: BTreeMap<String, String>,
    pub(crate) imported_end_bytes: BTreeMap<String, Vec<usize>>,
    pub(crate) wildcard_import_sources: Vec<String>,
    pub(super) go_unaliased_imports: Vec<GoUnaliasedImport>,
    pub(crate) local_fn_returns: BTreeMap<String, String>,
    pub(super) local_method_returns: BTreeMap<(String, String), String>,
    pub(super) local_type_fields: BTreeMap<String, BTreeMap<String, String>>,
    pub(super) local_type_aliases: BTreeMap<String, String>,
    pub(super) local_declared_types: BTreeSet<String>,
    pub(super) local_newtypes: BTreeMap<String, NewtypeFacts>,
    pub(super) local_unvalidated_ctors: BTreeMap<String, BTreeSet<String>>,
    pub(crate) current_pkg: Option<String>,
}

/// Callback mapping an import specifier (e.g. TS `paths` alias) to a canonical module path.
pub type ImportSpecResolver<'a> = &'a dyn Fn(&str) -> Option<String>;

/// Algebraic mode controlling cross-file import/package resolution for [`ScopedTypeEnv`].
#[derive(Default)]
pub enum TypeEnvImportMode<'a> {
    #[default]
    LocalOnly,
    Workspace {
        registry: &'a WorkspacePackageRegistry,
        resolve_spec: Option<ImportSpecResolver<'a>>,
    },
    CustomResolver(ImportSpecResolver<'a>),
}

/// Cross-file context for constructing a [`ScopedTypeEnv`].
#[derive(Default)]
pub struct TypeEnvContext<'a> {
    pub workspace_index: Option<&'a WorkspaceTypeIndex>,
    pub current_pkg: Option<&'a str>,
    pub import_mode: TypeEnvImportMode<'a>,
}

impl ScopedTypeEnv {
    /// Builds a lexically scoped type environment from a single parsed file AST.
    #[must_use]
    pub fn build(lang: BracesLang, root: &AstGrep<StrDoc<BracesLang>>) -> Self {
        let root_node = root.root();
        let mut local_idx = WorkspaceTypeIndex::default();
        local_idx.extend_from_ast_with_module(None, lang, root);
        let imported = collect_file_imported_modules(&root_node, lang);
        let mut env = Self::from_indices(&root_node, local_idx.clone(), local_idx, imported, None);
        if lang == BracesLang::Go {
            env.finalize_go_unaliased_imports(None);
        }
        env.walk_scope(&root_node, lang, 0);
        env
    }

    /// Builds a lexically scoped type environment enriched with cross-file workspace signatures.
    #[must_use]
    pub fn build_with_index(
        lang: BracesLang,
        root: &AstGrep<StrDoc<BracesLang>>,
        workspace_index: Option<&WorkspaceTypeIndex>,
    ) -> Self {
        let root_node = root.root();
        let mut env = Self::init_with_index(lang, root, workspace_index);
        if lang == BracesLang::Go {
            env.finalize_go_unaliased_imports(None);
        }
        env.walk_scope(&root_node, lang, 0);
        env
    }

    /// Builds a lexically scoped type environment using cross-file workspace signatures,
    /// package scope, TS `paths` import resolution, and Go directory `package` header resolution.
    #[must_use]
    pub fn build_with_context(
        lang: BracesLang,
        root: &AstGrep<StrDoc<BracesLang>>,
        ctx: &TypeEnvContext<'_>,
    ) -> Self {
        let root_node = root.root();
        let mut env = Self::init_with_index(lang, root, ctx.workspace_index);
        let mut go_registry = None;
        match ctx.import_mode {
            TypeEnvImportMode::LocalOnly => {}
            TypeEnvImportMode::CustomResolver(resolver) => {
                env.apply_import_spec_resolver(resolver);
            }
            TypeEnvImportMode::Workspace {
                registry,
                resolve_spec,
            } => {
                if let Some(resolver) = resolve_spec {
                    env.apply_import_spec_resolver(resolver);
                }
                go_registry = Some(registry);
            }
        }
        if lang == BracesLang::Go {
            env.finalize_go_unaliased_imports(go_registry);
        }
        if let Some(pkg) = ctx.current_pkg {
            env.set_current_package(pkg);
        }
        env.walk_scope(&root_node, lang, 0);
        env
    }

    fn finalize_go_unaliased_imports(&mut self, registry: Option<&WorkspacePackageRegistry>) {
        let entries = std::mem::take(&mut self.go_unaliased_imports);
        let mut unresolved = Vec::new();
        for entry in entries {
            if let Some(declared) =
                registry.and_then(|r| r.resolve_go_import_local_name(&entry.full_src))
            {
                self.insert_go_import_if_absent(declared, declared, &entry.full_src, entry.end_byte);
            } else {
                unresolved.push(entry);
            }
        }
        for entry in unresolved {
            let candidates = go_heuristic_candidates(&entry.full_src, &entry.default_stem);
            for cand in candidates {
                self.insert_go_import_if_absent(
                    &cand,
                    &entry.default_stem,
                    &entry.full_src,
                    entry.end_byte,
                );
            }
        }
    }

    fn insert_go_import_if_absent(
        &mut self,
        local: &str,
        stem: &str,
        full_src: &str,
        end_byte: usize,
    ) {
        if self.imported_fn_sources.contains_key(local) {
            return;
        }
        self.imported_fn_modules
            .insert(local.to_string(), stem.to_string());
        self.imported_fn_sources
            .insert(local.to_string(), full_src.to_string());
        self.imported_end_bytes
            .entry(local.to_string())
            .or_default()
            .push(end_byte);
    }

    fn apply_import_spec_resolver(&mut self, resolve_spec: &dyn Fn(&str) -> Option<String>) {
        let mut updated_stems = Vec::new();
        for (sym, src) in &mut self.imported_fn_sources {
            if let Some(rewritten) = resolve_spec(src) {
                if let Some(stem) = module_stem_from_path(&rewritten) {
                    updated_stems.push((sym.clone(), stem));
                }
                *src = rewritten;
            }
        }
        for (sym, stem) in updated_stems {
            self.imported_fn_modules.insert(sym, stem);
        }
        for wsrc in &mut self.wildcard_import_sources {
            if let Some(rewritten) = resolve_spec(wsrc) {
                *wsrc = rewritten;
            }
        }
    }

    fn init_with_index(
        lang: BracesLang,
        root: &AstGrep<StrDoc<BracesLang>>,
        workspace_index: Option<&WorkspaceTypeIndex>,
    ) -> Self {
        let root_node = root.root();
        let mut local_idx = WorkspaceTypeIndex::default();
        local_idx.extend_from_ast_with_module(None, lang, root);
        let merged = merge_workspace_and_local(workspace_index, &local_idx);
        if merged.pkg_newtypes.is_empty() {
            for (name, local_facts) in &mut local_idx.newtypes {
                if let Some(ws) = merged.newtypes.get(name)
                    && ws.inner_type == local_facts.inner_type
                    && ws.has_unvalidated_constructor
                {
                    local_facts.has_unvalidated_constructor = true;
                }
            }
        }
        let imported = collect_file_imported_modules(&root_node, lang);
        Self::from_indices(&root_node, merged, local_idx, imported, None)
    }

    fn from_indices(
        root_node: &Node<'_, StrDoc<BracesLang>>,
        merged: WorkspaceTypeIndex,
        local_idx: WorkspaceTypeIndex,
        imported: CollectedImports,
        current_pkg: Option<String>,
    ) -> Self {
        let range = root_node.range();
        Self {
            scopes: vec![LexicalScope {
                start_byte: range.start, end_byte: range.end, parent: None, owner_type: None,
                is_comprehension: false, is_py_class: false, is_js_var_barrier: true,
                outer_eval_range: None,
                bindings: BTreeMap::new(), declared_locals: BTreeMap::new(),
            }],
            type_fields: merged.type_fields, fn_returns: merged.fn_returns,
            fn_return_candidates: merged.fn_return_candidates,
            module_fn_returns: merged.module_fn_returns, method_returns: merged.method_returns,
            type_aliases: merged.type_aliases, declared_types: merged.declared_types,
            newtypes: merged.newtypes, pkg_type_fields: merged.pkg_type_fields,
            pkg_newtypes: merged.pkg_newtypes, pkg_type_aliases: merged.pkg_type_aliases,
            pkg_method_returns: merged.pkg_method_returns,
            pkg_declared_types: merged.pkg_declared_types,
            imported_fn_modules: imported.stems, imported_fn_sources: imported.sources,
            imported_originals: imported.originals,
            imported_end_bytes: imported.end_bytes,
            wildcard_import_sources: imported.wildcard_sources,
            go_unaliased_imports: imported.go_unaliased,
            local_fn_returns: local_idx.fn_returns, local_method_returns: local_idx.method_returns,
            local_type_fields: local_idx.type_fields, local_type_aliases: local_idx.type_aliases,
            local_declared_types: local_idx.declared_types, local_newtypes: local_idx.newtypes,
            local_unvalidated_ctors: local_idx.unvalidated_ctor_inputs, current_pkg,
        }
    }

    /// Produces a deterministic flat summary map of discovered bindings (outermost/first-seen priority).
    #[must_use]
    pub fn flat_summary(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for scope in &self.scopes {
            for (name, entries) in &scope.bindings {
                if let Some(ty) = entries.iter().rev().find_map(|(_, t)| t.as_ref()) {
                    out.entry(name.clone()).or_insert_with(|| ty.clone());
                }
            }
        }
        out
    }

    /// Returns all known concrete struct/enum/trait/class/type names declared locally or in workspace index.
    #[must_use]
    pub fn known_type_names(&self) -> BTreeSet<String> {
        let mut names = self.declared_types.clone();
        names.extend(self.type_fields.keys().cloned());
        for (owner, _) in self.method_returns.keys() {
            names.insert(owner.clone());
        }
        names
    }

    /// Resolves candidate type names for an expression `node` at its lexical position.
    #[must_use]
    pub fn resolve_expr_types(
        &self,
        node: &Node<'_, StrDoc<BracesLang>>,
        lang: BracesLang,
    ) -> Vec<String> {
        let raw = self.resolve_raw_expr_types(node, lang, 0);
        self.expand_aliases(raw)
    }

    /// Depth-bounded expression type resolver (`depth <= 16`) unified across compound, unary, binary, call, and member forms.
    #[must_use]
    pub fn resolve_expr_types_bounded(
        &self,
        node: &Node<'_, StrDoc<BracesLang>>,
        lang: BracesLang,
        depth: u8,
    ) -> Vec<String> {
        if depth >= MAX_RESOLVE_DEPTH {
            return Vec::new();
        }
        let raw = self.resolve_raw_expr_types(node, lang, depth);
        self.expand_aliases(raw)
    }

    fn resolve_raw_expr_types(
        &self,
        node: &Node<'_, StrDoc<BracesLang>>,
        lang: BracesLang,
        depth: u8,
    ) -> Vec<String> {
        if let Some(compound) = resolve_compound_expr(self, node, lang, depth) {
            return compound;
        }
        if let Some(call_types) = resolve_qualified_call(self, node, lang, depth) {
            return call_types;
        }
        if let Some(inferred) = infer_expr_type(node, lang, &self.fn_returns) {
            return inferred;
        }
        let use_byte = node.range().start;
        let scope_id = self.innermost_scope(use_byte);
        let ctx = MemberResolveCtx {
            scope_id,
            use_byte,
            depth,
        };
        if let Some(field_ty) = resolve_member_chain(self, node, lang, ctx) {
            return vec![field_ty];
        }
        let ident = node.text().trim().to_string();
        if let Some(bound) = self.lookup_ident(&ident, scope_id, use_byte) {
            return vec![bound];
        }
        self.resolve_unit_type_expr(node, &ident).into_iter().collect()
    }

    pub(super) fn innermost_scope(&self, byte_pos: usize) -> usize {
        let mut best = 0usize;
        let mut best_span = usize::MAX;
        for (idx, sc) in self.scopes.iter().enumerate() {
            if byte_pos >= sc.start_byte
                && byte_pos <= sc.end_byte
                && !sc
                    .outer_eval_range
                    .as_ref()
                    .is_some_and(|r| byte_pos >= r.start && byte_pos < r.end)
            {
                let span = sc.end_byte.saturating_sub(sc.start_byte);
                if span <= best_span {
                    best_span = span;
                    best = idx;
                }
            }
        }
        best
    }

    pub(super) fn lookup_ident(
        &self,
        name: &str,
        start_scope: usize,
        use_byte: usize,
    ) -> Option<String> {
        let mut cur = Some(start_scope);
        while let Some(idx) = cur {
            let scope = &self.scopes[idx];
            let visible = idx == start_scope || !scope.is_py_class;
            if visible {
                match lookup_scope_binding(scope, name, use_byte, idx == 0 && start_scope != 0) {
                    ScopeBindingHit::Typed(ty) => return Some(ty),
                    ScopeBindingHit::ShadowedUnknown => return None,
                    ScopeBindingHit::Absent => {}
                }
            }
            cur = scope.parent;
        }
        None
    }

    pub(super) fn enclosing_owner_type(&self, start_scope: usize) -> Option<&str> {
        let mut cur = Some(start_scope);
        while let Some(idx) = cur {
            if let Some(owner) = self.scopes[idx].owner_type.as_deref() {
                return Some(owner);
            }
            cur = self.scopes[idx].parent;
        }
        None
    }

    fn walk_scope(
        &mut self,
        node: &Node<'_, StrDoc<BracesLang>>,
        lang: BracesLang,
        cur_scope: usize,
    ) {
        if is_bodyless_type_signature(node, lang) {
            return;
        }
        let closure_binding = extract_closure_inferred_binding(self, node, lang);
        let next_scope = if let Some(bounds) = scope_bounds_for_node(node, lang) {
            let owner_type = extract_owner_type_name(node, lang);
            let id = self.scopes.len();
            self.scopes.push(LexicalScope {
                start_byte: bounds.start_byte,
                end_byte: bounds.end_byte,
                parent: Some(cur_scope),
                owner_type: owner_type.clone(),
                is_comprehension: bounds.is_comprehension,
                is_py_class: bounds.is_py_class,
                is_js_var_barrier: bounds.is_js_var_barrier,
                outer_eval_range: bounds.outer_eval_range,
                bindings: BTreeMap::new(),
                declared_locals: BTreeMap::new(),
            });
            if matches!(lang, BracesLang::Java | BracesLang::Kotlin)
                && let Some(owner) = owner_type
            {
                self.prepopulate_owner_fields(id, &owner);
            }
            id
        } else {
            cur_scope
        };

        if let Some((pname, pty)) = closure_binding {
            apply_bindings(
                &mut self.scopes[next_scope],
                vec![BindingEntry::new(pname, pty, ActiveSpan::WHOLE_SCOPE)],
            );
        }
        let new_entries = collect_scope_bindings(self, node, lang);
        apply_bindings(&mut self.scopes[next_scope], new_entries);
        let ln_ctx = LocalNameCtx {
            cur_scope,
            next_scope,
            in_py_fn: lang == BracesLang::Python
                && next_scope > 0
                && !self.scopes[next_scope].is_py_class
                && !self.scopes[next_scope].is_comprehension,
        };
        let declared = collect_local_declared_names(node, lang, ln_ctx);
        apply_declared_locals(&mut self.scopes[cur_scope], declared.outer);
        apply_declared_locals(&mut self.scopes[next_scope], declared.inner);
        apply_hoisted_py_comp(&mut self.scopes, next_scope, declared.hoist_py_comp);
        apply_hoisted_js_vars(&mut self.scopes, next_scope, declared.hoist_js_var);

        for child in node.children() {
            self.walk_scope(&child, lang, next_scope);
        }
    }

    fn prepopulate_owner_fields(&mut self, scope_id: usize, owner: &str) {
        let Some(fields) = self.type_fields.get(owner).cloned() else {
            return;
        };
        let entries: Vec<BindingEntry> = fields
            .into_iter()
            .map(|(fname, fty)| BindingEntry::new(fname, fty, ActiveSpan::WHOLE_SCOPE))
            .collect();
        apply_bindings(&mut self.scopes[scope_id], entries);
    }
}

enum ScopeBindingHit {
    Typed(String),
    ShadowedUnknown,
    Absent,
}

fn lookup_scope_binding(
    scope: &LexicalScope,
    name: &str,
    use_byte: usize,
    allow_root_first: bool,
) -> ScopeBindingHit {
    let Some(entries) = scope.bindings.get(name) else {
        return ScopeBindingHit::Absent;
    };
    if let Some((_, opt_ty)) = entries.iter().rev().find(|(sp, _)| sp.contains(use_byte)) {
        return match opt_ty {
            Some(ty) => ScopeBindingHit::Typed(ty.clone()),
            None => ScopeBindingHit::ShadowedUnknown,
        };
    }
    if allow_root_first && let Some((_, opt_ty)) = entries.first() {
        return match opt_ty {
            Some(ty) => ScopeBindingHit::Typed(ty.clone()),
            None => ScopeBindingHit::ShadowedUnknown,
        };
    }
    ScopeBindingHit::Absent
}

fn apply_declared_locals(scope: &mut LexicalScope, names: Vec<DeclaredLocal>) {
    for entry in names {
        scope
            .declared_locals
            .entry(entry.name)
            .or_default()
            .push(entry.span);
    }
}

fn apply_hoisted_py_comp(scopes: &mut [LexicalScope], start: usize, names: Vec<DeclaredLocal>) {
    if names.is_empty() {
        return;
    }
    let mut target = start;
    while scopes[target].is_comprehension {
        let Some(parent) = scopes[target].parent else {
            break;
        };
        target = parent;
    }
    if target != start {
        apply_declared_locals(&mut scopes[target], names);
    }
}

fn apply_hoisted_js_vars(scopes: &mut [LexicalScope], start: usize, mut names: Vec<DeclaredLocal>) {
    if names.is_empty() {
        return;
    }
    let mut target = start;
    while target > 0 && !scopes[target].is_js_var_barrier {
        let Some(parent) = scopes[target].parent else {
            break;
        };
        target = parent;
    }
    if target > 0 {
        for entry in &mut names {
            entry.span = ActiveSpan::WHOLE_SCOPE;
        }
    }
    apply_declared_locals(&mut scopes[target], names);
}
