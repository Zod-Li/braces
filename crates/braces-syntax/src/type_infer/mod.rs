pub(crate) mod async_types;
mod bindings;
mod imports_collect;
pub mod index;
mod local_names;
mod lookup;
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

use self::bindings::{SigMaps, collect_node_bindings};
use self::imports_collect::{
    CollectedImports, GoUnaliasedImport, collect_file_imported_modules, go_heuristic_candidates,
};
pub(crate) use self::index::WorkspaceTypeIndex;
pub use self::index::module_stem_from_path;
use self::local_names::record_node_declared_name;
use self::lookup::short_type_name;
pub use self::sig_newtypes::extract_file_newtypes_and_aliases;
pub(crate) use self::sig_newtypes::is_rust_phantom_data_type;
use self::span::{ActiveSpan, scope_bounds_for_node};

/// Single lexical scope spanning a byte range in a source file.
#[derive(Debug, Clone)]
pub(crate) struct LexicalScope {
    pub start_byte: usize,
    pub end_byte: usize,
    pub parent: Option<usize>,
    pub bindings: BTreeMap<String, Vec<(ActiveSpan, Option<String>)>>,
    pub declared_locals: BTreeMap<String, Vec<ActiveSpan>>,
}

/// Lean lexically scoped per-file AST type environment (`ADR-0006`: expression guessing frozen).
#[derive(Debug, Clone, Default)]
pub struct ScopedTypeEnv {
    pub(crate) scopes: Vec<LexicalScope>,
    pub(crate) type_fields: BTreeMap<String, BTreeMap<String, String>>,
    pub(crate) fn_returns: BTreeMap<String, String>,
    pub(crate) method_returns: BTreeMap<(String, String), String>,
    pub(crate) type_aliases: BTreeMap<String, String>,
    pub(crate) newtypes: BTreeMap<String, NewtypeFacts>,
    pub(crate) pkg_type_fields: BTreeMap<(String, String), BTreeMap<String, String>>,
    pub(crate) pkg_newtypes: BTreeMap<(String, String), NewtypeFacts>,
    pub(crate) pkg_type_aliases: BTreeMap<(String, String), String>,
    pub(crate) imported_fn_sources: BTreeMap<String, String>,
    pub(crate) imported_originals: BTreeMap<String, String>,
    pub(crate) imported_end_bytes: BTreeMap<String, Vec<usize>>,
    pub(crate) wildcard_import_sources: Vec<String>,
    pub(super) go_unaliased_imports: Vec<GoUnaliasedImport>,
    pub(crate) local_fn_returns: BTreeMap<String, String>,
    pub(super) local_method_returns: BTreeMap<(String, String), String>,
    pub(super) local_type_fields: BTreeMap<String, BTreeMap<String, String>>,
    pub(crate) local_type_aliases: BTreeMap<String, String>,
    pub(crate) local_declared_types: BTreeSet<String>,
    pub(super) local_newtypes: BTreeMap<String, NewtypeFacts>,
    pub(super) local_unvalidated_ctors: BTreeMap<String, BTreeSet<String>>,
    pub(crate) current_pkg: Option<String>,
}

/// Callback mapping an import specifier (e.g. TS `paths` alias) to a canonical module path.
pub type ImportSpecResolver<'a> = &'a dyn Fn(&str) -> Option<String>;

/// Algebraic mode controlling cross-file import/package resolution for [`ScopedTypeEnv`].
#[derive(Clone, Copy, Default)]
pub enum TypeEnvImportMode<'a> {
    #[default]
    LocalOnly,
    Workspace {
        registry: &'a WorkspacePackageRegistry,
        resolve_spec: Option<ImportSpecResolver<'a>>,
    },
    CustomResolver(ImportSpecResolver<'a>),
}

/// Intra-file context for constructing a [`ScopedTypeEnv`].
#[derive(Clone, Copy, Default)]
pub struct TypeEnvContext<'a> {
    pub current_pkg: Option<&'a str>,
    pub import_mode: TypeEnvImportMode<'a>,
}

impl ScopedTypeEnv {
    /// Builds a local per-file [`ScopedTypeEnv`] from `root`.
    #[must_use]
    pub fn build(lang: BracesLang, root: &AstGrep<StrDoc<BracesLang>>) -> Self {
        Self::build_with_context(lang, root, &TypeEnvContext::default())
    }

    /// Builds a [`ScopedTypeEnv`] with intra-file AST and package import context.
    #[must_use]
    pub fn build_with_context(
        lang: BracesLang,
        root: &AstGrep<StrDoc<BracesLang>>,
        ctx: &TypeEnvContext<'_>,
    ) -> Self {
        let mut local_idx = WorkspaceTypeIndex::default();
        local_idx.extend_from_ast_with_module(None, lang, root);
        let merged = local_idx.clone();
        let imports = collect_file_imported_modules(&root.root(), lang);
        let mut env = Self::from_parts(merged, local_idx, imports, ctx.current_pkg);
        env.apply_import_mode(ctx.import_mode);
        env.build_scopes(&root.root(), lang);
        env
    }

    fn apply_import_mode(&mut self, mode: TypeEnvImportMode<'_>) {
        let resolver = match mode {
            TypeEnvImportMode::LocalOnly => return,
            TypeEnvImportMode::Workspace { resolve_spec, .. } => resolve_spec,
            TypeEnvImportMode::CustomResolver(f) => Some(f),
        };
        let Some(resolve) = resolver else {
            return;
        };
        for src in self.imported_fn_sources.values_mut() {
            if let Some(mapped) = resolve(src) {
                *src = mapped;
            }
        }
    }

    fn from_parts(
        merged: WorkspaceTypeIndex,
        local_idx: WorkspaceTypeIndex,
        imports: CollectedImports,
        current_pkg: Option<&str>,
    ) -> Self {
        Self {
            scopes: Vec::new(),
            type_fields: merged.type_fields,
            fn_returns: merged.fn_returns,
            method_returns: merged.method_returns,
            type_aliases: merged.type_aliases,
            newtypes: merged.newtypes,
            pkg_type_fields: merged.pkg_type_fields,
            pkg_newtypes: merged.pkg_newtypes,
            pkg_type_aliases: merged.pkg_type_aliases,
            imported_fn_sources: imports.sources,
            imported_originals: imports.originals,
            imported_end_bytes: imports.end_bytes,
            wildcard_import_sources: imports.wildcard_sources,
            go_unaliased_imports: imports.go_unaliased,
            local_fn_returns: local_idx.fn_returns,
            local_method_returns: local_idx.method_returns,
            local_type_fields: local_idx.type_fields,
            local_type_aliases: local_idx.type_aliases,
            local_declared_types: local_idx.declared_types,
            local_newtypes: local_idx.newtypes,
            local_unvalidated_ctors: local_idx.unvalidated_ctor_inputs,
            current_pkg: current_pkg.map(ToString::to_string),
        }
    }

    fn build_scopes(&mut self, root: &Node<'_, StrDoc<BracesLang>>, lang: BracesLang) {
        let r = root.range();
        self.scopes.push(LexicalScope {
            start_byte: r.start,
            end_byte: r.end,
            parent: None,
            bindings: BTreeMap::new(),
            declared_locals: BTreeMap::new(),
        });
        let mut stack: Vec<(usize, usize)> = vec![(0, r.end)];
        let mut buf = Vec::new();
        for node in root.dfs() {
            let nr = node.range();
            while stack.len() > 1 && stack.last().is_some_and(|&(_, end)| nr.start >= end) {
                stack.pop();
            }
            let parent_idx = stack.last().map_or(0, |&(idx, _)| idx);
            let mut active_idx = parent_idx;
            if nr != r
                && let Some((start, end)) = scope_bounds_for_node(&node, lang)
            {
                let new_idx = self.scopes.len();
                self.scopes.push(LexicalScope {
                    start_byte: start,
                    end_byte: end,
                    parent: Some(parent_idx),
                    bindings: BTreeMap::new(),
                    declared_locals: BTreeMap::new(),
                });
                stack.push((new_idx, end));
                active_idx = new_idx;
            }
            let scope_end = self.scopes[active_idx].end_byte;
            let sigs = SigMaps {
                fns: &self.fn_returns,
                methods: &self.method_returns,
            };
            buf.clear();
            collect_node_bindings(&node, lang, scope_end, sigs, &mut buf);
            for entry in buf.drain(..) {
                self.insert_scope_binding(active_idx, entry);
            }
            let decl_end = self.scopes[parent_idx].end_byte;
            record_node_declared_name(
                &node,
                decl_end,
                &mut self.scopes[parent_idx].declared_locals,
            );
        }
    }

    fn insert_scope_binding(&mut self, active_idx: usize, entry: bindings::BindingEntry) {
        let target_idx = if entry.hoist_to_parent {
            self.scopes[active_idx].parent.unwrap_or(active_idx)
        } else {
            active_idx
        };
        let eff_span = if entry.hoist_to_parent {
            ActiveSpan::new(0, self.scopes[target_idx].end_byte)
        } else {
            entry.span
        };
        self.scopes[target_idx]
            .bindings
            .entry(entry.name)
            .or_default()
            .push((eff_span, entry.ty));
    }

    fn enclosing_scope_at(&self, byte_pos: usize) -> Option<usize> {
        self.scopes
            .iter()
            .enumerate()
            .filter(|(_, s)| byte_pos >= s.start_byte && byte_pos <= s.end_byte)
            .min_by_key(|(_, s)| s.end_byte.saturating_sub(s.start_byte))
            .map(|(i, _)| i)
    }

    /// Resolves known candidate types for `node` from literals and explicit local annotations.
    #[must_use]
    pub fn resolve_expr_types(
        &self,
        node: &Node<'_, StrDoc<BracesLang>>,
        lang: BracesLang,
    ) -> Vec<String> {
        if node.kind() == "parenthesized_expression"
            && let Some(inner) = node.children().find(crate::ast_utils::is_non_comment_named)
        {
            return self.resolve_expr_types(&inner, lang);
        }
        if node.kind() == "cast_expression"
            && let Some(ty) = node.field("type")
        {
            return vec![self.resolve_type_alias_chain(ty.text().trim())];
        }
        if let Some(inferred) = infer_expr_type(node, lang, &self.fn_returns)
            && !inferred.is_empty()
        {
            return inferred
                .into_iter()
                .map(|t| self.resolve_type_alias_chain(&t))
                .collect();
        }
        let raw = node.text();
        let ident = raw
            .trim()
            .trim_start_matches('&')
            .trim_start_matches("this.")
            .trim_start_matches("self.")
            .trim();
        if let Some(ty) = self.lookup_binding_at(ident, node.range().start) {
            return vec![self.resolve_type_alias_chain(&ty)];
        }
        if let Some(call_ret) = self.resolve_simple_call_return(node, lang) {
            return vec![self.resolve_type_alias_chain(&call_ret)];
        }
        if let Some(field_ty) = self.resolve_simple_field_access(node, lang) {
            return vec![self.resolve_type_alias_chain(&field_ty)];
        }
        if let Some(elem_ty) = self.resolve_simple_index_access(node, lang) {
            return vec![self.resolve_type_alias_chain(&elem_ty)];
        }
        Vec::new()
    }

    fn resolve_simple_index_access(
        &self,
        node: &Node<'_, StrDoc<BracesLang>>,
        lang: BracesLang,
    ) -> Option<String> {
        let target = node
            .field("array")
            .or_else(|| node.field("operand"))
            .or_else(|| node.field("object"))?;
        if !matches!(
            node.kind().as_ref(),
            "array_access" | "subscript" | "index_expression" | "subscript_expression"
        ) {
            return None;
        }
        let ty = self.resolve_expr_types(&target, lang).into_iter().next()?;
        braces_ir::unwrap_map_kv_types(&ty)
            .map(|(_, v)| v)
            .or_else(|| braces_ir::unwrap_sequence_elem_type(&ty))
    }

    fn resolve_simple_field_access(
        &self,
        node: &Node<'_, StrDoc<BracesLang>>,
        lang: BracesLang,
    ) -> Option<String> {
        let obj = node
            .field("object")
            .or_else(|| node.field("value"))
            .or_else(|| node.field("operand"))?;
        let fld = node
            .field("field")
            .or_else(|| node.field("property"))
            .or_else(|| node.field("attribute"))?;
        let fld_name = fld.text();
        let obj_ty = self.resolve_expr_types(&obj, lang).into_iter().next()?;
        self.lookup_type_fields_map(&obj_ty)?
            .get(fld_name.trim())
            .cloned()
    }

    fn lookup_binding_at(&self, name: &str, byte_pos: usize) -> Option<String> {
        let mut cur = self.enclosing_scope_at(byte_pos);
        while let Some(idx) = cur {
            let scope = &self.scopes[idx];
            if let Some(entries) = scope.bindings.get(name)
                && let Some((_, ty_opt)) = entries
                    .iter()
                    .rev()
                    .find(|(span, _)| span.contains(byte_pos))
            {
                return ty_opt.clone();
            }
            cur = scope.parent;
        }
        None
    }

    fn resolve_simple_call_return(
        &self,
        node: &Node<'_, StrDoc<BracesLang>>,
        lang: BracesLang,
    ) -> Option<String> {
        let fn_node = node.field("function").or_else(|| node.field("name"))?;
        let text = fn_node.text();
        let name = short_type_name(&text);
        if let Some(ret) = self.fn_returns.get(name) {
            return Some(ret.clone());
        }
        if let Some(obj) = node.field("object") {
            return self.resolve_receiver_method_return(&obj, name, lang);
        }
        None
    }

    fn resolve_receiver_method_return(
        &self,
        obj: &Node<'_, StrDoc<BracesLang>>,
        name: &str,
        lang: BracesLang,
    ) -> Option<String> {
        let obj_txt = obj.text();
        let owner = short_type_name(&obj_txt);
        if name == "valueOf" && is_java_boxed_owner(owner) {
            return Some(owner.to_string());
        }
        if let Some(ret) = self.method_returns.get(&(owner.to_string(), name.to_string())) {
            return Some(ret.clone());
        }
        let recv_ty = self.resolve_expr_types(obj, lang).into_iter().next()?;
        if matches!(name, "get" | "orElse" | "orElseThrow" | "first" | "last")
            && let Some(elem) = unwrap_container_elem(&recv_ty)
        {
            return Some(elem);
        }
        let recv_owner = short_type_name(&recv_ty);
        self.method_returns
            .get(&(recv_owner.to_string(), name.to_string()))
            .cloned()
    }

    /// Returns `true` if `name` is shadowed by a local declaration at `byte_pos`.
    #[must_use]
    pub fn is_import_shadowed_at(&self, name: &str, byte_pos: usize) -> bool {
        let import_end = self
            .imported_end_bytes
            .get(name)
            .and_then(|v| v.iter().copied().max())
            .unwrap_or(0);
        let mut cur = self.enclosing_scope_at(byte_pos);
        while let Some(idx) = cur {
            let scope = &self.scopes[idx];
            if let Some(spans) = scope.declared_locals.get(name)
                && spans
                    .iter()
                    .any(|sp| sp.contains(byte_pos) && sp.start >= import_end)
            {
                return true;
            }
            cur = scope.parent;
        }
        false
    }

    /// Resolves a locally imported alias back to its original symbol name.
    #[must_use]
    pub fn dealias_symbol<'a>(&'a self, local_name: &'a str) -> &'a str {
        self.imported_originals
            .get(local_name)
            .map_or(local_name, String::as_str)
    }

    /// Returns candidate import module sources for `local_name`.
    #[must_use]
    pub fn imported_sources_for(&self, local_name: &str) -> Vec<&str> {
        let mut out = Vec::new();
        if let Some(src) = self.imported_fn_sources.get(local_name) {
            out.push(src.as_str());
        }
        for gu in &self.go_unaliased_imports {
            if go_heuristic_candidates(&gu.full_src, &gu.default_stem)
                .iter()
                .any(|cand| cand == local_name)
                && !out.contains(&gu.full_src.as_str())
            {
                out.push(gu.full_src.as_str());
            }
        }
        for wc in &self.wildcard_import_sources {
            if !out.contains(&wc.as_str()) {
                out.push(wc.as_str());
            }
        }
        out
    }

    /// Returns this file's exported function, method, and alias signatures.
    #[must_use]
    pub fn exported_fn_returns(&self) -> BTreeMap<String, String> {
        let mut out = self.local_fn_returns.clone();
        for ((owner, method), ret) in &self.local_method_returns {
            out.insert(format!("{owner}::{method}"), ret.clone());
        }
        for (alias, target) in &self.local_type_aliases {
            out.insert(format!("alias:{alias}"), target.clone());
        }
        for (target, srcs) in &self.local_unvalidated_ctors {
            if !srcs.is_empty() {
                let joined = srcs.iter().cloned().collect::<Vec<_>>().join(",");
                out.insert(format!("unval_ctor:{target}"), joined);
            }
        }
        out
    }

    /// Returns exported signatures enriched with module-qualified `"mod:<stem>::<fn>"` entries.
    #[must_use]
    pub fn exported_fn_returns_for_path(&self, rel_path: &str) -> BTreeMap<String, String> {
        let mut out = self.exported_fn_returns();
        if let Some(stem) = module_stem_from_path(rel_path) {
            for (fn_name, ret) in &self.local_fn_returns {
                out.insert(format!("mod:{stem}::{fn_name}"), ret.clone());
            }
        }
        out
    }

    /// Returns this file's locally declared type field maps.
    #[must_use]
    pub fn exported_type_fields(&self) -> BTreeMap<String, BTreeMap<String, String>> {
        self.local_type_fields.clone()
    }

    /// Returns this file's locally declared nominal type names.
    #[must_use]
    pub fn exported_declared_types(&self) -> Vec<String> {
        self.local_declared_types.iter().cloned().collect()
    }

    /// Returns this file's locally declared newtype facts.
    #[must_use]
    pub fn exported_newtypes(&self) -> BTreeMap<String, NewtypeFacts> {
        self.local_newtypes.clone()
    }

    /// Returns a flat map of local variable bindings to their inferred/annotated types.
    #[must_use]
    pub fn flat_summary(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for scope in &self.scopes {
            for (name, entries) in &scope.bindings {
                if let Some((_, Some(ty))) = entries.last() {
                    out.insert(name.clone(), ty.clone());
                }
            }
        }
        out
    }

    /// Returns all known nominal type names declared or indexed in this environment.
    #[must_use]
    pub fn known_type_names(&self) -> BTreeSet<String> {
        let mut out = self.local_declared_types.clone();
        out.extend(self.type_fields.keys().cloned());
        out.extend(self.type_aliases.keys().cloned());
        out.extend(self.newtypes.keys().cloned());
        out
    }

    /// Returns `true` if `name` was imported in this file.
    #[must_use]
    pub fn is_imported_symbol(&self, name: &str) -> bool {
        self.imported_fn_sources.contains_key(name)
    }
}

fn is_java_boxed_owner(owner: &str) -> bool {
    matches!(
        owner,
        "Integer" | "Long" | "Double" | "Float" | "Short" | "Byte" | "Boolean" | "BigDecimal"
    )
}

fn unwrap_container_elem(raw_ty: &str) -> Option<String> {
    braces_ir::unwrap_strict_nullable_type(raw_ty, false)
        .or_else(|| braces_ir::unwrap_map_kv_types(raw_ty).map(|(_, v)| v))
        .or_else(|| braces_ir::unwrap_sequence_elem_type(raw_ty))
}
