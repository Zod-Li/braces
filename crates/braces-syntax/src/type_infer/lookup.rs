use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::NewtypeFacts;

use crate::BracesLang;

use super::field_lookup::is_local_import_source;
use super::pkg_scope::ScopedHit;
use super::{ScopedTypeEnv, WorkspaceTypeIndex};

impl ScopedTypeEnv {
    pub(crate) fn dealias_symbol<'a>(&'a self, short: &'a str) -> &'a str {
        self.imported_originals
            .get(short)
            .map_or(short, String::as_str)
    }

    /// Looks up newtype facts with explicit package-qualifier, local-first, alias-aware, and package-disambiguation priority.
    #[must_use]
    pub fn lookup_newtype(&self, type_name: &str) -> Option<&NewtypeFacts> {
        let (qual_opt, short, forced_local) = split_explicit_pkg_qualifier(type_name);
        if let Some(qual) = qual_opt {
            return self.lookup_explicit_qualified_newtype(qual, short, forced_local);
        }
        self.lookup_unqualified_newtype(short)
    }

    fn lookup_explicit_qualified_newtype(
        &self,
        qual: &str,
        short: &str,
        forced_local: bool,
    ) -> Option<&NewtypeFacts> {
        let src_opt = (!forced_local)
            .then(|| self.imported_fn_sources.get(qual).map(String::as_str))
            .flatten();
        let stems = self.qualifier_candidate_stems(qual);
        let foreign = match src_opt {
            Some(src) if !is_local_import_source(src) => {
                self.resolve_foreign_qual_newtype(src, &stems, short)
            }
            _ => ScopedHit::Fallback,
        };
        foreign
            .or_else(|| self.lookup_own_pkg_stems_newtype(&stems, short))
            .or_else(|| {
                if !forced_local && src_opt.is_none() {
                    self.resolve_unimported_qual_newtype(qual, short)
                } else {
                    ScopedHit::Fallback
                }
            })
            .finish(|| {
                self.lookup_bare_stems_newtype(&stems, short)
                    .or_else(|| forced_local.then(|| self.local_newtypes.get(short)).flatten())
            })
    }

    fn resolve_unimported_qual_newtype(&self, qual: &str, short: &str) -> ScopedHit<&NewtypeFacts> {
        let dealiased = self.dealias_symbol(qual);
        if let Some(found) = self
            .lookup_foreign_source_newtype(dealiased, short)
            .or_else(|| self.lookup_pkg_newtype_by_id(qual, short))
        {
            return ScopedHit::Found(found);
        }
        if self.has_foreign_declared_type(dealiased, short) {
            return ScopedHit::Blocked;
        }
        ScopedHit::Fallback
    }

    fn lookup_own_pkg_stems_newtype(
        &self,
        stems: &[&str],
        short: &str,
    ) -> ScopedHit<&NewtypeFacts> {
        let Some(own_pkg) = self.current_pkg.as_deref() else {
            return ScopedHit::Fallback;
        };
        for &s in stems {
            let hit = self.resolve_pkg_stem_newtype(own_pkg, s, short);
            if !matches!(hit, ScopedHit::Fallback) {
                return hit;
            }
        }
        ScopedHit::Fallback
    }

    fn lookup_bare_stems_newtype(&self, stems: &[&str], short: &str) -> Option<&NewtypeFacts> {
        for &s in stems {
            match self.resolve_stem_newtype(s, short) {
                ScopedHit::Found(v) => return Some(v),
                ScopedHit::Blocked => return None,
                ScopedHit::Fallback => {}
            }
        }
        None
    }

    /// Expands transparent type aliases up to 8 hops with explicit package-qualifier, local-, and import-priority lookup.
    #[must_use]
    pub fn resolve_type_alias_chain(&self, raw_type: &str) -> String {
        let mut cur = raw_type.trim().to_string();
        for _ in 0..8 {
            let (qual_opt, short, forced_local) = split_explicit_pkg_qualifier(&cur);
            let next_opt = match qual_opt {
                Some(qual) => self.lookup_explicit_qualified_alias(qual, short, forced_local),
                None => self.lookup_type_alias(short),
            };
            let Some(next) = next_opt else {
                break;
            };
            let Some(instantiated) = braces_ir::substitute_type_template(next, &cur) else {
                break;
            };
            if instantiated == cur {
                break;
            }
            cur = instantiated;
        }
        cur
    }

    fn lookup_explicit_qualified_alias(
        &self,
        qual: &str,
        short: &str,
        forced_local: bool,
    ) -> Option<&str> {
        let src_opt = (!forced_local)
            .then(|| self.imported_fn_sources.get(qual).map(String::as_str))
            .flatten();
        let stems = self.qualifier_candidate_stems(qual);
        let foreign = match src_opt {
            Some(src) if !is_local_import_source(src) => {
                self.resolve_foreign_qual_alias(src, &stems, short)
            }
            _ => ScopedHit::Fallback,
        };
        foreign
            .or_else(|| self.lookup_own_pkg_stems_alias(&stems, short))
            .or_else(|| {
                if !forced_local && src_opt.is_none() {
                    self.resolve_unimported_qual_alias(qual, short)
                } else {
                    ScopedHit::Fallback
                }
            })
            .finish(|| {
                self.lookup_bare_stems_alias(&stems, short).or_else(|| {
                    forced_local
                        .then(|| self.local_type_aliases.get(short).map(String::as_str))
                        .flatten()
                })
            })
    }

    fn resolve_unimported_qual_alias(&self, qual: &str, short: &str) -> ScopedHit<&str> {
        let dealiased = self.dealias_symbol(qual);
        if let Some(found) = self
            .lookup_foreign_source_alias(dealiased, short)
            .or_else(|| self.lookup_pkg_alias_by_id(qual, short))
        {
            return ScopedHit::Found(found);
        }
        if self.has_foreign_declared_type(dealiased, short) {
            return ScopedHit::Blocked;
        }
        ScopedHit::Fallback
    }

    fn lookup_own_pkg_stems_alias(&self, stems: &[&str], short: &str) -> ScopedHit<&str> {
        let Some(own_pkg) = self.current_pkg.as_deref() else {
            return ScopedHit::Fallback;
        };
        for &s in stems {
            let hit = self.resolve_pkg_stem_alias(own_pkg, s, short);
            if !matches!(hit, ScopedHit::Fallback) {
                return hit;
            }
        }
        ScopedHit::Fallback
    }

    fn lookup_bare_stems_alias(&self, stems: &[&str], short: &str) -> Option<&str> {
        for &s in stems {
            match self.resolve_stem_alias(s, short) {
                ScopedHit::Found(v) => return Some(v),
                ScopedHit::Blocked => return None,
                ScopedHit::Fallback => {}
            }
        }
        None
    }

    pub(super) fn qualifier_candidate_stems<'a>(&'a self, qual: &'a str) -> Vec<&'a str> {
        let mut out = Vec::new();
        let dealiased = self.dealias_symbol(qual);
        if dealiased != qual {
            push_stem_candidate(&mut out, dealiased);
        }
        if let Some(ms) = self.imported_fn_modules.get(qual) {
            push_stem_candidate(&mut out, ms.as_str());
        }
        push_stem_candidate(&mut out, dealiased);
        push_stem_candidate(&mut out, qual);
        out
    }

    /// Looks up a field type on `owner` with local-first and import-module disambiguation priority.
    pub(crate) fn lookup_type_field(&self, owner: &str, field: &str) -> Option<String> {
        self.lookup_type_fields_map(owner)?.get(field).cloned()
    }

    /// Looks up a method return type on `owner` with local-first and import-module disambiguation priority.
    pub(crate) fn lookup_method_return(&self, owner: &str, method: &str) -> Option<String> {
        let (qual_opt, short, forced_local) = split_explicit_pkg_qualifier(owner);
        let local_key = (short.to_string(), method.to_string());
        if let Some(ret) = self.local_method_returns.get(&local_key) {
            return Some(ret.clone());
        }
        let orig = self.dealias_symbol(short);
        if let Some(qual) = qual_opt
            && !forced_local
        {
            for src in self.imported_sources_for(qual) {
                let scoped = (src.to_string(), orig.to_string(), method.to_string());
                if let Some(ret) = self.pkg_method_returns.get(&scoped) {
                    return Some(ret.clone());
                }
            }
        }
        for src in self.imported_sources_for(short) {
            let scoped = (src.to_string(), orig.to_string(), method.to_string());
            if let Some(ret) = self.pkg_method_returns.get(&scoped) {
                return Some(ret.clone());
            }
        }
        self.method_returns
            .get(&(orig.to_string(), method.to_string()))
            .cloned()
    }

    /// Returns `true` when `name` is shadowed by a local variable/parameter binding in an inner scope at `byte_pos`.
    #[must_use]
    fn is_locally_bound_at(&self, name: &str, byte_pos: usize) -> bool {
        let start_scope = self.innermost_scope(byte_pos);
        let mut cur = Some(start_scope);
        while let Some(idx) = cur {
            if idx == 0 {
                break;
            }
            let scope = &self.scopes[idx];
            if idx != start_scope && scope.is_py_class {
                cur = scope.parent;
                continue;
            }
            if scope
                .bindings
                .get(name)
                .is_some_and(|e| e.iter().any(|(sp, _)| sp.contains(byte_pos)))
                || scope
                    .declared_locals
                    .get(name)
                    .is_some_and(|e| e.iter().any(|sp| sp.contains(byte_pos)))
            {
                return true;
            }
            cur = scope.parent;
        }
        false
    }

    /// Returns `true` when an imported symbol `name` is shadowed at `byte_pos`, either by an
    /// inner-scope binding or by a module-level redefinition appearing after its import.
    #[must_use]
    pub fn is_import_shadowed_at(&self, name: &str, byte_pos: usize) -> bool {
        if self.is_locally_bound_at(name, byte_pos) {
            return true;
        }
        let Some(root_scope) = self.scopes.first() else {
            return false;
        };
        let last_imp_end = self
            .imported_end_bytes
            .get(name)
            .and_then(|v| v.iter().copied().filter(|&e| e <= byte_pos).max())
            .unwrap_or(0);
        let has_redef = |sp: super::span::ActiveSpan| sp.start >= last_imp_end && sp.contains(byte_pos);
        root_scope
            .declared_locals
            .get(name)
            .is_some_and(|e| e.iter().any(|&sp| has_redef(sp)))
            || root_scope
                .bindings
                .get(name)
                .is_some_and(|e| e.iter().any(|(sp, _)| has_redef(*sp)))
    }

    /// Returns `true` when `name` is a local binding introduced by an import declaration in this file.
    #[must_use]
    pub fn is_imported_symbol(&self, name: &str) -> bool {
        self.imported_fn_sources.contains_key(name)
    }

    /// Returns candidate imported module stems/sources for a local identifier `symbol`.
    pub(crate) fn imported_sources_for(&self, symbol: &str) -> Vec<&str> {
        let mut out = Vec::new();
        if let Some(stem) = self.imported_fn_modules.get(symbol) {
            out.push(stem.as_str());
        }
        if let Some(src) = self.imported_fn_sources.get(symbol)
            && !out.contains(&src.as_str())
        {
            out.push(src.as_str());
        }
        out
    }

    pub(super) fn resolve_unit_type_expr(
        &self,
        node: &Node<'_, StrDoc<BracesLang>>,
        raw_ident: &str,
    ) -> Option<String> {
        if !matches!(
            node.kind().as_ref(),
            "identifier"
                | "simple_identifier"
                | "scoped_identifier"
                | "type_identifier"
                | "scoped_type_identifier"
        ) {
            return None;
        }
        let leaf = braces_ir::strip_type_wrappers_to_leaf(raw_ident);
        let is_known = !leaf.is_empty()
            && (self.declared_types.contains(leaf)
                || self.type_fields.contains_key(leaf)
                || self.method_returns.keys().any(|(o, _)| o == leaf));
        is_known.then(|| leaf.to_string())
    }

    pub(super) fn expand_aliases(&self, types: Vec<String>) -> Vec<String> {
        let mut out = Vec::with_capacity(types.len() + 1);
        for ty in types {
            let start = braces_ir::peel_transparent_type(&ty)
                .trim()
                .trim_end_matches('?')
                .trim()
                .to_string();
            out.push(ty);
            let mut cur = start;
            for _ in 0..4 {
                let (qual_opt, short, forced_local) = split_explicit_pkg_qualifier(&cur);
                let next_opt = match qual_opt {
                    Some(qual) => self.lookup_explicit_qualified_alias(qual, short, forced_local),
                    None => self.lookup_type_alias(short),
                };
                let Some(next) = next_opt else {
                    break;
                };
                let Some(instantiated) = braces_ir::substitute_type_template(next, &cur) else {
                    break;
                };
                if !out.iter().any(|existing| existing == &instantiated) {
                    out.push(instantiated.clone());
                }
                cur = braces_ir::peel_transparent_type(&instantiated)
                    .trim()
                    .trim_end_matches('?')
                    .trim()
                    .to_string();
            }
        }
        out
    }
}

fn push_stem_candidate<'a>(out: &mut Vec<&'a str>, cand: &'a str) {
    let clean = cand.trim();
    if !clean.is_empty()
        && !matches!(clean, "crate" | "self" | "super" | "this")
        && !out.contains(&clean)
    {
        out.push(clean);
    }
}

pub(super) fn split_explicit_pkg_qualifier(raw: &str) -> (Option<&str>, &str, bool) {
    match braces_ir::parse_qualified_type_ref(raw) {
        Some(qref) => (qref.qualifier, qref.short, qref.forced_local),
        None => (None, raw.trim(), false),
    }
}

pub(super) fn merge_workspace_and_local(
    workspace_index: Option<&WorkspaceTypeIndex>,
    local_idx: &WorkspaceTypeIndex,
) -> WorkspaceTypeIndex {
    let mut merged = workspace_index.cloned().unwrap_or_default();
    for (k, v) in &local_idx.fn_returns {
        merged.fn_returns.insert(k.clone(), v.clone());
        merged
            .fn_return_candidates
            .entry(k.clone())
            .or_default()
            .insert(v.clone());
    }
    merged.method_returns.extend(local_idx.method_returns.clone());
    for declared in &local_idx.declared_types {
        if !local_idx.type_aliases.contains_key(declared) {
            merged.type_aliases.remove(declared);
        }
    }
    merged.type_aliases.extend(local_idx.type_aliases.clone());
    merged.declared_types.extend(local_idx.declared_types.clone());
    for (name, local_facts) in &local_idx.newtypes {
        let mut next = local_facts.clone();
        if let Some(existing) = merged.newtypes.get(name)
            && existing.inner_type == next.inner_type
            && existing.has_unvalidated_constructor
        {
            next.has_unvalidated_constructor = true;
        }
        merged.newtypes.insert(name.clone(), next);
    }
    for (ty, fields) in &local_idx.type_fields {
        merged
            .type_fields
            .entry(ty.clone())
            .or_default()
            .extend(fields.clone());
    }
    merged
}
