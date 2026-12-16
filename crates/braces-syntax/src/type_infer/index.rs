use std::collections::{BTreeMap, BTreeSet};

use ast_grep_core::AstGrep;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{FileSigSummary, NewtypeFacts};

use crate::BracesLang;

use super::field_lookup::stem_scopes;
use super::sig_ctors::{
    annotate_unvalidated_constructors, collect_unvalidated_ctor_inputs, mark_newtype_if_unvalidated,
};
use super::sig_walk::walk_signatures;

/// Cross-file repository type signature index (exported functions, methods, fields, aliases, declared types, and newtypes).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceTypeIndex {
    pub fn_returns: BTreeMap<String, String>,
    pub fn_return_candidates: BTreeMap<String, BTreeSet<String>>,
    pub module_fn_returns: BTreeMap<(String, String), String>,
    pub method_returns: BTreeMap<(String, String), String>,
    pub type_fields: BTreeMap<String, BTreeMap<String, String>>,
    pub type_aliases: BTreeMap<String, String>,
    pub declared_types: BTreeSet<String>,
    pub newtypes: BTreeMap<String, NewtypeFacts>,
    pub pkg_type_fields: BTreeMap<(String, String), BTreeMap<String, String>>,
    pub pkg_newtypes: BTreeMap<(String, String), NewtypeFacts>,
    pub pkg_type_aliases: BTreeMap<(String, String), String>,
    pub pkg_method_returns: BTreeMap<(String, String, String), String>,
    pub(crate) pkg_declared_types: BTreeMap<String, BTreeSet<String>>,
    pub(crate) type_defining_pkgs: BTreeMap<String, BTreeSet<String>>,
    pub(crate) unvalidated_ctor_inputs: BTreeMap<String, BTreeSet<String>>,
    pub(crate) pkg_unvalidated_ctor_inputs: BTreeMap<(String, String), BTreeSet<String>>,
    pub(crate) pkg_newtype_stems: BTreeMap<(String, String), BTreeSet<String>>,
    pub(crate) newtype_defining_pkgs: BTreeMap<String, BTreeSet<String>>,
}

pub use super::pkg_scope::module_stem_from_path;

impl WorkspaceTypeIndex {
    /// Extracts signatures from one AST while recording module-qualified returns, fields, aliases, and newtypes under `module_stem`.
    pub fn extend_from_ast_with_module(
        &mut self,
        module_stem: Option<&str>,
        lang: BracesLang,
        root: &AstGrep<StrDoc<BracesLang>>,
    ) {
        let root_node = root.root();
        let mut local = Self::default();
        walk_signatures(&root_node, lang, None, &mut local);
        annotate_unvalidated_constructors(&root_node, lang, &mut local.newtypes);
        local.unvalidated_ctor_inputs = collect_unvalidated_ctor_inputs(&root_node, lang);
        self.merge_local_index(module_stem, local);
        self.reconcile_unvalidated_ctors();
    }

    fn merge_local_index(&mut self, qualifier: Option<&str>, local: Self) {
        for (fn_name, ret) in local.fn_returns {
            self.fn_return_candidates
                .entry(fn_name.clone())
                .or_default()
                .insert(ret.clone());
            if let Some(stem) = qualifier {
                self.module_fn_returns
                    .insert((stem.to_string(), fn_name.clone()), ret.clone());
            }
            self.fn_returns.entry(fn_name).or_insert(ret);
        }
        for ((owner, method), ret) in local.method_returns {
            self.insert_qualified_method_return(qualifier, None, &owner, &method, &ret);
        }
        for ty in local.declared_types {
            if let Some(stem) = qualifier {
                self.pkg_declared_types.entry(stem.to_string()).or_default().insert(ty.clone());
            }
            self.declared_types.insert(ty);
        }
        for (target, srcs) in local.unvalidated_ctor_inputs {
            self.unvalidated_ctor_inputs
                .entry(target)
                .or_default()
                .extend(srcs);
        }
        self.merge_local_types_and_newtypes(qualifier, local.type_aliases, local.type_fields, local.newtypes);
    }

    fn merge_local_types_and_newtypes(
        &mut self,
        qualifier: Option<&str>,
        aliases: BTreeMap<String, String>,
        type_fields: BTreeMap<String, BTreeMap<String, String>>,
        newtypes: BTreeMap<String, NewtypeFacts>,
    ) {
        for (alias, target) in aliases {
            if let Some(stem) = qualifier {
                self.pkg_type_aliases
                    .insert((stem.to_string(), alias.clone()), target.clone());
            }
            self.type_aliases.insert(alias, target);
        }
        for (ty, fields) in type_fields {
            if let Some(stem) = qualifier {
                self.pkg_type_fields
                    .entry((stem.to_string(), ty.clone()))
                    .or_default()
                    .extend(fields.clone());
            }
            self.type_fields.entry(ty).or_default().extend(fields);
        }
        for (name, facts) in newtypes {
            if let Some(stem) = qualifier {
                self.pkg_newtypes
                    .insert((stem.to_string(), name.clone()), facts.clone());
            }
            self.newtypes.insert(name, facts);
        }
    }

    fn insert_qualified_method_return(
        &mut self,
        pkg: Option<&str>,
        stem: Option<&str>,
        owner: &str,
        method: &str,
        ret: &str,
    ) {
        if let Some(p) = pkg {
            self.pkg_method_returns.insert(
                (p.to_string(), owner.to_string(), method.to_string()),
                ret.to_string(),
            );
        }
        if let Some(s) = stem {
            self.pkg_method_returns.insert(
                (s.to_string(), owner.to_string(), method.to_string()),
                ret.to_string(),
            );
        }
        self.method_returns
            .insert((owner.to_string(), method.to_string()), ret.to_string());
    }

    /// Merges a cached [`FileSigSummary`] with package- and module-qualified disambiguation entries.
    pub fn merge_from_sig_summary(&mut self, summary: &FileSigSummary) {
        let raw_pkg = (!summary.package.is_empty()).then_some(summary.package.as_str());
        let eff_pkg = super::pkg_scope::effective_type_pkg(raw_pkg, &summary.file_path);
        self.merge_from_sig_summary_with_scope(summary, eff_pkg.as_deref().unwrap_or(""));
    }

    /// Merges a cached [`FileSigSummary`] using an explicit pre-resolved type-scope package (e.g. exact Go subpackage).
    pub fn merge_from_sig_summary_with_scope(&mut self, summary: &FileSigSummary, scope_pkg: &str) {
        let pkg = (!scope_pkg.trim().is_empty()).then_some(scope_pkg.trim());
        let stem = module_stem_from_path(&summary.file_path);

        for (key, ret) in &summary.exported_fn_returns {
            self.merge_exported_fn_entry(key, ret, pkg, stem.as_deref());
        }
        for ty in &summary.declared_types {
            self.record_declared_type(pkg, stem.as_deref(), ty);
        }
        for (ty, fields) in &summary.exported_type_fields {
            self.record_declared_type(pkg, stem.as_deref(), ty);
            self.type_fields.entry(ty.clone()).or_default().extend(fields.clone());
            self.insert_qualified_type_fields(pkg, stem.as_deref(), ty, fields);
        }
        for (name, facts) in &summary.newtypes {
            self.record_declared_type(pkg, stem.as_deref(), name);
            self.newtypes.insert(name.clone(), facts.clone());
            self.insert_qualified_newtype(pkg, stem.as_deref(), name, facts);
        }
        self.reconcile_unvalidated_ctors();
    }

    fn record_declared_type(&mut self, pkg: Option<&str>, stem: Option<&str>, ty: &str) {
        self.declared_types.insert(ty.to_string());
        if let Some(p) = pkg {
            self.pkg_declared_types.entry(p.to_string()).or_default().insert(ty.to_string());
            self.type_defining_pkgs
                .entry(ty.to_string())
                .or_default()
                .insert(p.trim().replace('_', "-"));
        }
        for key in stem_scopes(pkg, stem) {
            self.pkg_declared_types.entry(key).or_default().insert(ty.to_string());
        }
        if pkg.is_none()
            && let Some(s) = stem
        {
            self.type_defining_pkgs.entry(ty.to_string()).or_default().insert(s.to_string());
        }
    }

    pub(crate) fn reconcile_unvalidated_ctors(&mut self) {
        let leaked = self.collect_leaked_pkg_newtypes();
        for (pkg, name, inner) in leaked {
            self.propagate_leaked_pkg_newtype(&pkg, &name, &inner);
        }
        self.type_aliases.retain(|name, _| {
            self.newtype_defining_pkgs.get(name).is_none_or(|p| p.len() <= 1)
                && self.type_defining_pkgs.get(name).is_none_or(|p| p.len() <= 1)
        });
        self.type_fields
            .retain(|name, _| self.type_defining_pkgs.get(name).is_none_or(|p| p.len() <= 1));
        self.newtypes.retain(|name, facts| {
            let ty_len = self.type_defining_pkgs.get(name).map_or(0, BTreeSet::len);
            if ty_len > 1 {
                let nt_len = self.newtype_defining_pkgs.get(name).map_or(0, BTreeSet::len);
                if facts.is_type_alias() || nt_len < ty_len {
                    return false;
                }
            }
            true
        });
        for (name, facts) in &mut self.newtypes {
            if self.newtype_defining_pkgs.get(name).is_some_and(|p| p.len() > 1) {
                facts.has_unvalidated_constructor = false;
            } else if let Some(srcs) = self.unvalidated_ctor_inputs.get(name) {
                mark_newtype_if_unvalidated(facts, srcs);
            }
        }
    }

    fn collect_leaked_pkg_newtypes(&mut self) -> Vec<(String, String, String)> {
        let mut leaked = Vec::new();
        for ((pkg, name), facts) in &mut self.pkg_newtypes {
            if let Some(srcs) = self.pkg_unvalidated_ctor_inputs.get(&(pkg.clone(), name.clone())) {
                mark_newtype_if_unvalidated(facts, srcs);
            }
            if !facts.is_type_alias() && facts.has_unvalidated_constructor {
                leaked.push((pkg.clone(), name.clone(), facts.inner_type.clone()));
            }
        }
        leaked
    }

    fn propagate_leaked_pkg_newtype(&mut self, pkg: &str, name: &str, inner: &str) {
        let is_ambiguous = self.newtype_defining_pkgs.get(name).is_some_and(|p| p.len() > 1)
            || self.type_defining_pkgs.get(name).is_some_and(|p| p.len() > 1);
        if let Some(stems) = self.pkg_newtype_stems.get(&(pkg.to_string(), name.to_string())) {
            for stem in stems {
                if is_ambiguous && !stem.contains("::") {
                    continue;
                }
                if let Some(sf) = self.pkg_newtypes.get_mut(&(stem.clone(), name.to_string()))
                    && sf.inner_type == inner
                {
                    sf.has_unvalidated_constructor = true;
                }
            }
        }
        if !is_ambiguous
            && let Some(global) = self.newtypes.get_mut(name)
            && global.inner_type == inner
        {
            global.has_unvalidated_constructor = true;
        }
    }

    fn merge_exported_fn_entry(
        &mut self,
        key: &str,
        ret: &str,
        pkg: Option<&str>,
        stem: Option<&str>,
    ) {
        if let Some(rest) = key.strip_prefix("mod:")
            && let Some((mod_stem, fn_name)) = rest.split_once("::")
        {
            for scope in stem_scopes(pkg, Some(mod_stem)) {
                let entry_key = (scope.clone(), fn_name.to_string());
                if scope.contains("::") || pkg.is_none() {
                    self.module_fn_returns.insert(entry_key, ret.to_string());
                } else {
                    self.module_fn_returns
                        .entry(entry_key)
                        .or_insert_with(|| ret.to_string());
                }
            }
            self.fn_return_candidates
                .entry(fn_name.to_string())
                .or_default()
                .insert(ret.to_string());
        } else if let Some(target) = key.strip_prefix("unval_ctor:") {
            self.record_unvalidated_ctor_entry(target, ret, pkg);
        } else if let Some(alias) = key.strip_prefix("alias:") {
            self.record_type_alias_entry(alias, ret, pkg, stem);
        } else if let Some((owner, method)) = key.split_once("::") {
            let short_owner = braces_ir::strip_type_wrappers_to_leaf(owner);
            self.insert_qualified_method_return(pkg, stem, short_owner, method, ret);
        } else {
            self.record_plain_fn_return(key, ret, pkg);
        }
    }

    fn record_unvalidated_ctor_entry(&mut self, target: &str, ret: &str, pkg: Option<&str>) {
        let srcs: BTreeSet<String> = ret
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        if srcs.is_empty() {
            return;
        }
        if let Some(p) = pkg {
            self.pkg_unvalidated_ctor_inputs.entry((p.to_string(), target.to_string())).or_default().extend(srcs);
        } else {
            self.unvalidated_ctor_inputs.entry(target.to_string()).or_default().extend(srcs);
        }
    }

    fn record_type_alias_entry(&mut self, alias: &str, ret: &str, pkg: Option<&str>, stem: Option<&str>) {
        if let Some(p) = pkg {
            self.pkg_type_aliases.entry((p.to_string(), alias.to_string())).or_insert_with(|| ret.to_string());
            self.type_defining_pkgs.entry(alias.to_string()).or_default().insert(p.trim().replace('_', "-"));
        }
        for key in stem_scopes(pkg, stem) {
            let entry_key = (key.clone(), alias.to_string());
            if key.contains("::") || pkg.is_none() {
                self.pkg_type_aliases.insert(entry_key, ret.to_string());
            } else {
                self.pkg_type_aliases.entry(entry_key).or_insert_with(|| ret.to_string());
            }
        }
        self.type_aliases.entry(alias.to_string()).or_insert_with(|| ret.to_string());
    }

    fn record_plain_fn_return(&mut self, key: &str, ret: &str, pkg: Option<&str>) {
        if let Some(p) = pkg {
            self.module_fn_returns.insert((p.to_string(), key.to_string()), ret.to_string());
        }
        self.fn_return_candidates.entry(key.to_string()).or_default().insert(ret.to_string());
        self.fn_returns.entry(key.to_string()).or_insert_with(|| ret.to_string());
    }

    fn insert_qualified_type_fields(
        &mut self,
        pkg: Option<&str>,
        stem: Option<&str>,
        ty: &str,
        fields: &BTreeMap<String, String>,
    ) {
        if let Some(p) = pkg {
            self.pkg_type_fields.entry((p.to_string(), ty.to_string())).or_default().extend(fields.clone());
        }
        for key in stem_scopes(pkg, stem) {
            self.pkg_type_fields.entry((key, ty.to_string())).or_default().extend(fields.clone());
        }
    }

    fn insert_qualified_newtype(
        &mut self,
        pkg: Option<&str>,
        stem: Option<&str>,
        name: &str,
        facts: &NewtypeFacts,
    ) {
        if let Some(p) = pkg {
            self.pkg_newtypes.insert((p.to_string(), name.to_string()), facts.clone());
            self.newtype_defining_pkgs
                .entry(name.to_string())
                .or_default()
                .insert(p.trim().replace('_', "-"));
            if facts.is_type_alias() {
                self.pkg_type_aliases.insert((p.to_string(), name.to_string()), facts.inner_type.clone());
            }
        }
        for key in stem_scopes(pkg, stem) {
            let overwrite = key.contains("::") || pkg.is_none();
            self.insert_stem_newtype(&key, overwrite, name, facts);
            if let Some(p) = pkg {
                self.pkg_newtype_stems.entry((p.to_string(), name.to_string())).or_default().insert(key);
            }
        }
        if facts.is_type_alias() {
            self.type_aliases.entry(name.to_string()).or_insert_with(|| facts.inner_type.clone());
        }
    }

    fn insert_stem_newtype(
        &mut self,
        key: &str,
        overwrite: bool,
        name: &str,
        facts: &NewtypeFacts,
    ) {
        let entry_key = (key.to_string(), name.to_string());
        if overwrite {
            self.pkg_newtypes.insert(entry_key.clone(), facts.clone());
            if facts.is_type_alias() {
                self.pkg_type_aliases.insert(entry_key, facts.inner_type.clone());
            }
            return;
        }
        self.pkg_newtypes.entry(entry_key.clone()).or_insert_with(|| facts.clone());
        if facts.is_type_alias() {
            self.pkg_type_aliases.entry(entry_key).or_insert_with(|| facts.inner_type.clone());
        }
    }
}
