use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use ast_grep_core::AstGrep;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::NewtypeFacts;

use crate::BracesLang;

use super::sig_ctors::{
    annotate_unvalidated_constructors, collect_unvalidated_ctor_inputs, mark_newtype_if_unvalidated,
};
use super::sig_walk::walk_signatures;

/// Derives a logical module stem from a repository-relative source path (`src/foo/mod.rs` -> `"foo"`).
#[must_use]
pub fn module_stem_from_path(rel_path: &str) -> Option<String> {
    let norm = rel_path.replace('\\', "/");
    let path = Path::new(&norm);
    let stem = path.file_stem()?.to_str()?;
    let candidate = if matches!(stem, "mod" | "__init__" | "index") {
        path.parent()?.file_name()?.to_str()?
    } else if matches!(stem, "lib" | "main") {
        return None;
    } else {
        stem
    };
    (!candidate.is_empty()).then(|| candidate.to_string())
}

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
}
