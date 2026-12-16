use std::collections::BTreeMap;

use braces_ir::NewtypeFacts;

use super::ScopedTypeEnv;
use super::lookup::split_explicit_pkg_qualifier;
use super::pkg_scope::module_stem_from_path;

impl ScopedTypeEnv {
    /// Returns this file's exported function, method (`Owner::method`), and alias (`alias:Name`) signatures.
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

    /// Returns this file's declared struct/class/record/interface field type maps.
    #[must_use]
    pub fn exported_type_fields(&self) -> BTreeMap<String, BTreeMap<String, String>> {
        self.local_type_fields.clone()
    }

    /// Returns this file's single-field newtype and type-alias structural facts.
    #[must_use]
    pub fn exported_newtypes(&self) -> BTreeMap<String, NewtypeFacts> {
        self.local_newtypes.clone()
    }

    /// Returns this file's declared type names in deterministic sorted order.
    #[must_use]
    pub fn exported_declared_types(&self) -> Vec<String> {
        self.local_declared_types.iter().cloned().collect()
    }

    /// Looks up the field map of `raw_type_name` with local-first, import-, and package-scoped isolation.
    pub(crate) fn lookup_type_fields_map(
        &self,
        raw_type_name: &str,
    ) -> Option<&BTreeMap<String, String>> {
        let (qual_opt, short, forced_local) = split_explicit_pkg_qualifier(raw_type_name);
        if let Some(qual) = qual_opt {
            return self.lookup_qualified_type_fields_map(qual, short, forced_local);
        }
        self.lookup_unqualified_type_fields_map(short)
    }

    fn lookup_unqualified_type_fields_map(&self, short: &str) -> Option<&BTreeMap<String, String>> {
        if let Some(local) = self.local_type_fields.get(short) {
            return Some(local);
        }
        let orig = self.dealias_symbol(short);
        if let Some(src) = self.imported_fn_sources.get(short)
            && !is_local_import_source(src)
        {
            if let Some(found) = self.lookup_foreign_type_fields(src, short, orig) {
                return Some(found);
            }
            if self.has_foreign_declared_type(src, orig) || self.has_pkg_scoped_index() {
                return None;
            }
        }
        let stem = self.imported_fn_modules.get(short).map(String::as_str);
        if let (Some(own_pkg), Some(s)) = (self.current_pkg.as_deref(), stem)
            && let Some(found) = self.lookup_pkg_stem_type_fields(own_pkg, s, orig)
        {
            return Some(found);
        }
        if let Some(own_pkg) = self.current_pkg.as_deref()
            && let Some(found) = self.lookup_pkg_type_fields_by_id(own_pkg, orig)
        {
            return Some(found);
        }
        if let Some(s) = stem
            && let Some(found) = self.pkg_type_fields.get(&(s.to_string(), orig.to_string()))
        {
            return Some(found);
        }
        self.lookup_wildcard_type_fields(orig)
            .or_else(|| self.type_fields.get(orig))
    }

    fn lookup_qualified_type_fields_map(
        &self,
        qual: &str,
        short: &str,
        forced_local: bool,
    ) -> Option<&BTreeMap<String, String>> {
        let src_opt = (!forced_local)
            .then(|| self.imported_fn_sources.get(qual).map(String::as_str))
            .flatten();
        let stems = self.qualifier_candidate_stems(qual);
        if let Some(src) = src_opt
            && !is_local_import_source(src)
        {
            if let Some(found) = self.lookup_foreign_qual_type_fields(src, &stems, short) {
                return Some(found);
            }
            if self.has_foreign_declared_type(src, short) || self.has_pkg_scoped_index() {
                return None;
            }
        }
        self.lookup_own_pkg_stems_type_fields(&stems, short)
            .or_else(|| self.lookup_unimported_qual_type_fields(forced_local, src_opt, qual, &stems, short))
            .or_else(|| self.lookup_bare_stems_type_fields(&stems, short))
            .or_else(|| forced_local.then(|| self.local_type_fields.get(short)).flatten())
    }

    fn lookup_own_pkg_stems_type_fields(
        &self,
        stems: &[&str],
        short: &str,
    ) -> Option<&BTreeMap<String, String>> {
        let own_pkg = self.current_pkg.as_deref()?;
        stems
            .iter()
            .find_map(|&s| self.lookup_pkg_stem_type_fields(own_pkg, s, short))
    }

    fn lookup_unimported_qual_type_fields(
        &self,
        forced_local: bool,
        src_opt: Option<&str>,
        qual: &str,
        stems: &[&str],
        short: &str,
    ) -> Option<&BTreeMap<String, String>> {
        if forced_local || src_opt.is_some() {
            return None;
        }
        let dealiased = self.dealias_symbol(qual);
        self.lookup_foreign_qual_type_fields(dealiased, stems, short)
            .or_else(|| self.lookup_pkg_type_fields_by_id(qual, short))
    }

    fn lookup_bare_stems_type_fields(
        &self,
        stems: &[&str],
        short: &str,
    ) -> Option<&BTreeMap<String, String>> {
        stems
            .iter()
            .find_map(|&s| self.pkg_type_fields.get(&(s.to_string(), short.to_string())))
    }

    fn lookup_foreign_type_fields(
        &self,
        src: &str,
        short: &str,
        orig: &str,
    ) -> Option<&BTreeMap<String, String>> {
        let stems = self.qualifier_candidate_stems(short);
        self.lookup_foreign_qual_type_fields(src, &stems, orig)
    }

    fn lookup_foreign_qual_type_fields(
        &self,
        src: &str,
        stems: &[&str],
        short: &str,
    ) -> Option<&BTreeMap<String, String>> {
        if let Some(exact) = self.lookup_pkg_type_fields_by_id(src, short) {
            return Some(exact);
        }
        if let Some((root, sub_stem)) = extract_foreign_subpath_stem(src) {
            if let Some(found) = self.lookup_pkg_stem_type_fields(root, &sub_stem, short) {
                return Some(found);
            }
            if self.has_pkg_stem_declared_type(root, &sub_stem, short) {
                return None;
            }
        }
        let root = extract_foreign_pkg_root(src).unwrap_or(src);
        let root_tail = root.rsplit('/').next().unwrap_or(root);
        for &s in stems {
            if s != root
                && s != root_tail
                && s != src
                && let Some(found) = self
                    .lookup_pkg_stem_type_fields(root, s, short)
                    .or_else(|| self.lookup_pkg_stem_type_fields(src, s, short))
            {
                return Some(found);
            }
        }
        self.lookup_pkg_type_fields_by_id(root, short)
    }

    fn has_pkg_stem_declared_type(&self, pkg: &str, stem: &str, name: &str) -> bool {
        self.pkg_declared_types
            .get(&format!("{pkg}::{stem}"))
            .is_some_and(|s| s.contains(name))
            || self
                .pkg_declared_types
                .get(&format!("{}::{stem}", pkg.replace('_', "-")))
                .is_some_and(|s| s.contains(name))
    }

    fn lookup_pkg_stem_type_fields(
        &self,
        pkg: &str,
        stem: &str,
        name: &str,
    ) -> Option<&BTreeMap<String, String>> {
        self.pkg_type_fields
            .get(&(format!("{pkg}::{stem}"), name.to_string()))
            .or_else(|| {
                self.pkg_type_fields
                    .get(&(format!("{}::{stem}", pkg.replace('_', "-")), name.to_string()))
            })
    }

    fn lookup_pkg_type_fields_by_id(
        &self,
        pkg_id: &str,
        name: &str,
    ) -> Option<&BTreeMap<String, String>> {
        self.pkg_type_fields
            .get(&(pkg_id.to_string(), name.to_string()))
            .or_else(|| {
                self.pkg_type_fields
                    .get(&(pkg_id.replace('_', "-"), name.to_string()))
            })
    }

    fn lookup_wildcard_type_fields(&self, orig: &str) -> Option<&BTreeMap<String, String>> {
        self.wildcard_import_sources.iter().find_map(|wsrc| {
            if let Some(exact) = self.lookup_pkg_type_fields_by_id(wsrc, orig) {
                return Some(exact);
            }
            if let Some((root, sub_stem)) = extract_foreign_subpath_stem(wsrc) {
                if let Some(found) = self.lookup_pkg_stem_type_fields(root, &sub_stem, orig) {
                    return Some(found);
                }
                if self.has_pkg_stem_declared_type(root, &sub_stem, orig) {
                    return None;
                }
            }
            let root = extract_foreign_pkg_root(wsrc).unwrap_or(wsrc);
            self.lookup_pkg_type_fields_by_id(root, orig)
        })
    }
}

pub(super) fn is_local_import_source(src: &str) -> bool {
    let trimmed = src.trim();
    trimmed.starts_with('.')
        || trimmed.starts_with("crate::")
        || trimmed.starts_with("self::")
        || trimmed.starts_with("super::")
        || matches!(trimmed, "crate" | "self" | "super")
}

pub(super) fn extract_foreign_pkg_root(src: &str) -> Option<&str> {
    let trimmed = src.trim();
    if trimmed.is_empty() || is_local_import_source(trimmed) {
        return None;
    }
    if trimmed.starts_with('@') {
        let mut parts = trimmed.splitn(3, '/');
        let scope = parts.next()?;
        let pkg = parts.next()?;
        return Some(&trimmed[..scope.len() + 1 + pkg.len()]);
    }
    if let Some((root, _)) = trimmed.split_once("::") {
        return (!root.is_empty()).then_some(root.trim());
    }
    if let Some((first, _)) = trimmed.split_once('/') {
        return if first.contains('.') {
            Some(trimmed)
        } else {
            (!first.is_empty()).then_some(first.trim())
        };
    }
    if let Some((first, _)) = trimmed.split_once('.') {
        return (!first.is_empty()).then_some(first.trim());
    }
    Some(trimmed)
}

pub(super) fn extract_foreign_subpath_stem(src: &str) -> Option<(&str, String)> {
    let trimmed = src.trim();
    let root = extract_foreign_pkg_root(trimmed)?;
    let rest = trimmed.strip_prefix(root)?;
    if rest.is_empty() {
        return None;
    }
    let normalized = if let Some(after) = rest.strip_prefix("::") {
        after.replace("::", "/")
    } else if let Some(after) = rest.strip_prefix('/') {
        after.to_string()
    } else {
        rest.strip_prefix('.')?.replace('.', "/")
    };
    let stem = module_stem_from_path(&normalized)?;
    Some((root, stem))
}

pub(super) fn stem_scopes(pkg: Option<&str>, stem: Option<&str>) -> Vec<String> {
    let Some(s) = stem else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(p) = pkg {
        let qual = format!("{p}::{s}");
        let norm = format!("{}::{s}", p.trim().replace('_', "-"));
        out.push(qual.clone());
        if norm != qual {
            out.push(norm);
        }
    }
    out.push(s.to_string());
    out
}
