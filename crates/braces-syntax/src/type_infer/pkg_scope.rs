use std::path::Path;

use braces_ir::NewtypeFacts;

use super::ScopedTypeEnv;
use super::field_lookup::{
    extract_foreign_pkg_root, extract_foreign_subpath_stem, is_local_import_source,
};

pub(super) enum ScopedHit<T> {
    Found(T),
    Blocked,
    Fallback,
}

impl<T> ScopedHit<T> {
    pub(super) fn or_else(self, f: impl FnOnce() -> Self) -> Self {
        match self {
            Self::Fallback => f(),
            other => other,
        }
    }

    pub(super) fn finish(self, fallback: impl FnOnce() -> Option<T>) -> Option<T> {
        match self {
            Self::Found(v) => Some(v),
            Self::Blocked => None,
            Self::Fallback => fallback(),
        }
    }
}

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

pub(super) fn effective_type_pkg(pkg: Option<&str>, rel_path: &str) -> Option<String> {
    let norm = rel_path.replace('\\', "/");
    let clean_pkg = pkg.map(str::trim).filter(|s| !s.is_empty());
    let path = Path::new(&norm);
    if !path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("go"))
    {
        return clean_pkg.map(ToString::to_string);
    }
    let dir = path
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("")
        .trim_matches('/');
    if dir.is_empty() {
        return clean_pkg.map(ToString::to_string);
    }
    let Some(p) = clean_pkg.filter(|s| *s != "<root>") else {
        return Some(dir.to_string());
    };
    Some(format!("{p}/{dir}"))
}

impl ScopedTypeEnv {
    /// Associates this type environment with its owning package and reconciles package-scoped newtype facts.
    pub fn set_current_package(&mut self, pkg: &str) {
        let trimmed = pkg.trim();
        if trimmed.is_empty() {
            return;
        }
        let norm = trimmed.replace('_', "-");
        self.current_pkg = Some(trimmed.to_string());
        for (name, local_facts) in &mut self.local_newtypes {
            let ws_opt = self
                .pkg_newtypes
                .get(&(trimmed.to_string(), name.clone()))
                .or_else(|| self.pkg_newtypes.get(&(norm.clone(), name.clone())));
            if let Some(ws) = ws_opt
                && ws.inner_type == local_facts.inner_type
                && ws.has_unvalidated_constructor
            {
                local_facts.has_unvalidated_constructor = true;
            }
        }
    }

    pub(super) fn lookup_unqualified_newtype(&self, short: &str) -> Option<&NewtypeFacts> {
        if let Some(local) = self.local_newtypes.get(short) {
            return Some(local);
        }
        if self.is_concrete_local_type(short) {
            return None;
        }
        let orig = self.dealias_symbol(short);
        match self.resolve_scoped_newtype(short, orig) {
            ScopedHit::Found(v) => Some(v),
            ScopedHit::Blocked => None,
            ScopedHit::Fallback => self.lookup_wildcard_newtype(orig).or_else(|| self.newtypes.get(orig)),
        }
    }

    pub(super) fn lookup_type_alias(&self, short: &str) -> Option<&str> {
        if let Some(local) = self.local_type_aliases.get(short) {
            return Some(local.as_str());
        }
        if self.is_concrete_local_type(short) {
            return None;
        }
        let orig = self.dealias_symbol(short);
        match self.resolve_scoped_alias(short, orig) {
            ScopedHit::Found(v) => Some(v),
            ScopedHit::Blocked => None,
            ScopedHit::Fallback => self
                .lookup_wildcard_alias(orig)
                .or_else(|| self.type_aliases.get(orig).map(String::as_str)),
        }
    }

    fn resolve_scoped_newtype(&self, short: &str, orig: &str) -> ScopedHit<&NewtypeFacts> {
        if let Some(src) = self.imported_fn_sources.get(short)
            && !is_local_import_source(src)
        {
            let hit = self.resolve_foreign_source_newtype_hit(src, orig);
            if !matches!(hit, ScopedHit::Fallback) {
                return hit;
            }
        }
        let stem = self.imported_fn_modules.get(short).map(String::as_str);
        if let (Some(own_pkg), Some(s)) = (self.current_pkg.as_deref(), stem) {
            let hit = self.resolve_pkg_stem_newtype(own_pkg, s, orig);
            if !matches!(hit, ScopedHit::Fallback) {
                return hit;
            }
        }
        self.resolve_own_pkg_newtype(orig)
            .or_else(|| stem.map_or(ScopedHit::Fallback, |s| self.resolve_stem_newtype(s, orig)))
    }

    pub(super) fn resolve_pkg_stem_newtype(
        &self,
        own_pkg: &str,
        stem: &str,
        orig: &str,
    ) -> ScopedHit<&NewtypeFacts> {
        let hit = self.resolve_stem_newtype(&format!("{own_pkg}::{stem}"), orig);
        if !matches!(hit, ScopedHit::Fallback) {
            return hit;
        }
        self.resolve_stem_newtype(&format!("{}::{stem}", own_pkg.replace('_', "-")), orig)
    }

    pub(super) fn resolve_stem_newtype(&self, stem_key: &str, orig: &str) -> ScopedHit<&NewtypeFacts> {
        if let Some(scoped) = self.pkg_newtypes.get(&(stem_key.to_string(), orig.to_string())) {
            return ScopedHit::Found(scoped);
        }
        if self.is_stem_concrete_type(stem_key, orig, true) {
            return ScopedHit::Blocked;
        }
        ScopedHit::Fallback
    }

    fn resolve_own_pkg_newtype(&self, orig: &str) -> ScopedHit<&NewtypeFacts> {
        let Some(own_pkg) = self.current_pkg.as_deref() else {
            return ScopedHit::Fallback;
        };
        if let Some(found) = self.lookup_pkg_newtype_by_id(own_pkg, orig) {
            return ScopedHit::Found(found);
        }
        if self.has_pkg_declared_type(own_pkg, orig) {
            return ScopedHit::Blocked;
        }
        ScopedHit::Fallback
    }

    fn lookup_wildcard_newtype(&self, orig: &str) -> Option<&NewtypeFacts> {
        self.wildcard_import_sources.iter().find_map(|wsrc| {
            match self.resolve_foreign_source_newtype_hit(wsrc, orig) {
                ScopedHit::Found(v) => Some(v),
                ScopedHit::Blocked | ScopedHit::Fallback => None,
            }
        })
    }

    fn resolve_scoped_alias(&self, short: &str, orig: &str) -> ScopedHit<&str> {
        if let Some(src) = self.imported_fn_sources.get(short)
            && !is_local_import_source(src)
        {
            let hit = self.resolve_foreign_source_alias_hit(src, orig);
            if !matches!(hit, ScopedHit::Fallback) {
                return hit;
            }
        }
        let stem = self.imported_fn_modules.get(short).map(String::as_str);
        if let (Some(own_pkg), Some(s)) = (self.current_pkg.as_deref(), stem) {
            let hit = self.resolve_pkg_stem_alias(own_pkg, s, orig);
            if !matches!(hit, ScopedHit::Fallback) {
                return hit;
            }
        }
        self.resolve_own_pkg_alias(orig)
            .or_else(|| stem.map_or(ScopedHit::Fallback, |s| self.resolve_stem_alias(s, orig)))
    }

    pub(super) fn resolve_pkg_stem_alias(&self, own_pkg: &str, stem: &str, orig: &str) -> ScopedHit<&str> {
        let hit = self.resolve_stem_alias(&format!("{own_pkg}::{stem}"), orig);
        if !matches!(hit, ScopedHit::Fallback) {
            return hit;
        }
        self.resolve_stem_alias(&format!("{}::{stem}", own_pkg.replace('_', "-")), orig)
    }

    pub(super) fn resolve_stem_alias(&self, stem_key: &str, orig: &str) -> ScopedHit<&str> {
        if let Some(scoped) = self.pkg_type_aliases.get(&(stem_key.to_string(), orig.to_string())) {
            return ScopedHit::Found(scoped.as_str());
        }
        if self.is_stem_concrete_type(stem_key, orig, false) {
            return ScopedHit::Blocked;
        }
        ScopedHit::Fallback
    }

    pub(super) fn has_foreign_declared_type(&self, src: &str, orig: &str) -> bool {
        if self.has_pkg_declared_type(src, orig) {
            return true;
        }
        extract_foreign_pkg_root(src).is_some_and(|root| self.has_pkg_declared_type(root, orig))
    }

    pub(super) fn resolve_foreign_qual_newtype(
        &self,
        src: &str,
        stems: &[&str],
        short: &str,
    ) -> ScopedHit<&NewtypeFacts> {
        let root = extract_foreign_pkg_root(src).unwrap_or(src);
        let root_tail = root.rsplit('/').next().unwrap_or(root);
        for &s in stems {
            if s != root && s != root_tail && s != src {
                let hit = self
                    .resolve_pkg_stem_newtype(root, s, short)
                    .or_else(|| self.resolve_pkg_stem_newtype(src, s, short));
                if !matches!(hit, ScopedHit::Fallback) {
                    return hit;
                }
            }
        }
        self.resolve_foreign_source_newtype_hit(src, short)
    }

    pub(super) fn resolve_foreign_qual_alias(
        &self,
        src: &str,
        stems: &[&str],
        short: &str,
    ) -> ScopedHit<&str> {
        let root = extract_foreign_pkg_root(src).unwrap_or(src);
        let root_tail = root.rsplit('/').next().unwrap_or(root);
        for &s in stems {
            if s != root && s != root_tail && s != src {
                let hit = self
                    .resolve_pkg_stem_alias(root, s, short)
                    .or_else(|| self.resolve_pkg_stem_alias(src, s, short));
                if !matches!(hit, ScopedHit::Fallback) {
                    return hit;
                }
            }
        }
        self.resolve_foreign_source_alias_hit(src, short)
    }

    pub(super) fn has_pkg_scoped_index(&self) -> bool {
        !self.pkg_newtypes.is_empty()
            || !self.pkg_type_aliases.is_empty()
            || !self.pkg_type_fields.is_empty()
            || !self.pkg_declared_types.is_empty()
    }

    fn is_root_dotted_subpath(&self, src: &str) -> bool {
        self.current_pkg.as_deref() == Some("<root>") && !src.starts_with('@') && !src.contains("::")
    }

    fn resolve_foreign_source_newtype_hit(&self, src: &str, orig: &str) -> ScopedHit<&NewtypeFacts> {
        if let Some(exact) = self.lookup_pkg_newtype_by_id(src, orig) {
            return ScopedHit::Found(exact);
        }
        if let Some((root, sub_stem)) = extract_foreign_subpath_stem(src) {
            let hit = self.resolve_pkg_stem_newtype(root, &sub_stem, orig).or_else(|| {
                if self.is_root_dotted_subpath(src) { self.resolve_pkg_stem_newtype("<root>", &sub_stem, orig) } else { ScopedHit::Fallback }
            });
            if !matches!(hit, ScopedHit::Fallback) { return hit; }
        }
        if let Some(found) = self.lookup_foreign_source_newtype(src, orig) {
            return ScopedHit::Found(found);
        }
        if self.has_foreign_declared_type(src, orig) || self.has_pkg_scoped_index() {
            return ScopedHit::Blocked;
        }
        ScopedHit::Fallback
    }

    fn resolve_foreign_source_alias_hit(&self, src: &str, orig: &str) -> ScopedHit<&str> {
        if let Some(exact) = self.lookup_pkg_alias_by_id(src, orig) {
            return ScopedHit::Found(exact);
        }
        if let Some((root, sub_stem)) = extract_foreign_subpath_stem(src) {
            let hit = self.resolve_pkg_stem_alias(root, &sub_stem, orig).or_else(|| {
                if self.is_root_dotted_subpath(src) { self.resolve_pkg_stem_alias("<root>", &sub_stem, orig) } else { ScopedHit::Fallback }
            });
            if !matches!(hit, ScopedHit::Fallback) { return hit; }
        }
        if let Some(found) = self.lookup_foreign_source_alias(src, orig) {
            return ScopedHit::Found(found);
        }
        if self.has_foreign_declared_type(src, orig) || self.has_pkg_scoped_index() {
            return ScopedHit::Blocked;
        }
        ScopedHit::Fallback
    }

    fn resolve_own_pkg_alias(&self, orig: &str) -> ScopedHit<&str> {
        let Some(own_pkg) = self.current_pkg.as_deref() else {
            return ScopedHit::Fallback;
        };
        if let Some(scoped) = self.lookup_pkg_alias_by_id(own_pkg, orig) {
            return ScopedHit::Found(scoped);
        }
        if self.has_pkg_declared_type(own_pkg, orig) {
            return ScopedHit::Blocked;
        }
        ScopedHit::Fallback
    }

    fn lookup_wildcard_alias(&self, orig: &str) -> Option<&str> {
        self.wildcard_import_sources.iter().find_map(|wsrc| {
            match self.resolve_foreign_source_alias_hit(wsrc, orig) {
                ScopedHit::Found(v) => Some(v),
                ScopedHit::Blocked | ScopedHit::Fallback => None,
            }
        })
    }

    pub(super) fn lookup_foreign_source_newtype(
        &self,
        src: &str,
        short: &str,
    ) -> Option<&NewtypeFacts> {
        if let Some(exact) = self.lookup_pkg_newtype_by_id(src, short) {
            return Some(exact);
        }
        let root = extract_foreign_pkg_root(src)?;
        self.lookup_pkg_newtype_by_id(root, short)
    }

    pub(super) fn lookup_pkg_newtype_by_id(&self, pkg_id: &str, short: &str) -> Option<&NewtypeFacts> {
        self.pkg_newtypes
            .get(&(pkg_id.to_string(), short.to_string()))
            .or_else(|| self.pkg_newtypes.get(&(pkg_id.replace('_', "-"), short.to_string())))
    }

    pub(super) fn lookup_foreign_source_alias(&self, src: &str, orig: &str) -> Option<&str> {
        self.lookup_pkg_alias_by_id(src, orig)
            .or_else(|| self.lookup_pkg_alias_by_id(extract_foreign_pkg_root(src)?, orig))
    }

    pub(super) fn lookup_pkg_alias_by_id(&self, pkg_id: &str, orig: &str) -> Option<&str> {
        self.pkg_type_aliases
            .get(&(pkg_id.to_string(), orig.to_string()))
            .or_else(|| self.pkg_type_aliases.get(&(pkg_id.replace('_', "-"), orig.to_string())))
            .map(String::as_str)
    }

    fn is_concrete_local_type(&self, short: &str) -> bool {
        self.local_declared_types.contains(short)
            || self.local_newtypes.get(short).is_some_and(|nf| !nf.is_type_alias())
    }

    fn is_stem_concrete_type(&self, stem: &str, orig: &str, check_no_newtype: bool) -> bool {
        let key = (stem.to_string(), orig.to_string());
        let absent = if check_no_newtype { !self.pkg_newtypes.contains_key(&key) } else { !self.pkg_type_aliases.contains_key(&key) };
        absent && (self.pkg_type_fields.contains_key(&key) || self.pkg_declared_types.get(stem).is_some_and(|s| s.contains(orig)))
    }

    fn has_pkg_declared_type(&self, pkg_id: &str, name: &str) -> bool {
        let norm = pkg_id.replace('_', "-");
        self.pkg_declared_types.get(pkg_id).is_some_and(|s| s.contains(name))
            || self.pkg_declared_types.get(&norm).is_some_and(|s| s.contains(name))
            || self.pkg_type_fields.contains_key(&(pkg_id.to_string(), name.to_string()))
            || self.pkg_type_fields.contains_key(&(norm, name.to_string()))
    }
}
