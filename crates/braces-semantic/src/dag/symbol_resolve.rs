use std::path::Path;

use braces_ir::{FileSemanticFacts, ImportSymbolBinding, SymbolDef, SymbolKind};

use crate::dag::{norm_pkg, pkg_can_reach};

use super::symbol_graph::{SymId, SymbolGraph};
use super::type_hierarchy::binding_owner_hint;

struct QualifiedPair<'a> {
    head: &'a str,
    member: &'a str,
}

impl<'a> SymbolGraph<'a> {
    pub(super) fn resolve_unqualified_ident(
        &self,
        file: &FileSemanticFacts,
        ident: &str,
    ) -> Vec<SymId> {
        let src_pkg = self.file_pkg(file);
        let mut out = Vec::new();
        if let Some(ids) = self.by_pkg_and_name.get(&(src_pkg.to_string(), ident)) {
            out.extend(ids.iter().copied());
        }
        if let Some(bindings) = self.bindings_by_local.get(&(file.file_path.as_str(), ident)) {
            for b in bindings {
                self.resolve_exact_binding(src_pkg, b, &mut out);
            }
        }
        if let Some(wildcards) = self.wildcard_bindings.get(file.file_path.as_str()) {
            for b in wildcards {
                self.resolve_wildcard_binding(src_pkg, b, ident, &mut out);
            }
        }
        if file.import_bindings.is_empty() && file.scoped_refs.is_empty() {
            self.resolve_legacy_cross_pkg_ident(src_pkg, ident, &mut out);
        }
        out
    }

    fn resolve_exact_binding(&self, src_pkg: &str, b: &ImportSymbolBinding, out: &mut Vec<SymId>) {
        if b.exported_name == "*" {
            return;
        }
        let dst_pkg = if b.target_package.is_empty() {
            src_pkg.to_string()
        } else {
            norm_pkg(&b.target_package)
        };
        if !pkg_can_reach(src_pkg, &dst_pkg, self.pkg_reach) {
            return;
        }
        if let Some(ids) = self
            .by_pkg_and_name
            .get(&(dst_pkg.clone(), b.exported_name.as_str()))
        {
            if b.exported_name == "default" {
                let stem_hint = b.target_segments.last().map(String::as_str);
                out.extend(self.disambiguate_default_ids(ids, &dst_pkg, stem_hint));
            } else {
                out.extend(ids.iter().copied());
            }
        }
        if let Some(owner) = binding_owner_hint(b)
            && let Some(ids) = self
                .by_owner_and_member
                .get(&(owner, b.exported_name.as_str()))
        {
            out.extend(
                ids.iter()
                    .copied()
                    .filter(|&id| self.sym_norm_pkgs[id] == dst_pkg),
            );
        }
    }

    fn resolve_wildcard_binding(
        &self,
        src_pkg: &str,
        b: &ImportSymbolBinding,
        ident: &str,
        out: &mut Vec<SymId>,
    ) {
        let dst_pkg = norm_pkg(&b.target_package);
        if pkg_can_reach(src_pkg, &dst_pkg, self.pkg_reach)
            && let Some(ids) = self.by_pkg_and_name.get(&(dst_pkg, ident))
        {
            out.extend(ids.iter().copied().filter(|&id| self.symbols[id].is_public));
        }
        self.resolve_static_wildcard_members(src_pkg, b, ident, out);
    }

    fn resolve_legacy_cross_pkg_ident(&self, src_pkg: &str, ident: &str, out: &mut Vec<SymId>) {
        for ((pkg, name), ids) in &self.by_pkg_and_name {
            if *name == ident && pkg != src_pkg && pkg_can_reach(src_pkg, pkg, self.pkg_reach) {
                out.extend(ids.iter().copied());
            }
        }
    }

    pub(super) fn resolve_qualified_ref(&self, file: &FileSemanticFacts, qref: &str) -> Vec<SymId> {
        let src_pkg = self.file_pkg(file);
        if let Some(owner_raw) = qref.strip_suffix("::*") {
            return self.resolve_enum_wildcard(src_pkg, self.resolve_alias_name(file, owner_raw));
        }
        if let Some(member) = qref.strip_prefix("::") {
            return self.resolve_unqualified_ident(file, member);
        }
        let Some((head, member)) = split_qualified_pair(qref) else {
            return Vec::new();
        };
        let pair = QualifiedPair { head, member };
        let mut out = Vec::new();
        self.resolve_pkg_qualified_member(file, src_pkg, &pair, &mut out);
        self.resolve_owner_member_ref(file, src_pkg, &pair, &mut out);
        if head.chars().next().is_some_and(char::is_uppercase) {
            out.extend(self.resolve_unqualified_ident(file, head));
        }
        out
    }

    fn resolve_pkg_qualified_member(
        &self,
        file: &FileSemanticFacts,
        src_pkg: &str,
        pair: &QualifiedPair<'_>,
        out: &mut Vec<SymId>,
    ) {
        if let Some(bindings) = self.bindings_by_local.get(&(file.file_path.as_str(), pair.head)) {
            for b in bindings {
                self.resolve_binding_namespace_member(src_pkg, b, pair.member, out);
            }
        }
        let norm_head = norm_pkg(pair.head);
        if self.known_pkgs.contains(&norm_head)
            && pkg_can_reach(src_pkg, &norm_head, self.pkg_reach)
            && let Some(ids) = self.by_pkg_and_name.get(&(norm_head, pair.member))
        {
            out.extend(ids.iter().copied());
        }
    }

    fn resolve_binding_namespace_member(
        &self,
        src_pkg: &str,
        b: &ImportSymbolBinding,
        member: &str,
        out: &mut Vec<SymId>,
    ) {
        let ns_pkg = if b.target_package.is_empty() {
            src_pkg.to_string()
        } else {
            norm_pkg(&b.target_package)
        };
        if !pkg_can_reach(src_pkg, &ns_pkg, self.pkg_reach) {
            return;
        }
        let Some(ids) = self.by_pkg_and_name.get(&(ns_pkg, member)) else {
            return;
        };
        if b.exported_name == "*" {
            let hint = b.target_segments.last().map(String::as_str);
            out.extend(self.disambiguate_by_stem(ids, hint));
        } else if !b.exported_name.is_empty() {
            for &id in ids {
                if path_matches_stem(&self.symbols[id].file_path, &b.exported_name) {
                    out.push(id);
                }
            }
        }
    }

    fn resolve_owner_member_ref(
        &self,
        file: &FileSemanticFacts,
        src_pkg: &str,
        pair: &QualifiedPair<'_>,
        out: &mut Vec<SymId>,
    ) {
        let resolved_owner = self.resolve_alias_name(file, pair.head);
        if let Some(ids) = self.by_owner_and_member.get(&(resolved_owner, pair.member)) {
            for &id in ids {
                let dst_pkg = &self.sym_norm_pkgs[id];
                if !pkg_can_reach(src_pkg, dst_pkg, self.pkg_reach) { continue; }
                out.push(id);
                if let Some(owner_ids) = self.by_pkg_and_name.get(&(dst_pkg.clone(), resolved_owner)) {
                    out.extend(owner_ids.iter().copied());
                }
            }
        }
        self.resolve_supertype_member_refs(src_pkg, resolved_owner, pair.member, out);
    }

    pub(super) fn resolve_reexport_target(&self, sym: &SymbolDef) -> Vec<SymId> {
        let Some(raw) = sym.reexport_target.as_deref() else {
            return Vec::new();
        };
        if let Some(local_sym) = raw.strip_prefix("self::") {
            return self.resolve_self_file_reexport(sym, local_sym);
        }
        if sym.name == "*" {
            return self.resolve_wildcard_reexport_target(sym, raw);
        }
        if let Some(mod_spec) = raw.strip_suffix("::*") {
            return self.resolve_wildcard_reexport_target(sym, mod_spec);
        }
        self.resolve_named_reexport_target(sym, raw)
    }

    fn resolve_self_file_reexport(&self, sym: &SymbolDef, local_sym: &str) -> Vec<SymId> {
        let src_pkg = norm_pkg(&sym.package);
        let Some(ids) = self.by_pkg_and_name.get(&(src_pkg, local_sym)) else {
            return Vec::new();
        };
        ids.iter()
            .copied()
            .filter(|&id| {
                self.symbols[id].file_path == sym.file_path
                    && self.symbols[id].kind != SymbolKind::Reexport
            })
            .collect()
    }

    fn resolve_named_reexport_target(&self, sym: &SymbolDef, raw: &str) -> Vec<SymId> {
        let src_pkg = norm_pkg(&sym.package);
        let (segments, leaf) = parse_reexport_segments(raw);
        if leaf.is_empty() {
            return Vec::new();
        }
        let stem_hint = segments
            .len()
            .checked_sub(2)
            .and_then(|idx| segments.get(idx))
            .map(String::as_str);

        let mut out = Vec::new();
        if let Some(first) = segments.first().map(|s| norm_pkg(s))
            && first != src_pkg
            && self.known_pkgs.contains(&first)
            && pkg_can_reach(&src_pkg, &first, self.pkg_reach)
            && let Some(ids) = self.by_pkg_and_name.get(&(first, leaf.as_str()))
        {
            out.extend(self.disambiguate_by_stem(ids, stem_hint));
        }
        if let Some(file) = self.files_by_path.get(sym.file_path.as_str()) {
            for edge in file.imports.iter().filter(|e| e.line == sym.line) {
                let dst = norm_pkg(&edge.target_package);
                if let Some(ids) = self.by_pkg_and_name.get(&(dst, leaf.as_str())) {
                    out.extend(self.disambiguate_by_stem(ids, stem_hint));
                }
            }
        }
        if out.is_empty()
            && let Some(ids) = self.by_pkg_and_name.get(&(src_pkg, leaf.as_str()))
        {
            out.extend(self.disambiguate_by_stem(ids, stem_hint));
        }
        out
    }

    fn disambiguate_default_ids(
        &self,
        ids: &[SymId],
        dst_pkg: &str,
        stem_hint: Option<&str>,
    ) -> Vec<SymId> {
        if stem_hint.is_some() {
            return self.disambiguate_by_stem(ids, stem_hint);
        }
        ids.iter()
            .copied()
            .filter(|&id| is_pkg_root_barrel_path(&self.symbols[id].file_path, dst_pkg))
            .collect()
    }

    fn disambiguate_by_stem(&self, ids: &[SymId], stem_hint: Option<&str>) -> Vec<SymId> {
        let Some(hint) = stem_hint
            .map(strip_js_ts_ext)
            .filter(|s| !s.is_empty() && !matches!(*s, "." | ".."))
        else {
            return ids.to_vec();
        };
        let is_default_set =
            !ids.is_empty() && ids.iter().all(|&id| self.symbols[id].name == "default");
        if ids.len() <= 1 && !is_default_set {
            return ids.to_vec();
        }
        let filtered: Vec<SymId> = ids
            .iter()
            .copied()
            .filter(|&id| path_matches_stem(&self.symbols[id].file_path, hint))
            .collect();
        if filtered.is_empty() && !is_default_set {
            ids.to_vec()
        } else {
            filtered
        }
    }

    pub(super) fn resolve_alias_name<'b>(
        &'a self,
        file: &FileSemanticFacts,
        local: &'b str,
    ) -> &'b str
    where
        'a: 'b,
    {
        self.bindings_by_local
            .get(&(file.file_path.as_str(), local))
            .and_then(|list| list.iter().find(|b| b.exported_name != "*"))
            .map_or(local, |b| b.exported_name.as_str())
    }

    pub(super) fn resolve_enum_wildcard(&self, src_pkg: &str, owner: &str) -> Vec<SymId> {
        self.symbols
            .iter()
            .enumerate()
            .filter(|(id, s)| {
                s.kind == SymbolKind::EnumVariant
                    && s.owner_type.as_deref() == Some(owner)
                    && pkg_can_reach(src_pkg, &self.sym_norm_pkgs[*id], self.pkg_reach)
            })
            .map(|(id, _)| id)
            .collect()
    }
}

pub(super) fn is_pkg_root_barrel_path(file_path: &str, dst_pkg: &str) -> bool {
    let norm = file_path.replace('\\', "/");
    let segs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    let pkg_tail = dst_pkg.rsplit('/').next().unwrap_or(dst_pkg);
    let (norm_dst, norm_tail) = (norm_pkg(dst_pkg), norm_pkg(pkg_tail));
    let has_pkg = !dst_pkg.is_empty() && dst_pkg != "<root>";
    let mut rel = segs.as_slice();
    if has_pkg
        && let Some(pos) = segs.iter().rposition(|s| {
            let ns = norm_pkg(s);
            ns == norm_dst || ns == norm_tail
        })
        && pos + 1 < segs.len()
    {
        rel = &segs[pos + 1..];
    }
    if rel.len() >= 2 && matches!(rel[0], "src" | "lib") {
        rel = &rel[1..];
    }
    let [file] = rel else { return false };
    let stem = Path::new(file).file_stem().and_then(|s| s.to_str()).unwrap_or("");
    matches!(stem, "index" | "mod" | "lib" | "__init__" | "main")
        || (has_pkg && !stem.is_empty() && norm_pkg(stem) == norm_tail)
}

pub(super) fn strip_js_ts_ext(raw: &str) -> &str {
    for ext in [
        ".d.ts", ".d.mts", ".d.cts", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts",
    ] {
        if let Some(stem) = raw.strip_suffix(ext)
            && !stem.is_empty()
        {
            return stem;
        }
    }
    raw
}

fn parse_reexport_segments(raw: &str) -> (Vec<String>, String) {
    let trimmed = raw
        .trim()
        .trim_start_matches("crate::")
        .trim_start_matches("self::")
        .trim_start_matches("super::");
    let has_slash = trimmed.contains('/');
    let segments: Vec<String> = trimmed
        .split("::")
        .flat_map(|part| part.split('/'))
        .flat_map(|seg| {
            let s = seg.trim();
            let clean = strip_js_ts_ext(s);
            if has_slash || clean != s {
                vec![clean]
            } else {
                clean.split('.').collect()
            }
        })
        .map(str::trim)
        .filter(|s| !s.is_empty() && !matches!(*s, "." | ".." | "index" | "mod"))
        .map(ToString::to_string)
        .collect();
    let leaf = segments.last().cloned().unwrap_or_default();
    (segments, leaf)
}

fn path_matches_stem(file_path: &str, hint: &str) -> bool {
    let clean_hint = strip_js_ts_ext(hint.trim());
    let norm = file_path.replace('\\', "/");
    let path = Path::new(&norm);
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if stem == clean_hint {
        return true;
    }
    if matches!(stem, "mod" | "index" | "__init__")
        && let Some(parent) = path.parent().and_then(|p| p.file_name()).and_then(|s| s.to_str())
    {
        return parent == clean_hint;
    }
    false
}

fn split_qualified_pair(qref: &str) -> Option<(&str, &str)> {
    if let Some((h, m)) = qref.split_once("::") {
        return (!h.is_empty() && !m.is_empty()).then_some((h, m));
    }
    if let Some((h, m)) = qref.split_once('.') {
        return (!h.is_empty() && !m.is_empty()).then_some((h, m));
    }
    None
}
