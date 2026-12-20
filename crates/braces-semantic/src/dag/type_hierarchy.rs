use std::collections::{HashSet, VecDeque};

use braces_ir::{FileSemanticFacts, ImportSymbolBinding, SymbolKind};

use crate::dag::{norm_pkg, pkg_can_reach};

use super::symbol_graph::{SymId, SymbolGraph};

const MAX_SUBTYPE_HOPS: usize = 16;
const MAX_SUPERTYPE_HOPS: usize = 8;

pub(super) struct PolyCallHit<'a> {
    pub base_owner: &'a str,
    pub base_ids: Vec<SymId>,
    pub method: &'a str,
}

impl<'a> SymbolGraph<'a> {
    pub(super) fn index_file_supertypes(&mut self, f: &'a FileSemanticFacts) {
        for (sub, bases) in &f.type_supertypes {
            let sub_s = sub.as_str();
            for base in bases {
                let base_s = base.as_str();
                push_unique(&mut self.supertypes_of, sub_s, base_s);
                push_unique(&mut self.subtypes_of, base_s, sub_s);
            }
        }
    }

    pub(super) fn resolve_polymorphic_owner(
        &self,
        file: &'a FileSemanticFacts,
        owner_raw: &'a str,
    ) -> Option<(&'a str, Vec<SymId>)> {
        let owner_leaf = owner_raw.rsplit([':', '.']).next().unwrap_or(owner_raw).trim();
        if owner_leaf.is_empty() {
            return None;
        }
        let owner = self.resolve_alias_name(file, owner_leaf);
        let base_key = self
            .repo_traits
            .get(owner)
            .copied()
            .or_else(|| self.subtypes_of.get_key_value(owner).map(|(&k, _)| k))?;
        let base_ids: Vec<SymId> = self
            .resolve_unqualified_ident(file, owner_leaf)
            .into_iter()
            .filter(|&id| {
                matches!(
                    self.symbols[id].kind,
                    SymbolKind::TraitOrInterface | SymbolKind::Type
                )
            })
            .collect();
        Some((base_key, base_ids))
    }

    pub(super) fn resolve_polymorphic_call(
        &self,
        file: &'a FileSemanticFacts,
        qref: &'a str,
    ) -> Option<PolyCallHit<'a>> {
        let (owner_raw, member) = qref.rsplit_once("::").or_else(|| qref.rsplit_once('.'))?;
        let method = member.trim();
        if method.is_empty() || method == "*" {
            return None;
        }
        let (base_owner, base_ids) = self.resolve_polymorphic_owner(file, owner_raw)?;
        Some(PolyCallHit { base_owner, base_ids, method })
    }

    pub(super) fn collect_polymorphic_method_targets(
        &self,
        base_pkg: &str,
        base_owner: &str,
        method_name: &str,
        live_types: &HashSet<(&str, &str)>,
    ) -> Vec<SymId> {
        let mut out = Vec::new();
        if self.repo_traits.contains(base_owner) {
            self.collect_structural_trait_targets(
                base_pkg,
                base_owner,
                method_name,
                live_types,
                &mut out,
            );
        }
        if self.subtypes_of.contains_key(base_owner) {
            self.collect_subclass_targets(base_pkg, base_owner, method_name, live_types, &mut out);
        }
        out
    }

    fn collect_structural_trait_targets(
        &self,
        base_pkg: &str,
        base_owner: &str,
        method_name: &str,
        live_types: &HashSet<(&str, &str)>,
        out: &mut Vec<SymId>,
    ) {
        if let Some(decl_ids) = self.by_owner_and_member.get(&(base_owner, method_name)) {
            out.extend(decl_ids.iter().copied());
        }
        let Some(cands) = self.by_method_name.get(method_name) else {
            return;
        };
        let required = self.trait_required_methods.get(base_owner);
        for &cand_id in cands {
            let cand_pkg = self.sym_norm_pkgs[cand_id].as_str();
            let linked = pkg_can_reach(base_pkg, cand_pkg, self.pkg_reach)
                || pkg_can_reach(cand_pkg, base_pkg, self.pkg_reach);
            let Some(owner) = self.symbols[cand_id].owner_type.as_deref() else {
                continue;
            };
            let live_owner = live_types.contains(&(cand_pkg, owner));
            let satisfies_shape = required.is_none_or(|req| {
                req.is_empty()
                    || self
                        .type_defined_methods
                        .get(&(cand_pkg.to_string(), owner))
                        .is_some_and(|defined| req.is_subset(defined))
            });
            if linked && live_owner && satisfies_shape {
                out.push(cand_id);
            }
        }
    }

    fn collect_subclass_targets(
        &self,
        base_pkg: &str,
        base_owner: &str,
        method_name: &str,
        live_types: &HashSet<(&str, &str)>,
        out: &mut Vec<SymId>,
    ) {
        for sub in collect_transitive_rel(&self.subtypes_of, base_owner, MAX_SUBTYPE_HOPS) {
            let Some(ids) = self.by_owner_and_member.get(&(sub, method_name)) else {
                continue;
            };
            for &cand_id in ids {
                let cand_pkg = self.sym_norm_pkgs[cand_id].as_str();
                let linked = pkg_can_reach(base_pkg, cand_pkg, self.pkg_reach)
                    || pkg_can_reach(cand_pkg, base_pkg, self.pkg_reach);
                if linked && live_types.contains(&(cand_pkg, sub)) {
                    out.push(cand_id);
                }
            }
        }
    }

    pub(super) fn resolve_supertype_member_refs(
        &self,
        src_pkg: &str,
        owner: &str,
        member: &str,
        out: &mut Vec<SymId>,
    ) {
        for super_ty in collect_transitive_rel(&self.supertypes_of, owner, MAX_SUPERTYPE_HOPS) {
            let Some(ids) = self.by_owner_and_member.get(&(super_ty, member)) else {
                continue;
            };
            for &id in ids {
                let dst_pkg = &self.sym_norm_pkgs[id];
                if !pkg_can_reach(src_pkg, dst_pkg, self.pkg_reach) {
                    continue;
                }
                out.push(id);
                if let Some(owner_ids) = self.by_pkg_and_name.get(&(dst_pkg.clone(), super_ty)) {
                    out.extend(owner_ids.iter().copied());
                }
            }
        }
    }

    pub(super) fn resolve_static_wildcard_members(
        &self,
        src_pkg: &str,
        b: &ImportSymbolBinding,
        ident: &str,
        out: &mut Vec<SymId>,
    ) {
        let Some(owner) = binding_owner_hint(b) else {
            return;
        };
        let dst_pkg = norm_pkg(&b.target_package);
        if !pkg_can_reach(src_pkg, &dst_pkg, self.pkg_reach) {
            return;
        }
        if let Some(ids) = self.by_owner_and_member.get(&(owner, ident)) {
            out.extend(
                ids.iter()
                    .copied()
                    .filter(|&id| self.sym_norm_pkgs[id] == dst_pkg && self.symbols[id].is_public),
            );
        }
    }

    pub(super) fn enclosing_owner_type_ids(&self, id: SymId) -> Vec<SymId> {
        let Some(owner) = self.symbols[id].owner_type.as_deref() else {
            return Vec::new();
        };
        let pkg = self.sym_norm_pkgs[id].clone();
        self.by_pkg_and_name
            .get(&(pkg, owner))
            .map(|ids| {
                ids.iter()
                    .copied()
                    .filter(|&oid| {
                        matches!(
                            self.symbols[oid].kind,
                            SymbolKind::Type | SymbolKind::TraitOrInterface
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(super) fn implicit_runtime_method_ids(&self, pkg: &str, owner: &str) -> Vec<SymId> {
        let mut out = Vec::new();
        for (id, sym) in self.symbols.iter().enumerate() {
            if sym.kind != SymbolKind::Method
                || sym.owner_type.as_deref() != Some(owner)
                || self.sym_norm_pkgs[id] != pkg
            {
                continue;
            }
            let lang = self
                .files_by_path
                .get(sym.file_path.as_str())
                .map_or("", |f| f.language.as_str());
            if is_implicit_runtime_method(lang, &sym.name) {
                out.push(id);
            }
        }
        out
    }

    pub(super) fn owner_method_ids(&self, pkg: &str, owner: &str, method: &str) -> Vec<SymId> {
        self.by_owner_and_member
            .get(&(owner, method))
            .map(|ids| {
                ids.iter()
                    .copied()
                    .filter(|&id| self.sym_norm_pkgs[id] == pkg)
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(super) fn is_external_jvm_override(&self, owner: &str, method: &str) -> bool {
        if is_jvm_root_object_method(method) {
            return true;
        }
        !collect_transitive_rel(&self.supertypes_of, owner, MAX_SUPERTYPE_HOPS)
            .into_iter()
            .any(|sup| self.by_owner_and_member.contains_key(&(sup, method)))
    }
}

pub(super) fn is_jvm_root_object_method(name: &str) -> bool {
    matches!(name, "toString" | "equals" | "hashCode" | "clone" | "finalize")
}

fn is_implicit_runtime_method(lang: &str, name: &str) -> bool {
    match lang {
        "java" | "kotlin" => is_jvm_root_object_method(name),
        "go" => matches!(
            name,
            "String"
                | "Error"
                | "GoString"
                | "MarshalJSON"
                | "UnmarshalJSON"
                | "MarshalText"
                | "UnmarshalText"
                | "MarshalBinary"
                | "UnmarshalBinary"
                | "Scan"
                | "Value"
        ),
        "python" => name.starts_with("__") && name.ends_with("__"),
        _ => false,
    }
}

pub(super) fn binding_owner_hint(b: &ImportSymbolBinding) -> Option<&str> {
    let mut segs = b.target_segments.as_slice();
    if let Some(last) = segs.last()
        && (last == "*" || last == &b.exported_name)
        && segs.len() >= 2
    {
        segs = &segs[..segs.len() - 1];
    }
    if segs.last().is_some_and(|s| s == "Companion") && segs.len() >= 2 {
        segs = &segs[..segs.len() - 1];
    }
    segs.last().map(String::as_str).filter(|&s| s != "*")
}

struct BfsRelAcc<'a> {
    visited: HashSet<&'a str>,
    queue: VecDeque<(&'a str, usize)>,
    out: Vec<&'a str>,
}

fn enqueue_neighbors<'a>(
    adj: &std::collections::HashMap<&'a str, Vec<&'a str>>,
    key: &str,
    next_depth: usize,
    acc: &mut BfsRelAcc<'a>,
) {
    let Some(nexts) = adj.get(key) else {
        return;
    };
    for &n in nexts {
        if acc.visited.insert(n) {
            acc.out.push(n);
            acc.queue.push_back((n, next_depth));
        }
    }
}

fn collect_transitive_rel<'a>(
    adj: &std::collections::HashMap<&'a str, Vec<&'a str>>,
    start: &str,
    max_hops: usize,
) -> Vec<&'a str> {
    let mut acc = BfsRelAcc {
        visited: HashSet::new(),
        queue: VecDeque::new(),
        out: Vec::new(),
    };
    enqueue_neighbors(adj, start, 1, &mut acc);
    while let Some((cur, depth)) = acc.queue.pop_front() {
        if depth < max_hops {
            enqueue_neighbors(adj, cur, depth + 1, &mut acc);
        }
    }
    acc.out
}

fn push_unique<'a>(
    map: &mut std::collections::HashMap<&'a str, Vec<&'a str>>,
    key: &'a str,
    val: &'a str,
) {
    let entry = map.entry(key).or_default();
    if !entry.contains(&val) {
        entry.push(val);
    }
}
