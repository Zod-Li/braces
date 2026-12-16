use std::collections::{BTreeMap, BTreeSet, HashMap};

use braces_ir::{CallerOwnerKind, DiagnosticFinding, FileSemanticFacts, SymbolDef, SymbolKind};
use globset::GlobSet;

use crate::dag::{norm_pkg, normalize_rel_path};

use super::dead_report::{
    detect_cross_file_dead_symbols, make_dead_private_symbol_finding, make_dead_symbol_finding,
};
use super::deprecated_hygiene::detect_deprecated_legacy_hygiene;
use super::rta::compute_live_symbols;
use super::symbol_graph::SymbolGraph;

pub(crate) fn detect_unreachable_symbols(
    facts: &[&FileSemanticFacts],
    ep_globs: &GlobSet,
    lib_root_globs: &GlobSet,
    pkg_reach: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<DiagnosticFinding> {
    let has_seeds = has_entrypoint_or_library_seeds(facts, ep_globs, lib_root_globs);
    let mut findings = if has_seeds {
        detect_rta_unreachable(facts, ep_globs, lib_root_globs, pkg_reach)
    } else {
        let mut out = detect_cross_file_dead_symbols(facts);
        out.extend(detect_dead_private_symbols(facts));
        out
    };
    findings.extend(detect_deprecated_legacy_hygiene(facts, pkg_reach));
    findings
}

fn has_entrypoint_or_library_seeds(
    facts: &[&FileSemanticFacts],
    ep_globs: &GlobSet,
    lib_root_globs: &GlobSet,
) -> bool {
    facts.iter().any(|f| {
        let norm = normalize_rel_path(&f.file_path);
        ep_globs.is_match(&norm)
            || lib_root_globs.is_match(&norm)
            || f.symbols.iter().any(|s| s.is_entrypoint)
    })
}

fn detect_rta_unreachable(
    facts: &[&FileSemanticFacts],
    ep_globs: &GlobSet,
    lib_root_globs: &GlobSet,
    pkg_reach: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<DiagnosticFinding> {
    let graph = SymbolGraph::build(facts, pkg_reach);
    let live_syms = compute_live_symbols(&graph, ep_globs, lib_root_globs);
    let mut out = Vec::new();
    for (id, sym) in graph.symbols.iter().enumerate() {
        if live_syms.get(id).copied().unwrap_or(false) {
            continue;
        }
        if sym.is_public {
            if !is_entrypoint_exempt(sym, ep_globs, lib_root_globs) {
                out.push(make_dead_symbol_finding(sym));
            }
        } else if !is_private_exempt(sym) {
            out.push(make_dead_private_symbol_finding(sym));
        }
    }
    out
}

fn is_entrypoint_exempt(sym: &SymbolDef, ep_globs: &GlobSet, lib_root_globs: &GlobSet) -> bool {
    let norm = normalize_rel_path(&sym.file_path);
    !sym.is_public
        || sym.is_entrypoint
        || sym.kind == SymbolKind::ExternalEnumVariant
        || (sym.kind == SymbolKind::Reexport && matches!(sym.name.as_str(), "*" | "default"))
        || (sym.is_in_seam && matches!(sym.kind, SymbolKind::EnumVariant | SymbolKind::Method))
        || ep_globs.is_match(&norm)
        || lib_root_globs.is_match(&norm)
}

#[derive(Clone, Copy)]
enum RefSites<'a> {
    Single(&'a str, Option<&'a CallerOwnerKind>),
    Multiple,
}

#[derive(Default)]
struct PkgRefIndex<'a> {
    idents: HashMap<&'a str, RefSites<'a>>,
    col_names: HashMap<&'a str, RefSites<'a>>,
    dot_names: HashMap<&'a str, RefSites<'a>>,
    owner_members: HashMap<(&'a str, &'a str), RefSites<'a>>,
    unresolved: HashMap<&'a str, RefSites<'a>>,
}

impl<'a> PkgRefIndex<'a> {
    fn index_file(&mut self, f: &'a FileSemanticFacts) {
        let path = f.file_path.as_str();
        if f.scoped_refs.is_empty() {
            for id in &f.referenced_identifiers {
                record_site(&mut self.idents, id.as_str(), path, None);
            }
            for q in &f.qualified_references {
                self.record_qualified(q.as_str(), path, None);
            }
            return;
        }
        for sr in &f.scoped_refs {
            let caller = Some(&sr.caller);
            for id in &sr.identifiers {
                record_site(&mut self.idents, id.as_str(), path, caller);
            }
            for q in &sr.qualified {
                self.record_qualified(q.as_str(), path, caller);
            }
            for um in &sr.unresolved_methods {
                let bare = um.rsplit('?').next().unwrap_or(um.as_str());
                record_site(&mut self.unresolved, bare, path, caller);
            }
        }
    }

    fn record_qualified(
        &mut self,
        q: &'a str,
        path: &'a str,
        caller: Option<&'a CallerOwnerKind>,
    ) {
        if let Some(m) = q.strip_prefix("::") {
            record_site(&mut self.col_names, m, path, caller);
        } else if let Some(m) = q.strip_prefix('.') {
            record_site(&mut self.dot_names, m, path, caller);
        } else if let Some((o, m)) = q.split_once("::").or_else(|| q.split_once('.')) {
            record_site(&mut self.owner_members, (o, m), path, caller);
        }
    }

    fn is_private_used(&self, sym: &SymbolDef) -> bool {
        let name = sym.name.as_str();
        if sym.kind == SymbolKind::Method {
            let own_hit = sym.owner_type.as_deref().is_some_and(|owner| {
                site_used_by_other(self.owner_members.get(&(owner, name)), sym)
            });
            return own_hit
                || site_used_by_other(self.unresolved.get(name), sym)
                || site_used_by_other(self.dot_names.get(name), sym)
                || site_used_by_other(self.col_names.get(name), sym);
        }
        site_used_by_other(self.idents.get(name), sym)
            || site_used_by_other(self.col_names.get(name), sym)
    }
}

fn record_site<'a, K: Eq + std::hash::Hash>(
    map: &mut HashMap<K, RefSites<'a>>,
    key: K,
    file: &'a str,
    caller: Option<&'a CallerOwnerKind>,
) {
    match map.get_mut(&key) {
        None => {
            map.insert(key, RefSites::Single(file, caller));
        }
        Some(RefSites::Single(pf, pc)) if *pf != file || *pc != caller => {
            map.insert(key, RefSites::Multiple);
        }
        _ => {}
    }
}

fn site_used_by_other(entry: Option<&RefSites<'_>>, sym: &SymbolDef) -> bool {
    match entry {
        None => false,
        Some(RefSites::Multiple | RefSites::Single(_, None)) => true,
        Some(RefSites::Single(file, Some(caller))) => {
            *file != sym.file_path.as_str() || !is_self_caller(sym, caller)
        }
    }
}

fn detect_dead_private_symbols(facts: &[&FileSemanticFacts]) -> Vec<DiagnosticFinding> {
    let mut pkg_indexes: HashMap<String, PkgRefIndex<'_>> = HashMap::new();
    for &f in facts {
        pkg_indexes
            .entry(norm_pkg(&f.package))
            .or_default()
            .index_file(f);
    }
    let mut out = Vec::new();
    for &f in facts {
        let pkg = norm_pkg(&f.package);
        let Some(idx) = pkg_indexes.get(&pkg) else {
            continue;
        };
        for sym in f.symbols.iter().filter(|s| !is_private_exempt(s)) {
            if !idx.is_private_used(sym) {
                out.push(make_dead_private_symbol_finding(sym));
            }
        }
    }
    out
}

fn is_private_exempt(sym: &SymbolDef) -> bool {
    sym.is_public
        || sym.is_entrypoint
        || matches!(
            sym.kind,
            SymbolKind::EnumVariant | SymbolKind::ExternalEnumVariant | SymbolKind::Reexport
        )
        || matches!(sym.name.as_str(), "main" | "init" | "constructor")
        || (sym.name.starts_with("__") && sym.name.ends_with("__"))
}

fn is_self_caller(sym: &SymbolDef, caller: &CallerOwnerKind) -> bool {
    match caller {
        CallerOwnerKind::Symbol(q) => q == &sym.qualname,
        CallerOwnerKind::InherentType(ty) => ty == &sym.name,
        CallerOwnerKind::TraitImpl { .. } => false,
    }
}
