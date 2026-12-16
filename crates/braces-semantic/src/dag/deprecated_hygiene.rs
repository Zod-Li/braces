use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use braces_ir::{
    CallerOwnerKind, DiagnosticFinding, FileSemanticFacts, ScopedCallerRefs, SymbolDef, SymbolKind,
};

use crate::dag::{norm_pkg, pkg_can_reach};

use super::dead_report::{make_dead_deprecated_finding, make_legacy_usage_finding};
use super::symbol_graph::{SymId, SymbolGraph};

pub(super) fn detect_deprecated_legacy_hygiene(
    facts: &[&FileSemanticFacts],
    pkg_reach: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<DiagnosticFinding> {
    let has_deprecated = facts
        .iter()
        .any(|f| f.symbols.iter().any(|sym| sym.deprecated_note.is_some()));
    if !has_deprecated {
        return Vec::new();
    }
    let graph = SymbolGraph::build(facts, pkg_reach);
    let reexports_of = build_reverse_reexport_map(&graph);
    let mut out = Vec::new();
    for (sym_id, &sym) in graph.symbols.iter().enumerate() {
        if sym.deprecated_note.is_none() {
            continue;
        }
        let callers = collect_deprecated_callers_with_reexports(
            sym_id,
            sym,
            &graph,
            &reexports_of,
            facts,
        );
        if callers.is_empty() {
            out.push(make_dead_deprecated_finding(sym));
        } else {
            for (caller_file, call_line) in callers {
                out.push(make_legacy_usage_finding(sym, caller_file, call_line));
            }
        }
    }
    out
}

fn build_reverse_reexport_map(graph: &SymbolGraph<'_>) -> HashMap<SymId, Vec<SymId>> {
    let mut rev: HashMap<SymId, Vec<SymId>> = HashMap::new();
    for (id, &sym) in graph.symbols.iter().enumerate() {
        if sym.kind == SymbolKind::Reexport {
            for target_id in graph.resolve_reexport_target(sym) {
                rev.entry(target_id).or_default().push(id);
            }
        }
    }
    rev
}

struct ProxyTarget<'a> {
    sym: &'a SymbolDef,
    force_default: bool,
}

fn collect_deprecated_callers_with_reexports<'a>(
    sym_id: SymId,
    sym: &SymbolDef,
    graph: &SymbolGraph<'a>,
    reexports_of: &HashMap<SymId, Vec<SymId>>,
    facts: &[&'a FileSemanticFacts],
) -> BTreeMap<&'a str, u32> {
    let (reexport_files, proxies) =
        collect_transitive_reexport_proxies(sym_id, sym, graph, reexports_of);
    let mut callers: BTreeMap<&'a str, u32> = BTreeMap::new();
    merge_caller_entries(
        &mut callers,
        find_symbol_caller_files(sym, false, facts, graph.pkg_reach, &reexport_files),
    );
    for proxy in proxies {
        merge_caller_entries(
            &mut callers,
            find_symbol_caller_files(
                proxy.sym,
                proxy.force_default,
                facts,
                graph.pkg_reach,
                &reexport_files,
            ),
        );
    }
    callers
}

fn collect_transitive_reexport_proxies<'a>(
    root_id: SymId,
    root_sym: &SymbolDef,
    graph: &SymbolGraph<'a>,
    reexports_of: &HashMap<SymId, Vec<SymId>>,
) -> (HashSet<&'a str>, Vec<ProxyTarget<'a>>) {
    let mut visited: HashSet<SymId> = HashSet::from([root_id]);
    let mut queue: VecDeque<SymId> = VecDeque::from([root_id]);
    let mut reexport_files = HashSet::new();
    let mut proxies = Vec::new();
    while let Some(cur) = queue.pop_front() {
        let Some(parents) = reexports_of.get(&cur) else {
            continue;
        };
        for &pid in parents {
            if !visited.insert(pid) {
                continue;
            }
            let psym = graph.symbols[pid];
            reexport_files.insert(psym.file_path.as_str());
            if psym.name == "default" && psym.file_path != root_sym.file_path {
                proxies.push(ProxyTarget {
                    sym: psym,
                    force_default: true,
                });
            } else if !matches!(psym.name.as_str(), "*" | "default") {
                proxies.push(ProxyTarget {
                    sym: psym,
                    force_default: false,
                });
            }
            queue.push_back(pid);
        }
    }
    (reexport_files, proxies)
}

fn merge_caller_entries<'a>(dst: &mut BTreeMap<&'a str, u32>, entries: Vec<(&'a str, u32)>) {
    for (file, line) in entries {
        dst.entry(file)
            .and_modify(|prev| *prev = (*prev).min(line))
            .or_insert(line);
    }
}

fn find_symbol_caller_files<'a>(
    sym: &SymbolDef,
    force_default: bool,
    facts: &[&'a FileSemanticFacts],
    pkg_reach: &BTreeMap<String, BTreeSet<String>>,
    reexport_files: &HashSet<&str>,
) -> Vec<(&'a str, u32)> {
    let default_target = format!("self::{}", sym.name);
    let is_default_export = force_default
        || facts.iter().any(|df| {
            df.file_path == sym.file_path
                && df.symbols.iter().any(|s| {
                    s.kind == SymbolKind::Reexport
                        && s.name == "default"
                        && s.reexport_target.as_deref() == Some(default_target.as_str())
                })
        });
    let mut callers = Vec::new();
    for &f in facts {
        if !pkg_can_reach(&f.package, &sym.package, pkg_reach) {
            continue;
        }
        let call_line = if f.file_path == sym.file_path {
            find_same_file_deprecated_caller_line(sym, f, is_default_export)
        } else if reexport_files.contains(f.file_path.as_str()) {
            find_barrel_scoped_caller_line(sym, f, is_default_export)
        } else {
            find_deprecated_reference_line(sym, f, is_default_export)
        };
        if let Some(line) = call_line {
            callers.push((f.file_path.as_str(), line));
        }
    }
    callers
}

fn find_barrel_scoped_caller_line(
    sym: &SymbolDef,
    f: &FileSemanticFacts,
    is_default_export: bool,
) -> Option<u32> {
    if f.scoped_refs.is_empty() {
        return None;
    }
    let keys = build_resolved_dep_keys(sym, f, is_default_export);
    let has_real_caller = f
        .scoped_refs
        .iter()
        .any(|sr| scoped_refs_match_symbol(sym, sr, &keys));
    has_real_caller.then(|| resolve_first_ref_line(f, &keys, 1).max(1))
}

struct ResolvedDepKeys {
    ident_names: Vec<String>,
    aliased_idents: Vec<String>,
    qual_keys: Vec<String>,
}

fn find_same_file_deprecated_caller_line(
    sym: &SymbolDef,
    f: &FileSemanticFacts,
    is_default_export: bool,
) -> Option<u32> {
    if f.scoped_refs.is_empty() {
        return find_deprecated_reference_line(sym, f, is_default_export);
    }
    let keys = build_resolved_dep_keys(sym, f, is_default_export);
    let has_other_caller = f
        .scoped_refs
        .iter()
        .filter(|sr| !is_self_caller(sym, &sr.caller))
        .any(|sr| scoped_refs_match_symbol(sym, sr, &keys));
    if !has_other_caller {
        return None;
    }
    Some(resolve_first_ref_line(f, &keys, sym.line).max(1))
}

fn find_deprecated_reference_line(
    sym: &SymbolDef,
    f: &FileSemanticFacts,
    is_default_export: bool,
) -> Option<u32> {
    let keys = build_resolved_dep_keys(sym, f, is_default_export);
    let referenced = match sym.kind {
        SymbolKind::Method | SymbolKind::EnumVariant | SymbolKind::ExternalEnumVariant => {
            any_in(&keys.qual_keys, &f.qualified_references)
                || any_in(&keys.aliased_idents, &f.referenced_identifiers)
        }
        _ => {
            any_in(&keys.ident_names, &f.referenced_identifiers)
                || any_in(&keys.qual_keys, &f.qualified_references)
        }
    };
    if !referenced {
        return None;
    }
    Some(resolve_first_ref_line(f, &keys, 1).max(1))
}

fn scoped_refs_match_symbol(
    sym: &SymbolDef,
    sr: &ScopedCallerRefs,
    keys: &ResolvedDepKeys,
) -> bool {
    match sym.kind {
        SymbolKind::Method => {
            any_in(&keys.qual_keys, &sr.qualified)
                || any_in(&keys.aliased_idents, &sr.identifiers)
                || sr
                    .unresolved_methods
                    .iter()
                    .any(|um| um.rsplit('?').next().unwrap_or(um.as_str()) == sym.name)
        }
        SymbolKind::EnumVariant | SymbolKind::ExternalEnumVariant => {
            any_in(&keys.qual_keys, &sr.qualified)
                || any_in(&keys.aliased_idents, &sr.identifiers)
        }
        _ => any_in(&keys.ident_names, &sr.identifiers) || any_in(&keys.qual_keys, &sr.qualified),
    }
}

fn build_resolved_dep_keys(
    sym: &SymbolDef,
    f: &FileSemanticFacts,
    is_default_export: bool,
) -> ResolvedDepKeys {
    let sym_pkg = norm_pkg(&sym.package);
    let mut ident_names = if sym.name == "default" {
        Vec::new()
    } else {
        vec![sym.name.clone()]
    };
    let mut aliased_idents = Vec::new();
    let mut owner_names: Vec<String> = sym.owner_type.iter().cloned().collect();
    let mut ns_names = vec![sym.package.clone(), sym.package.replace('-', "_")];
    if let Some(stem) = file_module_stem(&sym.file_path) {
        push_unique(&mut ns_names, stem);
    }

    for b in &f.import_bindings {
        apply_import_binding_to_keys(
            b,
            sym,
            &sym_pkg,
            is_default_export,
            &mut DepKeyAcc {
                ident_names: &mut ident_names,
                aliased_idents: &mut aliased_idents,
                owner_names: &mut owner_names,
                ns_names: &mut ns_names,
            },
        );
    }

    let qual_keys = build_qual_keys(sym, &owner_names, &ns_names);
    ResolvedDepKeys {
        ident_names,
        aliased_idents,
        qual_keys,
    }
}

struct DepKeyAcc<'a> {
    ident_names: &'a mut Vec<String>,
    aliased_idents: &'a mut Vec<String>,
    owner_names: &'a mut Vec<String>,
    ns_names: &'a mut Vec<String>,
}

fn apply_import_binding_to_keys(
    b: &braces_ir::ImportSymbolBinding,
    sym: &SymbolDef,
    sym_pkg: &str,
    is_default_export: bool,
    acc: &mut DepKeyAcc<'_>,
) {
    let pkg_ok = b.target_package.is_empty() || norm_pkg(&b.target_package) == sym_pkg;
    if !pkg_ok || b.local_name.is_empty() || b.local_name == "*" {
        return;
    }
    if b.exported_name == sym.name
        || is_matching_default_binding(b, sym, sym_pkg, is_default_export)
    {
        push_unique(acc.ident_names, &b.local_name);
        push_unique(acc.aliased_idents, &b.local_name);
    } else if sym.owner_type.as_deref() == Some(b.exported_name.as_str()) {
        push_unique(acc.owner_names, &b.local_name);
    } else if b.exported_name == "*"
        || path_matches_submodule_stem(&sym.file_path, &b.exported_name)
    {
        push_unique(acc.ns_names, &b.local_name);
    }
}

fn is_matching_default_binding(
    b: &braces_ir::ImportSymbolBinding,
    sym: &SymbolDef,
    sym_pkg: &str,
    is_default_export: bool,
) -> bool {
    if !is_default_export || b.exported_name != "default" {
        return false;
    }
    match b.target_segments.last() {
        Some(seg) => path_matches_submodule_stem(&sym.file_path, seg),
        None => is_pkg_root_barrel_path(&sym.file_path, sym_pkg),
    }
}

fn build_qual_keys(sym: &SymbolDef, owner_names: &[String], ns_names: &[String]) -> Vec<String> {
    let mut keys = Vec::new();
    match sym.kind {
        SymbolKind::Method => {
            for o in owner_names {
                keys.push(format!("{o}.{}", sym.name));
                keys.push(format!("{o}::{}", sym.name));
            }
            keys.push(format!(".{}", sym.name));
            keys.push(format!("::{}", sym.name));
        }
        SymbolKind::EnumVariant | SymbolKind::ExternalEnumVariant => {
            for o in owner_names {
                keys.push(format!("{o}::{}", sym.name));
                keys.push(format!("{o}.{}", sym.name));
            }
        }
        _ => {
            for ns in ns_names {
                if !ns.is_empty() {
                    keys.push(format!("{ns}.{}", sym.name));
                    keys.push(format!("{ns}::{}", sym.name));
                }
            }
        }
    }
    keys
}

fn resolve_first_ref_line(f: &FileSemanticFacts, keys: &ResolvedDepKeys, fallback: u32) -> u32 {
    keys.ident_names
        .iter()
        .chain(keys.qual_keys.iter())
        .filter_map(|k| f.ref_lines.get(k).copied())
        .min()
        .unwrap_or(fallback)
}

fn any_in(needles: &[String], haystack: &[String]) -> bool {
    needles
        .iter()
        .any(|needle| haystack.iter().any(|h| h == needle))
}

fn push_unique(dst: &mut Vec<String>, val: &str) {
    if !dst.iter().any(|existing| existing == val) {
        dst.push(val.to_string());
    }
}

fn is_self_caller(sym: &SymbolDef, caller: &CallerOwnerKind) -> bool {
    match caller {
        CallerOwnerKind::Symbol(q) => q == &sym.qualname,
        CallerOwnerKind::InherentType(ty) => ty == &sym.name,
        CallerOwnerKind::TraitImpl { .. } => false,
    }
}

fn file_module_stem(file_path: &str) -> Option<&str> {
    let path = std::path::Path::new(file_path);
    let stem = path.file_stem().and_then(|s| s.to_str())?;
    if matches!(stem, "mod" | "index" | "__init__") {
        path.parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
    } else if !stem.is_empty() {
        Some(stem)
    } else {
        None
    }
}

use super::symbol_resolve::{is_pkg_root_barrel_path, strip_js_ts_ext};

fn path_matches_submodule_stem(file_path: &str, exported_name: &str) -> bool {
    let clean = strip_js_ts_ext(exported_name.trim());
    !clean.is_empty() && file_module_stem(file_path) == Some(clean)
}
