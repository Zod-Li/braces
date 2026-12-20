use std::collections::{HashMap, HashSet, VecDeque};

use braces_ir::{CallerOwnerKind, FileSemanticFacts, ScopedCallerRefs, SymbolKind};
use globset::GlobSet;

use crate::dag::pkg_can_reach;

use super::symbol_graph::{SymId, SymbolGraph};
use super::type_hierarchy::PolyCallHit;

struct RtaState<'a> {
    live_syms: Vec<bool>,
    live_count: usize,
    live_files: HashSet<&'a str>,
    live_types: HashSet<(&'a str, &'a str)>,
    live_type_names: HashSet<&'a str>,
    live_traits: HashSet<&'a str>,
    active_unresolved: HashMap<&'a str, HashSet<&'a str>>,
    active_poly_calls: HashMap<(&'a str, &'a str), HashSet<&'a str>>,
    activated_trait_impls: Vec<bool>,
    activated_trait_privates: Vec<bool>,
    worklist: VecDeque<SymId>,
}

impl<'a> RtaState<'a> {
    fn new(sym_count: usize, trait_impl_count: usize) -> Self {
        Self {
            live_syms: vec![false; sym_count], live_count: 0, live_files: HashSet::new(),
            live_types: HashSet::new(), live_type_names: HashSet::new(), live_traits: HashSet::new(),
            active_unresolved: HashMap::new(), active_poly_calls: HashMap::new(),
            activated_trait_impls: vec![false; trait_impl_count],
            activated_trait_privates: vec![false; trait_impl_count], worklist: VecDeque::new(),
        }
    }

    fn mark_live(&mut self, id: SymId, graph: &'a SymbolGraph<'a>) {
        if self.live_syms[id] { return; }
        self.live_syms[id] = true;
        self.live_count += 1;
        let sym = graph.symbols[id];
        if self.live_files.insert(sym.file_path.as_str())
            && let Some(&file) = graph.files_by_path.get(sym.file_path.as_str())
        {
            self.activate_file_imported_traits(file, graph);
        }
        if matches!(sym.kind, SymbolKind::Type | SymbolKind::TraitOrInterface) {
            self.activate_live_type(id, sym, graph);
        }
        self.worklist.push_back(id);
        for owner_id in graph.enclosing_owner_type_ids(id) { self.mark_live(owner_id, graph); }
    }

    fn activate_live_type(
        &mut self,
        id: SymId,
        sym: &'a braces_ir::SymbolDef,
        graph: &'a SymbolGraph<'a>,
    ) {
        let pkg = graph.sym_norm_pkgs[id].as_str();
        if self.live_types.insert((pkg, sym.name.as_str())) {
            for mid in graph.implicit_runtime_method_ids(pkg, &sym.name) {
                self.mark_live(mid, graph);
            }
            if sym.is_in_seam || sym.kind == SymbolKind::TraitOrInterface {
                for mid in graph.public_method_ids(pkg, &sym.name) {
                    self.mark_live(mid, graph);
                }
            }
        }
        self.live_type_names.insert(sym.name.as_str());
        if sym.kind == SymbolKind::TraitOrInterface {
            self.live_traits.insert(sym.name.as_str());
        }
    }

    fn activate_file_imported_traits(&mut self, file: &'a FileSemanticFacts, graph: &'a SymbolGraph<'a>) {
        let src_pkg = graph.file_pkg(file);
        let mut trait_ids = Vec::new();
        for b in &file.import_bindings {
            if graph.repo_traits.contains(b.exported_name.as_str()) {
                self.live_traits.insert(b.exported_name.as_str());
                collect_imported_trait_ids(src_pkg, b, graph, &mut trait_ids);
            }
        }
        for id in trait_ids { self.mark_live(id, graph); }
    }

    fn record_poly_dispatch(
        &mut self,
        file: &'a FileSemanticFacts,
        hit: PolyCallHit<'a>,
        graph: &'a SymbolGraph<'a>,
    ) {
        self.active_poly_calls.entry((graph.file_pkg(file), hit.base_owner)).or_default().insert(hit.method);
        for bid in hit.base_ids {
            self.active_poly_calls.entry((graph.sym_norm_pkgs[bid].as_str(), hit.base_owner)).or_default().insert(hit.method);
            self.mark_live(bid, graph);
        }
    }

    fn record_unresolved(&mut self, file: &'a FileSemanticFacts, entry: &'a str, graph: &'a SymbolGraph<'a>) {
        let src_pkg = graph.file_pkg(file);
        if let Some((owner_raw, member)) = entry.split_once('?') {
            if let Some((base_owner, base_ids)) = graph.resolve_polymorphic_owner(file, owner_raw) {
                if !member.is_empty() {
                    self.record_poly_dispatch(file, PolyCallHit { base_owner, base_ids, method: member }, graph);
                }
                return;
            }
            if graph.all_declared_types.contains(graph.resolve_alias_name(file, owner_raw)) { return; }
            self.active_unresolved.entry(src_pkg).or_default().insert(member);
            return;
        }
        if !entry.is_empty() { self.active_unresolved.entry(src_pkg).or_default().insert(entry); }
    }
}

/// Computes the set of reachable [`SymId`]s via Bacon & Sweeney RTA fixed-point iteration.
pub(super) fn compute_live_symbols<'a>(
    graph: &'a SymbolGraph<'a>,
    ep_globs: &GlobSet,
    lib_root_globs: &GlobSet,
) -> Vec<bool> {
    let mut state = RtaState::new(graph.symbols.len(), graph.trait_impls.len());
    let seeds = graph.compute_live_seeds(ep_globs, lib_root_globs);
    for id in seeds.seed_syms {
        state.mark_live(id, graph);
    }
    expand_lib_root_wildcards(&seeds.lib_root_files, graph, &mut state);
    let file_caller = CallerOwnerKind::Symbol("<file>".to_string());
    for f in seeds.seed_files {
        expand_seed_file_refs(f, &file_caller, graph, &mut state);
    }

    loop {
        let prev_count = state.live_count;
        drain_symbol_worklist(graph, &mut state);
        activate_live_trait_impls(graph, &mut state);
        dispatch_rta_trait_methods(graph, &mut state);
        dispatch_rta_unresolved_methods(graph, &mut state);
        if state.live_count == prev_count && state.worklist.is_empty() {
            break;
        }
    }

    state.live_syms
}

fn expand_lib_root_wildcards<'a>(
    lib_root_files: &[&'a FileSemanticFacts],
    graph: &'a SymbolGraph<'a>,
    state: &mut RtaState<'a>,
) {
    for &file in lib_root_files {
        let Some(wildcards) = graph.wildcard_bindings.get(file.file_path.as_str()) else { continue };
        for binding in wildcards {
            for target_id in graph.resolve_wildcard_import_binding(file, binding) {
                state.mark_live(target_id, graph);
            }
        }
    }
}

fn drain_symbol_worklist<'a>(graph: &'a SymbolGraph<'a>, state: &mut RtaState<'a>) {
    while let Some(id) = state.worklist.pop_front() {
        expand_live_symbol(graph.symbols[id], graph, state);
    }
}

fn expand_live_symbol<'a>(
    sym: &'a braces_ir::SymbolDef,
    graph: &'a SymbolGraph<'a>,
    state: &mut RtaState<'a>,
) {
    if sym.kind == SymbolKind::Reexport {
        for target_id in graph.resolve_reexport_target(sym) { state.mark_live(target_id, graph); }
        return;
    }
    let Some(&file) = graph.files_by_path.get(sym.file_path.as_str()) else { return };
    if file.scoped_refs.is_empty() {
        expand_legacy_flat_refs(file, graph, state);
        return;
    }
    expand_owner_refs(file, CallerOwnerKind::Symbol(sym.qualname.clone()), graph, state);
    if matches!(sym.kind, SymbolKind::Type | SymbolKind::TraitOrInterface) {
        expand_owner_refs(file, CallerOwnerKind::InherentType(sym.name.clone()), graph, state);
    }
}

fn expand_owner_refs<'a>(
    file: &'a FileSemanticFacts,
    owner: CallerOwnerKind,
    graph: &'a SymbolGraph<'a>,
    state: &mut RtaState<'a>,
) {
    let Some(refs) = graph.by_file_and_owner.get(&(file.file_path.as_str(), owner)) else { return };
    for sr in refs { expand_scoped_refs(file, sr, graph, state); }
}

fn expand_single_qref<'a>(
    file: &'a FileSemanticFacts,
    qref: &'a str,
    graph: &'a SymbolGraph<'a>,
    state: &mut RtaState<'a>,
) {
    for target_id in graph.resolve_qualified_ref(file, qref) { state.mark_live(target_id, graph); }
    if let Some(hit) = graph.resolve_polymorphic_call(file, qref) {
        state.record_poly_dispatch(file, hit, graph);
    }
}

fn expand_scoped_refs<'a>(
    file: &'a FileSemanticFacts,
    sr: &'a ScopedCallerRefs,
    graph: &'a SymbolGraph<'a>,
    state: &mut RtaState<'a>,
) {
    for ident in &sr.identifiers {
        for target_id in graph.resolve_unqualified_ident(file, ident) { state.mark_live(target_id, graph); }
    }
    for qref in &sr.qualified { expand_single_qref(file, qref, graph, state); }
    for um in &sr.unresolved_methods { state.record_unresolved(file, um, graph); }
}

fn expand_legacy_flat_refs<'a>(
    file: &'a FileSemanticFacts,
    graph: &'a SymbolGraph<'a>,
    state: &mut RtaState<'a>,
) {
    for ident in &file.referenced_identifiers {
        for target_id in graph.resolve_unqualified_ident(file, ident) {
            state.mark_live(target_id, graph);
        }
    }
    for qref in &file.qualified_references {
        if let Some(m) = qref.strip_prefix('.') {
            state.record_unresolved(file, m, graph);
        } else {
            expand_single_qref(file, qref, graph, state);
        }
    }
}

fn activate_live_trait_impls<'a>(graph: &'a SymbolGraph<'a>, state: &mut RtaState<'a>) {
    for (idx, &(file, sr)) in graph.trait_impls.iter().enumerate() {
        if state.activated_trait_impls[idx] { continue; }
        let CallerOwnerKind::TraitImpl { owner_type, trait_name } = &sr.caller else { continue };
        let is_repo_owner = graph.all_declared_types.contains(owner_type.as_str());
        if is_repo_owner && !state.live_type_names.contains(owner_type.as_str()) { continue; }
        let impl_pkg = graph.file_pkg(file);
        if let Some(ov_method) = trait_name.strip_prefix("@Override:") {
            let ctx = JvmOverrideCtx { idx, file, sr, owner: owner_type, method: ov_method };
            activate_jvm_override(&ctx, graph, state);
            continue;
        }
        if is_trait_impl_live(is_repo_owner, trait_name, impl_pkg, graph, state) {
            state.activated_trait_impls[idx] = true;
            state.activated_trait_privates[idx] = true;
            expand_scoped_refs(file, sr, graph, state);
        } else if is_repo_owner && !state.activated_trait_privates[idx] {
            state.activated_trait_privates[idx] = true;
            expand_same_pkg_private_refs(file, sr, graph, state);
        }
    }
}

struct JvmOverrideCtx<'a> {
    idx: usize,
    file: &'a FileSemanticFacts,
    sr: &'a ScopedCallerRefs,
    owner: &'a str,
    method: &'a str,
}

fn activate_jvm_override<'a>(
    ctx: &JvmOverrideCtx<'a>,
    graph: &'a SymbolGraph<'a>,
    state: &mut RtaState<'a>,
) {
    let impl_pkg = graph.file_pkg(ctx.file);
    let method_ids = graph.owner_method_ids(impl_pkg, ctx.owner, ctx.method);
    let live = graph.is_external_jvm_override(ctx.owner, ctx.method)
        || method_ids.iter().any(|&mid| state.live_syms[mid])
        || has_reachable_unresolved_method(impl_pkg, ctx.method, graph, state);
    if !live { return; }
    state.activated_trait_impls[ctx.idx] = true;
    state.activated_trait_privates[ctx.idx] = true;
    for mid in method_ids { state.mark_live(mid, graph); }
    expand_scoped_refs(ctx.file, ctx.sr, graph, state);
}

fn has_reachable_unresolved_method(
    impl_pkg: &str,
    method: &str,
    graph: &SymbolGraph<'_>,
    state: &RtaState<'_>,
) -> bool {
    state.active_unresolved.iter().any(|(&caller_pkg, methods)| {
        methods.contains(method) && pkg_can_reach(caller_pkg, impl_pkg, graph.pkg_reach)
    })
}

fn collect_imported_trait_ids<'a>(
    src_pkg: &str,
    b: &'a braces_ir::ImportSymbolBinding,
    graph: &'a SymbolGraph<'a>,
    out: &mut Vec<SymId>,
) {
    let dst_pkg = if b.target_package.is_empty() {
        src_pkg.to_string()
    } else {
        crate::dag::norm_pkg(&b.target_package)
    };
    if !pkg_can_reach(src_pkg, &dst_pkg, graph.pkg_reach) { return; }
    let Some(ids) = graph.by_pkg_and_name.get(&(dst_pkg, b.exported_name.as_str())) else { return };
    for &id in ids {
        if graph.symbols[id].kind == SymbolKind::TraitOrInterface { out.push(id); }
    }
}

fn expand_seed_file_refs<'a>(
    f: &'a FileSemanticFacts,
    file_caller: &CallerOwnerKind,
    graph: &'a SymbolGraph<'a>,
    state: &mut RtaState<'a>,
) {
    if state.live_files.insert(f.file_path.as_str()) {
        state.activate_file_imported_traits(f, graph);
    }
    if let Some(refs) = graph.by_file_and_owner.get(&(f.file_path.as_str(), file_caller.clone())) {
        for sr in refs { expand_scoped_refs(f, sr, graph, state); }
    } else if f.scoped_refs.is_empty() {
        expand_legacy_flat_refs(f, graph, state);
    }
}

fn is_trait_impl_live<'a>(
    is_repo_owner: bool,
    trait_name: &str,
    impl_pkg: &str,
    graph: &'a SymbolGraph<'a>,
    state: &RtaState<'a>,
) -> bool {
    if is_repo_owner {
        return !graph.repo_traits.contains(trait_name)
            || state.live_traits.contains(trait_name)
            || has_reachable_unresolved_dispatch(impl_pkg, graph, state);
    }
    if graph.repo_traits.contains(trait_name) {
        return state.live_traits.contains(trait_name);
    }
    state.live_type_names.iter().any(|live_ty| trait_name.contains(live_ty))
}

fn expand_same_pkg_private_refs<'a>(
    file: &'a FileSemanticFacts,
    sr: &'a ScopedCallerRefs,
    graph: &'a SymbolGraph<'a>,
    state: &mut RtaState<'a>,
) {
    let src_pkg = graph.file_pkg(file);
    for ident in &sr.identifiers {
        let targets = graph.resolve_unqualified_ident(file, ident);
        mark_same_pkg_private_targets(&targets, src_pkg, graph, state);
    }
    for qref in &sr.qualified {
        let targets = graph.resolve_qualified_ref(file, qref);
        mark_same_pkg_private_targets(&targets, src_pkg, graph, state);
    }
}

fn mark_same_pkg_private_targets<'a>(
    targets: &[SymId],
    src_pkg: &str,
    graph: &'a SymbolGraph<'a>,
    state: &mut RtaState<'a>,
) {
    for &target_id in targets {
        if !graph.symbols[target_id].is_public && graph.sym_norm_pkgs[target_id] == src_pkg {
            state.mark_live(target_id, graph);
        }
    }
}

fn has_reachable_unresolved_dispatch(
    impl_pkg: &str,
    graph: &SymbolGraph<'_>,
    state: &RtaState<'_>,
) -> bool {
    state.active_unresolved.iter().any(|(&caller_pkg, methods)| {
        !methods.is_empty() && pkg_can_reach(caller_pkg, impl_pkg, graph.pkg_reach)
    })
}

fn dispatch_rta_trait_methods<'a>(graph: &'a SymbolGraph<'a>, state: &mut RtaState<'a>) {
    let mut newly_live = Vec::new();
    for (&(base_pkg, base_owner), methods) in &state.active_poly_calls {
        for &method_name in methods {
            let targets =
                graph.collect_polymorphic_method_targets(base_pkg, base_owner, method_name, &state.live_types);
            newly_live.extend(targets.into_iter().filter(|&id| !state.live_syms[id]));
        }
    }
    for id in newly_live { state.mark_live(id, graph); }
}

fn dispatch_rta_unresolved_methods<'a>(graph: &'a SymbolGraph<'a>, state: &mut RtaState<'a>) {
    let mut newly_live = Vec::new();
    for (&caller_pkg, methods) in &state.active_unresolved {
        for &method_name in methods {
            collect_rta_candidates(caller_pkg, method_name, graph, state, &mut newly_live);
        }
    }
    for id in newly_live { state.mark_live(id, graph); }
}

fn collect_rta_candidates(
    caller_pkg: &str,
    method_name: &str,
    graph: &SymbolGraph<'_>,
    state: &RtaState<'_>,
    newly_live: &mut Vec<SymId>,
) {
    let Some(cands) = graph.by_method_name.get(method_name) else { return };
    for &cand_id in cands {
        let cand = graph.symbols[cand_id];
        let cand_pkg = graph.sym_norm_pkgs[cand_id].as_str();
        if !state.live_syms[cand_id]
            && pkg_can_reach(caller_pkg, cand_pkg, graph.pkg_reach)
            && is_rta_owner_live(cand, cand_pkg, graph, &state.live_types)
        {
            newly_live.push(cand_id);
        }
    }
}

fn is_rta_owner_live(
    cand: &braces_ir::SymbolDef,
    cand_pkg: &str,
    graph: &SymbolGraph<'_>,
    live_types: &HashSet<(&str, &str)>,
) -> bool {
    cand.owner_type.as_deref().is_none_or(|owner| {
        !graph.all_declared_types.contains(owner) || live_types.contains(&(cand_pkg, owner))
    })
}
