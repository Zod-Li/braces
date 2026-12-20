use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use braces_ir::{
    CallerOwnerKind, FileSemanticFacts, ImportSymbolBinding, ScopedCallerRefs, SymbolDef,
    SymbolKind,
};
use globset::GlobSet;

use crate::dag::{norm_pkg, normalize_rel_path};

pub(super) type SymId = usize;

pub(super) struct LiveSeeds<'a> {
    pub seed_syms: Vec<SymId>,
    pub seed_files: Vec<&'a FileSemanticFacts>,
    pub lib_root_files: Vec<&'a FileSemanticFacts>,
}

#[derive(Clone, Copy)]
struct SeedFlags {
    ep_matched: bool,
    is_lib: bool,
}

/// Import-resolved workspace symbol index for directed reachability and RTA.
pub(super) struct SymbolGraph<'a> {
    pub symbols: Vec<&'a SymbolDef>,
    pub sym_norm_pkgs: Vec<String>,
    pub files: Vec<&'a FileSemanticFacts>,
    pub files_by_path: HashMap<&'a str, &'a FileSemanticFacts>,
    pub file_norm_pkgs: HashMap<&'a str, String>,
    pub syms_by_file: HashMap<&'a str, Vec<SymId>>,
    pub by_pkg_and_name: HashMap<(String, &'a str), Vec<SymId>>,
    pub by_owner_and_member: HashMap<(&'a str, &'a str), Vec<SymId>>,
    pub by_method_name: HashMap<&'a str, Vec<SymId>>,
    pub by_file_and_owner: HashMap<(&'a str, CallerOwnerKind), Vec<&'a ScopedCallerRefs>>,
    pub bindings_by_local: HashMap<(&'a str, &'a str), Vec<&'a ImportSymbolBinding>>,
    pub wildcard_bindings: HashMap<&'a str, Vec<&'a ImportSymbolBinding>>,
    pub trait_impls: Vec<(&'a FileSemanticFacts, &'a ScopedCallerRefs)>,
    pub repo_traits: HashSet<&'a str>,
    pub trait_required_methods: HashMap<&'a str, HashSet<&'a str>>,
    pub type_defined_methods: HashMap<(String, &'a str), HashSet<&'a str>>,
    pub all_declared_types: HashSet<&'a str>,
    pub supertypes_of: HashMap<&'a str, Vec<&'a str>>,
    pub subtypes_of: HashMap<&'a str, Vec<&'a str>>,
    pub known_pkgs: HashSet<String>,
    pub pkg_reach: &'a BTreeMap<String, BTreeSet<String>>,
}

impl<'a> SymbolGraph<'a> {
    pub(super) fn build(
        facts: &[&'a FileSemanticFacts],
        pkg_reach: &'a BTreeMap<String, BTreeSet<String>>,
    ) -> Self {
        let mut graph = Self {
            symbols: Vec::new(),
            sym_norm_pkgs: Vec::new(),
            files: Vec::with_capacity(facts.len()),
            files_by_path: HashMap::with_capacity(facts.len()),
            file_norm_pkgs: HashMap::with_capacity(facts.len()),
            syms_by_file: HashMap::with_capacity(facts.len()),
            by_pkg_and_name: HashMap::new(),
            by_owner_and_member: HashMap::new(),
            by_method_name: HashMap::new(),
            by_file_and_owner: HashMap::new(),
            bindings_by_local: HashMap::new(),
            wildcard_bindings: HashMap::new(),
            trait_impls: Vec::new(),
            repo_traits: HashSet::new(),
            trait_required_methods: HashMap::new(),
            type_defined_methods: HashMap::new(),
            all_declared_types: HashSet::new(),
            supertypes_of: HashMap::new(),
            subtypes_of: HashMap::new(),
            known_pkgs: HashSet::new(),
            pkg_reach,
        };
        for &f in facts {
            graph.index_file(f);
        }
        graph.index_structural_method_sets();
        graph
    }

    fn index_structural_method_sets(&mut self) {
        for (id, sym) in self.symbols.iter().enumerate() {
            if sym.kind != SymbolKind::Method || !sym.is_public {
                continue;
            }
            let Some(owner) = sym.owner_type.as_deref() else {
                continue;
            };
            if self.repo_traits.contains(owner) {
                self.trait_required_methods
                    .entry(owner)
                    .or_default()
                    .insert(sym.name.as_str());
            } else {
                let pkg = self.sym_norm_pkgs[id].clone();
                self.type_defined_methods
                    .entry((pkg, owner))
                    .or_default()
                    .insert(sym.name.as_str());
            }
        }
    }

    pub(super) fn public_method_ids(&self, pkg: &str, owner: &str) -> Vec<SymId> {
        let mut out = Vec::new();
        for (id, sym) in self.symbols.iter().enumerate() {
            if sym.is_public
                && matches!(sym.kind, SymbolKind::Method | SymbolKind::Function)
                && sym.owner_type.as_deref() == Some(owner)
                && self.sym_norm_pkgs[id] == pkg
            {
                out.push(id);
            }
        }
        out
    }

    fn index_file(&mut self, f: &'a FileSemanticFacts) {
        let path = f.file_path.as_str();
        let pkg = norm_pkg(&f.package);
        self.files.push(f);
        self.files_by_path.insert(path, f);
        self.file_norm_pkgs.insert(path, pkg.clone());
        if pkg != "<root>" {
            self.known_pkgs.insert(pkg);
        }
        for dt in &f.declared_types {
            self.all_declared_types.insert(dt.as_str());
        }
        for b in &f.import_bindings {
            self.index_import_binding(path, b);
        }
        for sym in &f.symbols {
            self.index_single_symbol(path, sym);
        }
        for sr in &f.scoped_refs {
            self.index_scoped_ref(f, sr);
        }
        self.index_file_supertypes(f);
    }

    fn index_import_binding(&mut self, path: &'a str, b: &'a ImportSymbolBinding) {
        if b.local_name == "*" && b.exported_name == "*" {
            self.wildcard_bindings.entry(path).or_default().push(b);
        } else {
            self.bindings_by_local
                .entry((path, b.local_name.as_str()))
                .or_default()
                .push(b);
        }
    }

    fn index_single_symbol(&mut self, path: &'a str, sym: &'a SymbolDef) {
        let id = self.symbols.len();
        let pkg = norm_pkg(&sym.package);
        self.symbols.push(sym);
        self.sym_norm_pkgs.push(pkg.clone());
        self.syms_by_file.entry(path).or_default().push(id);
        if !(sym.kind == SymbolKind::Method && sym.owner_type.is_some()) {
            self.by_pkg_and_name
                .entry((pkg, sym.name.as_str()))
                .or_default()
                .push(id);
        }
        match sym.kind {
            SymbolKind::Type => {
                self.all_declared_types.insert(sym.name.as_str());
            }
            SymbolKind::TraitOrInterface => {
                self.all_declared_types.insert(sym.name.as_str());
                self.repo_traits.insert(sym.name.as_str());
            }
            SymbolKind::Method => {
                self.by_method_name.entry(sym.name.as_str()).or_default().push(id);
            }
            _ => {}
        }
        if let Some(owner) = sym.owner_type.as_deref() {
            self.by_owner_and_member
                .entry((owner, sym.name.as_str()))
                .or_default()
                .push(id);
        }
    }

    fn index_scoped_ref(&mut self, f: &'a FileSemanticFacts, sr: &'a ScopedCallerRefs) {
        if matches!(sr.caller, CallerOwnerKind::TraitImpl { .. }) {
            self.trait_impls.push((f, sr));
        } else {
            self.by_file_and_owner
                .entry((f.file_path.as_str(), sr.caller.clone()))
                .or_default()
                .push(sr);
        }
    }

    pub(super) fn file_pkg<'b>(&'b self, file: &'b FileSemanticFacts) -> &'b str {
        self.file_norm_pkgs
            .get(file.file_path.as_str())
            .map_or(file.package.as_str(), String::as_str)
    }

    pub(super) fn compute_live_seeds(
        &self,
        ep_globs: &GlobSet,
        lib_root_globs: &GlobSet,
    ) -> LiveSeeds<'a> {
        let mut seed_syms = Vec::new();
        let mut seed_files = Vec::new();
        let mut lib_root_files = Vec::new();
        for &f in &self.files {
            let norm = normalize_rel_path(&f.file_path);
            let ep_matched = ep_globs.is_match(&norm);
            let is_ep = ep_matched || f.symbols.iter().any(|s| s.is_entrypoint);
            let is_lib = lib_root_globs.is_match(&norm);
            if is_ep {
                seed_files.push(f);
            }
            if is_lib {
                lib_root_files.push(f);
            }
            if is_ep || is_lib {
                let flags = SeedFlags { ep_matched, is_lib };
                self.collect_file_seed_syms(&f.file_path, flags, &mut seed_syms);
            }
        }
        LiveSeeds {
            seed_syms,
            seed_files,
            lib_root_files,
        }
    }

    fn collect_file_seed_syms(
        &self,
        file_path: &str,
        flags: SeedFlags,
        seed_syms: &mut Vec<SymId>,
    ) {
        let Some(ids) = self.syms_by_file.get(file_path) else {
            return;
        };
        for &id in ids {
            let sym = self.symbols[id];
            if sym.is_entrypoint || ((flags.ep_matched || flags.is_lib) && sym.is_public) {
                seed_syms.push(id);
            }
        }
    }
}
