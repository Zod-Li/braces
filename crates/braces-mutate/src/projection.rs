use std::collections::{BTreeMap, BTreeSet, VecDeque};

use braces_ir::{CallerOwnerKind, FileSemanticFacts, SymbolDef};
use serde::{Deserialize, Serialize};

use crate::ingest::{MutantOutcome, MutantStatus, MutationReport};

const MAX_REVERSE_CALLER_DEPTH: usize = 6;

type SymKey = (String, String);

/// Redacted contract-level test-strength gap attributed to a single public exported symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicSymbolGap {
    pub pub_qualname: String,
    pub uncovered_branches: usize,
    pub survived_mutants: usize,
}

/// Zero-leakage mutation verdict projected for the `BlindTdd` role (no file paths, lines, or operators).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindMutationSummary {
    pub passed: bool,
    pub under_tested_public_symbols: Vec<PublicSymbolGap>,
}

/// Projects surviving, timed-out, and uncovered mutants upward along reverse caller edges
/// to top-level public symbols without leaking file paths, line numbers, or operators.
#[must_use]
pub fn project_blind_tdd_summary(
    report: &MutationReport,
    facts: &[FileSemanticFacts],
) -> BlindMutationSummary {
    let index = ReverseCallerIndex::build(facts);
    let mut buckets: BTreeMap<String, (usize, usize)> = BTreeMap::new();

    for outcome in &report.outcomes {
        if !matches!(
            outcome.status,
            MutantStatus::Survived | MutantStatus::NoCoverage | MutantStatus::TimedOut
        ) {
            continue;
        }
        let targets = index.resolve_public_buckets(outcome);
        for pub_name in targets {
            let entry = buckets.entry(pub_name).or_insert((0, 0));
            if outcome.status == MutantStatus::NoCoverage {
                entry.0 += 1;
            } else {
                entry.1 += 1;
            }
        }
    }

    let under_tested_public_symbols = buckets
        .into_iter()
        .map(|(pub_qualname, (uncovered_branches, survived_mutants))| PublicSymbolGap {
            pub_qualname,
            uncovered_branches,
            survived_mutants,
        })
        .collect();

    BlindMutationSummary {
        passed: report.passed,
        under_tested_public_symbols,
    }
}

struct ReverseCallerIndex<'a> {
    by_file: BTreeMap<String, &'a FileSemanticFacts>,
    reverse_callers: BTreeMap<SymKey, Vec<&'a SymbolDef>>,
}

struct SymbolLookup<'a> {
    by_pkg_qualname: BTreeMap<SymKey, &'a SymbolDef>,
    by_pkg_name: BTreeMap<SymKey, Vec<&'a SymbolDef>>,
}

impl<'a> ReverseCallerIndex<'a> {
    fn build(facts: &'a [FileSemanticFacts]) -> Self {
        let mut by_file = BTreeMap::new();
        let mut by_pkg_qualname = BTreeMap::new();
        let mut by_pkg_name: BTreeMap<SymKey, Vec<&'a SymbolDef>> = BTreeMap::new();

        for f in facts {
            by_file.insert(f.file_path.replace('\\', "/"), f);
            for sym in &f.symbols {
                by_pkg_qualname.insert((sym.package.clone(), sym.qualname.clone()), sym);
                by_pkg_name
                    .entry((sym.package.clone(), sym.name.clone()))
                    .or_default()
                    .push(sym);
            }
        }

        let lookup = SymbolLookup {
            by_pkg_qualname,
            by_pkg_name,
        };
        let mut reverse_callers: BTreeMap<SymKey, Vec<&'a SymbolDef>> = BTreeMap::new();
        for f in facts {
            index_file_reverse_callers(f, &lookup, &mut reverse_callers);
        }

        Self {
            by_file,
            reverse_callers,
        }
    }

    fn resolve_public_buckets(&self, outcome: &MutantOutcome) -> Vec<String> {
        let norm_path = outcome.file_path.replace('\\', "/");
        let Some(file) = self.find_file_facts(&norm_path) else {
            return vec!["<public_surface>".to_string()];
        };
        let Some(enclosing) = find_enclosing_symbol(file, outcome.line) else {
            return vec![format!("{}::<public_surface>", file.package)];
        };
        if enclosing.is_public {
            return vec![enclosing.qualname.clone()];
        }
        let found = self.bfs_public_ancestors(enclosing);
        if found.is_empty() {
            vec![format!("{}::<public_surface>", file.package)]
        } else {
            found
        }
    }

    fn find_file_facts(&self, norm_path: &str) -> Option<&'a FileSemanticFacts> {
        if let Some(f) = self.by_file.get(norm_path) {
            return Some(*f);
        }
        let suffix = format!("/{norm_path}");
        self.by_file
            .iter()
            .find(|(k, _)| k.ends_with(&suffix) || norm_path.ends_with(&format!("/{k}")))
            .map(|(_, v)| *v)
    }

    fn bfs_public_ancestors(&self, start: &'a SymbolDef) -> Vec<String> {
        let mut queue: VecDeque<(&'a SymbolDef, usize)> = VecDeque::new();
        let mut visited: BTreeSet<SymKey> = BTreeSet::new();
        let mut publics: BTreeSet<String> = BTreeSet::new();
        queue.push_back((start, 0));
        visited.insert((start.package.clone(), start.qualname.clone()));

        while let Some((curr, depth)) = queue.pop_front() {
            if depth >= MAX_REVERSE_CALLER_DEPTH {
                continue;
            }
            let key = (curr.package.clone(), curr.qualname.clone());
            let Some(callers) = self.reverse_callers.get(&key) else {
                continue;
            };
            expand_reverse_callers(callers, depth, &mut visited, &mut publics, &mut queue);
        }
        publics.into_iter().collect()
    }
}

fn expand_reverse_callers<'a>(
    callers: &[&'a SymbolDef],
    depth: usize,
    visited: &mut BTreeSet<SymKey>,
    publics: &mut BTreeSet<String>,
    queue: &mut VecDeque<(&'a SymbolDef, usize)>,
) {
    for &caller in callers {
        if caller.is_public {
            publics.insert(caller.qualname.clone());
        } else if visited.insert((caller.package.clone(), caller.qualname.clone())) {
            queue.push_back((caller, depth + 1));
        }
    }
}

fn index_file_reverse_callers<'a>(
    file: &'a FileSemanticFacts,
    lookup: &SymbolLookup<'a>,
    reverse: &mut BTreeMap<SymKey, Vec<&'a SymbolDef>>,
) {
    for scope in &file.scoped_refs {
        let Some(caller_sym) = resolve_caller_owner(file, &scope.caller, lookup) else {
            continue;
        };
        record_scope_caller_edges(file, scope, caller_sym, lookup, reverse);
    }
}

fn resolve_caller_owner<'a>(
    file: &'a FileSemanticFacts,
    owner: &CallerOwnerKind,
    lookup: &SymbolLookup<'a>,
) -> Option<&'a SymbolDef> {
    match owner {
        CallerOwnerKind::Symbol(q) => lookup
            .by_pkg_qualname
            .get(&(file.package.clone(), q.clone()))
            .copied(),
        CallerOwnerKind::InherentType(owner_type)
        | CallerOwnerKind::TraitImpl { owner_type, .. } => lookup
            .by_pkg_qualname
            .get(&(file.package.clone(), owner_type.clone()))
            .copied()
            .or_else(|| {
                lookup
                    .by_pkg_name
                    .get(&(file.package.clone(), owner_type.clone()))
                    .and_then(|v| v.first().copied())
            }),
    }
}

fn record_scope_caller_edges<'a>(
    file: &'a FileSemanticFacts,
    scope: &'a braces_ir::ScopedCallerRefs,
    caller_sym: &'a SymbolDef,
    lookup: &SymbolLookup<'a>,
    reverse: &mut BTreeMap<SymKey, Vec<&'a SymbolDef>>,
) {
    for ident in &scope.identifiers {
        link_targets_by_name(file, ident, caller_sym, lookup, reverse);
    }
    for raw in &scope.unresolved_methods {
        let leaf = raw.rsplit_once('?').map_or(raw.as_str(), |(_, m)| m);
        link_targets_by_name(file, leaf, caller_sym, lookup, reverse);
    }
    for qual in &scope.qualified {
        link_qualified_target(file, qual, caller_sym, lookup, reverse);
    }
}

fn link_qualified_target<'a>(
    file: &'a FileSemanticFacts,
    qual: &str,
    caller_sym: &'a SymbolDef,
    lookup: &SymbolLookup<'a>,
    reverse: &mut BTreeMap<SymKey, Vec<&'a SymbolDef>>,
) {
    if let Some(&target) = lookup
        .by_pkg_qualname
        .get(&(file.package.clone(), qual.to_string()))
    {
        if target.qualname != caller_sym.qualname {
            reverse
                .entry((target.package.clone(), target.qualname.clone()))
                .or_default()
                .push(caller_sym);
        }
        return;
    }
    let leaf = qual
        .rsplit_once("::")
        .or_else(|| qual.rsplit_once('.'))
        .map_or(qual, |(_, m)| m);
    link_targets_by_name(file, leaf, caller_sym, lookup, reverse);
}

fn link_targets_by_name<'a>(
    file: &'a FileSemanticFacts,
    name: &str,
    caller_sym: &'a SymbolDef,
    lookup: &SymbolLookup<'a>,
    reverse: &mut BTreeMap<SymKey, Vec<&'a SymbolDef>>,
) {
    let Some(targets) = lookup
        .by_pkg_name
        .get(&(file.package.clone(), name.to_string()))
    else {
        return;
    };
    for &target in targets {
        if target.qualname != caller_sym.qualname {
            reverse
                .entry((target.package.clone(), target.qualname.clone()))
                .or_default()
                .push(caller_sym);
        }
    }
}

fn find_enclosing_symbol(file: &FileSemanticFacts, line: u32) -> Option<&SymbolDef> {
    file.symbols
        .iter()
        .filter(|s| s.line <= line)
        .max_by_key(|s| s.line)
}
