use std::fs;
use std::path::Path;

use ast_grep_config::{CombinedScan, RuleConfig};
use ast_grep_core::replacer::Replacer;
use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, NodeMatch};
use braces_ir::BracesManifest;
use serde::{Deserialize, Serialize};

use crate::rules::{LoadedRuleSuite, load_rule_suite};
use crate::scanner::collect_target_files;
use crate::semantic_rules::{extract_local_var_types, matches_semantic_constraints};
use crate::{BracesLang, SyntaxError};

/// Summary of safe AST codemod auto-fixes applied across a repository.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FixReport {
    pub modified_files: Vec<String>,
    pub replacements_applied: usize,
    pub skipped_syntax_errors: usize,
}

/// Applies syntax-verified AST `fix` templates to a single source string.
#[must_use]
pub fn apply_fixes_to_source(
    lang: BracesLang,
    source: &str,
    suite: &LoadedRuleSuite,
    rel_path: &str,
) -> Option<(String, usize)> {
    let active = suite.collection.get_rule_from_lang(Path::new(rel_path), lang);
    if active.is_empty() {
        return None;
    }
    let root = AstGrep::new(source, lang);
    let local_types = extract_local_var_types(lang, &root);
    let combined = CombinedScan::new(active);
    let scan_res = combined.scan(&root, false);
    let edits = collect_non_overlapping_edits(&scan_res.matches, lang, suite, &local_types);
    if edits.is_empty() {
        return None;
    }
    let count = edits.len();
    let updated = apply_byte_edits(source, &edits);
    let recheck = AstGrep::new(&updated, lang);
    if recheck.root().dfs().any(|n| n.is_error()) {
        return None;
    }
    Some((updated, count))
}

/// Applies safe AST auto-fixes across all matching repository files.
pub fn fix_repository(
    repo_root: &Path,
    manifest: &BracesManifest,
    dry_run: bool,
) -> Result<FixReport, SyntaxError> {
    let suite = load_rule_suite(repo_root, manifest)?;
    let files = collect_target_files(repo_root, &manifest.project.ignores)?;
    let mut report = FixReport::default();

    for (abs, rel, lang) in files {
        let source = fs::read_to_string(&abs)?;
        if let Some((updated, count)) = apply_fixes_to_source(lang, &source, &suite, &rel) {
            if !dry_run {
                fs::write(&abs, &updated)?;
            }
            report.modified_files.push(rel);
            report.replacements_applied += count;
        }
    }
    Ok(report)
}

type RuleMatches<'a, 't> = (&'a RuleConfig<BracesLang>, Vec<NodeMatch<'t, StrDoc<BracesLang>>>);

fn collect_non_overlapping_edits(
    matches_by_rule: &[RuleMatches<'_, '_>],
    lang: BracesLang,
    suite: &LoadedRuleSuite,
    local_types: &std::collections::BTreeMap<String, String>,
) -> Vec<(usize, usize, String)> {
    let mut raw: Vec<(usize, usize, String)> = Vec::new();
    for (rule, matches) in matches_by_rule {
        let Some(fixer) = rule.fixer.first() else {
            continue;
        };
        let sem_block = suite.semantic_constraints.get(&rule.id);
        for nm in matches {
            if let Some(block) = sem_block
                && !matches_semantic_constraints(nm, lang, block, local_types)
            {
                continue;
            }
            let range = nm.range();
            let bytes = fixer.generate_replacement(nm);
            raw.push((range.start, range.end, String::from_utf8_lossy(&bytes).to_string()));
        }
    }
    raw.sort_by_key(|(s, e, _)| (*s, *e));
    filter_overlapping(raw)
}

fn filter_overlapping(sorted: Vec<(usize, usize, String)>) -> Vec<(usize, usize, String)> {
    let mut non_overlapping: Vec<(usize, usize, String)> = Vec::new();
    let mut last_end = 0usize;
    for (s, e, rep) in sorted {
        if s >= last_end {
            last_end = e;
            non_overlapping.push((s, e, rep));
        }
    }
    non_overlapping
}

fn apply_byte_edits(source: &str, edits: &[(usize, usize, String)]) -> String {
    let mut out = source.to_string();
    for (s, e, rep) in edits.iter().rev() {
        out.replace_range(*s..*e, rep);
    }
    out
}
