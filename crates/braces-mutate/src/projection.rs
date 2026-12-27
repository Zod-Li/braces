use std::collections::BTreeMap;

use braces_ir::FileSemanticFacts;
use serde::{Deserialize, Serialize};

use crate::ingest::{MutantStatus, MutationReport};

/// Redacted contract-level test-strength gap attributed to a package public surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicSymbolGap {
    pub pub_qualname: String,
    pub uncovered_branches: usize,
    pub survived_mutants: usize,
}

/// Zero-leakage mutation verdict projected for the `BlindTester` principal (no file paths, lines, or operators).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindMutationSummary {
    pub passed: bool,
    pub under_tested_public_symbols: Vec<PublicSymbolGap>,
}

/// Projects surviving, timed-out, and uncovered mutants to package-level public surfaces
/// without leaking file paths, line numbers, internal symbol names, or mutation operators.
#[must_use]
pub fn project_blind_tdd_summary(
    report: &MutationReport,
    facts: &[FileSemanticFacts],
) -> BlindMutationSummary {
    let by_file: BTreeMap<String, &str> = facts
        .iter()
        .map(|f| (f.file_path.replace('\\', "/"), f.package.as_str()))
        .collect();
    let mut buckets: BTreeMap<String, (usize, usize)> = BTreeMap::new();

    for outcome in &report.outcomes {
        if !matches!(
            outcome.status,
            MutantStatus::Survived
                | MutantStatus::NoCoverage
                | MutantStatus::TimedOut
                | MutantStatus::Suppressed
        ) {
            continue;
        }
        let norm_path = outcome.file_path.replace('\\', "/");
        let bucket = resolve_package_bucket(&by_file, &norm_path);
        let entry = buckets.entry(bucket).or_insert((0, 0));
        if outcome.status == MutantStatus::NoCoverage {
            entry.0 += 1;
        } else {
            entry.1 += 1;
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

fn resolve_package_bucket(by_file: &BTreeMap<String, &str>, norm_path: &str) -> String {
    if let Some(pkg) = by_file.get(norm_path) {
        return format!("{pkg}::<public_surface>");
    }
    let suffix = format!("/{norm_path}");
    by_file
        .iter()
        .find(|(k, _)| k.ends_with(&suffix) || norm_path.ends_with(&format!("/{k}")))
        .map_or_else(
            || "<public_surface>".to_string(),
            |(_, pkg)| format!("{pkg}::<public_surface>"),
        )
}
