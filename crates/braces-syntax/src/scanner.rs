use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use ast_grep_core::AstGrep;
use braces_ir::{
    BracesManifest, DiagnosticFinding, FileEntropyReport, FindingCategory, ScanReport, Severity,
    SourceSpan, StableFingerprint, TestAssertionFileCount,
};
use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;
use rayon::prelude::*;

use crate::entropy::analyze_file_entropy;
use crate::escape_hatches::{count_test_assertions, is_test_path, scan_escape_hatches};
use crate::rules::{LoadedRuleSuite, load_rule_suite, scan_file_rules};
use crate::{BracesLang, SyntaxError};

/// Per-file syntactic scan output returned before cross-file semantic aggregation.
pub struct FileScanOutput {
    pub findings: Vec<DiagnosticFinding>,
    pub entropy: Option<FileEntropyReport>,
    pub assertions: Option<TestAssertionFileCount>,
}

/// Scans an entire repository deterministically using AST rules, escape-hatch detectors, and entropy metrics.
pub fn scan_repository(
    repo_root: &Path,
    manifest: &BracesManifest,
) -> Result<ScanReport, SyntaxError> {
    let started = Instant::now();
    let suite = load_rule_suite(repo_root, manifest)?;
    let files = collect_target_files(repo_root, &manifest.project.ignores)?;

    let per_file: Vec<Result<FileScanOutput, SyntaxError>> = files
        .par_iter()
        .map(|(abs, rel, lang)| {
            let source = fs::read_to_string(abs)?;
            Ok(scan_source_unit(rel, *lang, &source, manifest, &suite))
        })
        .collect();

    let mut report = ScanReport {
        scanned_files_count: u64::try_from(files.len()).unwrap_or(u64::MAX),
        ..ScanReport::default()
    };
    for item in per_file {
        let out = item?;
        report.findings.extend(out.findings);
        if let Some(ent) = out.entropy {
            report.file_entropy.push(ent);
        }
        if let Some(cnt) = out.assertions {
            report.test_assertions.push(cnt);
        }
    }
    report.findings.extend(check_prompt_budgets(repo_root, manifest)?);
    sort_report(&mut report);
    report.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(report)
}

/// Runs single-file AST rules, escape-hatch detection, entropy, and assertion counting on `source`.
#[must_use]
pub fn scan_source_unit(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    manifest: &BracesManifest,
    suite: &LoadedRuleSuite,
) -> FileScanOutput {
    let root = AstGrep::new(source, lang);
    let mut findings = scan_file_rules(rel_path, lang, &root, suite);
    findings.extend(scan_escape_hatches(
        rel_path,
        lang,
        &root,
        &manifest.ratchet.escape_hatches,
    ));
    let entropy = analyze_file_entropy(rel_path, lang, source, &root, &manifest.ratchet.entropy);
    let assertions = if is_test_path(rel_path) {
        Some(TestAssertionFileCount {
            file_path: rel_path.to_string(),
            assertion_count: count_test_assertions(lang, &root),
        })
    } else {
        None
    };
    FileScanOutput {
        findings,
        entropy,
        assertions,
    }
}

/// Checks `AGENTS.md` and configured prompt line-budget ceilings.
pub fn check_prompt_budgets(
    repo_root: &Path,
    manifest: &BracesManifest,
) -> Result<Vec<DiagnosticFinding>, SyntaxError> {
    let mut out = Vec::new();
    for (rel_path, max_lines) in &manifest.project.prompt_max_lines {
        let abs = repo_root.join(rel_path);
        if !abs.is_file() {
            continue;
        }
        let raw = fs::read_to_string(&abs)?;
        let line_count = raw.lines().count();
        if line_count > *max_lines {
            let line_u32 = u32::try_from(line_count).unwrap_or(u32::MAX);
            let fp = StableFingerprint::compute(
                "braces-prompt",
                "prompt-entropy-ceiling",
                rel_path,
                "prompt-budget",
            );
            out.push(DiagnosticFinding {
                tool: "braces-prompt".to_string(),
                rule_id: "prompt-entropy-ceiling".to_string(),
                category: FindingCategory::PromptBudget,
                severity: Severity::Error,
                message: format!(
                    "`{rel_path}` 共 {line_count} 行，超过机械熵预算上限 {max_lines} 行；请将规则下沉为 AST/类型检查"
                ),
                file_path: rel_path.clone(),
                span: SourceSpan {
                    start_line: line_u32.max(1),
                    start_col: 1,
                    end_line: line_u32.max(1),
                    end_col: 1,
                },
                fingerprint: fp,
                suppression_reason: None,
                fix_suggestion: None,
            });
        }
    }
    Ok(out)
}

/// Walks `repo_root` respecting `.gitignore` and `ignores` globs, returning deterministic sorted file paths.
pub fn collect_target_files(
    repo_root: &Path,
    ignores: &[String],
) -> Result<Vec<(PathBuf, String, BracesLang)>, SyntaxError> {
    let ignore_set = build_glob_set(ignores)?;
    let mut files = Vec::new();
    let walker = WalkBuilder::new(repo_root).hidden(false).git_ignore(true).build();
    for entry in walker {
        let dirent = entry?;
        if !dirent.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let abs = dirent.into_path();
        let Ok(rel_raw) = abs.strip_prefix(repo_root) else {
            continue;
        };
        let rel = rel_raw.to_string_lossy().replace('\\', "/");
        if rel.starts_with(".git/") || ignore_set.is_match(&rel) {
            continue;
        }
        if let Some(lang) = BracesLang::from_extension(&abs) {
            files.push((abs, rel, lang));
        }
    }
    files.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(files)
}

fn build_glob_set(patterns: &[String]) -> Result<GlobSet, SyntaxError> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        builder.add(Glob::new(pat)?);
    }
    Ok(builder.build()?)
}

/// Deterministically sorts all findings, entropy reports, and test assertions in a `ScanReport`.
pub fn sort_report(report: &mut ScanReport) {
    report.findings.sort_by(|a, b| {
        a.file_path
            .cmp(&b.file_path)
            .then_with(|| a.span.start_line.cmp(&b.span.start_line))
            .then_with(|| a.span.start_col.cmp(&b.span.start_col))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    report.file_entropy.sort_by(|a, b| a.file_path.cmp(&b.file_path));
    report.test_assertions.sort_by(|a, b| a.file_path.cmp(&b.file_path));
}
