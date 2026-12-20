use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use ast_grep_core::AstGrep;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{
    BracesManifest, DiagnosticFinding, FileEntropyReport, FindingCategory, IgnoreMatcher,
    LanguagePackConfig, ScanReport, Severity, SourceSpan, StableFingerprint,
    TestAssertionFileCount,
};
use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;

use crate::entropy::analyze_file_entropy;
use crate::escape_hatches::{count_test_assertions, is_test_path, scan_escape_hatches};
use crate::rules::{LoadedRuleSuite, scan_file_rules};
use crate::semantic_rules::ScopedTypeEnv;
use crate::shape::scan_codebase_shape_with_env;
use crate::{BracesLang, SyntaxError};

/// Per-file syntactic scan output returned before cross-file semantic aggregation.
pub struct FileScanOutput {
    pub findings: Vec<DiagnosticFinding>,
    pub entropy: Option<FileEntropyReport>,
    pub assertions: Option<TestAssertionFileCount>,
}

/// Borrowed parsed source context passed into [`scan_parsed_unit`].
pub struct ParsedSourceUnit<'a> {
    pub rel_path: &'a str,
    pub lang: BracesLang,
    pub source: &'a str,
    pub root: &'a AstGrep<StrDoc<BracesLang>>,
    pub type_env: &'a ScopedTypeEnv,
}

/// Runs single-file AST rules, escape hatches, codebase shape, entropy, and assertion counting on a pre-parsed AST.
#[must_use]
pub fn scan_parsed_unit(
    unit: &ParsedSourceUnit<'_>,
    manifest: &BracesManifest,
    suite: &LoadedRuleSuite,
) -> FileScanOutput {
    let mut findings = scan_file_rules(unit.rel_path, unit.lang, unit.root, unit.type_env, suite);
    let escapes = scan_escape_hatches(
        unit.rel_path,
        unit.lang,
        unit.root,
        &manifest.ratchet.escape_hatches,
        Some(unit.type_env),
    );
    let covered_as_any: Vec<SourceSpan> = findings
        .iter()
        .filter(|f| matches!(f.rule_id.as_str(), "ts-no-as-any" | "tsx-no-as-any"))
        .map(|f| f.span)
        .collect();
    let covered_js_catch: Vec<SourceSpan> = findings
        .iter()
        .filter(|f| f.rule_id == "js-no-empty-catch")
        .map(|f| f.span)
        .collect();
    findings.extend(escapes.into_iter().filter(|ef| {
        let dup_any = ef.rule_id == "escape-ts-any-type"
            && covered_as_any.iter().any(|s| span_encloses(*s, ef.span));
        let dup_js_catch = ef.rule_id == "escape-js-empty-catch"
            && covered_js_catch.iter().any(|s| span_encloses(*s, ef.span));
        !(dup_any || dup_js_catch)
    }));
    let seam_names = manifest.domain_seam_names();
    findings.extend(scan_codebase_shape_with_env(
        unit,
        &manifest.ratchet.shape,
        &seam_names,
    ));
    let entropy = analyze_file_entropy(
        unit.rel_path,
        unit.lang,
        unit.source,
        unit.root,
        &manifest.ratchet.entropy,
    );
    let assertions = if is_test_path(unit.rel_path) {
        Some(TestAssertionFileCount {
            file_path: unit.rel_path.to_string(),
            assertion_count: count_test_assertions(unit.lang, unit.root),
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

const fn span_encloses(outer: SourceSpan, inner: SourceSpan) -> bool {
    let starts_ok = (outer.start_line < inner.start_line)
        || (outer.start_line == inner.start_line && outer.start_col <= inner.start_col);
    let ends_ok = (inner.end_line < outer.end_line)
        || (inner.end_line == outer.end_line && inner.end_col <= outer.end_col);
    starts_ok && ends_ok
}

/// Filters walked repository files according to `[languages.<lang>].enabled` and `roots` globs.
pub fn filter_files_by_language_roots(
    files: Vec<(PathBuf, String, BracesLang)>,
    languages: &BTreeMap<String, LanguagePackConfig>,
) -> Result<Vec<(PathBuf, String, BracesLang)>, SyntaxError> {
    if languages.is_empty() {
        return Ok(files);
    }
    let compiled = compile_language_filters(languages)?;
    let out = files
        .into_iter()
        .filter(|(_, rel, lang)| language_allows_file(*lang, rel, &compiled))
        .collect();
    Ok(out)
}

struct CompiledLangFilter {
    enabled: bool,
    roots: Option<GlobSet>,
}

fn compile_language_filters(
    languages: &BTreeMap<String, LanguagePackConfig>,
) -> Result<BTreeMap<BracesLang, CompiledLangFilter>, SyntaxError> {
    let mut map = BTreeMap::new();
    for (name, cfg) in languages {
        let Ok(lang) = BracesLang::from_str(name) else {
            continue;
        };
        let roots = if cfg.roots.is_empty() {
            None
        } else {
            Some(build_root_glob_set(&cfg.roots)?)
        };
        map.insert(
            lang,
            CompiledLangFilter {
                enabled: cfg.enabled,
                roots,
            },
        );
    }
    Ok(map)
}

fn build_root_glob_set(roots: &[String]) -> Result<GlobSet, SyntaxError> {
    let mut builder = GlobSetBuilder::new();
    for raw in roots {
        let trimmed = raw.trim().trim_end_matches('/');
        builder.add(Glob::new(trimmed)?);
        if !trimmed.contains(['*', '?', '[', '{']) {
            builder.add(Glob::new(&format!("{trimmed}/**"))?);
        }
    }
    Ok(builder.build()?)
}

fn language_allows_file(
    lang: BracesLang,
    rel_path: &str,
    filters: &BTreeMap<BracesLang, CompiledLangFilter>,
) -> bool {
    let Some(filter) = filters.get(&lang) else {
        return true;
    };
    if !filter.enabled {
        return false;
    }
    filter
        .roots
        .as_ref()
        .is_none_or(|gs| gs.is_match(rel_path))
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
                    "`{rel_path}` has {line_count} lines, exceeding mechanical prompt budget {max_lines}; move rules into deterministic AST/type checks"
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
                description: None,
                proof_class: None,
                shape_metric: None,
            });
        }
    }
    Ok(out)
}

/// Walks `repo_root` respecting `.gitignore` and `ignores` globs (including `!pattern` re-inclusions), returning deterministic sorted file paths.
pub fn collect_target_files(
    repo_root: &Path,
    ignores: &[String],
) -> Result<Vec<(PathBuf, String, BracesLang)>, SyntaxError> {
    let matcher = compile_syntax_ignores(ignores)?;
    let prune_matcher = matcher.clone();
    let root_buf = repo_root.to_path_buf();
    let mut files = Vec::new();
    let walker = WalkBuilder::new(repo_root)
        .hidden(false)
        .git_ignore(true)
        .filter_entry(move |entry| {
            if entry.depth() == 0 {
                return true;
            }
            if !entry.file_type().is_some_and(|ft| ft.is_dir()) {
                return true;
            }
            if entry.file_name() == ".git" {
                return false;
            }
            let Ok(rel_raw) = entry.path().strip_prefix(&root_buf) else {
                return true;
            };
            let rel = rel_raw.to_string_lossy().replace('\\', "/");
            !prune_matcher.can_prune_dir(&rel)
        })
        .build();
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
        if rel.starts_with(".git/") || matcher.is_ignored(&rel) {
            continue;
        }
        if let Some(lang) = BracesLang::from_extension(&abs) {
            files.push((abs, rel, lang));
        }
    }
    files.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(files)
}

fn compile_syntax_ignores(ignores: &[String]) -> Result<IgnoreMatcher, SyntaxError> {
    for pat in ignores {
        let trimmed = pat.trim();
        let body = trimmed.strip_prefix('!').map_or(trimmed, str::trim);
        Glob::new(body)?;
    }
    IgnoreMatcher::compile(ignores).map_err(|err| SyntaxError::RuleConfig(err.to_string()))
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
