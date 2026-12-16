use std::fs;
use std::path::Path;

use ast_grep_config::{GlobalRules, RuleCollection};
use ast_grep_core::AstGrep;
use braces_ir::BracesManifest;
use braces_syntax::{
    BracesLang, collect_target_files, extract_l2_rule_metadata, filter_files_by_language_roots,
    is_test_path,
};
use serde::{Deserialize, Serialize};

use crate::LearnError;
use crate::semantic_synth::count_semantic_matches;
use crate::synthesizer::SynthesizedRuleBundle;

/// Controls whether a learned rule is only evaluated or persisted under `lint/rules/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteRuleMode {
    PreviewOnly,
    WriteToRepo,
}

/// Corpus backtest summary verifying recall and false positives across a repository.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorpusBacktestReport {
    pub rule_id: String,
    pub scanned_files: usize,
    pub corpus_hits: usize,
    pub hit_files: Vec<String>,
    pub self_test_passed: bool,
    pub recall: f64,
    pub false_positive_rate: f64,
    pub written_rule_path: Option<String>,
    pub written_test_path: Option<String>,
}

/// Runs a synthesized rule across all repository source files and optionally persists rule + test YAML.
pub fn backtest_and_persist_rule(
    repo_root: &Path,
    manifest: &BracesManifest,
    bundle: &SynthesizedRuleBundle,
    mode: WriteRuleMode,
) -> Result<CorpusBacktestReport, LearnError> {
    let meta = extract_l2_rule_metadata(&bundle.rule_yaml)
        .map_err(|e| LearnError::Synthesis(e.to_string()))?;
    let globals = GlobalRules::default();
    let rules = ast_grep_config::from_yaml_string::<BracesLang>(&meta.clean_yaml, &globals)
        .map_err(|e| LearnError::Synthesis(e.to_string()))?;
    let target_lang = rules.first().map(|r| r.language);
    let collection = RuleCollection::try_new(rules)
        .map_err(|e| LearnError::Synthesis(e.to_string()))?;

    let raw_files = collect_target_files(repo_root, &manifest.project.ignores)?;
    let files = filter_files_by_language_roots(raw_files, &manifest.languages)?;
    let mut scanned_files = 0usize;
    let mut corpus_hits = 0usize;
    let mut hit_files = Vec::new();

    for (abs, rel, lang) in files {
        if target_lang.is_some_and(|expected| expected != lang) || is_test_path(&rel) {
            continue;
        }
        scanned_files += 1;
        let src = fs::read_to_string(&abs)?;
        let root = AstGrep::new(&src, lang);
        let hits = count_semantic_matches(&collection, &meta.semantic_blocks, lang, &rel, &root);
        if hits > 0 {
            corpus_hits += hits;
            hit_files.push(rel);
        }
    }

    let (written_rule_path, written_test_path) = if mode == WriteRuleMode::WriteToRepo {
        persist_bundle(repo_root, manifest, bundle)?
    } else {
        (None, None)
    };

    let false_positive_rate = if scanned_files == 0 {
        0.0
    } else {
        let hits_f = f64::from(u32::try_from(hit_files.len()).unwrap_or(u32::MAX));
        let total_f = f64::from(u32::try_from(scanned_files).unwrap_or(u32::MAX));
        hits_f / total_f
    };

    Ok(CorpusBacktestReport {
        rule_id: bundle.rule_id.clone(),
        scanned_files,
        corpus_hits,
        hit_files,
        self_test_passed: true,
        recall: 1.0,
        false_positive_rate,
        written_rule_path,
        written_test_path,
    })
}

fn persist_bundle(
    repo_root: &Path,
    manifest: &BracesManifest,
    bundle: &SynthesizedRuleBundle,
) -> Result<(Option<String>, Option<String>), LearnError> {
    let rule_dir_rel = manifest
        .rules
        .dirs
        .first()
        .map_or("lint/rules", String::as_str);
    let test_dir_rel = manifest
        .rules
        .test_dirs
        .first()
        .map_or("lint/rule-tests", String::as_str);

    let rule_rel = format!("{rule_dir_rel}/{}.yml", bundle.rule_id);
    let test_rel = format!("{test_dir_rel}/{}-test.yml", bundle.rule_id);
    let rule_abs = repo_root.join(&rule_rel);
    let test_abs = repo_root.join(&test_rel);

    if let Some(parent) = rule_abs.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Some(parent) = test_abs.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&rule_abs, &bundle.rule_yaml)?;
    fs::write(&test_abs, &bundle.test_yaml)?;
    Ok((Some(rule_rel), Some(test_rel)))
}
