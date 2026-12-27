use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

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

/// Ground-truth dual-corpus backtest report separating `valid_corpus` false positives from `bug_seed_corpus` recall.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DualCorpusBacktestReport {
    pub rule_id: String,
    pub valid_scanned: usize,
    pub valid_total_hits: usize,
    pub false_positives: usize,
    pub false_positive_files: Vec<String>,
    pub false_positive_rate: f64,
    pub bug_seeds_scanned: usize,
    pub detected_bugs: usize,
    pub missed_bug_files: Vec<String>,
    pub recall: f64,
    pub passed_zero_fp: bool,
}

struct CompiledLearnRule {
    rule_id: String,
    target_lang: Option<BracesLang>,
    collection: RuleCollection<BracesLang>,
    semantic_blocks: std::collections::BTreeMap<String, braces_syntax::SemanticBlock>,
}

struct CorpusScanCounts {
    scanned: usize,
    total_hits: usize,
    hit_files: Vec<String>,
    missed_files: Vec<String>,
}

/// Validates that a rule identifier is non-empty and contains only `[a-zA-Z0-9_-]`.
pub(crate) fn validate_rule_id(rule_id: &str) -> Result<(), LearnError> {
    let valid = !rule_id.is_empty()
        && rule_id.len() <= 128
        && rule_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !valid {
        return Err(LearnError::Synthesis(format!(
            "invalid rule_id `{rule_id}`: must be 1..=128 chars matching [a-zA-Z0-9_-]"
        )));
    }
    Ok(())
}

/// Evaluates a YAML rule against labeled `valid_corpus_files` (requiring 0 false positives)
/// and `bug_seed_corpus_files` (measuring true `recall = detected_bugs / bug_seeds_scanned`).
pub fn backtest_rule_with_corpora(
    rule_yaml: &str,
    valid_corpus_files: &[PathBuf],
    bug_seed_corpus_files: &[PathBuf],
) -> Result<DualCorpusBacktestReport, LearnError> {
    let compiled = compile_learn_rule(rule_yaml)?;
    let valid_scan = scan_labeled_corpus(&compiled, valid_corpus_files)?;
    let bug_scan = scan_labeled_corpus(&compiled, bug_seed_corpus_files)?;

    let false_positives = valid_scan.hit_files.len();
    let false_positive_rate = ratio(false_positives, valid_scan.scanned);
    let detected_bugs = bug_scan.hit_files.len();
    let recall = ratio(detected_bugs, bug_scan.scanned);

    Ok(DualCorpusBacktestReport {
        rule_id: compiled.rule_id,
        valid_scanned: valid_scan.scanned,
        valid_total_hits: valid_scan.total_hits,
        false_positives,
        false_positive_files: valid_scan.hit_files,
        false_positive_rate,
        bug_seeds_scanned: bug_scan.scanned,
        detected_bugs,
        missed_bug_files: bug_scan.missed_files,
        recall,
        passed_zero_fp: false_positives == 0,
    })
}

/// Runs a synthesized rule across all repository source files and optionally persists rule + test YAML.
pub fn backtest_and_persist_rule(
    repo_root: &Path,
    manifest: &BracesManifest,
    bundle: &SynthesizedRuleBundle,
    mode: WriteRuleMode,
) -> Result<CorpusBacktestReport, LearnError> {
    validate_rule_id(&bundle.rule_id)?;
    let raw_files = collect_target_files(repo_root, &manifest.project.ignores)?;
    let files = filter_files_by_language_roots(raw_files, &manifest.languages)?;
    let invalid_seeds = extract_invalid_snippets_from_test_yaml(&bundle.test_yaml);
    let (valid_paths, bug_seed_paths) = partition_repo_corpora(files, &invalid_seeds);

    let dual = backtest_rule_with_corpora(&bundle.rule_yaml, &valid_paths, &bug_seed_paths)?;
    let hit_files = dual
        .false_positive_files
        .iter()
        .map(|p| relativize_path(repo_root, p))
        .collect();
    let recall = if dual.bug_seeds_scanned > 0 {
        dual.recall
    } else {
        measure_inline_seed_recall(&bundle.rule_yaml, &invalid_seeds)?
    };

    let (written_rule_path, written_test_path) = if mode == WriteRuleMode::WriteToRepo {
        persist_bundle(repo_root, manifest, bundle)?
    } else {
        (None, None)
    };

    Ok(CorpusBacktestReport {
        rule_id: bundle.rule_id.clone(),
        scanned_files: dual.valid_scanned + dual.bug_seeds_scanned,
        corpus_hits: dual.valid_total_hits,
        hit_files,
        self_test_passed: recall > 0.0 || invalid_seeds.is_empty(),
        recall,
        false_positive_rate: dual.false_positive_rate,
        written_rule_path,
        written_test_path,
    })
}

fn partition_repo_corpora(
    files: Vec<(PathBuf, String, BracesLang)>,
    invalid_seeds: &BTreeSet<String>,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut valid_paths = Vec::new();
    let mut bug_seed_paths = Vec::new();
    for (abs, rel, _) in files {
        if is_test_path(&rel) {
            continue;
        }
        let is_before_seed = !invalid_seeds.is_empty()
            && fs::read_to_string(&abs).is_ok_and(|src| invalid_seeds.contains(src.trim()));
        if is_before_seed {
            bug_seed_paths.push(abs);
        } else {
            valid_paths.push(abs);
        }
    }
    (valid_paths, bug_seed_paths)
}

#[derive(Deserialize)]
struct RuleTestYamlSeed {
    #[serde(default)]
    invalid: Vec<String>,
}

fn extract_invalid_snippets_from_test_yaml(test_yaml: &str) -> BTreeSet<String> {
    let Ok(parsed) = serde_saphyr::from_str::<RuleTestYamlSeed>(test_yaml) else {
        return BTreeSet::new();
    };
    parsed
        .invalid
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn measure_inline_seed_recall(
    rule_yaml: &str,
    invalid_seeds: &BTreeSet<String>,
) -> Result<f64, LearnError> {
    if invalid_seeds.is_empty() {
        return Ok(0.0);
    }
    let compiled = compile_learn_rule(rule_yaml)?;
    let Some(lang) = compiled.target_lang else {
        return Ok(0.0);
    };
    let mut detected = 0usize;
    for snippet in invalid_seeds {
        let root = AstGrep::new(snippet, lang);
        let hits = count_semantic_matches(
            &compiled.collection,
            &compiled.semantic_blocks,
            lang,
            "inline_bug_seed",
            &root,
        );
        if hits > 0 {
            detected += 1;
        }
    }
    Ok(ratio(detected, invalid_seeds.len()))
}

fn compile_learn_rule(rule_yaml: &str) -> Result<CompiledLearnRule, LearnError> {
    let meta = extract_l2_rule_metadata(rule_yaml)
        .map_err(|e| LearnError::Synthesis(e.to_string()))?;
    let globals = GlobalRules::default();
    let rules = ast_grep_config::from_yaml_string::<BracesLang>(&meta.clean_yaml, &globals)
        .map_err(|e| LearnError::Synthesis(e.to_string()))?;
    let rule_id = rules
        .first()
        .map_or_else(|| "<unknown>".to_string(), |r| r.id.clone());
    let target_lang = rules.first().map(|r| r.language);
    let collection =
        RuleCollection::try_new(rules).map_err(|e| LearnError::Synthesis(e.to_string()))?;
    Ok(CompiledLearnRule {
        rule_id,
        target_lang,
        collection,
        semantic_blocks: meta.semantic_blocks,
    })
}

fn scan_labeled_corpus(
    compiled: &CompiledLearnRule,
    files: &[PathBuf],
) -> Result<CorpusScanCounts, LearnError> {
    let mut counts = CorpusScanCounts {
        scanned: 0,
        total_hits: 0,
        hit_files: Vec::new(),
        missed_files: Vec::new(),
    };
    for path in files {
        let Some(lang) = BracesLang::from_extension(path) else {
            continue;
        };
        if compiled.target_lang.is_some_and(|expected| expected != lang) {
            continue;
        }
        counts.scanned += 1;
        let display_path = path.to_string_lossy().to_string();
        let src = fs::read_to_string(path)?;
        let root = AstGrep::new(&src, lang);
        let hits = count_semantic_matches(
            &compiled.collection,
            &compiled.semantic_blocks,
            lang,
            &display_path,
            &root,
        );
        if hits > 0 {
            counts.total_hits += hits;
            counts.hit_files.push(display_path);
        } else {
            counts.missed_files.push(display_path);
        }
    }
    Ok(counts)
}

fn ratio(numerator: usize, denominator: usize) -> f64 {
    if denominator == 0 {
        0.0
    } else {
        let num_f = f64::from(u32::try_from(numerator).unwrap_or(u32::MAX));
        let den_f = f64::from(u32::try_from(denominator).unwrap_or(u32::MAX));
        num_f / den_f
    }
}

fn relativize_path(repo_root: &Path, abs_str: &str) -> String {
    let abs = Path::new(abs_str);
    abs.strip_prefix(repo_root)
        .unwrap_or(abs)
        .to_string_lossy()
        .replace('\\', "/")
}

fn persist_bundle(
    repo_root: &Path,
    manifest: &BracesManifest,
    bundle: &SynthesizedRuleBundle,
) -> Result<(Option<String>, Option<String>), LearnError> {
    validate_rule_id(&bundle.rule_id)?;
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
    write_safe_repo_file(repo_root, &rule_rel, &bundle.rule_yaml)?;
    write_safe_repo_file(repo_root, &test_rel, &bundle.test_yaml)?;
    Ok((Some(rule_rel), Some(test_rel)))
}

fn write_safe_repo_file(repo_root: &Path, rel_str: &str, content: &str) -> Result<(), LearnError> {
    let rel = Path::new(rel_str);
    if rel.is_absolute()
        || rel
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
    {
        return Err(LearnError::Synthesis(format!(
            "refusing non-contained output path `{rel_str}`"
        )));
    }
    if braces_ir::has_symlink_component(repo_root, rel) {
        return Err(LearnError::Synthesis(format!(
            "refusing symlink component in output path `{rel_str}`"
        )));
    }
    let abs = repo_root.join(rel);
    let Some(parent) = abs.parent() else {
        return Err(LearnError::Synthesis(format!(
            "output path `{rel_str}` has no parent directory"
        )));
    };
    fs::create_dir_all(parent)?;
    let canon_root = fs::canonicalize(repo_root)?;
    let canon_parent = fs::canonicalize(parent)?;
    if !canon_parent.starts_with(&canon_root) {
        return Err(LearnError::Synthesis(format!(
            "refusing output path escaping repo_root: `{rel_str}`"
        )));
    }
    if fs::symlink_metadata(&abs).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(LearnError::Synthesis(format!(
            "refusing symlink target `{rel_str}`"
        )));
    }
    fs::write(&abs, content)?;
    Ok(())
}
