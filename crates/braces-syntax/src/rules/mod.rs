mod tsx_inherit;
mod verify;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use ast_grep_config::{CombinedScan, GlobalRules, RuleCollection, RuleConfig, Severity as SgSeverity};
use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, Node, NodeMatch};
use braces_ir::{
    BracesManifest, DiagnosticFinding, FindingCategory, Severity, SourceSpan, StableFingerprint,
};
use serde::{Deserialize, Serialize};

use crate::builtin_packs::BUILTIN_PACK_ENTRIES;
use crate::escape_hatches::is_rust_cfg_test_item;
use crate::normalize::{
    AlphaBindingCache, enclosing_symbol_qualname, normalized_subtree_blake3_cached,
};
use crate::semantic_rules::{
    ScopedTypeEnv, SemanticBlock, extract_l2_rule_metadata, matches_semantic_constraints,
};
use crate::{BracesLang, SyntaxError};

pub use self::verify::verify_rule_suite;

/// Metadata summary of an active rule loaded into `braces`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSummary {
    pub id: String,
    pub language: String,
    pub severity: Severity,
    pub message: String,
    pub description: String,
}

/// Declarative test case verifying a single rule (`valid` must not match; `invalid` must match).
#[derive(Debug, Clone, Deserialize)]
pub struct RuleTestCase {
    pub id: String,
    #[serde(default)]
    pub valid: Vec<String>,
    #[serde(default)]
    pub invalid: Vec<String>,
}

/// Failure record emitted when a rule fails its self-test meta-invariant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleTestFailure {
    pub rule_id: String,
    pub reason: String,
}

/// Result of running `braces test-rules` over all loaded rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleTestReport {
    pub total_rules: usize,
    pub passed: usize,
    pub failures: Vec<RuleTestFailure>,
}

impl RuleTestReport {
    /// Returns `true` when every loaded rule has valid tests and passed all assertions.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.failures.is_empty()
    }
}

/// Loaded rule collection paired with mandatory rule-test definitions, semantic predicates, counterexample descriptions, and content digests.
pub struct LoadedRuleSuite {
    pub collection: RuleCollection<BracesLang>,
    pub rules_by_id: BTreeMap<String, RuleConfig<BracesLang>>,
    pub tests: BTreeMap<String, RuleTestCase>,
    pub semantic_constraints: BTreeMap<String, SemanticBlock>,
    pub descriptions: BTreeMap<String, String>,
    pub builtin_rule_ids: BTreeSet<String>,
    pub rule_content_hashes: BTreeMap<String, String>,
}

impl LoadedRuleSuite {
    /// Returns active rule summaries sorted deterministically by `(language, id)`.
    #[must_use]
    pub fn active_rule_summaries(&self) -> Vec<RuleSummary> {
        let mut summaries: Vec<RuleSummary> = self
            .rules_by_id
            .values()
            .map(|rule| RuleSummary {
                id: rule.id.clone(),
                language: rule.language.canonical_name().to_string(),
                severity: map_severity(&rule.severity),
                message: rule.message.clone(),
                description: self
                    .descriptions
                    .get(&rule.id)
                    .cloned()
                    .unwrap_or_default(),
            })
            .collect();
        summaries.sort_by(|a, b| a.language.cmp(&b.language).then_with(|| a.id.cmp(&b.id)));
        summaries
    }
}

/// Computes a deterministic `BLAKE3` digest over all active rule bodies, descriptions, and semantic predicates.
#[must_use]
pub fn compute_suite_digest(suite: &LoadedRuleSuite) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"braces:rules:v5\0");
    for (id, rule) in &suite.rules_by_id {
        hasher.update(id.as_bytes());
        hasher.update(b":");
        hasher.update(rule.language.canonical_name().as_bytes());
        hasher.update(b":");
        if let Some(body_hash) = suite.rule_content_hashes.get(id) {
            hasher.update(body_hash.as_bytes());
        }
        if let Some(sem) = suite.semantic_constraints.get(id)
            && let Ok(sem_json) = serde_json::to_string(sem)
        {
            hasher.update(b":sem=");
            hasher.update(sem_json.as_bytes());
        }
        hasher.update(b"\0");
    }
    hasher.finalize().to_hex().to_string()
}

/// Loads built-in starter rules and any repo-local rules configured in `manifest`.
pub fn load_rule_suite(
    repo_root: &Path,
    manifest: &BracesManifest,
) -> Result<LoadedRuleSuite, SyntaxError> {
    let globals = GlobalRules::default();
    let mut acc = SuiteLoadAcc::default();

    if manifest.rules.use_builtin_packs {
        load_builtin_packs(&globals, &mut acc)?;
    }
    load_repo_rule_dirs(repo_root, &manifest.rules.dirs, &globals, &mut acc)?;
    load_repo_test_dirs(repo_root, &manifest.rules.test_dirs, &mut acc.tests)?;

    let filtered = filter_active_rules(acc.configs, manifest, &globals)?;
    let collection = RuleCollection::try_new(filtered.all)?;
    Ok(LoadedRuleSuite {
        collection,
        rules_by_id: filtered.by_id,
        tests: acc.tests,
        semantic_constraints: acc.sem,
        descriptions: acc.descriptions,
        builtin_rule_ids: acc.builtin_ids,
        rule_content_hashes: acc.hashes,
    })
}

#[derive(Default)]
struct SuiteLoadAcc {
    configs: Vec<RuleConfig<BracesLang>>,
    tests: BTreeMap<String, RuleTestCase>,
    sem: BTreeMap<String, SemanticBlock>,
    descriptions: BTreeMap<String, String>,
    builtin_ids: BTreeSet<String>,
    hashes: BTreeMap<String, String>,
}

struct FilteredRules {
    by_id: BTreeMap<String, RuleConfig<BracesLang>>,
    all: Vec<RuleConfig<BracesLang>>,
}

fn filter_active_rules(
    configs: Vec<RuleConfig<BracesLang>>,
    manifest: &BracesManifest,
    globals: &GlobalRules,
) -> Result<FilteredRules, SyntaxError> {
    let disabled_ids: BTreeSet<&str> = manifest
        .rules
        .disabled_rules
        .iter()
        .map(String::as_str)
        .collect();
    let disabled_langs = collect_disabled_langs(manifest);
    let mut rules_by_id: BTreeMap<String, RuleConfig<BracesLang>> = BTreeMap::new();
    let mut collection_configs: Vec<RuleConfig<BracesLang>> = Vec::new();

    for raw_yaml_cfg in configs {
        if disabled_ids.contains(raw_yaml_cfg.id.as_str())
            || disabled_langs.contains(&raw_yaml_cfg.language)
        {
            continue;
        }
        if !matches!(raw_yaml_cfg.severity, SgSeverity::Off) {
            let id = raw_yaml_cfg.id.clone();
            rules_by_id.insert(id, clone_rule_for_lookup(&raw_yaml_cfg, globals)?);
        }
        collection_configs.push(raw_yaml_cfg);
    }
    let derived_tsx = tsx_inherit::derive_tsx_rules(&collection_configs, &disabled_langs, globals);
    collection_configs.extend(derived_tsx);
    Ok(FilteredRules {
        by_id: rules_by_id,
        all: collection_configs,
    })
}

fn collect_disabled_langs(manifest: &BracesManifest) -> BTreeSet<BracesLang> {
    manifest
        .languages
        .iter()
        .filter(|(_, cfg)| !cfg.enabled)
        .filter_map(|(name, _)| BracesLang::from_str(name).ok())
        .collect()
}

fn clone_rule_for_lookup(
    cfg: &RuleConfig<BracesLang>,
    globals: &GlobalRules,
) -> Result<RuleConfig<BracesLang>, SyntaxError> {
    RuleConfig::try_from((**cfg).clone(), globals)
        .map_err(|err| SyntaxError::RuleConfig(err.to_string()))
}

fn load_builtin_packs(globals: &GlobalRules, acc: &mut SuiteLoadAcc) -> Result<(), SyntaxError> {
    for entry in BUILTIN_PACK_ENTRIES {
        let raw_hash = blake3::hash(entry.rule_yaml.as_bytes()).to_hex().to_string();
        let meta = extract_l2_rule_metadata(entry.rule_yaml)?;
        acc.sem.extend(meta.semantic_blocks);
        acc.descriptions.extend(meta.descriptions);
        let mut parsed =
            ast_grep_config::from_yaml_string::<BracesLang>(&meta.clean_yaml, globals)
                .map_err(|err| SyntaxError::RuleConfig(format!("{}: {err}", entry.pack)))?;
        for r in &parsed {
            acc.builtin_ids.insert(r.id.clone());
            acc.hashes.insert(r.id.clone(), raw_hash.clone());
        }
        acc.configs.append(&mut parsed);

        let parsed_tests: Vec<RuleTestCase> = serde_saphyr::from_multiple(entry.test_yaml)
            .map_err(|err| SyntaxError::RuleTestParse(format!("{}: {err}", entry.pack)))?;
        for case in parsed_tests {
            acc.tests.insert(case.id.clone(), case);
        }
    }
    Ok(())
}

fn load_repo_rule_dirs(
    repo_root: &Path,
    dirs: &[String],
    globals: &GlobalRules,
    acc: &mut SuiteLoadAcc,
) -> Result<(), SyntaxError> {
    for rel_dir in dirs {
        for path in collect_yaml_files(&repo_root.join(rel_dir))? {
            let raw = fs::read_to_string(&path)?;
            let raw_hash = blake3::hash(raw.as_bytes()).to_hex().to_string();
            let meta = extract_l2_rule_metadata(&raw)?;
            acc.sem.extend(meta.semantic_blocks);
            acc.descriptions.extend(meta.descriptions);
            let mut parsed =
                ast_grep_config::from_yaml_string::<BracesLang>(&meta.clean_yaml, globals)
                    .map_err(|err| SyntaxError::RuleConfig(format!("{}: {err}", path.display())))?;
            for r in &parsed {
                acc.hashes.insert(r.id.clone(), raw_hash.clone());
            }
            acc.configs.append(&mut parsed);
        }
    }
    Ok(())
}

fn load_repo_test_dirs(
    repo_root: &Path,
    dirs: &[String],
    tests: &mut BTreeMap<String, RuleTestCase>,
) -> Result<(), SyntaxError> {
    for rel_dir in dirs {
        for path in collect_yaml_files(&repo_root.join(rel_dir))? {
            let raw = fs::read_to_string(&path)?;
            let parsed: Vec<RuleTestCase> = serde_saphyr::from_multiple(&raw)
                .map_err(|err| SyntaxError::RuleTestParse(format!("{}: {err}", path.display())))?;
            for case in parsed {
                tests.insert(case.id.clone(), case);
            }
        }
    }
    Ok(())
}

fn collect_yaml_files(dir: &Path) -> Result<Vec<PathBuf>, SyntaxError> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        scan_yaml_dir(&cur, &mut stack, &mut files)?;
    }
    files.sort();
    Ok(files)
}

fn scan_yaml_dir(
    cur: &Path,
    stack: &mut Vec<PathBuf>,
    files: &mut Vec<PathBuf>,
) -> Result<(), SyntaxError> {
    for entry in fs::read_dir(cur)? {
        let path = entry?.path();
        if path.is_dir() {
            stack.push(path);
        } else if is_yaml_ext(&path) {
            files.push(path);
        }
    }
    Ok(())
}

fn is_yaml_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "yml" | "yaml"))
}

/// Executes all matching YAML rules for a single parsed file and returns normalized diagnostics.
#[must_use]
pub fn scan_file_rules(
    rel_path: &str,
    lang: BracesLang,
    root: &AstGrep<StrDoc<BracesLang>>,
    type_env: &ScopedTypeEnv,
    suite: &LoadedRuleSuite,
) -> Vec<DiagnosticFinding> {
    let active_rules = suite.collection.get_rule_from_lang(Path::new(rel_path), lang);
    if active_rules.is_empty() {
        return Vec::new();
    }
    let test_active_ids = rust_test_active_rule_ids(suite, lang);
    let combined = CombinedScan::new(active_rules);
    let scan_res = combined.scan(root, false);
    let mut alpha_cache = AlphaBindingCache::default();
    let mut findings = Vec::new();
    for (rule, matches) in scan_res.matches {
        let sem_block = suite.semantic_constraints.get(&rule.id);
        let allow_in_cfg_test = test_active_ids
            .as_ref()
            .is_none_or(|ids| ids.contains(&rule.id));
        let description = suite.descriptions.get(&rule.id).map(String::as_str);
        let match_ctx = RuleMatchCtx {
            rel_path,
            lang,
            description,
        };
        for nm in matches {
            if !should_emit_rule_match(&nm, lang, allow_in_cfg_test, sem_block, type_env) {
                continue;
            }
            findings.push(node_match_to_finding(match_ctx, rule, &nm, &mut alpha_cache));
        }
    }
    findings
}

pub(crate) fn rust_test_active_rule_ids(
    suite: &LoadedRuleSuite,
    lang: BracesLang,
) -> Option<BTreeSet<String>> {
    if lang != BracesLang::Rust {
        return None;
    }
    let test_rules = suite
        .collection
        .get_rule_from_lang(Path::new("src/tests/braces_inline_test.rs"), lang);
    Some(test_rules.into_iter().map(|r| r.id.clone()).collect())
}

pub(crate) fn should_emit_rule_match(
    nm: &NodeMatch<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    allow_in_cfg_test: bool,
    sem_block: Option<&SemanticBlock>,
    type_env: &ScopedTypeEnv,
) -> bool {
    if !allow_in_cfg_test && is_inside_rust_cfg_test(nm.get_node()) {
        return false;
    }
    if let Some(block) = sem_block
        && !matches_semantic_constraints(nm, lang, block, type_env)
    {
        return false;
    }
    true
}

pub(crate) fn is_inside_rust_cfg_test(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    node.ancestors().any(|anc| is_rust_cfg_test_item(&anc))
}

#[derive(Clone, Copy)]
struct RuleMatchCtx<'a> {
    rel_path: &'a str,
    lang: BracesLang,
    description: Option<&'a str>,
}

fn node_match_to_finding(
    ctx: RuleMatchCtx<'_>,
    rule: &RuleConfig<BracesLang>,
    nm: &NodeMatch<'_, StrDoc<BracesLang>>,
    alpha_cache: &mut AlphaBindingCache,
) -> DiagnosticFinding {
    let node = nm.get_node();
    let qualname = enclosing_symbol_qualname(node, ctx.lang);
    let ast_hash = normalized_subtree_blake3_cached(node, alpha_cache);
    let fingerprint = StableFingerprint::compute("braces-ast", &rule.id, &qualname, &ast_hash);
    let start = node.start_pos();
    let end = node.end_pos();
    DiagnosticFinding {
        tool: "braces-ast".to_string(),
        rule_id: rule.id.clone(),
        category: FindingCategory::RuleViolation,
        severity: map_severity(&rule.severity),
        message: rule.get_message(nm),
        file_path: ctx.rel_path.to_string(),
        span: SourceSpan {
            start_line: u32::try_from(start.line() + 1).unwrap_or(u32::MAX),
            start_col: u32::try_from(start.column(node) + 1).unwrap_or(u32::MAX),
            end_line: u32::try_from(end.line() + 1).unwrap_or(u32::MAX),
            end_col: u32::try_from(end.column(node) + 1).unwrap_or(u32::MAX),
        },
        fingerprint,
        suppression_reason: None,
        description: ctx.description.map(ToString::to_string),
        proof_class: None,
        shape_metric: None,
    }
}

const fn map_severity(severity: &SgSeverity) -> Severity {
    match severity {
        SgSeverity::Error => Severity::Error,
        SgSeverity::Warning => Severity::Warning,
        SgSeverity::Hint | SgSeverity::Info | SgSeverity::Off => Severity::Note,
    }
}
