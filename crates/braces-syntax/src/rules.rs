use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use ast_grep_config::{CombinedScan, GlobalRules, RuleCollection, RuleConfig, Severity as SgSeverity};
use ast_grep_core::replacer::Replacer;
use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, NodeMatch};
use braces_ir::{
    BracesManifest, DiagnosticFinding, FindingCategory, Severity, SourceSpan, StableFingerprint,
};
use serde::Deserialize;

use crate::normalize::{enclosing_symbol_qualname, normalized_subtree_blake3};
use crate::semantic_rules::{
    SemanticBlock, extract_local_var_types, matches_semantic_constraints, strip_semantic_blocks,
};
use crate::{BracesLang, SyntaxError};

const BUILTIN_RULES: &[&str] = &[
    include_str!("../../../packs/java/rules/java-no-bigdecimal-float-or-double.yml"),
    include_str!("../../../packs/java/rules/java-no-ambient-clock.yml"),
    include_str!("../../../packs/rust/rules/rs-no-stringly-side.yml"),
    include_str!("../../../packs/python/rules/py-no-wallclock-in-domain.yml"),
    include_str!("../../../packs/python/rules/py-no-typeerror-signature-sniff.yml"),
    include_str!("../../../packs/python/rules/py-no-lookahead-shift-bfill.yml"),
    include_str!("../../../packs/go/rules/go-no-host-exec.yml"),
    include_str!("../../../packs/typescript/rules/ts-no-as-any.yml"),
];

const BUILTIN_RULE_TESTS: &[&str] = &[
    include_str!("../../../packs/java/rule-tests/java-no-bigdecimal-float-or-double-test.yml"),
    include_str!("../../../packs/java/rule-tests/java-no-ambient-clock-test.yml"),
    include_str!("../../../packs/rust/rule-tests/rs-no-stringly-side-test.yml"),
    include_str!("../../../packs/python/rule-tests/py-no-wallclock-in-domain-test.yml"),
    include_str!("../../../packs/python/rule-tests/py-no-typeerror-signature-sniff-test.yml"),
    include_str!("../../../packs/python/rule-tests/py-no-lookahead-shift-bfill-test.yml"),
    include_str!("../../../packs/go/rule-tests/go-no-host-exec-test.yml"),
    include_str!("../../../packs/typescript/rule-tests/ts-no-as-any-test.yml"),
];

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

/// Loaded rule collection paired with mandatory rule-test definitions and semantic predicates.
pub struct LoadedRuleSuite {
    pub collection: RuleCollection<BracesLang>,
    pub rules_by_id: BTreeMap<String, RuleConfig<BracesLang>>,
    pub tests: BTreeMap<String, RuleTestCase>,
    pub semantic_constraints: BTreeMap<String, SemanticBlock>,
}

/// Loads built-in starter rules and any repo-local rules configured in `manifest`.
pub fn load_rule_suite(
    repo_root: &Path,
    manifest: &BracesManifest,
) -> Result<LoadedRuleSuite, SyntaxError> {
    let globals = GlobalRules::default();
    let mut configs: Vec<RuleConfig<BracesLang>> = Vec::new();
    let mut tests: BTreeMap<String, RuleTestCase> = BTreeMap::new();
    let mut semantic_constraints: BTreeMap<String, SemanticBlock> = BTreeMap::new();

    if manifest.rules.use_builtin_packs {
        load_builtin_packs(&globals, &mut configs, &mut tests, &mut semantic_constraints)?;
    }
    load_repo_rule_dirs(
        repo_root,
        &manifest.rules.dirs,
        &globals,
        &mut configs,
        &mut semantic_constraints,
    )?;
    load_repo_test_dirs(repo_root, &manifest.rules.test_dirs, &mut tests)?;

    let mut rules_by_id: BTreeMap<String, RuleConfig<BracesLang>> = BTreeMap::new();
    let mut collection_configs: Vec<RuleConfig<BracesLang>> = Vec::new();
    for raw_yaml_cfg in configs {
        let id = raw_yaml_cfg.id.clone();
        if !matches!(raw_yaml_cfg.severity, SgSeverity::Off) {
            rules_by_id.insert(id, clone_rule_for_lookup(&raw_yaml_cfg, &globals)?);
        }
        collection_configs.push(raw_yaml_cfg);
    }

    let collection = RuleCollection::try_new(collection_configs)?;
    Ok(LoadedRuleSuite {
        collection,
        rules_by_id,
        tests,
        semantic_constraints,
    })
}

fn clone_rule_for_lookup(
    cfg: &RuleConfig<BracesLang>,
    globals: &GlobalRules,
) -> Result<RuleConfig<BracesLang>, SyntaxError> {
    RuleConfig::try_from((**cfg).clone(), globals)
        .map_err(|err| SyntaxError::RuleConfig(err.to_string()))
}

fn load_builtin_packs(
    globals: &GlobalRules,
    configs: &mut Vec<RuleConfig<BracesLang>>,
    tests: &mut BTreeMap<String, RuleTestCase>,
    sem: &mut BTreeMap<String, SemanticBlock>,
) -> Result<(), SyntaxError> {
    for raw in BUILTIN_RULES {
        let (clean_yaml, blocks) = strip_semantic_blocks(raw)?;
        sem.extend(blocks);
        let mut parsed = ast_grep_config::from_yaml_string::<BracesLang>(&clean_yaml, globals)
            .map_err(|err| SyntaxError::RuleConfig(err.to_string()))?;
        configs.append(&mut parsed);
    }
    for raw in BUILTIN_RULE_TESTS {
        let parsed: Vec<RuleTestCase> = serde_saphyr::from_multiple(raw)
            .map_err(|err| SyntaxError::RuleTestParse(err.to_string()))?;
        for case in parsed {
            tests.insert(case.id.clone(), case);
        }
    }
    Ok(())
}

fn load_repo_rule_dirs(
    repo_root: &Path,
    dirs: &[String],
    globals: &GlobalRules,
    configs: &mut Vec<RuleConfig<BracesLang>>,
    sem: &mut BTreeMap<String, SemanticBlock>,
) -> Result<(), SyntaxError> {
    for rel_dir in dirs {
        for path in collect_yaml_files(&repo_root.join(rel_dir))? {
            let raw = fs::read_to_string(&path)?;
            let (clean_yaml, blocks) = strip_semantic_blocks(&raw)?;
            sem.extend(blocks);
            let mut parsed = ast_grep_config::from_yaml_string::<BracesLang>(&clean_yaml, globals)
                .map_err(|err| SyntaxError::RuleConfig(format!("{}: {err}", path.display())))?;
            configs.append(&mut parsed);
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

/// Verifies every loaded rule has matching `valid` & `invalid` test cases and passes all of them.
#[must_use]
pub fn verify_rule_suite(suite: &LoadedRuleSuite) -> RuleTestReport {
    let mut failures = Vec::new();
    let mut passed = 0usize;
    for (rule_id, rule) in &suite.rules_by_id {
        let sem_block = suite.semantic_constraints.get(rule_id);
        match verify_single_rule(rule_id, rule, suite.tests.get(rule_id), sem_block) {
            Ok(()) => passed += 1,
            Err(reason) => failures.push(RuleTestFailure {
                rule_id: rule_id.clone(),
                reason,
            }),
        }
    }
    RuleTestReport {
        total_rules: suite.rules_by_id.len(),
        passed,
        failures,
    }
}

fn verify_single_rule(
    rule_id: &str,
    rule: &RuleConfig<BracesLang>,
    maybe_case: Option<&RuleTestCase>,
    sem_block: Option<&SemanticBlock>,
) -> Result<(), String> {
    let case = maybe_case.ok_or_else(|| format!("missing test suite for rule `{rule_id}`"))?;
    if case.valid.is_empty() || case.invalid.is_empty() {
        return Err("rule test must include at least one `valid` and one `invalid` case".into());
    }
    let combined = CombinedScan::new(vec![rule]);
    for (idx, snippet) in case.valid.iter().enumerate() {
        if snippet_has_match(rule, &combined, snippet, sem_block) {
            return Err(format!("valid case #{idx} unexpectedly matched `{rule_id}`"));
        }
    }
    for (idx, snippet) in case.invalid.iter().enumerate() {
        if !snippet_has_match(rule, &combined, snippet, sem_block) {
            return Err(format!("invalid case #{idx} failed to match `{rule_id}`"));
        }
    }
    Ok(())
}

fn snippet_has_match(
    rule: &RuleConfig<BracesLang>,
    combined: &CombinedScan<'_, BracesLang>,
    snippet: &str,
    sem_block: Option<&SemanticBlock>,
) -> bool {
    let root = AstGrep::new(snippet, rule.language);
    let res = combined.scan(&root, false);
    if res.matches.is_empty() {
        return false;
    }
    let Some(block) = sem_block else {
        return true;
    };
    let local_types = extract_local_var_types(rule.language, &root);
    res.matches
        .into_iter()
        .flat_map(|(_, nms)| nms)
        .any(|nm| matches_semantic_constraints(&nm, rule.language, block, &local_types))
}

/// Executes all matching YAML rules for a single parsed file and returns normalized diagnostics.
#[must_use]
pub fn scan_file_rules(
    rel_path: &str,
    lang: BracesLang,
    root: &AstGrep<StrDoc<BracesLang>>,
    suite: &LoadedRuleSuite,
) -> Vec<DiagnosticFinding> {
    let active_rules = suite.collection.get_rule_from_lang(Path::new(rel_path), lang);
    if active_rules.is_empty() {
        return Vec::new();
    }
    let local_types = extract_local_var_types(lang, root);
    let combined = CombinedScan::new(active_rules);
    let scan_res = combined.scan(root, false);
    let mut findings = Vec::new();
    for (rule, matches) in scan_res.matches {
        let sem_block = suite.semantic_constraints.get(&rule.id);
        for nm in matches {
            if let Some(block) = sem_block
                && !matches_semantic_constraints(&nm, lang, block, &local_types)
            {
                continue;
            }
            findings.push(node_match_to_finding(rel_path, lang, rule, &nm));
        }
    }
    findings
}

fn node_match_to_finding(
    rel_path: &str,
    lang: BracesLang,
    rule: &RuleConfig<BracesLang>,
    nm: &NodeMatch<'_, StrDoc<BracesLang>>,
) -> DiagnosticFinding {
    let node = nm.get_node();
    let qualname = enclosing_symbol_qualname(node, lang);
    let ast_hash = normalized_subtree_blake3(node);
    let fingerprint = StableFingerprint::compute("braces-ast", &rule.id, &qualname, &ast_hash);
    let start = node.start_pos();
    let end = node.end_pos();
    let fix_suggestion = rule.fixer.first().map(|f| {
        let bytes = f.generate_replacement(nm);
        String::from_utf8_lossy(&bytes).to_string()
    });
    DiagnosticFinding {
        tool: "braces-ast".to_string(),
        rule_id: rule.id.clone(),
        category: FindingCategory::RuleViolation,
        severity: map_severity(&rule.severity),
        message: rule.get_message(nm),
        file_path: rel_path.to_string(),
        span: SourceSpan {
            start_line: u32::try_from(start.line() + 1).unwrap_or(u32::MAX),
            start_col: u32::try_from(start.column(node) + 1).unwrap_or(u32::MAX),
            end_line: u32::try_from(end.line() + 1).unwrap_or(u32::MAX),
            end_col: u32::try_from(end.column(node) + 1).unwrap_or(u32::MAX),
        },
        fingerprint,
        suppression_reason: None,
        fix_suggestion,
    }
}

const fn map_severity(severity: &SgSeverity) -> Severity {
    match severity {
        SgSeverity::Error => Severity::Error,
        SgSeverity::Warning => Severity::Warning,
        SgSeverity::Hint | SgSeverity::Info | SgSeverity::Off => Severity::Note,
    }
}
