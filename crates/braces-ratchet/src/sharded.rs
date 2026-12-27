use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::Path;

use braces_ir::{
    DiagnosticFinding, EntropyLimits, FindingCategory, ScanReport, normalize_workspace_rel,
};
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};

use crate::baseline::FunctionCeiling;
use crate::evaluator::{init_baseline, sum_assertions};
use crate::{RatchetBaseline, RatchetError, RatchetViolation, ViolationKind};

/// Schema identifier for symbol-level per-package sharded suppression files (`ADR-0008` v2).
pub const SHARDED_BASELINE_SCHEMA_V2: &str = "braces-sharded-suppressions-v2";

/// Schema identifier for `_ceilings.json` stored beside suppression shards.
pub const SHARDED_CEILINGS_SCHEMA_V1: &str = "braces-sharded-ceilings-v1";

/// Reserved filename for workspace entropy/shape/assertion ceilings under `.braces/baseline/`.
pub const CEILINGS_FILENAME: &str = "_ceilings.json";

/// Maximum permitted byte size for a single suppression shard JSON file (`4 MiB`).
pub const MAX_SHARD_BYTES: u64 = 4 * 1024 * 1024;

const PACKAGE_ROOT_DIRS: &[&str] = &[
    "crates", "packages", "apps", "services", "libs", "modules", "cmd", "pkg", "internal",
];

/// Returns `true` when `(rule_id, category)` is permanently unsuppressible via bulk baselines.
#[must_use]
pub fn is_unsuppressible_rule(rule_id: &str, category: FindingCategory) -> bool {
    category == FindingCategory::ArchitectureDag
        || rule_id.starts_with("dag-cycle")
        || rule_id.starts_with("dag-intra-package-cycle")
        || rule_id.starts_with("waiver-")
        || rule_id.starts_with("escape-test-skip")
        || matches!(
            rule_id,
            "escape-test-focus-hijack"
                | "escape-test-disabled"
                | "escape-test-source-embed"
                | "escape-test-source-introspection"
                | "test-skip-without-reason"
                | "escape-test-assertion-drop"
                | "escape-test-pollution"
                | "escape-inline-test-in-prod"
                | "dead-unwired-public-symbol"
        )
}

/// Symbol-scoped rule suppression quota with cross-file rename relocation hashes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardedRuleQuota {
    pub count: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relocation_hashes: Vec<String>,
}

/// Symbol-level package suppression shard stored at `.braces/baseline/<pkg_shard>.json`.
///
/// Hierarchy: `file_path -> symbol_qualname -> rule_id -> ShardedRuleQuota`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressionShard {
    pub schema_version: String,
    pub shard: String,
    #[serde(default)]
    pub files: BTreeMap<String, BTreeMap<String, BTreeMap<String, ShardedRuleQuota>>>,
}

impl SuppressionShard {
    /// Creates an empty shard for `shard_name`.
    #[must_use]
    pub fn new(shard_name: impl Into<String>) -> Self {
        Self {
            schema_version: SHARDED_BASELINE_SCHEMA_V2.to_string(),
            shard: shard_name.into(),
            files: BTreeMap::new(),
        }
    }

    /// Removes zero-count rules, empty symbols, and empty files from this shard.
    pub fn remove_zero_entries(&mut self) {
        self.files.retain(|_, syms| {
            syms.retain(|_, rules| {
                rules.retain(|_, quota| quota.count > 0);
                !rules.is_empty()
            });
            !syms.is_empty()
        });
    }

    /// Returns `true` when this shard contains no active suppressions.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }
}

/// Monotonic entropy, shape, and test-assertion ceilings stored at `.braces/baseline/_ceilings.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardedCeilings {
    pub schema_version: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub type_shape_ceilings: BTreeMap<String, u32>,
    #[serde(default)]
    pub file_loc_ceilings: BTreeMap<String, u32>,
    #[serde(default)]
    pub function_entropy_ceilings: BTreeMap<String, FunctionCeiling>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub shallow_module_allowances: BTreeSet<String>,
    #[serde(default)]
    pub test_assertion_files: BTreeMap<String, u32>,
    #[serde(default)]
    pub total_test_assertions: u32,
}

impl Default for ShardedCeilings {
    fn default() -> Self {
        Self {
            schema_version: SHARDED_CEILINGS_SCHEMA_V1.to_string(),
            type_shape_ceilings: BTreeMap::new(),
            file_loc_ceilings: BTreeMap::new(),
            function_entropy_ceilings: BTreeMap::new(),
            shallow_module_allowances: BTreeSet::new(),
            test_assertion_files: BTreeMap::new(),
            total_test_assertions: 0,
        }
    }
}

impl ShardedCeilings {
    /// Captures workspace entropy, shape, and test-assertion ceilings from `report`.
    #[must_use]
    pub fn from_scan_report(report: &ScanReport, limits: &EntropyLimits) -> Self {
        let base = init_baseline(report, limits);
        Self {
            schema_version: SHARDED_CEILINGS_SCHEMA_V1.to_string(),
            type_shape_ceilings: base.type_shape_ceilings,
            file_loc_ceilings: base.file_loc_ceilings,
            function_entropy_ceilings: base.function_entropy_ceilings,
            shallow_module_allowances: base.shallow_module_allowances,
            test_assertion_files: base.test_assertion_files,
            total_test_assertions: sum_assertions(report),
        }
    }

    /// Projects these ceilings into a [`RatchetBaseline`] for monotonic ceiling evaluation.
    #[must_use]
    pub fn to_ratchet_baseline(&self) -> RatchetBaseline {
        RatchetBaseline {
            type_shape_ceilings: self.type_shape_ceilings.clone(),
            file_loc_ceilings: self.file_loc_ceilings.clone(),
            function_entropy_ceilings: self.function_entropy_ceilings.clone(),
            shallow_module_allowances: self.shallow_module_allowances.clone(),
            test_assertion_files: self.test_assertion_files.clone(),
            total_test_assertions: self.total_test_assertions,
            ..RatchetBaseline::default()
        }
    }

    /// Monotonically merges `fresh` into `self`: keeps tighter (smaller) ceilings and never lowers test-assertion floors.
    pub fn merge_monotonic(&mut self, fresh: &Self) {
        self.schema_version = SHARDED_CEILINGS_SCHEMA_V1.to_string();
        for (k, &v) in &fresh.type_shape_ceilings {
            self.type_shape_ceilings
                .entry(k.clone())
                .and_modify(|cur| *cur = (*cur).min(v))
                .or_insert(v);
        }
        for (k, &v) in &fresh.file_loc_ceilings {
            self.file_loc_ceilings
                .entry(k.clone())
                .and_modify(|cur| *cur = (*cur).min(v))
                .or_insert(v);
        }
        for (k, fc) in &fresh.function_entropy_ceilings {
            self.function_entropy_ceilings
                .entry(k.clone())
                .and_modify(|cur| {
                    cur.max_loc = merge_opt_ceiling(cur.max_loc, fc.max_loc);
                    cur.max_params = merge_opt_ceiling(cur.max_params, fc.max_params);
                    cur.max_cyclomatic = merge_opt_ceiling(cur.max_cyclomatic, fc.max_cyclomatic);
                    cur.max_cognitive = merge_opt_ceiling(cur.max_cognitive, fc.max_cognitive);
                    cur.allow_shallow_wrapper &= fc.allow_shallow_wrapper;
                    cur.allow_boolean_trap &= fc.allow_boolean_trap;
                })
                .or_insert_with(|| fc.clone());
        }
        self.shallow_module_allowances
            .retain(|k| fresh.shallow_module_allowances.contains(k));
        for (k, &v) in &fresh.test_assertion_files {
            self.test_assertion_files
                .entry(k.clone())
                .and_modify(|cur| *cur = (*cur).max(v))
                .or_insert(v);
        }
        self.total_test_assertions = self.total_test_assertions.max(fresh.total_test_assertions);
    }
}

fn merge_opt_ceiling(cur: Option<u32>, next: Option<u32>) -> Option<u32> {
    match (cur, next) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, _) => None,
    }
}

/// Aggregated symbol-level per-package sharded suppression baseline (`ADR-0008`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShardedSuppressionBaseline {
    pub shards: BTreeMap<String, SuppressionShard>,
    pub ceilings: Option<ShardedCeilings>,
}

/// Summary metrics emitted by [`prune_sharded_suppressions`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneSummary {
    pub shards_before: usize,
    pub shards_after: usize,
    pub entries_before: usize,
    pub entries_after: usize,
    pub counts_reduced: u32,
}

/// Computes the deterministic collision-free shard filename stem for `file_path`.
#[must_use]
pub fn shard_name_for_path(file_path: &str) -> String {
    let norm = normalize_workspace_rel(file_path);
    let mut parts = norm.split('/').filter(|s| !s.is_empty());
    let Some(first) = parts.next() else {
        return "root".to_string();
    };
    let raw = if PACKAGE_ROOT_DIRS.contains(&first) {
        parts.next().map_or_else(
            || first.to_string(),
            |sub| format!("{first}__{sub}"),
        )
    } else if parts.next().is_some() {
        first.to_string()
    } else {
        "root".to_string()
    };
    sanitize_shard_name(&raw)
}

fn sanitize_shard_name(raw: &str) -> String {
    let mut cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", "_");
    }
    let trimmed = cleaned.trim_matches('.');
    if trimmed.is_empty() {
        "root".to_string()
    } else if trimmed == "_ceilings" {
        "pkg__ceilings".to_string()
    } else {
        trimmed.to_string()
    }
}

fn is_safe_shard_id(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && name != "."
        && name != "_ceilings"
}

fn normalize_symbol_key(sym: &str) -> String {
    let trimmed = sym.trim();
    if trimmed.is_empty() {
        "<module>".to_string()
    } else {
        trimmed.to_string()
    }
}

fn read_bounded_shard_file(path: &Path) -> Result<String, RatchetError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(RatchetError::InvalidShard(format!(
            "refusing symlink or non-regular shard file `{}`",
            path.display()
        )));
    }
    if meta.len() > MAX_SHARD_BYTES {
        return Err(RatchetError::InvalidShard(format!(
            "shard file `{}` exceeds {MAX_SHARD_BYTES}-byte limit",
            path.display()
        )));
    }
    let file = fs::File::open(path)?;
    let mut raw = String::new();
    file.take(MAX_SHARD_BYTES.saturating_add(1))
        .read_to_string(&mut raw)?;
    if (raw.len() as u64) > MAX_SHARD_BYTES {
        return Err(RatchetError::InvalidShard(format!(
            "shard file `{}` exceeds {MAX_SHARD_BYTES}-byte limit",
            path.display()
        )));
    }
    Ok(raw)
}

impl ShardedSuppressionBaseline {
    /// Loads all `*.json` suppression shards and optional `_ceilings.json` from `dir`.
    pub fn load_dir(dir: &Path) -> Result<Self, RatchetError> {
        if !dir.is_dir() {
            return Ok(Self::default());
        }
        let mut paths = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                paths.push(path);
            }
        }
        paths.sort();
        let mut baseline = Self::default();
        for path in paths {
            let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if fname == CEILINGS_FILENAME {
                let raw = read_bounded_shard_file(&path)?;
                let ceilings: ShardedCeilings = serde_json::from_str(&raw)?;
                if ceilings.schema_version != SHARDED_CEILINGS_SCHEMA_V1 {
                    return Err(RatchetError::InvalidShard(format!(
                        "unsupported ceilings schema_version `{}` in `{}`",
                        ceilings.schema_version,
                        path.display()
                    )));
                }
                baseline.ceilings = Some(ceilings);
                continue;
            }
            load_single_shard(&path, &mut baseline)?;
        }
        Ok(baseline)
    }

    /// Atomically writes all non-empty shards and optional `_ceilings.json` to `dir`.
    pub fn save_dir(&self, dir: &Path) -> Result<(), RatchetError> {
        for name in self.shards.keys() {
            if !is_safe_shard_id(name) {
                return Err(RatchetError::InvalidShard(format!(
                    "refusing to save unsafe shard name `{name}`"
                )));
            }
        }
        let mut active_names: BTreeSet<String> = self
            .shards
            .iter()
            .filter(|(_, s)| !s.is_empty())
            .map(|(k, _)| format!("{k}.json"))
            .collect();
        if self.ceilings.is_some() {
            active_names.insert(CEILINGS_FILENAME.to_string());
        }
        if !active_names.is_empty() {
            fs::create_dir_all(dir)?;
        }
        for (name, shard) in &self.shards {
            if !shard.is_empty() {
                write_json_atomic(&dir.join(format!("{name}.json")), shard)?;
            }
        }
        if let Some(ceilings) = &self.ceilings {
            write_json_atomic(&dir.join(CEILINGS_FILENAME), ceilings)?;
        }
        if dir.is_dir() {
            remove_stale_shard_files(dir, &active_names)?;
        }
        Ok(())
    }

    /// Returns `true` when this baseline defines a shard covering `file_path`'s package.
    #[must_use]
    pub fn has_shard_for_path(&self, file_path: &str) -> bool {
        self.shards.contains_key(&shard_name_for_path(file_path))
    }

    /// Returns the total allowed count for `(file_path, rule_id)` summed across symbols.
    #[must_use]
    pub fn allowed_count(&self, file_path: &str, rule_id: &str) -> u32 {
        let norm = normalize_workspace_rel(file_path);
        let primary = shard_name_for_path(&norm);
        self.shards
            .get(&primary)
            .and_then(|s| s.files.get(&norm))
            .map_or(0, |syms| {
                syms.values()
                    .filter_map(|r| r.get(rule_id).map(|q| q.count))
                    .fold(0u32, u32::saturating_add)
            })
    }

    /// Returns the exact allowed quota for `(file_path, symbol_qualname, rule_id)`.
    #[must_use]
    pub fn allowed_symbol_count(&self, file_path: &str, symbol: &str, rule_id: &str) -> u32 {
        let norm = normalize_workspace_rel(file_path);
        let sym_key = normalize_symbol_key(symbol);
        let primary = shard_name_for_path(&norm);
        self.shards
            .get(&primary)
            .and_then(|s| s.files.get(&norm))
            .and_then(|syms| syms.get(&sym_key))
            .and_then(|rules| rules.get(rule_id))
            .map_or(0, |q| q.count)
    }

    /// Deterministically merges `other` into `self` by taking the maximum count per `(file, symbol, rule)`.
    pub fn merge(&mut self, other: &Self) {
        for (shard_name, other_shard) in &other.shards {
            let dst = self
                .shards
                .entry(shard_name.clone())
                .or_insert_with(|| SuppressionShard::new(shard_name.clone()));
            merge_shard_files(dst, other_shard);
        }
        if other.ceilings.is_some() {
            self.ceilings.clone_from(&other.ceilings);
        }
        self.shards.retain(|_, s| !s.is_empty());
    }

    /// Returns `true` when no suppression entries and no ceilings exist.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.shards.is_empty() && self.ceilings.is_none()
    }

    /// Total number of `(file_path, symbol_qualname, rule_id)` entries across all shards.
    #[must_use]
    pub fn total_entries(&self) -> usize {
        self.shards
            .values()
            .flat_map(|s| s.files.values())
            .flat_map(BTreeMap::values)
            .map(BTreeMap::len)
            .sum()
    }
}

fn load_single_shard(
    path: &Path,
    baseline: &mut ShardedSuppressionBaseline,
) -> Result<(), RatchetError> {
    let stem = path.file_stem().and_then(|s| s.to_str()).ok_or_else(|| {
        RatchetError::InvalidShard(format!("invalid shard filename `{}`", path.display()))
    })?;
    let raw = read_bounded_shard_file(path)?;
    let mut shard: SuppressionShard = serde_json::from_str(&raw)?;
    if shard.schema_version != SHARDED_BASELINE_SCHEMA_V2 {
        return Err(RatchetError::InvalidShard(format!(
            "unsupported shard schema_version `{}` in `{}`",
            shard.schema_version,
            path.display()
        )));
    }
    if !is_safe_shard_id(&shard.shard) || shard.shard != stem {
        return Err(RatchetError::InvalidShard(format!(
            "shard `{}` in `{}` must match filename stem `{stem}` with no path traversal",
            shard.shard,
            path.display()
        )));
    }
    normalize_shard_keys(&mut shard);
    shard.remove_zero_entries();
    if !shard.is_empty() {
        baseline.shards.insert(shard.shard.clone(), shard);
    }
    Ok(())
}

fn normalize_shard_keys(shard: &mut SuppressionShard) {
    let old_files = std::mem::take(&mut shard.files);
    for (file, syms) in old_files {
        let dst_syms = shard.files.entry(normalize_workspace_rel(&file)).or_default();
        for (sym, rules) in syms {
            merge_symbol_rules(dst_syms, normalize_symbol_key(&sym), &rules);
        }
    }
}

fn merge_shard_files(dst: &mut SuppressionShard, other: &SuppressionShard) {
    for (file, syms) in &other.files {
        let dst_syms = dst.files.entry(file.clone()).or_default();
        for (sym, rules) in syms {
            merge_symbol_rules(dst_syms, sym.clone(), rules);
        }
    }
    dst.remove_zero_entries();
}

fn merge_symbol_rules(
    dst_syms: &mut BTreeMap<String, BTreeMap<String, ShardedRuleQuota>>,
    sym: String,
    rules: &BTreeMap<String, ShardedRuleQuota>,
) {
    let dst_rules = dst_syms.entry(sym).or_default();
    for (rule, quota) in rules {
        merge_quota_entry(dst_rules, rule, quota);
    }
}

fn merge_quota_entry(
    dst_rules: &mut BTreeMap<String, ShardedRuleQuota>,
    rule: &str,
    quota: &ShardedRuleQuota,
) {
    if quota.count == 0 {
        return;
    }
    let entry = dst_rules.entry(rule.to_string()).or_default();
    entry.count = entry.count.max(quota.count);
    let cap = usize::try_from(entry.count).unwrap_or(usize::MAX);
    for h in &quota.relocation_hashes {
        if entry.relocation_hashes.len() >= cap {
            break;
        }
        if !entry.relocation_hashes.contains(h) {
            entry.relocation_hashes.push(h.clone());
        }
    }
}

/// Builds a deterministic symbol-level sharded baseline from suppressible `findings`.
#[must_use]
pub fn suppress_all_sharded(findings: &[DiagnosticFinding]) -> ShardedSuppressionBaseline {
    let mut baseline = ShardedSuppressionBaseline::default();
    for finding in findings {
        if is_unsuppressible_rule(&finding.rule_id, finding.category) {
            continue;
        }
        record_sharded_finding(&mut baseline, finding);
    }
    baseline
}

/// Builds a symbol-level sharded baseline excluding unsuppressible rules and `zero_tolerance_globs`.
pub fn suppress_all_sharded_with_zero_tol(
    findings: &[DiagnosticFinding],
    zero_tolerance_globs: &[String],
) -> Result<ShardedSuppressionBaseline, RatchetError> {
    let zero_tol = compile_zero_tol(zero_tolerance_globs)?;
    let mut baseline = ShardedSuppressionBaseline::default();
    for finding in findings {
        let norm_file = normalize_workspace_rel(&finding.file_path);
        if is_unsuppressible_rule(&finding.rule_id, finding.category)
            || zero_tol.is_match(&norm_file)
        {
            continue;
        }
        record_sharded_finding(&mut baseline, finding);
    }
    Ok(baseline)
}

fn record_sharded_finding(baseline: &mut ShardedSuppressionBaseline, finding: &DiagnosticFinding) {
    let norm_file = normalize_workspace_rel(&finding.file_path);
    let sym_key = normalize_symbol_key(&finding.fingerprint.symbol_qualname);
    let shard_name = shard_name_for_path(&norm_file);
    let shard = baseline
        .shards
        .entry(shard_name.clone())
        .or_insert_with(|| SuppressionShard::new(shard_name));
    let quota = shard
        .files
        .entry(norm_file)
        .or_default()
        .entry(sym_key)
        .or_default()
        .entry(finding.rule_id.clone())
        .or_default();
    quota.count = quota.count.saturating_add(1);
    let fp = finding.fingerprint.exact_id.clone();
    if !quota.relocation_hashes.contains(&fp) {
        quota.relocation_hashes.push(fp);
    }
}

/// Monotonically tightens symbol-level `baseline` against `current_findings`.
#[must_use]
pub fn prune_sharded_suppressions(
    baseline: &ShardedSuppressionBaseline,
    current_findings: &[DiagnosticFinding],
) -> (ShardedSuppressionBaseline, PruneSummary) {
    let curr_groups = group_findings_by_file_sym_rule(current_findings);
    let mut next = ShardedSuppressionBaseline {
        shards: BTreeMap::new(),
        ceilings: baseline.ceilings.clone(),
    };
    let mut counts_reduced = 0u32;
    for (shard_name, shard) in &baseline.shards {
        let next_shard = prune_single_shard(shard_name, shard, &curr_groups, &mut counts_reduced);
        if !next_shard.is_empty() {
            next.shards.insert(shard_name.clone(), next_shard);
        }
    }
    let summary = PruneSummary {
        shards_before: baseline.shards.len(),
        shards_after: next.shards.len(),
        entries_before: baseline.total_entries(),
        entries_after: next.total_entries(),
        counts_reduced,
    };
    (next, summary)
}

fn prune_single_shard(
    shard_name: &str,
    shard: &SuppressionShard,
    curr_groups: &BTreeMap<(String, String, String), Vec<&DiagnosticFinding>>,
    counts_reduced: &mut u32,
) -> SuppressionShard {
    let mut next_shard = SuppressionShard::new(shard_name);
    for (file, syms) in &shard.files {
        for (sym, rules) in syms {
            for (rule, quota) in rules {
                let items = curr_groups
                    .get(&(file.clone(), sym.clone(), rule.clone()))
                    .map_or(&[][..], Vec::as_slice);
                let curr = u32::try_from(
                    items
                        .iter()
                        .filter(|f| !is_unsuppressible_rule(&f.rule_id, f.category))
                        .count(),
                )
                .unwrap_or(u32::MAX);
                let kept = quota.count.min(curr);
                *counts_reduced = counts_reduced.saturating_add(quota.count.saturating_sub(kept));
                if kept > 0 {
                    let kept_hashes = retain_active_reloc_hashes(quota, items, kept);
                    next_shard
                        .files
                        .entry(file.clone())
                        .or_default()
                        .entry(sym.clone())
                        .or_default()
                        .insert(
                            rule.clone(),
                            ShardedRuleQuota {
                                count: kept,
                                relocation_hashes: kept_hashes,
                            },
                        );
                }
            }
        }
    }
    next_shard
}

fn retain_active_reloc_hashes(
    quota: &ShardedRuleQuota,
    items: &[&DiagnosticFinding],
    kept: u32,
) -> Vec<String> {
    let cap = usize::try_from(kept).unwrap_or(usize::MAX);
    let active: BTreeSet<&str> = items
        .iter()
        .filter(|f| !is_unsuppressible_rule(&f.rule_id, f.category))
        .map(|f| f.fingerprint.exact_id.as_str())
        .collect();
    let mut out = Vec::new();
    for h in &quota.relocation_hashes {
        if out.len() >= cap {
            break;
        }
        if active.contains(h.as_str()) && !out.contains(h) {
            out.push(h.clone());
        }
    }
    out
}

/// Evaluates `findings` strictly at `(file_path, symbol_qualname, rule_id)` granularity.
///
/// Cross-file relocation is allowed only from unused `relocation_hashes` belonging to other
/// file paths; quota can never shift between two different symbols inside the same file.
pub fn evaluate_sharded_suppressions(
    baseline: &ShardedSuppressionBaseline,
    findings: &[DiagnosticFinding],
    zero_tolerance_globs: &[String],
) -> Result<Vec<RatchetViolation>, RatchetError> {
    if findings.is_empty() {
        return Ok(Vec::new());
    }
    evaluate_sharded_suppressions_with_relocation(baseline, findings, zero_tolerance_globs, true)
}

/// Evaluates `findings` strictly at `(file_path, symbol_qualname, rule_id)` granularity,
/// disabling cross-file relocation when `allow_relocation` is `false` (e.g. slice mode).
pub fn evaluate_sharded_suppressions_with_relocation(
    baseline: &ShardedSuppressionBaseline,
    findings: &[DiagnosticFinding],
    zero_tolerance_globs: &[String],
    allow_relocation: bool,
) -> Result<Vec<RatchetViolation>, RatchetError> {
    let zero_tol = compile_zero_tol(zero_tolerance_globs)?;
    let active_files: BTreeSet<String> = findings
        .iter()
        .map(|f| normalize_workspace_rel(&f.file_path))
        .collect();
    let mut reloc_pool = if allow_relocation {
        build_cross_file_relocation_pool(baseline, &active_files)
    } else {
        BTreeMap::new()
    };
    let mut violations = Vec::new();
    for ((norm_file, sym_key, rule_id), items) in group_findings_by_file_sym_rule(findings) {
        let key = ShardedGroupKey {
            norm_file: &norm_file,
            sym_key: &sym_key,
            rule_id: &rule_id,
        };
        let ctx = ShardedGroupCtx {
            baseline,
            zero_tol: &zero_tol,
            allow_relocation,
        };
        if let Some(v) = evaluate_single_sharded_group(&ctx, &key, &items, &mut reloc_pool) {
            violations.push(v);
        }
    }
    Ok(violations)
}

struct ShardedGroupKey<'a> {
    norm_file: &'a str,
    sym_key: &'a str,
    rule_id: &'a str,
}

struct ShardedGroupCtx<'a> {
    baseline: &'a ShardedSuppressionBaseline,
    zero_tol: &'a GlobSet,
    allow_relocation: bool,
}

fn evaluate_single_sharded_group(
    ctx: &ShardedGroupCtx<'_>,
    key: &ShardedGroupKey<'_>,
    items: &[&DiagnosticFinding],
    reloc_pool: &mut BTreeMap<String, Vec<String>>,
) -> Option<RatchetViolation> {
    let first = items.first()?;
    let zero_forced =
        ctx.zero_tol.is_match(key.norm_file) || is_unsuppressible_rule(key.rule_id, first.category);
    let quota_opt = (!zero_forced)
        .then(|| lookup_sharded_quota(ctx.baseline, key.norm_file, key.sym_key, key.rule_id))
        .flatten();
    let allowed = quota_opt.map_or(0, |q| q.count);
    let actual = u32::try_from(items.len()).unwrap_or(u32::MAX);
    if actual <= allowed {
        return None;
    }
    let excess = actual - allowed;
    let relocated = if zero_forced || !ctx.allow_relocation {
        0
    } else {
        let own_hashes = quota_opt.map_or(&[][..], |q| q.relocation_hashes.as_slice());
        consume_excess_relocations(items, own_hashes, allowed, key.norm_file, reloc_pool)
    };
    (relocated < excess).then(|| RatchetViolation {
        kind: if zero_forced {
            ViolationKind::ZeroToleranceFinding
        } else {
            ViolationKind::FingerprintRegression
        },
        rule_id: key.rule_id.to_string(),
        file_path: first.file_path.clone(),
        line: first.span.start_line,
        message: format!(
            "{} (symbol `{}` count={actual} > sharded baseline={allowed})",
            first.message, key.sym_key
        ),
        description: first.description.clone(),
        category: first.category,
    })
}

fn lookup_sharded_quota<'a>(
    baseline: &'a ShardedSuppressionBaseline,
    norm_file: &str,
    sym_key: &str,
    rule_id: &str,
) -> Option<&'a ShardedRuleQuota> {
    baseline
        .shards
        .get(&shard_name_for_path(norm_file))?
        .files
        .get(norm_file)?
        .get(sym_key)?
        .get(rule_id)
}

fn build_cross_file_relocation_pool(
    baseline: &ShardedSuppressionBaseline,
    active_files: &BTreeSet<String>,
) -> BTreeMap<String, Vec<String>> {
    let mut pool: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for shard in baseline.shards.values() {
        for (file, syms) in &shard.files {
            if active_files.contains(file) {
                continue;
            }
            for rules in syms.values() {
                for quota in rules.values() {
                    let cap = usize::try_from(quota.count).unwrap_or(usize::MAX);
                    for h in quota.relocation_hashes.iter().take(cap) {
                        pool.entry(h.clone()).or_default().push(file.clone());
                    }
                }
            }
        }
    }
    pool
}

fn consume_excess_relocations(
    items: &[&DiagnosticFinding],
    own_hashes: &[String],
    allowed: u32,
    norm_file: &str,
    pool: &mut BTreeMap<String, Vec<String>>,
) -> u32 {
    let own_set: BTreeSet<&str> = own_hashes.iter().map(String::as_str).collect();
    let mut rem_allowed = allowed;
    let mut unmatched: Vec<&DiagnosticFinding> = Vec::new();
    let mut deferred: Vec<&DiagnosticFinding> = Vec::new();
    for f in items {
        if own_set.contains(f.fingerprint.exact_id.as_str()) && rem_allowed > 0 {
            rem_allowed -= 1;
        } else {
            deferred.push(f);
        }
    }
    for f in deferred {
        if rem_allowed > 0 {
            rem_allowed -= 1;
        } else {
            unmatched.push(f);
        }
    }
    let mut used = 0u32;
    for f in unmatched {
        if let Some(sources) = pool.get_mut(&f.fingerprint.exact_id)
            && let Some(pos) = sources.iter().position(|src| src != norm_file)
        {
            sources.remove(pos);
            used += 1;
        }
    }
    used
}

fn group_findings_by_file_sym_rule(
    findings: &[DiagnosticFinding],
) -> BTreeMap<(String, String, String), Vec<&DiagnosticFinding>> {
    let mut grouped: BTreeMap<(String, String, String), Vec<&DiagnosticFinding>> = BTreeMap::new();
    for f in findings {
        let key = (
            normalize_workspace_rel(&f.file_path),
            normalize_symbol_key(&f.fingerprint.symbol_qualname),
            f.rule_id.clone(),
        );
        grouped.entry(key).or_default().push(f);
    }
    grouped
}

fn compile_zero_tol(globs: &[String]) -> Result<GlobSet, RatchetError> {
    let mut builder = GlobSetBuilder::new();
    for pat in globs {
        builder.add(Glob::new(pat)?);
    }
    Ok(builder.build()?)
}

fn remove_stale_shard_files(
    dir: &Path,
    active_names: &BTreeSet<String>,
) -> Result<(), RatchetError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().to_string();
        if !active_names.contains(&fname) {
            let _ = fs::remove_file(&path);
        }
    }
    Ok(())
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), RatchetError> {
    let body = serde_json::to_string_pretty(value)?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("shard.json");
    let tmp = path.with_file_name(format!(".{fname}.tmp.{}.{nanos}", std::process::id()));
    fs::write(&tmp, format!("{body}\n"))?;
    fs::rename(&tmp, path)?;
    Ok(())
}
