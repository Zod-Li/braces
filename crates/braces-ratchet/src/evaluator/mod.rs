mod reloc;
mod tighten;

use std::collections::{BTreeMap, BTreeSet};

use braces_ir::{
    DiagnosticFinding, EntropyLimits, FindingCategory, FunctionEntropyMetric, RatchetConfig,
    ScanReport,
};
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};

use crate::baseline::FunctionCeiling;
use crate::{RatchetBaseline, RatchetError};

pub use self::tighten::{init_baseline, tighten_baseline};

/// Classification of a deterministic ratchet gate failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ViolationKind {
    ZeroToleranceFinding,
    UnreasonedEscapeHatch,
    FingerprintRegression,
    FileLocRegression,
    FunctionEntropyRegression,
    TestAssertionDrop,
}

const fn default_violation_category() -> FindingCategory {
    FindingCategory::RuleViolation
}

/// Single actionable violation blocking `braces check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatchetViolation {
    pub kind: ViolationKind,
    pub rule_id: String,
    pub file_path: String,
    pub line: u32,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default = "default_violation_category")]
    pub category: FindingCategory,
}

/// Evaluation outcome produced by `evaluate_ratchet`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatchetVerdict {
    pub passed: bool,
    pub violations: Vec<RatchetViolation>,
    pub total_findings: usize,
    pub total_test_assertions: u32,
}

/// Debt burn-down summary returned by `tighten_baseline`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TightenSummary {
    pub fingerprints_before: usize,
    pub fingerprints_after: usize,
    pub allowances_reduced: usize,
    pub file_outliers_before: usize,
    pub file_outliers_after: usize,
    pub func_outliers_before: usize,
    pub func_outliers_after: usize,
    pub total_test_assertions: u32,
}

/// Evaluates `report` monotonically against `baseline` and `cfg`.
pub fn evaluate_ratchet(
    baseline: &RatchetBaseline,
    report: &ScanReport,
    cfg: &RatchetConfig,
) -> Result<RatchetVerdict, RatchetError> {
    let empty_waivers = BTreeSet::new();
    evaluate_ratchet_with_waivers(baseline, report, cfg, &empty_waivers)
}

/// Evaluates `report` monotonically against `baseline`, `cfg`, and L1-protected tracked `waived_fps`.
pub fn evaluate_ratchet_with_waivers(
    baseline: &RatchetBaseline,
    report: &ScanReport,
    cfg: &RatchetConfig,
    waived_fps: &BTreeSet<String>,
) -> Result<RatchetVerdict, RatchetError> {
    let zero_tol = build_glob_set(&cfg.escape_hatches.zero_tolerance_in)?;
    let mut violations = Vec::new();
    let fctx = FindingCheckCtx {
        baseline,
        cfg,
        zero_tol: &zero_tol,
        waived_fps,
    };
    check_findings(&fctx, report, &mut violations);
    check_file_loc(baseline, report, &cfg.entropy, &mut violations);
    check_function_entropy(baseline, report, &cfg.entropy, &mut violations);
    let curr_assertions = sum_assertions(report);
    check_assertions(baseline, report, curr_assertions, cfg, &mut violations);

    Ok(RatchetVerdict {
        passed: violations.is_empty(),
        violations,
        total_findings: report.findings.len(),
        total_test_assertions: curr_assertions,
    })
}

struct FindingCheckCtx<'a> {
    baseline: &'a RatchetBaseline,
    cfg: &'a RatchetConfig,
    zero_tol: &'a GlobSet,
    waived_fps: &'a BTreeSet<String>,
}

fn check_findings(
    ctx: &FindingCheckCtx<'_>,
    report: &ScanReport,
    violations: &mut Vec<RatchetViolation>,
) {
    let use_scoped = !ctx.baseline.scoped_fingerprints.is_empty();
    let relocated_scoped = if use_scoped {
        compute_scoped_relocations(ctx.baseline, &report.findings)
    } else {
        BTreeMap::new()
    };
    let counts = count_findings_by_quota_key(use_scoped, &report.findings);
    let mut seen_for_key: BTreeMap<String, u32> = BTreeMap::new();
    for f in &report.findings {
        let _proof = f
            .proof_class
            .unwrap_or_else(|| braces_ir::default_proof_class(f.category, &f.rule_id));
        if evaluate_single_finding(ctx, f, use_scoped, &relocated_scoped, violations) {
            continue;
        }
        let key = quota_key(use_scoped, f);
        let allowed = resolve_allowed_quota(ctx.baseline, use_scoped, &relocated_scoped, &key, f);
        let seen = seen_for_key.entry(key.clone()).or_insert(0);
        *seen = seen.saturating_add(1);
        if *seen > allowed {
            violations.push(classify_excess_finding(
                f,
                ctx.cfg,
                *counts.get(&key).unwrap_or(&0),
                allowed,
            ));
        }
    }
}

fn count_findings_by_quota_key(
    use_scoped: bool,
    findings: &[DiagnosticFinding],
) -> BTreeMap<String, u32> {
    let mut counts: BTreeMap<String, u32> = BTreeMap::new();
    for f in findings {
        let key = quota_key(use_scoped, f);
        let count_ref = counts.entry(key).or_insert(0);
        *count_ref = count_ref.saturating_add(1);
    }
    counts
}

fn evaluate_single_finding(
    ctx: &FindingCheckCtx<'_>,
    f: &DiagnosticFinding,
    _use_scoped: bool,
    _relocated: &BTreeMap<String, u32>,
    violations: &mut Vec<RatchetViolation>,
) -> bool {
    if f.rule_id == "escape-test-focus-hijack" {
        violations.push(make_zero_tol_violation(f));
        return true;
    }
    if ctx.waived_fps.contains(f.fingerprint.exact_id.as_str()) {
        return true;
    }
    if ctx.zero_tol.is_match(&f.file_path) {
        violations.push(make_zero_tol_violation(f));
        return true;
    }
    check_type_shape_ceiling(ctx.baseline, f, violations) == Some(true)
}

fn resolve_allowed_quota(
    baseline: &RatchetBaseline,
    use_scoped: bool,
    relocated: &BTreeMap<String, u32>,
    key: &str,
    f: &DiagnosticFinding,
) -> u32 {
    let fp_id = f.fingerprint.exact_id.as_str();
    if use_scoped {
        baseline
            .scoped_allowed_count(&f.file_path, fp_id)
            .or_else(|| relocated.get(key).copied())
            .unwrap_or(0)
    } else {
        baseline.allowed_count(fp_id)
    }
}

fn quota_key(use_scoped: bool, f: &DiagnosticFinding) -> String {
    if use_scoped {
        format!("{}::{}", f.file_path, f.fingerprint.exact_id)
    } else {
        f.fingerprint.exact_id.clone()
    }
}

fn make_zero_tol_violation(f: &DiagnosticFinding) -> RatchetViolation {
    RatchetViolation {
        kind: ViolationKind::ZeroToleranceFinding,
        rule_id: f.rule_id.clone(),
        file_path: f.file_path.clone(),
        line: f.span.start_line,
        message: format!("zero-tolerance path matched `{}`: {}", f.rule_id, f.message),
        description: f.description.clone(),
        category: f.category,
    }
}

fn check_type_shape_ceiling(
    baseline: &RatchetBaseline,
    f: &DiagnosticFinding,
    violations: &mut Vec<RatchetViolation>,
) -> Option<bool> {
    if f.category != FindingCategory::ShapeViolation {
        return None;
    }
    if baseline.type_shape_ceilings.is_empty() {
        // Seamless v2 baseline bridge: match grandfathered legacy type-level shape allowances
        // by `(rule_id, symbol_qualname, file_path)` so upgrading v1->v2 causes zero false regressions.
        let legacy_grandfathered = baseline.fingerprints.values().any(|entry| {
            entry.allowed_count > 0
                && entry.rule_id == f.rule_id
                && entry.symbol_qualname == f.fingerprint.symbol_qualname
                && (entry.sample_files.is_empty()
                    || entry.sample_files.iter().any(|sf| sf == &f.file_path))
        });
        return legacy_grandfathered.then_some(true);
    }
    let metric = f.shape_metric?;
    let ceiling = baseline.type_shape_ceiling(
        &f.file_path,
        &f.fingerprint.symbol_qualname,
        &f.rule_id,
    );
    match ceiling {
        Some(max_allowed) if metric <= max_allowed => Some(true),
        Some(max_allowed) => {
            violations.push(RatchetViolation {
                kind: ViolationKind::FingerprintRegression,
                rule_id: f.rule_id.clone(),
                file_path: f.file_path.clone(),
                line: f.span.start_line,
                message: format!(
                    "type shape `{}` regressed on `{}` (metric {metric} > ceiling {max_allowed}): {}",
                    f.fingerprint.symbol_qualname, f.rule_id, f.message
                ),
                description: f.description.clone(),
                category: f.category,
            });
            Some(true)
        }
        None => None,
    }
}

/// Strict 1-to-1 relocation bijection for `scoped_fingerprints` when a file is renamed/moved.
fn compute_scoped_relocations(
    baseline: &RatchetBaseline,
    findings: &[DiagnosticFinding],
) -> BTreeMap<String, u32> {
    let mut present_scoped: BTreeSet<String> = BTreeSet::new();
    let mut unmatched_curr: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for f in findings {
        let key = format!("{}::{}", f.file_path, f.fingerprint.exact_id);
        present_scoped.insert(key.clone());
        if !baseline.scoped_fingerprints.contains_key(&key) {
            unmatched_curr
                .entry(f.fingerprint.exact_id.as_str())
                .or_default()
                .push(key);
        }
    }
    let mut missing_base: BTreeMap<&str, Vec<u32>> = BTreeMap::new();
    for (scoped_key, &cnt) in &baseline.scoped_fingerprints {
        if !present_scoped.contains(scoped_key)
            && let Some((_, exact_id)) = scoped_key.rsplit_once("::")
        {
            missing_base.entry(exact_id).or_default().push(cnt);
        }
    }
    let mut out = BTreeMap::new();
    for (exact_id, base_counts) in missing_base {
        if base_counts.len() == 1
            && let Some(curr_keys) = unmatched_curr.get(exact_id)
        {
            let uniq: BTreeSet<&String> = curr_keys.iter().collect();
            if uniq.len() == 1
                && let Some(&target_key) = uniq.iter().next()
            {
                out.insert(target_key.clone(), base_counts[0]);
            }
        }
    }
    out
}

fn classify_excess_finding(
    finding: &DiagnosticFinding,
    cfg: &RatchetConfig,
    curr_count: u32,
    allowed: u32,
) -> RatchetViolation {
    let unreasoned = finding.category == FindingCategory::EscapeHatch
        && cfg.escape_hatches.should_forbid_unreasoned()
        && finding.suppression_reason.is_none();
    if unreasoned {
        return RatchetViolation {
            kind: ViolationKind::UnreasonedEscapeHatch,
            rule_id: finding.rule_id.clone(),
            file_path: finding.file_path.clone(),
            line: finding.span.start_line,
            message: format!(
                "new unreasoned escape hatch `{}`: {}",
                finding.rule_id, finding.message
            ),
            description: finding.description.clone(),
            category: finding.category,
        };
    }
    RatchetViolation {
        kind: ViolationKind::FingerprintRegression,
        rule_id: finding.rule_id.clone(),
        file_path: finding.file_path.clone(),
        line: finding.span.start_line,
        message: format!(
            "rule `{}` added new violation in `{}` (count {curr_count} > baseline {allowed}): {}",
            finding.rule_id, finding.fingerprint.symbol_qualname, finding.message
        ),
        description: finding.description.clone(),
        category: finding.category,
    }
}

fn check_file_loc(
    baseline: &RatchetBaseline,
    report: &ScanReport,
    limits: &EntropyLimits,
    violations: &mut Vec<RatchetViolation>,
) {
    for file in &report.file_entropy {
        if limits.enforce_shallow_modules
            && file.is_shallow_module
            && !baseline.shallow_module_allowances.contains(&file.file_path)
        {
            violations.push(RatchetViolation {
                kind: ViolationKind::FunctionEntropyRegression,
                rule_id: "entropy-shallow-module".to_string(),
                file_path: file.file_path.clone(),
                line: 1,
                message: format!(
                    "shallow pass-through module ({}/{} public functions are trivial wrappers, ceiling {:.0}%); deepen the module or collapse into caller",
                    file.shallow_public_functions,
                    file.public_functions,
                    limits.max_module_shallow_ratio * 100.0
                ),
                description: None,
                category: FindingCategory::EntropyOutlier,
            });
        }
        if file.code_loc <= limits.max_file_loc {
            continue;
        }
        let ceiling = baseline
            .file_loc_ceilings
            .get(&file.file_path)
            .copied()
            .unwrap_or(limits.max_file_loc);
        if file.code_loc > ceiling {
            violations.push(RatchetViolation {
                kind: ViolationKind::FileLocRegression,
                rule_id: "entropy-file-loc".to_string(),
                file_path: file.file_path.clone(),
                line: 1,
                message: format!(
                    "effective file LOC {} exceeds ratchet ceiling {ceiling}",
                    file.code_loc
                ),
                description: None,
                category: FindingCategory::EntropyOutlier,
            });
        }
    }
}

fn check_function_entropy(
    baseline: &RatchetBaseline,
    report: &ScanReport,
    limits: &EntropyLimits,
    violations: &mut Vec<RatchetViolation>,
) {
    let effective = reloc::build_effective_func_ceilings(baseline, report);
    for file in &report.file_entropy {
        for func in &file.functions {
            let key = format!("{}::{}", file.file_path, func.qualname);
            let ceiling = effective.get(&key).copied();
            if let Some(msg) = check_single_function(ceiling, func, limits) {
                violations.push(RatchetViolation {
                    kind: ViolationKind::FunctionEntropyRegression,
                    rule_id: "entropy-function".to_string(),
                    file_path: file.file_path.clone(),
                    line: func.start_line,
                    message: format!("function `{}` {msg}", func.qualname),
                    description: None,
                    category: FindingCategory::EntropyOutlier,
                });
            }
        }
    }
}

fn check_single_function(
    ceiling: Option<&FunctionCeiling>,
    func: &FunctionEntropyMetric,
    limits: &EntropyLimits,
) -> Option<String> {
    let max_cc = ceiling
        .and_then(|c| c.max_cyclomatic)
        .unwrap_or(limits.max_cyclomatic);
    let max_cog = ceiling
        .and_then(|c| c.max_cognitive)
        .unwrap_or(limits.max_cognitive);
    let max_params = ceiling
        .and_then(|c| c.max_params)
        .unwrap_or(limits.max_params);
    let max_loc = ceiling
        .and_then(|c| c.max_loc)
        .unwrap_or(limits.max_func_loc);
    let allow_wrapper = ceiling.is_some_and(|c| c.allow_shallow_wrapper);
    let allow_bool = ceiling.is_some_and(|c| c.allow_boolean_trap);

    let mut reasons = Vec::new();
    if func.cyclomatic > max_cc {
        reasons.push(format!(
            "cyclomatic complexity {} > ceiling {max_cc}",
            func.cyclomatic
        ));
    }
    if func.cognitive > max_cog {
        reasons.push(format!(
            "cognitive complexity {} > ceiling {max_cog}",
            func.cognitive
        ));
    }
    if func.params > max_params {
        reasons.push(format!(
            "parameter count {} > ceiling {max_params}",
            func.params
        ));
    }
    if func.loc > max_loc {
        reasons.push(format!("function LOC {} > ceiling {max_loc}", func.loc));
    }
    if func.is_shallow_wrapper && !allow_wrapper {
        reasons.push("matched shallow pass-through wrapper antipattern".to_string());
    }
    if func.has_boolean_trap && !allow_bool {
        reasons.push("matched public seam boolean trap parameter".to_string());
    }
    (!reasons.is_empty()).then(|| reasons.join("; "))
}

fn check_assertions(
    baseline: &RatchetBaseline,
    report: &ScanReport,
    curr_assertions: u32,
    cfg: &RatchetConfig,
    violations: &mut Vec<RatchetViolation>,
) {
    let allowed_drop = cfg.escape_hatches.allowed_assertion_drop();
    check_per_file_assertions(baseline, report, allowed_drop, violations);
    if baseline.total_test_assertions == 0 {
        return;
    }
    let min_required = baseline.total_test_assertions.saturating_sub(allowed_drop);
    if curr_assertions < min_required {
        violations.push(RatchetViolation {
            kind: ViolationKind::TestAssertionDrop,
            rule_id: "escape-test-assertion-drop".to_string(),
            file_path: "<tests>".to_string(),
            line: 1,
            message: format!(
                "total repository test assertions dropped from baseline {} to {curr_assertions} (minimum required {min_required})",
                baseline.total_test_assertions
            ),
            description: None,
            category: FindingCategory::EscapeHatch,
        });
    }
}

fn check_per_file_assertions(
    baseline: &RatchetBaseline,
    report: &ScanReport,
    allowed_drop: u32,
    violations: &mut Vec<RatchetViolation>,
) {
    if baseline.test_assertion_files.is_empty() {
        return;
    }
    let current_by_file: BTreeMap<&str, u32> = report
        .test_assertions
        .iter()
        .map(|e| (e.file_path.as_str(), e.assertion_count))
        .collect();
    for (file_path, &base_cnt) in &baseline.test_assertion_files {
        let min_file = base_cnt.saturating_sub(allowed_drop);
        match current_by_file.get(file_path.as_str()).copied() {
            Some(curr_cnt) if curr_cnt < min_file => {
                violations.push(RatchetViolation {
                    kind: ViolationKind::TestAssertionDrop,
                    rule_id: "escape-test-assertion-drop".to_string(),
                    file_path: file_path.clone(),
                    line: 1,
                    message: format!(
                        "test assertions in `{file_path}` dropped from baseline {base_cnt} to {curr_cnt} (minimum required {min_file})"
                    ),
                    description: None,
                    category: FindingCategory::EscapeHatch,
                });
            }
            None if min_file > 0 => {
                violations.push(RatchetViolation {
                    kind: ViolationKind::TestAssertionDrop,
                    rule_id: "escape-test-assertion-drop".to_string(),
                    file_path: file_path.clone(),
                    line: 1,
                    message: format!(
                        "tracked test file `{file_path}` was deleted or emptied (assertions dropped from baseline {base_cnt} to 0, minimum required {min_file})"
                    ),
                    description: None,
                    category: FindingCategory::EscapeHatch,
                });
            }
            _ => {}
        }
    }
}

pub(crate) fn sum_assertions(report: &ScanReport) -> u32 {
    report
        .test_assertions
        .iter()
        .fold(0u32, |acc, item| acc.saturating_add(item.assertion_count))
}

fn build_glob_set(patterns: &[String]) -> Result<GlobSet, RatchetError> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        builder.add(Glob::new(pat)?);
    }
    Ok(builder.build()?)
}
