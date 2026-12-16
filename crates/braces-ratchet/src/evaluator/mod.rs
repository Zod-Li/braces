mod reloc;
mod tighten;

use std::collections::BTreeMap;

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
    let zero_tol = build_glob_set(&cfg.escape_hatches.zero_tolerance_in)?;
    let mut violations = Vec::new();
    check_findings(baseline, report, cfg, &zero_tol, &mut violations);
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

fn check_findings(
    baseline: &RatchetBaseline,
    report: &ScanReport,
    cfg: &RatchetConfig,
    zero_tol: &GlobSet,
    violations: &mut Vec<RatchetViolation>,
) {
    let mut counts: BTreeMap<&str, u32> = BTreeMap::new();
    for f in &report.findings {
        let count_ref = counts.entry(f.fingerprint.exact_id.as_str()).or_insert(0);
        *count_ref = count_ref.saturating_add(1);
    }

    let mut seen_for_fp: BTreeMap<&str, u32> = BTreeMap::new();
    for f in &report.findings {
        if zero_tol.is_match(&f.file_path) {
            violations.push(RatchetViolation {
                kind: ViolationKind::ZeroToleranceFinding,
                rule_id: f.rule_id.clone(),
                file_path: f.file_path.clone(),
                line: f.span.start_line,
                message: format!("zero-tolerance path matched `{}`: {}", f.rule_id, f.message),
                description: f.description.clone(),
                category: f.category,
            });
            continue;
        }
        let fp_id = f.fingerprint.exact_id.as_str();
        let allowed = baseline.allowed_count(fp_id);
        let seen = seen_for_fp.entry(fp_id).or_insert(0);
        *seen = seen.saturating_add(1);
        if *seen > allowed {
            violations.push(classify_excess_finding(
                f,
                cfg,
                *counts.get(fp_id).unwrap_or(&0),
                allowed,
            ));
        }
    }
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
