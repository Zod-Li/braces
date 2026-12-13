use std::collections::{BTreeMap, BTreeSet};

use braces_ir::{
    DiagnosticFinding, EntropyLimits, FindingCategory, FunctionEntropyMetric, RatchetConfig,
    ScanReport,
};
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};

use crate::baseline::{BASELINE_SCHEMA_V2, FingerprintAllowance, FunctionCeiling};
use crate::{RatchetBaseline, RatchetError};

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

/// Single actionable violation blocking `braces check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatchetViolation {
    pub kind: ViolationKind,
    pub rule_id: String,
    pub file_path: String,
    pub line: u32,
    pub message: String,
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
    check_assertions(baseline, curr_assertions, cfg, &mut violations);

    Ok(RatchetVerdict {
        passed: violations.is_empty(),
        violations,
        total_findings: report.findings.len(),
        total_test_assertions: curr_assertions,
    })
}

/// Creates a fresh monotonic baseline snapshot from `report`.
#[must_use]
pub fn init_baseline(report: &ScanReport, limits: &EntropyLimits) -> RatchetBaseline {
    let fingerprints = build_fingerprint_map(&report.findings);
    let mut file_loc_ceilings = BTreeMap::new();
    let mut function_entropy_ceilings = BTreeMap::new();

    for file in &report.file_entropy {
        if file.code_loc > limits.max_file_loc {
            file_loc_ceilings.insert(file.file_path.clone(), file.code_loc);
        }
        for func in &file.functions {
            if let Some(ceiling) = build_func_ceiling(func, limits) {
                let key = format!("{}::{}", file.file_path, func.qualname);
                function_entropy_ceilings.insert(key, ceiling);
            }
        }
    }

    let mut test_assertion_files = BTreeMap::new();
    for entry in &report.test_assertions {
        test_assertion_files.insert(entry.file_path.clone(), entry.assertion_count);
    }

    RatchetBaseline {
        schema_version: BASELINE_SCHEMA_V2.to_string(),
        fingerprints,
        file_loc_ceilings,
        function_entropy_ceilings,
        test_assertion_files,
        total_test_assertions: sum_assertions(report),
    }
}

/// Monotonically tightens `old` using `report`; fails closed if any new regression exists.
pub fn tighten_baseline(
    old: &RatchetBaseline,
    report: &ScanReport,
    cfg: &RatchetConfig,
) -> Result<(RatchetBaseline, TightenSummary), RatchetError> {
    let verdict = evaluate_ratchet(old, report, cfg)?;
    if !verdict.passed {
        return Err(RatchetError::TightenBlockedByViolations(
            verdict.violations.len(),
        ));
    }

    let curr_fps = build_fingerprint_map(&report.findings);
    let (next_fps, allowances_reduced) = tighten_fingerprints(old, &curr_fps);
    let next_file_loc = tighten_file_loc(old, report, &cfg.entropy);
    let next_funcs = tighten_functions(old, report, &cfg.entropy);

    let curr_assertions = sum_assertions(report);
    let mut test_assertion_files = BTreeMap::new();
    for entry in &report.test_assertions {
        test_assertion_files.insert(entry.file_path.clone(), entry.assertion_count);
    }
    let next_total_assertions = old.total_test_assertions.max(curr_assertions);

    let next = RatchetBaseline {
        schema_version: BASELINE_SCHEMA_V2.to_string(),
        fingerprints: next_fps,
        file_loc_ceilings: next_file_loc,
        function_entropy_ceilings: next_funcs,
        test_assertion_files,
        total_test_assertions: next_total_assertions,
    };
    let summary = TightenSummary {
        fingerprints_before: old.fingerprints.len(),
        fingerprints_after: next.fingerprints.len(),
        allowances_reduced,
        file_outliers_before: old.file_loc_ceilings.len(),
        file_outliers_after: next.file_loc_ceilings.len(),
        func_outliers_before: old.function_entropy_ceilings.len(),
        func_outliers_after: next.function_entropy_ceilings.len(),
        total_test_assertions: next.total_test_assertions,
    };
    Ok((next, summary))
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
                message: format!("零容忍路径命中 `{}`: {}", f.rule_id, f.message),
            });
            continue;
        }
        let fp_id = f.fingerprint.exact_id.as_str();
        let allowed = baseline.allowed_count(fp_id);
        let seen = seen_for_fp.entry(fp_id).or_insert(0);
        *seen = seen.saturating_add(1);
        if *seen > allowed {
            violations.push(classify_excess_finding(f, cfg, *counts.get(fp_id).unwrap_or(&0), allowed));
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
            message: format!("新增无理由逃生舱 `{}`: {}", finding.rule_id, finding.message),
        };
    }
    RatchetViolation {
        kind: ViolationKind::FingerprintRegression,
        rule_id: finding.rule_id.clone(),
        file_path: finding.file_path.clone(),
        line: finding.span.start_line,
        message: format!(
            "规则 `{}` 在 `{}` 新增违规（当前同指纹计数 {curr_count} > 基线允许 {allowed}）: {}",
            finding.rule_id, finding.fingerprint.symbol_qualname, finding.message
        ),
    }
}

fn check_file_loc(
    baseline: &RatchetBaseline,
    report: &ScanReport,
    limits: &EntropyLimits,
    violations: &mut Vec<RatchetViolation>,
) {
    for file in &report.file_entropy {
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
                message: format!("文件有效代码行数 {} 超过棘轮上限 {ceiling}", file.code_loc),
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
    for file in &report.file_entropy {
        for func in &file.functions {
            if let Some(msg) = check_single_function(baseline, &file.file_path, func, limits) {
                violations.push(RatchetViolation {
                    kind: ViolationKind::FunctionEntropyRegression,
                    rule_id: "entropy-function".to_string(),
                    file_path: file.file_path.clone(),
                    line: func.start_line,
                    message: format!("函数 `{}` {msg}", func.qualname),
                });
            }
        }
    }
}

fn check_single_function(
    baseline: &RatchetBaseline,
    file_path: &str,
    func: &FunctionEntropyMetric,
    limits: &EntropyLimits,
) -> Option<String> {
    let ceiling = resolve_func_ceiling(baseline, file_path, &func.qualname);
    let max_cc = ceiling.and_then(|c| c.max_cyclomatic).unwrap_or(limits.max_cyclomatic);
    let max_cog = ceiling.and_then(|c| c.max_cognitive).unwrap_or(limits.max_cognitive);
    let max_params = ceiling.and_then(|c| c.max_params).unwrap_or(limits.max_params);
    let max_loc = ceiling.and_then(|c| c.max_loc).unwrap_or(limits.max_func_loc);
    let allow_wrapper = ceiling.is_some_and(|c| c.allow_shallow_wrapper);
    let allow_bool = ceiling.is_some_and(|c| c.allow_boolean_trap);

    if func.cyclomatic > max_cc {
        return Some(format!("圈复杂度 {} > 上限 {max_cc}", func.cyclomatic));
    }
    if func.cognitive > max_cog {
        return Some(format!("认知复杂度 {} > 上限 {max_cog}", func.cognitive));
    }
    if func.params > max_params {
        return Some(format!("参数个数 {} > 上限 {max_params}", func.params));
    }
    if func.loc > max_loc {
        return Some(format!("函数行数 {} > 上限 {max_loc}", func.loc));
    }
    if func.is_shallow_wrapper && !allow_wrapper {
        return Some("命中浅包装透传函数反模式".to_string());
    }
    if func.has_boolean_trap && !allow_bool {
        return Some("命中公开 Seam 布尔参数陷阱".to_string());
    }
    None
}

fn resolve_func_ceiling<'a>(
    baseline: &'a RatchetBaseline,
    file_path: &str,
    qualname: &str,
) -> Option<&'a FunctionCeiling> {
    let exact_key = format!("{file_path}::{qualname}");
    if let Some(found) = baseline.function_entropy_ceilings.get(&exact_key) {
        return Some(found);
    }
    let suffix = format!("::{qualname}");
    let matches: Vec<&FunctionCeiling> = baseline
        .function_entropy_ceilings
        .iter()
        .filter(|(k, _)| k.ends_with(&suffix))
        .map(|(_, v)| v)
        .collect();
    if matches.len() == 1 {
        Some(matches[0])
    } else {
        None
    }
}

fn check_assertions(
    baseline: &RatchetBaseline,
    curr_assertions: u32,
    cfg: &RatchetConfig,
    violations: &mut Vec<RatchetViolation>,
) {
    if baseline.total_test_assertions == 0 {
        return;
    }
    let min_required = baseline
        .total_test_assertions
        .saturating_sub(cfg.escape_hatches.allowed_assertion_drop());
    if curr_assertions < min_required {
        violations.push(RatchetViolation {
            kind: ViolationKind::TestAssertionDrop,
            rule_id: "escape-test-assertion-drop".to_string(),
            file_path: "<tests>".to_string(),
            line: 1,
            message: format!(
                "仓库有效测试断言总数从基线 {} 降至 {curr_assertions}（最低要求 {min_required}）",
                baseline.total_test_assertions
            ),
        });
    }
}

fn build_fingerprint_map(findings: &[DiagnosticFinding]) -> BTreeMap<String, FingerprintAllowance> {
    let mut map: BTreeMap<String, FingerprintAllowance> = BTreeMap::new();
    let mut files_by_fp: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for f in findings {
        let id = f.fingerprint.exact_id.clone();
        files_by_fp
            .entry(id.clone())
            .or_default()
            .insert(f.file_path.clone());
        let entry = map.entry(id).or_insert_with(|| FingerprintAllowance {
            tool: f.tool.clone(),
            rule_id: f.rule_id.clone(),
            category: f.category,
            symbol_qualname: f.fingerprint.symbol_qualname.clone(),
            ast_blake3: f.fingerprint.normalized_ast_blake3.clone(),
            allowed_count: 0,
            sample_files: Vec::new(),
        });
        entry.allowed_count = entry.allowed_count.saturating_add(1);
    }
    for (id, entry) in &mut map {
        if let Some(files) = files_by_fp.get(id) {
            entry.sample_files = files.iter().take(5).cloned().collect();
        }
    }
    map
}

fn tighten_fingerprints(
    old: &RatchetBaseline,
    curr: &BTreeMap<String, FingerprintAllowance>,
) -> (BTreeMap<String, FingerprintAllowance>, usize) {
    let mut next = BTreeMap::new();
    let mut reduced = 0usize;
    for (id, old_entry) in &old.fingerprints {
        let Some(curr_entry) = curr.get(id) else {
            reduced += 1;
            continue;
        };
        let min_count = old_entry.allowed_count.min(curr_entry.allowed_count);
        if min_count == 0 {
            reduced += 1;
            continue;
        }
        if min_count < old_entry.allowed_count {
            reduced += 1;
        }
        let mut updated = curr_entry.clone();
        updated.allowed_count = min_count;
        next.insert(id.clone(), updated);
    }
    (next, reduced)
}

fn tighten_file_loc(
    old: &RatchetBaseline,
    report: &ScanReport,
    limits: &EntropyLimits,
) -> BTreeMap<String, u32> {
    let mut next = BTreeMap::new();
    for file in &report.file_entropy {
        if file.code_loc <= limits.max_file_loc {
            continue;
        }
        if let Some(old_loc) = old.file_loc_ceilings.get(&file.file_path) {
            next.insert(file.file_path.clone(), (*old_loc).min(file.code_loc));
        }
    }
    next
}

fn tighten_functions(
    old: &RatchetBaseline,
    report: &ScanReport,
    limits: &EntropyLimits,
) -> BTreeMap<String, FunctionCeiling> {
    let mut next = BTreeMap::new();
    for file in &report.file_entropy {
        for func in &file.functions {
            if let Some(curr) = build_func_ceiling(func, limits)
                && let Some(prev) = resolve_func_ceiling(old, &file.file_path, &func.qualname)
            {
                let key = format!("{}::{}", file.file_path, func.qualname);
                next.insert(key, intersect_func_ceiling(prev, &curr));
            }
        }
    }
    next
}

fn intersect_func_ceiling(prev: &FunctionCeiling, curr: &FunctionCeiling) -> FunctionCeiling {
    FunctionCeiling {
        max_cyclomatic: min_opt(prev.max_cyclomatic, curr.max_cyclomatic),
        max_cognitive: min_opt(prev.max_cognitive, curr.max_cognitive),
        max_params: min_opt(prev.max_params, curr.max_params),
        max_loc: min_opt(prev.max_loc, curr.max_loc),
        allow_shallow_wrapper: prev.allow_shallow_wrapper && curr.allow_shallow_wrapper,
        allow_boolean_trap: prev.allow_boolean_trap && curr.allow_boolean_trap,
    }
}

fn min_opt(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn build_func_ceiling(func: &FunctionEntropyMetric, limits: &EntropyLimits) -> Option<FunctionCeiling> {
    let c = FunctionCeiling {
        max_cyclomatic: (func.cyclomatic > limits.max_cyclomatic).then_some(func.cyclomatic),
        max_cognitive: (func.cognitive > limits.max_cognitive).then_some(func.cognitive),
        max_params: (func.params > limits.max_params).then_some(func.params),
        max_loc: (func.loc > limits.max_func_loc).then_some(func.loc),
        allow_shallow_wrapper: func.is_shallow_wrapper,
        allow_boolean_trap: func.has_boolean_trap,
    };
    if c.max_cyclomatic.is_some()
        || c.max_cognitive.is_some()
        || c.max_params.is_some()
        || c.max_loc.is_some()
        || c.allow_shallow_wrapper
        || c.allow_boolean_trap
    {
        Some(c)
    } else {
        None
    }
}

fn sum_assertions(report: &ScanReport) -> u32 {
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
