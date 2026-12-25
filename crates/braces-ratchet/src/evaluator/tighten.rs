use std::collections::{BTreeMap, BTreeSet};

use braces_ir::{
    DiagnosticFinding, EntropyLimits, FindingCategory, FunctionEntropyMetric, RatchetConfig,
    ScanReport,
};

use crate::baseline::{BASELINE_SCHEMA_V3, FingerprintAllowance, FunctionCeiling};
use crate::evaluator::{TightenSummary, evaluate_ratchet, sum_assertions};
use crate::{RatchetBaseline, RatchetError};

/// Creates a fresh monotonic baseline snapshot from `report`.
#[must_use]
pub fn init_baseline(report: &ScanReport, limits: &EntropyLimits) -> RatchetBaseline {
    let fingerprints = build_fingerprint_map(&report.findings);
    let scoped_fingerprints = build_scoped_fingerprint_map(&report.findings);
    let type_shape_ceilings = build_type_shape_ceilings(&report.findings);
    let mut file_loc_ceilings = BTreeMap::new();
    let mut shallow_module_allowances = BTreeSet::new();

    for file in &report.file_entropy {
        if file.code_loc > limits.max_file_loc {
            file_loc_ceilings.insert(file.file_path.clone(), file.code_loc);
        }
        if file.is_shallow_module {
            shallow_module_allowances.insert(file.file_path.clone());
        }
    }
    let function_entropy_ceilings = build_merged_func_ceilings(report, limits);

    let mut test_assertion_files = BTreeMap::new();
    for entry in &report.test_assertions {
        test_assertion_files.insert(entry.file_path.clone(), entry.assertion_count);
    }

    RatchetBaseline {
        schema_version: BASELINE_SCHEMA_V3.to_string(),
        fingerprints,
        scoped_fingerprints,
        type_shape_ceilings,
        file_loc_ceilings,
        function_entropy_ceilings,
        shallow_module_allowances,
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
    let next_scoped = tighten_scoped_fingerprints(old, &build_scoped_fingerprint_map(&report.findings));
    let next_shapes = tighten_type_shape_ceilings(old, &build_type_shape_ceilings(&report.findings));
    let next_file_loc = tighten_file_loc(old, report, &cfg.entropy);
    let next_funcs = tighten_functions(old, report, &cfg.entropy);
    let next_shallow_mods: BTreeSet<String> = report
        .file_entropy
        .iter()
        .filter(|f| f.is_shallow_module && old.shallow_module_allowances.contains(&f.file_path))
        .map(|f| f.file_path.clone())
        .collect();

    let curr_assertions = sum_assertions(report);
    let mut test_assertion_files = BTreeMap::new();
    for entry in &report.test_assertions {
        test_assertion_files.insert(entry.file_path.clone(), entry.assertion_count);
    }
    let next_total_assertions = old.total_test_assertions.max(curr_assertions);

    let next = RatchetBaseline {
        schema_version: BASELINE_SCHEMA_V3.to_string(),
        fingerprints: next_fps,
        scoped_fingerprints: next_scoped,
        type_shape_ceilings: next_shapes,
        file_loc_ceilings: next_file_loc,
        function_entropy_ceilings: next_funcs,
        shallow_module_allowances: next_shallow_mods,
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

fn build_scoped_fingerprint_map(findings: &[DiagnosticFinding]) -> BTreeMap<String, u32> {
    let mut map = BTreeMap::new();
    for f in findings {
        let key = format!("{}::{}", f.file_path, f.fingerprint.exact_id);
        let cnt = map.entry(key).or_insert(0u32);
        *cnt = cnt.saturating_add(1);
    }
    map
}

fn build_type_shape_ceilings(findings: &[DiagnosticFinding]) -> BTreeMap<String, u32> {
    let mut map = BTreeMap::new();
    for f in findings {
        if f.category == FindingCategory::ShapeViolation
            && let Some(metric) = f.shape_metric
        {
            let key = format!(
                "{}::{}::{}",
                f.file_path, f.fingerprint.symbol_qualname, f.rule_id
            );
            let slot = map.entry(key).or_insert(0u32);
            *slot = (*slot).max(metric);
        }
    }
    map
}

fn tighten_scoped_fingerprints(
    old: &RatchetBaseline,
    curr: &BTreeMap<String, u32>,
) -> BTreeMap<String, u32> {
    if old.scoped_fingerprints.is_empty() {
        return curr.clone();
    }
    let mut next = BTreeMap::new();
    for (k, &old_cnt) in &old.scoped_fingerprints {
        if let Some(&curr_cnt) = curr.get(k) {
            let min_c = old_cnt.min(curr_cnt);
            if min_c > 0 {
                next.insert(k.clone(), min_c);
            }
        }
    }
    next
}

fn tighten_type_shape_ceilings(
    old: &RatchetBaseline,
    curr: &BTreeMap<String, u32>,
) -> BTreeMap<String, u32> {
    if old.type_shape_ceilings.is_empty() {
        return curr.clone();
    }
    let mut next = BTreeMap::new();
    for (k, &old_max) in &old.type_shape_ceilings {
        if let Some(&curr_max) = curr.get(k) {
            next.insert(k.clone(), old_max.min(curr_max));
        }
    }
    next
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

fn build_merged_func_ceilings(
    report: &ScanReport,
    limits: &EntropyLimits,
) -> BTreeMap<String, FunctionCeiling> {
    let mut ceilings: BTreeMap<String, FunctionCeiling> = BTreeMap::new();
    for file in &report.file_entropy {
        for func in &file.functions {
            if let Some(ceiling) = build_func_ceiling(func, limits) {
                let key = format!("{}::{}", file.file_path, func.qualname);
                ceilings
                    .entry(key)
                    .and_modify(|existing| *existing = join_func_ceiling(existing, &ceiling))
                    .or_insert(ceiling);
            }
        }
    }
    ceilings
}

fn tighten_functions(
    old: &RatchetBaseline,
    report: &ScanReport,
    limits: &EntropyLimits,
) -> BTreeMap<String, FunctionCeiling> {
    let effective = super::reloc::build_effective_func_ceilings(old, report);
    let current = build_merged_func_ceilings(report, limits);
    let mut next = BTreeMap::new();
    for (key, curr) in current {
        if let Some(&prev) = effective.get(&key) {
            let tightened = intersect_func_ceiling(prev, &curr);
            if has_any_allowance(&tightened) {
                next.insert(key, tightened);
            }
        }
    }
    next
}

fn join_func_ceiling(a: &FunctionCeiling, b: &FunctionCeiling) -> FunctionCeiling {
    FunctionCeiling {
        max_cyclomatic: max_opt(a.max_cyclomatic, b.max_cyclomatic),
        max_cognitive: max_opt(a.max_cognitive, b.max_cognitive),
        max_params: max_opt(a.max_params, b.max_params),
        max_loc: max_opt(a.max_loc, b.max_loc),
        allow_shallow_wrapper: a.allow_shallow_wrapper || b.allow_shallow_wrapper,
        allow_boolean_trap: a.allow_boolean_trap || b.allow_boolean_trap,
    }
}

fn max_opt(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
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
        _ => None,
    }
}

const fn has_any_allowance(c: &FunctionCeiling) -> bool {
    c.max_cyclomatic.is_some()
        || c.max_cognitive.is_some()
        || c.max_params.is_some()
        || c.max_loc.is_some()
        || c.allow_shallow_wrapper
        || c.allow_boolean_trap
}

fn build_func_ceiling(
    func: &FunctionEntropyMetric,
    limits: &EntropyLimits,
) -> Option<FunctionCeiling> {
    let c = FunctionCeiling {
        max_cyclomatic: (func.cyclomatic > limits.max_cyclomatic).then_some(func.cyclomatic),
        max_cognitive: (func.cognitive > limits.max_cognitive).then_some(func.cognitive),
        max_params: (func.params > limits.max_params).then_some(func.params),
        max_loc: (func.loc > limits.max_func_loc).then_some(func.loc),
        allow_shallow_wrapper: func.is_shallow_wrapper,
        allow_boolean_trap: func.has_boolean_trap,
    };
    has_any_allowance(&c).then_some(c)
}
