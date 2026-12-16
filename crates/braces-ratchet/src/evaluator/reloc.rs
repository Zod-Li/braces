use std::collections::{BTreeMap, BTreeSet};

use braces_ir::ScanReport;

use crate::RatchetBaseline;
use crate::baseline::FunctionCeiling;

/// Resolves effective per-function entropy ceilings with strict 1-to-1 relocation matching.
pub(super) fn build_effective_func_ceilings<'a>(
    baseline: &'a RatchetBaseline,
    report: &ScanReport,
) -> BTreeMap<String, &'a FunctionCeiling> {
    let (current_exact, unmatched_curr) = index_current_functions(baseline, report);
    let mut effective: BTreeMap<String, &'a FunctionCeiling> = BTreeMap::new();
    let mut relocatable: BTreeMap<&str, Vec<&'a FunctionCeiling>> = BTreeMap::new();
    for (base_key, ceiling) in &baseline.function_entropy_ceilings {
        if current_exact.contains(base_key) {
            effective.insert(base_key.clone(), ceiling);
        } else if let Some((_, qual)) = base_key.split_once("::") {
            relocatable.entry(qual).or_default().push(ceiling);
        }
    }
    bind_unique_relocations(relocatable, &unmatched_curr, &mut effective);
    effective
}

fn index_current_functions<'a>(
    baseline: &RatchetBaseline,
    report: &'a ScanReport,
) -> (BTreeSet<String>, BTreeMap<&'a str, Vec<String>>) {
    let mut current_exact = BTreeSet::new();
    let mut unmatched_curr: BTreeMap<&'a str, Vec<String>> = BTreeMap::new();
    for file in &report.file_entropy {
        for func in &file.functions {
            let key = format!("{}::{}", file.file_path, func.qualname);
            if !baseline.function_entropy_ceilings.contains_key(&key) {
                unmatched_curr
                    .entry(func.qualname.as_str())
                    .or_default()
                    .push(key.clone());
            }
            current_exact.insert(key);
        }
    }
    (current_exact, unmatched_curr)
}

fn bind_unique_relocations<'a>(
    relocatable: BTreeMap<&str, Vec<&'a FunctionCeiling>>,
    unmatched_curr: &BTreeMap<&str, Vec<String>>,
    effective: &mut BTreeMap<String, &'a FunctionCeiling>,
) {
    for (qual, ceilings) in relocatable {
        if ceilings.len() == 1
            && let Some(curr_keys) = unmatched_curr.get(qual)
            && curr_keys.len() == 1
        {
            effective.insert(curr_keys[0].clone(), ceilings[0]);
        }
    }
}
