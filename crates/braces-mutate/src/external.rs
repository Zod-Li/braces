use serde_json::Value;

use crate::MutateError;
use crate::runner::{MutantOutcome, MutantStatus, MutationReport};

/// Normalizes external `cargo-mutants`, `Stryker`, or `pitest` JSON reports into [`MutationReport`].
pub fn normalize_external_mutation_report(
    json_raw: &str,
    min_kill_ratio: f64,
) -> Result<MutationReport, MutateError> {
    let root: Value = serde_json::from_str(json_raw)?;
    let raw_items = collect_raw_items(&root);
    let mut outcomes = Vec::with_capacity(raw_items.len());

    for (idx, (fallback_file, item)) in raw_items.into_iter().enumerate() {
        outcomes.push(parse_external_item(idx, fallback_file, item));
    }

    let killed = outcomes.iter().filter(|o| o.status == MutantStatus::Killed).count();
    let survived = outcomes.iter().filter(|o| o.status == MutantStatus::Survived).count();
    let timed_out = outcomes.iter().filter(|o| o.status == MutantStatus::TimedOut).count();
    let denom = killed + survived;

    let (kill_ratio, passed) = if outcomes.is_empty() {
        (1.0, true)
    } else if denom == 0 {
        (0.0, false)
    } else {
        let ratio = f64::from(u32::try_from(killed).unwrap_or(u32::MAX))
            / f64::from(u32::try_from(denom).unwrap_or(u32::MAX));
        (ratio, ratio >= min_kill_ratio)
    };

    Ok(MutationReport {
        mutants_generated: outcomes.len(),
        killed,
        survived,
        timed_out,
        kill_ratio,
        passed,
        impacted_tests: Vec::new(),
        outcomes,
    })
}

fn collect_raw_items(root: &Value) -> Vec<(Option<String>, &Value)> {
    if let Some(arr) = root.as_array() {
        return arr.iter().map(|item| (None, item)).collect();
    }
    if let Some(arr) = root.get("outcomes").or_else(|| root.get("mutants")).and_then(Value::as_array) {
        return arr.iter().map(|item| (None, item)).collect();
    }
    if let Some(files_map) = root.get("files").and_then(Value::as_object) {
        let mut out = Vec::new();
        for (file_path, file_obj) in files_map {
            if let Some(arr) = file_obj.get("mutants").and_then(Value::as_array) {
                for item in arr {
                    out.push((Some(file_path.clone()), item));
                }
            }
        }
        return out;
    }
    Vec::new()
}

fn parse_external_item(idx: usize, fallback_file: Option<String>, item: &Value) -> MutantOutcome {
    let mutant_node = item.get("scenario").and_then(|s| s.get("Mutant"));
    let id = str_field(item, &["id"]).unwrap_or_else(|| format!("ext-{idx}"));
    let file_path = str_field(item, &["file_path", "fileName", "file"])
        .or_else(|| mutant_node.and_then(|m| str_field(m, &["file", "file_path"])))
        .or(fallback_file)
        .unwrap_or_default();
    let line = extract_line(item, mutant_node).max(1);
    let description = str_field(item, &["description", "mutatorName", "mutationOperator"])
        .or_else(|| mutant_node.and_then(|m| str_field(m, &["replacement", "name"])))
        .unwrap_or_default();
    let raw_status = str_field(item, &["status", "outcome", "summary"]).unwrap_or_default();
    let status = map_external_status(&raw_status);

    MutantOutcome {
        mutant_id: id,
        file_path,
        line,
        description,
        status,
        duration_ms: 0,
    }
}

fn map_external_status(raw: &str) -> MutantStatus {
    match raw.trim().to_ascii_lowercase().as_str() {
        "killed" | "caught" | "caughtmutant" => MutantStatus::Killed,
        "survived" | "missed" | "missedmutant" | "nocoverage" => MutantStatus::Survived,
        "timeout" | "timedout" => MutantStatus::TimedOut,
        _ => MutantStatus::BuildError,
    }
}

fn extract_line(item: &Value, mutant_node: Option<&Value>) -> u32 {
    if let Some(l) = item.get("line").and_then(Value::as_u64) {
        return u32::try_from(l).unwrap_or(u32::MAX);
    }
    if let Some(l) = item
        .get("location")
        .and_then(|loc| loc.get("start"))
        .and_then(|s| s.get("line"))
        .and_then(Value::as_u64)
    {
        return u32::try_from(l).unwrap_or(u32::MAX);
    }
    if let Some(m) = mutant_node {
        if let Some(l) = m.get("line").and_then(Value::as_u64) {
            return u32::try_from(l).unwrap_or(u32::MAX);
        }
        if let Some(l) = m
            .get("span")
            .and_then(|sp| sp.get("start"))
            .and_then(|st| st.get("line"))
            .and_then(Value::as_u64)
        {
            return u32::try_from(l).unwrap_or(u32::MAX);
        }
    }
    1
}

fn str_field(obj: &Value, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(s) = obj.get(*k).and_then(Value::as_str) {
            return Some(s.to_string());
        }
    }
    None
}
