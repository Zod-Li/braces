use braces_ir::MutationReportFormat;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::MutateError;
use crate::diff_scope::DiffFileHunk;
pub use crate::skip_audit::{MutantOutcome, MutantStatus};
use crate::skip_audit::{AuditedSkipContext, is_mutant_waived_by_skip};

/// Canonical deterministic mutation verification verdict produced by `braces-mutate`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MutationReport {
    pub skipped_no_mutable_ast: bool,
    pub cache_hit: bool,
    pub total_viable: usize,
    pub killed: usize,
    pub survived: usize,
    pub no_coverage: usize,
    pub timed_out: usize,
    #[serde(default)]
    pub suppressed: usize,
    #[serde(default)]
    pub waived_skips: usize,
    pub unviable: usize,
    pub kill_ratio: f64,
    pub passed: bool,
    pub outcomes: Vec<MutantOutcome>,
}

/// Controls report parsing, diff-hunk intersection, and zero-mutant fail-closed policy.
pub struct IngestOptions<'a> {
    pub format: MutationReportFormat,
    pub min_kill_ratio: f64,
    pub hunks: &'a [DiffFileHunk],
    pub require_non_empty_on_mutable_diff: bool,
}

/// Ingests an external mutation report (`cargo-mutants`, `Stryker`, `PITest XML`, or `braces-jsonl`),
/// intersects with `opts.hunks`, and computes a fail-closed kill-ratio verdict.
pub fn ingest_mutation_report(
    raw: &str,
    opts: &IngestOptions<'_>,
) -> Result<MutationReport, MutateError> {
    if !opts.min_kill_ratio.is_finite()
        || opts.min_kill_ratio <= 0.0
        || opts.min_kill_ratio > 1.0
    {
        return Err(MutateError::ReportParse(format!(
            "min_kill_ratio must be in (0.0, 1.0], got {}",
            opts.min_kill_ratio
        )));
    }
    let scoped = parse_and_scope_outcomes(raw, opts)?;
    summarize_report(
        scoped,
        opts.min_kill_ratio,
        opts.require_non_empty_on_mutable_diff,
    )
}

/// Evaluates an external mutation report under the ADR-0009 Google-style diff mutation gate:
/// every diff-scoped `Survived`/`Suppressed`/`NoCoverage`/`TimedOut` mutant blocks unless covered
/// by a valid, non-expired audited skip annotation or `config/braces_waivers.toml` entry.
pub fn evaluate_mutation_report_with_skips(
    raw: &str,
    opts: &IngestOptions<'_>,
    skip_ctx: &AuditedSkipContext<'_>,
) -> Result<MutationReport, MutateError> {
    let scoped = parse_and_scope_outcomes(raw, opts)?;
    summarize_report_with_skips(scoped, opts.require_non_empty_on_mutable_diff, skip_ctx)
}

fn parse_and_scope_outcomes(
    raw: &str,
    opts: &IngestOptions<'_>,
) -> Result<Vec<MutantOutcome>, MutateError> {
    let format = resolve_format(raw, opts.format);
    let parsed = match format {
        MutationReportFormat::PitestXml => parse_pitest_xml(raw)?,
        MutationReportFormat::BracesJsonl => parse_braces_jsonl(raw)?,
        MutationReportFormat::CargoMutants
        | MutationReportFormat::StrykerJson
        | MutationReportFormat::Auto => parse_json_mutation_report(raw)?,
    };
    Ok(intersect_with_hunks(
        parsed,
        opts.hunks,
        format == MutationReportFormat::PitestXml,
    ))
}

fn resolve_format(raw: &str, configured: MutationReportFormat) -> MutationReportFormat {
    if configured != MutationReportFormat::Auto {
        return configured;
    }
    let trimmed = raw.trim_start();
    if trimmed.starts_with('<') {
        return MutationReportFormat::PitestXml;
    }
    if trimmed.starts_with('{') && trimmed.lines().filter(|l| !l.trim().is_empty()).count() > 1 {
        let first_line = trimmed.lines().next().unwrap_or("");
        if serde_json::from_str::<Value>(first_line).is_ok()
            && serde_json::from_str::<Value>(trimmed).is_err()
        {
            return MutationReportFormat::BracesJsonl;
        }
    }
    MutationReportFormat::CargoMutants
}

fn parse_braces_jsonl(raw: &str) -> Result<Vec<MutantOutcome>, MutateError> {
    let mut out = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed)?;
        if let Some(item) = parse_json_item(idx, None, &val)? {
            out.push(item);
        }
    }
    Ok(out)
}

fn parse_json_mutation_report(raw: &str) -> Result<Vec<MutantOutcome>, MutateError> {
    let root: Value = serde_json::from_str(raw)?;
    let raw_items = collect_raw_json_items(&root)?;
    let mut out = Vec::with_capacity(raw_items.len());
    for (idx, (fallback_file, item)) in raw_items.into_iter().enumerate() {
        if let Some(outcome) = parse_json_item(idx, fallback_file, item)? {
            out.push(outcome);
        }
    }
    Ok(out)
}

fn collect_raw_json_items(root: &Value) -> Result<Vec<(Option<String>, &Value)>, MutateError> {
    if let Some(arr) = root.as_array() {
        return Ok(arr.iter().map(|item| (None, item)).collect());
    }
    if let Some(arr) = root
        .get("outcomes")
        .or_else(|| root.get("mutants"))
        .and_then(Value::as_array)
    {
        return Ok(arr.iter().map(|item| (None, item)).collect());
    }
    if let Some(files_map) = root.get("files").and_then(Value::as_object) {
        return Ok(collect_stryker_file_items(files_map));
    }
    if is_single_outcome_object(root) {
        return Ok(vec![(None, root)]);
    }
    Err(MutateError::ReportParse(
        "unrecognized JSON mutation report: expected array, `outcomes`, `mutants`, `files`, or single outcome object".to_string(),
    ))
}

fn collect_stryker_file_items(
    files_map: &serde_json::Map<String, Value>,
) -> Vec<(Option<String>, &Value)> {
    let mut out = Vec::new();
    for (file_path, file_obj) in files_map {
        if let Some(arr) = file_obj.get("mutants").and_then(Value::as_array) {
            for item in arr {
                out.push((Some(file_path.clone()), item));
            }
        }
    }
    out
}

fn is_single_outcome_object(val: &Value) -> bool {
    let has_status = str_field(val, &["status", "outcome", "summary"]).is_some();
    let has_loc = str_field(val, &["file", "file_path", "fileName"]).is_some()
        || val.get("line").is_some()
        || val.get("scenario").is_some();
    has_status && has_loc
}

fn parse_json_item(
    idx: usize,
    fallback_file: Option<String>,
    item: &Value,
) -> Result<Option<MutantOutcome>, MutateError> {
    if item
        .get("scenario")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("baseline"))
    {
        validate_baseline_outcome(item)?;
        return Ok(None);
    }
    let mutant_node = item.get("scenario").and_then(|s| s.get("Mutant"));
    let id = str_field(item, &["id", "mutant_id"]).unwrap_or_else(|| format!("mut-{idx}"));
    let file_path = str_field(item, &["file_path", "fileName", "file"])
        .or_else(|| mutant_node.and_then(|m| str_field(m, &["file", "file_path"])))
        .or(fallback_file)
        .unwrap_or_default()
        .replace('\\', "/");
    let line = extract_json_line(item, mutant_node).max(1);
    let description = str_field(item, &["description", "mutatorName", "mutationOperator"])
        .or_else(|| mutant_node.and_then(|m| str_field(m, &["replacement", "name"])))
        .unwrap_or_default();
    let raw_status = str_field(item, &["status", "outcome", "summary"]).unwrap_or_default();
    let status = map_external_status(&raw_status)?;
    Ok(Some(MutantOutcome {
        mutant_id: id,
        file_path,
        line,
        description,
        status,
    }))
}

fn validate_baseline_outcome(item: &Value) -> Result<(), MutateError> {
    let Some(summary) = str_field(item, &["summary", "status", "outcome"]) else {
        return Ok(());
    };
    if summary.eq_ignore_ascii_case("success")
        || summary.eq_ignore_ascii_case("passed")
        || summary.eq_ignore_ascii_case("ok")
    {
        return Ok(());
    }
    Err(MutateError::ReportParse(format!(
        "mutation runner baseline test suite failed with status `{summary}`"
    )))
}

fn parse_pitest_xml(raw: &str) -> Result<Vec<MutantOutcome>, MutateError> {
    if !raw.contains("<mutation") && !raw.contains("<mutations") {
        return Err(MutateError::ReportParse(
            "PITest XML missing `<mutations>` / `<mutation>` elements".to_string(),
        ));
    }
    let mut out = Vec::new();
    let mut cursor = raw;
    let mut idx = 0usize;
    while let Some(start) = find_mutation_open_tag(cursor) {
        let Some(after) = cursor.get(start..) else {
            break;
        };
        let Some(end_rel) = after.find("</mutation>") else {
            break;
        };
        let end_idx = end_rel + "</mutation>".len();
        let Some(block) = after.get(..end_idx) else {
            break;
        };
        if let Some(outcome) = parse_pitest_block(idx, block)? {
            out.push(outcome);
            idx += 1;
        }
        cursor = after.get(end_idx..).unwrap_or("");
    }
    Ok(out)
}

fn find_mutation_open_tag(haystack: &str) -> Option<usize> {
    let mut offset = 0;
    while let Some(slice) = haystack.get(offset..)
        && let Some(rel) = slice.find("<mutation")
    {
        let pos = offset + rel;
        let next = haystack.as_bytes().get(pos + "<mutation".len()).copied();
        if next.is_some_and(|b| b.is_ascii_whitespace() || b == b'>') {
            return Some(pos);
        }
        offset = pos + "<mutation".len();
    }
    None
}

fn parse_pitest_block(idx: usize, block: &str) -> Result<Option<MutantOutcome>, MutateError> {
    let Some(header_end) = block.find('>') else {
        return Ok(None);
    };
    let header = block.get(..header_end).unwrap_or("");
    let Some(raw_status) = extract_xml_attr(header, "status") else {
        return Ok(None);
    };
    let source_file = extract_xml_tag(block, "sourceFile").unwrap_or_default();
    let mutated_class = extract_xml_tag(block, "mutatedClass").unwrap_or_default();
    let file_path = build_pitest_rel_path(&mutated_class, &source_file);
    let line = extract_xml_tag(block, "lineNumber")
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(1)
        .max(1);
    let mutator = extract_xml_tag(block, "mutator").unwrap_or_default();
    let desc = extract_xml_tag(block, "description").unwrap_or(mutator);
    Ok(Some(MutantOutcome {
        mutant_id: format!("pit-{idx}"),
        file_path,
        line,
        description: desc,
        status: map_external_status(&raw_status)?,
    }))
}

fn build_pitest_rel_path(mutated_class: &str, source_file: &str) -> String {
    let base_class = mutated_class.split('$').next().unwrap_or(mutated_class);
    if let Some((pkg_part, _)) = base_class.rsplit_once('.')
        && !source_file.is_empty()
    {
        return format!("{}/{source_file}", pkg_part.replace('.', "/"));
    }
    source_file.replace('\\', "/")
}

fn extract_xml_attr(header: &str, attr: &str) -> Option<String> {
    for quote in ['\'', '"'] {
        let needle = format!("{attr}={quote}");
        let mut offset = 0;
        while let Some(slice) = header.get(offset..)
            && let Some(rel) = slice.find(&needle)
        {
            let pos = offset + rel;
            let prev_ok = pos == 0 || header.as_bytes()[pos - 1].is_ascii_whitespace();
            if prev_ok
                && let Some(rest) = header.get(pos + needle.len()..)
                && let Some(end) = rest.find(quote)
            {
                return rest.get(..end).map(ToString::to_string);
            }
            offset = pos + needle.len();
        }
    }
    None
}

fn extract_xml_tag(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let rest = block.get(start..)?;
    let end = rest.find(&close)?;
    rest.get(..end).map(|s| s.trim().to_string())
}

fn intersect_with_hunks(
    outcomes: Vec<MutantOutcome>,
    hunks: &[DiffFileHunk],
    allow_package_suffix: bool,
) -> Vec<MutantOutcome> {
    if hunks.is_empty() {
        return outcomes;
    }
    outcomes
        .into_iter()
        .filter(|o| {
            hunks
                .iter()
                .any(|h| outcome_matches_hunk(o, h, allow_package_suffix))
        })
        .collect()
}

fn outcome_matches_hunk(
    outcome: &MutantOutcome,
    hunk: &DiffFileHunk,
    allow_package_suffix: bool,
) -> bool {
    let out_norm = outcome
        .file_path
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string();
    let hunk_norm = hunk.file_path.trim_start_matches("./");
    let exact = hunk_norm == out_norm;
    let abs_out_match = out_norm.starts_with('/') && out_norm.ends_with(&format!("/{hunk_norm}"));
    let pkg_suffix_match = allow_package_suffix
        && !out_norm.is_empty()
        && hunk_norm.ends_with(&format!("/{out_norm}"));
    if !exact && !abs_out_match && !pkg_suffix_match {
        return false;
    }
    if !hunk.stmt_ranges.is_empty() {
        return hunk.stmt_ranges.iter().any(|r| r.contains(outcome.line));
    }
    hunk.added_lines.is_empty() || hunk.added_lines.contains(&outcome.line)
}

fn summarize_report(
    outcomes: Vec<MutantOutcome>,
    min_kill_ratio: f64,
    require_non_empty: bool,
) -> Result<MutationReport, MutateError> {
    let killed = outcomes.iter().filter(|o| o.status == MutantStatus::Killed).count();
    let survived = outcomes.iter().filter(|o| o.status == MutantStatus::Survived).count();
    let no_coverage = outcomes.iter().filter(|o| o.status == MutantStatus::NoCoverage).count();
    let timed_out = outcomes.iter().filter(|o| o.status == MutantStatus::TimedOut).count();
    let suppressed = outcomes.iter().filter(|o| o.status == MutantStatus::Suppressed).count();
    let unviable = outcomes.iter().filter(|o| o.status == MutantStatus::Unviable).count();
    let total_viable = killed + survived + no_coverage + timed_out + suppressed;

    if total_viable == 0 {
        if require_non_empty {
            return Err(MutateError::ZeroMutantsOnMutableDiff);
        }
        return Ok(empty_pass_report(unviable, 0, outcomes));
    }

    let kill_ratio = f64::from(u32::try_from(killed).unwrap_or(u32::MAX))
        / f64::from(u32::try_from(total_viable).unwrap_or(u32::MAX));
    let passed = kill_ratio >= min_kill_ratio && suppressed == 0;
    Ok(MutationReport {
        skipped_no_mutable_ast: false,
        cache_hit: false,
        total_viable,
        killed,
        survived,
        no_coverage,
        timed_out,
        suppressed,
        waived_skips: 0,
        unviable,
        kill_ratio,
        passed,
        outcomes,
    })
}

#[derive(Default)]
struct OutcomeTally {
    killed: usize,
    survived: usize,
    no_coverage: usize,
    timed_out: usize,
    suppressed: usize,
    waived_skips: usize,
    unviable: usize,
}

fn tally_outcomes_with_skips(
    outcomes: &[MutantOutcome],
    skip_ctx: &AuditedSkipContext<'_>,
) -> OutcomeTally {
    let mut t = OutcomeTally::default();
    for o in outcomes {
        match o.status {
            MutantStatus::Killed => t.killed += 1,
            MutantStatus::Survived | MutantStatus::Suppressed
                if is_mutant_waived_by_skip(o, skip_ctx) =>
            {
                t.waived_skips += 1;
            }
            MutantStatus::Survived => t.survived += 1,
            MutantStatus::Suppressed => t.suppressed += 1,
            MutantStatus::NoCoverage => t.no_coverage += 1,
            MutantStatus::TimedOut => t.timed_out += 1,
            MutantStatus::Unviable => t.unviable += 1,
        }
    }
    t
}

fn summarize_report_with_skips(
    outcomes: Vec<MutantOutcome>,
    require_non_empty: bool,
    skip_ctx: &AuditedSkipContext<'_>,
) -> Result<MutationReport, MutateError> {
    let t = tally_outcomes_with_skips(&outcomes, skip_ctx);
    let total_viable = t.killed + t.survived + t.no_coverage + t.timed_out + t.suppressed;
    if total_viable == 0 && t.waived_skips == 0 {
        if require_non_empty {
            return Err(MutateError::ZeroMutantsOnMutableDiff);
        }
        return Ok(empty_pass_report(t.unviable, t.waived_skips, outcomes));
    }
    let kill_ratio = if total_viable == 0 {
        1.0
    } else {
        f64::from(u32::try_from(t.killed).unwrap_or(u32::MAX))
            / f64::from(u32::try_from(total_viable).unwrap_or(u32::MAX))
    };
    let passed = t.survived == 0 && t.suppressed == 0 && t.no_coverage == 0 && t.timed_out == 0;
    Ok(MutationReport {
        skipped_no_mutable_ast: false,
        cache_hit: false,
        total_viable,
        killed: t.killed,
        survived: t.survived,
        no_coverage: t.no_coverage,
        timed_out: t.timed_out,
        suppressed: t.suppressed,
        waived_skips: t.waived_skips,
        unviable: t.unviable,
        kill_ratio,
        passed,
        outcomes,
    })
}

fn empty_pass_report(
    unviable: usize,
    waived_skips: usize,
    outcomes: Vec<MutantOutcome>,
) -> MutationReport {
    MutationReport {
        skipped_no_mutable_ast: false,
        cache_hit: false,
        total_viable: 0,
        killed: 0,
        survived: 0,
        no_coverage: 0,
        timed_out: 0,
        suppressed: 0,
        waived_skips,
        unviable,
        kill_ratio: 1.0,
        passed: true,
        outcomes,
    }
}

fn map_external_status(raw: &str) -> Result<MutantStatus, MutateError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "killed" | "caught" | "caughtmutant" => Ok(MutantStatus::Killed),
        "survived" | "missed" | "missedmutant" => Ok(MutantStatus::Survived),
        "nocoverage" | "no_coverage" => Ok(MutantStatus::NoCoverage),
        "timeout" | "timedout" | "timed_out" => Ok(MutantStatus::TimedOut),
        "ignored" | "skipped" => Ok(MutantStatus::Suppressed),
        "unviable" | "non_viable" | "nonviable" | "compileerror" | "compile_error" => {
            Ok(MutantStatus::Unviable)
        }
        other => Err(MutateError::ReportParse(format!(
            "unrecognized external mutant status `{other}` (fail-closed)"
        ))),
    }
}

fn extract_json_line(item: &Value, mutant_node: Option<&Value>) -> u32 {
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
