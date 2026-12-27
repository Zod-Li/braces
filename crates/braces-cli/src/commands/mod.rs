pub mod attest_cmds;
pub mod codemod_cmds;
mod codemod_lsp;
mod codemod_verify;
pub mod core_cmds;
pub mod ratchet_cmds;
pub mod gate_cmds;
pub mod learn_plugin_cmds;
pub mod mutate_formal_cmds;
pub mod pack_cmds;
pub mod sandbox_cmds;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use braces_ir::{
    BracesManifest, FindingCategory, MAX_MANIFEST_BYTES, ScanReport, WaiverFile,
    read_bounded_regular_file,
};
use braces_ratchet::{
    RatchetBaseline, RatchetVerdict, ShardedSuppressionBaseline, ViolationKind,
    evaluate_ratchet_with_waivers, evaluate_sharded_suppressions_with_relocation,
    is_suppression_finding, scan_inline_suppressions, today_iso_date, validate_finding_waivers,
    validate_inline_waivers,
};

pub const EXIT_OK: u8 = 0;
pub const EXIT_GATE_VIOLATION: u8 = 1;
pub const EXIT_CONFIG_ERROR: u8 = 2;
pub const EXIT_ERROR: u8 = EXIT_CONFIG_ERROR;
pub const EXIT_INDETERMINATE: u8 = 3;

pub fn load_manifest_and_base(
    repo_root: &Path,
    config_opt: Option<&Path>,
) -> Result<(BracesManifest, PathBuf), String> {
    let ws = crate::workspace_root::resolve_workspace(None, &[repo_root.to_path_buf()], config_opt)?;
    Ok((ws.manifest, ws.root))
}

pub fn load_manifest_ok(repo_root: &Path, config_opt: Option<&Path>) -> Result<(BracesManifest, PathBuf), u8> {
    load_manifest_and_base(repo_root, config_opt).map_err(|msg| {
        eprintln!("[braces] {msg}");
        EXIT_ERROR
    })
}

pub fn resolve_baseline_path(base_dir: &Path, manifest: &BracesManifest) -> PathBuf {
    let raw = Path::new(&manifest.ratchet.baseline_file);
    if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        base_dir.join(raw)
    }
}

pub fn resolve_sharded_baseline_dir(base_dir: &Path, manifest: &BracesManifest) -> PathBuf {
    let raw = Path::new(&manifest.ratchet.sharded_baseline_dir);
    if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        base_dir.join(raw)
    }
}

pub fn resolve_waivers_path(base_dir: &Path, manifest: &BracesManifest) -> PathBuf {
    let raw = Path::new(&manifest.ratchet.waivers_file);
    if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        base_dir.join(raw)
    }
}

pub fn load_or_empty_baseline(path: &Path) -> Result<RatchetBaseline, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(RatchetBaseline::default()),
        Err(e) => return Err(format!("cannot stat baseline {}: {e}", path.display())),
        Ok(meta) if !meta.is_file() || meta.file_type().is_symlink() => {
            return Err(format!("baseline path {} is not a regular file", path.display()));
        }
        Ok(_) => {}
    }
    RatchetBaseline::load(path).map_err(|err| format!("failed to load baseline {}: {err}", path.display()))
}

/// Applies plain-TOML `braces_waivers.toml` validation across `scanned_rel_paths` and `report`.
pub fn apply_plain_toml_waivers(
    repo_root: &Path,
    base_dir: &Path,
    manifest: &BracesManifest,
    scanned_rel_paths: &[String],
    report: &mut ScanReport,
) -> Result<(), String> {
    let waivers_path = resolve_waivers_path(base_dir, manifest);
    let has_entry = match fs::symlink_metadata(&waivers_path) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            return Err(format!(
                "cannot stat waivers file {}: {e}",
                waivers_path.display()
            ));
        }
    };
    if !manifest.ratchet.require_waiver_ids && !has_entry {
        return Ok(());
    }
    let Some(waiver_file) =
        load_plain_waiver_file(&waivers_path, has_entry, manifest.ratchet.require_waiver_ids)?
    else {
        return Ok(());
    };
    let today = today_iso_date();
    let inline_sups = collect_inline_suppressions(repo_root, scanned_rel_paths)?;
    let inline_positions: BTreeSet<(String, u32, u32)> = inline_sups
        .iter()
        .map(|s| (s.file_path.clone(), s.line, s.col))
        .collect();
    let inline_errors = validate_inline_waivers(&waiver_file, &inline_sups, &today);
    let extra_findings = collect_extra_suppression_findings(&report.findings, &inline_positions);
    let finding_errors = validate_finding_waivers(&waiver_file, &extra_findings, &today);
    let valid_waived = compute_valid_waived_keys(&inline_sups, &inline_errors, &finding_errors);
    if !valid_waived.is_empty() {
        report.findings.retain(|f| {
            !(is_suppression_finding(f)
                && valid_waived.contains(&(
                    braces_ir::normalize_workspace_rel(&f.file_path),
                    f.span.start_line,
                    f.span.start_col,
                    f.rule_id.clone(),
                )))
        });
    }
    report.findings.extend(inline_errors);
    merge_unique_waiver_findings(&mut report.findings, finding_errors);
    Ok(())
}

fn collect_inline_suppressions(
    repo_root: &Path,
    scanned_rel_paths: &[String],
) -> Result<Vec<braces_ratchet::InlineSuppression>, String> {
    let mut inline_sups = Vec::new();
    for rel in scanned_rel_paths {
        let abs = repo_root.join(rel);
        let bytes = read_bounded_source_bytes(&abs, 8 * 1024 * 1024)?;
        let src = String::from_utf8_lossy(&bytes);
        let norm = braces_ir::normalize_workspace_rel(rel);
        inline_sups.extend(scan_inline_suppressions(&norm, &src));
    }
    Ok(inline_sups)
}

fn read_bounded_source_bytes(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;

    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat `{}` during waiver scan: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!("refusing non-regular source `{}` during waiver scan", path.display()));
    }
    let file = fs::File::open(path)
        .map_err(|e| format!("cannot open `{}` during waiver scan: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read `{}` during waiver scan: {e}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!("source `{}` exceeds {max_bytes}-byte waiver scan limit", path.display()));
    }
    Ok(buf)
}

fn collect_extra_suppression_findings(
    findings: &[braces_ir::DiagnosticFinding],
    inline_positions: &BTreeSet<(String, u32, u32)>,
) -> Vec<braces_ir::DiagnosticFinding> {
    findings
        .iter()
        .filter(|f| {
            is_suppression_finding(f)
                && !inline_positions.contains(&(
                    braces_ir::normalize_workspace_rel(&f.file_path),
                    f.span.start_line,
                    f.span.start_col,
                ))
        })
        .cloned()
        .collect()
}

fn compute_valid_waived_keys(
    inline_sups: &[braces_ratchet::InlineSuppression],
    inline_errors: &[braces_ir::DiagnosticFinding],
    finding_errors: &[braces_ir::DiagnosticFinding],
) -> BTreeSet<(String, u32, u32, String)> {
    let invalid_positions: BTreeSet<(String, u32, u32)> = inline_errors
        .iter()
        .chain(finding_errors.iter())
        .map(|f| {
            (
                braces_ir::normalize_workspace_rel(&f.file_path),
                f.span.start_line,
                f.span.start_col,
            )
        })
        .collect();
    inline_sups
        .iter()
        .filter(|s| s.waiver_id.is_some())
        .filter(|s| !invalid_positions.contains(&(s.file_path.clone(), s.line, s.col)))
        .map(|s| (s.file_path.clone(), s.line, s.col, s.rule_id.clone()))
        .collect()
}

fn merge_unique_waiver_findings(
    target: &mut Vec<braces_ir::DiagnosticFinding>,
    extras: Vec<braces_ir::DiagnosticFinding>,
) {
    for err in extras {
        let dup = target.iter().any(|f| {
            f.file_path == err.file_path
                && f.span.start_line == err.span.start_line
                && f.span.start_col == err.span.start_col
                && f.rule_id == err.rule_id
        });
        if !dup {
            target.push(err);
        }
    }
}

fn load_plain_waiver_file(
    path: &Path,
    has_entry: bool,
    _require_waiver_ids: bool,
) -> Result<Option<WaiverFile>, String> {
    if !has_entry {
        return Ok(Some(WaiverFile::default()));
    }
    let raw = read_bounded_regular_file(path, MAX_MANIFEST_BYTES, "waivers file")
        .map_err(|e| format!("invalid waivers file {}: {e}", path.display()))?;
    WaiverFile::parse_toml(&raw)
        .map(Some)
        .map_err(|err| format!("invalid waivers file {}: {err}", path.display()))
}

/// Inputs for evaluating a scan report against sharded and optional legacy baselines.
pub struct RatchetEvalInput<'a> {
    pub base_dir: &'a Path,
    pub legacy_baseline: &'a RatchetBaseline,
    pub report: &'a ScanReport,
    pub manifest: &'a BracesManifest,
    pub legacy_waivers: &'a BTreeSet<String>,
    pub slice_files: Option<&'a [String]>,
}

/// Evaluates `report` using symbol-level sharded `.braces/baseline/` (including `_ceilings.json`)
/// when present, coexisting per-shard with legacy `config/braces_fingerprints.json`.
pub fn evaluate_ratchet_combined(
    base_dir: &Path,
    legacy_baseline: &RatchetBaseline,
    report: &ScanReport,
    manifest: &BracesManifest,
    legacy_waivers: &BTreeSet<String>,
) -> Result<RatchetVerdict, String> {
    evaluate_ratchet_combined_with_scope(&RatchetEvalInput {
        base_dir,
        legacy_baseline,
        report,
        manifest,
        legacy_waivers,
        slice_files: None,
    })
}

/// Evaluates `report` against sharded `.braces/baseline/` and optional `_ceilings.json`.
///
/// When `input.slice_files` is `Some(files)`, ceilings are scoped to `files`, `total_test_assertions`
/// is disabled to avoid false drops, and cross-file relocation laundering is disallowed.
pub fn evaluate_ratchet_combined_with_scope(
    input: &RatchetEvalInput<'_>,
) -> Result<RatchetVerdict, String> {
    let sharded_dir = resolve_sharded_baseline_dir(input.base_dir, input.manifest);
    let sharded = ShardedSuppressionBaseline::load_dir(&sharded_dir)
        .map_err(|e| format!("failed to load sharded baseline: {e}"))?;
    let mut effective_base = resolve_effective_baseline(input.legacy_baseline, &sharded);
    let allow_relocation = if let Some(eval_files) = input.slice_files {
        clip_baseline_to_slice(&mut effective_base, eval_files);
        false
    } else {
        true
    };
    let mut verdict = evaluate_ratchet_with_waivers(
        &effective_base,
        input.report,
        &input.manifest.ratchet,
        input.legacy_waivers,
    )
    .map_err(|e| format!("ratchet evaluation: {e}"))?;
    if !sharded.shards.is_empty() {
        apply_sharded_suppression_overlay(
            &sharded,
            &effective_base,
            input,
            allow_relocation,
            &mut verdict,
        )?;
    }
    Ok(verdict)
}

fn apply_sharded_suppression_overlay(
    sharded: &ShardedSuppressionBaseline,
    effective_base: &RatchetBaseline,
    input: &RatchetEvalInput<'_>,
    allow_relocation: bool,
    verdict: &mut RatchetVerdict,
) -> Result<(), String> {
    let all_sharded = effective_base.fingerprints.is_empty()
        && effective_base.scoped_fingerprints.is_empty()
        && effective_base.type_shape_ceilings.is_empty();
    let sharded_findings: Vec<braces_ir::DiagnosticFinding> = input
        .report
        .findings
        .iter()
        .filter(|f| all_sharded || sharded.has_shard_for_path(&f.file_path))
        .cloned()
        .collect();
    let sharded_violations = evaluate_sharded_suppressions_with_relocation(
        sharded,
        &sharded_findings,
        &input.manifest.ratchet.escape_hatches.zero_tolerance_in,
        allow_relocation,
    )
    .map_err(|e| format!("sharded suppression evaluation: {e}"))?;
    verdict.violations.retain(|v| {
        !should_replace_with_sharded_violation(v, sharded, all_sharded)
    });
    verdict.violations.extend(sharded_violations);
    verdict.passed = verdict.violations.is_empty();
    Ok(())
}

fn should_replace_with_sharded_violation(
    v: &braces_ratchet::RatchetViolation,
    sharded: &ShardedSuppressionBaseline,
    all_sharded: bool,
) -> bool {
    if !(all_sharded || sharded.has_shard_for_path(&v.file_path)) {
        return false;
    }
    let is_shape_ceiling = v.kind == ViolationKind::FingerprintRegression
        && v.category == FindingCategory::ShapeViolation;
    if is_shape_ceiling {
        return false;
    }
    if matches!(
        v.kind,
        ViolationKind::FingerprintRegression | ViolationKind::ZeroToleranceFinding
    ) {
        return true;
    }
    v.kind == ViolationKind::UnreasonedEscapeHatch
        && !is_suppression_rule_name(&v.rule_id)
        && sharded.allowed_count(&v.file_path, &v.rule_id) > 0
}

fn is_suppression_rule_name(rule_id: &str) -> bool {
    rule_id.contains("suppression")
        || rule_id.contains("type-ignore")
        || rule_id.contains("lint")
}

fn clip_baseline_to_slice(baseline: &mut RatchetBaseline, eval_files: &[String]) {
    let active: BTreeSet<String> = eval_files
        .iter()
        .map(|p| braces_ir::normalize_workspace_rel(p))
        .collect();
    baseline.total_test_assertions = 0;
    baseline
        .test_assertion_files
        .retain(|path, _| active.contains(&braces_ir::normalize_workspace_rel(path)));
    baseline
        .file_loc_ceilings
        .retain(|path, _| active.contains(&braces_ir::normalize_workspace_rel(path)));
    baseline
        .shallow_module_allowances
        .retain(|path| active.contains(&braces_ir::normalize_workspace_rel(path)));
    baseline.function_entropy_ceilings.retain(|key, _| {
        key.split_once("::")
            .is_some_and(|(p, _)| active.contains(&braces_ir::normalize_workspace_rel(p)))
    });
    baseline.type_shape_ceilings.retain(|key, _| {
        key.split_once("::")
            .is_some_and(|(p, _)| active.contains(&braces_ir::normalize_workspace_rel(p)))
    });
    baseline.scoped_fingerprints.retain(|key, _| {
        key.split_once("::")
            .is_some_and(|(p, _)| active.contains(&braces_ir::normalize_workspace_rel(p)))
    });
}

fn resolve_effective_baseline(
    legacy: &RatchetBaseline,
    sharded: &ShardedSuppressionBaseline,
) -> RatchetBaseline {
    let legacy_empty = legacy.fingerprints.is_empty()
        && legacy.scoped_fingerprints.is_empty()
        && legacy.type_shape_ceilings.is_empty()
        && legacy.file_loc_ceilings.is_empty()
        && legacy.function_entropy_ceilings.is_empty()
        && legacy.shallow_module_allowances.is_empty()
        && legacy.test_assertion_files.is_empty()
        && legacy.total_test_assertions == 0;
    if legacy_empty
        && let Some(ceilings) = &sharded.ceilings
    {
        return ceilings.to_ratchet_baseline();
    }
    legacy.clone()
}

/// Reports `Unavailable` and `Failed` external tools, failing closed (`ADR-0001`).
///
/// Returns `(failed_messages, unavailable_messages)`.
pub fn classify_external_tool_reports(
    reports: &[braces_semantic::ExternalToolReport],
) -> (Vec<String>, Vec<String>) {
    let mut failed = Vec::new();
    let mut unavailable = Vec::new();
    for rep in reports {
        match &rep.status {
            braces_semantic::ToolStatus::Unavailable { tool, reason } => {
                eprintln!("[braces external-tools] unavailable `{tool}`: {reason}");
                unavailable.push(format!("[external-tool-unavailable] `{tool}`: {reason}"));
            }
            braces_semantic::ToolStatus::Failed { tool, reason } => {
                eprintln!("[braces external-tools] FAILED `{tool}`: {reason}");
                failed.push(format!("`{tool}` failed: {reason}"));
            }
            braces_semantic::ToolStatus::Passed | braces_semantic::ToolStatus::Findings(_) => {}
        }
    }
    (failed, unavailable)
}

/// Emits notices and fails closed on both `Failed` and `Unavailable` external tools (`ADR-0001`).
pub fn check_external_tool_reports(
    reports: &[braces_semantic::ExternalToolReport],
) -> Result<(), (u8, String)> {
    let (failed, unavailable) = classify_external_tool_reports(reports);
    if !failed.is_empty() {
        return Err((
            EXIT_ERROR,
            format!("external tool execution failed: {}", failed.join("; ")),
        ));
    }
    if !unavailable.is_empty() {
        return Err((
            EXIT_INDETERMINATE,
            format!(
                "configured external tool(s) unavailable (refusing silent pass): {}",
                unavailable.join("; ")
            ),
        ));
    }
    Ok(())
}

/// Collects unavailable codegen evolution tools (`unavailable:<tool>`) for fail-closed gating.
pub fn report_codegen_tool_statuses(statuses: &[String]) -> Vec<String> {
    let mut unavailable = Vec::new();
    for status in statuses {
        if status.starts_with("unavailable:") {
            eprintln!("[braces contracts] {status}");
            unavailable.push(format!("[codegen-tool-unavailable] {status}"));
        }
    }
    unavailable
}

pub fn to_exit_code(code: u8) -> ExitCode {
    ExitCode::from(code)
}
