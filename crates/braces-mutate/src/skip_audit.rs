use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path};
use std::time::{SystemTime, UNIX_EPOCH};

use braces_ir::{
    BracesManifest, ProfileKind, WaiverFile, WaiverRecord, is_valid_iso_date,
    read_bounded_regular_file,
};
use globset::Glob;
use serde::{Deserialize, Serialize};

use crate::MutateError;

/// Strict 6-state classification of a single external mutant outcome (`ADR-0009`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MutantStatus {
    Killed,
    Survived,
    NoCoverage,
    TimedOut,
    Suppressed,
    Unviable,
}

/// Normalized per-mutant outcome from any supported external mutation runner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutantOutcome {
    pub mutant_id: String,
    pub file_path: String,
    pub line: u32,
    pub description: String,
    pub status: MutantStatus,
}

const DEFAULT_WAIVERS_REL: &str = "config/braces_waivers.toml";
const MAX_SKIP_SOURCE_BYTES: u64 = 4 * 1024 * 1024;
const MUTANT_SKIP_RULES: &[&str] = &["mutant-skip", "mutation", "braces-mutate"];

/// Context for ADR-0009 audited skip validation on diff-scoped surviving/suppressed mutants.
pub struct AuditedSkipContext<'a> {
    pub repo_root: &'a Path,
    pub waivers: Option<&'a WaiverFile>,
    pub today_iso: &'a str,
    pub require_waiver_ids: bool,
}

/// Returns the current UTC date as `YYYY-MM-DD`.
#[must_use]
pub fn today_iso_date_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let z = i64::try_from(secs / 86_400).unwrap_or(0) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}")
}

/// Loads `config/braces_waivers.toml` when present, failing closed on invalid TOML/dates/symlinks.
pub(crate) fn load_repo_waivers_opt(repo_root: &Path) -> Result<Option<WaiverFile>, MutateError> {
    let rel = Path::new(DEFAULT_WAIVERS_REL);
    if path_has_symlink_component(repo_root, rel) {
        return Err(MutateError::ReportParse(
            "refusing symlink in waivers path `config/braces_waivers.toml`".to_string(),
        ));
    }
    let path = repo_root.join(rel);
    if !path.exists() && fs::symlink_metadata(&path).is_err() {
        return Ok(None);
    }
    let wf = WaiverFile::load(&path)
        .map_err(|e| MutateError::ReportParse(format!("invalid waivers file: {e}")))?;
    Ok(Some(wf))
}

/// Reads `[ratchet].require_waiver_ids` from `braces.toml`, defaulting to `true` under
/// `blind-tdd` or `mission-critical` profiles (`ADR-0009`).
pub(crate) fn load_require_waiver_ids_flag(repo_root: &Path) -> bool {
    let manifest_path = repo_root.join("braces.toml");
    BracesManifest::load_file(&manifest_path).is_ok_and(|m| {
        m.ratchet.require_waiver_ids
            || m.project
                .profiles
                .iter()
                .any(|p| matches!(p, ProfileKind::BlindTdd | ProfileKind::MissionCritical))
    })
}

/// Returns `true` when `outcome` is covered by a valid, non-expired audited skip annotation
/// (inline `#[mutants::skip] // waiver:<id>` / `braces:mutant-skip` or `braces_waivers.toml`).
pub(crate) fn is_mutant_waived_by_skip(
    outcome: &MutantOutcome,
    ctx: &AuditedSkipContext<'_>,
) -> bool {
    let rel = outcome
        .file_path
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string();
    if check_source_skip_annotation(ctx, &rel, outcome.line) {
        return true;
    }
    if let Some(wf) = ctx.waivers {
        return wf.waivers.iter().any(|rec| {
            MUTANT_SKIP_RULES.contains(&rec.rule.as_str())
                && is_waiver_record_active(rec, &rel, ctx.today_iso)
        });
    }
    false
}

fn check_source_skip_annotation(ctx: &AuditedSkipContext<'_>, rel: &str, line: u32) -> bool {
    let rel_path = Path::new(rel);
    if path_has_symlink_component(ctx.repo_root, rel_path) {
        return false;
    }
    let abs = ctx.repo_root.join(rel_path);
    let Ok(src) = read_bounded_regular_file(&abs, MAX_SKIP_SOURCE_BYTES, "source file") else {
        return false;
    };
    let lines: Vec<&str> = src.lines().collect();
    let idx = usize::try_from(line.saturating_sub(1)).unwrap_or(0);
    let lo = idx.saturating_sub(3);
    let hi = idx.min(lines.len().saturating_sub(1));
    if lines.is_empty() || lo > hi {
        return false;
    }
    lines[lo..=hi]
        .iter()
        .any(|c| line_has_skip_marker(c) && validate_skip_annotation_line(c, rel, ctx))
}

fn path_has_symlink_component(root: &Path, rel: &Path) -> bool {
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() => return true,
                    Ok(_) => {}
                    Err(e) if e.kind() == ErrorKind::NotFound => return false,
                    Err(_) => return true,
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return true,
        }
    }
    false
}

fn line_has_skip_marker(line: &str) -> bool {
    line.contains("mutants::skip") || line.contains("braces:mutant-skip")
}

fn validate_skip_annotation_line(line: &str, rel: &str, ctx: &AuditedSkipContext<'_>) -> bool {
    if let Some(waiver_id) = extract_kv_token(line, "waiver:") {
        let Some(wf) = ctx.waivers else {
            return false;
        };
        return wf.waivers.iter().any(|rec| {
            rec.id == waiver_id
                && MUTANT_SKIP_RULES.contains(&rec.rule.as_str())
                && is_waiver_record_active(rec, rel, ctx.today_iso)
        });
    }
    if ctx.require_waiver_ids {
        return false;
    }
    let Some(expires) = extract_kv_token(line, "expires:") else {
        return false;
    };
    let has_reason = extract_reason_text(line).is_some_and(|r| !r.is_empty());
    has_reason && is_valid_iso_date(&expires) && expires.as_str() >= ctx.today_iso
}

fn is_waiver_record_active(rec: &WaiverRecord, rel: &str, today_iso: &str) -> bool {
    if rec.reason.trim().is_empty() {
        return false;
    }
    let exp = rec.expires.trim();
    if !is_valid_iso_date(exp) || exp < today_iso {
        return false;
    }
    let glob = rec.path_glob.trim();
    if glob.is_empty() {
        return false;
    }
    if glob == "*" || glob == "**" {
        return true;
    }
    let Ok(compiled) = Glob::new(glob) else {
        return false;
    };
    let norm = rel.replace('\\', "/").trim_start_matches("./").to_string();
    compiled.compile_matcher().is_match(&norm)
}

fn extract_kv_token(line: &str, key: &str) -> Option<String> {
    let pos = line.find(key)?;
    let rest = line.get(pos + key.len()..)?.trim_start();
    let tok: String = rest
        .chars()
        .take_while(|c| !c.is_whitespace() && !matches!(c, ',' | ';' | ')' | ']' | '"'))
        .collect();
    (!tok.is_empty()).then_some(tok)
}

fn extract_reason_text(line: &str) -> Option<String> {
    let pos = line.find("reason:")?;
    let rest = line.get(pos + "reason:".len()..)?.trim();
    let end = rest.find("expires:").unwrap_or(rest.len());
    let text = rest.get(..end)?.trim().trim_matches('"').trim();
    (!text.is_empty()).then(|| text.to_string())
}
