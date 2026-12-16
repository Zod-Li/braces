use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use globset::{Glob, GlobMatcher};

use crate::hooks::HookOutcome;
use crate::hooks::payload::{normalize_repo_rel_path, resolve_repo_rel_candidates};

const MAX_WALK_ENTRIES: usize = 512;
const MAX_WALK_DEPTH: usize = 4;
const MAX_BRACE_EXPANSIONS: usize = 16;

/// Returns `true` when `raw` contains unescaped shell glob metacharacters (`*`, `?`, `[`).
pub(super) fn has_glob_meta(raw: &str) -> bool {
    raw.contains(['*', '?', '['])
}

/// Expands 1-level comma-separated Bash brace alternatives (e.g. `{braces,foo}.toml`).
/// Returns `Err(())` for dynamic range expressions (`{a..z}`) or combinatorial blowups.
pub(super) fn expand_brace_alternatives(raw: &str) -> Result<Vec<String>, ()> {
    let Some(open) = raw.find('{') else {
        return Ok(vec![raw.to_string()]);
    };
    let Some(rel_close) = raw[open + 1..].find('}') else {
        return Ok(vec![raw.to_string()]);
    };
    let close = open + 1 + rel_close;
    let body = &raw[open + 1..close];
    if body.contains("..") {
        return Err(());
    }
    if !body.contains(',') {
        return Ok(vec![raw.to_string()]);
    }
    let prefix = &raw[..open];
    let suffix = &raw[close + 1..];
    let parts: Vec<&str> = body.split(',').collect();
    if parts.len() > MAX_BRACE_EXPANSIONS {
        return Err(());
    }
    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        let candidate = format!("{prefix}{part}{suffix}");
        if candidate.contains('{') && candidate.contains(',') {
            return Err(());
        }
        out.push(candidate);
    }
    Ok(out)
}

/// Resolves a shell path word (with optional glob metacharacters) into canonical + lexical
/// repo-relative candidates, intersecting against both on-disk entries and synthetic policy probes.
pub(super) fn expand_path_candidates(
    repo_root: &Path,
    cwd: &Path,
    raw: &str,
    probes: &[String],
    is_write: bool,
) -> Result<Vec<String>, (HookOutcome, String)> {
    if !has_glob_meta(raw) {
        return Ok(resolve_repo_rel_candidates(repo_root, Some(cwd), raw));
    }
    let norm_pat = normalize_repo_rel_path(repo_root, Some(cwd), raw);
    if is_write && matches!(norm_pat.as_str(), "*" | "**" | "." | "./*") {
        return Err((
            HookOutcome::Block,
            format!("broad root wildcard write `{raw}` overlaps protected repository paths"),
        ));
    }
    let Ok(glob) = Glob::new(&norm_pat) else {
        if is_write {
            return Err((
                HookOutcome::Block,
                format!("unverifiable wildcard pattern `{raw}` in mutating shell command"),
            ));
        }
        return Ok(Vec::new());
    };
    let matcher = glob.compile_matcher();
    let mut out = BTreeSet::new();
    collect_disk_glob_matches(repo_root, cwd, &matcher, &mut out);
    collect_probe_glob_matches(&norm_pat, &matcher, probes, &mut out);
    Ok(out.into_iter().collect())
}

struct GlobWalk<'a> {
    repo_root: &'a Path,
    matcher: &'a GlobMatcher,
    visited: usize,
    out: BTreeSet<String>,
}

fn collect_disk_glob_matches(
    repo_root: &Path,
    cwd: &Path,
    matcher: &GlobMatcher,
    out: &mut BTreeSet<String>,
) {
    let mut walk = GlobWalk {
        repo_root,
        matcher,
        visited: 0,
        out: BTreeSet::new(),
    };
    walk_dir_for_glob(&mut walk, cwd, 0);
    out.extend(walk.out);
}

fn walk_dir_for_glob(walk: &mut GlobWalk<'_>, dir: &Path, depth: usize) {
    if depth > MAX_WALK_DEPTH || walk.visited >= MAX_WALK_ENTRIES {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        walk.visited += 1;
        if walk.visited > MAX_WALK_ENTRIES {
            break;
        }
        let path = entry.path();
        let raw_str = path.to_string_lossy();
        let cands = resolve_repo_rel_candidates(walk.repo_root, None, &raw_str);
        if cands.iter().any(|c| walk.matcher.is_match(c)) {
            walk.out.extend(cands);
        }
        if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            walk_dir_for_glob(walk, &path, depth + 1);
        }
    }
}

fn collect_probe_glob_matches(
    norm_pat: &str,
    matcher: &GlobMatcher,
    probes: &[String],
    out: &mut BTreeSet<String>,
) {
    let pat_segs: Vec<&str> = norm_pat.split('/').filter(|s| !s.is_empty()).collect();
    for probe in probes {
        if matcher.is_match(probe) {
            out.insert(probe.clone());
            continue;
        }
        if let Some(synth) = synthesize_segment_glob_match(&pat_segs, probe) {
            out.insert(synth);
        }
    }
}

fn synthesize_segment_glob_match(pat_segs: &[&str], probe: &str) -> Option<String> {
    let probe_segs: Vec<&str> = probe.split('/').filter(|s| !s.is_empty()).collect();
    if pat_segs.is_empty() || probe_segs.is_empty() {
        return None;
    }
    let mut matched_segs = Vec::with_capacity(pat_segs.len());
    let mut any_glob_seg = false;
    for (idx, pseg) in pat_segs.iter().enumerate() {
        if has_glob_meta(pseg) {
            let candidate = *probe_segs.get(idx)?;
            let seg_glob = Glob::new(pseg).ok()?.compile_matcher();
            if !seg_glob.is_match(candidate) {
                return None;
            }
            matched_segs.push(candidate);
            any_glob_seg = true;
        } else {
            matched_segs.push(pseg);
        }
    }
    any_glob_seg.then(|| matched_segs.join("/"))
}
