use std::collections::BTreeSet;

use braces_ir::{
    DagConfig, DiagnosticFinding, FileSemanticFacts, FindingCategory, Severity, SourceSpan,
    StableFingerprint,
};
use braces_syntax::join_lexical;

use super::norm_pkg;
use super::seam_tree::{
    PackageModuleTree, ROOT_BARREL_STEMS, is_explicit_private_name, strip_code_ext,
};

pub(super) fn check_leaky_barrel_wildcards(
    facts: &[&FileSemanticFacts],
    tree: &PackageModuleTree,
    cfg: &DagConfig,
    findings: &mut Vec<DiagnosticFinding>,
) {
    let seams: BTreeSet<&str> = cfg.public_seam_names.iter().map(String::as_str).collect();
    for f in facts {
        let rel_segs = tree.file_rel_segments(f);
        if is_public_barrel_or_seam(&rel_segs, &seams) {
            check_file_leaky_wildcards(f, &rel_segs, tree, &seams, findings);
        }
    }
}

fn is_public_barrel_or_seam(rel_segs: &[String], seams: &BTreeSet<&str>) -> bool {
    let Some(first) = rel_segs.first() else {
        return false;
    };
    let seg0 = strip_code_ext(first);
    if rel_segs.len() == 1 && ROOT_BARREL_STEMS.contains(&seg0) {
        return true;
    }
    if rel_segs
        .last()
        .is_some_and(|last| strip_code_ext(last) == "__init__")
    {
        return true;
    }
    seams.contains(seg0)
}

fn check_file_leaky_wildcards(
    f: &FileSemanticFacts,
    rel_segs: &[String],
    tree: &PackageModuleTree,
    seams: &BTreeSet<&str>,
    findings: &mut Vec<DiagnosticFinding>,
) {
    for wc in &f.wildcard_reexports {
        let raw_target = wc.target.as_str();
        let line = wc.line.max(1);
        let mod_segs = extract_leaky_wildcard_segments(f, rel_segs, raw_target)
            .or_else(|| extract_same_pkg_import_module(f, line).map(|m| vec![m]));
        let Some(mod_segs) = mod_segs.filter(|s| !s.is_empty()) else {
            continue;
        };
        if let Some(bad_seg) = detect_leaky_target_segment(f, &mod_segs, tree, seams) {
            findings.push(make_leaky_barrel_finding(f, line, &bad_seg, raw_target));
        }
    }
}

fn detect_leaky_target_segment(
    f: &FileSemanticFacts,
    mod_segs: &[String],
    tree: &PackageModuleTree,
    seams: &BTreeSet<&str>,
) -> Option<String> {
    if let Some(priv_seg) = mod_segs
        .iter()
        .find(|s| !seams.contains(s.as_str()) && is_explicit_private_name(s))
    {
        return Some(priv_seg.clone());
    }
    let first = mod_segs.first()?;
    if seams.contains(first.as_str()) {
        return None;
    }
    tree.has_non_seam_submodule(&f.package, first, seams)
        .then(|| first.clone())
}

fn extract_leaky_wildcard_segments(
    f: &FileSemanticFacts,
    rel_segs: &[String],
    raw_target: &str,
) -> Option<Vec<String>> {
    let trimmed = raw_target.trim();
    let rel_dir = rel_segs[..rel_segs.len().saturating_sub(1)].join("/");
    match f.language.as_str() {
        "rust" => extract_rust_wildcard_segments(rel_segs, trimmed),
        "typescript" | "tsx" | "javascript" => extract_ts_wildcard_segments(&rel_dir, trimmed),
        "python" => extract_py_wildcard_segments(&f.package, &rel_dir, trimmed),
        _ => None,
    }
}

fn extract_rust_wildcard_segments(rel_segs: &[String], trimmed: &str) -> Option<Vec<String>> {
    let clean = trimmed.trim_end_matches("::*").trim();
    if let Some(after) = clean.strip_prefix("crate::") {
        let segs: Vec<String> = after
            .split("::")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        let first = segs.first()?;
        return first
            .chars()
            .next()
            .is_some_and(|c| c.is_lowercase() || c == '_')
            .then_some(segs);
    }
    let mut parts: Vec<String> = rel_segs[..rel_segs.len().saturating_sub(1)].to_vec();
    if let Some(last) = rel_segs.last() {
        let stem = strip_code_ext(last);
        if !ROOT_BARREL_STEMS.contains(&stem) && stem != "main" {
            parts.push(stem.to_string());
        }
    }
    let mut cur = clean.strip_prefix("self::").unwrap_or(clean);
    while let Some(rest) = cur.strip_prefix("super::") {
        parts.pop();
        cur = rest;
    }
    parts.extend(
        cur.split("::")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string),
    );
    let first = parts.first()?;
    first
        .chars()
        .next()
        .is_some_and(|c| c.is_lowercase() || c == '_')
        .then_some(parts)
}

fn extract_ts_wildcard_segments(rel_dir: &str, trimmed: &str) -> Option<Vec<String>> {
    let clean = trimmed.strip_suffix("::*").unwrap_or(trimmed);
    if !clean.starts_with("./") && !clean.starts_with("../") {
        return None;
    }
    let joined = join_lexical(rel_dir, clean);
    let segs: Vec<String> = joined
        .split('/')
        .map(|s| strip_code_ext(s.trim()).to_string())
        .filter(|s| !s.is_empty())
        .collect();
    (!segs.is_empty()).then_some(segs)
}

fn extract_py_wildcard_segments(pkg: &str, rel_dir: &str, trimmed: &str) -> Option<Vec<String>> {
    if trimmed.starts_with('.') {
        let rem = trimmed.trim_start_matches('.');
        let dots = trimmed.len().saturating_sub(rem.len());
        let mut parts: Vec<String> = rel_dir
            .split('/')
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        for _ in 1..dots {
            parts.pop();
        }
        parts.extend(
            rem.split('.')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string),
        );
        let first = parts.first()?;
        return first
            .chars()
            .next()
            .is_some_and(|c| c.is_lowercase() || c == '_')
            .then_some(parts);
    }
    let pkg_us = pkg.replace('-', "_");
    let without_pkg = trimmed
        .strip_prefix(&format!("{pkg_us}."))
        .or_else(|| trimmed.strip_prefix(&format!("{pkg}.")))
        .unwrap_or(trimmed);
    let segs: Vec<String> = without_pkg
        .split('.')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    let first = segs.first()?;
    first
        .chars()
        .next()
        .is_some_and(|c| c.is_lowercase() || c == '_')
        .then_some(segs)
}

fn extract_same_pkg_import_module(f: &FileSemanticFacts, line: u32) -> Option<String> {
    let own = norm_pkg(&f.package);
    f.imports
        .iter()
        .filter(|e| e.line == line && norm_pkg(&e.target_package) == own)
        .find_map(|e| first_non_barrel_mod_seg(&e.target_segments))
}

fn first_non_barrel_mod_seg(target_segments: &[String]) -> Option<String> {
    let segs: &[String] = match target_segments {
        [first, rest @ ..]
            if !rest.is_empty() && matches!(first.as_str(), "src" | "dist" | "lib") =>
        {
            rest
        }
        all => all,
    };
    let clean = strip_code_ext(segs.first()?.trim());
    (!clean.is_empty() && !ROOT_BARREL_STEMS.contains(&clean)).then(|| clean.to_string())
}

fn make_leaky_barrel_finding(
    f: &FileSemanticFacts,
    line: u32,
    mod_seg: &str,
    raw_target: &str,
) -> DiagnosticFinding {
    let qualname = format!("{}::*::{}", norm_pkg(&f.package), mod_seg);
    let sub_hash = blake3::hash(format!("leaky-barrel:{}:{raw_target}", f.file_path).as_bytes())
        .to_hex()
        .to_string();
    let fp = StableFingerprint::compute("braces-dag", "dag-leaky-barrel-wildcard", &qualname, &sub_hash);
    DiagnosticFinding {
        tool: "braces-dag".to_string(),
        rule_id: "dag-leaky-barrel-wildcard".to_string(),
        category: FindingCategory::ArchitectureDag,
        severity: Severity::Error,
        message: format!(
            "leaky barrel wildcard re-export: `{}` re-exports all symbols from non-seam internal module `{mod_seg}` (`{raw_target}`)",
            f.file_path
        ),
        file_path: f.file_path.clone(),
        span: SourceSpan {
            start_line: line.max(1),
            start_col: 1,
            end_line: line.max(1),
            end_col: 1,
        },
        fingerprint: fp,
        suppression_reason: None,
        description: None,
        proof_class: None,
        shape_metric: None,
    }
}
