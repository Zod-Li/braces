use std::collections::BTreeSet;

use braces_ir::{
    DagConfig, DiagnosticFinding, FileSemanticFacts, FindingCategory, Severity, SourceSpan,
    StableFingerprint, SymbolKind,
};

use crate::tsconfig_paths::join_lexical;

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
    seams.contains(seg0)
}

fn check_file_leaky_wildcards(
    f: &FileSemanticFacts,
    rel_segs: &[String],
    tree: &PackageModuleTree,
    seams: &BTreeSet<&str>,
    findings: &mut Vec<DiagnosticFinding>,
) {
    for sym in f.symbols.iter().filter(|s| {
        s.kind == SymbolKind::Reexport
            && (s.name == "*"
                || s.reexport_target
                    .as_deref()
                    .is_some_and(|t| t.ends_with("::*")))
    }) {
        let Some(raw_target) = sym.reexport_target.as_deref() else {
            continue;
        };
        let mod_seg = extract_leaky_wildcard_module(f, rel_segs, raw_target)
            .or_else(|| extract_same_pkg_import_module(f, sym.line));
        let Some(mod_seg) = mod_seg else {
            continue;
        };
        if seams.contains(mod_seg.as_str()) {
            continue;
        }
        if is_explicit_private_name(&mod_seg)
            || tree.has_non_seam_submodule(&f.package, &mod_seg, seams)
        {
            findings.push(make_leaky_barrel_finding(f, sym.line, &mod_seg, raw_target));
        }
    }
}

fn extract_leaky_wildcard_module(
    f: &FileSemanticFacts,
    rel_segs: &[String],
    raw_target: &str,
) -> Option<String> {
    let trimmed = raw_target.trim();
    let rel_dir = rel_segs[..rel_segs.len().saturating_sub(1)].join("/");
    match f.language.as_str() {
        "rust" => extract_rust_wildcard_module(rel_segs, trimmed),
        "typescript" | "tsx" | "javascript" => extract_ts_wildcard_module(&rel_dir, trimmed),
        "python" => extract_py_wildcard_module(&f.package, &rel_dir, trimmed),
        _ => None,
    }
}

fn extract_rust_wildcard_module(rel_segs: &[String], trimmed: &str) -> Option<String> {
    let clean = trimmed.trim_end_matches("::*").trim();
    if let Some(after) = clean.strip_prefix("crate::") {
        let first = after.split("::").next()?.trim();
        return first
            .chars()
            .next()
            .is_some_and(char::is_lowercase)
            .then(|| first.to_string());
    }
    let mut parts: Vec<&str> = rel_segs[..rel_segs.len().saturating_sub(1)]
        .iter()
        .map(String::as_str)
        .collect();
    if let Some(last) = rel_segs.last() {
        let stem = strip_code_ext(last);
        if !ROOT_BARREL_STEMS.contains(&stem) && stem != "main" {
            parts.push(stem);
        }
    }
    let mut cur = clean.strip_prefix("self::").unwrap_or(clean);
    while let Some(rest) = cur.strip_prefix("super::") {
        parts.pop();
        cur = rest;
    }
    parts.extend(cur.split("::").map(str::trim).filter(|s| !s.is_empty()));
    let first = *parts.first()?;
    first
        .chars()
        .next()
        .is_some_and(char::is_lowercase)
        .then(|| first.to_string())
}

fn extract_ts_wildcard_module(rel_dir: &str, trimmed: &str) -> Option<String> {
    let clean = trimmed.strip_suffix("::*").unwrap_or(trimmed);
    if !clean.starts_with("./") && !clean.starts_with("../") {
        return None;
    }
    let joined = join_lexical(rel_dir, clean);
    let first = strip_code_ext(joined.split('/').find(|s| !s.is_empty())?.trim());
    (!first.is_empty()).then(|| first.to_string())
}

fn extract_py_wildcard_module(pkg: &str, rel_dir: &str, trimmed: &str) -> Option<String> {
    if trimmed.starts_with('.') {
        let dots = trimmed.chars().take_while(|&c| c == '.').count();
        let rem = &trimmed[dots..];
        let mut parts: Vec<&str> = rel_dir.split('/').filter(|s| !s.is_empty()).collect();
        for _ in 1..dots {
            parts.pop();
        }
        parts.extend(rem.split('.').map(str::trim).filter(|s| !s.is_empty()));
        let first = *parts.first()?;
        return first
            .chars()
            .next()
            .is_some_and(char::is_lowercase)
            .then(|| first.to_string());
    }
    let pkg_us = pkg.replace('-', "_");
    let without_pkg = trimmed
        .strip_prefix(&format!("{pkg_us}."))
        .or_else(|| trimmed.strip_prefix(&format!("{pkg}.")))
        .unwrap_or(trimmed);
    let first = without_pkg.split('.').next()?.trim();
    (!first.is_empty() && first.chars().next().is_some_and(char::is_lowercase))
        .then(|| first.to_string())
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
