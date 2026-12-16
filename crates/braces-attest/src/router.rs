use std::collections::BTreeSet;
use std::path::Path;

use braces_ir::BracesManifest;
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};

use crate::AttestError;

/// Governance track assigned by the 4D blast-radius classifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoutingTrack {
    FastTrack,
    ZenContractFirst,
    HumanL1Required,
}

/// Quantitative change metrics fed into [`classify_blast_radius`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BlastRadiusInput {
    pub changed_files: Vec<String>,
    pub estimated_loc_delta: u32,
    pub domains_touched: Vec<String>,
    pub test_assertion_drop: i64,
}

/// Deterministic governance routing result produced by `braces guard classify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingDecision {
    pub track: RoutingTrack,
    pub domain_count: usize,
    pub total_loc_delta: u32,
    pub touches_public_seam: bool,
    pub touches_l1_path: bool,
    pub assertion_drop_escalated: bool,
    pub reasons: Vec<String>,
}

/// Classifies change blast radius across L1 paths, public seams, domain spread, LOC, and assertion delta.
pub fn classify_blast_radius(
    input: &BlastRadiusInput,
    manifest: &BracesManifest,
) -> Result<RoutingDecision, AttestError> {
    let l1_globs = build_glob_set(&manifest.attestation.l1_paths)?;
    let seam_names: BTreeSet<&str> = manifest
        .ratchet
        .entropy
        .public_seam_segments
        .iter()
        .map(String::as_str)
        .collect();

    let domain_count = infer_domain_count(input);
    let touches_l1_path = input.changed_files.iter().any(|f| l1_globs.is_match(normalize_rel(f)));
    let touches_public_seam = input.changed_files.iter().any(|f| is_seam_path(f, &seam_names));
    let assertion_drop_escalated = input.test_assertion_drop < 0;

    let mut reasons = Vec::new();
    if touches_l1_path {
        reasons.push("change touches L1 human-approval protected path".to_string());
    }
    if touches_public_seam {
        reasons.push("change touches cross-module public seam / contract / manifest boundary".to_string());
    }
    if input.estimated_loc_delta >= manifest.attestation.zen_loc_threshold {
        reasons.push(format!(
            "code size delta {} >= threshold {}",
            input.estimated_loc_delta, manifest.attestation.zen_loc_threshold
        ));
    }
    if domain_count >= manifest.attestation.zen_domain_threshold {
        reasons.push(format!(
            "cross-domain count {domain_count} >= threshold {}",
            manifest.attestation.zen_domain_threshold
        ));
    }
    if assertion_drop_escalated {
        reasons.push(format!("detected net drop in test assertions ({})", input.test_assertion_drop));
    }

    let track = if touches_l1_path || assertion_drop_escalated {
        RoutingTrack::HumanL1Required
    } else if !reasons.is_empty() {
        RoutingTrack::ZenContractFirst
    } else {
        reasons.push("lightweight single-domain change eligible for fast deterministic track".to_string());
        RoutingTrack::FastTrack
    };

    Ok(RoutingDecision {
        track,
        domain_count,
        total_loc_delta: input.estimated_loc_delta,
        touches_public_seam,
        touches_l1_path,
        assertion_drop_escalated,
        reasons,
    })
}

fn infer_domain_count(input: &BlastRadiusInput) -> usize {
    if !input.domains_touched.is_empty() {
        return input
            .domains_touched
            .iter()
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty())
            .collect::<BTreeSet<_>>()
            .len();
    }
    let mut domains = BTreeSet::new();
    for file in &input.changed_files {
        let norm = normalize_rel(file);
        let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
        let domain = if parts.len() >= 2 && (parts[0] == "crates" || parts[0] == "services") {
            parts[1]
        } else {
            parts.first().copied().unwrap_or("root")
        };
        domains.insert(domain.to_string());
    }
    domains.len()
}

fn is_seam_path(raw: &str, seam_names: &BTreeSet<&str>) -> bool {
    let norm = normalize_rel(raw);
    let path = Path::new(&norm);
    if let Some(stem) = path.file_stem().and_then(|s| s.to_str())
        && seam_names.contains(stem)
    {
        return true;
    }
    norm.split('/').any(|seg| seam_names.contains(seg))
}

fn build_glob_set(patterns: &[String]) -> Result<GlobSet, AttestError> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        builder.add(Glob::new(pat)?);
    }
    Ok(builder.build()?)
}

fn normalize_rel(raw: &str) -> String {
    raw.trim().replace('\\', "/").trim_start_matches("./").to_string()
}
