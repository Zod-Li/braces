use std::collections::{BTreeMap, BTreeSet};

use globset::Glob;
use serde_json::Value;

use crate::{BracesManifest, IrError};

/// Rejects any unknown table or field key present in raw `braces.toml` (fail-closed against typos).
pub(crate) fn validate_no_unknown_manifest_keys(
    raw_toml: &toml::Value,
    parsed: &BracesManifest,
) -> Result<(), IrError> {
    let raw_json = serde_json::to_value(raw_toml)?;
    let canon_json = serde_json::to_value(parsed)?;
    check_json_keys_subset("", &raw_json, &canon_json)
}

fn check_json_keys_subset(path: &str, raw: &Value, canon: &Value) -> Result<(), IrError> {
    match (raw, canon) {
        (Value::Object(r_map), Value::Object(c_map)) => {
            for (key, r_val) in r_map {
                let sub = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                let Some(c_val) = c_map.get(key) else {
                    return Err(IrError::InvalidManifest(format!(
                        "unknown manifest configuration key `{sub}`"
                    )));
                };
                check_json_keys_subset(&sub, r_val, c_val)?;
            }
            Ok(())
        }
        (Value::Array(r_arr), Value::Array(c_arr)) if r_arr.len() == c_arr.len() => {
            for (idx, (r_el, c_el)) in r_arr.iter().zip(c_arr).enumerate() {
                check_json_keys_subset(&format!("{path}[{idx}]"), r_el, c_el)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Validates semantic invariants on a resolved [`BracesManifest`], failing closed on illegal config states.
pub fn validate_manifest(manifest: &BracesManifest) -> Result<(), IrError> {
    validate_entropy_and_shape(manifest)?;
    validate_dag_layers(manifest)?;
    validate_deny_imports(manifest)?;
    validate_all_globs(manifest)?;
    Ok(())
}

fn validate_entropy_and_shape(manifest: &BracesManifest) -> Result<(), IrError> {
    validate_entropy_limits(&manifest.ratchet.entropy)?;
    validate_shape_policy(&manifest.ratchet.shape)?;
    if manifest.sandbox.max_stop_retries > 20 {
        return Err(IrError::InvalidManifest(format!(
            "sandbox.max_stop_retries must be in 0..=20, got {}",
            manifest.sandbox.max_stop_retries
        )));
    }
    Ok(())
}

fn validate_entropy_limits(ent: &crate::EntropyLimits) -> Result<(), IrError> {
    if ent.passthrough_ratio.is_nan()
        || ent.passthrough_ratio <= 0.0
        || ent.passthrough_ratio > 1.0
    {
        return Err(IrError::InvalidManifest(format!(
            "ratchet.entropy.passthrough_ratio must be in (0.0, 1.0], got {}",
            ent.passthrough_ratio
        )));
    }
    if ent.max_module_shallow_ratio.is_nan()
        || ent.max_module_shallow_ratio <= 0.0
        || ent.max_module_shallow_ratio > 1.0
    {
        return Err(IrError::InvalidManifest(format!(
            "ratchet.entropy.max_module_shallow_ratio must be in (0.0, 1.0], got {}",
            ent.max_module_shallow_ratio
        )));
    }
    let zero_checks = [
        ("ratchet.entropy.max_cyclomatic", ent.max_cyclomatic),
        ("ratchet.entropy.max_cognitive", ent.max_cognitive),
        ("ratchet.entropy.max_params", ent.max_params),
        ("ratchet.entropy.max_func_loc", ent.max_func_loc),
        ("ratchet.entropy.max_file_loc", ent.max_file_loc),
    ];
    for (field, val) in zero_checks {
        if val == 0 {
            return Err(IrError::InvalidManifest(format!("{field} must be >= 1")));
        }
    }
    Ok(())
}

fn validate_shape_policy(shape: &crate::ShapePolicy) -> Result<(), IrError> {
    if shape.max_bool_fields_per_type < 2 {
        return Err(IrError::InvalidManifest(
            "ratchet.shape.max_bool_fields_per_type must be >= 2".to_string(),
        ));
    }
    if shape.max_nullable_fields_per_type < 2 {
        return Err(IrError::InvalidManifest(
            "ratchet.shape.max_nullable_fields_per_type must be >= 2".to_string(),
        ));
    }
    if shape.max_positional_primitive_run < 2 {
        return Err(IrError::InvalidManifest(
            "ratchet.shape.max_positional_primitive_run must be >= 2".to_string(),
        ));
    }
    for (idx, rule) in shape.refinement_rules.iter().enumerate() {
        if rule.field.trim().is_empty() {
            return Err(IrError::InvalidManifest(format!(
                "ratchet.shape.refinement_rules[{idx}].field must not be empty"
            )));
        }
    }
    Ok(())
}

fn validate_dag_layers(manifest: &BracesManifest) -> Result<(), IrError> {
    let mut seen_names: BTreeSet<String> = BTreeSet::new();
    let mut seen_ranks: BTreeSet<u32> = BTreeSet::new();
    let mut pkg_to_layer: BTreeMap<String, String> = BTreeMap::new();
    for layer in &manifest.architecture.dag.layers {
        let trimmed_name = layer.name.trim();
        if trimmed_name.is_empty() || !seen_names.insert(trimmed_name.to_string()) {
            return Err(IrError::InvalidManifest(format!(
                "architecture.dag.layers has empty or duplicate layer name `{}`",
                layer.name
            )));
        }
        if !seen_ranks.insert(layer.rank) {
            return Err(IrError::InvalidManifest(format!(
                "architecture.dag.layers has duplicate rank {} on layer `{}`",
                layer.rank, layer.name
            )));
        }
        validate_layer_packages(&layer.name, &layer.packages, &mut pkg_to_layer)?;
    }
    Ok(())
}

fn validate_layer_packages(
    layer_name: &str,
    packages: &[String],
    pkg_to_layer: &mut BTreeMap<String, String>,
) -> Result<(), IrError> {
    for pkg in packages {
        let norm = pkg.trim().replace('_', "-");
        if norm.is_empty() {
            return Err(IrError::InvalidManifest(format!(
                "architecture.dag.layers `{layer_name}` contains an empty package name"
            )));
        }
        if let Some(prev) = pkg_to_layer.insert(norm.clone(), layer_name.to_string()) {
            return Err(IrError::InvalidManifest(format!(
                "package `{norm}` is assigned to multiple DAG layers (`{prev}` and `{layer_name}`)"
            )));
        }
    }
    Ok(())
}

fn validate_deny_imports(manifest: &BracesManifest) -> Result<(), IrError> {
    for (idx, rule) in manifest.architecture.dag.deny_imports.iter().enumerate() {
        if rule.from.trim().is_empty() {
            return Err(IrError::InvalidManifest(format!(
                "architecture.dag.deny_imports[{idx}].from must not be empty"
            )));
        }
        if rule.deny.is_empty() || rule.deny.iter().any(|d| d.trim().is_empty()) {
            return Err(IrError::InvalidManifest(format!(
                "architecture.dag.deny_imports[{idx}].deny must contain non-empty targets"
            )));
        }
    }
    Ok(())
}

fn validate_all_globs(manifest: &BracesManifest) -> Result<(), IrError> {
    validate_glob_list("project.ignores", &manifest.project.ignores)?;
    validate_glob_list(
        "ratchet.escape_hatches.zero_tolerance_in",
        &manifest.ratchet.escape_hatches.zero_tolerance_in,
    )?;
    validate_glob_list(
        "architecture.dag.entrypoints",
        &manifest.architecture.dag.entrypoints,
    )?;
    for (lang, cfg) in &manifest.languages {
        validate_glob_list(&format!("languages.{lang}.roots"), &cfg.roots)?;
    }
    validate_glob_list("sandbox.control_plane_paths", &manifest.sandbox.control_plane_paths)?;
    validate_glob_list("attestation.l1_paths", &manifest.attestation.l1_paths)?;
    for (role, pol) in &manifest.sandbox.roles {
        let prefix = format!("sandbox.roles.{role}");
        validate_glob_list(&format!("{prefix}.deny_read"), &pol.deny_read)?;
        validate_glob_list(&format!("{prefix}.allow_read"), &pol.allow_read)?;
        validate_glob_list(&format!("{prefix}.deny_write"), &pol.deny_write)?;
    }
    Ok(())
}

fn validate_glob_list(field: &str, patterns: &[String]) -> Result<(), IrError> {
    for pat in patterns {
        Glob::new(pat).map_err(|err| {
            IrError::InvalidManifest(format!("invalid glob `{pat}` in {field}: {err}"))
        })?;
    }
    Ok(())
}
