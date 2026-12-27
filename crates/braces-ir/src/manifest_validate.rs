use std::collections::{BTreeMap, BTreeSet};

use globset::Glob;
use serde_json::Value;

use crate::{BracesManifest, IgnoreMatcher, IrError};

const DEPRECATED_MANIFEST_KEYS: &[&str] = &["daemon.idle_timeout_secs"];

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
            let mut seen_roles: BTreeMap<String, String> = BTreeMap::new();
            for (key, r_val) in r_map {
                let sub = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                let Some(c_val) = lookup_canonical_manifest_value(path, key, c_map) else {
                    if DEPRECATED_MANIFEST_KEYS.contains(&sub.as_str()) {
                        continue;
                    }
                    return Err(IrError::InvalidManifest(format!(
                        "unknown manifest configuration key `{sub}`"
                    )));
                };
                check_unique_role_alias(path, key, &mut seen_roles)?;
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

fn lookup_canonical_manifest_value<'a>(
    path: &str,
    key: &str,
    c_map: &'a serde_json::Map<String, Value>,
) -> Option<&'a Value> {
    c_map.get(key).or_else(|| {
        (path == "sandbox.roles")
            .then(|| key.parse::<crate::Principal>().ok())
            .flatten()
            .and_then(|role| c_map.get(role.as_str()))
    })
}

fn check_unique_role_alias(
    path: &str,
    key: &str,
    seen: &mut BTreeMap<String, String>,
) -> Result<(), IrError> {
    if path != "sandbox.roles" {
        return Ok(());
    }
    let Ok(role) = key.parse::<crate::Principal>() else {
        return Ok(());
    };
    let canon_role = role.as_str().to_string();
    if let Some(prev) = seen.insert(canon_role.clone(), key.to_string()) {
        return Err(IrError::InvalidManifest(format!(
            "duplicate sandbox.roles entries `{prev}` and `{key}` resolve to the same principal `{canon_role}`"
        )));
    }
    Ok(())
}

/// Validates semantic invariants on a resolved [`BracesManifest`], failing closed on illegal config states.
pub fn validate_manifest(manifest: &BracesManifest) -> Result<(), IrError> {
    validate_entropy_and_shape(manifest)?;
    validate_mutation_config(&manifest.mutation)?;
    validate_formal_config(&manifest.formal)?;
    validate_dag_layers(manifest)?;
    validate_deny_imports(manifest)?;
    validate_codegen_and_external_tools(manifest)?;
    validate_all_globs(manifest)?;
    Ok(())
}

fn validate_codegen_and_external_tools(manifest: &BracesManifest) -> Result<(), IrError> {
    for (idx, cg) in manifest.contracts.codegen.iter().enumerate() {
        validate_single_codegen_spec(idx, cg)?;
    }
    for sarif in &manifest.external_tools.sarif_paths {
        check_no_parent_dir("external_tools.sarif_paths", sarif)?;
    }
    Ok(())
}

fn validate_single_codegen_spec(
    idx: usize,
    cg: &crate::CodegenContractSpec,
) -> Result<(), IrError> {
    if cg.command.is_empty() || cg.command[0].trim().is_empty() {
        return Err(IrError::InvalidManifest(format!(
            "contracts.codegen[{idx}].command must contain a non-empty executable"
        )));
    }
    if cg.output_paths.is_empty() {
        return Err(IrError::InvalidManifest(format!(
            "contracts.codegen[{idx}].output_paths must not be empty"
        )));
    }
    if cg.schema_path.trim().is_empty() {
        return Err(IrError::InvalidManifest(format!(
            "contracts.codegen[{idx}].schema_path must not be empty"
        )));
    }
    check_no_parent_dir(&format!("contracts.codegen[{idx}].schema_path"), &cg.schema_path)?;
    for out in &cg.output_paths {
        if out.trim().is_empty() {
            return Err(IrError::InvalidManifest(format!(
                "contracts.codegen[{idx}].output_paths must not contain empty paths"
            )));
        }
        check_no_parent_dir(&format!("contracts.codegen[{idx}].output_paths"), out)?;
    }
    Ok(())
}

fn check_no_parent_dir(field: &str, raw_path: &str) -> Result<(), IrError> {
    let p = std::path::Path::new(raw_path);
    if p.is_absolute()
        || p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(IrError::InvalidManifest(format!(
            "{field} entry `{raw_path}` must be a relative path without `..`"
        )));
    }
    Ok(())
}

fn validate_mutation_config(cfg: &crate::MutationConfig) -> Result<(), IrError> {
    if !cfg.min_kill_ratio.is_finite() || cfg.min_kill_ratio <= 0.0 || cfg.min_kill_ratio > 1.0 {
        return Err(IrError::InvalidManifest(format!(
            "mutation.min_kill_ratio must be in (0.0, 1.0], got {}",
            cfg.min_kill_ratio
        )));
    }
    if cfg.timeout_secs == 0 || cfg.idle_timeout_secs == 0 {
        return Err(IrError::InvalidManifest(
            "mutation.timeout_secs and mutation.idle_timeout_secs must be >= 1".to_string(),
        ));
    }
    if cfg.idle_timeout_secs > cfg.timeout_secs {
        return Err(IrError::InvalidManifest(
            "mutation.idle_timeout_secs must be <= mutation.timeout_secs".to_string(),
        ));
    }
    if let Some(first) = cfg.command.first()
        && first.trim().is_empty()
    {
        return Err(IrError::InvalidManifest(
            "mutation.command[0] must not be empty".to_string(),
        ));
    }
    if std::path::Path::new(&cfg.report_path)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(IrError::InvalidManifest(
            "mutation.report_path must not contain `..` path traversal".to_string(),
        ));
    }
    Ok(())
}

fn validate_formal_config(cfg: &crate::FormalConfig) -> Result<(), IrError> {
    if cfg.timeout_secs == 0 || cfg.idle_timeout_secs == 0 {
        return Err(IrError::InvalidManifest(
            "formal.timeout_secs and formal.idle_timeout_secs must be >= 1".to_string(),
        ));
    }
    if cfg.idle_timeout_secs > cfg.timeout_secs {
        return Err(IrError::InvalidManifest(
            "formal.idle_timeout_secs must be <= formal.timeout_secs".to_string(),
        ));
    }
    for (field, dirs) in [
        ("formal.spec_dirs", &cfg.spec_dirs),
        ("formal.library_dirs", &cfg.library_dirs),
    ] {
        for dir in dirs {
            let p = std::path::Path::new(dir);
            if dir.trim().is_empty()
                || p.is_absolute()
                || p.components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(IrError::InvalidManifest(format!(
                    "{field} entry `{dir}` must be a non-empty relative path without `..`"
                )));
            }
        }
    }
    validate_formal_toolchains_and_policies(cfg)
}

fn validate_formal_toolchains_and_policies(cfg: &crate::FormalConfig) -> Result<(), IrError> {
    for (tool, sha) in &cfg.toolchains {
        if tool.trim().is_empty() {
            return Err(IrError::InvalidManifest(
                "formal.toolchains keys must not be empty".to_string(),
            ));
        }
        let hex_ok = sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit());
        if !hex_ok {
            return Err(IrError::InvalidManifest(format!(
                "formal.toolchains.{tool} must be a 64-char hex SHA-256 digest, got `{sha}`"
            )));
        }
    }
    for (idx, body) in cfg.approved_external_bodies.iter().enumerate() {
        if body.symbol.trim().is_empty() || body.waiver_id.trim().is_empty() {
            return Err(IrError::InvalidManifest(format!(
                "formal.approved_external_bodies[{idx}] must specify non-empty symbol and waiver_id"
            )));
        }
    }
    validate_formal_policies(&cfg.policies)
}

fn validate_formal_policies(policies: &[crate::FormalAssurancePolicy]) -> Result<(), IrError> {
    for (idx, pol) in policies.iter().enumerate() {
        if pol.path_glob.trim().is_empty() {
            return Err(IrError::InvalidManifest(format!(
                "formal.policies[{idx}].path_glob must not be empty"
            )));
        }
        check_no_parent_dir(&format!("formal.policies[{idx}].path_glob"), &pol.path_glob)?;
        Glob::new(&pol.path_glob).map_err(|err| {
            IrError::InvalidManifest(format!(
                "invalid glob in formal.policies[{idx}].path_glob `{}`: {err}",
                pol.path_glob
            ))
        })?;
    }
    Ok(())
}

fn validate_entropy_and_shape(manifest: &BracesManifest) -> Result<(), IrError> {
    validate_entropy_limits(&manifest.ratchet.entropy)?;
    validate_shape_policy(&manifest.ratchet.shape)?;
    for (field, raw_path) in [
        ("ratchet.sharded_baseline_dir", &manifest.ratchet.sharded_baseline_dir),
        ("ratchet.waivers_file", &manifest.ratchet.waivers_file),
    ] {
        if std::path::Path::new(raw_path)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(IrError::InvalidManifest(format!(
                "{field} must not contain `..` path traversal"
            )));
        }
    }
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
    IgnoreMatcher::compile(&manifest.project.ignores)?;
    validate_glob_list(
        "ratchet.escape_hatches.zero_tolerance_in",
        &manifest.ratchet.escape_hatches.zero_tolerance_in,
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
