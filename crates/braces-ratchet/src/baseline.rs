use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use braces_ir::FindingCategory;
use serde::{Deserialize, Serialize};

use crate::RatchetError;

pub const BASELINE_SCHEMA_V2: &str = "braces-ratchet-v2";

/// Allowed multiplicity for a single stable semantic fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FingerprintAllowance {
    pub tool: String,
    pub rule_id: String,
    pub category: FindingCategory,
    pub symbol_qualname: String,
    pub ast_blake3: String,
    pub allowed_count: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_files: Vec<String>,
}

/// Monotonic ceiling for a legacy function exceeding default entropy limits.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FunctionCeiling {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_cyclomatic: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_cognitive: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_params: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_loc: Option<u32>,
    pub allow_shallow_wrapper: bool,
    pub allow_boolean_trap: bool,
}

/// Persistent monotonic baseline ledger (`config/braces_fingerprints.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatchetBaseline {
    pub schema_version: String,
    #[serde(default)]
    pub fingerprints: BTreeMap<String, FingerprintAllowance>,
    #[serde(default)]
    pub file_loc_ceilings: BTreeMap<String, u32>,
    #[serde(default)]
    pub function_entropy_ceilings: BTreeMap<String, FunctionCeiling>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub shallow_module_allowances: BTreeSet<String>,
    #[serde(default)]
    pub test_assertion_files: BTreeMap<String, u32>,
    #[serde(default)]
    pub total_test_assertions: u32,
}

impl Default for RatchetBaseline {
    fn default() -> Self {
        Self {
            schema_version: BASELINE_SCHEMA_V2.to_string(),
            fingerprints: BTreeMap::new(),
            file_loc_ceilings: BTreeMap::new(),
            function_entropy_ceilings: BTreeMap::new(),
            shallow_module_allowances: BTreeSet::new(),
            test_assertion_files: BTreeMap::new(),
            total_test_assertions: 0,
        }
    }
}

impl RatchetBaseline {
    /// Loads a baseline JSON file from disk.
    pub fn load(path: &Path) -> Result<Self, RatchetError> {
        let raw = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    /// Writes the baseline JSON file atomically via sibling temp-file + rename.
    pub fn save(&self, path: &Path) -> Result<(), RatchetError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let body = serde_json::to_string_pretty(self)?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("braces_fingerprints.json");
        let tmp_path = path.with_file_name(format!(
            ".{file_name}.tmp.{}.{nanos}",
            std::process::id()
        ));
        fs::write(&tmp_path, format!("{body}\n"))?;
        fs::rename(&tmp_path, path)?;
        Ok(())
    }

    /// Returns the maximum allowed count for `exact_id` (`0` if not baselined).
    #[must_use]
    pub fn allowed_count(&self, exact_id: &str) -> u32 {
        self.fingerprints
            .get(exact_id)
            .map_or(0, |entry| entry.allowed_count)
    }
}
