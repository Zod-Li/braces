use std::fs;

use serde_json::{Value, json};

pub const BUILD_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const BUILD_GIT_SHA: &str = env!("BRACES_BUILD_GIT_SHA");
pub const BUILD_GIT_DIRTY_STR: &str = env!("BRACES_BUILD_GIT_DIRTY");
pub const BUILD_RULES_BLAKE3: &str = env!("BRACES_BUILD_RULES_BLAKE3");
pub const CLI_VERSION_BANNER: &str = env!("BRACES_VERSION_BANNER");

/// Compile-time and runtime provenance fingerprint embedded into every verdict and receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryProvenance {
    pub version: &'static str,
    pub git_sha: &'static str,
    pub git_dirty: bool,
    pub rules_blake3: &'static str,
    pub binary_blake3: String,
}

impl BinaryProvenance {
    /// Captures the active binary's immutable build metadata plus live executable `BLAKE3`.
    #[must_use]
    pub fn current() -> Self {
        Self {
            version: BUILD_VERSION,
            git_sha: BUILD_GIT_SHA,
            git_dirty: BUILD_GIT_DIRTY_STR == "true",
            rules_blake3: BUILD_RULES_BLAKE3,
            binary_blake3: compute_current_exe_blake3(),
        }
    }

    /// Serializes binary provenance into deterministic JSON for gate reports and receipts.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        json!({
            "banner": CLI_VERSION_BANNER,
            "version": self.version,
            "git_sha": self.git_sha,
            "git_dirty": self.git_dirty,
            "rules_blake3": self.rules_blake3,
            "binary_blake3": self.binary_blake3,
        })
    }
}

fn compute_current_exe_blake3() -> String {
    let Ok(exe) = std::env::current_exe() else {
        return "unavailable".to_string();
    };
    let Ok(bytes) = fs::read(exe) else {
        return "unavailable".to_string();
    };
    blake3::hash(&bytes).to_hex().to_string()
}
