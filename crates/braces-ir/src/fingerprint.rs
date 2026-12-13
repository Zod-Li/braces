use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Deterministic semantic fingerprint anchored to logical symbol + normalized AST skeleton.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
pub struct StableFingerprint {
    /// 64-char hex `BLAKE3` digest of `(tool, rule_id, symbol_qualname, normalized_ast_blake3)`.
    pub exact_id: String,
    /// Path-independent logical symbol name (`Type.method`, `fn_name`, or `<top>`).
    pub symbol_qualname: String,
    /// `BLAKE3` digest of the comment/whitespace-stripped AST subtree.
    pub normalized_ast_blake3: String,
}

impl StableFingerprint {
    /// Computes a stable path-independent fingerprint for a diagnostic finding.
    #[must_use]
    pub fn compute(
        tool: &str,
        rule_id: &str,
        symbol_qualname: &str,
        normalized_ast_blake3: &str,
    ) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"braces:fp:v2\0");
        hasher.update(tool.as_bytes());
        hasher.update(b"\0");
        hasher.update(rule_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(symbol_qualname.as_bytes());
        hasher.update(b"\0");
        hasher.update(normalized_ast_blake3.as_bytes());
        Self {
            exact_id: hasher.finalize().to_hex().to_string(),
            symbol_qualname: symbol_qualname.to_string(),
            normalized_ast_blake3: normalized_ast_blake3.to_string(),
        }
    }
}
