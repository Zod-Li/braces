use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
    AlgebraicDeclaration, DiagnosticFinding, FileEntropyReport, TestAssertionFileCount,
};

/// Cross-package or intra-package import edge extracted from source AST.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ImportEdge {
    pub source_file: String,
    pub source_package: String,
    pub target_package: String,
    pub target_segments: Vec<String>,
    pub line: u32,
}

/// Top-level or exported symbol definition extracted for reachability analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SymbolDef {
    pub name: String,
    pub qualname: String,
    pub file_path: String,
    pub package: String,
    pub line: u32,
    pub is_public: bool,
    pub is_entrypoint: bool,
    pub is_in_seam: bool,
}

/// Cached per-file semantic facts stored alongside diagnostics in `redb`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct FileSemanticFacts {
    pub file_path: String,
    pub language: String,
    pub package: String,
    #[serde(default)]
    pub imports: Vec<ImportEdge>,
    #[serde(default)]
    pub symbols: Vec<SymbolDef>,
    #[serde(default)]
    pub referenced_identifiers: Vec<String>,
    #[serde(default)]
    pub local_var_types: BTreeMap<String, String>,
    #[serde(default)]
    pub declarations: Vec<AlgebraicDeclaration>,
}

/// Complete content-addressed per-file analysis unit persisted in `redb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedFileUnit {
    pub findings: Vec<DiagnosticFinding>,
    pub entropy: Option<FileEntropyReport>,
    pub assertions: Option<TestAssertionFileCount>,
    pub semantic: FileSemanticFacts,
}
