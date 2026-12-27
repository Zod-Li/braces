use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{DiagnosticFinding, FileEntropyReport, TestAssertionFileCount};

/// Cross-package or intra-package import edge extracted from source AST.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ImportEdge {
    pub source_file: String,
    pub source_package: String,
    pub target_package: String,
    pub target_segments: Vec<String>,
    pub line: u32,
}

/// Distinguishes nominal newtype wrappers from transparent type aliases.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum NewtypeKind {
    #[default]
    Wrapper,
    Alias,
}

/// Structural facts describing a single-field newtype wrapper or type alias.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct NewtypeFacts {
    pub inner_type: String,
    #[serde(default)]
    pub kind: NewtypeKind,
    pub has_pub_field: bool,
    pub has_unvalidated_deserialize: bool,
    #[serde(default)]
    pub has_unvalidated_constructor: bool,
}

impl NewtypeFacts {
    /// Returns `true` when this declaration is a transparent type alias rather than a nominal wrapper.
    #[must_use]
    pub const fn is_type_alias(&self) -> bool {
        matches!(self.kind, NewtypeKind::Alias)
    }
}

/// Explicit symbol-level import binding mapping a local alias to an exported symbol.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ImportSymbolBinding {
    pub local_name: String,
    pub target_package: String,
    #[serde(default)]
    pub target_segments: Vec<String>,
    pub exported_name: String,
}

/// Wildcard re-export statement (`pub use mod::*;`, `export * from './mod'`, `from .mod import *`) with source line.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct WildcardReexport {
    pub line: u32,
    pub target: String,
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
    pub reexports: Vec<String>,
    #[serde(default)]
    pub wildcard_reexports: Vec<WildcardReexport>,
    #[serde(default)]
    pub local_var_types: BTreeMap<String, String>,
    #[serde(default)]
    pub exported_fn_returns: BTreeMap<String, String>,
    #[serde(default)]
    pub exported_type_fields: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    pub declared_types: Vec<String>,
    #[serde(default)]
    pub newtypes: BTreeMap<String, NewtypeFacts>,
    #[serde(default)]
    pub import_bindings: Vec<ImportSymbolBinding>,
    #[serde(default)]
    pub direct_imported_pkgs: Vec<String>,
}

/// Complete content-addressed per-file analysis unit persisted in `redb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedFileUnit {
    pub findings: Vec<DiagnosticFinding>,
    pub entropy: Option<FileEntropyReport>,
    pub assertions: Option<TestAssertionFileCount>,
    pub semantic: FileSemanticFacts,
}
