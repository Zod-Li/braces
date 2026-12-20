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

/// Classification of a top-level or exported symbol definition.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SymbolKind {
    #[default]
    Function,
    Method,
    Type,
    TraitOrInterface,
    Constant,
    EnumVariant,
    ExternalEnumVariant,
    Reexport,
}

/// Top-level or exported symbol definition extracted for reachability analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SymbolDef {
    pub name: String,
    pub qualname: String,
    pub file_path: String,
    pub package: String,
    pub line: u32,
    #[serde(default)]
    pub kind: SymbolKind,
    pub is_public: bool,
    pub is_entrypoint: bool,
    pub is_in_seam: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deprecated_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reexport_target: Option<String>,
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

/// Owning definition scope for a set of intra-file caller references.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum CallerOwnerKind {
    Symbol(String),
    InherentType(String),
    TraitImpl {
        owner_type: String,
        trait_name: String,
    },
}

/// Identifier and method references attributed to a specific enclosing caller scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScopedCallerRefs {
    pub caller: CallerOwnerKind,
    #[serde(default)]
    pub identifiers: Vec<String>,
    #[serde(default)]
    pub qualified: Vec<String>,
    #[serde(default)]
    pub unresolved_methods: Vec<String>,
}

/// Lightweight per-file signature summary cached in `SIG_SLOTS_TABLE`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct FileSigSummary {
    pub file_path: String,
    pub package: String,
    #[serde(default)]
    pub declared_types: Vec<String>,
    #[serde(default)]
    pub exported_fn_returns: BTreeMap<String, String>,
    #[serde(default)]
    pub exported_type_fields: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    pub newtypes: BTreeMap<String, NewtypeFacts>,
    #[serde(default)]
    pub direct_imported_pkgs: Vec<String>,
    #[serde(default)]
    pub referenced_external_idents: Vec<String>,
    #[serde(default)]
    pub seam_exports: Vec<String>,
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
    pub qualified_references: Vec<String>,
    #[serde(default)]
    pub reexports: Vec<String>,
    #[serde(default)]
    pub local_var_types: BTreeMap<String, String>,
    #[serde(default)]
    pub exported_fn_returns: BTreeMap<String, String>,
    #[serde(default)]
    pub exported_type_fields: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    pub declarations: Vec<AlgebraicDeclaration>,
    #[serde(default)]
    pub declaration_errors: Vec<String>,
    #[serde(default)]
    pub declared_types: Vec<String>,
    #[serde(default)]
    pub newtypes: BTreeMap<String, NewtypeFacts>,
    #[serde(default)]
    pub import_bindings: Vec<ImportSymbolBinding>,
    #[serde(default)]
    pub type_supertypes: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub scoped_refs: Vec<ScopedCallerRefs>,
    #[serde(default)]
    pub direct_imported_pkgs: Vec<String>,
    #[serde(default)]
    pub ref_lines: BTreeMap<String, u32>,
    #[serde(default)]
    pub sql_mutated_targets: Vec<String>,
}

/// Complete content-addressed per-file analysis unit persisted in `redb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedFileUnit {
    pub findings: Vec<DiagnosticFinding>,
    pub entropy: Option<FileEntropyReport>,
    pub assertions: Option<TestAssertionFileCount>,
    pub semantic: FileSemanticFacts,
}
