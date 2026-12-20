//! L0 contracts, manifest models, `BLAKE3` semantic fingerprints, algebraic contract IR, and SARIF 2.1.0 codec.

pub mod contract_ir;
pub mod diagnostic;
pub mod error;
pub mod fingerprint;
pub mod ignore_matcher;
pub mod invariant_ir;
pub mod manifest;
pub mod manifest_ext;
pub mod manifest_types;
mod manifest_validate;
pub mod sarif;
pub mod semantic_ir;
pub mod type_template;
pub mod type_unwrap;
pub mod type_utils;
pub mod workspace_model;

pub use contract_ir::{
    AlgebraicDeclaration, AlgebraicType, ContractField, NumericMeta, RefinementKind, TimeUnit,
    to_canonical_screaming_snake, to_canonical_snake_case,
};
pub use diagnostic::{
    DiagnosticFinding, EscapeHatchKind, FileEntropyReport, FindingCategory, FunctionEntropyMetric,
    ProofClass, ScanReport, Severity, SourceSpan, TestAssertionFileCount, WaiverEntry, WaiversFile,
    default_proof_class,
};
pub use error::IrError;
pub use fingerprint::StableFingerprint;
pub use ignore_matcher::IgnoreMatcher;
pub use invariant_ir::{
    InvariantRuleSpec, InvariantSuiteFile, InvariantVarType, StateMachineSpec, StateVarSpec,
    TransitionSpec,
};
pub use manifest::{
    AgentKind, ArchitectureConfig, AttestationFormat, BracesManifest, CallableShapeGuards,
    ContractBindingSpec, ContractInvariantKind, ContractLang, ContractSourceSpec, ContractsConfig,
    DaemonConfig, DagConfig, EntropyLimits, EscapeHatchPolicy, ForbiddenImportRule,
    LanguagePackConfig, LayerSpec, PackageSurfaceSpec, ProfileKind, ProjectConfig, RatchetConfig,
    RefinementDomainKind, RefinementFieldRule, RulesConfig, SeamShapeGuards, ShapePolicy,
    ToolchainConfig, generate_manifest_json_schema,
};
pub use workspace_model::{
    Ecosystem, FileClass, classify_workspace_path, is_default_secret_path, is_polyglot_test_path,
    is_tool_cache_path, is_workspace_meta_path, normalize_workspace_rel,
};
pub use manifest_ext::{
    AttestationConfig, FormalConfig, FreezeWindowSpec, MutationConfig, NetworkPolicy,
    PluginsConfig, RoleSandboxPolicy, SandboxConfig, SandboxMode, SandboxRole,
};
pub use sarif::{from_sarif_json, to_sarif_json};
pub use semantic_ir::{
    CachedFileUnit, CallerOwnerKind, FileSemanticFacts, FileSigSummary, ImportEdge,
    ImportSymbolBinding, NewtypeFacts, NewtypeKind, ScopedCallerRefs, SymbolDef, SymbolKind,
};
pub use type_unwrap::{
    extract_tuple_element_types, has_balanced_outer_parens, is_algebraic_bytes_type,
    split_top_level_type_args, split_top_level_type_intersection, split_top_level_type_union,
    unwrap_go_chan_elem_type, unwrap_index_output_type, unwrap_map_kv_types,
    unwrap_map_value_type, unwrap_option_or_result_ok_type, unwrap_sequence_elem_type,
    unwrap_strict_nullable_type,
};
pub use type_utils::{
    QualifiedTypeRef, ShortTypeName, go_default_package_name, instantiate_newtype_facts,
    is_go_major_version_token, is_known_external_stdlib_type, is_refined_stdlib_whitelist_type,
    parse_qualified_type_ref, peel_receiver_base_type, peel_transparent_type, peel_type_modifiers,
    split_outer_generic, strip_outer_parens, strip_top_level_plus_bounds,
    strip_type_wrappers_keep_path, strip_type_wrappers_to_leaf, substitute_type_template,
    templatize_type_params, templatize_type_params_with_defaults,
    unwrap_nullability_preserving_wrapper, unwrap_smart_pointer_or_ref,
    unwrap_ts_brand_generic, unwrap_ts_brand_intersection, unwrap_ts_brand_type,
};
