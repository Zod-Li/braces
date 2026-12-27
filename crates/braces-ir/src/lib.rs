//! L0 contracts, manifest models, `BLAKE3` semantic fingerprints, and SARIF 2.1.0 codec.

pub mod diagnostic;
pub mod error;
pub mod fingerprint;
pub mod ignore_matcher;
pub mod manifest;
pub mod manifest_ext;
pub mod manifest_types;
mod manifest_validate;
pub mod sarif;
pub mod semantic_ir;
mod type_lex;
pub mod type_template;
pub mod type_unwrap;
pub mod type_utils;
pub mod workspace_model;

pub use diagnostic::{
    AgentExecutionReceipt, DiagnosticFinding, EscapeHatchKind, FileEntropyReport, FindingCategory,
    FormalProofReceipt, FunctionEntropyMetric, ProofClass, ScanReport, Severity, SourceSpan,
    TestAssertionFileCount, TypeProvenance, WaiverFile, WaiverRecord, default_proof_class,
    is_valid_iso_date, read_bounded_regular_file,
};
pub use error::IrError;
pub use fingerprint::StableFingerprint;
pub use ignore_matcher::IgnoreMatcher;
pub use manifest::{
    AgentKind, ArchitectureConfig, AttestationFormat, BracesManifest, CallableShapeGuards,
    CodegenContractSpec, ContractsConfig, DaemonConfig, DagConfig, EntropyLimits,
    EscapeHatchPolicy, ExternalToolsConfig, ForbiddenImportRule, LanguagePackConfig, LayerSpec,
    MAX_MANIFEST_BYTES, PackageSurfaceSpec, ProfileKind, ProjectConfig, RatchetConfig,
    RefinementDomainKind, RefinementFieldRule, RulesConfig, SeamShapeGuards, ShapePolicy,
    SkillKind, ToolchainConfig, generate_manifest_json_schema,
};
pub use workspace_model::{
    Ecosystem, FileClass, InlineTestMarker, TestOwnership, classify_test_ownership,
    classify_workspace_path, detect_inline_test_marker, has_symlink_component,
    is_default_secret_path, is_polyglot_test_path, is_tool_cache_path, is_workspace_meta_path,
    normalize_workspace_rel, resolve_git_dir_for_repo,
};
pub use manifest_ext::{
    ApprovedExternalBody, AssuranceLevel, AttestationConfig, FormalAssurancePolicy, FormalConfig,
    FormalProfile, IsolationLevel, MutationConfig, MutationReportFormat, NetworkPolicy,
    PluginsConfig, Principal, RoleSandboxPolicy, SandboxConfig, SandboxMode,
};
pub use sarif::{from_sarif_json, insert_sarif_assurance_level, to_sarif_json};
pub use semantic_ir::{
    CachedFileUnit, FileSemanticFacts, ImportEdge, ImportSymbolBinding, NewtypeFacts, NewtypeKind,
    WildcardReexport,
};
pub use type_template::{
    instantiate_newtype_facts, substitute_type_template, templatize_type_params,
    templatize_type_params_with_defaults,
};
pub use type_unwrap::{
    extract_tuple_element_types, has_balanced_outer_parens, is_algebraic_bytes_type,
    split_top_level_type_args, split_top_level_type_intersection, split_top_level_type_union,
    unwrap_map_kv_types, unwrap_sequence_elem_type, unwrap_strict_nullable_type,
};
pub use type_utils::{
    QualifiedTypeRef, ShortTypeName, go_default_package_name, is_go_major_version_token,
    is_known_external_stdlib_type, is_refined_stdlib_whitelist_type, parse_qualified_type_ref,
    peel_receiver_base_type, peel_transparent_type, peel_type_modifiers, split_outer_generic,
    strip_outer_parens, strip_top_level_plus_bounds, strip_type_wrappers_keep_path,
    strip_type_wrappers_to_leaf, to_canonical_snake_case, unwrap_nullability_preserving_wrapper,
    unwrap_smart_pointer_or_ref, unwrap_ts_brand_generic, unwrap_ts_brand_intersection,
    unwrap_ts_brand_type,
};
