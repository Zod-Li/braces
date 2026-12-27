//! Multi-language Tree-sitter AST rule engine, scoped type inference, codebase shape checks, and escape hatches.

pub mod ast_utils;
pub mod builtin_packs;
pub mod codemod;
pub mod entropy;
pub mod error;
pub mod escape_hatches;
pub mod expr_infer;
pub mod header_lex;
pub mod import_ast;
pub mod jvm_import_lex;
mod jvm_manifests;
pub mod jvm_modifiers;
pub mod kotlin_ast;
pub mod lang;
mod manifest_deps;
pub mod normalize;
mod pattern_ctx;
mod pkg_discover;
pub mod pkg_registry;
mod registry_digest;
pub mod rules;
pub mod rust_lex;
pub mod rust_use_lex;
pub mod scanner;
pub mod semantic_rules;
pub mod shape;
pub mod ts_paths;
pub mod type_infer;

pub use ast_utils::{extract_python_callee_parts, is_non_comment_named};
pub use codemod::{
    CodemodApplyReport, CodemodFileEdit, CodemodPlan, CodemodPlanOptions, CodemodRejection,
    LoadedCodemod, count_tree_sitter_comments, load_codemod_spec_yaml, plan_codemod_on_repo,
    plan_codemod_on_repo_with_options, write_plan_to_overlay,
};
pub use entropy::detect_passthrough_chains;
pub use error::SyntaxError;
pub use escape_hatches::{is_rust_cfg_test_item, is_test_path, rust_attr_is_cfg_test};
pub use header_lex::{
    GoBuildClass, SourceHeaderFacts, peek_file_source_header, scan_source_header,
    scan_source_header_bytes,
};
pub use import_ast::{
    PyImportEntry, PyImportStmtFacts, TsImportEntry, extract_python_import_node,
    extract_ts_commonjs_require, extract_ts_import_node,
};
pub use jvm_import_lex::{ParsedJvmImport, parse_jvm_import_clause};
pub use jvm_modifiers::{
    JvmAnnValue, ParsedJvmAnnotation, clean_jvm_type_text, extract_jvm_annotations,
    extract_jvm_field_annotations, has_jvm_annotation_any, has_jvm_modifier_any,
    parse_jvm_annotation_node, parse_numeric_str_sign,
};
pub use kotlin_ast::{
    KotlinBindingKind, KotlinMemberDecl, collect_kotlin_local_binding_idents,
    extract_kotlin_companion_name, inspect_kotlin_member, is_kotlin_callable_root,
    is_kotlin_stored_property, kotlin_effective_param_type, kotlin_newtype_has_unvalidated_ctor,
    kotlin_scope_segment,
};
pub use lang::BracesLang;
pub use normalize::{
    AlphaBindingCache, alpha_normalized_subtree_blake3, enclosing_symbol_qualname,
    normalized_subtree_blake3, normalized_subtree_blake3_cached, structural_subtree_blake3,
};
pub use pkg_registry::{
    WorkspacePackageRegistry, resolve_package, resolve_package_with_hint,
};
pub use rules::{
    LoadedRuleSuite, RuleSummary, RuleTestCase, RuleTestFailure, RuleTestReport,
    compute_suite_digest, load_rule_suite, verify_rule_suite,
};
pub use rust_lex::{peel_rust_attr_body, split_rust_meta_args, strip_rust_comments};
pub use rust_use_lex::{
    ParsedRustUseDecl, RustUseItem, expand_rust_use_tree_str, parse_rust_use_decl,
};
pub use scanner::{
    FileScanOutput, ParsedSourceUnit, check_prompt_budgets, collect_target_files,
    filter_files_by_language_roots, scan_parsed_unit, sort_report,
};
pub use semantic_rules::{
    ExtractedRuleMetadata, ScopedTypeEnv, SemanticBlock, TypeEnvContext, TypeEnvImportMode,
    VarSemanticConstraint, extract_l2_rule_metadata, matches_semantic_constraints,
};
pub use shape::control_bits::{TypeStateBits, compute_product_bits, compute_sum_bits};
pub use shape::newtype_bypass::scan_leaky_unvalidated_newtypes;
pub use shape::scan_codebase_shape_with_env;
pub use ts_paths::{TsPathResolver, join_lexical};
pub use type_infer::{extract_file_newtypes_and_aliases, module_stem_from_path};
