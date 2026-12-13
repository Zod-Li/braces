//! Multi-language Tree-sitter AST rule engine, semantic type constraints, escape-hatch detector, and auto-fixer.

pub mod entropy;
pub mod error;
pub mod escape_hatches;
pub mod fixer;
pub mod lang;
pub mod normalize;
pub mod rules;
pub mod scanner;
pub mod semantic_rules;

pub use error::SyntaxError;
pub use escape_hatches::is_test_path;
pub use fixer::{FixReport, apply_fixes_to_source, fix_repository};
pub use lang::BracesLang;
pub use rules::{
    LoadedRuleSuite, RuleTestCase, RuleTestFailure, RuleTestReport, load_rule_suite,
    verify_rule_suite,
};
pub use scanner::{
    FileScanOutput, check_prompt_budgets, collect_target_files, scan_repository, scan_source_unit,
    sort_report,
};
pub use semantic_rules::{SemanticBlock, VarSemanticConstraint, extract_local_var_types};
