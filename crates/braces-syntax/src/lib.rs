//! Multi-language Tree-sitter AST rule engine, escape-hatch detector, and structural entropy scanner.

pub mod entropy;
pub mod error;
pub mod escape_hatches;
pub mod lang;
pub mod normalize;
pub mod rules;
pub mod scanner;

pub use error::SyntaxError;
pub use escape_hatches::is_test_path;
pub use lang::BracesLang;
pub use rules::{
    LoadedRuleSuite, RuleTestCase, RuleTestFailure, RuleTestReport, load_rule_suite,
    verify_rule_suite,
};
pub use scanner::scan_repository;
