//! Counterexample-driven YAML rule synthesizer and corpus backtesting engine (`braces learn`).

pub mod backtest;
pub mod error;
mod semantic_synth;
pub mod synthesizer;

pub use backtest::{
    CorpusBacktestReport, DualCorpusBacktestReport, WriteRuleMode, backtest_and_persist_rule,
    backtest_rule_with_corpora,
};
pub use error::LearnError;
pub use synthesizer::{LearnRequest, SynthesizedRuleBundle, synthesize_rule_from_pair};
