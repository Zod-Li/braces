use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Top-level `invariants/*.toml` declaration parsed by `braces-formal`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct InvariantSuiteFile {
    #[serde(default, alias = "invariants")]
    pub machines: BTreeMap<String, StateMachineSpec>,
}

/// State-machine safety specification projected to TLA+, PBT suites, and runtime monitors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StateMachineSpec {
    pub name: String,
    #[serde(default)]
    pub variables: Vec<StateVarSpec>,
    #[serde(default)]
    pub transitions: Vec<TransitionSpec>,
    #[serde(default)]
    pub rules: Vec<InvariantRuleSpec>,
    #[serde(default)]
    pub projections: Vec<String>,
}

/// Domain type of a formal state variable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InvariantVarType {
    Int,
    Bool,
    String,
}

/// Single state variable declared on a [`StateMachineSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StateVarSpec {
    pub name: String,
    pub ty: InvariantVarType,
    pub init: serde_json::Value,
    #[serde(default)]
    pub domain: Vec<serde_json::Value>,
}

/// Legal named state transition with boolean guard and next-state assignments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TransitionSpec {
    pub name: String,
    pub guard: String,
    #[serde(default)]
    pub updates: BTreeMap<String, String>,
}

/// Single invariant predicate enforced in TLA+, property tests, and runtime monitors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InvariantRuleSpec {
    pub id: String,
    pub expr: String,
    #[serde(default = "default_severity")]
    pub severity: String,
    #[serde(default)]
    pub description: String,
}

fn default_severity() -> String {
    "fatal".to_string()
}
