use std::collections::BTreeSet;

use ast_grep_config::{GlobalRules, RuleConfig, SerializableRuleConfig};
use serde_json::Value;

use crate::BracesLang;

/// Derives `BracesLang::Tsx` rule clones from active `BracesLang::TypeScript` rules that do not
/// already have an explicit `tsx-*` counterpart, compiling against the TSX Tree-sitter grammar.
pub(super) fn derive_tsx_rules(
    active_configs: &[RuleConfig<BracesLang>],
    disabled_langs: &BTreeSet<BracesLang>,
    globals: &GlobalRules,
) -> Vec<RuleConfig<BracesLang>> {
    if disabled_langs.contains(&BracesLang::Tsx) {
        return Vec::new();
    }
    let mut tsx_ids: BTreeSet<&str> = BTreeSet::new();
    let mut tsx_suffixes: BTreeSet<&str> = BTreeSet::new();
    for cfg in active_configs
        .iter()
        .filter(|r| r.language == BracesLang::Tsx)
    {
        tsx_ids.insert(cfg.id.as_str());
        if let Some(suf) = cfg.id.strip_prefix("tsx-") {
            tsx_suffixes.insert(suf);
        }
    }

    let mut derived = Vec::new();
    for cfg in active_configs
        .iter()
        .filter(|r| r.language == BracesLang::TypeScript)
    {
        let has_explicit = tsx_ids.contains(cfg.id.as_str())
            || cfg
                .id
                .strip_prefix("ts-")
                .is_some_and(|suf| tsx_suffixes.contains(suf));
        if has_explicit {
            continue;
        }
        let mut ser = (**cfg).clone();
        ser.language = BracesLang::Tsx;
        let ser = expand_ts_globs_in_config(ser);
        if let Ok(compiled) = RuleConfig::try_from(ser, globals) {
            derived.push(compiled);
        }
    }
    derived
}

fn expand_ts_globs_in_config(
    ser: SerializableRuleConfig<BracesLang>,
) -> SerializableRuleConfig<BracesLang> {
    if ser.ignores.is_none() && ser.files.is_none() {
        return ser;
    }
    let Ok(mut val) = serde_json::to_value(&ser) else {
        return ser;
    };
    if let Some(obj) = val.as_object_mut() {
        for key in ["ignores", "files"] {
            if let Some(Value::Array(arr)) = obj.get_mut(key) {
                expand_glob_value_array(arr);
            }
        }
    }
    serde_json::from_value(val).unwrap_or(ser)
}

fn expand_glob_value_array(arr: &mut Vec<Value>) {
    let existing: BTreeSet<String> = arr
        .iter()
        .filter_map(extract_glob_str)
        .map(ToString::to_string)
        .collect();
    let extras: Vec<Value> = arr
        .iter()
        .filter_map(|v| clone_with_tsx_glob(v, &existing))
        .collect();
    arr.extend(extras);
}

fn extract_glob_str(v: &Value) -> Option<&str> {
    match v {
        Value::String(s) => Some(s.as_str()),
        Value::Object(map) => map.get("glob").and_then(Value::as_str),
        _ => None,
    }
}

fn clone_with_tsx_glob(v: &Value, existing: &BTreeSet<String>) -> Option<Value> {
    let pat = extract_glob_str(v)?;
    let is_ts_ext = std::path::Path::new(pat)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("ts"));
    if !is_ts_ext {
        return None;
    }
    let tsx_pat = format!("{pat}x");
    if existing.contains(&tsx_pat) {
        return None;
    }
    match v {
        Value::String(_) => Some(Value::String(tsx_pat)),
        Value::Object(map) => {
            let mut next = map.clone();
            next.insert("glob".to_string(), Value::String(tsx_pat));
            Some(Value::Object(next))
        }
        _ => None,
    }
}
