use std::collections::{BTreeMap, BTreeSet};

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{AlgebraicType, ContractField, NewtypeFacts, to_canonical_snake_case};
use braces_syntax::{BracesLang, is_non_comment_named};
use serde_json::{Value, json};

use crate::ts_decl::{TS_EXTENDS_MARKER_PREFIX, extract_ts_object_fields_with_nulls};

/// Evaluated TypeScript field set paired with canonical names of fields explicitly allowing `null`.
pub(crate) struct EvalTsFields {
    pub fields: Vec<ContractField>,
    pub null_fields: BTreeSet<String>,
}

/// Algebraic representation of a TypeScript supertype / utility-type inheritance expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TsBaseSpec {
    All(String),
    Inline {
        fields: Vec<ContractField>,
        null_fields: BTreeSet<String>,
    },
    Intersection(Vec<Self>),
    Omit {
        inner: Box<Self>,
        keys: BTreeSet<String>,
    },
    Pick {
        inner: Box<Self>,
        keys: BTreeSet<String>,
    },
    Partial(Box<Self>),
    Required(Box<Self>),
}

impl TsBaseSpec {
    /// Encodes `self` into a deterministic cross-file marker field name.
    pub(crate) fn encode_marker(&self) -> String {
        match self {
            Self::All(name) => format!("{TS_EXTENDS_MARKER_PREFIX}{name}"),
            other => {
                let json = other.to_json_value().to_string();
                format!("{TS_EXTENDS_MARKER_PREFIX}spec:{json}")
            }
        }
    }

    /// Decodes a cross-file marker suffix (after stripping `TS_EXTENDS_MARKER_PREFIX`).
    pub(crate) fn decode_marker(suffix: &str) -> Self {
        if let Some(raw) = suffix.strip_prefix("spec:")
            && let Ok(val) = serde_json::from_str::<Value>(raw)
            && let Some(spec) = Self::from_json_value(&val)
        {
            return spec;
        }
        Self::All(suffix.to_string())
    }

    /// Collects all named record identifiers referenced by `All(...)` leaves.
    pub(crate) fn collect_named_refs<'a>(&'a self, out: &mut Vec<&'a str>) {
        match self {
            Self::All(name) => out.push(name.as_str()),
            Self::Inline { .. } => {}
            Self::Intersection(arms) => {
                for arm in arms {
                    arm.collect_named_refs(out);
                }
            }
            Self::Omit { inner, .. }
            | Self::Pick { inner, .. }
            | Self::Partial(inner)
            | Self::Required(inner) => inner.collect_named_refs(out),
        }
    }

    /// Substitutes named leaves via `subst` to preserve outer wrappers over cross-file markers.
    pub(crate) fn map_named_leaves(&self, subst: &mut dyn FnMut(&str) -> Option<Self>) -> Self {
        match self {
            Self::All(name) => subst(name).unwrap_or_else(|| self.clone()),
            Self::Inline { .. } => self.clone(),
            Self::Intersection(arms) => {
                Self::Intersection(arms.iter().map(|a| a.map_named_leaves(subst)).collect())
            }
            Self::Omit { inner, keys } => Self::Omit {
                inner: Box::new(inner.map_named_leaves(subst)),
                keys: keys.clone(),
            },
            Self::Pick { inner, keys } => Self::Pick {
                inner: Box::new(inner.map_named_leaves(subst)),
                keys: keys.clone(),
            },
            Self::Partial(inner) => Self::Partial(Box::new(inner.map_named_leaves(subst))),
            Self::Required(inner) => Self::Required(Box::new(inner.map_named_leaves(subst))),
        }
    }

    /// Evaluates this algebraic TS type expression using `resolve_named` for `All(name)` leaves.
    pub(crate) fn eval_fields(
        &self,
        resolve_named: &mut dyn FnMut(&str) -> Option<EvalTsFields>,
    ) -> Option<EvalTsFields> {
        match self {
            Self::All(name) => resolve_named(name),
            Self::Inline { fields, null_fields } => Some(EvalTsFields {
                fields: fields.clone(),
                null_fields: null_fields.clone(),
            }),
            Self::Intersection(arms) => eval_intersection(arms, resolve_named),
            Self::Omit { inner, keys } => {
                let mut ev = inner.eval_fields(resolve_named)?;
                ev.fields.retain(|f| !field_matches_key_set(f, keys));
                ev.null_fields
                    .retain(|n| ev.fields.iter().any(|f| f.canonical_name == *n));
                Some(ev)
            }
            Self::Pick { inner, keys } => {
                let mut ev = inner.eval_fields(resolve_named)?;
                ev.fields.retain(|f| field_matches_key_set(f, keys));
                ev.null_fields
                    .retain(|n| ev.fields.iter().any(|f| f.canonical_name == *n));
                Some(ev)
            }
            Self::Partial(inner) => {
                let ev = inner.eval_fields(resolve_named)?;
                Some(EvalTsFields {
                    fields: ev.fields.into_iter().map(make_field_optional).collect(),
                    null_fields: ev.null_fields,
                })
            }
            Self::Required(inner) => {
                let ev = inner.eval_fields(resolve_named)?;
                let nulls = ev.null_fields;
                let fields = ev
                    .fields
                    .into_iter()
                    .map(|f| make_field_required(f, &nulls))
                    .collect();
                Some(EvalTsFields {
                    fields,
                    null_fields: nulls,
                })
            }
        }
    }

    fn to_json_value(&self) -> Value {
        match self {
            Self::All(name) => json!({ "k": "all", "n": name }),
            Self::Inline { fields, null_fields } => json!({
                "k": "inline",
                "f": serde_json::to_value(fields).unwrap_or(Value::Array(Vec::new())),
                "nf": null_fields.iter().collect::<Vec<_>>(),
            }),
            Self::Intersection(arms) => json!({
                "k": "inter",
                "a": arms.iter().map(Self::to_json_value).collect::<Vec<_>>(),
            }),
            Self::Omit { inner, keys } => json!({
                "k": "omit",
                "i": inner.to_json_value(),
                "ks": keys.iter().collect::<Vec<_>>(),
            }),
            Self::Pick { inner, keys } => json!({
                "k": "pick",
                "i": inner.to_json_value(),
                "ks": keys.iter().collect::<Vec<_>>(),
            }),
            Self::Partial(inner) => json!({ "k": "partial", "i": inner.to_json_value() }),
            Self::Required(inner) => json!({ "k": "required", "i": inner.to_json_value() }),
        }
    }

    fn from_json_value(val: &Value) -> Option<Self> {
        let kind = val.get("k")?.as_str()?;
        match kind {
            "all" => Some(Self::All(val.get("n")?.as_str()?.to_string())),
            "inline" => Some(Self::Inline {
                fields: serde_json::from_value(val.get("f")?.clone()).ok()?,
                null_fields: parse_json_key_set(val.get("nf")?),
            }),
            "inter" => {
                let arr = val.get("a")?.as_array()?;
                let arms: Option<Vec<Self>> = arr.iter().map(Self::from_json_value).collect();
                Some(Self::Intersection(arms?))
            }
            "omit" => Some(Self::Omit {
                inner: Box::new(Self::from_json_value(val.get("i")?)?),
                keys: parse_json_key_set(val.get("ks")?),
            }),
            "pick" => Some(Self::Pick {
                inner: Box::new(Self::from_json_value(val.get("i")?)?),
                keys: parse_json_key_set(val.get("ks")?),
            }),
            "partial" => Some(Self::Partial(Box::new(Self::from_json_value(val.get("i")?)?))),
            "required" => Some(Self::Required(Box::new(Self::from_json_value(
                val.get("i")?,
            )?))),
            _ => None,
        }
    }
}

fn eval_intersection(
    arms: &[TsBaseSpec],
    resolve_named: &mut dyn FnMut(&str) -> Option<EvalTsFields>,
) -> Option<EvalTsFields> {
    let mut fields = Vec::new();
    let mut seen = BTreeSet::new();
    let mut null_fields = BTreeSet::new();
    for arm in arms {
        let ev = arm.eval_fields(resolve_named)?;
        for f in ev.fields {
            if seen.insert(f.canonical_name.clone()) {
                if ev.null_fields.contains(&f.canonical_name) {
                    null_fields.insert(f.canonical_name.clone());
                }
                fields.push(f);
            }
        }
    }
    Some(EvalTsFields { fields, null_fields })
}

/// Returns `true` when a raw TypeScript type annotation explicitly permits `null` (distinct from `?` / `undefined`).
pub(crate) fn ts_raw_type_has_explicit_null(raw_ty: &str) -> bool {
    let trimmed = crate::type_norm::peel_balanced_parens(raw_ty.trim().trim_end_matches('?').trim());
    trimmed.starts_with("Nullable<") || ts_raw_type_has_union_arm(trimmed, "null")
}

/// Returns `true` when a raw TypeScript type annotation explicitly includes `undefined` in a union.
pub(crate) fn ts_raw_type_has_explicit_undefined(raw_ty: &str) -> bool {
    let trimmed = crate::type_norm::peel_balanced_parens(raw_ty.trim().trim_end_matches('?').trim());
    ts_raw_type_has_union_arm(trimmed, "undefined")
}

fn ts_raw_type_has_union_arm(trimmed: &str, needle: &str) -> bool {
    braces_ir::split_top_level_type_union(trimmed)
        .into_iter()
        .any(|arm| crate::type_norm::peel_balanced_parens(arm) == needle)
}

/// Parses a single TypeScript supertype / utility-type / object / intersection AST node into a [`TsBaseSpec`].
pub(crate) fn parse_ts_base_spec(
    node: &Node<'_, StrDoc<BracesLang>>,
    ts_newtypes: &BTreeMap<String, NewtypeFacts>,
) -> Option<TsBaseSpec> {
    let clean = unwrap_parens(node);
    match clean.kind().as_ref() {
        "type_identifier" | "nested_type_identifier" => {
            let short = short_type_name(&clean.text());
            (!short.is_empty()).then_some(TsBaseSpec::All(short))
        }
        "object_type" => {
            let (fields, null_fields) = extract_ts_object_fields_with_nulls(&clean, ts_newtypes);
            Some(TsBaseSpec::Inline { fields, null_fields })
        }
        "intersection_type" => {
            let mut arms = Vec::new();
            for child in clean.children().filter(is_non_comment_named) {
                if let Some(spec) = parse_ts_base_spec(&child, ts_newtypes) {
                    arms.push(spec);
                }
            }
            (!arms.is_empty()).then_some(TsBaseSpec::Intersection(arms))
        }
        "generic_type" => parse_ts_generic_base_spec(&clean, ts_newtypes),
        _ => None,
    }
}

/// Returns `true` when `node` is a TS utility generic (`Omit`, `Pick`, `Partial`, `Required`, `Readonly`).
pub(crate) fn is_ts_utility_generic(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    node.kind() == "generic_type"
        && extract_generic_head_name(node).is_some_and(|n| {
            matches!(
                n.as_str(),
                "Omit" | "Pick" | "Partial" | "Required" | "Readonly"
            )
        })
}

fn parse_ts_generic_base_spec(
    node: &Node<'_, StrDoc<BracesLang>>,
    ts_newtypes: &BTreeMap<String, NewtypeFacts>,
) -> Option<TsBaseSpec> {
    let head = extract_generic_head_name(node)?;
    let args = collect_generic_type_args(node);
    match head.as_str() {
        "Omit" | "Pick" if args.len() >= 2 => {
            let inner = Box::new(parse_ts_base_spec(&args[0], ts_newtypes)?);
            let keys = collect_string_literal_keys(&args[1]);
            (!keys.is_empty()).then_some(match head.as_str() {
                "Omit" => TsBaseSpec::Omit { inner, keys },
                _ => TsBaseSpec::Pick { inner, keys },
            })
        }
        "Partial" if !args.is_empty() => {
            Some(TsBaseSpec::Partial(Box::new(parse_ts_base_spec(&args[0], ts_newtypes)?)))
        }
        "Required" if !args.is_empty() => {
            Some(TsBaseSpec::Required(Box::new(parse_ts_base_spec(&args[0], ts_newtypes)?)))
        }
        "Readonly" if !args.is_empty() => parse_ts_base_spec(&args[0], ts_newtypes),
        _ => Some(TsBaseSpec::All(head)),
    }
}

fn collect_string_literal_keys(node: &Node<'_, StrDoc<BracesLang>>) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    collect_keys_rec(node, &mut keys);
    keys
}

fn collect_keys_rec(node: &Node<'_, StrDoc<BracesLang>>, out: &mut BTreeSet<String>) {
    let clean = unwrap_parens(node);
    match clean.kind().as_ref() {
        "union_type" => {
            for arm in clean.children().filter(is_non_comment_named) {
                collect_keys_rec(&arm, out);
            }
        }
        "literal_type" | "string" => {
            let trimmed = clean.text().trim().trim_matches(['"', '\'', '`']).to_string();
            if !trimmed.is_empty() {
                out.insert(trimmed);
            }
        }
        _ => {}
    }
}

fn field_matches_key_set(field: &ContractField, keys: &BTreeSet<String>) -> bool {
    keys.contains(&field.original_name)
        || keys.contains(&field.canonical_name)
        || keys
            .iter()
            .any(|k| to_canonical_snake_case(k) == field.canonical_name)
}

fn make_field_optional(mut field: ContractField) -> ContractField {
    if !field.ty.is_nullable() {
        field.ty = AlgebraicType::Option(Box::new(field.ty));
    }
    field
}

fn make_field_required(mut field: ContractField, null_fields: &BTreeSet<String>) -> ContractField {
    if !null_fields.contains(&field.canonical_name)
        && let AlgebraicType::Option(inner) = field.ty
    {
        field.ty = *inner;
    }
    field
}

fn extract_generic_head_name(node: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    let head = node.field("name").or_else(|| {
        node.children().find(|c| {
            matches!(
                c.kind().as_ref(),
                "type_identifier" | "nested_type_identifier"
            )
        })
    })?;
    let short = short_type_name(&head.text());
    (!short.is_empty()).then_some(short)
}

fn collect_generic_type_args<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
) -> Vec<Node<'a, StrDoc<BracesLang>>> {
    let Some(ta) = node
        .field("type_arguments")
        .or_else(|| node.children().find(|c| c.kind() == "type_arguments"))
    else {
        return Vec::new();
    };
    ta.children().filter(is_non_comment_named).collect()
}

fn unwrap_parens<'a>(node: &Node<'a, StrDoc<BracesLang>>) -> Node<'a, StrDoc<BracesLang>> {
    let mut cur = node.clone();
    while cur.kind() == "parenthesized_type" {
        let Some(next) = cur.children().find(is_non_comment_named) else {
            break;
        };
        cur = next;
    }
    cur
}

fn short_type_name(raw: &str) -> String {
    raw.split('<').next().unwrap_or(raw).rsplit('.').next().unwrap_or("").trim().to_string()
}

fn parse_json_key_set(val: &Value) -> BTreeSet<String> {
    val.as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect()
}
