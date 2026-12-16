use std::collections::{BTreeMap, BTreeSet};

use braces_ir::{AlgebraicType, ContractField};

use crate::ts_decl::{RawTsRecord, TS_EXTENDS_MARKER_PREFIX};
use crate::ts_decl_inherit::{EvalTsFields, TsBaseSpec};

pub(crate) fn resolve_ts_record_fields(
    rec: &RawTsRecord,
    by_name: &BTreeMap<String, &RawTsRecord>,
    visited: &mut BTreeSet<String>,
) -> EvalTsFields {
    if !visited.insert(rec.name.clone()) {
        return EvalTsFields {
            fields: Vec::new(),
            null_fields: BTreeSet::new(),
        };
    }
    let mut merged = rec.own_fields.clone();
    let mut null_fields = rec.own_null_fields.clone();
    let mut seen: BTreeSet<String> = merged.iter().map(|f| f.canonical_name.clone()).collect();
    for base_spec in &rec.bases {
        append_ts_base_fields(
            base_spec,
            by_name,
            visited,
            &mut seen,
            &mut EvalAcc {
                fields: &mut merged,
                null_fields: &mut null_fields,
            },
        );
    }
    visited.remove(&rec.name);
    EvalTsFields {
        fields: merged,
        null_fields,
    }
}

struct EvalAcc<'a> {
    fields: &'a mut Vec<ContractField>,
    null_fields: &'a mut BTreeSet<String>,
}

fn append_ts_base_fields(
    base_spec: &TsBaseSpec,
    by_name: &BTreeMap<String, &RawTsRecord>,
    visited: &mut BTreeSet<String>,
    seen: &mut BTreeSet<String>,
    acc: &mut EvalAcc<'_>,
) {
    let mut refs = Vec::new();
    base_spec.collect_named_refs(&mut refs);
    let all_local = refs.iter().all(|name| {
        by_name
            .get(*name)
            .is_some_and(|r| !record_has_unresolved_marker(r, by_name, visited))
    });
    let defer_required =
        spec_contains_required(base_spec) && spec_has_external_named_field(base_spec, by_name);
    if all_local
        && !defer_required
        && let Some(ev) = base_spec.eval_fields(&mut |name| {
            let base = by_name.get(name)?;
            Some(resolve_ts_record_fields(base, by_name, visited))
        })
    {
        merge_eval_into(ev, seen, acc);
        return;
    }
    let expanded_spec = inline_local_leaves(base_spec, by_name, visited);
    let marker = expanded_spec.encode_marker();
    if seen.insert(marker.clone()) {
        let hint_name = refs.first().copied().unwrap_or("TsBase").to_string();
        acc.fields.push(ContractField {
            canonical_name: marker.clone(),
            original_name: marker,
            ty: AlgebraicType::Named(hint_name),
            numeric_meta: None,
            refinement: None,
        });
    }
}

fn merge_eval_into(ev: EvalTsFields, seen: &mut BTreeSet<String>, acc: &mut EvalAcc<'_>) {
    for field in ev.fields {
        if seen.insert(field.canonical_name.clone()) {
            if ev.null_fields.contains(&field.canonical_name) {
                acc.null_fields.insert(field.canonical_name.clone());
            }
            acc.fields.push(field);
        }
    }
}

fn record_has_unresolved_marker(
    rec: &RawTsRecord,
    by_name: &BTreeMap<String, &RawTsRecord>,
    visited: &BTreeSet<String>,
) -> bool {
    if visited.contains(&rec.name) {
        return false;
    }
    let mut stack = vec![rec];
    let mut seen = BTreeSet::new();
    while let Some(cur) = stack.pop() {
        if !seen.insert(cur.name.as_str()) {
            continue;
        }
        if push_base_refs_or_unresolved(cur, by_name, &mut stack) {
            return true;
        }
    }
    false
}

fn push_base_refs_or_unresolved<'a>(
    cur: &RawTsRecord,
    by_name: &BTreeMap<String, &'a RawTsRecord>,
    stack: &mut Vec<&'a RawTsRecord>,
) -> bool {
    for b in &cur.bases {
        let mut refs = Vec::new();
        b.collect_named_refs(&mut refs);
        for r in refs {
            match by_name.get(r) {
                Some(next) => stack.push(next),
                None => return true,
            }
        }
    }
    false
}

fn inline_local_leaves(
    spec: &TsBaseSpec,
    by_name: &BTreeMap<String, &RawTsRecord>,
    visited: &mut BTreeSet<String>,
) -> TsBaseSpec {
    spec.map_named_leaves(&mut |name| {
        let base = by_name.get(name)?;
        let ev = resolve_ts_record_fields(base, by_name, visited);
        let mut arms = Vec::new();
        let mut concrete = Vec::new();
        for f in ev.fields {
            if let Some(suffix) = f.original_name.strip_prefix(TS_EXTENDS_MARKER_PREFIX) {
                arms.push(TsBaseSpec::decode_marker(suffix));
            } else {
                concrete.push(f);
            }
        }
        if !concrete.is_empty() {
            arms.insert(
                0,
                TsBaseSpec::Inline {
                    fields: concrete,
                    null_fields: ev.null_fields,
                },
            );
        }
        match arms.len() {
            0 => None,
            1 => arms.into_iter().next(),
            _ => Some(TsBaseSpec::Intersection(arms)),
        }
    })
}

fn spec_contains_required(spec: &TsBaseSpec) -> bool {
    match spec {
        TsBaseSpec::Required(_) => true,
        TsBaseSpec::Omit { inner, .. }
        | TsBaseSpec::Pick { inner, .. }
        | TsBaseSpec::Partial(inner) => spec_contains_required(inner),
        TsBaseSpec::Intersection(arms) => arms.iter().any(spec_contains_required),
        TsBaseSpec::All(_) | TsBaseSpec::Inline { .. } => false,
    }
}

fn spec_has_external_named_field(
    spec: &TsBaseSpec,
    by_name: &BTreeMap<String, &RawTsRecord>,
) -> bool {
    let mut seen = BTreeSet::new();
    spec_has_external_named_rec(spec, by_name, &mut seen)
}

fn spec_has_external_named_rec<'a>(
    spec: &'a TsBaseSpec,
    by_name: &'a BTreeMap<String, &'a RawTsRecord>,
    seen: &mut BTreeSet<&'a str>,
) -> bool {
    match spec {
        TsBaseSpec::Inline { fields, .. } => fields_have_external_named(fields, by_name),
        TsBaseSpec::All(name) => record_has_external_named(name.as_str(), by_name, seen),
        TsBaseSpec::Intersection(arms) => arms
            .iter()
            .any(|a| spec_has_external_named_rec(a, by_name, seen)),
        TsBaseSpec::Omit { inner, .. }
        | TsBaseSpec::Pick { inner, .. }
        | TsBaseSpec::Partial(inner)
        | TsBaseSpec::Required(inner) => spec_has_external_named_rec(inner, by_name, seen),
    }
}

fn record_has_external_named<'a>(
    name: &'a str,
    by_name: &'a BTreeMap<String, &'a RawTsRecord>,
    seen: &mut BTreeSet<&'a str>,
) -> bool {
    if !seen.insert(name) {
        return false;
    }
    let Some(rec) = by_name.get(name) else {
        return false;
    };
    fields_have_external_named(&rec.own_fields, by_name)
        || rec
            .bases
            .iter()
            .any(|b| spec_has_external_named_rec(b, by_name, seen))
}

fn fields_have_external_named(
    fields: &[ContractField],
    by_name: &BTreeMap<String, &RawTsRecord>,
) -> bool {
    fields.iter().any(|f| {
        matches!(f.ty.unwrap_option(), AlgebraicType::Named(n) if !by_name.contains_key(n))
    })
}
