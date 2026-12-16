use std::collections::{BTreeMap, BTreeSet};

use braces_ir::{
    AlgebraicDeclaration, AlgebraicType, ContractField, FileSemanticFacts, to_canonical_snake_case,
};

use crate::ts_decl::TS_EXTENDS_MARKER_PREFIX;
use crate::ts_decl_inherit::{
    EvalTsFields, TsBaseSpec, ts_raw_type_has_explicit_null,
    ts_raw_type_has_explicit_undefined,
};
use crate::type_norm::peel_balanced_parens;

use super::algebra::{NewtypeLookup, lang_ecosystem_family, resolve_cross_file_field};

/// Indexed TypeScript records paired with per-record explicit `| null` / required `| undefined` field sets.
pub(super) struct TsRecordIndex<'a> {
    pub fields: BTreeMap<&'a str, &'a [ContractField]>,
    pub null_fields: BTreeMap<&'a str, BTreeSet<String>>,
}

pub(super) fn collect_global_newtypes(facts: &[FileSemanticFacts]) -> NewtypeLookup {
    let mut by_family = BTreeMap::new();
    for f in facts {
        let family = lang_ecosystem_family(&f.language);
        for (name, nf) in &f.newtypes {
            by_family
                .entry((family, name.clone()))
                .or_insert_with(|| nf.clone());
        }
    }
    NewtypeLookup { by_family }
}

pub(super) fn collect_known_enum_names(facts: &[FileSemanticFacts]) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for f in facts {
        for decl in &f.declarations {
            if let AlgebraicDeclaration::Enum { name, .. } = decl {
                names.insert(name.clone());
            }
        }
    }
    names
}

pub(super) fn collect_ts_record_index(facts: &[FileSemanticFacts]) -> TsRecordIndex<'_> {
    let mut fields = BTreeMap::new();
    let mut null_fields: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for f in facts {
        for decl in &f.declarations {
            if let AlgebraicDeclaration::Record {
                name,
                lang,
                fields: rec_fields,
                ..
            } = decl
                && lang == "typescript"
            {
                fields.entry(name.as_str()).or_insert(rec_fields.as_slice());
            }
        }
        if matches!(f.language.as_str(), "typescript" | "tsx") {
            collect_file_ts_null_fields(f, &mut null_fields);
        }
    }
    TsRecordIndex {
        fields,
        null_fields,
    }
}

fn collect_file_ts_null_fields<'a>(
    f: &'a FileSemanticFacts,
    out: &mut BTreeMap<&'a str, BTreeSet<String>>,
) {
    for (ty_name, prop_map) in &f.exported_type_fields {
        for (prop_name, raw_ty) in prop_map {
            let required_explicit_undef = !raw_ty.trim_end().ends_with('?')
                && ts_raw_type_has_explicit_undefined(raw_ty);
            if ts_raw_type_has_explicit_null(raw_ty) || required_explicit_undef {
                out.entry(ty_name.as_str())
                    .or_default()
                    .insert(to_canonical_snake_case(prop_name));
            }
        }
    }
}

pub(super) fn expand_ts_extends_fields(
    fields: &[ContractField],
    ts_records: &TsRecordIndex<'_>,
    newtypes: &NewtypeLookup,
) -> Vec<ContractField> {
    if !fields
        .iter()
        .any(|f| f.original_name.starts_with(TS_EXTENDS_MARKER_PREFIX))
    {
        return fields.to_vec();
    }
    let mut visited = BTreeSet::new();
    expand_record_eval(fields, None, ts_records, newtypes, &mut visited).fields
}

fn expand_record_eval(
    fields: &[ContractField],
    owner_name: Option<&str>,
    ts_records: &TsRecordIndex<'_>,
    newtypes: &NewtypeLookup,
    visited: &mut BTreeSet<String>,
) -> EvalTsFields {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut null_fields = owner_name
        .and_then(|n| ts_records.null_fields.get(n))
        .cloned()
        .unwrap_or_default();
    let mut pending_bases = Vec::new();

    for field in fields {
        if let Some(suffix) = field.original_name.strip_prefix(TS_EXTENDS_MARKER_PREFIX) {
            pending_bases.push(TsBaseSpec::decode_marker(suffix));
        } else if seen.insert(field.canonical_name.clone()) {
            let expanded = resolve_ts_alias_before_required(field, newtypes, &mut null_fields);
            out.push(expanded);
        }
    }
    for base_spec in pending_bases {
        if let Some(ev) = eval_single_base_spec(&base_spec, ts_records, newtypes, visited) {
            merge_evaluated_fields(ev, &mut seen, &mut null_fields, &mut out);
        }
    }
    EvalTsFields {
        fields: out,
        null_fields,
    }
}

fn resolve_ts_alias_before_required(
    field: &ContractField,
    newtypes: &NewtypeLookup,
    null_fields: &mut BTreeSet<String>,
) -> ContractField {
    let AlgebraicType::Named(alias_name) = field.ty.unwrap_option() else {
        return field.clone();
    };
    let Some(nf) = newtypes.get("typescript", alias_name) else {
        return field.clone();
    };
    if !nf.is_type_alias() {
        return field.clone();
    }
    let was_optional_prop = field.ty.is_nullable();
    let explicit_null = ts_type_or_alias_has_explicit_null(alias_name, newtypes, 0);
    let resolved = resolve_cross_file_field("typescript", field, newtypes);
    if explicit_null || (!was_optional_prop && resolved.ty.is_nullable()) {
        null_fields.insert(resolved.canonical_name.clone());
    }
    resolved
}

fn ts_type_or_alias_has_explicit_null(
    raw_expr: &str,
    newtypes: &NewtypeLookup,
    depth: u8,
) -> bool {
    if depth > 6 {
        return false;
    }
    let clean = peel_balanced_parens(raw_expr.trim().trim_end_matches('?').trim());
    let arms = braces_ir::split_top_level_type_union(clean);
    if arms.len() > 1 {
        return arms
            .into_iter()
            .any(|arm| ts_type_or_alias_has_explicit_null(arm, newtypes, depth + 1));
    }
    if clean == "null" || clean.starts_with("Nullable<") {
        return true;
    }
    let Some(raw_nf) = newtypes.get("typescript", clean) else {
        return false;
    };
    if !raw_nf.is_type_alias() {
        return false;
    }
    let Some(nf) = braces_ir::instantiate_newtype_facts(raw_nf, clean) else {
        return false;
    };
    ts_type_or_alias_has_explicit_null(&nf.inner_type, newtypes, depth + 1)
}

fn resolve_inline_aliases_in_spec(spec: &TsBaseSpec, newtypes: &NewtypeLookup) -> TsBaseSpec {
    match spec {
        TsBaseSpec::Inline {
            fields,
            null_fields,
        } => {
            let mut nf = null_fields.clone();
            let mapped = fields
                .iter()
                .map(|f| resolve_ts_alias_before_required(f, newtypes, &mut nf))
                .collect();
            TsBaseSpec::Inline {
                fields: mapped,
                null_fields: nf,
            }
        }
        TsBaseSpec::Intersection(arms) => TsBaseSpec::Intersection(
            arms.iter()
                .map(|a| resolve_inline_aliases_in_spec(a, newtypes))
                .collect(),
        ),
        TsBaseSpec::Omit { inner, keys } => TsBaseSpec::Omit {
            inner: Box::new(resolve_inline_aliases_in_spec(inner, newtypes)),
            keys: keys.clone(),
        },
        TsBaseSpec::Pick { inner, keys } => TsBaseSpec::Pick {
            inner: Box::new(resolve_inline_aliases_in_spec(inner, newtypes)),
            keys: keys.clone(),
        },
        TsBaseSpec::Partial(inner) => {
            TsBaseSpec::Partial(Box::new(resolve_inline_aliases_in_spec(inner, newtypes)))
        }
        TsBaseSpec::Required(inner) => {
            TsBaseSpec::Required(Box::new(resolve_inline_aliases_in_spec(inner, newtypes)))
        }
        TsBaseSpec::All(name) => TsBaseSpec::All(name.clone()),
    }
}

fn eval_single_base_spec(
    base_spec: &TsBaseSpec,
    ts_records: &TsRecordIndex<'_>,
    newtypes: &NewtypeLookup,
    visited: &mut BTreeSet<String>,
) -> Option<EvalTsFields> {
    let prepared = resolve_inline_aliases_in_spec(base_spec, newtypes);
    prepared.eval_fields(&mut |name| {
        if !visited.insert(name.to_string()) {
            return None;
        }
        let res = ts_records
            .fields
            .get(name)
            .map(|&bf| expand_record_eval(bf, Some(name), ts_records, newtypes, visited));
        visited.remove(name);
        res
    })
}

fn merge_evaluated_fields(
    ev: EvalTsFields,
    seen: &mut BTreeSet<String>,
    null_fields: &mut BTreeSet<String>,
    out: &mut Vec<ContractField>,
) {
    for f in ev.fields {
        if seen.insert(f.canonical_name.clone()) {
            if ev.null_fields.contains(&f.canonical_name) {
                null_fields.insert(f.canonical_name.clone());
            }
            out.push(f);
        }
    }
}
