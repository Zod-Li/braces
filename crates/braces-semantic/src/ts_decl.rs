use std::collections::{BTreeMap, BTreeSet};

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_ir::{AlgebraicDeclaration, ContractField, NewtypeFacts};
use braces_syntax::{BracesLang, is_non_comment_named};

use crate::decl_extract::{field_from_norm, node_line};
use crate::ts_decl_class::{
    extract_ts_enum_variant_wire_name, extract_ts_string_union, parse_ts_class_record,
};
use crate::ts_decl_inherit::{
    TsBaseSpec, is_ts_utility_generic, parse_ts_base_spec, ts_raw_type_has_explicit_null,
};
use crate::ts_decl_resolve::resolve_ts_record_fields;
use crate::type_norm::normalize_type_rich;

const TS_NON_RECORD_BUILTINS: &[&str] = &[
    "Date",
    "RegExp",
    "BigInt",
    "Uint8Array",
    "ArrayBuffer",
    "Buffer",
    "Error",
    "Promise",
    "Symbol",
];

pub(crate) const TS_EXTENDS_MARKER_PREFIX: &str = "__extends__";

pub(crate) struct RawTsRecord {
    pub name: String,
    pub line: u32,
    pub own_fields: Vec<ContractField>,
    pub own_null_fields: BTreeSet<String>,
    pub bases: Vec<TsBaseSpec>,
}

struct TsDeclAcc<'a> {
    rel_path: &'a str,
    ts_newtypes: &'a BTreeMap<String, NewtypeFacts>,
    raw_records: Vec<RawTsRecord>,
    enum_names: BTreeSet<String>,
}

/// Extracts all TypeScript/TSX interfaces, object/intersection/utility/alias types, and enums,
/// returning each resolved record's canonical fields that retain nullability under `Required<T>`.
pub(crate) fn collect_ts_file_decls(
    rel_path: &str,
    root: &Node<'_, StrDoc<BracesLang>>,
    ts_newtypes: &BTreeMap<String, NewtypeFacts>,
    out: &mut Vec<AlgebraicDeclaration>,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut acc = TsDeclAcc {
        rel_path,
        ts_newtypes,
        raw_records: Vec::new(),
        enum_names: BTreeSet::new(),
    };
    for node in root.dfs() {
        visit_ts_decl_node(&node, &mut acc, out);
    }
    let filtered: Vec<RawTsRecord> = acc
        .raw_records
        .into_iter()
        .filter(|r| !is_enum_only_alias(r, &acc.enum_names))
        .collect();
    let by_name: BTreeMap<String, &RawTsRecord> =
        filtered.iter().map(|r| (r.name.clone(), r)).collect();
    let mut resolved_nulls = BTreeMap::new();
    for rec in &filtered {
        let mut visited = BTreeSet::new();
        let resolved = resolve_ts_record_fields(rec, &by_name, &mut visited);
        if !resolved.null_fields.is_empty() {
            resolved_nulls.insert(rec.name.clone(), resolved.null_fields);
        }
        out.push(AlgebraicDeclaration::Record {
            name: rec.name.clone(),
            lang: "typescript".to_string(),
            file_path: rel_path.to_string(),
            line: rec.line,
            fields: resolved.fields,
        });
    }
    resolved_nulls
}

fn visit_ts_decl_node(
    node: &Node<'_, StrDoc<BracesLang>>,
    acc: &mut TsDeclAcc<'_>,
    out: &mut Vec<AlgebraicDeclaration>,
) {
    match node.kind().as_ref() {
        "interface_declaration" => {
            if let Some(rec) = parse_ts_interface(node, acc.ts_newtypes) {
                acc.raw_records.push(rec);
            }
        }
        "class_declaration" | "abstract_class_declaration" => {
            if let Some(rec) = parse_ts_class_record(node, acc.ts_newtypes) {
                acc.raw_records.push(rec);
            }
        }
        "type_alias_declaration" => parse_ts_type_alias(node, acc, out),
        "enum_declaration" => collect_ts_enum(acc.rel_path, node, &mut acc.enum_names, out),
        _ => {}
    }
}

fn is_enum_only_alias(rec: &RawTsRecord, enum_names: &BTreeSet<String>) -> bool {
    rec.own_fields.is_empty()
        && rec.bases.len() == 1
        && matches!(&rec.bases[0], TsBaseSpec::All(target) if enum_names.contains(target))
}

fn parse_ts_interface(
    node: &Node<'_, StrDoc<BracesLang>>,
    ts_newtypes: &BTreeMap<String, NewtypeFacts>,
) -> Option<RawTsRecord> {
    let (name_node, body) = (node.field("name")?, node.field("body")?);
    let name = name_node.text().trim().to_string();
    if name.is_empty() {
        return None;
    }
    let (own_fields, own_null_fields) = extract_ts_object_fields_with_nulls(&body, ts_newtypes);
    let mut bases = Vec::new();
    for clause in node.children().filter(|c| c.kind() == "extends_type_clause") {
        for child in clause.children().filter(is_non_comment_named) {
            if let Some(spec) = parse_ts_base_spec(&child, ts_newtypes)
                && !bases.contains(&spec)
            {
                bases.push(spec);
            }
        }
    }
    Some(RawTsRecord {
        name,
        line: node_line(node),
        own_fields,
        own_null_fields,
        bases,
    })
}

fn parse_ts_type_alias(
    node: &Node<'_, StrDoc<BracesLang>>,
    acc: &mut TsDeclAcc<'_>,
    out: &mut Vec<AlgebraicDeclaration>,
) {
    let (Some(name), Some(val)) = (
        node.field("name").map(|n| n.text().trim().to_string()),
        node.field("value"),
    ) else {
        return;
    };
    let line = node_line(node);
    let unwrapped = unwrap_ts_parens(&val);
    match unwrapped.kind().as_ref() {
        "object_type" => {
            let (own_fields, own_null_fields) =
                extract_ts_object_fields_with_nulls(&unwrapped, acc.ts_newtypes);
            acc.raw_records.push(RawTsRecord {
                name,
                line,
                own_fields,
                own_null_fields,
                bases: Vec::new(),
            });
        }
        "intersection_type" => parse_ts_intersection_alias(name, line, &unwrapped, acc),
        "generic_type" if is_ts_utility_generic(&unwrapped) => {
            push_ts_base_alias(name, line, &unwrapped, false, acc);
        }
        "type_identifier" | "nested_type_identifier" => {
            push_ts_base_alias(name, line, &unwrapped, true, acc);
        }
        "union_type" => {
            if let Some(decl) =
                build_ts_union_enum_alias(acc.rel_path, name.clone(), line, &unwrapped)
            {
                acc.enum_names.insert(name);
                out.push(decl);
            }
        }
        _ => {}
    }
}

fn parse_ts_intersection_alias(
    name: String,
    line: u32,
    unwrapped: &Node<'_, StrDoc<BracesLang>>,
    acc: &mut TsDeclAcc<'_>,
) {
    let mut own_fields = Vec::new();
    let mut own_null_fields = BTreeSet::new();
    let mut bases = Vec::new();
    collect_ts_intersection_parts(
        unwrapped,
        acc.ts_newtypes,
        &mut own_fields,
        &mut own_null_fields,
        &mut bases,
    );
    if !own_fields.is_empty() || !bases.is_empty() {
        acc.raw_records.push(RawTsRecord {
            name,
            line,
            own_fields,
            own_null_fields,
            bases,
        });
    }
}

fn push_ts_base_alias(
    name: String,
    line: u32,
    unwrapped: &Node<'_, StrDoc<BracesLang>>,
    filter_builtins: bool,
    acc: &mut TsDeclAcc<'_>,
) {
    let Some(spec) = parse_ts_base_spec(unwrapped, acc.ts_newtypes) else {
        return;
    };
    if filter_builtins
        && matches!(&spec, TsBaseSpec::All(t) if TS_NON_RECORD_BUILTINS.contains(&t.as_str()))
    {
        return;
    }
    acc.raw_records.push(RawTsRecord {
        name,
        line,
        own_fields: Vec::new(),
        own_null_fields: BTreeSet::new(),
        bases: vec![spec],
    });
}

fn build_ts_union_enum_alias(
    rel_path: &str,
    name: String,
    line: u32,
    unwrapped: &Node<'_, StrDoc<BracesLang>>,
) -> Option<AlgebraicDeclaration> {
    let variants = extract_ts_string_union(unwrapped);
    (!variants.is_empty()).then(|| AlgebraicDeclaration::Enum {
        name,
        lang: "typescript".to_string(),
        file_path: rel_path.to_string(),
        line,
        variants,
    })
}

fn collect_ts_intersection_parts(
    node: &Node<'_, StrDoc<BracesLang>>,
    ts_newtypes: &BTreeMap<String, NewtypeFacts>,
    own_fields: &mut Vec<ContractField>,
    own_null_fields: &mut BTreeSet<String>,
    bases: &mut Vec<TsBaseSpec>,
) {
    for child in node.children().filter(is_non_comment_named) {
        let clean = unwrap_ts_parens(&child);
        match clean.kind().as_ref() {
            "object_type" => {
                let (fields, nulls) = extract_ts_object_fields_with_nulls(&clean, ts_newtypes);
                own_fields.extend(fields);
                own_null_fields.extend(nulls);
            }
            "intersection_type" => {
                collect_ts_intersection_parts(&clean, ts_newtypes, own_fields, own_null_fields, bases);
            }
            _ => {
                if let Some(spec) = parse_ts_base_spec(&clean, ts_newtypes)
                    && !bases.contains(&spec)
                {
                    bases.push(spec);
                }
            }
        }
    }
}

pub(crate) fn unwrap_ts_parens<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
) -> Node<'a, StrDoc<BracesLang>> {
    let mut cur = node.clone();
    while cur.kind() == "parenthesized_type" {
        let Some(next) = cur.children().find(is_non_comment_named) else {
            break;
        };
        cur = next;
    }
    cur
}

fn collect_ts_enum(
    rel_path: &str,
    node: &Node<'_, StrDoc<BracesLang>>,
    enum_names: &mut BTreeSet<String>,
    out: &mut Vec<AlgebraicDeclaration>,
) {
    let (Some(name), Some(body)) = (
        node.field("name").map(|n| n.text().trim().to_string()),
        node.field("body"),
    ) else {
        return;
    };
    enum_names.insert(name.clone());
    let variants = body
        .children()
        .filter(|c| matches!(c.kind().as_ref(), "enum_assignment" | "property_identifier"))
        .filter_map(|c| extract_ts_enum_variant_wire_name(&c))
        .collect();
    out.push(AlgebraicDeclaration::Enum {
        name,
        lang: "typescript".to_string(),
        file_path: rel_path.to_string(),
        line: node_line(node),
        variants,
    });
}

#[derive(Default)]
pub(crate) struct TsFieldAcc {
    pub fields: Vec<ContractField>,
    pub null_fields: BTreeSet<String>,
}

impl TsFieldAcc {
    pub(crate) fn push_field(
        &mut self,
        orig: &str,
        raw_type_text: &str,
        optional_q: bool,
        ts_newtypes: &BTreeMap<String, NewtypeFacts>,
    ) {
        let raw_ty = raw_type_text.trim().trim_start_matches(':').trim().to_string();
        let expanded_raw = expand_local_ts_alias_raw(&raw_ty, ts_newtypes);
        let has_null = ts_raw_type_has_explicit_null(&expanded_raw);
        let eff_ty = if optional_q && !expanded_raw.ends_with('?') {
            format!("{expanded_raw}?")
        } else {
            expanded_raw
        };
        let base_norm = normalize_type_rich("typescript", &eff_ty, orig);
        let norm = crate::newtype_extract::unwrap_newtype_with_map(
            "typescript",
            orig,
            base_norm,
            ts_newtypes,
        );
        let field = field_from_norm(orig.to_string(), norm);
        if has_null || (!optional_q && field.ty.is_nullable()) {
            self.null_fields.insert(field.canonical_name.clone());
        }
        self.fields.push(field);
    }
}

pub(crate) fn extract_ts_object_fields_with_nulls(
    body: &Node<'_, StrDoc<BracesLang>>,
    ts_newtypes: &BTreeMap<String, NewtypeFacts>,
) -> (Vec<ContractField>, BTreeSet<String>) {
    let mut acc = TsFieldAcc::default();
    for prop in body.children().filter(|c| c.kind() == "property_signature") {
        let (Some(n), Some(ty)) = (prop.field("name"), prop.field("type")) else {
            continue;
        };
        let orig = n.text().trim().to_string();
        let optional_q = prop.children().any(|c| c.text() == "?");
        acc.push_field(&orig, &ty.text(), optional_q, ts_newtypes);
    }
    (acc.fields, acc.null_fields)
}

fn expand_local_ts_alias_raw(raw_ty: &str, ts_newtypes: &BTreeMap<String, NewtypeFacts>) -> String {
    let mut cur = raw_ty.trim().to_string();
    for _ in 0..4 {
        let key = crate::type_norm::peel_balanced_parens(&cur);
        let head = braces_ir::split_outer_generic(key).map_or(key, |(h, _)| h);
        let Some(raw_nf) = ts_newtypes.get(head) else {
            break;
        };
        if !raw_nf.is_type_alias() {
            break;
        }
        let Some(nf) = braces_ir::instantiate_newtype_facts(raw_nf, key) else {
            break;
        };
        if nf.inner_type == cur {
            break;
        }
        cur = nf.inner_type;
    }
    cur
}
