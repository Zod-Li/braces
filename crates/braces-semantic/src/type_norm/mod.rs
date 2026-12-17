mod containers;
mod sql_norm;

use braces_ir::{AlgebraicType, NumericMeta, RefinementKind, TimeUnit, to_canonical_snake_case};

pub(crate) use self::containers::peel_balanced_parens;
use self::containers::{
    try_normalize_map, try_normalize_sequence, unwrap_nullable_syntax, unwrap_python_type_wrapper,
};
pub use self::sql_norm::normalize_sql_type_rich;

/// Rich normalized type output carrying algebraic type, numeric width/scale, and refinement metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedFieldType {
    pub ty: AlgebraicType,
    pub numeric_meta: Option<NumericMeta>,
    pub refinement: Option<RefinementKind>,
}

/// Normalizes a language type annotation + field name hint into [`NormalizedFieldType`].
#[must_use]
pub fn normalize_type_rich(lang: &str, raw_ty: &str, field_name: &str) -> NormalizedFieldType {
    let mut cur = peel_balanced_parens(raw_ty.trim()).to_string();
    let mut nullable = false;
    for _ in 0..6 {
        if let Some(inner) = unwrap_python_type_wrapper(lang, &cur) {
            cur = peel_balanced_parens(inner.trim()).to_string();
            continue;
        }
        let Some(inner) = unwrap_nullable_syntax(lang, &cur) else {
            break;
        };
        nullable = true;
        cur = peel_balanced_parens(inner.trim()).to_string();
    }
    let mut norm = normalize_non_null_rich(lang, &cur, field_name);
    if nullable && !norm.ty.is_nullable() {
        norm.ty = AlgebraicType::Option(Box::new(norm.ty));
    }
    norm
}

pub(super) fn normalize_non_null_rich(
    lang: &str,
    raw: &str,
    field_name: &str,
) -> NormalizedFieldType {
    let pared = peel_balanced_parens(raw.trim());
    let clean = braces_ir::peel_transparent_type(pared);
    if matches!(lang, "typescript" | "ts" | "tsx" | "javascript" | "js")
        && let Some(carrier) = braces_ir::unwrap_ts_brand_type(clean)
    {
        return normalize_ts_branded_carrier(lang, carrier, field_name);
    }
    if braces_ir::is_algebraic_bytes_type(clean) {
        return plain_norm(AlgebraicType::Bytes);
    }
    if let Some(mapped) = try_normalize_map(lang, clean, field_name) {
        return mapped;
    }
    if let Some(seq) = try_normalize_sequence(lang, clean, field_name) {
        return seq;
    }
    if let Some(lit_norm) = classify_literal_union_type(clean, field_name) {
        return lit_norm;
    }
    let no_gen = strip_trailing_generics(clean);
    if is_qualified_temporal_type(no_gen) {
        return plain_norm(infer_timestamp_unit_from_name(field_name, TimeUnit::Opaque));
    }
    let base = no_gen.rsplit("::").next().unwrap_or(no_gen);
    let short = base.rsplit('.').next().unwrap_or(base).trim();
    let lower = short.to_ascii_lowercase();
    let mut norm = classify_scalar_rich(lang, &lower, short, field_name);
    if let AlgebraicType::Named(base_short) = &norm.ty
        && let Some((_, args)) = braces_ir::split_outer_generic(clean)
        && !args.is_empty()
    {
        norm.ty = AlgebraicType::Named(format!("{base_short}<{args}>"));
    }
    norm
}

fn classify_literal_union_type(clean: &str, field_name: &str) -> Option<NormalizedFieldType> {
    let arms = extract_literal_arms(clean);
    if arms.is_empty() {
        return None;
    }
    if arms.iter().all(|a| is_quoted_string_literal(a)) {
        return Some(plain_norm(infer_text_or_iso(field_name)));
    }
    if arms
        .iter()
        .all(|a| matches!(*a, "true" | "false" | "True" | "False"))
    {
        return Some(plain_norm(AlgebraicType::Bool));
    }
    None
}

fn extract_literal_arms(clean: &str) -> Vec<&str> {
    if let Some((head, inner)) = braces_ir::split_outer_generic(clean)
        && braces_ir::strip_type_wrappers_to_leaf(head) == "Literal"
    {
        return braces_ir::split_top_level_type_args(inner)
            .into_iter()
            .map(peel_balanced_parens)
            .collect();
    }
    braces_ir::split_top_level_type_union(clean)
        .into_iter()
        .map(peel_balanced_parens)
        .collect()
}

fn is_quoted_string_literal(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2
        && matches!(bytes.first().copied(), Some(b'"' | b'\'' | b'`'))
        && bytes.first() == bytes.last()
}

fn strip_trailing_generics(raw: &str) -> &str {
    let mut cur = raw.trim();
    while let Some((head, _)) = braces_ir::split_outer_generic(cur) {
        cur = head;
    }
    cur
}

fn is_qualified_temporal_type(no_gen: &str) -> bool {
    matches!(
        no_gen.to_ascii_lowercase().as_str(),
        "time.time"
            | "datetime.datetime"
            | "datetime.date"
            | "chrono::naivedate"
            | "time::date"
            | "java.time.localdate"
            | "std::time::systemtime"
            | "java.sql.timestamp"
            | "java.util.date"
    )
}

fn normalize_ts_branded_carrier(
    lang: &str,
    carrier: &str,
    field_name: &str,
) -> NormalizedFieldType {
    let mut base = normalize_non_null_rich(lang, carrier, field_name);
    let is_binary_float_money = *base.ty.unwrap_option() == AlgebraicType::Float
        && crate::newtype_extract::is_monetary_field_or_type(field_name, "");
    if is_binary_float_money {
        base.refinement = None;
    } else if base.refinement.is_none() {
        base.refinement = Some(RefinementKind::BrandedNewtype);
    }
    base
}

fn classify_scalar_rich(
    lang: &str,
    lower: &str,
    original_short: &str,
    field_name: &str,
) -> NormalizedFieldType {
    if let Some(refined) = classify_refined_builtin(lower, field_name) {
        return refined;
    }
    if matches!(lower, "bool" | "boolean" | "strictbool") {
        return plain_norm(AlgebraicType::Bool);
    }
    if matches!(lower, "decimal" | "bigdecimal" | "numeric" | "condecimal") {
        return plain_norm(AlgebraicType::Decimal);
    }
    if let Some(bits) = classify_float_bits(lang, lower) {
        return NormalizedFieldType {
            ty: AlgebraicType::Float,
            numeric_meta: Some(NumericMeta::FloatBits { bits }),
            refinement: None,
        };
    }
    if let Some(meta) = classify_int_meta(lang, lower) {
        return NormalizedFieldType {
            ty: infer_int_or_timestamp(field_name),
            numeric_meta: Some(meta),
            refinement: None,
        };
    }
    if lower == "uuid" {
        return NormalizedFieldType {
            ty: AlgebraicType::Text,
            numeric_meta: None,
            refinement: Some(RefinementKind::PatternConstrained),
        };
    }
    if matches!(lower, "str" | "string" | "&str" | "text" | "strictstr" | "constr") {
        return plain_norm(infer_text_or_iso(field_name));
    }
    if matches!(lower, "bytes" | "byte[]" | "bytea" | "bytearray" | "strictbytes") {
        return plain_norm(AlgebraicType::Bytes);
    }
    if is_temporal_leaf_name(lang, lower) {
        return plain_norm(infer_timestamp_unit_from_name(field_name, TimeUnit::Opaque));
    }
    plain_norm(AlgebraicType::Named(original_short.to_string()))
}

fn classify_float_bits(lang: &str, lower: &str) -> Option<u8> {
    match lower {
        "f32" | "float32" => Some(32),
        "f64" | "float64" | "double" | "number" | "strictfloat" | "confloat" => Some(64),
        "float" => Some(if matches!(lang, "python" | "py") { 64 } else { 32 }),
        _ => None,
    }
}

fn is_temporal_leaf_name(lang: &str, lower: &str) -> bool {
    matches!(
        lower,
        "datetime"
            | "naivedatetime"
            | "naive_datetime"
            | "naivedate"
            | "naive_date"
            | "localdate"
            | "localdatetime"
            | "primitivedatetime"
            | "instant"
            | "offsetdatetime"
            | "zoneddatetime"
            | "systemtime"
            | "timestamp"
    ) || (lower == "date"
        && matches!(
            lang,
            "typescript" | "ts" | "tsx" | "javascript" | "js" | "rust" | "python" | "py" | "java" | "kotlin"
        ))
}

const REFINED_INT_BUILTINS: &[(&str, NumericMeta, RefinementKind)] = &[
    ("nonzerou128", NumericMeta::IntBits { bits: 128, signed: false }, RefinementKind::NonZero),
    ("nonzeroi128", NumericMeta::IntBits { bits: 128, signed: true }, RefinementKind::NonZero),
    ("nonzerou64", NumericMeta::IntBits { bits: 64, signed: false }, RefinementKind::NonZero),
    ("nonzerousize", NumericMeta::IntBits { bits: 64, signed: false }, RefinementKind::NonZero),
    ("nonzerou32", NumericMeta::IntBits { bits: 32, signed: false }, RefinementKind::NonZero),
    ("nonzerou16", NumericMeta::IntBits { bits: 16, signed: false }, RefinementKind::NonZero),
    ("nonzerou8", NumericMeta::IntBits { bits: 8, signed: false }, RefinementKind::NonZero),
    ("nonzeroi64", NumericMeta::IntBits { bits: 64, signed: true }, RefinementKind::NonZero),
    ("nonzeroisize", NumericMeta::IntBits { bits: 64, signed: true }, RefinementKind::NonZero),
    ("nonzeroi32", NumericMeta::IntBits { bits: 32, signed: true }, RefinementKind::NonZero),
    ("nonzeroi16", NumericMeta::IntBits { bits: 16, signed: true }, RefinementKind::NonZero),
    ("nonzeroi8", NumericMeta::IntBits { bits: 8, signed: true }, RefinementKind::NonZero),
    ("positiveint", NumericMeta::ArbitraryInt, RefinementKind::Positive),
    ("nonnegativeint", NumericMeta::ArbitraryInt, RefinementKind::NonNegative),
];

fn classify_refined_builtin(lower: &str, field_name: &str) -> Option<NormalizedFieldType> {
    if let Some((_, meta, ref_kind)) = REFINED_INT_BUILTINS.iter().find(|(n, _, _)| *n == lower) {
        return Some(NormalizedFieldType {
            ty: infer_int_or_timestamp(field_name),
            numeric_meta: Some(*meta),
            refinement: Some(ref_kind.clone()),
        });
    }
    let (ty, meta, ref_kind) = match lower {
        "positivefloat" => (
            AlgebraicType::Float,
            Some(NumericMeta::FloatBits { bits: 64 }),
            RefinementKind::Positive,
        ),
        "nonnegativefloat" => (
            AlgebraicType::Float,
            Some(NumericMeta::FloatBits { bits: 64 }),
            RefinementKind::NonNegative,
        ),
        _ => return None,
    };
    Some(NormalizedFieldType {
        ty,
        numeric_meta: meta,
        refinement: Some(ref_kind),
    })
}

const FIXED_INT_TYPES: &[(&str, u8, bool)] = &[
    ("i8", 8, true),
    ("int8", 8, true),
    ("byte", 8, true),
    ("u8", 8, false),
    ("uint8", 8, false),
    ("ubyte", 8, false),
    ("i16", 16, true),
    ("int16", 16, true),
    ("short", 16, true),
    ("u16", 16, false),
    ("uint16", 16, false),
    ("ushort", 16, false),
    ("i32", 32, true),
    ("int32", 32, true),
    ("integer", 32, true),
    ("u32", 32, false),
    ("uint32", 32, false),
    ("i64", 64, true),
    ("int64", 64, true),
    ("long", 64, true),
    ("isize", 64, true),
    ("u64", 64, false),
    ("uint64", 64, false),
    ("ulong", 64, false),
    ("usize", 64, false),
    ("uintptr", 64, false),
    ("i128", 128, true),
    ("int128", 128, true),
    ("u128", 128, false),
    ("uint128", 128, false),
];

fn classify_sql_int_name(lower: &str) -> Option<NumericMeta> {
    let bits = match lower {
        "tinyint" => 8,
        "int2" | "smallserial" | "serial2" | "smallint" => 16,
        "int4" | "serial" | "serial4" | "int" | "integer" => 32,
        "int8" | "bigint" | "bigserial" | "serial8" => 64,
        _ => return None,
    };
    Some(NumericMeta::IntBits { bits, signed: true })
}

fn classify_int_meta(lang: &str, lower: &str) -> Option<NumericMeta> {
    if let Some(meta) = classify_lang_specific_int(lang, lower) {
        return Some(meta);
    }
    if matches!(lower, "bigint" | "biginteger" | "strictint" | "conint") {
        return Some(NumericMeta::ArbitraryInt);
    }
    FIXED_INT_TYPES
        .iter()
        .find(|(name, _, _)| *name == lower)
        .map(|(_, bits, signed)| NumericMeta::IntBits {
            bits: *bits,
            signed: *signed,
        })
}

fn classify_lang_specific_int(lang: &str, lower: &str) -> Option<NumericMeta> {
    if lang == "sql" {
        return classify_sql_int_name(lower);
    }
    match (lang, lower) {
        ("go" | "golang", "byte") => Some(NumericMeta::IntBits { bits: 8, signed: false }),
        ("python", "int") => Some(NumericMeta::ArbitraryInt),
        ("go" | "golang", "int") => Some(NumericMeta::IntBits { bits: 64, signed: true }),
        ("go" | "golang", "rune") | (_, "int") => {
            Some(NumericMeta::IntBits { bits: 32, signed: true })
        }
        ("go" | "golang", "uint") => Some(NumericMeta::IntBits { bits: 64, signed: false }),
        (_, "uint") => Some(NumericMeta::IntBits { bits: 32, signed: false }),
        _ => None,
    }
}

pub(super) fn plain_norm(ty: AlgebraicType) -> NormalizedFieldType {
    NormalizedFieldType {
        ty,
        numeric_meta: None,
        refinement: None,
    }
}

const INT_TS_SUFFIXES: &[(&str, TimeUnit)] = &[
    ("_ns", TimeUnit::Nanos),
    ("_nanos", TimeUnit::Nanos),
    ("_ms", TimeUnit::Millis),
    ("_millis", TimeUnit::Millis),
    ("_us", TimeUnit::Micros),
    ("_micros", TimeUnit::Micros),
    ("_sec", TimeUnit::Seconds),
    ("_secs", TimeUnit::Seconds),
];

const TEMPORAL_S_STEMS: &[&str] = &["ts_s", "timestamp_s", "time_s", "epoch_s", "at_s", "ttl_s"];

pub(super) fn infer_int_or_timestamp(field_name: &str) -> AlgebraicType {
    let canon = to_canonical_snake_case(field_name);
    if let Some((_, unit)) = INT_TS_SUFFIXES.iter().find(|(suf, _)| canon.ends_with(suf)) {
        return AlgebraicType::Timestamp(*unit);
    }
    if TEMPORAL_S_STEMS
        .iter()
        .any(|stem| canon == *stem || canon.ends_with(&format!("_{stem}")))
    {
        return AlgebraicType::Timestamp(TimeUnit::Seconds);
    }
    if canon.ends_with("ns") && canon.contains("ts") {
        return AlgebraicType::Timestamp(TimeUnit::Nanos);
    }
    AlgebraicType::Integer
}

pub(super) fn infer_text_or_iso(field_name: &str) -> AlgebraicType {
    let canon = to_canonical_snake_case(field_name);
    if canon.ends_with("_iso") || canon.ends_with("_rfc3339") {
        return AlgebraicType::Timestamp(TimeUnit::IsoString);
    }
    AlgebraicType::Text
}

pub(super) fn infer_timestamp_unit_from_name(
    field_name: &str,
    default_unit: TimeUnit,
) -> AlgebraicType {
    let canon = to_canonical_snake_case(field_name);
    if canon.ends_with("_ns") || canon.ends_with("_nanos") {
        AlgebraicType::Timestamp(TimeUnit::Nanos)
    } else if canon.ends_with("_ms") || canon.ends_with("_millis") {
        AlgebraicType::Timestamp(TimeUnit::Millis)
    } else if canon.ends_with("_iso") {
        AlgebraicType::Timestamp(TimeUnit::IsoString)
    } else {
        AlgebraicType::Timestamp(default_unit)
    }
}
