use braces_ir::{AlgebraicType, TimeUnit};
use sqlparser::ast::DataType;

/// Normalizes a language type annotation + field name hint into `AlgebraicType`.
#[must_use]
pub fn normalize_type_str(lang: &str, raw_ty: &str, field_name: &str) -> AlgebraicType {
    let trimmed = raw_ty.trim();
    if let Some(inner) = unwrap_nullable_syntax(lang, trimmed) {
        let base = normalize_non_null_type(inner, field_name);
        return AlgebraicType::Option(Box::new(base));
    }
    normalize_non_null_type(trimmed, field_name)
}

/// Normalizes a SQL column `DataType` + `is_not_null` flag into `AlgebraicType`.
#[must_use]
pub fn normalize_sql_type(
    data_type: &DataType,
    is_not_null: bool,
    col_name: &str,
) -> AlgebraicType {
    let base = match data_type {
        DataType::Boolean | DataType::Bool => AlgebraicType::Bool,
        DataType::SmallInt(_)
        | DataType::Int(_)
        | DataType::Integer(_)
        | DataType::BigInt(_)
        | DataType::Int8(_)
        | DataType::Int16
        | DataType::Int32
        | DataType::Int64 => infer_int_or_timestamp(col_name),
        DataType::Float(_) | DataType::Float64 | DataType::Double(_) | DataType::Real => {
            AlgebraicType::Float
        }
        DataType::Numeric(_) | DataType::Decimal(_) | DataType::Dec(_) => AlgebraicType::Decimal,
        DataType::Timestamp(_, _) | DataType::Datetime(_) | DataType::Date => {
            infer_timestamp_unit_from_name(col_name, TimeUnit::Opaque)
        }
        DataType::Bytea | DataType::Blob(_) | DataType::Binary(_) | DataType::Varbinary(_) => {
            AlgebraicType::Bytes
        }
        DataType::Text | DataType::Varchar(_) | DataType::Char(_) | DataType::Uuid => {
            infer_text_or_iso(col_name)
        }
        _ => normalize_non_null_type(&data_type.to_string(), col_name),
    };
    if is_not_null {
        base
    } else {
        AlgebraicType::Option(Box::new(base))
    }
}

fn unwrap_nullable_syntax<'a>(lang: &str, raw: &'a str) -> Option<&'a str> {
    if let Some(inner) = strip_generic_wrapper(raw, &["Option<", "Optional["]) {
        return Some(inner);
    }
    if lang == "go" && let Some(rest) = raw.strip_prefix('*') {
        return Some(rest.trim());
    }
    if let Some(rest) = raw.strip_suffix('?') {
        return Some(rest.trim());
    }
    if let Some(inner) = strip_union_null(raw) {
        return Some(inner);
    }
    None
}

fn strip_generic_wrapper<'a>(raw: &'a str, prefixes: &[&str]) -> Option<&'a str> {
    for pref in prefixes {
        if let Some(rest) = raw.strip_prefix(pref) {
            let close = if pref.ends_with('<') { '>' } else { ']' };
            if let Some(inner) = rest.strip_suffix(close) {
                return Some(inner.trim());
            }
        }
    }
    None
}

fn strip_union_null(raw: &str) -> Option<&str> {
    if !raw.contains('|') {
        return None;
    }
    let parts: Vec<&str> = raw.split('|').map(str::trim).collect();
    let non_null: Vec<&str> = parts
        .iter()
        .copied()
        .filter(|p| !matches!(*p, "None" | "null" | "undefined"))
        .collect();
    if non_null.len() == 1 && non_null.len() < parts.len() {
        Some(non_null[0])
    } else {
        None
    }
}

fn normalize_non_null_type(raw: &str, field_name: &str) -> AlgebraicType {
    let clean = raw.trim();
    if let Some(inner) = strip_generic_wrapper(clean, &["Vec<", "list[", "List<", "Array<"]) {
        return AlgebraicType::Sequence(Box::new(normalize_non_null_type(inner, field_name)));
    }
    if let Some(rest) = clean.strip_prefix("[]") {
        return AlgebraicType::Sequence(Box::new(normalize_non_null_type(rest, field_name)));
    }
    if let Some(inner) = clean.strip_suffix("[]") {
        return AlgebraicType::Sequence(Box::new(normalize_non_null_type(inner, field_name)));
    }
    let base = clean.rsplit("::").next().unwrap_or(clean);
    let short = base.rsplit('.').next().unwrap_or(base).trim();
    let lower = short.to_ascii_lowercase();
    classify_scalar_type(&lower, short, field_name)
}

fn classify_scalar_type(lower: &str, original_short: &str, field_name: &str) -> AlgebraicType {
    if matches!(lower, "bool" | "boolean") {
        return AlgebraicType::Bool;
    }
    if matches!(lower, "decimal" | "bigdecimal" | "numeric") {
        return AlgebraicType::Decimal;
    }
    if matches!(lower, "f32" | "f64" | "float" | "float32" | "float64" | "double" | "number") {
        return AlgebraicType::Float;
    }
    if matches!(lower, "i8" | "i16" | "i32" | "i64" | "u8" | "u16" | "u32" | "u64" | "usize" | "isize" | "int" | "int32" | "int64" | "long" | "integer") {
        return infer_int_or_timestamp(field_name);
    }
    if matches!(lower, "str" | "string" | "&str" | "uuid" | "text") {
        return infer_text_or_iso(field_name);
    }
    if matches!(lower, "bytes" | "byte[]" | "bytea") {
        return AlgebraicType::Bytes;
    }
    if matches!(lower, "datetime" | "instant" | "offsetdatetime" | "zoneddatetime" | "naive_datetime" | "timestamp" | "time.time") {
        return infer_timestamp_unit_from_name(field_name, TimeUnit::Opaque);
    }
    AlgebraicType::Named(original_short.to_string())
}

const INT_TS_SUFFIXES: &[(&str, TimeUnit)] = &[
    ("_ns", TimeUnit::Nanos),
    ("_nanos", TimeUnit::Nanos),
    ("_ms", TimeUnit::Millis),
    ("_millis", TimeUnit::Millis),
    ("_us", TimeUnit::Micros),
    ("_micros", TimeUnit::Micros),
    ("_s", TimeUnit::Seconds),
    ("_sec", TimeUnit::Seconds),
    ("_secs", TimeUnit::Seconds),
];

fn infer_int_or_timestamp(field_name: &str) -> AlgebraicType {
    let lower = field_name.to_ascii_lowercase();
    if let Some((_, unit)) = INT_TS_SUFFIXES.iter().find(|(suf, _)| lower.ends_with(suf)) {
        return AlgebraicType::Timestamp(*unit);
    }
    if lower.ends_with("ns") && lower.contains("ts") {
        return AlgebraicType::Timestamp(TimeUnit::Nanos);
    }
    AlgebraicType::Integer
}

fn infer_text_or_iso(field_name: &str) -> AlgebraicType {
    let lower = field_name.to_ascii_lowercase();
    if lower.ends_with("_iso") || lower.ends_with("_rfc3339") {
        return AlgebraicType::Timestamp(TimeUnit::IsoString);
    }
    AlgebraicType::Text
}

fn infer_timestamp_unit_from_name(field_name: &str, default_unit: TimeUnit) -> AlgebraicType {
    let lower = field_name.to_ascii_lowercase();
    if lower.ends_with("_ns") || lower.ends_with("_nanos") {
        AlgebraicType::Timestamp(TimeUnit::Nanos)
    } else if lower.ends_with("_ms") || lower.ends_with("_millis") {
        AlgebraicType::Timestamp(TimeUnit::Millis)
    } else if lower.ends_with("_iso") {
        AlgebraicType::Timestamp(TimeUnit::IsoString)
    } else {
        AlgebraicType::Timestamp(default_unit)
    }
}
