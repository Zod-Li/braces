use braces_ir::{AlgebraicType, NumericMeta, RefinementKind, TimeUnit};
use sqlparser::ast::{ArrayElemTypeDef, DataType, ExactNumberInfo};

use super::{
    NormalizedFieldType, infer_int_or_timestamp, infer_text_or_iso,
    infer_timestamp_unit_from_name, normalize_non_null_rich, plain_norm,
};

/// Normalizes a SQL column `DataType` + `is_not_null` flag into [`NormalizedFieldType`].
#[must_use]
pub fn normalize_sql_type_rich(
    data_type: &DataType,
    is_not_null: bool,
    col_name: &str,
) -> NormalizedFieldType {
    let (base, numeric_meta, refinement) = classify_sql_data_type(data_type, col_name);
    let ty = if is_not_null {
        base
    } else {
        AlgebraicType::Option(Box::new(base))
    };
    NormalizedFieldType {
        ty,
        numeric_meta,
        refinement,
    }
}

fn classify_sql_data_type(
    data_type: &DataType,
    col_name: &str,
) -> (AlgebraicType, Option<NumericMeta>, Option<RefinementKind>) {
    if let Some(int_meta) = classify_sql_int_meta(data_type) {
        return (infer_int_or_timestamp(col_name), Some(int_meta), None);
    }
    if let Some(bits) = classify_sql_float_bits(data_type) {
        return (AlgebraicType::Float, Some(NumericMeta::FloatBits { bits }), None);
    }
    if is_sql_text_type(data_type) {
        return (infer_text_or_iso(col_name), None, None);
    }
    if let Some(hit) = classify_sql_misc_type(data_type, col_name) {
        return hit;
    }
    match data_type {
        DataType::Numeric(info) | DataType::Decimal(info) | DataType::Dec(info) => {
            (AlgebraicType::Decimal, extract_sql_decimal_meta(*info), None)
        }
        DataType::Array(elem_def) => classify_sql_array_type(elem_def, col_name),
        _ => {
            let norm = normalize_sql_fallback_str(&data_type.to_string(), col_name);
            (norm.ty, norm.numeric_meta, norm.refinement)
        }
    }
}

fn classify_sql_misc_type(
    data_type: &DataType,
    col_name: &str,
) -> Option<(AlgebraicType, Option<NumericMeta>, Option<RefinementKind>)> {
    match data_type {
        DataType::Boolean | DataType::Bool => Some((AlgebraicType::Bool, None, None)),
        DataType::Timestamp(_, _) | DataType::Datetime(_) | DataType::Date => Some((
            infer_timestamp_unit_from_name(col_name, TimeUnit::Opaque),
            None,
            None,
        )),
        DataType::Bytea | DataType::Blob(_) | DataType::Binary(_) | DataType::Varbinary(_) => {
            Some((AlgebraicType::Bytes, None, None))
        }
        DataType::Uuid => Some((
            AlgebraicType::Text,
            None,
            Some(RefinementKind::PatternConstrained),
        )),
        _ => None,
    }
}

const fn classify_sql_float_bits(data_type: &DataType) -> Option<u8> {
    match data_type {
        DataType::Real | DataType::Float4 => Some(32),
        DataType::Float(ExactNumberInfo::Precision(p)) if *p <= 24 => Some(32),
        DataType::Float(_)
        | DataType::Float8
        | DataType::Float64
        | DataType::Double(_)
        | DataType::DoublePrecision
        | DataType::DoublePrecisionUnsigned => Some(64),
        _ => None,
    }
}

const fn is_sql_text_type(data_type: &DataType) -> bool {
    matches!(
        data_type,
        DataType::Text
            | DataType::Varchar(_)
            | DataType::Char(_)
            | DataType::Character(_)
            | DataType::CharacterVarying(_)
            | DataType::CharVarying(_)
            | DataType::Nvarchar(_)
            | DataType::Clob(_)
            | DataType::String(_)
    )
}

fn classify_sql_array_type(
    elem_def: &ArrayElemTypeDef,
    col_name: &str,
) -> (AlgebraicType, Option<NumericMeta>, Option<RefinementKind>) {
    let elem_dt = match elem_def {
        ArrayElemTypeDef::None => {
            return (
                AlgebraicType::Sequence(Box::new(AlgebraicType::Text)),
                None,
                None,
            );
        }
        ArrayElemTypeDef::AngleBracket(dt)
        | ArrayElemTypeDef::SquareBracket(dt, _)
        | ArrayElemTypeDef::Parenthesis(dt)
        | ArrayElemTypeDef::ParenthesisNotNull(dt)
        | ArrayElemTypeDef::Qualified(dt, _) => dt.as_ref(),
    };
    let (inner_ty, inner_meta, inner_ref) = classify_sql_data_type(elem_dt, col_name);
    (
        AlgebraicType::Sequence(Box::new(inner_ty)),
        inner_meta,
        inner_ref,
    )
}

fn normalize_sql_fallback_str(raw: &str, col_name: &str) -> NormalizedFieldType {
    let base = raw.split('(').next().unwrap_or(raw).trim().to_ascii_lowercase();
    let compact: String = base.split_whitespace().collect::<Vec<_>>().join(" ");
    match compact.as_str() {
        "character varying" | "char varying" | "varchar" | "character" | "char" | "nvarchar"
        | "text" | "clob" => plain_norm(infer_text_or_iso(col_name)),
        "real" | "float4" => NormalizedFieldType {
            ty: AlgebraicType::Float,
            numeric_meta: Some(NumericMeta::FloatBits { bits: 32 }),
            refinement: None,
        },
        "double precision" | "double" | "float8" => NormalizedFieldType {
            ty: AlgebraicType::Float,
            numeric_meta: Some(NumericMeta::FloatBits { bits: 64 }),
            refinement: None,
        },
        "timestamptz" | "timestamp with time zone" | "timestamp without time zone"
        | "datetime64" | "datetime" | "date32" => {
            plain_norm(infer_timestamp_unit_from_name(col_name, TimeUnit::Opaque))
        }
        "uint8" => NormalizedFieldType {
            ty: infer_int_or_timestamp(col_name),
            numeric_meta: Some(NumericMeta::IntBits { bits: 8, signed: false }),
            refinement: None,
        },
        "uint16" => NormalizedFieldType {
            ty: infer_int_or_timestamp(col_name),
            numeric_meta: Some(NumericMeta::IntBits { bits: 16, signed: false }),
            refinement: None,
        },
        "uint32" => NormalizedFieldType {
            ty: infer_int_or_timestamp(col_name),
            numeric_meta: Some(NumericMeta::IntBits { bits: 32, signed: false }),
            refinement: None,
        },
        "uint64" => NormalizedFieldType {
            ty: infer_int_or_timestamp(col_name),
            numeric_meta: Some(NumericMeta::IntBits { bits: 64, signed: false }),
            refinement: None,
        },
        _ => normalize_non_null_rich("sql", raw, col_name),
    }
}

fn classify_sql_int_meta(data_type: &DataType) -> Option<NumericMeta> {
    match data_type {
        DataType::TinyInt(_) => Some(NumericMeta::IntBits { bits: 8, signed: true }),
        DataType::SmallInt(_) | DataType::Int2(_) | DataType::Int16 => {
            Some(NumericMeta::IntBits { bits: 16, signed: true })
        }
        DataType::Int(_) | DataType::Integer(_) | DataType::Int4(_) | DataType::Int32 => {
            Some(NumericMeta::IntBits { bits: 32, signed: true })
        }
        DataType::BigInt(_) | DataType::Int8(_) | DataType::Int64 => {
            Some(NumericMeta::IntBits { bits: 64, signed: true })
        }
        _ => None,
    }
}

fn extract_sql_decimal_meta(info: ExactNumberInfo) -> Option<NumericMeta> {
    match info {
        ExactNumberInfo::PrecisionAndScale(p, s) => {
            let precision = u8::try_from(p).ok()?;
            let scale = u8::try_from(s).ok()?;
            Some(NumericMeta::DecimalScale { precision, scale })
        }
        ExactNumberInfo::Precision(p) => {
            let precision = u8::try_from(p).ok()?;
            Some(NumericMeta::DecimalScale { precision, scale: 0 })
        }
        ExactNumberInfo::None => None,
    }
}
