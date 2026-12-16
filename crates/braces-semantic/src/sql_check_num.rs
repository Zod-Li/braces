use sqlparser::ast::{
    BinaryOperator, CastKind, DataType, ExactNumberInfo, Expr, Ident, UnaryOperator, Value,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SqlColKind {
    Int { bits: u8 },
    Decimal(ExactNumberInfo),
    Float { bits: u8 },
    Text { max_len: Option<u64> },
    Other,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum SqlNumVal {
    Int(i128),
    Real {
        sign: i8,
        approx: Option<f64>,
        int_digits: Option<u32>,
        frac_digits: Option<u32>,
    },
}

impl SqlNumVal {
    pub(super) const fn sign(self) -> i8 {
        match self {
            Self::Int(v) => {
                if v > 0 {
                    1
                } else if v < 0 {
                    -1
                } else {
                    0
                }
            }
            Self::Real { sign, .. } => sign,
        }
    }

    pub(super) fn negate(self) -> Self {
        match self {
            Self::Int(v) => v.checked_neg().map_or_else(
                || Self::Real {
                    sign: -self.sign(),
                    approx: v.to_string().parse::<f64>().ok().map(|x| -x),
                    int_digits: None,
                    frac_digits: Some(0),
                },
                Self::Int,
            ),
            Self::Real {
                sign,
                approx,
                int_digits,
                frac_digits,
            } => Self::Real {
                sign: -sign,
                approx: approx.map(|x| -x),
                int_digits,
                frac_digits,
            },
        }
    }

    pub(super) const fn is_exact_int(self) -> bool {
        matches!(self, Self::Int(_))
    }

    pub(super) fn fits_decimal_exact(self, info: ExactNumberInfo) -> bool {
        let Some((max_int, max_frac)) = decimal_int_and_frac(info) else {
            return true;
        };
        if max_frac < 0 || max_int < 0 {
            return false;
        }
        let Some((val_int, val_frac)) = self.exact_decimal_digits() else {
            return false;
        };
        i64::from(val_frac) <= max_frac && i64::from(val_int) <= max_int
    }

    fn exact_decimal_digits(self) -> Option<(u32, u32)> {
        match self {
            Self::Int(0) => Some((0, 0)),
            Self::Int(v) => {
                let digits = v.unsigned_abs().to_string().len();
                Some((u32::try_from(digits).ok()?, 0))
            }
            Self::Real {
                int_digits,
                frac_digits,
                ..
            } => Some((int_digits?, frac_digits?)),
        }
    }

    pub(super) fn underflows_float(self, bits: u8) -> bool {
        if self.sign() == 0 {
            return false;
        }
        let Some(x) = self.to_f64() else {
            return true;
        };
        if !x.is_finite() || x.abs() < f64::MIN_POSITIVE {
            return true;
        }
        bits <= 32
            && (x.abs() < f64::from(f32::MIN_POSITIVE) || x.abs() > f64::from(f32::MAX))
    }

    pub(super) fn le_order(self, rhs: Self) -> Option<bool> {
        if let (Self::Int(a), Self::Int(b)) = (self, rhs) {
            return Some(a <= b);
        }
        let sa = self.sign();
        let sb = rhs.sign();
        if sa != sb {
            return Some(sa < sb);
        }
        let a = self.to_f64()?;
        let b = rhs.to_f64()?;
        Some(a <= b)
    }

    fn to_f64(self) -> Option<f64> {
        match self {
            Self::Int(v) => v.to_string().parse::<f64>().ok(),
            Self::Real { approx, .. } => approx,
        }
    }
}

pub(super) fn classify_sql_col_kind(dt: &DataType) -> SqlColKind {
    if let Some(bits) = sql_int_bits(dt) {
        return SqlColKind::Int { bits };
    }
    if let Some(bits) = sql_float_bits(dt) {
        return SqlColKind::Float { bits };
    }
    match dt {
        DataType::Numeric(info) | DataType::Decimal(info) | DataType::Dec(info) => {
            SqlColKind::Decimal(*info)
        }
        DataType::Text => SqlColKind::Text { max_len: None },
        DataType::Varchar(len)
        | DataType::CharacterVarying(len)
        | DataType::CharVarying(len)
        | DataType::Char(len)
        | DataType::Character(len)
        | DataType::Nvarchar(len) => SqlColKind::Text {
            max_len: len.as_ref().and_then(|l| parse_leading_u64(&l.to_string())),
        },
        DataType::String(len) | DataType::Clob(len) => SqlColKind::Text { max_len: *len },
        _ => classify_sql_col_fallback(&dt.to_string()),
    }
}

fn sql_int_bits(dt: &DataType) -> Option<u8> {
    match dt {
        DataType::TinyInt(_) => Some(8),
        DataType::SmallInt(_) | DataType::Int2(_) | DataType::Int16 => Some(16),
        DataType::Int(_) | DataType::Integer(_) | DataType::Int4(_) | DataType::Int32 => Some(32),
        DataType::BigInt(_) | DataType::Int8(_) | DataType::Int64 => Some(64),
        _ => None,
    }
}

fn sql_float_bits(dt: &DataType) -> Option<u8> {
    match dt {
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

fn classify_sql_col_fallback(raw: &str) -> SqlColKind {
    let base = raw
        .split('(')
        .next()
        .unwrap_or(raw)
        .trim()
        .to_ascii_lowercase();
    let compact: String = base.split_whitespace().collect::<Vec<_>>().join(" ");
    match compact.as_str() {
        "serial2" | "smallserial" => SqlColKind::Int { bits: 16 },
        "serial" | "serial4" => SqlColKind::Int { bits: 32 },
        "serial8" | "bigserial" => SqlColKind::Int { bits: 64 },
        "text" | "varchar" | "character varying" | "char varying" | "char" | "character"
        | "nvarchar" | "clob" => {
            let max_len = raw
                .split_once('(')
                .and_then(|(_, rest)| parse_leading_u64(rest));
            SqlColKind::Text { max_len }
        }
        "real" | "float4" => SqlColKind::Float { bits: 32 },
        "double precision" | "double" | "float8" => SqlColKind::Float { bits: 64 },
        _ => SqlColKind::Other,
    }
}

fn parse_leading_u64(raw: &str) -> Option<u64> {
    let digits: String = raw
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse::<u64>().ok()
}

/// Fail-closed injective lossless cast guard for column expressions in SQL `CHECK` constraints.
/// Rejects `TRY_CAST` / `SAFE_CAST`, narrowing casts, float/decimal -> int truncation, and
/// cross-category casts (e.g., `int::text`), while allowing unbounded same-category widening casts
/// such as PostgreSQL `pg_dump` `(name)::text` or `int4::bigint` or `numeric(10,2)::numeric`.
pub(super) fn is_lossless_col_cast(
    col_kind: SqlColKind,
    cast_kind: &CastKind,
    target_dt: &DataType,
) -> bool {
    if !matches!(cast_kind, CastKind::Cast | CastKind::DoubleColon) {
        return false;
    }
    let dst = classify_sql_col_kind(target_dt);
    match (col_kind, dst) {
        (SqlColKind::Int { .. }, SqlColKind::Decimal(ExactNumberInfo::None)) => true,
        (SqlColKind::Int { bits: a }, SqlColKind::Int { bits: b })
        | (SqlColKind::Float { bits: a }, SqlColKind::Float { bits: b }) => b >= a,
        (SqlColKind::Decimal(src_info), SqlColKind::Decimal(dst_info)) => {
            is_widening_decimal_cast(src_info, dst_info)
        }
        (SqlColKind::Text { max_len: sm }, SqlColKind::Text { max_len: dm }) => {
            dm.is_none() || matches!((sm, dm), (Some(s), Some(d)) if d >= s)
        }
        _ => false,
    }
}

fn is_widening_decimal_cast(src: ExactNumberInfo, dst: ExactNumberInfo) -> bool {
    if matches!(dst, ExactNumberInfo::None) {
        return true;
    }
    let (Some((s_int, s_frac)), Some((d_int, d_frac))) =
        (decimal_int_and_frac(src), decimal_int_and_frac(dst))
    else {
        return false;
    };
    d_int >= s_int && d_frac >= s_frac
}

fn decimal_int_and_frac(info: ExactNumberInfo) -> Option<(i64, i64)> {
    match info {
        ExactNumberInfo::None => None,
        ExactNumberInfo::Precision(p) => Some((i64::try_from(p).ok()?, 0)),
        ExactNumberInfo::PrecisionAndScale(p, s) => {
            Some((i64::try_from(p).ok()?.checked_sub(s)?, s))
        }
    }
}

pub(super) fn is_text_cast(cast_kind: &CastKind, target_dt: &DataType) -> bool {
    matches!(cast_kind, CastKind::Cast | CastKind::DoubleColon)
        && matches!(classify_sql_col_kind(target_dt), SqlColKind::Text { .. })
}

pub(super) fn parse_sql_num_val(expr: &Expr) -> Option<SqlNumVal> {
    match peel_nested(expr) {
        Expr::Value(val) => match &val.value {
            Value::Number(s, _) => parse_signed_sql_num_str(s),
            _ => None,
        },
        Expr::UnaryOp {
            op: UnaryOperator::Plus,
            expr: inner,
        } => parse_sql_num_val(inner),
        Expr::UnaryOp {
            op: UnaryOperator::Minus,
            expr: inner,
        } => parse_sql_num_val(inner).map(SqlNumVal::negate),
        Expr::Cast {
            kind,
            expr: inner,
            data_type,
            ..
        } => parse_casted_sql_num_val(kind, inner, data_type),
        _ => None,
    }
}

fn parse_casted_sql_num_val(
    kind: &CastKind,
    inner: &Expr,
    data_type: &DataType,
) -> Option<SqlNumVal> {
    if !matches!(kind, CastKind::Cast | CastKind::DoubleColon) {
        return None;
    }
    let dst = classify_sql_col_kind(data_type);
    if !matches!(
        dst,
        SqlColKind::Int { .. } | SqlColKind::Decimal(_) | SqlColKind::Float { .. }
    ) {
        return None;
    }
    let raw_val = match peel_nested(inner) {
        Expr::Value(v) => match &v.value {
            Value::SingleQuotedString(s) | Value::Number(s, _) => parse_signed_sql_num_str(s)?,
            _ => return None,
        },
        other => parse_sql_num_val(other)?,
    };
    sql_num_preserved_by_cast(raw_val, dst).then_some(raw_val)
}

fn sql_num_preserved_by_cast(val: SqlNumVal, dst: SqlColKind) -> bool {
    match dst {
        SqlColKind::Int { .. } => val.is_exact_int(),
        SqlColKind::Decimal(info) => val.fits_decimal_exact(info),
        SqlColKind::Float { bits } => !val.underflows_float(bits),
        _ => false,
    }
}

pub(super) fn parse_signed_sql_num_str(raw: &str) -> Option<SqlNumVal> {
    let mut s = raw.trim();
    let mut neg = false;
    while let Some(rest) = s.strip_prefix('-').or_else(|| s.strip_prefix('+')) {
        if s.starts_with('-') {
            neg = !neg;
        }
        s = rest.trim();
    }
    if s.is_empty() {
        return None;
    }
    let clean: String = s.chars().filter(|&c| c != '_').collect();
    let (mantissa, exp) = split_sci_parts(&clean)?;
    let (digits, frac_len, nonzero) = parse_mantissa_digits(mantissa)?;
    if !nonzero {
        return Some(SqlNumVal::Int(0));
    }
    let sign = if neg { -1 } else { 1 };
    if let Some(exact) = try_exact_i128(&digits, frac_len, exp, neg) {
        return Some(SqlNumVal::Int(exact));
    }
    let (int_digits, frac_digits) = compute_real_decimal_digits(&digits, frac_len, exp);
    let approx = clean
        .parse::<f64>()
        .ok()
        .filter(|x| x.is_finite())
        .map(|x| if neg { -x } else { x });
    Some(SqlNumVal::Real {
        sign,
        approx,
        int_digits,
        frac_digits,
    })
}

fn compute_real_decimal_digits(
    digits: &str,
    frac_len: usize,
    exp: i32,
) -> (Option<u32>, Option<u32>) {
    let trimmed = digits.trim_start_matches('0');
    let trailing_zeros = trimmed.bytes().rev().take_while(|&b| b == b'0').count();
    let sig_len = trimmed.len().saturating_sub(trailing_zeros);
    let Ok(tz_i64) = i64::try_from(trailing_zeros) else {
        return (None, None);
    };
    let Ok(fl_i64) = i64::try_from(frac_len) else {
        return (None, None);
    };
    let Ok(sig_i64) = i64::try_from(sig_len) else {
        return (None, None);
    };
    let net_exp = i64::from(exp) + tz_i64 - fl_i64;
    let int_d = u32::try_from((sig_i64 + net_exp).max(0)).ok();
    let frac_d = u32::try_from((-net_exp).max(0)).ok();
    (int_d, frac_d)
}

fn split_sci_parts(clean: &str) -> Option<(&str, i32)> {
    let Some(idx) = clean.find(['e', 'E']) else {
        return Some((clean, 0));
    };
    let mantissa = &clean[..idx];
    let exp_str = &clean[idx + 1..];
    let exp = exp_str.parse::<i32>().ok()?;
    Some((mantissa, exp))
}

fn parse_mantissa_digits(mantissa: &str) -> Option<(String, usize, bool)> {
    let mut digits = String::with_capacity(mantissa.len());
    let mut seen_dot = false;
    let mut frac_len = 0usize;
    let mut nonzero = false;
    for b in mantissa.bytes() {
        match b {
            b'0' => {
                digits.push('0');
                if seen_dot {
                    frac_len += 1;
                }
            }
            b'1'..=b'9' => {
                digits.push(char::from(b));
                nonzero = true;
                if seen_dot {
                    frac_len += 1;
                }
            }
            b'.' if !seen_dot => seen_dot = true,
            _ => return None,
        }
    }
    (!digits.is_empty()).then_some((digits, frac_len, nonzero))
}

fn try_exact_i128(digits: &str, frac_len: usize, exp: i32, neg: bool) -> Option<i128> {
    let trimmed = digits.trim_start_matches('0');
    let trailing_zeros = trimmed.bytes().rev().take_while(|&b| b == b'0').count();
    let sig = &trimmed[..trimmed.len().saturating_sub(trailing_zeros)];
    let net_exp = exp.checked_add(i32::try_from(trailing_zeros).ok()?)?
        .checked_sub(i32::try_from(frac_len).ok()?)?;
    if !(0..=36).contains(&net_exp) {
        return None;
    }
    let mut val = sig.parse::<i128>().ok()?;
    for _ in 0..net_exp {
        val = val.checked_mul(10)?;
    }
    if neg { val.checked_neg() } else { Some(val) }
}

pub(super) fn flip_comparison_op(op: &BinaryOperator) -> Option<BinaryOperator> {
    match op {
        BinaryOperator::Eq => Some(BinaryOperator::NotEq),
        BinaryOperator::NotEq => Some(BinaryOperator::Eq),
        BinaryOperator::Gt => Some(BinaryOperator::LtEq),
        BinaryOperator::GtEq => Some(BinaryOperator::Lt),
        BinaryOperator::Lt => Some(BinaryOperator::GtEq),
        BinaryOperator::LtEq => Some(BinaryOperator::Gt),
        _ => None,
    }
}

pub(super) fn peel_nested(mut expr: &Expr) -> &Expr {
    while let Expr::Nested(inner) = expr {
        expr = inner;
    }
    expr
}

/// $\alpha$-normalizes all references to `lower_col` in a residual SQL expression to `$_` so
/// cross-table / cross-alias residual `SqlCheck` predicates compare identically.
pub(super) fn alpha_normalize_sql_expr(expr: &Expr, lower_col: &str, negated: bool) -> String {
    let mut cloned = expr.clone();
    rewrite_col_to_placeholder(&mut cloned, lower_col);
    let text = cloned.to_string().trim().to_string();
    if negated {
        format!("NOT ({text})")
    } else {
        text
    }
}

fn rewrite_col_to_placeholder(expr: &mut Expr, lower_col: &str) {
    match expr {
        Expr::Identifier(id) if id.value.eq_ignore_ascii_case(lower_col) => {
            *id = Ident::new("$_");
        }
        Expr::CompoundIdentifier(ids)
            if ids.last().is_some_and(|i| i.value.eq_ignore_ascii_case(lower_col)) =>
        {
            *expr = Expr::Identifier(Ident::new("$_"));
        }
        Expr::Nested(inner)
        | Expr::UnaryOp { expr: inner, .. }
        | Expr::IsNull(inner)
        | Expr::IsNotNull(inner)
        | Expr::IsTrue(inner)
        | Expr::IsNotTrue(inner)
        | Expr::IsFalse(inner)
        | Expr::IsNotFalse(inner)
        | Expr::Cast { expr: inner, .. }
        | Expr::Collate { expr: inner, .. } => rewrite_col_to_placeholder(inner, lower_col),
        Expr::BinaryOp { left, right, .. }
        | Expr::Like { expr: left, pattern: right, .. }
        | Expr::ILike { expr: left, pattern: right, .. }
        | Expr::SimilarTo { expr: left, pattern: right, .. }
        | Expr::RLike { expr: left, pattern: right, .. } => {
            rewrite_col_to_placeholder(left, lower_col);
            rewrite_col_to_placeholder(right, lower_col);
        }
        _ => rewrite_compound_placeholder(expr, lower_col),
    }
}

fn rewrite_compound_placeholder(expr: &mut Expr, lower_col: &str) {
    match expr {
        Expr::Between {
            expr: target,
            low,
            high,
            ..
        } => {
            rewrite_col_to_placeholder(target, lower_col);
            rewrite_col_to_placeholder(low, lower_col);
            rewrite_col_to_placeholder(high, lower_col);
        }
        Expr::In { expr: target, .. } | Expr::Trim { expr: target, .. } => {
            rewrite_col_to_placeholder(target, lower_col);
        }
        Expr::Function(func) => {
            if let sqlparser::ast::FunctionArguments::List(list) = &mut func.args {
                for arg in &mut list.args {
                    if let sqlparser::ast::FunctionArg::Unnamed(
                        sqlparser::ast::FunctionArgExpr::Expr(e),
                    )
                    | sqlparser::ast::FunctionArg::Named {
                        arg: sqlparser::ast::FunctionArgExpr::Expr(e),
                        ..
                    } = arg
                    {
                        rewrite_col_to_placeholder(e, lower_col);
                    }
                }
            }
        }
        _ => {}
    }
}
