use std::collections::BTreeSet;

use braces_ir::RefinementKind;
use sqlparser::ast::{
    BinaryOperator, ColumnDef, ColumnOption, Expr, Function, FunctionArg,
    FunctionArgExpr, FunctionArguments, InTarget, UnaryOperator, Value,
};

use crate::sql_check_num::{
    SqlColKind, SqlNumVal, alpha_normalize_sql_expr, classify_sql_col_kind, flip_comparison_op,
    is_lossless_col_cast, is_text_cast, parse_sql_num_val, peel_nested,
};

const LENGTH_FN_NAMES: &[&str] = &[
    "length",
    "len",
    "char_length",
    "character_length",
    "octet_length",
    "bit_length",
];

const TRIM_FN_NAMES: &[&str] = &["trim", "btrim", "ltrim", "rtrim"];

const REGEX_FN_NAMES: &[&str] = &["regexp_like", "regexp_match", "regexp_matches"];

const FLAG_LOWER_GT_ZERO: u8 = 1 << 0;
const FLAG_LOWER_GE_ZERO: u8 = 1 << 1;
const FLAG_NON_ZERO: u8 = 1 << 2;
const FLAG_BOUNDED_RANGE: u8 = 1 << 3;
const FLAG_NON_EMPTY_TEXT: u8 = 1 << 4;
const FLAG_PATTERN: u8 = 1 << 5;

#[derive(Default)]
struct ColRefinementAcc {
    flags: u8,
    residual_checks: BTreeSet<String>,
}

impl ColRefinementAcc {
    fn set(&mut self, flag: u8) {
        self.flags |= flag;
    }

    const fn has(&self, flag: u8) -> bool {
        (self.flags & flag) != 0
    }

    fn into_refinement(self) -> Option<RefinementKind> {
        let is_positive = self.has(FLAG_LOWER_GT_ZERO)
            || (self.has(FLAG_LOWER_GE_ZERO) && self.has(FLAG_NON_ZERO));
        if self.has(FLAG_PATTERN) {
            Some(RefinementKind::PatternConstrained)
        } else if self.has(FLAG_NON_EMPTY_TEXT) {
            Some(RefinementKind::NonEmptyText)
        } else if is_positive {
            Some(RefinementKind::Positive)
        } else if self.has(FLAG_LOWER_GE_ZERO) {
            Some(RefinementKind::NonNegative)
        } else if self.has(FLAG_NON_ZERO) {
            Some(RefinementKind::NonZero)
        } else if self.has(FLAG_BOUNDED_RANGE) {
            Some(RefinementKind::BoundedRange)
        } else if !self.residual_checks.is_empty() {
            let joined = self
                .residual_checks
                .into_iter()
                .collect::<Vec<_>>()
                .join(" AND ");
            Some(RefinementKind::SqlCheck(joined))
        } else {
            None
        }
    }
}

/// Returns `true` iff SQL `CHECK` constraints enforce `NOT NULL` under SQL 3-valued logic
/// (only null-strict `IS NOT NULL` / `NOT (IS NULL)` or `COALESCE(E(col), '') <> ''` / `> ''`).
pub(crate) fn has_col_not_null_check(
    col: &ColumnDef,
    lower_col: &str,
    table_checks: &[&Expr],
) -> bool {
    let col_kind = classify_sql_col_kind(&col.data_type);
    let mut atoms = Vec::new();
    collect_all_col_atoms(col, lower_col, table_checks, &mut atoms);
    atoms
        .into_iter()
        .any(|(expr, neg)| atom_enforces_not_null(expr, neg, lower_col, col_kind))
}

/// Extracts a normalized refinement kind from single-column SQL `CHECK` constraints via a 1D
/// order-independent meet-semilattice with lossless cast checking and De Morgan pushdown.
pub(crate) fn extract_column_check_refinement(
    col: &ColumnDef,
    lower_col: &str,
    table_checks: &[&Expr],
) -> Option<RefinementKind> {
    let col_kind = classify_sql_col_kind(&col.data_type);
    let mut atoms = Vec::new();
    collect_all_col_atoms(col, lower_col, table_checks, &mut atoms);
    let mut acc = ColRefinementAcc::default();
    for (expr, neg) in atoms {
        absorb_col_atom(expr, neg, lower_col, col_kind, &mut acc);
    }
    acc.into_refinement()
}

fn collect_all_col_atoms<'a>(
    col: &'a ColumnDef,
    lower_col: &str,
    table_checks: &[&'a Expr],
    out: &mut Vec<(&'a Expr, bool)>,
) {
    for opt in &col.options {
        if let ColumnOption::Check(chk) = &opt.option {
            flatten_col_atoms(&chk.expr, false, lower_col, out);
        }
    }
    for check in table_checks {
        flatten_col_atoms(check, false, lower_col, out);
    }
}

fn flatten_col_atoms<'a>(
    expr: &'a Expr,
    negated: bool,
    lower_col: &str,
    out: &mut Vec<(&'a Expr, bool)>,
) {
    let inner = peel_nested(expr);
    if let Expr::UnaryOp {
        op: UnaryOperator::Not,
        expr: sub,
    } = inner
    {
        flatten_col_atoms(sub, !negated, lower_col, out);
        return;
    }
    if let Expr::BinaryOp { left, op, right } = inner
        && ((!negated && *op == BinaryOperator::And) || (negated && *op == BinaryOperator::Or))
    {
        flatten_col_atoms(left, negated, lower_col, out);
        flatten_col_atoms(right, negated, lower_col, out);
        return;
    }
    let mut cols = BTreeSet::new();
    if collect_expr_column_names(inner, &mut cols)
        && cols.len() == 1
        && cols.contains(lower_col)
    {
        out.push((inner, negated));
    }
}

fn atom_enforces_not_null(
    expr: &Expr,
    negated: bool,
    lower_col: &str,
    col_kind: SqlColKind,
) -> bool {
    let inner = peel_nested(expr);
    if !negated && let Expr::IsNotNull(target) = inner {
        return is_null_strict_col_expr(target, lower_col, col_kind);
    }
    if negated && let Expr::IsNull(target) = inner {
        return is_null_strict_col_expr(target, lower_col, col_kind);
    }
    if let Expr::BinaryOp { left, op, right } = inner {
        let Some(eff_op) = resolve_effective_op(op, negated) else {
            return false;
        };
        return is_coalesce_empty_not_null_cmp(left, &eff_op, right, lower_col, col_kind);
    }
    false
}

fn is_coalesce_empty_not_null_cmp(
    left: &Expr,
    op: &BinaryOperator,
    right: &Expr,
    lower_col: &str,
    col_kind: SqlColKind,
) -> bool {
    if (*op == BinaryOperator::NotEq || *op == BinaryOperator::Gt)
        && is_coalesce_empty_col(left, lower_col, col_kind)
        && is_empty_sql_string(right)
    {
        return true;
    }
    if (*op == BinaryOperator::NotEq || *op == BinaryOperator::Lt)
        && is_empty_sql_string(left)
        && is_coalesce_empty_col(right, lower_col, col_kind)
    {
        return true;
    }
    is_length_of_coalesce_empty_positive(left, op, right, lower_col, col_kind)
}

fn is_length_of_coalesce_empty_positive(
    left: &Expr,
    op: &BinaryOperator,
    right: &Expr,
    lower_col: &str,
    col_kind: SqlColKind,
) -> bool {
    if is_length_of_coalesce_empty(left, lower_col, col_kind)
        && let Some(val) = parse_sql_num_val(right)
    {
        return is_non_empty_len_rhs(op, val);
    }
    is_length_of_coalesce_empty(right, lower_col, col_kind)
        && parse_sql_num_val(left).is_some_and(|val| is_non_empty_len_lhs(op, val))
}

fn is_length_of_coalesce_empty(expr: &Expr, lower_col: &str, col_kind: SqlColKind) -> bool {
    let Expr::Function(func) = peel_nested(expr) else {
        return false;
    };
    let leaf = fn_leaf_lower(func);
    LENGTH_FN_NAMES.contains(&leaf.as_str())
        && nth_fn_arg_expr(func, 0).is_some_and(|a| is_coalesce_empty_col(a, lower_col, col_kind))
}

fn is_null_strict_col_expr(expr: &Expr, lower_col: &str, col_kind: SqlColKind) -> bool {
    if is_bare_sql_col(expr, lower_col, col_kind) {
        return true;
    }
    match peel_nested(expr) {
        Expr::Trim { expr: inner, .. } => is_null_strict_col_expr(inner, lower_col, col_kind),
        Expr::Function(func) => {
            let leaf = fn_leaf_lower(func);
            if TRIM_FN_NAMES.contains(&leaf.as_str()) || LENGTH_FN_NAMES.contains(&leaf.as_str()) {
                return nth_fn_arg_expr(func, 0)
                    .is_some_and(|a| is_null_strict_col_expr(a, lower_col, col_kind));
            }
            if leaf == "nullif" {
                return nth_fn_arg_expr(func, 0)
                    .is_some_and(|a| is_null_strict_col_expr(a, lower_col, col_kind));
            }
            false
        }
        _ => false,
    }
}

fn absorb_col_atom(
    expr: &Expr,
    negated: bool,
    lower_col: &str,
    col_kind: SqlColKind,
    acc: &mut ColRefinementAcc,
) {
    let inner = peel_nested(expr);
    if is_nullif_empty_is_not_null(inner, negated, lower_col, col_kind) {
        if allows_text_refinement(col_kind) {
            acc.set(FLAG_NON_EMPTY_TEXT);
        }
        return;
    }
    if let Expr::IsNotNull(target) = inner
        && !negated
        && is_bare_sql_col(target, lower_col, col_kind)
    {
        return;
    }
    if let Expr::IsNull(target) = inner
        && negated
        && is_bare_sql_col(target, lower_col, col_kind)
    {
        return;
    }
    if absorb_pattern_atom(inner, negated, lower_col, col_kind, acc)
        || absorb_non_empty_text_atom(inner, negated, lower_col, col_kind, acc)
        || absorb_between_atom(inner, negated, lower_col, col_kind, acc)
        || absorb_numeric_cmp_atom(inner, negated, lower_col, col_kind, acc)
    {
        return;
    }
    acc.residual_checks
        .insert(alpha_normalize_sql_expr(inner, lower_col, negated));
}

fn is_nullif_empty_is_not_null(
    inner: &Expr,
    negated: bool,
    lower_col: &str,
    col_kind: SqlColKind,
) -> bool {
    let ((false, Expr::IsNotNull(target)) | (true, Expr::IsNull(target))) = (negated, inner) else {
        return false;
    };
    let Expr::Function(func) = peel_nested(target) else {
        return false;
    };
    fn_leaf_lower(func) == "nullif"
        && nth_fn_arg_expr(func, 0).is_some_and(|a| is_col_or_trimmed_col(a, lower_col, col_kind))
        && nth_fn_arg_expr(func, 1).is_some_and(is_empty_sql_string)
}

fn absorb_pattern_atom(
    inner: &Expr,
    negated: bool,
    lower_col: &str,
    col_kind: SqlColKind,
    acc: &mut ColRefinementAcc,
) -> bool {
    if negated || !allows_text_refinement(col_kind) {
        return false;
    }
    if matches_pattern_expr(inner, lower_col, col_kind) {
        acc.set(FLAG_PATTERN);
        return true;
    }
    false
}

fn matches_pattern_expr(inner: &Expr, lower_col: &str, col_kind: SqlColKind) -> bool {
    match inner {
        Expr::BinaryOp {
            left,
            op: BinaryOperator::PGRegexMatch | BinaryOperator::PGRegexIMatch,
            ..
        }
        | Expr::SimilarTo { negated: false, expr: left, .. }
        | Expr::RLike { negated: false, expr: left, .. } => {
            is_col_or_trimmed_col(left, lower_col, col_kind)
        }
        Expr::Like { negated: false, expr, pattern, .. }
        | Expr::ILike { negated: false, expr, pattern, .. } => {
            is_col_or_trimmed_col(expr, lower_col, col_kind) && is_nontrivial_like_pattern(pattern)
        }
        Expr::Function(func) => is_regex_fn_call(func, lower_col, col_kind),
        _ => false,
    }
}

fn is_regex_fn_call(func: &Function, lower_col: &str, col_kind: SqlColKind) -> bool {
    let leaf = fn_leaf_lower(func);
    REGEX_FN_NAMES.contains(&leaf.as_str())
        && nth_fn_arg_expr(func, 0).is_some_and(|a| is_col_or_trimmed_col(a, lower_col, col_kind))
}

fn is_nontrivial_like_pattern(pattern: &Expr) -> bool {
    let Expr::Value(val) = peel_nested(pattern) else {
        return false;
    };
    let Value::SingleQuotedString(s) = &val.value else {
        return false;
    };
    !s.is_empty() && !s.bytes().all(|b| b == b'%')
}

fn absorb_non_empty_text_atom(
    inner: &Expr,
    negated: bool,
    lower_col: &str,
    col_kind: SqlColKind,
    acc: &mut ColRefinementAcc,
) -> bool {
    if !allows_text_refinement(col_kind) {
        return false;
    }
    if let Expr::In {
        expr: target,
        target: InTarget::List(items),
        negated: in_neg,
        ..
    } = inner
    {
        if (*in_neg ^ negated)
            && is_col_or_trimmed_col(target, lower_col, col_kind)
            && items.iter().any(is_empty_sql_string)
        {
            acc.set(FLAG_NON_EMPTY_TEXT);
            return true;
        }
        return false;
    }
    let Expr::BinaryOp { left, op, right } = inner else {
        return false;
    };
    let Some(eff_op) = resolve_effective_op(op, negated) else {
        return false;
    };
    if is_text_non_empty_cmp(left, &eff_op, right, lower_col, col_kind) {
        acc.set(FLAG_NON_EMPTY_TEXT);
        return true;
    }
    false
}

fn is_text_non_empty_cmp(
    left: &Expr,
    op: &BinaryOperator,
    right: &Expr,
    lower_col: &str,
    col_kind: SqlColKind,
) -> bool {
    if is_text_vs_empty_str_cmp(left, op, right, lower_col, col_kind) {
        return true;
    }
    is_length_non_empty_cmp(left, op, right, lower_col, col_kind)
}

fn is_text_vs_empty_str_cmp(
    left: &Expr,
    op: &BinaryOperator,
    right: &Expr,
    lower_col: &str,
    col_kind: SqlColKind,
) -> bool {
    let is_lhs = is_text_col_expr(left, lower_col, col_kind) && is_empty_sql_string(right);
    let is_rhs = is_empty_sql_string(left) && is_text_col_expr(right, lower_col, col_kind);
    (is_lhs && matches!(op, BinaryOperator::NotEq | BinaryOperator::Gt))
        || (is_rhs && matches!(op, BinaryOperator::NotEq | BinaryOperator::Lt))
}

fn is_text_col_expr(expr: &Expr, lower_col: &str, col_kind: SqlColKind) -> bool {
    is_col_or_trimmed_col(expr, lower_col, col_kind)
        || is_coalesce_empty_col(expr, lower_col, col_kind)
}

fn is_length_non_empty_cmp(
    left: &Expr,
    op: &BinaryOperator,
    right: &Expr,
    lower_col: &str,
    col_kind: SqlColKind,
) -> bool {
    if is_col_length_expr(left, lower_col, col_kind)
        && let Some(val) = parse_sql_num_val(right)
    {
        return is_non_empty_len_rhs(op, val);
    }
    is_col_length_expr(right, lower_col, col_kind)
        && parse_sql_num_val(left).is_some_and(|val| is_non_empty_len_lhs(op, val))
}

fn absorb_between_atom(
    inner: &Expr,
    negated: bool,
    lower_col: &str,
    col_kind: SqlColKind,
    acc: &mut ColRefinementAcc,
) -> bool {
    let Expr::Between {
        expr: target,
        negated: bet_neg,
        low,
        high,
    } = inner
    else {
        return false;
    };
    if (*bet_neg ^ negated) || !is_bare_sql_col(target, lower_col, col_kind) {
        return false;
    }
    let (Some(low_v), Some(high_v)) = (parse_sql_num_val(low), parse_sql_num_val(high)) else {
        return false;
    };
    if !low_v.le_order(high_v).unwrap_or(false) {
        return false;
    }
    apply_rhs_numeric_bound(&BinaryOperator::GtEq, low_v, col_kind, acc);
    apply_rhs_numeric_bound(&BinaryOperator::LtEq, high_v, col_kind, acc);
    true
}

fn absorb_numeric_cmp_atom(
    inner: &Expr,
    negated: bool,
    lower_col: &str,
    col_kind: SqlColKind,
    acc: &mut ColRefinementAcc,
) -> bool {
    let Expr::BinaryOp { left, op, right } = inner else {
        return false;
    };
    let Some(eff_op) = resolve_effective_op(op, negated) else {
        return false;
    };
    if is_bare_sql_col(left, lower_col, col_kind)
        && let Some(val) = parse_sql_num_val(right)
    {
        return apply_rhs_numeric_bound(&eff_op, val, col_kind, acc);
    }
    if is_bare_sql_col(right, lower_col, col_kind)
        && let Some(val) = parse_sql_num_val(left)
    {
        return apply_lhs_numeric_bound(&eff_op, val, col_kind, acc);
    }
    false
}

fn apply_rhs_numeric_bound(
    op: &BinaryOperator,
    val: SqlNumVal,
    col_kind: SqlColKind,
    acc: &mut ColRefinementAcc,
) -> bool {
    let sign = val.sign();
    let is_int_col = matches!(col_kind, SqlColKind::Int { .. });
    match (op, sign) {
        (BinaryOperator::Gt, 0 | 1) | (BinaryOperator::GtEq, 1) => acc.set(FLAG_LOWER_GT_ZERO),
        (BinaryOperator::GtEq, 0) => acc.set(FLAG_LOWER_GE_ZERO),
        (BinaryOperator::Gt, -1) if is_int_col && matches!(val, SqlNumVal::Int(-1)) => {
            acc.set(FLAG_LOWER_GE_ZERO);
        }
        (BinaryOperator::NotEq, 0) => acc.set(FLAG_NON_ZERO),
        (
            BinaryOperator::Gt
            | BinaryOperator::GtEq
            | BinaryOperator::Lt
            | BinaryOperator::LtEq,
            _,
        ) => acc.set(FLAG_BOUNDED_RANGE),
        _ => return false,
    }
    true
}

fn apply_lhs_numeric_bound(
    op: &BinaryOperator,
    val: SqlNumVal,
    col_kind: SqlColKind,
    acc: &mut ColRefinementAcc,
) -> bool {
    let flipped = match op {
        BinaryOperator::Lt => BinaryOperator::Gt,
        BinaryOperator::LtEq => BinaryOperator::GtEq,
        BinaryOperator::Gt => BinaryOperator::Lt,
        BinaryOperator::GtEq => BinaryOperator::LtEq,
        BinaryOperator::NotEq => BinaryOperator::NotEq,
        _ => return false,
    };
    apply_rhs_numeric_bound(&flipped, val, col_kind, acc)
}

fn resolve_effective_op(op: &BinaryOperator, negated: bool) -> Option<BinaryOperator> {
    if negated {
        flip_comparison_op(op)
    } else {
        Some(op.clone())
    }
}

const fn allows_text_refinement(col_kind: SqlColKind) -> bool {
    matches!(col_kind, SqlColKind::Text { .. } | SqlColKind::Other)
}

fn is_bare_sql_col(expr: &Expr, lower_col: &str, col_kind: SqlColKind) -> bool {
    match peel_nested(expr) {
        Expr::Identifier(id) => id.value.eq_ignore_ascii_case(lower_col),
        Expr::CompoundIdentifier(ids) => ids
            .last()
            .is_some_and(|id| id.value.eq_ignore_ascii_case(lower_col)),
        Expr::Cast {
            kind,
            expr: inner,
            data_type,
            ..
        } => is_lossless_col_cast(col_kind, kind, data_type)
            && is_bare_sql_col(inner, lower_col, col_kind),
        _ => false,
    }
}

fn is_col_or_trimmed_col(expr: &Expr, lower_col: &str, col_kind: SqlColKind) -> bool {
    if is_bare_sql_col(expr, lower_col, col_kind) {
        return true;
    }
    match peel_nested(expr) {
        Expr::Trim { expr: inner, .. } => is_col_or_trimmed_col(inner, lower_col, col_kind),
        Expr::Function(func) => {
            let leaf = fn_leaf_lower(func);
            TRIM_FN_NAMES.contains(&leaf.as_str())
                && nth_fn_arg_expr(func, 0)
                    .is_some_and(|arg| is_col_or_trimmed_col(arg, lower_col, col_kind))
        }
        _ => false,
    }
}

fn is_coalesce_empty_col(expr: &Expr, lower_col: &str, col_kind: SqlColKind) -> bool {
    let Expr::Function(func) = peel_nested(expr) else {
        return false;
    };
    fn_leaf_lower(func) == "coalesce"
        && nth_fn_arg_expr(func, 0).is_some_and(|a| is_col_or_trimmed_col(a, lower_col, col_kind))
        && nth_fn_arg_expr(func, 1).is_some_and(is_empty_sql_string)
        && fn_arg_count(func) == 2
}

fn is_col_length_expr(expr: &Expr, lower_col: &str, col_kind: SqlColKind) -> bool {
    let Expr::Function(func) = peel_nested(expr) else {
        return false;
    };
    let leaf = fn_leaf_lower(func);
    LENGTH_FN_NAMES.contains(&leaf.as_str())
        && nth_fn_arg_expr(func, 0).is_some_and(|arg| {
            is_col_or_trimmed_col(arg, lower_col, col_kind)
                || is_coalesce_empty_col(arg, lower_col, col_kind)
        })
}

fn fn_leaf_lower(func: &Function) -> String {
    let fname = func.name.to_string().to_ascii_lowercase();
    fname.rsplit('.').next().unwrap_or(&fname).to_string()
}

fn fn_arg_count(func: &Function) -> usize {
    match &func.args {
        FunctionArguments::List(list) => list.args.len(),
        _ => 0,
    }
}

fn nth_fn_arg_expr(func: &Function, idx: usize) -> Option<&Expr> {
    let FunctionArguments::List(list) = &func.args else {
        return None;
    };
    match list.args.get(idx)? {
        FunctionArg::Unnamed(FunctionArgExpr::Expr(e))
        | FunctionArg::Named {
            arg: FunctionArgExpr::Expr(e),
            ..
        }
        | FunctionArg::ExprNamed {
            arg: FunctionArgExpr::Expr(e),
            ..
        } => Some(e),
        _ => None,
    }
}

fn is_empty_sql_string(expr: &Expr) -> bool {
    match peel_nested(expr) {
        Expr::Value(v) => matches!(&v.value, Value::SingleQuotedString(s) if s.is_empty()),
        Expr::Cast {
            kind,
            expr: inner,
            data_type,
            ..
        } => is_text_cast(kind, data_type) && is_empty_sql_string(inner),
        _ => false,
    }
}

fn is_non_empty_len_rhs(op: &BinaryOperator, val: SqlNumVal) -> bool {
    let sign = val.sign();
    matches!(
        (op, sign),
        (BinaryOperator::Gt, 0 | 1)
            | (BinaryOperator::GtEq | BinaryOperator::Eq, 1)
            | (BinaryOperator::NotEq, 0)
    )
}

fn is_non_empty_len_lhs(op: &BinaryOperator, val: SqlNumVal) -> bool {
    let sign = val.sign();
    matches!(
        (op, sign),
        (BinaryOperator::Lt, 0 | 1)
            | (BinaryOperator::LtEq | BinaryOperator::Eq, 1)
            | (BinaryOperator::NotEq, 0)
    )
}

/// Fail-closed column collector: returns `false` on opaque expressions (subqueries, `EXISTS`, etc.)
/// so multi-column or correlated predicates can never be misattributed to a single column.
pub(crate) fn collect_expr_column_names(expr: &Expr, out: &mut BTreeSet<String>) -> bool {
    match expr {
        Expr::Identifier(id) => {
            out.insert(id.value.to_ascii_lowercase());
            true
        }
        Expr::CompoundIdentifier(ids) => {
            if let Some(last) = ids.last() {
                out.insert(last.value.to_ascii_lowercase());
            }
            true
        }
        Expr::Value(_) | Expr::TypedString(_) | Expr::Interval(_) => true,
        Expr::Nested(inner)
        | Expr::UnaryOp { expr: inner, .. }
        | Expr::IsNull(inner)
        | Expr::IsNotNull(inner)
        | Expr::IsTrue(inner)
        | Expr::IsNotTrue(inner)
        | Expr::IsFalse(inner)
        | Expr::IsNotFalse(inner)
        | Expr::IsUnknown(inner)
        | Expr::IsNotUnknown(inner)
        | Expr::IsJson { expr: inner, .. }
        | Expr::IsNormalized { expr: inner, .. }
        | Expr::Cast { expr: inner, .. }
        | Expr::Ceil { expr: inner, .. }
        | Expr::Floor { expr: inner, .. }
        | Expr::Extract { expr: inner, .. }
        | Expr::Collate { expr: inner, .. }
        | Expr::Named { expr: inner, .. }
        | Expr::Prefixed { value: inner, .. }
        | Expr::OuterJoin(inner)
        | Expr::Prior(inner) => collect_expr_column_names(inner, out),
        Expr::BinaryOp { left, right, .. }
        | Expr::IsDistinctFrom(left, right)
        | Expr::IsNotDistinctFrom(left, right)
        | Expr::Like { expr: left, pattern: right, .. }
        | Expr::ILike { expr: left, pattern: right, .. }
        | Expr::SimilarTo { expr: left, pattern: right, .. }
        | Expr::RLike { expr: left, pattern: right, .. }
        | Expr::AnyOp { left, right, .. }
        | Expr::AllOp { left, right, .. }
        | Expr::Position { expr: left, r#in: right }
        | Expr::AtTimeZone { timestamp: left, time_zone: right } => {
            collect_expr_column_names(left, out) && collect_expr_column_names(right, out)
        }
        _ => collect_compound_expr_columns(expr, out),
    }
}

fn collect_compound_expr_columns(expr: &Expr, out: &mut BTreeSet<String>) -> bool {
    match expr {
        Expr::In { expr: target, target: in_target, .. } => {
            collect_expr_column_names(target, out) && collect_in_target_columns(in_target, out)
        }
        Expr::Case { operand, conditions, else_result, .. } => {
            collect_case_columns(operand.as_deref(), conditions, else_result.as_deref(), out)
        }
        Expr::Between { expr: target, low, high, .. } => {
            collect_expr_slice(&[target, low, high], out)
        }
        Expr::Tuple(items) => collect_expr_iter(items.iter(), out),
        Expr::Array(arr) => collect_expr_iter(arr.elem.iter(), out),
        Expr::Function(func) => collect_function_arg_columns(func, out),
        _ => collect_misc_expr_columns(expr, out),
    }
}

fn collect_misc_expr_columns(expr: &Expr, out: &mut BTreeSet<String>) -> bool {
    match expr {
        Expr::Trim { .. } | Expr::Substring { .. } | Expr::Overlay { .. } => {
            collect_string_op_columns(expr, out)
        }
        Expr::Convert { expr: target, styles, .. } => {
            collect_expr_column_names(target, out) && collect_expr_iter(styles.iter(), out)
        }
        Expr::JsonAccess { value, .. } => collect_expr_column_names(value, out),
        Expr::CompoundFieldAccess { root, .. } => collect_expr_column_names(root, out),
        _ => false,
    }
}

fn collect_string_op_columns(expr: &Expr, out: &mut BTreeSet<String>) -> bool {
    match expr {
        Expr::Trim { expr: inner, trim_what, trim_characters, .. } => {
            collect_expr_column_names(inner, out)
                && collect_opt_expr(trim_what.as_deref(), out)
                && collect_expr_iter(trim_characters.iter().flatten(), out)
        }
        Expr::Substring { expr: target, substring_from, substring_for, .. } => {
            collect_expr_column_names(target, out)
                && collect_opt_expr(substring_from.as_deref(), out)
                && collect_opt_expr(substring_for.as_deref(), out)
        }
        Expr::Overlay { expr: target, overlay_what, overlay_from, overlay_for } => {
            collect_expr_slice(&[target, overlay_what, overlay_from], out)
                && collect_opt_expr(overlay_for.as_deref(), out)
        }
        _ => false,
    }
}

fn collect_expr_slice(exprs: &[&Expr], out: &mut BTreeSet<String>) -> bool {
    exprs.iter().all(|e| collect_expr_column_names(e, out))
}

fn collect_expr_iter<'a>(
    exprs: impl IntoIterator<Item = &'a Expr>,
    out: &mut BTreeSet<String>,
) -> bool {
    exprs.into_iter().all(|e| collect_expr_column_names(e, out))
}

fn collect_in_target_columns(target: &InTarget, out: &mut BTreeSet<String>) -> bool {
    match target {
        InTarget::List(items) => collect_expr_iter(items.iter(), out),
        InTarget::Unnest(inner) => collect_expr_column_names(inner, out),
        InTarget::Subquery(_) | InTarget::Table { .. } => false,
    }
}

fn collect_case_columns(
    operand: Option<&Expr>,
    conditions: &[sqlparser::ast::CaseWhen],
    else_result: Option<&Expr>,
    out: &mut BTreeSet<String>,
) -> bool {
    collect_opt_expr(operand, out)
        && conditions.iter().all(|cw| {
            collect_expr_column_names(&cw.condition, out)
                && collect_expr_column_names(&cw.result, out)
        })
        && collect_opt_expr(else_result, out)
}

fn collect_opt_expr(expr: Option<&Expr>, out: &mut BTreeSet<String>) -> bool {
    expr.is_none_or(|e| collect_expr_column_names(e, out))
}

fn collect_function_arg_columns(func: &Function, out: &mut BTreeSet<String>) -> bool {
    let FunctionArguments::List(list) = &func.args else {
        return matches!(func.args, FunctionArguments::None);
    };
    list.args.iter().all(|arg| match arg {
        FunctionArg::Unnamed(FunctionArgExpr::Expr(e))
        | FunctionArg::Named { arg: FunctionArgExpr::Expr(e), .. }
        | FunctionArg::ExprNamed { arg: FunctionArgExpr::Expr(e), .. } => {
            collect_expr_column_names(e, out)
        }
        _ => true,
    })
}
