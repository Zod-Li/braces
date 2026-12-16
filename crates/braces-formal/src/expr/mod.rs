mod parser;

use std::collections::BTreeMap;

use serde_json::Value;

use crate::FormalError;

use self::parser::{Parser, tokenize};

/// Binary operators supported inside `invariants/*.toml` expressions and guards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Implies,
}

/// Parsed formal predicate or state-update expression AST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormalExpr {
    Int(i64),
    Bool(bool),
    Str(String),
    Ident(String),
    Not(Box<FormalExpr>),
    Neg(Box<FormalExpr>),
    Bin(BinOp, Box<FormalExpr>, Box<FormalExpr>),
    InList(Box<FormalExpr>, Vec<FormalExpr>),
}

/// Parses a declarative invariant or transition expression string into [`FormalExpr`].
pub fn parse_formal_expr(raw: &str) -> Result<FormalExpr, FormalError> {
    let toks = tokenize(raw)?;
    if toks.is_empty() {
        return Err(FormalError::ParseExpr(raw.to_string()));
    }
    let mut parser = Parser::new(toks, raw);
    let expr = parser.parse_implies()?;
    if !parser.is_at_end() {
        return Err(FormalError::ParseExpr(raw.to_string()));
    }
    Ok(expr)
}

/// Evaluates [`FormalExpr`] against a concrete variable valuation state map.
pub fn eval_formal_expr(
    expr: &FormalExpr,
    state: &BTreeMap<String, Value>,
) -> Result<Value, FormalError> {
    match expr {
        FormalExpr::Int(_) | FormalExpr::Bool(_) | FormalExpr::Str(_) | FormalExpr::Ident(_) => {
            eval_atom_expr(expr, state)
        }
        FormalExpr::Not(inner) => Ok(Value::Bool(!as_bool(&eval_formal_expr(inner, state)?)?)),
        FormalExpr::Neg(inner) => {
            Ok(Value::Number((-as_i64(&eval_formal_expr(inner, state)?)?).into()))
        }
        FormalExpr::Bin(op, lhs, rhs) => eval_bin(*op, lhs, rhs, state),
        FormalExpr::InList(lhs, items) => eval_in_list(lhs, items, state),
    }
}

fn eval_atom_expr(expr: &FormalExpr, state: &BTreeMap<String, Value>) -> Result<Value, FormalError> {
    match expr {
        FormalExpr::Int(v) => Ok(Value::Number((*v).into())),
        FormalExpr::Bool(b) => Ok(Value::Bool(*b)),
        FormalExpr::Str(s) => Ok(Value::String(s.clone())),
        FormalExpr::Ident(name) => state
            .get(name)
            .cloned()
            .ok_or_else(|| FormalError::Eval(format!("unknown state variable `{name}`"))),
        _ => Err(FormalError::Eval("non-atomic expression".to_string())),
    }
}

fn eval_in_list(
    lhs: &FormalExpr,
    items: &[FormalExpr],
    state: &BTreeMap<String, Value>,
) -> Result<Value, FormalError> {
    let lv = eval_formal_expr(lhs, state)?;
    for item in items {
        if eval_formal_expr(item, state)? == lv {
            return Ok(Value::Bool(true));
        }
    }
    Ok(Value::Bool(false))
}

/// Evaluates a predicate expression as a strict boolean.
pub fn eval_bool_expr(
    expr: &FormalExpr,
    state: &BTreeMap<String, Value>,
) -> Result<bool, FormalError> {
    let val = eval_formal_expr(expr, state)?;
    match val {
        Value::Bool(b) => Ok(b),
        other => Err(FormalError::Eval(format!("expected bool, got {other}"))),
    }
}

/// Renders [`FormalExpr`] into TLA+ expression syntax.
#[must_use]
pub fn render_tla_expr(expr: &FormalExpr) -> String {
    match expr {
        FormalExpr::Int(v) => v.to_string(),
        FormalExpr::Bool(b) => if *b { "TRUE" } else { "FALSE" }.to_string(),
        FormalExpr::Str(s) => format!("\"{}\"", s.replace('"', "\\\"")),
        FormalExpr::Ident(name) => name.clone(),
        FormalExpr::Not(inner) => format!("~({})", render_tla_expr(inner)),
        FormalExpr::Neg(inner) => format!("-({})", render_tla_expr(inner)),
        FormalExpr::Bin(op, l, r) => {
            format!("({} {} {})", render_tla_expr(l), tla_op(*op), render_tla_expr(r))
        }
        FormalExpr::InList(lhs, items) => {
            let list: Vec<String> = items.iter().map(render_tla_expr).collect();
            format!("({} \\in {{{}}})", render_tla_expr(lhs), list.join(", "))
        }
    }
}

/// Renders [`FormalExpr`] into Rust boolean/integer expression syntax reading fields on `state`.
#[must_use]
pub fn render_rust_expr(expr: &FormalExpr, state_prefix: &str) -> String {
    match expr {
        FormalExpr::Int(v) => v.to_string(),
        FormalExpr::Bool(b) => b.to_string(),
        FormalExpr::Str(s) => format!("\"{}\"", s.replace('"', "\\\"")),
        FormalExpr::Ident(name) => format_prefixed_ident(name, state_prefix),
        FormalExpr::Not(inner) => format!("!({})", render_rust_expr(inner, state_prefix)),
        FormalExpr::Neg(inner) => format!("-({})", render_rust_expr(inner, state_prefix)),
        FormalExpr::Bin(op, l, r) => render_rust_bin(*op, l, r, state_prefix),
        FormalExpr::InList(lhs, items) => {
            let lv = render_rust_expr(lhs, state_prefix);
            let parts: Vec<String> = items
                .iter()
                .map(|it| format!("{lv} == {}", render_rust_expr(it, state_prefix)))
                .collect();
            format!("({})", parts.join(" || "))
        }
    }
}

fn format_prefixed_ident(name: &str, prefix: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}.{name}")
    }
}

fn render_rust_bin(op: BinOp, l: &FormalExpr, r: &FormalExpr, state_prefix: &str) -> String {
    if op == BinOp::Implies {
        return format!(
            "(!({}) || ({}))",
            render_rust_expr(l, state_prefix),
            render_rust_expr(r, state_prefix)
        );
    }
    format!(
        "({} {} {})",
        render_rust_expr(l, state_prefix),
        rust_op(op),
        render_rust_expr(r, state_prefix)
    )
}

/// Renders [`FormalExpr`] into Python boolean/integer expression syntax.
#[must_use]
pub fn render_python_expr(expr: &FormalExpr) -> String {
    match expr {
        FormalExpr::Int(v) => v.to_string(),
        FormalExpr::Bool(b) => if *b { "True" } else { "False" }.to_string(),
        FormalExpr::Str(s) => format!("\"{}\"", s.replace('"', "\\\"")),
        FormalExpr::Ident(name) => format!("state[\"{name}\"]"),
        FormalExpr::Not(inner) => format!("(not ({}))", render_python_expr(inner)),
        FormalExpr::Neg(inner) => format!("(-({}))", render_python_expr(inner)),
        FormalExpr::Bin(op, l, r) => render_python_bin(*op, l, r),
        FormalExpr::InList(lhs, items) => {
            let list: Vec<String> = items.iter().map(render_python_expr).collect();
            format!("({} in [{}])", render_python_expr(lhs), list.join(", "))
        }
    }
}

fn render_python_bin(op: BinOp, l: &FormalExpr, r: &FormalExpr) -> String {
    if op == BinOp::Implies {
        return format!("((not ({})) or ({}))", render_python_expr(l), render_python_expr(r));
    }
    format!("({} {} {})", render_python_expr(l), py_op(op), render_python_expr(r))
}

/// Renders [`FormalExpr`] into Java boolean/integer expression syntax.
#[must_use]
pub fn render_java_expr(expr: &FormalExpr, state_prefix: &str) -> String {
    match expr {
        FormalExpr::Int(v) => v.to_string(),
        FormalExpr::Bool(b) => b.to_string(),
        FormalExpr::Str(s) => format!("\"{}\"", s.replace('"', "\\\"")),
        FormalExpr::Ident(name) => format!("{state_prefix}.{name}"),
        FormalExpr::Not(inner) => format!("!({})", render_java_expr(inner, state_prefix)),
        FormalExpr::Neg(inner) => format!("-({})", render_java_expr(inner, state_prefix)),
        FormalExpr::Bin(op, l, r) => render_java_bin(*op, l, r, state_prefix),
        FormalExpr::InList(lhs, items) => {
            let lv = render_java_expr(lhs, state_prefix);
            let parts: Vec<String> = items
                .iter()
                .map(|it| {
                    format!(
                        "java.util.Objects.equals({lv}, {})",
                        render_java_expr(it, state_prefix)
                    )
                })
                .collect();
            format!("({})", parts.join(" || "))
        }
    }
}

fn render_java_bin(op: BinOp, l: &FormalExpr, r: &FormalExpr, state_prefix: &str) -> String {
    let has_str = matches!(*l, FormalExpr::Str(_)) || matches!(*r, FormalExpr::Str(_));
    if op == BinOp::Eq && has_str {
        return format!(
            "java.util.Objects.equals({}, {})",
            render_java_expr(l, state_prefix),
            render_java_expr(r, state_prefix)
        );
    }
    if op == BinOp::Ne && has_str {
        return format!(
            "!java.util.Objects.equals({}, {})",
            render_java_expr(l, state_prefix),
            render_java_expr(r, state_prefix)
        );
    }
    if op == BinOp::Implies {
        return format!(
            "(!({}) || ({}))",
            render_java_expr(l, state_prefix),
            render_java_expr(r, state_prefix)
        );
    }
    format!(
        "({} {} {})",
        render_java_expr(l, state_prefix),
        rust_op(op),
        render_java_expr(r, state_prefix)
    )
}

const BINOP_LABELS: &[(BinOp, &str, &str, &str)] = &[
    (BinOp::Add, "+", "+", "+"),
    (BinOp::Sub, "-", "-", "-"),
    (BinOp::Mul, "*", "*", "*"),
    (BinOp::Eq, "=", "==", "=="),
    (BinOp::Ne, "/=", "!=", "!="),
    (BinOp::Lt, "<", "<", "<"),
    (BinOp::Le, "<=", "<=", "<="),
    (BinOp::Gt, ">", ">", ">"),
    (BinOp::Ge, ">=", ">=", ">="),
    (BinOp::And, "/\\", "&&", "and"),
    (BinOp::Or, "\\/", "||", "or"),
    (BinOp::Implies, "=>", "||", "or"),
];

fn tla_op(op: BinOp) -> &'static str {
    BINOP_LABELS.iter().find(|(k, _, _, _)| *k == op).map_or("=", |e| e.1)
}

fn rust_op(op: BinOp) -> &'static str {
    BINOP_LABELS.iter().find(|(k, _, _, _)| *k == op).map_or("==", |e| e.2)
}

fn py_op(op: BinOp) -> &'static str {
    BINOP_LABELS.iter().find(|(k, _, _, _)| *k == op).map_or("==", |e| e.3)
}

fn eval_bin(
    op: BinOp,
    lhs: &FormalExpr,
    rhs: &FormalExpr,
    state: &BTreeMap<String, Value>,
) -> Result<Value, FormalError> {
    if matches!(op, BinOp::And | BinOp::Or | BinOp::Implies | BinOp::Eq | BinOp::Ne) {
        return eval_logic_or_eq(op, lhs, rhs, state);
    }
    let l = as_i64(&eval_formal_expr(lhs, state)?)?;
    let r = as_i64(&eval_formal_expr(rhs, state)?)?;
    match op {
        BinOp::Add => Ok(Value::Number((l + r).into())),
        BinOp::Sub => Ok(Value::Number((l - r).into())),
        BinOp::Mul => Ok(Value::Number((l * r).into())),
        BinOp::Lt => Ok(Value::Bool(l < r)),
        BinOp::Le => Ok(Value::Bool(l <= r)),
        BinOp::Gt => Ok(Value::Bool(l > r)),
        BinOp::Ge => Ok(Value::Bool(l >= r)),
        _ => Ok(Value::Bool(false)),
    }
}

fn eval_logic_or_eq(
    op: BinOp,
    lhs: &FormalExpr,
    rhs: &FormalExpr,
    state: &BTreeMap<String, Value>,
) -> Result<Value, FormalError> {
    match op {
        BinOp::Eq => Ok(Value::Bool(eval_formal_expr(lhs, state)? == eval_formal_expr(rhs, state)?)),
        BinOp::Ne => Ok(Value::Bool(eval_formal_expr(lhs, state)? != eval_formal_expr(rhs, state)?)),
        BinOp::And => Ok(Value::Bool(
            as_bool(&eval_formal_expr(lhs, state)?)? && as_bool(&eval_formal_expr(rhs, state)?)?,
        )),
        BinOp::Or => Ok(Value::Bool(
            as_bool(&eval_formal_expr(lhs, state)?)? || as_bool(&eval_formal_expr(rhs, state)?)?,
        )),
        _ => Ok(Value::Bool(
            !as_bool(&eval_formal_expr(lhs, state)?)? || as_bool(&eval_formal_expr(rhs, state)?)?,
        )),
    }
}

fn as_bool(v: &Value) -> Result<bool, FormalError> {
    v.as_bool()
        .ok_or_else(|| FormalError::Eval(format!("expected bool, got {v}")))
}

fn as_i64(v: &Value) -> Result<i64, FormalError> {
    v.as_i64()
        .ok_or_else(|| FormalError::Eval(format!("expected integer, got {v}")))
}
