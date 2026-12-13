use std::collections::BTreeMap;

use serde_json::Value;

use crate::FormalError;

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

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Int(i64),
    Bool(bool),
    Str(String),
    Ident(String),
    Plus,
    Minus,
    Star,
    Bang,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Implies,
    In,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
}

/// Parses a declarative invariant or transition expression string into [`FormalExpr`].
pub fn parse_formal_expr(raw: &str) -> Result<FormalExpr, FormalError> {
    let toks = tokenize(raw)?;
    if toks.is_empty() {
        return Err(FormalError::ParseExpr(raw.to_string()));
    }
    let mut parser = Parser { toks, pos: 0, raw };
    let expr = parser.parse_implies()?;
    if parser.pos < parser.toks.len() {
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
        FormalExpr::Neg(inner) => Ok(Value::Number((-as_i64(&eval_formal_expr(inner, state)?)?).into())),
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
        FormalExpr::Bin(op, l, r) => format!("({} {} {})", render_tla_expr(l), tla_op(*op), render_tla_expr(r)),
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
                .map(|it| format!("java.util.Objects.equals({lv}, {})", render_java_expr(it, state_prefix)))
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
        BinOp::And => Ok(Value::Bool(as_bool(&eval_formal_expr(lhs, state)?)? && as_bool(&eval_formal_expr(rhs, state)?)?)),
        BinOp::Or => Ok(Value::Bool(as_bool(&eval_formal_expr(lhs, state)?)? || as_bool(&eval_formal_expr(rhs, state)?)?)),
        _ => Ok(Value::Bool(!as_bool(&eval_formal_expr(lhs, state)?)? || as_bool(&eval_formal_expr(rhs, state)?)?)),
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

struct Parser<'a> {
    toks: Vec<Tok>,
    pos: usize,
    raw: &'a str,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned()?;
        self.pos += 1;
        Some(t)
    }

    fn parse_implies(&mut self) -> Result<FormalExpr, FormalError> {
        let mut lhs = self.parse_or()?;
        while self.peek() == Some(&Tok::Implies) {
            self.pos += 1;
            let rhs = self.parse_implies()?;
            lhs = FormalExpr::Bin(BinOp::Implies, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_or(&mut self) -> Result<FormalExpr, FormalError> {
        let mut lhs = self.parse_and()?;
        while self.peek() == Some(&Tok::Or) {
            self.pos += 1;
            let rhs = self.parse_and()?;
            lhs = FormalExpr::Bin(BinOp::Or, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<FormalExpr, FormalError> {
        let mut lhs = self.parse_cmp()?;
        while self.peek() == Some(&Tok::And) {
            self.pos += 1;
            let rhs = self.parse_cmp()?;
            lhs = FormalExpr::Bin(BinOp::And, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_cmp(&mut self) -> Result<FormalExpr, FormalError> {
        let lhs = self.parse_add()?;
        let op = match self.peek() {
            Some(Tok::Eq) => Some(BinOp::Eq),
            Some(Tok::Ne) => Some(BinOp::Ne),
            Some(Tok::Lt) => Some(BinOp::Lt),
            Some(Tok::Le) => Some(BinOp::Le),
            Some(Tok::Gt) => Some(BinOp::Gt),
            Some(Tok::Ge) => Some(BinOp::Ge),
            Some(Tok::In) => {
                self.pos += 1;
                return self.parse_in_list(lhs);
            }
            _ => None,
        };
        if let Some(op) = op {
            self.pos += 1;
            let rhs = self.parse_add()?;
            return Ok(FormalExpr::Bin(op, Box::new(lhs), Box::new(rhs)));
        }
        Ok(lhs)
    }

    fn parse_in_list(&mut self, lhs: FormalExpr) -> Result<FormalExpr, FormalError> {
        if self.next() != Some(Tok::LBracket) {
            return Err(FormalError::ParseExpr(self.raw.to_string()));
        }
        let mut items = Vec::new();
        while self.peek() != Some(&Tok::RBracket) {
            items.push(self.parse_add()?);
            if self.peek() == Some(&Tok::Comma) {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.next() != Some(Tok::RBracket) {
            return Err(FormalError::ParseExpr(self.raw.to_string()));
        }
        Ok(FormalExpr::InList(Box::new(lhs), items))
    }

    fn parse_add(&mut self) -> Result<FormalExpr, FormalError> {
        let mut lhs = self.parse_mul()?;
        while let Some(op) = match self.peek() {
            Some(Tok::Plus) => Some(BinOp::Add),
            Some(Tok::Minus) => Some(BinOp::Sub),
            _ => None,
        } {
            self.pos += 1;
            let rhs = self.parse_mul()?;
            lhs = FormalExpr::Bin(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<FormalExpr, FormalError> {
        let mut lhs = self.parse_unary()?;
        while self.peek() == Some(&Tok::Star) {
            self.pos += 1;
            let rhs = self.parse_unary()?;
            lhs = FormalExpr::Bin(BinOp::Mul, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<FormalExpr, FormalError> {
        match self.peek() {
            Some(Tok::Bang) => {
                self.pos += 1;
                Ok(FormalExpr::Not(Box::new(self.parse_unary()?)))
            }
            Some(Tok::Minus) => {
                self.pos += 1;
                Ok(FormalExpr::Neg(Box::new(self.parse_unary()?)))
            }
            _ => self.parse_atom(),
        }
    }

    fn parse_atom(&mut self) -> Result<FormalExpr, FormalError> {
        match self.next() {
            Some(Tok::Int(v)) => Ok(FormalExpr::Int(v)),
            Some(Tok::Bool(b)) => Ok(FormalExpr::Bool(b)),
            Some(Tok::Str(s)) => Ok(FormalExpr::Str(s)),
            Some(Tok::Ident(s)) => Ok(FormalExpr::Ident(s)),
            Some(Tok::LParen) => {
                let inner = self.parse_implies()?;
                if self.next() != Some(Tok::RParen) {
                    return Err(FormalError::ParseExpr(self.raw.to_string()));
                }
                Ok(inner)
            }
            _ => Err(FormalError::ParseExpr(self.raw.to_string())),
        }
    }
}

fn tokenize(raw: &str) -> Result<Vec<Tok>, FormalError> {
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;
    let mut toks = Vec::new();
    while i < chars.len() {
        if chars[i].is_whitespace() {
            i += 1;
            continue;
        }
        let (tok, next_i) = next_token(&chars, i, raw)?;
        toks.push(tok);
        i = next_i;
    }
    Ok(toks)
}

fn next_token(chars: &[char], i: usize, raw: &str) -> Result<(Tok, usize), FormalError> {
    let c = chars[i];
    if let Some((tok, step)) = lex_two_char(chars, i) {
        return Ok((tok, i + step));
    }
    if let Some(tok) = lex_single_char(c) {
        return Ok((tok, i + 1));
    }
    if c == '\'' || c == '"' {
        let (s, next_i) = lex_string(chars, i, c, raw)?;
        return Ok((Tok::Str(s), next_i));
    }
    if c.is_ascii_digit() {
        let (n, next_i) = lex_int(chars, i, raw)?;
        return Ok((Tok::Int(n), next_i));
    }
    if c.is_ascii_alphabetic() || c == '_' {
        return Ok(lex_word(chars, i));
    }
    Err(FormalError::ParseExpr(raw.to_string()))
}

fn lex_two_char(chars: &[char], i: usize) -> Option<(Tok, usize)> {
    let two = (chars.get(i).copied()?, chars.get(i + 1).copied()?);
    let table: &[((char, char), Tok)] = &[
        (('=', '>'), Tok::Implies),
        (('=', '='), Tok::Eq),
        (('!', '='), Tok::Ne),
        (('<', '='), Tok::Le),
        (('>', '='), Tok::Ge),
        (('&', '&'), Tok::And),
        (('|', '|'), Tok::Or),
    ];
    table.iter().find(|(k, _)| *k == two).map(|(_, tok)| (tok.clone(), 2))
}

fn lex_single_char(c: char) -> Option<Tok> {
    let table: &[(char, Tok)] = &[
        ('+', Tok::Plus),
        ('-', Tok::Minus),
        ('*', Tok::Star),
        ('!', Tok::Bang),
        ('<', Tok::Lt),
        ('>', Tok::Gt),
        ('(', Tok::LParen),
        (')', Tok::RParen),
        ('[', Tok::LBracket),
        (']', Tok::RBracket),
        (',', Tok::Comma),
    ];
    table.iter().find(|(k, _)| *k == c).map(|(_, tok)| tok.clone())
}

fn lex_string(chars: &[char], start: usize, quote: char, raw: &str) -> Result<(String, usize), FormalError> {
    let mut i = start + 1;
    let mut s = String::new();
    while i < chars.len() {
        if chars[i] == quote {
            return Ok((s, i + 1));
        }
        s.push(chars[i]);
        i += 1;
    }
    Err(FormalError::ParseExpr(raw.to_string()))
}

fn lex_int(chars: &[char], start: usize, raw: &str) -> Result<(i64, usize), FormalError> {
    let mut i = start;
    let mut buf = String::new();
    while i < chars.len() && chars[i].is_ascii_digit() {
        buf.push(chars[i]);
        i += 1;
    }
    let val = buf.parse::<i64>().map_err(|_| FormalError::ParseExpr(raw.to_string()))?;
    Ok((val, i))
}

const WORD_KEYWORDS: &[(&str, Tok)] = &[
    ("true", Tok::Bool(true)),
    ("false", Tok::Bool(false)),
    ("and", Tok::And),
    ("or", Tok::Or),
    ("not", Tok::Bang),
    ("in", Tok::In),
];

fn lex_word(chars: &[char], start: usize) -> (Tok, usize) {
    let mut i = start;
    let mut buf = String::new();
    while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
        buf.push(chars[i]);
        i += 1;
    }
    let lower = buf.to_ascii_lowercase();
    let tok = WORD_KEYWORDS
        .iter()
        .find(|(k, _)| *k == lower)
        .map_or(Tok::Ident(buf), |(_, t)| t.clone());
    (tok, i)
}
