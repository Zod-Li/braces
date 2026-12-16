use crate::FormalError;

use super::{BinOp, FormalExpr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Tok {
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

pub(super) struct Parser<'a> {
    toks: Vec<Tok>,
    pos: usize,
    raw: &'a str,
}

impl<'a> Parser<'a> {
    pub(super) const fn new(toks: Vec<Tok>, raw: &'a str) -> Self {
        Self { toks, pos: 0, raw }
    }

    pub(super) const fn is_at_end(&self) -> bool {
        self.pos >= self.toks.len()
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned()?;
        self.pos += 1;
        Some(t)
    }

    pub(super) fn parse_implies(&mut self) -> Result<FormalExpr, FormalError> {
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

pub(super) fn tokenize(raw: &str) -> Result<Vec<Tok>, FormalError> {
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

fn lex_string(
    chars: &[char],
    start: usize,
    quote: char,
    raw: &str,
) -> Result<(String, usize), FormalError> {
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
    let val = buf
        .parse::<i64>()
        .map_err(|_| FormalError::ParseExpr(raw.to_string()))?;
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
