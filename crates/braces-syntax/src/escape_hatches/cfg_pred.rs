pub(super) use crate::rust_lex::peel_rust_attr_body;

/// Fail-closed recursive-descent Kleene 3-valued evaluator for Rust `#[cfg(...)]` attributes.
///
/// Returns `true` ONLY when the attribute is a valid `#[cfg(...)]` predicate that is provably
/// `false` whenever `test = false` (for every possible assignment of all other cfg flags/features)
/// AND satisfiable when `test = true`.
#[must_use]
pub fn rust_attr_is_cfg_test(raw: &str) -> bool {
    let Some((_, body)) = peel_rust_attr_body(raw) else {
        return false;
    };
    let Some(tokens) = tokenize_cfg(&body) else {
        return false;
    };
    let mut parser = CfgParser { tokens: &tokens, pos: 0 };
    if !parser.eat_ident("cfg") || !parser.eat(&CfgTok::LParen) {
        return false;
    }
    let Some(expr) = parser.parse_expr() else {
        return false;
    };
    let _ = parser.eat(&CfgTok::Comma);
    if !parser.eat(&CfgTok::RParen) || parser.pos != parser.tokens.len() {
        return false;
    }
    eval_cfg(&expr, false) == ThreeVal::MustFalse && eval_cfg(&expr, true) != ThreeVal::MustFalse
}

#[derive(Debug, PartialEq, Eq)]
enum CfgTok {
    Ident(String),
    StringLit,
    LParen,
    RParen,
    Comma,
    Eq,
}

enum CfgExpr {
    Flag(String),
    KeyValue,
    Not(Box<CfgExpr>),
    All(Vec<CfgExpr>),
    Any(Vec<CfgExpr>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ThreeVal {
    MustTrue,
    MustFalse,
    Unknown,
}

fn eval_cfg(expr: &CfgExpr, test_val: bool) -> ThreeVal {
    match expr {
        CfgExpr::Flag(name) => eval_flag(name, test_val),
        CfgExpr::KeyValue => ThreeVal::Unknown,
        CfgExpr::Not(inner) => invert_three_val(eval_cfg(inner, test_val)),
        CfgExpr::All(items) => eval_all(items, test_val),
        CfgExpr::Any(items) => eval_any(items, test_val),
    }
}

fn eval_flag(name: &str, test_val: bool) -> ThreeVal {
    if name == "true" || (name == "test" && test_val) {
        ThreeVal::MustTrue
    } else if name == "false" || name == "test" {
        ThreeVal::MustFalse
    } else {
        ThreeVal::Unknown
    }
}

const fn invert_three_val(val: ThreeVal) -> ThreeVal {
    match val {
        ThreeVal::MustTrue => ThreeVal::MustFalse,
        ThreeVal::MustFalse => ThreeVal::MustTrue,
        ThreeVal::Unknown => ThreeVal::Unknown,
    }
}

fn eval_all(items: &[CfgExpr], test_val: bool) -> ThreeVal {
    let mut has_unknown = false;
    for item in items {
        match eval_cfg(item, test_val) {
            ThreeVal::MustFalse => return ThreeVal::MustFalse,
            ThreeVal::Unknown => has_unknown = true,
            ThreeVal::MustTrue => {}
        }
    }
    if has_unknown { ThreeVal::Unknown } else { ThreeVal::MustTrue }
}

fn eval_any(items: &[CfgExpr], test_val: bool) -> ThreeVal {
    let mut has_unknown = false;
    for item in items {
        match eval_cfg(item, test_val) {
            ThreeVal::MustTrue => return ThreeVal::MustTrue,
            ThreeVal::Unknown => has_unknown = true,
            ThreeVal::MustFalse => {}
        }
    }
    if has_unknown { ThreeVal::Unknown } else { ThreeVal::MustFalse }
}

struct CfgParser<'a> {
    tokens: &'a [CfgTok],
    pos: usize,
}

impl CfgParser<'_> {
    fn peek(&self) -> Option<&CfgTok> {
        self.tokens.get(self.pos)
    }

    fn eat(&mut self, expected: &CfgTok) -> bool {
        if self.peek() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn eat_ident(&mut self, expected: &str) -> bool {
        if let Some(CfgTok::Ident(name)) = self.peek()
            && name == expected
        {
            self.pos += 1;
            return true;
        }
        false
    }

    fn parse_expr(&mut self) -> Option<CfgExpr> {
        let CfgTok::Ident(name) = self.peek()? else {
            return None;
        };
        let name = name.clone();
        self.pos += 1;
        if self.eat(&CfgTok::LParen) {
            return self.parse_call_expr(&name);
        }
        if self.eat(&CfgTok::Eq) {
            return self.eat(&CfgTok::StringLit).then_some(CfgExpr::KeyValue);
        }
        Some(CfgExpr::Flag(name))
    }

    fn parse_call_expr(&mut self, name: &str) -> Option<CfgExpr> {
        if name == "not" {
            let inner = self.parse_expr()?;
            let _ = self.eat(&CfgTok::Comma);
            return self.eat(&CfgTok::RParen).then(|| CfgExpr::Not(Box::new(inner)));
        }
        if !matches!(name, "all" | "any") {
            return None;
        }
        let mut items = Vec::new();
        while self.peek() != Some(&CfgTok::RParen) {
            items.push(self.parse_expr()?);
            if !self.eat(&CfgTok::Comma) {
                break;
            }
        }
        if !self.eat(&CfgTok::RParen) {
            return None;
        }
        Some(if name == "all" { CfgExpr::All(items) } else { CfgExpr::Any(items) })
    }
}

fn tokenize_cfg(body: &str) -> Option<Vec<CfgTok>> {
    let bytes = body.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        i = skip_ws_and_comments(bytes, i)?;
        if i >= bytes.len() {
            break;
        }
        i = scan_one_token(body, bytes, i, &mut out)?;
    }
    Some(out)
}

fn scan_one_token(body: &str, bytes: &[u8], i: usize, out: &mut Vec<CfgTok>) -> Option<usize> {
    if let Some(punct) = match_punct_token(bytes[i]) {
        out.push(punct);
        return Some(i + 1);
    }
    if bytes[i] == b'"' {
        out.push(CfgTok::StringLit);
        return scan_quoted_string(bytes, i);
    }
    if bytes[i] == b'r' && is_raw_string_start(bytes, i) {
        out.push(CfgTok::StringLit);
        return scan_raw_string(bytes, i);
    }
    scan_ident_token(body, bytes, i, out)
}

const fn match_punct_token(b: u8) -> Option<CfgTok> {
    match b {
        b'(' => Some(CfgTok::LParen),
        b')' => Some(CfgTok::RParen),
        b',' => Some(CfgTok::Comma),
        b'=' => Some(CfgTok::Eq),
        _ => None,
    }
}

fn scan_ident_token(body: &str, bytes: &[u8], i: usize, out: &mut Vec<CfgTok>) -> Option<usize> {
    if !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
        return None;
    }
    let mut end = i + 1;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
    }
    out.push(CfgTok::Ident(body[i..end].to_string()));
    Some(end)
}

fn skip_ws_and_comments(bytes: &[u8], mut i: usize) -> Option<usize> {
    loop {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let pair = (bytes.get(i).copied(), bytes.get(i + 1).copied());
        match pair {
            (Some(b'/'), Some(b'/')) => i = skip_line_comment(bytes, i + 2),
            (Some(b'/'), Some(b'*')) => i = skip_block_comment(bytes, i + 2)?,
            _ => return Some(i),
        }
    }
}

fn skip_line_comment(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

fn skip_block_comment(bytes: &[u8], mut i: usize) -> Option<usize> {
    let mut depth = 1usize;
    while i + 1 < bytes.len() && depth > 0 {
        if bytes[i] == b'/' && bytes[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
            depth -= 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    (depth == 0).then_some(i)
}

fn scan_quoted_string(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

fn is_raw_string_start(bytes: &[u8], i: usize) -> bool {
    let mut j = i + 1;
    while j < bytes.len() && bytes[j] == b'#' {
        j += 1;
    }
    bytes.get(j) == Some(&b'"')
}

fn scan_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    let mut hashes = 0usize;
    let mut i = start + 1;
    while i < bytes.len() && bytes[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    if bytes.get(i) != Some(&b'"') {
        return None;
    }
    i += 1;
    while i < bytes.len() {
        if bytes[i] == b'"'
            && i + hashes < bytes.len()
            && bytes[i + 1..=i + hashes].iter().all(|&b| b == b'#')
        {
            return Some(i + 1 + hashes);
        }
        i += 1;
    }
    None
}
