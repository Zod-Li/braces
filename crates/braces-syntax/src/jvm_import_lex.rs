//! Canonical comment-stripping, backtick-aware JVM (`Java` & `Kotlin`) import clause lexer.

use crate::BracesLang;

/// Structured representation of a parsed Java or Kotlin import clause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedJvmImport {
    pub segments: Vec<String>,
    pub alias: Option<String>,
    pub is_static: bool,
}

/// Parses a raw Java or Kotlin import statement into normalized segments, optional `as` alias,
/// and `is_static` flag, stripping line/nested-block comments and unquoting Kotlin backticks.
#[must_use]
pub fn parse_jvm_import_clause(
    raw: &str,
    lang: BracesLang,
    is_static_ast: bool,
) -> ParsedJvmImport {
    let nested = lang == BracesLang::Kotlin;
    let normalized = strip_jvm_comments_and_normalize_ws(raw, nested);
    let trimmed = normalized.trim().trim_end_matches(';').trim();
    let after_import = strip_leading_keyword(trimmed, "import").unwrap_or(trimmed);
    let (body, is_static) = if lang == BracesLang::Java {
        match strip_leading_keyword(after_import, "static") {
            Some(rest) => (rest, true),
            None => (after_import, is_static_ast),
        }
    } else {
        (after_import, false)
    };
    let (target, alias_opt) = split_unquoted_as_alias(body);
    let segments = split_unquoted_dots(target);
    let alias = alias_opt
        .map(unquote_backtick_ident)
        .filter(|s| !s.is_empty());
    ParsedJvmImport {
        segments,
        alias,
        is_static,
    }
}

fn strip_leading_keyword<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(kw)?;
    rest.chars()
        .next()
        .is_some_and(char::is_whitespace)
        .then(|| rest.trim_start())
}

fn strip_jvm_comments_and_normalize_ws(raw: &str, nested: bool) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut in_backtick = false;
    while i < bytes.len() {
        if in_backtick {
            i = push_backtick_char(raw, i, &mut in_backtick, &mut out);
            continue;
        }
        if bytes[i] == b'`' {
            in_backtick = true;
            out.push('`');
            i += 1;
        } else if bytes[i..].starts_with(b"//") {
            i = skip_line_comment(bytes, i + 2);
            push_single_space(&mut out);
        } else if bytes[i..].starts_with(b"/*") {
            i = skip_block_comment(bytes, i + 2, nested);
            push_single_space(&mut out);
        } else if bytes[i].is_ascii_whitespace() {
            i += 1;
            push_single_space(&mut out);
        } else {
            let ch = raw[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn push_backtick_char(raw: &str, i: usize, in_backtick: &mut bool, out: &mut String) -> usize {
    let ch = raw[i..].chars().next().unwrap_or('`');
    if ch == '`' {
        *in_backtick = false;
    }
    out.push(ch);
    i + ch.len_utf8()
}

fn push_single_space(out: &mut String) {
    if !out.ends_with(' ') {
        out.push(' ');
    }
}

fn skip_line_comment(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

fn skip_block_comment(bytes: &[u8], mut i: usize, nested: bool) -> usize {
    let mut depth = 1usize;
    while i + 1 < bytes.len() {
        if nested && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            depth += 1;
            i += 2;
        } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
            depth -= 1;
            i += 2;
            if depth == 0 {
                return i;
            }
        } else {
            i += 1;
        }
    }
    bytes.len()
}

fn split_unquoted_as_alias(body: &str) -> (&str, Option<&str>) {
    let bytes = body.as_bytes();
    let mut i = 0usize;
    let mut in_backtick = false;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            in_backtick = !in_backtick;
            i += 1;
            continue;
        }
        if !in_backtick
            && bytes[i..].starts_with(b" as ")
            && let Some(rhs) = Some(body[i + 4..].trim()).filter(|s| !s.is_empty())
        {
            return (body[..i].trim(), Some(rhs));
        }
        i += 1;
    }
    (body.trim(), None)
}

fn split_unquoted_dots(target: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut in_backtick = false;
    for (idx, ch) in target.char_indices() {
        if ch == '`' {
            in_backtick = !in_backtick;
        } else if ch == '.' && !in_backtick {
            let seg = unquote_backtick_ident(&target[start..idx]);
            if !seg.is_empty() {
                out.push(seg);
            }
            start = idx + 1;
        }
    }
    let tail = unquote_backtick_ident(&target[start..]);
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn unquote_backtick_ident(raw: &str) -> String {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix('`')
        .and_then(|s| s.strip_suffix('`'))
        .unwrap_or(trimmed)
        .trim()
        .to_string()
}
