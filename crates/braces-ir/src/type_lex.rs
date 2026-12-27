//! Pure quote- and arrow-aware lexical helpers for polyglot type expressions.

pub(crate) fn split_top_level_args(s: &str, delim: u8) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut idx = 0usize;
    while idx < bytes.len() {
        if let Some(next) = skip_type_literal_quote(bytes, idx) {
            idx = next;
            continue;
        }
        if bytes[idx] == delim && depth == 0 {
            let seg = s.get(start..idx).map_or("", str::trim);
            if !seg.is_empty() {
                out.push(seg);
            }
            start = idx + 1;
            idx += 1;
            continue;
        }
        depth = step_nesting_depth(bytes, idx, depth);
        idx += 1;
    }
    let tail = s.get(start..).map_or("", str::trim);
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

pub(crate) fn skip_type_literal_quote(bytes: &[u8], start: usize) -> Option<usize> {
    let quote = bytes[start];
    if !matches!(quote, b'"' | b'`' | b'\'') || is_rust_ref_lifetime(bytes, start, quote) {
        return None;
    }
    let mut i = start + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if b == quote {
            return (!is_followed_by_ident_char(bytes, i, quote)).then_some(i + 1);
        }
        if quote == b'\'' && matches!(b, b'\n' | b'\r') {
            return None;
        }
        i += 1;
    }
    (quote != b'\'').then_some(bytes.len())
}

fn is_rust_ref_lifetime(bytes: &[u8], start: usize, quote: u8) -> bool {
    quote == b'\'' && start > 0 && bytes[start - 1] == b'&'
}

fn is_followed_by_ident_char(bytes: &[u8], close_idx: usize, quote: u8) -> bool {
    quote == b'\''
        && bytes
            .get(close_idx + 1)
            .is_some_and(|n| n.is_ascii_alphanumeric() || *n == b'_')
}

pub(crate) fn step_nesting_depth(bytes: &[u8], idx: usize, depth: usize) -> usize {
    let b = bytes[idx];
    if b == b'<' && bytes.get(idx + 1) == Some(&b'-') {
        return depth;
    }
    if b == b'>' && idx > 0 && matches!(bytes[idx - 1], b'-' | b'=') {
        return depth;
    }
    match b {
        b'(' | b'<' | b'[' | b'{' => depth + 1,
        b')' | b'>' | b']' | b'}' => depth.saturating_sub(1),
        _ => depth,
    }
}
