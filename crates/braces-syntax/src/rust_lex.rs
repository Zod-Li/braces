//! Lexical helpers for stripping nested Rust comments without corrupting string/char literals.

/// Strips Rust comments and peels `# [ ... ]` or `# ! [ ... ]` with arbitrary whitespace,
/// returning `(is_inner, trimmed_body)`.
#[must_use]
pub fn peel_rust_attr_body(raw: &str) -> Option<(bool, String)> {
    let comment_free = strip_rust_comments(raw);
    let after_hash = comment_free.trim().strip_prefix('#')?.trim_start();
    let (is_inner, after_bang) = match after_hash.strip_prefix('!') {
        Some(rest) => (true, rest.trim_start()),
        None => (false, after_hash),
    };
    let inner = after_bang.strip_prefix('[')?.strip_suffix(']')?.trim();
    Some((is_inner, inner.to_string()))
}

/// Strips Rust `//` line comments and nested `/* ... */` block comments while preserving
/// normal strings, raw strings (`r#"..."#`), char literals, and lifetimes verbatim.
#[must_use]
pub fn strip_rust_comments(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut chunk_start = 0usize;

    while i < bytes.len() {
        if let Some(next_i) = skip_rust_literal(raw, bytes, i) {
            i = next_i;
            continue;
        }
        if let Some((next_i, sep)) = match_rust_comment(bytes, i) {
            out.push_str(&raw[chunk_start..i]);
            out.push(sep);
            i = next_i;
            chunk_start = i;
            continue;
        }
        i += 1;
    }
    out.push_str(&raw[chunk_start..]);
    out
}

/// Finds the matching closing `]` for a string starting with `[`, skipping Rust normal,
/// raw (`r#"..."#`), byte/C string, and character literals.
#[must_use]
pub(crate) fn find_rust_matching_bracket(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next_i) = skip_rust_literal(s, bytes, i) {
            i = next_i;
            continue;
        }
        match bytes[i] {
            b'[' => depth += 1,
            b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Splits a comma-delimited Rust attribute meta argument list at delimiter depth 0,
/// skipping Rust normal strings, raw strings (`r#"..."#`), byte/C strings, and char literals.
#[must_use]
pub fn split_rust_meta_args(body: &str) -> Vec<&str> {
    let bytes = body.as_bytes();
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next_i) = skip_rust_literal(body, bytes, i) {
            i = next_i;
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                let seg = body[start..i].trim();
                if !seg.is_empty() {
                    out.push(seg);
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let tail = body[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn skip_rust_literal(raw: &str, bytes: &[u8], i: usize) -> Option<usize> {
    match bytes[i] {
        b'"' => Some(skip_quoted(bytes, i)),
        b'\'' => Some(skip_char_or_lifetime(raw, bytes, i)),
        b'r' if is_raw_string_start(bytes, i) => Some(skip_raw_string(bytes, i)),
        b'b' | b'c' => skip_prefixed_rust_literal(raw, bytes, i),
        _ => None,
    }
}

fn skip_prefixed_rust_literal(raw: &str, bytes: &[u8], i: usize) -> Option<usize> {
    let prev_is_ident = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
    if prev_is_ident {
        return None;
    }
    match bytes.get(i + 1).copied() {
        Some(b'"') => Some(skip_quoted(bytes, i + 1)),
        Some(b'\'') if bytes[i] == b'b' => Some(skip_char_or_lifetime(raw, bytes, i + 1)),
        Some(b'r') if is_raw_string_start(bytes, i + 1) => Some(skip_raw_string(bytes, i + 1)),
        _ => None,
    }
}

fn match_rust_comment(bytes: &[u8], i: usize) -> Option<(usize, char)> {
    if bytes[i] != b'/' {
        return None;
    }
    match bytes.get(i + 1).copied() {
        Some(b'/') => Some((skip_line_comment(bytes, i + 2), '\n')),
        Some(b'*') => Some((skip_nested_block_comment(bytes, i + 2), ' ')),
        _ => None,
    }
}

fn skip_line_comment(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    if i < bytes.len() { i + 1 } else { i }
}

fn skip_nested_block_comment(bytes: &[u8], mut i: usize) -> usize {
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
    if depth == 0 { i } else { bytes.len() }
}

fn skip_quoted(bytes: &[u8], start: usize) -> usize {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn skip_char_or_lifetime(raw: &str, bytes: &[u8], start: usize) -> usize {
    let next_idx = start + 1;
    if bytes.get(next_idx) == Some(&b'\\') {
        let mut i = next_idx + 2;
        while i < bytes.len() && bytes[i] != b'\'' {
            i += 1;
        }
        return (i + 1).min(bytes.len());
    }
    if let Some(ch) = raw[next_idx..].chars().next() {
        let after = next_idx + ch.len_utf8();
        if bytes.get(after) == Some(&b'\'') {
            return after + 1;
        }
    }
    next_idx
}

fn is_raw_string_start(bytes: &[u8], i: usize) -> bool {
    let mut j = i + 1;
    while j < bytes.len() && bytes[j] == b'#' {
        j += 1;
    }
    bytes.get(j) == Some(&b'"')
}

fn skip_raw_string(bytes: &[u8], start: usize) -> usize {
    let mut hashes = 0usize;
    let mut i = start + 1;
    while i < bytes.len() && bytes[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    if bytes.get(i) != Some(&b'"') {
        return start + 1;
    }
    i += 1;
    while i < bytes.len() {
        if bytes[i] == b'"'
            && i + hashes < bytes.len()
            && bytes[i + 1..=i + hashes].iter().all(|&b| b == b'#')
        {
            return i + 1 + hashes;
        }
        i += 1;
    }
    bytes.len()
}
