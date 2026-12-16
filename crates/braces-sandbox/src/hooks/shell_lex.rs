use std::collections::BTreeMap;

use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_syntax::BracesLang;

/// Decoded representation of a single Bash command word or redirection target.
#[derive(Debug, Clone)]
pub(super) struct BashWord {
    pub decoded: String,
    pub has_dynamic: bool,
    pub has_unquoted_brace: bool,
}

/// Decodes a `tree-sitter-bash` word/expression AST node using known local variables.
pub(super) fn decode_bash_word_node(
    node: &Node<'_, StrDoc<BracesLang>>,
    vars: &BTreeMap<String, String>,
) -> BashWord {
    let raw = node.text();
    let mut ansi_tainted = false;
    let mut has_unquoted_brace = false;
    let decoded = decode_word_stateful(&raw, vars, &mut ansi_tainted, &mut has_unquoted_brace);
    let has_dynamic = ansi_tainted || node_has_unresolved_dynamic(node, vars);
    BashWord {
        decoded,
        has_dynamic,
        has_unquoted_brace,
    }
}

/// Decodes a POSIX shell word, stripping single/double/ANSI-C/translated quotes and unescaping backslashes.
pub(super) fn decode_shell_word(raw: &str) -> String {
    let mut ansi_tainted = false;
    let mut brace = false;
    decode_word_stateful(raw, &BTreeMap::new(), &mut ansi_tainted, &mut brace)
}

struct WordDecodeState<'a> {
    vars: &'a BTreeMap<String, String>,
    out: String,
    ansi_tainted: bool,
    has_unquoted_brace: bool,
}

fn decode_word_stateful(
    raw: &str,
    vars: &BTreeMap<String, String>,
    ansi_tainted: &mut bool,
    has_unquoted_brace: &mut bool,
) -> String {
    let chars: Vec<char> = raw.trim().chars().collect();
    let mut st = WordDecodeState {
        vars,
        out: String::with_capacity(chars.len()),
        ansi_tainted: false,
        has_unquoted_brace: false,
    };
    let mut i = 0;
    while i < chars.len() {
        i = step_unquote_word(&chars, i, &mut st);
    }
    *ansi_tainted = st.ansi_tainted;
    *has_unquoted_brace = st.has_unquoted_brace;
    st.out
}

/// Decodes C/POSIX backslash escapes (`\n`, `\t`, `\0`, `\xHH`, `\NNN`, `\uHHHH`) as used by
/// `printf` and `echo -e`, returning `(decoded, tainted)`.
pub(super) fn decode_c_escapes(raw: &str) -> (String, bool) {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(chars.len());
    let mut tainted = false;
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            i = decode_ansi_c_escape(&chars, i + 1, &mut out, &mut tainted);
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    (out, tainted)
}

fn step_unquote_word(chars: &[char], i: usize, st: &mut WordDecodeState<'_>) -> usize {
    let ch = chars[i];
    if ch == '\'' {
        return consume_squote_word(chars, i + 1, &mut st.out);
    }
    if ch == '"' {
        return consume_dquote_word(chars, i + 1, st.vars, &mut st.out);
    }
    if ch == '$'
        && let Some(next_i) = step_dollar_word(chars, i, st)
    {
        return next_i;
    }
    if ch == '\\' && i + 1 < chars.len() {
        if chars[i + 1] != '\n' {
            st.out.push(chars[i + 1]);
        }
        return i + 2;
    }
    if ch == '{' {
        st.has_unquoted_brace = true;
    }
    st.out.push(ch);
    i + 1
}

fn step_dollar_word(chars: &[char], i: usize, st: &mut WordDecodeState<'_>) -> Option<usize> {
    match chars.get(i + 1) {
        Some(&'\'') => Some(consume_ansi_c_word(
            chars,
            i + 2,
            &mut st.out,
            &mut st.ansi_tainted,
        )),
        Some(&'"') => Some(consume_dquote_word(chars, i + 2, st.vars, &mut st.out)),
        _ => try_expand_var(chars, i, st.vars, &mut st.out),
    }
}

fn consume_squote_word(chars: &[char], mut i: usize, out: &mut String) -> usize {
    while i < chars.len() && chars[i] != '\'' {
        out.push(chars[i]);
        i += 1;
    }
    (i + 1).min(chars.len())
}

fn consume_ansi_c_word(
    chars: &[char],
    mut i: usize,
    out: &mut String,
    tainted: &mut bool,
) -> usize {
    while i < chars.len() && chars[i] != '\'' {
        if chars[i] == '\\' && i + 1 < chars.len() {
            i = decode_ansi_c_escape(chars, i + 1, out, tainted);
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    (i + 1).min(chars.len())
}

fn decode_ansi_c_escape(
    chars: &[char],
    idx: usize,
    out: &mut String,
    tainted: &mut bool,
) -> usize {
    let esc = chars[idx];
    if let Some(simple) = decode_ansi_c_simple_char(esc) {
        out.push(simple);
        return idx + 1;
    }
    match esc {
        'x' => decode_ansi_c_hex(chars, idx + 1, 2, out, tainted),
        'u' => decode_ansi_c_unicode(chars, idx + 1, 4, out, tainted),
        'U' => decode_ansi_c_unicode(chars, idx + 1, 8, out, tainted),
        '0'..='7' => decode_ansi_c_octal(chars, idx, out, tainted),
        'c' => decode_ansi_c_ctrl(chars, idx + 1, out, tainted),
        other => {
            out.push(other);
            idx + 1
        }
    }
}

const ANSI_C_SIMPLE_ESCAPES: &[(char, char)] = &[
    ('a', '\x07'),
    ('b', '\x08'),
    ('e', '\x1B'),
    ('E', '\x1B'),
    ('f', '\x0C'),
    ('n', '\n'),
    ('r', '\r'),
    ('t', '\t'),
    ('v', '\x0B'),
    ('\\', '\\'),
    ('\'', '\''),
    ('"', '"'),
    ('?', '?'),
];

fn decode_ansi_c_simple_char(esc: char) -> Option<char> {
    ANSI_C_SIMPLE_ESCAPES
        .iter()
        .find(|(k, _)| *k == esc)
        .map(|(_, v)| *v)
}

fn decode_ansi_c_hex(
    chars: &[char],
    start: usize,
    max_digits: usize,
    out: &mut String,
    tainted: &mut bool,
) -> usize {
    let (val, end) = read_radix_digits(chars, start, max_digits, 16);
    if end == start {
        *tainted = true;
        return start;
    }
    let byte = u8::try_from(val & 0xFF).unwrap_or(0);
    if byte > 0x7F {
        *tainted = true;
    } else {
        out.push(char::from(byte));
    }
    end
}

fn decode_ansi_c_unicode(
    chars: &[char],
    start: usize,
    max_digits: usize,
    out: &mut String,
    tainted: &mut bool,
) -> usize {
    let (val, end) = read_radix_digits(chars, start, max_digits, 16);
    if end == start {
        *tainted = true;
        return start;
    }
    match char::from_u32(val) {
        Some(ch) => out.push(ch),
        None => *tainted = true,
    }
    end
}

fn decode_ansi_c_octal(
    chars: &[char],
    start: usize,
    out: &mut String,
    tainted: &mut bool,
) -> usize {
    let (val, end) = read_radix_digits(chars, start, 3, 8);
    let byte = u8::try_from(val & 0xFF).unwrap_or(0);
    if byte > 0x7F {
        *tainted = true;
    } else {
        out.push(char::from(byte));
    }
    end
}

fn decode_ansi_c_ctrl(
    chars: &[char],
    start: usize,
    out: &mut String,
    tainted: &mut bool,
) -> usize {
    let Some(&ch) = chars.get(start) else {
        *tainted = true;
        return start;
    };
    if !ch.is_ascii() {
        *tainted = true;
        return start + 1;
    }
    out.push(char::from((ch as u8) & 0x1F));
    start + 1
}

fn read_radix_digits(chars: &[char], start: usize, max_digits: usize, radix: u32) -> (u32, usize) {
    let mut val = 0u32;
    let mut i = start;
    let limit = (start + max_digits).min(chars.len());
    while i < limit {
        let Some(d) = chars[i].to_digit(radix) else {
            break;
        };
        val = val.saturating_mul(radix).saturating_add(d);
        i += 1;
    }
    (val, i)
}

fn consume_dquote_word(
    chars: &[char],
    mut i: usize,
    vars: &BTreeMap<String, String>,
    out: &mut String,
) -> usize {
    while i < chars.len() && chars[i] != '"' {
        if chars[i] == '\\' && i + 1 < chars.len() {
            i = step_dquote_escape(chars, i, out);
            continue;
        }
        if chars[i] == '$'
            && let Some(next_i) = try_expand_var(chars, i, vars, out)
        {
            i = next_i;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    (i + 1).min(chars.len())
}

fn step_dquote_escape(chars: &[char], i: usize, out: &mut String) -> usize {
    let next = chars[i + 1];
    if matches!(next, '"' | '\\' | '$' | '`') {
        out.push(next);
        return i + 2;
    }
    if next == '\n' {
        return i + 2;
    }
    out.push('\\');
    i + 1
}

fn try_expand_var(
    chars: &[char],
    dollar_idx: usize,
    vars: &BTreeMap<String, String>,
    out: &mut String,
) -> Option<usize> {
    if chars.get(dollar_idx + 1) == Some(&'{') {
        return try_expand_braced_var(chars, dollar_idx, vars, out);
    }
    try_expand_bare_var(chars, dollar_idx, vars, out)
}

fn try_expand_braced_var(
    chars: &[char],
    dollar_idx: usize,
    vars: &BTreeMap<String, String>,
    out: &mut String,
) -> Option<usize> {
    let mut end = dollar_idx + 2;
    while end < chars.len() && chars[end] != '}' {
        end += 1;
    }
    if end >= chars.len() {
        return None;
    }
    let name: String = chars[dollar_idx + 2..end].iter().collect();
    let val = vars.get(&name)?;
    out.push_str(val);
    Some(end + 1)
}

fn try_expand_bare_var(
    chars: &[char],
    dollar_idx: usize,
    vars: &BTreeMap<String, String>,
    out: &mut String,
) -> Option<usize> {
    let start = dollar_idx + 1;
    let first = *chars.get(start)?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    let mut end = start + 1;
    while end < chars.len() && (chars[end].is_ascii_alphanumeric() || chars[end] == '_') {
        end += 1;
    }
    let name: String = chars[start..end].iter().collect();
    let val = vars.get(&name)?;
    out.push_str(val);
    Some(end)
}

fn node_has_unresolved_dynamic(
    node: &Node<'_, StrDoc<BracesLang>>,
    vars: &BTreeMap<String, String>,
) -> bool {
    let root_range = node.range();
    for desc in node.dfs() {
        let kind = desc.kind();
        if matches!(kind.as_ref(), "command_substitution" | "process_substitution")
            && !is_inside_raw_string(&desc, root_range.start)
        {
            return true;
        }
        if matches!(kind.as_ref(), "simple_expansion" | "expansion")
            && !is_inside_raw_string(&desc, root_range.start)
            && !is_resolved_var_expansion(&desc.text(), vars)
        {
            return true;
        }
    }
    false
}

fn is_inside_raw_string(node: &Node<'_, StrDoc<BracesLang>>, stop_start: usize) -> bool {
    let mut cur = node.parent();
    while let Some(p) = cur {
        if p.kind() == "raw_string" {
            return true;
        }
        if p.range().start < stop_start {
            break;
        }
        cur = p.parent();
    }
    false
}

fn is_resolved_var_expansion(raw_exp: &str, vars: &BTreeMap<String, String>) -> bool {
    let trimmed = raw_exp.trim();
    let Some(rest) = trimmed.strip_prefix('$') else {
        return false;
    };
    let ident = rest
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(rest);
    if ident.is_empty()
        || !ident
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return false;
    }
    vars.contains_key(ident)
}

/// Extracts outer and nested single- or double-quoted string literals embedded inside inline script invocations.
pub(super) fn extract_quoted_literals(input: &str) -> Vec<String> {
    let outer = scan_quoted_spans(input);
    let mut out = Vec::with_capacity(outer.len() * 2);
    for span in outer {
        let unescaped = span.replace("\\\"", "\"").replace("\\'", "'");
        let nested = scan_quoted_spans(&unescaped);
        out.push(span);
        out.extend(nested);
    }
    out
}

fn scan_quoted_spans(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\'' || ch == '"' {
            let (lit, next_i) = read_single_quoted_literal(&chars, i, ch);
            if !lit.trim().is_empty() {
                out.push(lit);
            }
            i = next_i;
            continue;
        }
        i += 1;
    }
    out
}

fn read_single_quoted_literal(chars: &[char], open_idx: usize, quote: char) -> (String, usize) {
    let mut i = open_idx + 1;
    let start = i;
    while i < chars.len() && chars[i] != quote {
        if quote == '"' && chars[i] == '\\' && i + 1 < chars.len() {
            i += 2;
        } else {
            i += 1;
        }
    }
    let lit: String = chars[start..i.min(chars.len())].iter().collect();
    (lit, i + 1)
}
