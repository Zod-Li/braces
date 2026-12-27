use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::BracesLang;

const INITIAL_PEEK_BYTES: usize = 4096;
const MAX_HEADER_PEEK_BYTES: usize = 256 * 1024;
const AUX_GO_BUILD_TAGS: &[&str] = &["ignore", "tools", "mage"];

/// Classification of a Go source file's build constraint header (`//go:build` / `// +build`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoBuildClass {
    Unconstrained,
    Conditional,
    ExcludedAux,
}

/// Package header and Go build-constraint facts extracted without full AST parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceHeaderFacts {
    pub package_name: Option<String>,
    pub go_build_class: GoBuildClass,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanStatus {
    Done,
    NeedMore,
}

/// Scans leading trivia, annotations, Go build constraints, and `package` declaration from UTF-8 source text.
#[must_use]
pub fn scan_source_header(lang: BracesLang, content: &str) -> SourceHeaderFacts {
    scan_source_header_bytes(lang, content.as_bytes())
}

/// Scans leading trivia, annotations, Go build constraints, and `package` declaration directly from raw bytes.
#[must_use]
pub fn scan_source_header_bytes(lang: BracesLang, bytes: &[u8]) -> SourceHeaderFacts {
    scan_bytes_inner(lang, bytes, true).0
}

/// Incrementally peeks a source file's leading header (4 KiB fast path, expanding up to 256 KiB only while
/// inside leading comments/annotations) without failing on multi-byte UTF-8 chunk boundaries.
#[must_use]
pub fn peek_file_source_header(lang: BracesLang, path: &Path) -> Option<SourceHeaderFacts> {
    let mut file = File::open(path).ok()?;
    let mut buf = Vec::with_capacity(INITIAL_PEEK_BYTES);
    let mut chunk = [0u8; INITIAL_PEEK_BYTES];
    loop {
        let n = file.read(&mut chunk).ok()?;
        let at_eof = n == 0 || buf.len() + n >= MAX_HEADER_PEEK_BYTES;
        if n > 0 {
            let take = n.min(MAX_HEADER_PEEK_BYTES - buf.len());
            buf.extend_from_slice(&chunk[..take]);
        }
        let (facts, status) = scan_bytes_inner(lang, &buf, at_eof);
        if status == ScanStatus::Done || at_eof {
            return Some(facts);
        }
    }
}

fn scan_bytes_inner(lang: BracesLang, bytes: &[u8], at_eof: bool) -> (SourceHeaderFacts, ScanStatus) {
    let mut i = strip_bom_and_shebang(bytes);
    let mut go_build_expr: Option<String> = None;
    let mut plus_build_lines: Vec<String> = Vec::new();
    let allow_ann = matches!(lang, BracesLang::Java | BracesLang::Kotlin);
    let nested_block = lang == BracesLang::Kotlin;

    loop {
        i = skip_ascii_ws(bytes, i);
        if i >= bytes.len() || (!at_eof && i + 1 == bytes.len() && bytes[i] == b'/') {
            return (make_facts(None, go_build_expr.as_deref(), &plus_build_lines), ScanStatus::NeedMore);
        }
        if bytes[i..].starts_with(b"//") {
            let mut acc = GoBuildAcc {
                capture: lang == BracesLang::Go,
                go_build_expr: &mut go_build_expr,
                plus_build_lines: &mut plus_build_lines,
            };
            let Some(next) = scan_line_comment(bytes, i, at_eof, &mut acc) else {
                return (make_facts(None, go_build_expr.as_deref(), &plus_build_lines), ScanStatus::NeedMore);
            };
            i = next;
            continue;
        }
        if bytes[i..].starts_with(b"/*") {
            let Some(next) = skip_block_comment(bytes, i, nested_block) else {
                return (make_facts(None, go_build_expr.as_deref(), &plus_build_lines), ScanStatus::NeedMore);
            };
            i = next;
            continue;
        }
        if allow_ann && bytes[i] == b'@' {
            let Some(next) = skip_jvm_annotation(bytes, i, nested_block, at_eof) else {
                return (make_facts(None, go_build_expr.as_deref(), &plus_build_lines), ScanStatus::NeedMore);
            };
            i = next;
            continue;
        }
        break;
    }

    let (pkg, status) = parse_package_clause(lang, bytes, i, at_eof, nested_block);
    (make_facts(pkg, go_build_expr.as_deref(), &plus_build_lines), status)
}

fn make_facts(
    package_name: Option<String>,
    go_build_expr: Option<&str>,
    plus_build_lines: &[String],
) -> SourceHeaderFacts {
    SourceHeaderFacts {
        package_name,
        go_build_class: classify_go_build(go_build_expr, plus_build_lines),
    }
}

fn strip_bom_and_shebang(bytes: &[u8]) -> usize {
    let mut i = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) { 3 } else { 0 };
    if bytes[i..].starts_with(b"#!") {
        while i < bytes.len() && bytes[i] != b'\n' {
            i += 1;
        }
    }
    i
}

fn skip_ascii_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

struct GoBuildAcc<'a> {
    capture: bool,
    go_build_expr: &'a mut Option<String>,
    plus_build_lines: &'a mut Vec<String>,
}

fn scan_line_comment(
    bytes: &[u8],
    start: usize,
    at_eof: bool,
    acc: &mut GoBuildAcc<'_>,
) -> Option<usize> {
    let mut end = start + 2;
    while end < bytes.len() && bytes[end] != b'\n' {
        end += 1;
    }
    if end == bytes.len() && !at_eof {
        return None;
    }
    if acc.capture
        && let Ok(line) = std::str::from_utf8(&bytes[start..end])
    {
        capture_go_build_line(line.trim_end_matches('\r'), acc);
    }
    Some(if end < bytes.len() { end + 1 } else { end })
}

fn capture_go_build_line(trimmed: &str, acc: &mut GoBuildAcc<'_>) {
    if let Some(rest) = trimmed.strip_prefix("//go:build")
        && (rest.is_empty() || rest.starts_with([' ', '\t']))
    {
        *acc.go_build_expr = Some(rest.trim().to_string());
        return;
    }
    if let Some(rest) = trimmed.strip_prefix("//") {
        let after_ws = rest.trim_start_matches([' ', '\t']);
        if let Some(tags) = after_ws.strip_prefix("+build")
            && (tags.is_empty() || tags.starts_with([' ', '\t']))
        {
            acc.plus_build_lines.push(tags.trim().to_string());
        }
    }
}

fn skip_block_comment(bytes: &[u8], start: usize, nested: bool) -> Option<usize> {
    crate::ast_utils::skip_block_comment_bytes(bytes, start + 2, nested)
}

fn skip_jvm_annotation(
    bytes: &[u8],
    start: usize,
    nested_block: bool,
    at_eof: bool,
) -> Option<usize> {
    let mut i = skip_ws_and_comments(bytes, start + 1, nested_block, at_eof)?;
    i = skip_jvm_anno_head(bytes, i, nested_block, at_eof)?;
    if i < bytes.len() && bytes[i] == b'[' {
        return skip_balanced_group(bytes, i, nested_block, at_eof);
    }
    if i < bytes.len() && bytes[i] == b'<' {
        let scan = DelimScan {
            open: b'<',
            close: b'>',
            nested_block,
            at_eof,
        };
        i = skip_balanced_delim(bytes, i, scan)?;
        i = skip_ws_and_comments(bytes, i, nested_block, at_eof)?;
    }
    if i < bytes.len() && matches!(bytes[i], b'(' | b'[') {
        i = skip_balanced_group(bytes, i, nested_block, at_eof)?;
    }
    (i < bytes.len() || at_eof).then_some(i)
}

enum AnnoStep {
    Continue(usize),
    Done(usize),
}

fn skip_jvm_anno_head(
    bytes: &[u8],
    mut i: usize,
    nested_block: bool,
    at_eof: bool,
) -> Option<usize> {
    let mut saw_any = false;
    loop {
        let next = skip_single_jvm_ident(bytes, i, at_eof)?;
        if next == i {
            return saw_any.then_some(i);
        }
        saw_any = true;
        i = next;
        if i >= bytes.len() && !at_eof {
            return None;
        }
        i = skip_ws_and_comments(bytes, i, nested_block, at_eof)?;
        match step_jvm_anno_sep(bytes, i, nested_block, at_eof)? {
            AnnoStep::Continue(pos) => i = pos,
            AnnoStep::Done(pos) => return Some(pos),
        }
    }
}

fn step_jvm_anno_sep(
    bytes: &[u8],
    i: usize,
    nested_block: bool,
    at_eof: bool,
) -> Option<AnnoStep> {
    let Some(&b) = bytes.get(i) else {
        return at_eof.then_some(AnnoStep::Done(i));
    };
    if !matches!(b, b':' | b'.') {
        return Some(AnnoStep::Done(i));
    }
    let next = skip_ws_and_comments(bytes, i + 1, nested_block, at_eof)?;
    if b == b':' && bytes.get(next) == Some(&b'[') {
        return Some(AnnoStep::Done(next));
    }
    Some(AnnoStep::Continue(next))
}

fn skip_single_jvm_ident(bytes: &[u8], mut i: usize, at_eof: bool) -> Option<usize> {
    let Some(&first) = bytes.get(i) else {
        return at_eof.then_some(i);
    };
    if first == b'`' {
        return skip_backtick_ident(bytes, i + 1);
    }
    while bytes.get(i).is_some_and(|&b| is_jvm_ident_byte(b)) {
        i += 1;
    }
    Some(i)
}

fn skip_backtick_ident(bytes: &[u8], mut i: usize) -> Option<usize> {
    while let Some(&b) = bytes.get(i) {
        if b == b'`' {
            return Some(i + 1);
        }
        if b == b'\n' {
            return None;
        }
        i += 1;
    }
    None
}

const fn is_jvm_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$') || b >= 0x80
}

enum GroupTrivia {
    NotTrivia,
    Advance(usize),
    NeedMore,
}

#[derive(Clone, Copy)]
struct DelimScan {
    open: u8,
    close: u8,
    nested_block: bool,
    at_eof: bool,
}

fn skip_balanced_group(
    bytes: &[u8],
    start: usize,
    nested_block: bool,
    at_eof: bool,
) -> Option<usize> {
    let (open, close) = if bytes[start] == b'(' { (b'(', b')') } else { (b'[', b']') };
    let scan = DelimScan {
        open,
        close,
        nested_block,
        at_eof,
    };
    skip_balanced_delim(bytes, start, scan)
}

fn skip_balanced_delim(bytes: &[u8], start: usize, scan: DelimScan) -> Option<usize> {
    let mut i = start + 1;
    let mut depth = 1usize;
    while i < bytes.len() {
        match try_skip_group_trivia(bytes, i, scan.nested_block, scan.at_eof) {
            GroupTrivia::Advance(next_i) => {
                i = next_i;
                continue;
            }
            GroupTrivia::NeedMore => return None,
            GroupTrivia::NotTrivia => {}
        }
        if bytes[i] == scan.open {
            depth += 1;
        } else if bytes[i] == scan.close {
            depth -= 1;
            if depth == 0 {
                return Some(i + 1);
            }
        }
        i += 1;
    }
    None
}

fn try_skip_group_trivia(
    bytes: &[u8],
    i: usize,
    nested_block: bool,
    at_eof: bool,
) -> GroupTrivia {
    if bytes[i..].starts_with(b"\"\"\"") {
        return skip_triple_quoted(bytes, i + 3, at_eof)
            .map_or(GroupTrivia::NeedMore, GroupTrivia::Advance);
    }
    if matches!(bytes[i], b'"' | b'\'') {
        return skip_quoted(bytes, i).map_or(GroupTrivia::NeedMore, GroupTrivia::Advance);
    }
    try_skip_comment_at(bytes, i, nested_block, at_eof)
}

fn try_skip_comment_at(
    bytes: &[u8],
    i: usize,
    nested_block: bool,
    at_eof: bool,
) -> GroupTrivia {
    if !at_eof && i + 1 == bytes.len() && bytes[i] == b'/' {
        return GroupTrivia::NeedMore;
    }
    if bytes[i..].starts_with(b"//") {
        return skip_slash_line(bytes, i, at_eof)
            .map_or(GroupTrivia::NeedMore, GroupTrivia::Advance);
    }
    if bytes[i..].starts_with(b"/*") {
        return skip_block_comment(bytes, i, nested_block)
            .map_or(GroupTrivia::NeedMore, GroupTrivia::Advance);
    }
    GroupTrivia::NotTrivia
}

fn skip_slash_line(bytes: &[u8], i: usize, at_eof: bool) -> Option<usize> {
    let mut j = i + 2;
    while j < bytes.len() && bytes[j] != b'\n' {
        j += 1;
    }
    (j != bytes.len() || at_eof).then_some(j)
}

fn skip_quoted(bytes: &[u8], start: usize) -> Option<usize> {
    let quote = bytes[start];
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = i.checked_add(2)?;
            continue;
        }
        if bytes[i] == quote {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

fn skip_triple_quoted(bytes: &[u8], mut i: usize, at_eof: bool) -> Option<usize> {
    while i + 2 < bytes.len() {
        if &bytes[i..i + 3] == b"\"\"\"" {
            let mut end = i + 3;
            while end < bytes.len() && bytes[end] == b'"' {
                end += 1;
            }
            if end == bytes.len() && !at_eof {
                return None;
            }
            return Some(end);
        }
        i += 1;
    }
    None
}

fn skip_ws_and_comments(
    bytes: &[u8],
    mut i: usize,
    nested_block: bool,
    at_eof: bool,
) -> Option<usize> {
    loop {
        i = skip_ascii_ws(bytes, i);
        match try_skip_comment_at(bytes, i, nested_block, at_eof) {
            GroupTrivia::Advance(next_i) => i = next_i,
            GroupTrivia::NeedMore => return None,
            GroupTrivia::NotTrivia => return Some(i),
        }
    }
}

fn parse_package_clause(
    lang: BracesLang,
    bytes: &[u8],
    start: usize,
    at_eof: bool,
    nested_block: bool,
) -> (Option<String>, ScanStatus) {
    let Some(i) = match_package_keyword(bytes, start, at_eof, nested_block) else {
        return (None, ScanStatus::Done);
    };
    if i == usize::MAX {
        return (None, ScanStatus::NeedMore);
    }
    if lang == BracesLang::Go {
        return parse_single_ident(bytes, i, at_eof);
    }
    parse_jvm_dotted_package(bytes, i, at_eof, nested_block)
}

fn match_package_keyword(
    bytes: &[u8],
    start: usize,
    at_eof: bool,
    nested_block: bool,
) -> Option<usize> {
    if !bytes[start..].starts_with(b"package") {
        return (!at_eof && b"package".starts_with(&bytes[start..])).then_some(usize::MAX);
    }
    let after_kw = start + 7;
    if after_kw >= bytes.len() || (!at_eof && after_kw + 1 == bytes.len() && bytes[after_kw] == b'/') {
        return (!at_eof).then_some(usize::MAX);
    }
    if !is_package_kw_delim(&bytes[after_kw..]) {
        return None;
    }
    let Some(i) = skip_ws_and_comments(bytes, after_kw, nested_block, at_eof) else {
        return Some(usize::MAX);
    };
    if i >= bytes.len() {
        return (!at_eof).then_some(usize::MAX);
    }
    Some(i)
}

fn is_package_kw_delim(rest: &[u8]) -> bool {
    rest.first().is_some_and(u8::is_ascii_whitespace)
        || rest.starts_with(b"/*")
        || rest.starts_with(b"//")
}

fn parse_jvm_dotted_package(
    bytes: &[u8],
    mut i: usize,
    at_eof: bool,
    nested_block: bool,
) -> (Option<String>, ScanStatus) {
    let mut parts = Vec::new();
    loop {
        let (seg_opt, next_i, status) = parse_jvm_ident_segment(bytes, i, at_eof);
        if status == ScanStatus::NeedMore {
            return (None, ScanStatus::NeedMore);
        }
        let Some(seg) = seg_opt else { break };
        parts.push(seg);
        match advance_after_jvm_dot(bytes, next_i, nested_block, at_eof) {
            GroupTrivia::Advance(next) => i = next,
            GroupTrivia::NeedMore => return (None, ScanStatus::NeedMore),
            GroupTrivia::NotTrivia => break,
        }
    }
    ((!parts.is_empty()).then(|| parts.join(".")), ScanStatus::Done)
}

fn advance_after_jvm_dot(
    bytes: &[u8],
    next_i: usize,
    nested_block: bool,
    at_eof: bool,
) -> GroupTrivia {
    let Some(after) = skip_ws_and_comments(bytes, next_i, nested_block, at_eof) else {
        return GroupTrivia::NeedMore;
    };
    if after >= bytes.len() {
        return if at_eof { GroupTrivia::NotTrivia } else { GroupTrivia::NeedMore };
    }
    if bytes[after] != b'.' {
        return GroupTrivia::NotTrivia;
    }
    let Some(next) = skip_ws_and_comments(bytes, after + 1, nested_block, at_eof) else {
        return GroupTrivia::NeedMore;
    };
    if next >= bytes.len() && !at_eof {
        return GroupTrivia::NeedMore;
    }
    GroupTrivia::Advance(next)
}

fn parse_single_ident(bytes: &[u8], start: usize, at_eof: bool) -> (Option<String>, ScanStatus) {
    let mut end = start;
    while end < bytes.len() && is_ident_byte(bytes[end]) {
        end += 1;
    }
    if end == bytes.len() && !at_eof {
        return (None, ScanStatus::NeedMore);
    }
    let pkg = (end > start)
        .then(|| std::str::from_utf8(&bytes[start..end]).ok())
        .flatten()
        .map(ToString::to_string);
    (pkg, ScanStatus::Done)
}

fn parse_jvm_ident_segment(
    bytes: &[u8],
    start: usize,
    at_eof: bool,
) -> (Option<String>, usize, ScanStatus) {
    if bytes.get(start) == Some(&b'`') {
        return parse_backtick_jvm_segment(bytes, start, at_eof);
    }
    let mut end = start;
    while end < bytes.len() && (is_ident_byte(bytes[end]) || bytes[end] == b'$') {
        end += 1;
    }
    if end == bytes.len() && !at_eof {
        return (None, end, ScanStatus::NeedMore);
    }
    let seg = (end > start)
        .then(|| std::str::from_utf8(&bytes[start..end]).ok())
        .flatten()
        .map(ToString::to_string);
    (seg, end, ScanStatus::Done)
}

fn parse_backtick_jvm_segment(
    bytes: &[u8],
    start: usize,
    at_eof: bool,
) -> (Option<String>, usize, ScanStatus) {
    let mut end = start + 1;
    while end < bytes.len() && bytes[end] != b'`' && bytes[end] != b'\n' {
        end += 1;
    }
    if end >= bytes.len() {
        let st = if at_eof { ScanStatus::Done } else { ScanStatus::NeedMore };
        return (None, end, st);
    }
    if bytes[end] != b'`' {
        return (None, start, ScanStatus::Done);
    }
    let seg = std::str::from_utf8(&bytes[start + 1..end])
        .ok()
        .map(ToString::to_string);
    (seg, end + 1, ScanStatus::Done)
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tri {
    False,
    Unknown,
    True,
}

impl Tri {
    const fn not(self) -> Self {
        match self {
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
            Self::True => Self::False,
        }
    }

    const fn and(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            _ => Self::Unknown,
        }
    }

    const fn or(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::True, _) | (_, Self::True) => Self::True,
            (Self::False, Self::False) => Self::False,
            _ => Self::Unknown,
        }
    }
}

fn classify_go_build(go_build_expr: Option<&str>, plus_build_lines: &[String]) -> GoBuildClass {
    if let Some(expr) = go_build_expr {
        let val = eval_go_build_expr(expr);
        return if val == Tri::False {
            GoBuildClass::ExcludedAux
        } else {
            GoBuildClass::Conditional
        };
    }
    if plus_build_lines.is_empty() {
        return GoBuildClass::Unconstrained;
    }
    let mut combined = Tri::True;
    for line in plus_build_lines {
        combined = combined.and(eval_plus_build_line(line));
    }
    if combined == Tri::False {
        GoBuildClass::ExcludedAux
    } else {
        GoBuildClass::Conditional
    }
}

fn eval_plus_build_line(line: &str) -> Tri {
    let mut acc = Tri::False;
    let mut any = false;
    for clause in line.split_whitespace() {
        any = true;
        let mut clause_val = Tri::True;
        for term in clause.split(',') {
            let (neg, tag) = match term.strip_prefix('!') {
                Some(rest) => (true, rest),
                None => (false, term),
            };
            let base = eval_tag(tag);
            clause_val = clause_val.and(if neg { base.not() } else { base });
        }
        acc = acc.or(clause_val);
    }
    if any { acc } else { Tri::Unknown }
}

fn eval_tag(tag: &str) -> Tri {
    if AUX_GO_BUILD_TAGS.contains(&tag.trim()) {
        Tri::False
    } else {
        Tri::Unknown
    }
}

fn eval_go_build_expr(expr: &str) -> Tri {
    let tokens = tokenize_go_build(expr);
    let mut pos = 0usize;
    parse_or(&tokens, &mut pos)
}

fn tokenize_go_build(expr: &str) -> Vec<&str> {
    let bytes = expr.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let (tok, next) = next_go_build_token(expr, bytes, i);
        if let Some(t) = tok {
            out.push(t);
        }
        i = next;
    }
    out
}

fn next_go_build_token<'a>(expr: &'a str, bytes: &[u8], start: usize) -> (Option<&'a str>, usize) {
    let b = bytes[start];
    if b.is_ascii_whitespace() {
        return (None, start + 1);
    }
    if is_go_logical_op(bytes, start) {
        return (expr.get(start..start + 2), start + 2);
    }
    if is_go_build_delim(b) {
        return (expr.get(start..=start), start + 1);
    }
    let mut end = start;
    while end < bytes.len() && !is_go_build_break(bytes[end]) {
        end += 1;
    }
    (expr.get(start..end), end)
}

fn is_go_logical_op(bytes: &[u8], i: usize) -> bool {
    bytes
        .get(i..)
        .is_some_and(|s| s.starts_with(b"&&") || s.starts_with(b"||"))
}

const fn is_go_build_delim(b: u8) -> bool {
    matches!(b, b'(' | b')' | b'!' | b'&' | b'|')
}

const fn is_go_build_break(b: u8) -> bool {
    b.is_ascii_whitespace() || is_go_build_delim(b)
}

fn parse_or(tokens: &[&str], pos: &mut usize) -> Tri {
    let mut left = parse_and(tokens, pos);
    while tokens.get(*pos) == Some(&"||") {
        *pos += 1;
        let right = parse_and(tokens, pos);
        left = left.or(right);
    }
    left
}

fn parse_and(tokens: &[&str], pos: &mut usize) -> Tri {
    let mut left = parse_unary(tokens, pos);
    while tokens.get(*pos) == Some(&"&&") {
        *pos += 1;
        let right = parse_unary(tokens, pos);
        left = left.and(right);
    }
    left
}

fn parse_unary(tokens: &[&str], pos: &mut usize) -> Tri {
    if tokens.get(*pos) == Some(&"!") {
        *pos += 1;
        return parse_unary(tokens, pos).not();
    }
    if tokens.get(*pos) == Some(&"(") {
        *pos += 1;
        let inner = parse_or(tokens, pos);
        if tokens.get(*pos) == Some(&")") {
            *pos += 1;
        }
        return inner;
    }
    let Some(&tok) = tokens.get(*pos) else {
        return Tri::Unknown;
    };
    *pos += 1;
    if matches!(tok, "&" | "|" | ")") {
        return Tri::Unknown;
    }
    eval_tag(tok)
}
