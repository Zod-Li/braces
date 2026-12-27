use serde::{Deserialize, Serialize};

use crate::FormalError;

/// Returns `true` when `s` is a valid ASCII TLA+ identifier (contains at least one letter).
pub(crate) fn is_tla_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && s.bytes().any(|b| b.is_ascii_alphabetic())
}

/// Expected outcome parsed from `\* @braces.test: ...` pragma in a `.cfg` file.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum TestExpectation {
    #[default]
    Pass,
    Violation { target: String },
}

/// Parsed `.cfg` directives and `@braces` pragmas.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CfgMetadata {
    pub spec_override: Option<String>,
    pub expectation: TestExpectation,
    pub allow_unreachable_actions: Vec<String>,
    pub init: Option<String>,
    pub next: Option<String>,
    pub specification: Option<String>,
    pub invariants: Vec<String>,
    pub properties: Vec<String>,
    pub constant_lines: Vec<String>,
}

/// Parses `.cfg` directives (`INIT`/`NEXT`/`INVARIANT`/`CONSTANT`) and `@braces.*` pragmas.
pub fn parse_cfg_metadata(raw_cfg: &str) -> Result<CfgMetadata, FormalError> {
    let mut meta = CfgMetadata::default();
    let without_blocks = strip_block_comments_only(raw_cfg)?;
    parse_cfg_pragmas(&without_blocks, &mut meta)?;
    let clean = strip_cfg_line_comments(&without_blocks);
    parse_cfg_directives(&clean, &mut meta);
    Ok(meta)
}

fn strip_cfg_line_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    for line in src.lines() {
        let kept = line.split_once("\\*").map_or(line, |(head, _)| head);
        out.push_str(kept);
        out.push('\n');
    }
    out
}

fn parse_cfg_pragmas(src: &str, meta: &mut CfgMetadata) -> Result<(), FormalError> {
    let mut seen_test = false;
    for line in src.lines() {
        let Some(comment) = line.trim().strip_prefix("\\*") else {
            continue;
        };
        let body = comment.trim();
        if let Some(spec) = body.strip_prefix("@braces.spec:") {
            apply_spec_pragma(spec.trim(), meta)?;
        } else if let Some(test_spec) = body.strip_prefix("@braces.test:") {
            if seen_test {
                return Err(FormalError::ConfigPragma(
                    "duplicate `@braces.test` pragma in `.cfg`".to_string(),
                ));
            }
            seen_test = true;
            meta.expectation = parse_test_pragma(test_spec.trim())?;
        } else if let Some(allow_list) = body.strip_prefix("@braces.allow_unreachable_actions:") {
            for item in allow_list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                meta.allow_unreachable_actions.push(item.to_string());
            }
        }
    }
    Ok(())
}

fn apply_spec_pragma(name: &str, meta: &mut CfgMetadata) -> Result<(), FormalError> {
    if meta.spec_override.is_some() {
        return Err(FormalError::ConfigPragma(
            "duplicate `@braces.spec` pragma in `.cfg`".to_string(),
        ));
    }
    if !is_tla_ident(name) {
        return Err(FormalError::ConfigPragma(format!(
            "invalid `@braces.spec` identifier `{name}`"
        )));
    }
    meta.spec_override = Some(name.to_string());
    Ok(())
}

fn parse_test_pragma(body: &str) -> Result<TestExpectation, FormalError> {
    let expect = extract_quoted_kv(body, "expect").ok_or_else(|| {
        FormalError::ConfigPragma(format!("`@braces.test` missing `expect=\"...\"` in `{body}`"))
    })?;
    match expect.as_str() {
        "pass" => Ok(TestExpectation::Pass),
        "violation" => {
            let target = extract_quoted_kv(body, "target").ok_or_else(|| {
                FormalError::ConfigPragma(
                    "`@braces.test: expect=\"violation\"` requires `target=\"<InvariantOrProperty>\"`"
                        .to_string(),
                )
            })?;
            if target.trim().is_empty() {
                return Err(FormalError::ConfigPragma(
                    "`@braces.test` `target` must not be empty".to_string(),
                ));
            }
            Ok(TestExpectation::Violation { target })
        }
        other => Err(FormalError::ConfigPragma(format!(
            "unsupported `@braces.test` expect mode `{other}` (expected `pass` or `violation`)"
        ))),
    }
}

fn extract_quoted_kv(body: &str, key: &str) -> Option<String> {
    let needle = format!("{key}=\"");
    let mut rest = body;
    let mut prev_ws = true;
    while let Some((before, after)) = rest.split_once(&needle) {
        let prev_ok = before
            .chars()
            .next_back()
            .map_or(prev_ws, char::is_whitespace);
        if prev_ok
            && let Some((val, _)) = after.split_once('"')
        {
            return Some(val.to_string());
        }
        prev_ws = needle.chars().next_back().is_some_and(char::is_whitespace);
        rest = after;
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CfgSection {
    None,
    Init,
    Next,
    Specification,
    Invariants,
    Properties,
    Constants,
}

fn parse_cfg_directives(clean: &str, meta: &mut CfgMetadata) {
    let mut section = CfgSection::None;
    for raw_line in clean.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let first = line.split_whitespace().next().unwrap_or("");
        let rest = line.strip_prefix(first).unwrap_or("").trim();
        if let Some(next_sec) = handle_cfg_keyword(first, rest, meta) {
            section = next_sec;
            continue;
        }
        section = consume_cfg_section_line(section, line, meta);
    }
}

fn consume_cfg_section_line(
    section: CfgSection,
    line: &str,
    meta: &mut CfgMetadata,
) -> CfgSection {
    match section {
        CfgSection::Init => {
            set_first_word(&mut meta.init, line);
            CfgSection::None
        }
        CfgSection::Next => {
            set_first_word(&mut meta.next, line);
            CfgSection::None
        }
        CfgSection::Specification => {
            set_first_word(&mut meta.specification, line);
            CfgSection::None
        }
        CfgSection::Invariants => {
            collect_cfg_idents(line, &mut meta.invariants);
            CfgSection::Invariants
        }
        CfgSection::Properties => {
            collect_cfg_idents(line, &mut meta.properties);
            CfgSection::Properties
        }
        CfgSection::Constants => {
            meta.constant_lines.push(line.to_string());
            CfgSection::Constants
        }
        CfgSection::None => CfgSection::None,
    }
}

fn handle_cfg_keyword(first: &str, rest: &str, meta: &mut CfgMetadata) -> Option<CfgSection> {
    match first {
        "INIT" => Some(handle_single_target(&mut meta.init, rest, CfgSection::Init)),
        "NEXT" => Some(handle_single_target(&mut meta.next, rest, CfgSection::Next)),
        "SPECIFICATION" => Some(handle_single_target(
            &mut meta.specification,
            rest,
            CfgSection::Specification,
        )),
        "INVARIANT" | "INVARIANTS" => {
            collect_cfg_idents(rest, &mut meta.invariants);
            Some(CfgSection::Invariants)
        }
        "PROPERTY" | "PROPERTIES" => {
            collect_cfg_idents(rest, &mut meta.properties);
            Some(CfgSection::Properties)
        }
        "CONSTANT" | "CONSTANTS" => {
            if !rest.is_empty() {
                meta.constant_lines.push(rest.to_string());
            }
            Some(CfgSection::Constants)
        }
        "CONSTRAINT" | "CONSTRAINTS" | "ACTION_CONSTRAINT" | "ACTION_CONSTRAINTS"
        | "SYMMETRY" | "VIEW" | "POSTCONDITION" | "POSTCONDITIONS" | "CHECK_DEADLOCK"
        | "ALIAS" => Some(CfgSection::None),
        _ => None,
    }
}

fn handle_single_target(dest: &mut Option<String>, rest: &str, pending: CfgSection) -> CfgSection {
    if rest.is_empty() {
        return pending;
    }
    set_first_word(dest, rest);
    CfgSection::None
}

fn set_first_word(dest: &mut Option<String>, rest: &str) {
    if let Some(tok) = rest.split_whitespace().next() {
        *dest = Some(tok.to_string());
    }
}

fn collect_cfg_idents(line: &str, out: &mut Vec<String>) {
    for tok in line.split_whitespace() {
        if is_tla_ident(tok) {
            out.push(tok.to_string());
        }
    }
}

fn strip_block_comments_only(src: &str) -> Result<String, FormalError> {
    let b = src.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    let mut depth = 0usize;
    while i < b.len() {
        i = step_block_comment_only(b, i, &mut depth, &mut out);
    }
    if depth != 0 {
        return Err(FormalError::ConfigPragma(
            "unterminated `(* ... *)` block comment in `.cfg`".to_string(),
        ));
    }
    Ok(String::from_utf8_lossy(&out).to_string())
}

fn step_block_comment_only(b: &[u8], i: usize, depth: &mut usize, out: &mut Vec<u8>) -> usize {
    if *depth > 0 {
        return step_inside_block_comment(b, i, depth, out);
    }
    let next = b.get(i + 1).copied();
    if b[i] == b'\\' && next == Some(b'*') {
        return copy_line_comment(b, i, out);
    }
    if b[i] == b'(' && next == Some(b'*') {
        *depth = 1;
        out.push(b' ');
        return i + 2;
    }
    out.push(b[i]);
    i + 1
}

fn step_inside_block_comment(b: &[u8], i: usize, depth: &mut usize, out: &mut Vec<u8>) -> usize {
    let next = b.get(i + 1).copied();
    if b[i] == b'(' && next == Some(b'*') {
        *depth += 1;
        return i + 2;
    }
    if b[i] == b'*' && next == Some(b')') {
        *depth -= 1;
        return i + 2;
    }
    if b[i] == b'\n' {
        out.push(b'\n');
    }
    i + 1
}

fn copy_line_comment(b: &[u8], mut j: usize, out: &mut Vec<u8>) -> usize {
    while j < b.len() && b[j] != b'\n' {
        out.push(b[j]);
        j += 1;
    }
    j
}
