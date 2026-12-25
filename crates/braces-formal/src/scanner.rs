use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::FormalError;

const STANDARD_TLA_MODULES: &[&str] = &[
    "Naturals",
    "Integers",
    "Reals",
    "Sequences",
    "FiniteSets",
    "Bags",
    "BagsExt",
    "TLC",
    "TLCExt",
    "Json",
    "IOUtils",
    "Strings",
    "Bitwise",
    "Functions",
    "Folds",
    "SequencesExt",
    "FiniteSetsExt",
    "Graphs",
    "GraphsExt",
    "UndirectedGraphs",
    "DirectedGraphs",
    "Combinatorics",
    "KSubset",
    "Randomization",
    "Statistics",
    "CSV",
    "SVG",
    "Relation",
    "TransitiveClosure",
    "VectorClocks",
    "DyadicRationals",
    "NaturalsInduction",
    "SequenceTheorems",
    "FiniteSetTheorems",
    "WellFoundedInduction",
    "TLAPS",
    "RealTime",
    "Apalache",
    "Variants",
];

const DECL_TERMINATORS: &[&str] = &[
    "EXTENDS",
    "VARIABLE",
    "VARIABLES",
    "CONSTANT",
    "CONSTANTS",
    "ASSUME",
    "ASSUMPTION",
    "AXIOM",
    "THEOREM",
    "LEMMA",
    "PROPOSITION",
    "COROLLARY",
    "LOCAL",
    "INSTANCE",
    "RECURSIVE",
    "USE",
    "HIDE",
];

/// Arity-preserving `CONSTANT` declaration extracted from a TLA+ module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstantDecl {
    pub name: String,
    pub raw_decl: String,
    pub arity: usize,
}

/// Lexical facts extracted from a single `.tla` module (bounded by root `====`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedTlaModule {
    pub module_name: String,
    pub extends: Vec<String>,
    pub instances: Vec<String>,
    pub variables: Vec<String>,
    pub constants: Vec<ConstantDecl>,
}

/// Transitive `EXTENDS ∪ INSTANCE` closure metadata and `BLAKE3` content hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecClosure {
    pub root_module: String,
    pub root_path: PathBuf,
    pub closure_files: BTreeMap<String, PathBuf>,
    pub closure_blake3: String,
    pub variables: Vec<String>,
    pub constants: Vec<ConstantDecl>,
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

/// Parses a single `.tla` file obeying nested `(* *)`, `\*`, `"..."`, and root `====` termination.
pub fn parse_tla_module(source: &str) -> Result<ParsedTlaModule, FormalError> {
    let stripped = strip_tla_impl(source, true);
    let (module_name, top_level_body) = extract_root_module_body(&stripped)?;
    let tokens = tokenize_tla_header_body(&top_level_body);
    let mut extends = Vec::new();
    let mut instances = Vec::new();
    let mut variables = Vec::new();
    let mut constants = Vec::new();

    let mut i = 0;
    while i < tokens.len() {
        match tokens[i].as_str() {
            "EXTENDS" => i = parse_ident_list(&tokens, i + 1, &mut extends),
            "VARIABLE" | "VARIABLES" => i = parse_ident_list(&tokens, i + 1, &mut variables),
            "CONSTANT" | "CONSTANTS" => i = parse_constant_list(&tokens, i + 1, &mut constants),
            "INSTANCE" => {
                if let Some(m) = tokens.get(i + 1).filter(|t| is_tla_ident(t)) {
                    instances.push(m.clone());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }

    Ok(ParsedTlaModule {
        module_name,
        extends: dedup_preserve(extends),
        instances: dedup_preserve(instances),
        variables: dedup_preserve(variables),
        constants: dedup_constants(constants),
    })
}

/// Scans the transitive `EXTENDS` + `INSTANCE` module closure, computing its `BLAKE3` digest.
/// State `variables` and `constants` are collected strictly from root + `EXTENDS` (never `INSTANCE`).
pub fn scan_spec_closure(
    root_tla: &Path,
    search_dirs: &[PathBuf],
) -> Result<SpecClosure, FormalError> {
    let mut ctx = ClosureWalkCtx {
        search_dirs,
        all_visited: BTreeMap::new(),
        extends_visited: BTreeSet::new(),
        active_stack: Vec::new(),
        extends_vars: Vec::new(),
        extends_consts: Vec::new(),
    };
    let root_mod = walk_module_closure(root_tla, true, &mut ctx)?;
    let closure_blake3 = hash_closure_files(&ctx.all_visited)?;
    Ok(SpecClosure {
        root_module: root_mod,
        root_path: root_tla.to_path_buf(),
        closure_files: ctx.all_visited,
        closure_blake3,
        variables: dedup_preserve(ctx.extends_vars),
        constants: dedup_constants(ctx.extends_consts),
    })
}

struct ClosureWalkCtx<'a> {
    search_dirs: &'a [PathBuf],
    all_visited: BTreeMap<String, PathBuf>,
    extends_visited: BTreeSet<String>,
    active_stack: Vec<String>,
    extends_vars: Vec<String>,
    extends_consts: Vec<ConstantDecl>,
}

fn walk_module_closure(
    tla_path: &Path,
    in_extends_chain: bool,
    ctx: &mut ClosureWalkCtx<'_>,
) -> Result<String, FormalError> {
    let raw = fs::read_to_string(tla_path)?;
    let parsed = parse_tla_module(&raw)?;
    let name = parsed.module_name.clone();
    if ctx.active_stack.contains(&name) {
        return Err(FormalError::SpecSyntax(format!(
            "cyclic TLA+ module import involving `{name}`"
        )));
    }
    let already_all = ctx.all_visited.contains_key(&name);
    let need_extends = in_extends_chain && ctx.extends_visited.insert(name.clone());
    if need_extends {
        ctx.extends_vars.extend(parsed.variables);
        ctx.extends_consts.extend(parsed.constants);
    }
    if already_all && !need_extends {
        return Ok(name);
    }
    ctx.all_visited.insert(name.clone(), tla_path.to_path_buf());
    ctx.active_stack.push(name.clone());

    let sibling_dir = tla_path.parent().map(Path::to_path_buf);
    for ext in &parsed.extends {
        resolve_and_walk_dep(ext, sibling_dir.as_deref(), in_extends_chain, ctx)?;
    }
    if !already_all {
        for inst in &parsed.instances {
            resolve_and_walk_dep(inst, sibling_dir.as_deref(), false, ctx)?;
        }
    }

    ctx.active_stack.pop();
    Ok(name)
}

fn resolve_and_walk_dep(
    dep_name: &str,
    sibling_dir: Option<&Path>,
    in_extends_chain: bool,
    ctx: &mut ClosureWalkCtx<'_>,
) -> Result<(), FormalError> {
    if let Some(found) = locate_local_tla_module(dep_name, sibling_dir, ctx.search_dirs) {
        walk_module_closure(&found, in_extends_chain, ctx)?;
        return Ok(());
    }
    if STANDARD_TLA_MODULES.contains(&dep_name) {
        return Ok(());
    }
    Err(FormalError::SpecSyntax(format!(
        "imported TLA+ module `{dep_name}` not found in spec or library directories"
    )))
}

fn locate_local_tla_module(
    mod_name: &str,
    sibling_dir: Option<&Path>,
    search_dirs: &[PathBuf],
) -> Option<PathBuf> {
    let file_name = format!("{mod_name}.tla");
    if let Some(dir) = sibling_dir {
        let p = dir.join(&file_name);
        if p.is_file() {
            return Some(p);
        }
    }
    for dir in search_dirs {
        let p = dir.join(&file_name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn hash_closure_files(files: &BTreeMap<String, PathBuf>) -> Result<String, FormalError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"braces:tla-closure:v1\0");
    for (mod_name, path) in files {
        let bytes = fs::read(path)?;
        hasher.update(mod_name.as_bytes());
        hasher.update(b"\0");
        hasher.update(blake3::hash(&bytes).as_bytes());
        hasher.update(b"\0");
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// Parses `.cfg` directives (`INIT`/`NEXT`/`INVARIANT`/`CONSTANT`) and `@braces.*` pragmas.
pub fn parse_cfg_metadata(raw_cfg: &str) -> Result<CfgMetadata, FormalError> {
    let mut meta = CfgMetadata::default();
    let without_blocks = strip_block_comments_only(raw_cfg);
    parse_cfg_pragmas(&without_blocks, &mut meta)?;
    let clean = strip_tla_impl(raw_cfg, false);
    parse_cfg_directives(&clean, &mut meta);
    Ok(meta)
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
    let mut offset = 0;
    while let Some(rel) = body[offset..].find(&needle) {
        let pos = offset + rel;
        let prev_ok = pos == 0 || body.as_bytes()[pos - 1].is_ascii_whitespace();
        if prev_ok {
            let start = pos + needle.len();
            if let Some(end) = body[start..].find('"') {
                return Some(body[start..start + end].to_string());
            }
        }
        offset = pos + needle.len();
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
        let rest = line[first.len()..].trim();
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

fn strip_block_comments_only(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut depth = 0usize;
    while i < bytes.len() {
        let next = bytes.get(i + 1).copied();
        if depth > 0 {
            i = advance_block_only(bytes, i, next, &mut depth, &mut out);
        } else if bytes[i] == b'(' && next == Some(b'*') {
            depth = 1;
            out.push(b' ');
            i += 2;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn advance_block_only(
    bytes: &[u8],
    i: usize,
    next: Option<u8>,
    depth: &mut usize,
    out: &mut Vec<u8>,
) -> usize {
    if bytes[i] == b'(' && next == Some(b'*') {
        *depth += 1;
        return i + 2;
    }
    if bytes[i] == b'*' && next == Some(b')') {
        *depth -= 1;
        return i + 2;
    }
    if bytes[i] == b'\n' {
        out.push(b'\n');
    }
    i + 1
}

struct TlaStripper {
    block_depth: usize,
    in_line_comment: bool,
    in_string: bool,
    blank_strings: bool,
    out: Vec<u8>,
}

impl TlaStripper {
    fn new(capacity: usize, blank_strings: bool) -> Self {
        Self {
            block_depth: 0,
            in_line_comment: false,
            in_string: false,
            blank_strings,
            out: Vec::with_capacity(capacity),
        }
    }

    fn step(&mut self, bytes: &[u8], i: usize) -> usize {
        if self.in_line_comment {
            return self.step_line_comment(bytes[i], i);
        }
        if self.block_depth > 0 {
            return self.step_block_comment(bytes, i);
        }
        if self.in_string {
            return step_string_byte(bytes, i, self.blank_strings, &mut self.in_string, &mut self.out);
        }
        self.step_normal(bytes, i)
    }

    fn step_line_comment(&mut self, b: u8, i: usize) -> usize {
        if b == b'\n' {
            self.in_line_comment = false;
            self.out.push(b'\n');
        }
        i + 1
    }

    fn step_block_comment(&mut self, bytes: &[u8], i: usize) -> usize {
        let next = bytes.get(i + 1).copied();
        if bytes[i] == b'(' && next == Some(b'*') {
            self.block_depth += 1;
            return i + 2;
        }
        if bytes[i] == b'*' && next == Some(b')') {
            self.block_depth -= 1;
            return i + 2;
        }
        if bytes[i] == b'\n' {
            self.out.push(b'\n');
        }
        i + 1
    }

    fn step_normal(&mut self, bytes: &[u8], i: usize) -> usize {
        let b = bytes[i];
        let next = bytes.get(i + 1).copied();
        if b == b'(' && next == Some(b'*') {
            self.block_depth = 1;
            self.out.push(b' ');
            return i + 2;
        }
        if b == b'\\' && next == Some(b'*') {
            self.in_line_comment = true;
            return i + 2;
        }
        if b == b'"' {
            self.in_string = true;
            self.out.push(if self.blank_strings { b' ' } else { b'"' });
            return i + 1;
        }
        self.out.push(b);
        i + 1
    }
}

fn strip_tla_impl(src: &str, blank_strings: bool) -> String {
    let bytes = src.as_bytes();
    let mut st = TlaStripper::new(bytes.len(), blank_strings);
    let mut i = 0;
    while i < bytes.len() {
        i = st.step(bytes, i);
    }
    String::from_utf8(st.out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).to_string())
}

fn step_string_byte(
    bytes: &[u8],
    i: usize,
    blank_strings: bool,
    in_string: &mut bool,
    out: &mut Vec<u8>,
) -> usize {
    let b = bytes[i];
    if b == b'\\' && i + 1 < bytes.len() {
        if !blank_strings {
            out.push(b'\\');
            out.push(bytes[i + 1]);
        }
        return i + 2;
    }
    if b == b'"' {
        *in_string = false;
        if !blank_strings {
            out.push(b'"');
        }
        return i + 1;
    }
    if b == b'\n' {
        out.push(b'\n');
    } else if !blank_strings {
        out.push(b);
    }
    i + 1
}

fn extract_root_module_body(stripped: &str) -> Result<(String, String), FormalError> {
    let mut depth = 0usize;
    let mut root_name: Option<String> = None;
    let mut body = String::new();

    for line in stripped.lines() {
        if let Some((name, tail)) = parse_module_header_line(line) {
            handle_module_header(&mut depth, &mut root_name, name, tail, &mut body);
            continue;
        }
        if is_module_footer_line(line) && depth > 0 {
            depth -= 1;
            if depth == 0 {
                return finish_root_module(root_name, body);
            }
            continue;
        }
        if depth == 1 {
            body.push_str(line);
            body.push('\n');
        }
    }
    Err(FormalError::SpecSyntax(
        "unterminated or missing root TLA+ module (`---- MODULE ... ----` / `====`)".to_string(),
    ))
}

fn handle_module_header(
    depth: &mut usize,
    root_name: &mut Option<String>,
    name: String,
    tail: &str,
    body: &mut String,
) {
    *depth += 1;
    if *depth == 1 {
        if root_name.is_none() {
            *root_name = Some(name);
        }
        if !tail.is_empty() {
            body.push_str(tail);
            body.push('\n');
        }
    }
}

fn finish_root_module(
    root_name: Option<String>,
    body: String,
) -> Result<(String, String), FormalError> {
    let name = root_name
        .ok_or_else(|| FormalError::SpecSyntax("missing root `---- MODULE <Name> ----`".into()))?;
    Ok((name, body))
}

fn parse_module_header_line(line: &str) -> Option<(String, &str)> {
    let t = line.trim();
    if !t.starts_with("----") {
        return None;
    }
    let after_lead = t.trim_start_matches('-').trim_start();
    let after_kw = after_lead.strip_prefix("MODULE")?;
    if !after_kw.starts_with(char::is_whitespace) {
        return None;
    }
    let rest = after_kw.trim_start();
    let name = rest.split_whitespace().next()?;
    if !is_tla_ident(name) {
        return None;
    }
    let after_name = rest[name.len()..].trim_start();
    if !after_name.starts_with("----") {
        return None;
    }
    let tail = after_name.trim_start_matches('-').trim();
    Some((name.to_string(), tail))
}

fn is_module_footer_line(line: &str) -> bool {
    let t = line.trim();
    t.len() >= 4 && t.bytes().all(|b| b == b'=')
}

fn tokenize_tla_header_body(body: &str) -> Vec<String> {
    let bytes = body.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        let (tok, next_i) = scan_next_tla_token(body, bytes, i);
        tokens.push(tok);
        i = next_i;
    }
    tokens
}

fn scan_next_tla_token(body: &str, bytes: &[u8], i: usize) -> (String, usize) {
    let b = bytes[i];
    if b == b'=' && bytes.get(i + 1) == Some(&b'=') {
        return ("==".to_string(), i + 2);
    }
    if b.is_ascii_alphanumeric() || b == b'_' {
        let mut end = i + 1;
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        return (body[i..end].to_string(), end);
    }
    (char::from(b).to_string(), i + 1)
}

fn parse_ident_list(tokens: &[String], mut i: usize, out: &mut Vec<String>) -> usize {
    while i < tokens.len() {
        let tok = &tokens[i];
        if !is_tla_ident(tok) || DECL_TERMINATORS.contains(&tok.as_str()) {
            break;
        }
        if tokens.get(i + 1).map(String::as_str) == Some("==") {
            break;
        }
        out.push(tok.clone());
        i += 1;
        if tokens.get(i).map(String::as_str) == Some(",") {
            i += 1;
        } else {
            break;
        }
    }
    i
}

fn parse_constant_list(tokens: &[String], mut i: usize, out: &mut Vec<ConstantDecl>) -> usize {
    while i < tokens.len() {
        let Some(next_i) = parse_one_constant_entry(tokens, i, out) else {
            break;
        };
        i = next_i;
        if tokens.get(i).map(String::as_str) != Some(",") {
            break;
        }
        i += 1;
    }
    i
}

fn parse_one_constant_entry(
    tokens: &[String],
    i: usize,
    out: &mut Vec<ConstantDecl>,
) -> Option<usize> {
    let tok = &tokens[i];
    if DECL_TERMINATORS.contains(&tok.as_str()) {
        return None;
    }
    if tok == "_" || !is_tla_ident(tok) {
        return Some(skip_operator_constant(tokens, i));
    }
    if tokens.get(i + 1).map(String::as_str) == Some("==") {
        return None;
    }
    let name = tok.clone();
    let (raw_decl, arity, next_i) = parse_optional_const_arity(&name, tokens, i + 1);
    out.push(ConstantDecl {
        name,
        raw_decl,
        arity,
    });
    Some(next_i)
}

fn skip_operator_constant(tokens: &[String], mut i: usize) -> usize {
    while i < tokens.len() {
        let t = tokens[i].as_str();
        if t == "," || t == "==" || DECL_TERMINATORS.contains(&t) {
            break;
        }
        i += 1;
    }
    i
}

fn parse_optional_const_arity(
    name: &str,
    tokens: &[String],
    i: usize,
) -> (String, usize, usize) {
    if tokens.get(i).map(String::as_str) != Some("(") {
        return (name.to_string(), 0, i);
    }
    let mut j = i + 1;
    let mut slots = 0usize;
    while j < tokens.len() && tokens[j] != ")" {
        if tokens[j] != "," {
            slots += 1;
        }
        j += 1;
    }
    if tokens.get(j).map(String::as_str) == Some(")") {
        let placeholders = vec!["_"; slots.max(1)].join(", ");
        return (format!("{name}({placeholders})"), slots.max(1), j + 1);
    }
    (name.to_string(), 0, i)
}

fn is_tla_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && s.bytes().any(|b| b.is_ascii_alphabetic())
}

fn dedup_preserve(items: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

fn dedup_constants(items: Vec<ConstantDecl>) -> Vec<ConstantDecl> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if seen.insert(item.name.clone()) {
            out.push(item);
        }
    }
    out
}
