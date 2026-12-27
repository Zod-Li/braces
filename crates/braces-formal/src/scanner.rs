use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use braces_ir::read_bounded_regular_file;
use braces_sandbox::run_supervised;
use serde::{Deserialize, Serialize};
use tree_sitter::{Node, Parser, Tree};

use crate::FormalError;
pub use crate::cfg_parser::{CfgMetadata, TestExpectation, parse_cfg_metadata};
pub(crate) use crate::cfg_parser::is_tla_ident;
use crate::discovery::TlcToolchain;

const MAX_TLA_FILE_BYTES: u64 = 4 * 1024 * 1024;
const STANDARD_TLA_MODULES: &[&str] = &[
    "Naturals", "Integers", "Reals", "Sequences", "FiniteSets", "Bags", "BagsExt", "TLC",
    "TLCExt", "Json", "IOUtils", "Strings", "Bitwise", "Functions", "Folds", "SequencesExt",
    "FiniteSetsExt", "Graphs", "GraphsExt", "UndirectedGraphs", "DirectedGraphs", "Combinatorics",
    "KSubset", "Randomization", "Statistics", "CSV", "SVG", "Relation", "TransitiveClosure",
    "VectorClocks", "DyadicRationals", "NaturalsInduction", "SequenceTheorems",
    "FiniteSetTheorems", "WellFoundedInduction", "TLAPS", "RealTime", "Apalache", "Variants",
];

/// Honest execution status for external formal verification tools (SANY, Apalache).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FormalToolStatus {
    Passed,
    Failed,
    Unavailable,
}

/// Result from invoking official `tla2sany.SANY` semantic checker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanyCheckReport {
    pub module_path: String,
    pub status: FormalToolStatus,
    pub diagnostics: Vec<String>,
}

/// Arity-preserving `CONSTANT` declaration extracted from a TLA+ module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstantDecl {
    pub name: String,
    pub raw_decl: String,
    pub arity: usize,
}

/// AST-extracted top-level facts from a single `.tla` module (`tree-sitter-tlaplus`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedTlaModule {
    pub module_name: String,
    pub extends: Vec<String>,
    pub instances: Vec<String>,
    pub variables: Vec<String>,
    pub constants: Vec<ConstantDecl>,
}

/// Canonical alias for [`ParsedTlaModule`].
pub type ScannedTlaModule = ParsedTlaModule;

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

/// Parses `source` into a `tree-sitter-tlaplus` syntax tree.
pub(crate) fn parse_tla_tree(source: &str) -> Result<Tree, FormalError> {
    let mut parser = Parser::new();
    let lang = tree_sitter::Language::new(tree_sitter_tlaplus::LANGUAGE);
    parser
        .set_language(&lang)
        .map_err(|e| FormalError::SpecSyntax(format!("failed to load tree-sitter-tlaplus: {e}")))?;
    parser
        .parse(source, None)
        .ok_or_else(|| FormalError::SpecSyntax("tree-sitter-tlaplus returned no syntax tree".into()))
}

/// Alias for [`parse_tla_module`] preserving scope-aware AST extraction.
pub fn scan_tla_module(source: &str) -> Result<ScannedTlaModule, FormalError> {
    parse_tla_module(source)
}

/// Parses a single `.tla` module using `tree-sitter-tlaplus`, rejecting syntax errors,
/// unclosed nested comments, multiline string literals, and missing module delimiters,
/// while strictly ignoring `LOCAL` definitions and TLAPS proof subtrees.
pub fn parse_tla_module(source: &str) -> Result<ParsedTlaModule, FormalError> {
    validate_tla_delimiters(source)?;
    let tree = parse_tla_tree(source)?;
    let root = tree.root_node();
    if root.has_error() {
        return Err(FormalError::SpecSyntax(
            "TLA+ syntax error detected by tree-sitter-tlaplus".into(),
        ));
    }
    reject_multiline_strings(root, source.as_bytes())?;
    let module_node = find_root_module_node(root)?;
    let module_name = extract_module_name(module_node, source.as_bytes())?;

    let mut parsed = ParsedTlaModule {
        module_name,
        extends: Vec::new(),
        instances: Vec::new(),
        variables: Vec::new(),
        constants: Vec::new(),
    };
    extract_top_level_module_items(module_node, source.as_bytes(), &mut parsed);
    parsed.extends = dedup_preserve(parsed.extends);
    parsed.instances = dedup_preserve(parsed.instances);
    parsed.variables = dedup_preserve(parsed.variables);
    parsed.constants = dedup_constants(parsed.constants);
    Ok(parsed)
}

#[derive(Default)]
struct TlaDelimState {
    depth: usize,
    in_line: bool,
    in_str: bool,
}

impl TlaDelimState {
    fn step(&mut self, b: &[u8], i: usize) -> Result<usize, FormalError> {
        if self.in_line {
            self.in_line = b[i] != b'\n';
            return Ok(i + 1);
        }
        if self.depth > 0 {
            return Ok(self.step_block(b, i));
        }
        if self.in_str {
            return step_string_check(b, i, &mut self.in_str);
        }
        Ok(self.step_normal(b, i))
    }

    fn step_block(&mut self, b: &[u8], i: usize) -> usize {
        let next = b.get(i + 1).copied();
        if b[i] == b'(' && next == Some(b'*') {
            self.depth += 1;
            return i + 2;
        }
        if b[i] == b'*' && next == Some(b')') {
            self.depth -= 1;
            return i + 2;
        }
        i + 1
    }

    fn step_normal(&mut self, b: &[u8], i: usize) -> usize {
        let next = b.get(i + 1).copied();
        if b[i] == b'(' && next == Some(b'*') {
            self.depth = 1;
            return i + 2;
        }
        if b[i] == b'\\' && next == Some(b'*') {
            self.in_line = true;
            return i + 2;
        }
        if b[i] == b'"' {
            self.in_str = true;
        }
        i + 1
    }
}

fn validate_tla_delimiters(source: &str) -> Result<(), FormalError> {
    let b = source.as_bytes();
    let mut st = TlaDelimState::default();
    let mut i = 0;
    while i < b.len() {
        i = st.step(b, i)?;
    }
    if st.depth != 0 {
        return Err(FormalError::SpecSyntax(
            "unterminated `(* ... *)` block comment in TLA+ spec".into(),
        ));
    }
    if st.in_str {
        return Err(FormalError::SpecSyntax(
            "unterminated string literal in TLA+ spec".into(),
        ));
    }
    Ok(())
}

fn step_string_check(b: &[u8], i: usize, in_str: &mut bool) -> Result<usize, FormalError> {
    if b[i] == b'\n' {
        return Err(FormalError::SpecSyntax(
            "illegal multiline string literal in TLA+ spec".into(),
        ));
    }
    if b[i] == b'\\' && i + 1 < b.len() {
        return Ok(i + 2);
    }
    if b[i] == b'"' {
        *in_str = false;
    }
    Ok(i + 1)
}

fn reject_multiline_strings(root: Node<'_>, bytes: &[u8]) -> Result<(), FormalError> {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "string"
            && node.utf8_text(bytes).is_ok_and(|s| s.contains('\n'))
        {
            return Err(FormalError::SpecSyntax(
                "illegal multiline string literal in TLA+ spec".into(),
            ));
        }
        let mut cur = node.walk();
        for child in node.children(&mut cur) {
            stack.push(child);
        }
    }
    Ok(())
}

fn find_root_module_node(root: Node<'_>) -> Result<Node<'_>, FormalError> {
    let mut cur = root.walk();
    let module_node = root
        .children(&mut cur)
        .find(|n| n.kind() == "module")
        .ok_or_else(|| {
            FormalError::SpecSyntax(
                "missing root TLA+ module (`---- MODULE <Name> ----` / `====`)".into(),
            )
        })?;
    let mut mcur = module_node.walk();
    let mut has_header = false;
    let mut has_footer = false;
    for child in module_node.children(&mut mcur) {
        if child.kind() == "header_line" {
            has_header = true;
        } else if child.kind() == "double_line" {
            has_footer = true;
        }
    }
    if !has_header || !has_footer {
        return Err(FormalError::SpecSyntax(
            "unterminated or missing root TLA+ module (`---- MODULE ... ----` / `====`)".into(),
        ));
    }
    Ok(module_node)
}

fn extract_module_name(module_node: Node<'_>, bytes: &[u8]) -> Result<String, FormalError> {
    let name_node = module_node
        .child_by_field_name("name")
        .ok_or_else(|| FormalError::SpecSyntax("missing TLA+ module name".into()))?;
    let name = name_node
        .utf8_text(bytes)
        .map_err(|_| FormalError::SpecSyntax("non-UTF8 TLA+ module name".into()))?
        .trim();
    if !is_tla_ident(name) {
        return Err(FormalError::SpecSyntax(format!(
            "invalid TLA+ module name `{name}`"
        )));
    }
    Ok(name.to_string())
}

fn extract_top_level_module_items(module_node: Node<'_>, bytes: &[u8], out: &mut ParsedTlaModule) {
    let mut cur = module_node.walk();
    for child in module_node.named_children(&mut cur) {
        match child.kind() {
            "extends" => collect_child_refs(child, "identifier_ref", bytes, &mut out.extends),
            "variable_declaration" => {
                collect_child_refs(child, "identifier", bytes, &mut out.variables);
            }
            "constant_declaration" => extract_constant_decls(child, bytes, &mut out.constants),
            "instance" => extract_instance_module(child, bytes, &mut out.instances),
            "module_definition" => extract_module_def_instance(child, bytes, &mut out.instances),
            "local_definition" => extract_local_def_instances(child, bytes, &mut out.instances),
            // Strictly ignore `theorem` (and its TLAPS proof tree), nested `module`, etc.
            _ => {}
        }
    }
}

fn collect_child_refs(node: Node<'_>, target_kind: &str, bytes: &[u8], out: &mut Vec<String>) {
    let mut cur = node.walk();
    for child in node.named_children(&mut cur) {
        if child.kind() == target_kind
            && let Ok(txt) = child.utf8_text(bytes)
        {
            let clean = txt.trim();
            if is_tla_ident(clean) {
                out.push(clean.to_string());
            }
        }
    }
}

fn extract_constant_decls(node: Node<'_>, bytes: &[u8], out: &mut Vec<ConstantDecl>) {
    let mut cur = node.walk();
    for child in node.named_children(&mut cur) {
        if child.kind() == "identifier"
            && let Ok(txt) = child.utf8_text(bytes)
        {
            let name = txt.trim();
            if is_tla_ident(name) {
                out.push(ConstantDecl {
                    name: name.to_string(),
                    raw_decl: name.to_string(),
                    arity: 0,
                });
            }
        } else if child.kind() == "operator_declaration" {
            extract_operator_constant(child, bytes, out);
        }
    }
}

fn extract_operator_constant(node: Node<'_>, bytes: &[u8], out: &mut Vec<ConstantDecl>) {
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let Ok(name_raw) = name_node.utf8_text(bytes) else {
        return;
    };
    let name = name_raw.trim();
    if !is_tla_ident(name) {
        return;
    }
    let mut cur = node.walk();
    let slots = node
        .named_children(&mut cur)
        .filter(|c| c.kind() == "placeholder")
        .count();
    let arity = slots.max(1);
    let raw_decl = format!("{name}({})", vec!["_"; arity].join(", "));
    out.push(ConstantDecl {
        name: name.to_string(),
        raw_decl,
        arity,
    });
}

fn extract_module_def_instance(node: Node<'_>, bytes: &[u8], out: &mut Vec<String>) {
    if let Some(def) = node.child_by_field_name("definition")
        && def.kind() == "instance"
    {
        extract_instance_module(def, bytes, out);
    }
}

fn extract_local_def_instances(node: Node<'_>, bytes: &[u8], out: &mut Vec<String>) {
    let mut cur = node.walk();
    for child in node.named_children(&mut cur) {
        if child.kind() == "instance" {
            extract_instance_module(child, bytes, out);
        } else if child.kind() == "module_definition" {
            extract_module_def_instance(child, bytes, out);
        }
    }
}

fn extract_instance_module(node: Node<'_>, bytes: &[u8], out: &mut Vec<String>) {
    let mut cur = node.walk();
    if let Some(id_node) = node
        .named_children(&mut cur)
        .find(|c| c.kind() == "identifier_ref")
        && let Ok(txt) = id_node.utf8_text(bytes)
    {
        let clean = txt.trim();
        if is_tla_ident(clean) {
            out.push(clean.to_string());
        }
    }
}

/// Runs official `tla2sany.SANY` when `tla2tools.jar` is available; honestly reports `Unavailable` otherwise.
#[must_use]
pub fn run_sany_check(
    tla_path: &Path,
    search_dirs: &[PathBuf],
    toolchain: Option<&TlcToolchain>,
    timeout_secs: u64,
) -> SanyCheckReport {
    let module_path = tla_path.to_string_lossy().to_string();
    let Some(tc) = toolchain else {
        return SanyCheckReport {
            module_path,
            status: FormalToolStatus::Unavailable,
            diagnostics: vec!["tla2tools.jar not installed; SANY semantic check unavailable".into()],
        };
    };
    let mut cmd = Command::new(&tc.java_bin);
    cmd.arg("-cp").arg(&tc.tlc_jar).arg("tla2sany.SANY").arg(tla_path);
    if !search_dirs.is_empty()
        && let Ok(joined) = std::env::join_paths(search_dirs)
    {
        cmd.env("TLA_LIBRARY", joined);
    }
    let dur = Duration::from_secs(timeout_secs.max(5));
    match run_supervised(&mut cmd, dur, dur) {
        Ok(out) => {
            let combined = format!("{}\n{}", out.stdout, out.stderr);
            let has_err = out.exit_code != 0
                || combined.contains("Parse Error")
                || combined.contains("Semantic errors");
            let diags: Vec<String> = combined
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .take(8)
                .map(ToString::to_string)
                .collect();
            SanyCheckReport {
                module_path,
                status: if has_err { FormalToolStatus::Failed } else { FormalToolStatus::Passed },
                diagnostics: if has_err { diags } else { Vec::new() },
            }
        }
        Err(err) => SanyCheckReport {
            module_path,
            status: FormalToolStatus::Failed,
            diagnostics: vec![format!("SANY invocation failed: {err}")],
        },
    }
}

/// Scans the transitive `EXTENDS` + `INSTANCE` module closure, computing its `BLAKE3` digest.
pub fn scan_spec_closure(root_tla: &Path, search_dirs: &[PathBuf]) -> Result<SpecClosure, FormalError> {
    let mut ctx = ClosureCtx {
        search_dirs,
        all_visited: BTreeMap::new(),
        extends_visited: BTreeSet::new(),
        active_stack: Vec::new(),
        extends_vars: Vec::new(),
        extends_consts: Vec::new(),
    };
    let root_module = walk_closure(root_tla, true, &mut ctx)?;
    let closure_blake3 = hash_closure_files(&ctx.all_visited)?;
    Ok(SpecClosure {
        root_module,
        root_path: root_tla.to_path_buf(),
        closure_files: ctx.all_visited,
        closure_blake3,
        variables: dedup_preserve(ctx.extends_vars),
        constants: dedup_constants(ctx.extends_consts),
    })
}

struct ClosureCtx<'a> {
    search_dirs: &'a [PathBuf],
    all_visited: BTreeMap<String, PathBuf>,
    extends_visited: BTreeSet<String>,
    active_stack: Vec<String>,
    extends_vars: Vec<String>,
    extends_consts: Vec<ConstantDecl>,
}

fn walk_closure(tla_path: &Path, in_extends: bool, ctx: &mut ClosureCtx<'_>) -> Result<String, FormalError> {
    let raw = read_bounded_regular_file(tla_path, MAX_TLA_FILE_BYTES, "TLA+ spec")
        .map_err(|e| FormalError::SpecSyntax(e.to_string()))?;
    let parsed = scan_tla_module(&raw)?;
    let name = parsed.module_name.clone();
    if ctx.active_stack.contains(&name) {
        return Err(FormalError::SpecSyntax(format!("cyclic TLA+ module import involving `{name}`")));
    }
    let already = ctx.all_visited.contains_key(&name);
    let need_ext = in_extends && ctx.extends_visited.insert(name.clone());
    if need_ext {
        ctx.extends_vars.extend(parsed.variables);
        ctx.extends_consts.extend(parsed.constants);
    }
    if already && !need_ext {
        return Ok(name);
    }
    ctx.all_visited.insert(name.clone(), tla_path.to_path_buf());
    ctx.active_stack.push(name.clone());
    let sib = tla_path.parent().map(Path::to_path_buf);
    for ext in &parsed.extends {
        resolve_dep(ext, sib.as_deref(), in_extends, ctx)?;
    }
    if !already {
        for inst in &parsed.instances {
            resolve_dep(inst, sib.as_deref(), false, ctx)?;
        }
    }
    ctx.active_stack.pop();
    Ok(name)
}

fn resolve_dep(dep: &str, sib: Option<&Path>, in_ext: bool, ctx: &mut ClosureCtx<'_>) -> Result<(), FormalError> {
    let fname = format!("{dep}.tla");
    let found = sib
        .map(|d| d.join(&fname))
        .filter(|p| fs::symlink_metadata(p).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink()))
        .or_else(|| {
            ctx.search_dirs.iter().map(|d| d.join(&fname)).find(|p| {
                fs::symlink_metadata(p).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
            })
        });
    if let Some(path) = found {
        walk_closure(&path, in_ext, ctx)?;
        return Ok(());
    }
    if STANDARD_TLA_MODULES.contains(&dep) {
        return Ok(());
    }
    Err(FormalError::SpecSyntax(format!(
        "imported TLA+ module `{dep}` not found in spec or library directories"
    )))
}

fn hash_closure_files(files: &BTreeMap<String, PathBuf>) -> Result<String, FormalError> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"braces:tla-closure:v3\0");
    for (name, path) in files {
        let raw = read_bounded_regular_file(path, MAX_TLA_FILE_BYTES, "TLA+ closure file")
            .map_err(|e| FormalError::SpecSyntax(e.to_string()))?;
        hasher.update(name.as_bytes());
        hasher.update(b"\0");
        hasher.update(blake3::hash(raw.as_bytes()).as_bytes());
        hasher.update(b"\0");
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn dedup_preserve(items: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    items.into_iter().filter(|x| seen.insert(x.clone())).collect()
}

fn dedup_constants(items: Vec<ConstantDecl>) -> Vec<ConstantDecl> {
    let mut seen = BTreeSet::new();
    items.into_iter().filter(|c| seen.insert(c.name.clone())).collect()
}
