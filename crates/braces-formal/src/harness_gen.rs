use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Component, Path, PathBuf};

use ast_grep_core::tree_sitter::LanguageExt;
use ast_grep_language::SupportLang;
use braces_ir::read_bounded_regular_file;
use serde::{Deserialize, Serialize};
use tree_sitter::{Node, Parser};

use crate::FormalError;
use crate::provers::common::parse_rust_tree;

const MAX_SCAN_FILE_BYTES: u64 = 2 * 1024 * 1024;
const SKIP_DIRS: &[&str] = &[
    ".git", "target", "node_modules", ".venv", "__pycache__", "tests", "dist", "build",
];
const RUST_NUMERIC_INNERS: &[&str] = &[
    "i8", "i16", "i32", "i64", "i128", "isize", "u8", "u16", "u32", "u64", "u128", "usize",
];

/// Single generated formal verification harness (Rust `#[kani::proof]` or Python `CrossHair`/`deal`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedHarness {
    pub target_lang: String,
    pub type_name: String,
    pub source_file: String,
    pub suggested_filename: String,
    pub content: String,
}

/// Summary report emitted by [`generate_refinement_harnesses`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessGenReport {
    pub generated: Vec<GeneratedHarness>,
    pub written_files: Vec<String>,
}

/// Scans `repo_root` with Tree-sitter for encapsulated Rust newtypes and Python
/// `@dataclass(frozen=True)` refinement types and generates bit-precise Kani / `CrossHair` harnesses.
/// When `out_dir` is `Some`, validates strict in-repo containment, zero symlinks, and never overwrites existing files.
pub fn generate_refinement_harnesses(
    repo_root: &Path,
    out_dir: Option<&Path>,
) -> Result<HarnessGenReport, FormalError> {
    let mut generated = Vec::new();
    walk_source_files(repo_root, repo_root, &mut generated)?;
    generated.sort_by(|a, b| a.suggested_filename.cmp(&b.suggested_filename));

    let mut written_files = Vec::new();
    if let Some(dir) = out_dir {
        let safe_dir = validate_safe_out_dir(repo_root, dir)?;
        fs::create_dir_all(&safe_dir)?;
        for h in &generated {
            let dst = safe_dir.join(&h.suggested_filename);
            write_safe_create_new(&dst, &h.content)?;
            let rel = dst
                .strip_prefix(repo_root)
                .unwrap_or(&dst)
                .to_string_lossy()
                .replace('\\', "/");
            written_files.push(rel);
        }
    }
    Ok(HarnessGenReport {
        generated,
        written_files,
    })
}

fn walk_source_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<GeneratedHarness>,
) -> Result<(), FormalError> {
    for entry in fs::read_dir(dir)?.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        if name.to_str().is_some_and(|s| SKIP_DIRS.contains(&s)) {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            walk_source_files(root, &path, out)?;
        } else if ft.is_file() {
            scan_single_file(root, &path, out);
        }
    }
    Ok(())
}

fn scan_single_file(root: &Path, path: &Path, out: &mut Vec<GeneratedHarness>) {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    if ext != "rs" && ext != "py" {
        return;
    }
    let Ok(src) = read_bounded_regular_file(path, MAX_SCAN_FILE_BYTES, "source file") else {
        return;
    };
    let rel = path
        .strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    if ext == "rs" {
        extract_rust_newtypes_ast(&src, &rel, out);
    } else {
        extract_python_frozen_dataclasses_ast(&src, &rel, out);
    }
}

fn parse_with_support_lang(lang: SupportLang, src: &str) -> Option<tree_sitter::Tree> {
    let mut parser = Parser::new();
    parser.set_language(&lang.get_ts_language()).ok()?;
    parser.parse(src, None)
}

fn extract_rust_newtypes_ast(src: &str, rel: &str, out: &mut Vec<GeneratedHarness>) {
    let Ok(tree) = parse_rust_tree(src) else {
        return;
    };
    let bytes = src.as_bytes();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if node.kind() == "struct_item"
            && let Some((name, inner)) = inspect_rust_tuple_newtype(node, bytes)
        {
            let ctor = detect_rust_ctor_name(tree.root_node(), bytes, &name);
            out.push(build_kani_harness(&name, &inner, &ctor, rel));
        }
        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            stack.push(child);
        }
    }
}

fn detect_rust_ctor_name(root: Node<'_>, bytes: &[u8], type_name: &str) -> String {
    let mut stack = vec![root];
    let mut fallback = "try_new";
    while let Some(node) = stack.pop() {
        if node.kind() == "impl_item"
            && node
                .child_by_field_name("type")
                .and_then(|t| t.utf8_text(bytes).ok())
                .is_some_and(|t| {
                    let clean = t.trim();
                    clean == type_name || clean.starts_with(&format!("{type_name}<"))
                })
            && let Some(body) = node.child_by_field_name("body")
            && let Some(found) = find_preferred_rust_ctor(body, bytes)
        {
            if found == "try_new" {
                return found.to_string();
            }
            fallback = found;
        }
        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            stack.push(child);
        }
    }
    fallback.to_string()
}

fn find_preferred_rust_ctor(body: Node<'_>, bytes: &[u8]) -> Option<&'static str> {
    let mut cur = body.walk();
    let mut found: Option<&'static str> = None;
    for child in body.named_children(&mut cur) {
        if child.kind() != "function_item" {
            continue;
        }
        let Some(name) = child
            .child_by_field_name("name")
            .and_then(|n| n.utf8_text(bytes).ok())
        else {
            continue;
        };
        match name.trim() {
            "try_new" => return Some("try_new"),
            "new" => found = Some("new"),
            "try_from" if found.is_none() => found = Some("try_from"),
            _ => {}
        }
    }
    found
}

fn inspect_rust_tuple_newtype(node: Node<'_>, bytes: &[u8]) -> Option<(String, String)> {
    let name = node.child_by_field_name("name")?.utf8_text(bytes).ok()?.trim();
    let body = node.child_by_field_name("body")?;
    if body.kind() != "ordered_field_declaration_list" {
        return None;
    }
    let mut cur = body.walk();
    let fields: Vec<Node<'_>> = body
        .named_children(&mut cur)
        .filter(|c| !matches!(c.kind(), "line_comment" | "block_comment" | "attribute_item"))
        .collect();
    if fields.len() != 1 || fields[0].kind() == "visibility_modifier" {
        return None;
    }
    let inner = fields[0].utf8_text(bytes).ok()?.trim();
    if inner.starts_with("pub") || !RUST_NUMERIC_INNERS.contains(&inner) {
        return None;
    }
    Some((name.to_string(), inner.to_string()))
}

fn build_kani_harness(type_name: &str, inner: &str, ctor: &str, rel: &str) -> GeneratedHarness {
    let snake = to_snake_case(type_name);
    let slug = path_module_slug(rel);
    let mod_use = rust_module_import_path(rel, type_name);
    let content = [
        format!("// Auto-generated TEMPLATE ONLY by `braces formal gen-harness` from `{rel}` — add domain invariants before binding to formal.policies"),
        "#[cfg(kani)]".to_string(),
        "mod kani_proofs {".to_string(),
        format!("    use {mod_use};"),
        String::new(),
        "    #[kani::proof]".to_string(),
        format!("    fn verify_{snake}_refinement_bounds() {{"),
        format!("        let raw: {inner} = kani::any();"),
        format!("        let _ = {type_name}::{ctor}({inner}::MIN);"),
        format!("        let _ = {type_name}::{ctor}({inner}::MAX);"),
        format!("        let first = {type_name}::{ctor}(raw);"),
        format!("        let second = {type_name}::{ctor}(raw);"),
        "        assert_eq!(first.is_ok(), second.is_ok(), \"refinement constructor must be deterministic\");".to_string(),
        "    }".to_string(),
        "}".to_string(),
        String::new(),
    ]
    .join("\n");
    GeneratedHarness {
        target_lang: "rust".to_string(),
        type_name: type_name.to_string(),
        source_file: rel.to_string(),
        suggested_filename: format!("kani_{slug}_{snake}_harness.rs"),
        content,
    }
}

fn extract_python_frozen_dataclasses_ast(src: &str, rel: &str, out: &mut Vec<GeneratedHarness>) {
    let Some(tree) = parse_with_support_lang(SupportLang::Python, src) else {
        return;
    };
    let bytes = src.as_bytes();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if node.kind() == "decorated_definition"
            && let Some((class_name, fields)) = inspect_python_frozen_dataclass(node, bytes)
        {
            out.push(build_crosshair_harness(&class_name, &fields, rel));
        }
        let mut cur = node.walk();
        for child in node.named_children(&mut cur) {
            stack.push(child);
        }
    }
}

fn inspect_python_frozen_dataclass(
    node: Node<'_>,
    bytes: &[u8],
) -> Option<(String, Vec<(String, String)>)> {
    let def = node.child_by_field_name("definition")?;
    if def.kind() != "class_definition" {
        return None;
    }
    let class_name = def.child_by_field_name("name")?.utf8_text(bytes).ok()?.trim();
    let mut cur = node.walk();
    let has_frozen = node
        .named_children(&mut cur)
        .filter(|c| c.kind() == "decorator")
        .any(|dec| decorator_is_frozen_dataclass(dec, bytes));
    if !has_frozen {
        return None;
    }
    let fields = extract_python_dataclass_fields(def, bytes);
    Some((class_name.to_string(), fields))
}

fn extract_python_dataclass_fields(class_def: Node<'_>, bytes: &[u8]) -> Vec<(String, String)> {
    let Some(body) = class_def.child_by_field_name("body") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cur = body.walk();
    for stmt in body.named_children(&mut cur) {
        if stmt.kind() != "expression_statement" {
            continue;
        }
        let mut scur = stmt.walk();
        let Some(assign) = stmt.named_children(&mut scur).find(|c| c.kind() == "assignment") else {
            continue;
        };
        let (Some(lhs), Some(ty)) = (
            assign.child_by_field_name("left"),
            assign.child_by_field_name("type"),
        ) else {
            continue;
        };
        if let (Ok(fname), Ok(ftype)) = (lhs.utf8_text(bytes), ty.utf8_text(bytes)) {
            let clean_name = fname.trim();
            let clean_ty = ftype.trim();
            if !clean_name.is_empty()
                && !clean_ty.is_empty()
                && !clean_ty.starts_with("ClassVar")
                && !clean_ty.starts_with("InitVar")
            {
                out.push((clean_name.to_string(), clean_ty.to_string()));
            }
        }
    }
    out
}

fn decorator_is_frozen_dataclass(dec: Node<'_>, bytes: &[u8]) -> bool {
    let mut cur = dec.walk();
    let Some(call) = dec.named_children(&mut cur).find(|c| c.kind() == "call") else {
        return false;
    };
    let Some(func) = call.child_by_field_name("function") else {
        return false;
    };
    let Ok(func_txt) = func.utf8_text(bytes) else {
        return false;
    };
    let leaf = func_txt.trim().rsplit('.').next().unwrap_or("");
    if leaf != "dataclass" {
        return false;
    }
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut acur = args.walk();
    args.named_children(&mut acur).any(|arg| {
        arg.kind() == "keyword_argument"
            && arg.child_by_field_name("name").and_then(|n| n.utf8_text(bytes).ok()) == Some("frozen")
            && arg.child_by_field_name("value").and_then(|v| v.utf8_text(bytes).ok()) == Some("True")
    })
}

fn format_crosshair_sig(fields: &[(String, String)]) -> (String, String, String) {
    if fields.is_empty() {
        return ("raw_value: int".to_string(), "raw_value".to_string(), "value".to_string());
    }
    let params = fields
        .iter()
        .map(|(n, t)| format!("{n}: {t}"))
        .collect::<Vec<_>>()
        .join(", ");
    let args = fields.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>().join(", ");
    (params, args, fields[0].0.clone())
}

fn build_crosshair_harness(
    type_name: &str,
    fields: &[(String, String)],
    rel: &str,
) -> GeneratedHarness {
    let snake = to_snake_case(type_name);
    let slug = path_module_slug(rel);
    let py_mod = python_module_import_path(rel);
    let (sig_params, call_args, first_field) = format_crosshair_sig(fields);
    let content = [
        format!("# Auto-generated TEMPLATE ONLY by `braces formal gen-harness` from `{rel}` — add domain invariants before binding to formal.policies"),
        format!("# Verify with: crosshair check crosshair_{slug}_{snake}_harness.py"),
        "import dataclasses".to_string(),
        "import deal".to_string(),
        format!("from {py_mod} import {type_name}"),
        String::new(),
        "@deal.post(lambda r: r is True)".to_string(),
        format!("def check_{snake}_refinement_postcondition({sig_params}) -> bool:"),
        "    \"\"\"".to_string(),
        "    post: __return__ is True".to_string(),
        "    \"\"\"".to_string(),
        "    try:".to_string(),
        format!("        inst = {type_name}({call_args})"),
        "    except (ValueError, TypeError):".to_string(),
        "        return True".to_string(),
        "    if not dataclasses.is_dataclass(inst):".to_string(),
        "        return False".to_string(),
        "    try:".to_string(),
        format!("        setattr(inst, {first_field:?}, None)"),
        "        return False".to_string(),
        "    except dataclasses.FrozenInstanceError:".to_string(),
        "        return True".to_string(),
        String::new(),
    ]
    .join("\n");
    GeneratedHarness {
        target_lang: "python".to_string(),
        type_name: type_name.to_string(),
        source_file: rel.to_string(),
        suggested_filename: format!("crosshair_{slug}_{snake}_harness.py"),
        content,
    }
}

fn path_module_slug(rel: &str) -> String {
    let stem = Path::new(rel).with_extension("");
    let slug: String = stem
        .to_string_lossy()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' })
        .collect();
    let trimmed = slug.trim_matches('_');
    if trimmed.is_empty() { "mod".to_string() } else { trimmed.to_string() }
}

fn rust_module_import_path(rel: &str, type_name: &str) -> String {
    let stripped = rel.strip_prefix("src/").unwrap_or(rel);
    let stem = Path::new(stripped).with_extension("");
    let segs: Vec<&str> = stem
        .to_str()
        .unwrap_or("")
        .split('/')
        .filter(|s| !s.is_empty() && *s != "lib" && *s != "main" && *s != "mod")
        .collect();
    if segs.is_empty() {
        format!("crate::{type_name}")
    } else {
        format!("crate::{}::{type_name}", segs.join("::"))
    }
}

fn python_module_import_path(rel: &str) -> String {
    let stem = Path::new(rel).with_extension("");
    let segs: Vec<&str> = stem
        .to_str()
        .unwrap_or("module")
        .split('/')
        .filter(|s| !s.is_empty() && *s != "__init__")
        .collect();
    if segs.is_empty() { "module".to_string() } else { segs.join(".") }
}

fn validate_safe_out_dir(repo_root: &Path, raw_out: &Path) -> Result<PathBuf, FormalError> {
    let repo_canon = fs::canonicalize(repo_root)?;
    let rel = if raw_out.is_absolute() {
        raw_out
            .strip_prefix(repo_root)
            .or_else(|_| raw_out.strip_prefix(&repo_canon))
            .map(Path::to_path_buf)
            .map_err(|_| {
                FormalError::SpecSyntax(format!(
                    "refusing harness output directory `{}` outside repository root",
                    raw_out.display()
                ))
            })?
    } else {
        raw_out.to_path_buf()
    };
    if rel.as_os_str().is_empty()
        || !rel
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(FormalError::SpecSyntax(format!(
            "refusing harness output directory `{}` with traversal component",
            raw_out.display()
        )));
    }
    let mut cur = repo_root.to_path_buf();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(m) if m.file_type().is_symlink() => {
                    return Err(FormalError::SpecSyntax(format!(
                        "refusing symlink component in harness output directory `{}`",
                        cur.display()
                    )));
                }
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => break,
                Err(e) => return Err(FormalError::Io(e)),
            }
        }
    }
    Ok(repo_root.join(rel))
}

fn write_safe_create_new(dst: &Path, content: &str) -> Result<(), FormalError> {
    if fs::symlink_metadata(dst).is_ok() {
        return Err(FormalError::SpecSyntax(format!(
            "refusing to overwrite existing or symlink file `{}`",
            dst.display()
        )));
    }
    let mut f = OpenOptions::new().write(true).create_new(true).open(dst)?;
    f.write_all(content.as_bytes())?;
    Ok(())
}

fn to_snake_case(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for (i, ch) in name.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}
