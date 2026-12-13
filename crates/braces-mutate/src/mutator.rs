use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use ast_grep_core::{AstGrep, Node};
use ast_grep_core::tree_sitter::StrDoc;
use braces_syntax::BracesLang;
use serde::{Deserialize, Serialize};

use crate::MutateError;
use crate::diff_parser::DiffFileHunk;

/// Classification of an AST-targeted mutant synthesized in a changed hunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MutantKind {
    RelationalBoundary,
    LogicalFlip,
    ArithmeticFlip,
    BooleanFlip,
}

/// Single syntax-verified AST mutant bound to a file and 1-based line number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AstMutant {
    pub id: String,
    pub file_path: String,
    pub line: u32,
    pub kind: MutantKind,
    pub description: String,
    pub mutated_source: String,
}

/// Synthesizes high-SNR AST mutants restricted to lines inside `hunks` (or whole file if `added_lines` is empty).
pub fn synthesize_diff_mutants(
    repo_root: &Path,
    hunks: &[DiffFileHunk],
    max_mutants: usize,
) -> Result<Vec<AstMutant>, MutateError> {
    let mut out = Vec::new();
    for hunk in hunks {
        if out.len() >= max_mutants {
            break;
        }
        let abs = repo_root.join(&hunk.file_path);
        let Some(lang) = BracesLang::from_extension(&abs) else {
            continue;
        };
        if !abs.is_file() {
            continue;
        }
        let source = fs::read_to_string(&abs)?;
        let allowed_lines: BTreeSet<u32> = hunk.added_lines.iter().copied().collect();
        let ctx = MutantFileCtx {
            rel_path: &hunk.file_path,
            lang,
            source: &source,
            allowed_lines: &allowed_lines,
            max_mutants,
        };
        collect_file_mutants(&ctx, &mut out);
    }
    Ok(out)
}

struct MutantFileCtx<'a> {
    rel_path: &'a str,
    lang: BracesLang,
    source: &'a str,
    allowed_lines: &'a BTreeSet<u32>,
    max_mutants: usize,
}

fn collect_file_mutants(ctx: &MutantFileCtx<'_>, out: &mut Vec<AstMutant>) {
    let root = AstGrep::new(ctx.source, ctx.lang);
    let mut seen_ranges = BTreeSet::new();
    for node in root.root().dfs() {
        if out.len() >= ctx.max_mutants {
            break;
        }
        let line = u32::try_from(node.start_pos().line() + 1).unwrap_or(u32::MAX);
        if !ctx.allowed_lines.is_empty() && !ctx.allowed_lines.contains(&line) {
            continue;
        }
        let Some((kind, replacement, desc)) = propose_node_mutation(&node, ctx.lang) else {
            continue;
        };
        let range = node.range();
        if !seen_ranges.insert((range.start, range.end, replacement.to_string())) {
            continue;
        }
        let mut mutated = String::with_capacity(ctx.source.len() + 8);
        mutated.push_str(&ctx.source[..range.start]);
        mutated.push_str(replacement);
        mutated.push_str(&ctx.source[range.end..]);

        let recheck = AstGrep::new(&mutated, ctx.lang);
        if recheck.root().dfs().any(|n| n.is_error()) {
            continue;
        }
        let hash_prefix = blake3::hash(format!("{}:{line}:{}", ctx.rel_path, range.start).as_bytes())
            .to_hex()
            .to_string();
        out.push(AstMutant {
            id: format!("mut-{}", &hash_prefix[..12]),
            file_path: ctx.rel_path.to_string(),
            line,
            kind,
            description: desc,
            mutated_source: mutated,
        });
    }
}

const OP_MUTATIONS: &[(&str, MutantKind, &str)] = &[
    (">=", MutantKind::RelationalBoundary, ">"),
    ("<=", MutantKind::RelationalBoundary, "<"),
    (">", MutantKind::RelationalBoundary, ">="),
    ("<", MutantKind::RelationalBoundary, "<="),
    ("==", MutantKind::RelationalBoundary, "!="),
    ("!=", MutantKind::RelationalBoundary, "=="),
    ("&&", MutantKind::LogicalFlip, "||"),
    ("||", MutantKind::LogicalFlip, "&&"),
    ("+", MutantKind::ArithmeticFlip, "-"),
    ("-", MutantKind::ArithmeticFlip, "+"),
];

fn propose_node_mutation(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Option<(MutantKind, &'static str, String)> {
    let kind = node.kind();
    let text = node.text();
    let trimmed = text.trim();

    if lang == BracesLang::Python {
        if trimmed == "True" && kind == "true" {
            return Some((MutantKind::BooleanFlip, "False", "True -> False".to_string()));
        }
        if trimmed == "and" {
            return Some((MutantKind::LogicalFlip, "or", "and -> or".to_string()));
        }
        if trimmed == "or" {
            return Some((MutantKind::LogicalFlip, "and", "or -> and".to_string()));
        }
    }
    if kind == "true" {
        return Some((MutantKind::BooleanFlip, "false", "true -> false".to_string()));
    }
    if kind == "false" {
        return Some((MutantKind::BooleanFlip, "true", "false -> true".to_string()));
    }
    if node.children().count() == 0
        && let Some((_, m_kind, rep)) = OP_MUTATIONS.iter().find(|(op, _, _)| *op == trimmed)
    {
        return Some((*m_kind, *rep, format!("{trimmed} -> {rep}")));
    }
    None
}
