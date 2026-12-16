mod complexity;
mod shallow;
mod shallow_bind;
mod shallow_tail;
mod signatures;

use std::collections::{BTreeSet, HashSet};

use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, Node};
use braces_ir::{EntropyLimits, FileEntropyReport, FunctionEntropyMetric};

use crate::BracesLang;
use crate::escape_hatches::{is_rust_cfg_test_item, is_test_path};
use crate::normalize::enclosing_symbol_qualname;
use crate::shape::helpers::{collect_ts_file_exported_names, is_seam_path};

use self::complexity::{compute_cognitive, compute_cyclomatic};
pub(crate) use self::signatures::is_measured_function_node;
use self::signatures::{
    check_shallow_wrapper, extract_param_info, is_public_callable,
};

/// Computes structural entropy metrics for a single non-test source file.
#[must_use]
pub fn analyze_file_entropy(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    root: &AstGrep<StrDoc<BracesLang>>,
    limits: &EntropyLimits,
) -> Option<FileEntropyReport> {
    if !lang.supports_entropy() || is_test_path(rel_path) {
        return None;
    }
    let lines: Vec<&str> = source.lines().collect();
    let comment_lines = collect_non_code_lines(source, root);
    let code_loc = count_code_lines_in_range(&lines, &comment_lines, 1, lines.len());
    let in_seam = is_seam_path(rel_path, &limits.public_seam_segments);

    let root_node = root.root();
    let ts_exported = collect_ts_file_exported_names(&root_node, lang);
    let mut fn_nodes = Vec::new();
    collect_function_nodes(&root_node, lang, &mut fn_nodes);

    let measure_ctx = MeasureCtx {
        lines: &lines,
        comment_lines: &comment_lines,
        lang,
        limits,
        in_seam,
        ts_exported: &ts_exported,
    };
    let mut functions = Vec::with_capacity(fn_nodes.len());
    let mut public_functions = 0u32;
    let mut shallow_public_functions = 0u32;
    for fn_node in fn_nodes {
        let measured = measure_function(&fn_node, &measure_ctx);
        if measured.is_public && measured.has_body {
            public_functions = public_functions.saturating_add(1);
            if measured.is_module_shallow {
                shallow_public_functions = shallow_public_functions.saturating_add(1);
            }
        }
        functions.push(measured.metric);
    }
    let is_shallow_module = limits.enforce_shallow_modules
        && !in_seam
        && public_functions >= 3
        && (f64::from(shallow_public_functions) / f64::from(public_functions))
            >= limits.max_module_shallow_ratio;
    Some(FileEntropyReport {
        file_path: rel_path.to_string(),
        language: lang.canonical_name().to_string(),
        code_loc,
        functions,
        public_functions,
        shallow_public_functions,
        is_shallow_module,
    })
}

struct MeasuredFunction {
    metric: FunctionEntropyMetric,
    is_public: bool,
    has_body: bool,
    is_module_shallow: bool,
}

struct MeasureCtx<'a> {
    lines: &'a [&'a str],
    comment_lines: &'a HashSet<usize>,
    lang: BracesLang,
    limits: &'a EntropyLimits,
    in_seam: bool,
    ts_exported: &'a BTreeSet<String>,
}

fn measure_function(
    fn_node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &MeasureCtx<'_>,
) -> MeasuredFunction {
    let qualname = enclosing_symbol_qualname(fn_node, ctx.lang);
    let start_line = u32::try_from(fn_node.start_pos().line() + 1).unwrap_or(u32::MAX);
    let end_line = u32::try_from(fn_node.end_pos().line() + 1).unwrap_or(u32::MAX);
    let loc = count_code_lines_in_range(
        ctx.lines,
        ctx.comment_lines,
        usize::try_from(start_line).unwrap_or(1),
        usize::try_from(end_line).unwrap_or(ctx.lines.len()),
    )
    .max(1);
    let param_info = extract_param_info(fn_node, ctx.lang);
    let params = u32::try_from(param_info.effective_count.max(param_info.names.len()))
        .unwrap_or(u32::MAX);
    let cyclomatic = compute_cyclomatic(fn_node, ctx.lang);
    let cognitive = compute_cognitive(fn_node, ctx.lang);
    let public_fn = is_public_callable(fn_node, &qualname, ctx.lang, ctx.ts_exported);
    let forwards_args = !param_info.names.is_empty()
        && check_shallow_wrapper(
            fn_node,
            ctx.lang,
            cyclomatic,
            &param_info.names,
            ctx.limits.passthrough_ratio,
        );
    let is_shallow_wrapper =
        ctx.limits.enforce_shallow_wrappers && public_fn && param_info.names.len() >= 2 && forwards_args;
    let has_boolean_trap = ctx.limits.enforce_boolean_traps
        && public_fn
        && ((ctx.in_seam && param_info.bool_count >= 1) || param_info.bool_count >= 2);
    let has_body = !is_bodyless_signature(fn_node, ctx.lang);
    MeasuredFunction {
        metric: FunctionEntropyMetric {
            qualname,
            start_line,
            loc,
            params,
            cyclomatic,
            cognitive,
            is_shallow_wrapper,
            has_boolean_trap,
        },
        is_public: public_fn,
        has_body,
        is_module_shallow: public_fn && forwards_args,
    }
}

fn is_bodyless_signature(fn_node: &Node<'_, StrDoc<BracesLang>>, lang: BracesLang) -> bool {
    matches!(
        fn_node.kind().as_ref(),
        "abstract_method_signature"
            | "method_signature"
            | "function_signature_item"
            | "method_elem"
            | "method_spec"
    ) || (matches!(lang, BracesLang::Java | BracesLang::Kotlin)
        && fn_node.field("body").is_none()
        && !fn_node.children().any(|c| c.kind() == "function_body"))
}

fn collect_function_nodes<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
    lang: BracesLang,
    out: &mut Vec<Node<'a, StrDoc<BracesLang>>>,
) {
    if lang == BracesLang::Rust && is_rust_cfg_test_item(node) {
        return;
    }
    if is_measured_function_node(node, lang) {
        out.push(node.clone());
    }
    for child in node.children() {
        collect_function_nodes(&child, lang, out);
    }
}

fn collect_non_code_lines(
    source: &str,
    root: &AstGrep<StrDoc<BracesLang>>,
) -> HashSet<usize> {
    let bytes = source.as_bytes();
    let mut is_comment_byte = vec![false; bytes.len()];
    for node in root.root().dfs().filter(|n| n.kind().contains("comment")) {
        let r = node.range();
        let start = r.start.min(bytes.len());
        let end = r.end.min(bytes.len());
        for slot in &mut is_comment_byte[start..end] {
            *slot = true;
        }
    }
    let mut non_code_lines = HashSet::new();
    let mut line_start = 0usize;
    let mut line_no = 1usize;
    while line_start <= bytes.len() {
        let line_end = bytes[line_start..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(bytes.len(), |rel| line_start + rel);
        let has_code = (line_start..line_end)
            .any(|idx| !bytes[idx].is_ascii_whitespace() && !is_comment_byte[idx]);
        if !has_code {
            non_code_lines.insert(line_no);
        }
        if line_end == bytes.len() {
            break;
        }
        line_start = line_end + 1;
        line_no += 1;
    }
    non_code_lines
}

fn count_code_lines_in_range(
    lines: &[&str],
    comment_lines: &HashSet<usize>,
    start_line: usize,
    end_line: usize,
) -> u32 {
    let s = start_line.max(1);
    let e = end_line.min(lines.len());
    if s > e {
        return 0;
    }
    let count = (s..=e).filter(|ln| !comment_lines.contains(ln)).count();
    u32::try_from(count).unwrap_or(u32::MAX)
}
