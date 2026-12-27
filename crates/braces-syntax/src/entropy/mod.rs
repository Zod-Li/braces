mod complexity;
mod shallow;
mod shallow_bind;
mod shallow_tail;
mod signatures;

use std::collections::{BTreeMap, BTreeSet, HashSet};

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
    let batch = measure_file_functions(&fn_nodes, &measure_ctx);
    let call_edges = if limits.enforce_shallow_modules && !in_seam {
        extract_intra_file_call_edges(&fn_nodes, &batch.fn_qualnames, lang)
    } else {
        Vec::new()
    };
    let is_shallow_module = compute_is_shallow_module(
        limits,
        in_seam,
        batch.pub_counts,
        &batch.chain_metrics,
        &call_edges,
    );
    Some(FileEntropyReport {
        file_path: rel_path.to_string(),
        language: lang.canonical_name().to_string(),
        code_loc,
        functions: batch.functions,
        public_functions: batch.pub_counts.public_functions,
        shallow_public_functions: batch.pub_counts.shallow_public_functions,
        is_shallow_module,
    })
}

struct MeasuredFileBatch {
    functions: Vec<FunctionEntropyMetric>,
    chain_metrics: Vec<FunctionEntropyMetric>,
    fn_qualnames: Vec<String>,
    pub_counts: PubShallowCounts,
}

fn measure_file_functions(
    fn_nodes: &[Node<'_, StrDoc<BracesLang>>],
    measure_ctx: &MeasureCtx<'_>,
) -> MeasuredFileBatch {
    let mut functions = Vec::with_capacity(fn_nodes.len());
    let mut chain_metrics = Vec::with_capacity(fn_nodes.len());
    let mut fn_qualnames = Vec::with_capacity(fn_nodes.len());
    let mut public_functions = 0u32;
    let mut shallow_public_functions = 0u32;
    for fn_node in fn_nodes {
        let measured = measure_function(fn_node, measure_ctx);
        if measured.is_public && measured.has_body {
            public_functions = public_functions.saturating_add(1);
            if measured.forwards_args {
                shallow_public_functions = shallow_public_functions.saturating_add(1);
            }
        }
        let mut chain_m = measured.metric.clone();
        chain_m.is_shallow_wrapper = measured.forwards_args;
        fn_qualnames.push(measured.metric.qualname.clone());
        chain_metrics.push(chain_m);
        functions.push(measured.metric);
    }
    MeasuredFileBatch {
        functions,
        chain_metrics,
        fn_qualnames,
        pub_counts: PubShallowCounts {
            public_functions,
            shallow_public_functions,
        },
    }
}

#[derive(Clone, Copy)]
struct PubShallowCounts {
    public_functions: u32,
    shallow_public_functions: u32,
}

struct LocalFnIndex<'a> {
    qual_set: &'a BTreeSet<&'a str>,
    short_map: &'a BTreeMap<&'a str, Vec<&'a str>>,
}

fn compute_is_shallow_module(
    limits: &EntropyLimits,
    in_seam: bool,
    pub_counts: PubShallowCounts,
    chain_metrics: &[FunctionEntropyMetric],
    call_edges: &[(String, String)],
) -> bool {
    if !limits.enforce_shallow_modules || in_seam {
        return false;
    }
    if !detect_passthrough_chains(chain_metrics, call_edges).is_empty() {
        return true;
    }
    pub_counts.public_functions >= 3
        && (f64::from(pub_counts.shallow_public_functions) / f64::from(pub_counts.public_functions))
            >= limits.max_module_shallow_ratio
}

fn extract_intra_file_call_edges(
    fn_nodes: &[Node<'_, StrDoc<BracesLang>>],
    qualnames: &[String],
    lang: BracesLang,
) -> Vec<(String, String)> {
    let qual_set: BTreeSet<&str> = qualnames.iter().map(String::as_str).collect();
    let mut short_map: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for q in qualnames {
        let short = short_symbol_name(q);
        short_map.entry(short).or_default().push(q.as_str());
    }
    let index = LocalFnIndex {
        qual_set: &qual_set,
        short_map: &short_map,
    };
    let mut edges: BTreeSet<(String, String)> = BTreeSet::new();
    for (fn_node, caller) in fn_nodes.iter().zip(qualnames.iter()) {
        collect_fn_call_edges(fn_node, caller, lang, &index, &mut edges);
    }
    edges.into_iter().collect()
}

fn collect_fn_call_edges(
    fn_node: &Node<'_, StrDoc<BracesLang>>,
    caller: &str,
    lang: BracesLang,
    index: &LocalFnIndex<'_>,
    out: &mut BTreeSet<(String, String)>,
) {
    let Some(body) = fn_node
        .field("body")
        .or_else(|| fn_node.children().find(|c| c.kind() == "function_body"))
    else {
        return;
    };
    walk_calls_in_body(&body, caller, lang, index, out);
}

fn walk_calls_in_body(
    node: &Node<'_, StrDoc<BracesLang>>,
    caller: &str,
    lang: BracesLang,
    index: &LocalFnIndex<'_>,
    out: &mut BTreeSet<(String, String)>,
) {
    for child in node.children() {
        if is_measured_function_node(&child, lang) {
            continue;
        }
        if let Some(raw_callee) = extract_call_target_name(&child)
            && let Some(target) =
                resolve_local_callee(caller, &raw_callee, index.qual_set, index.short_map)
            && target != caller
        {
            out.insert((caller.to_string(), target));
        }
        walk_calls_in_body(&child, caller, lang, index, out);
    }
}

fn extract_call_target_name(node: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    match node.kind().as_ref() {
        "call_expression" | "call" => {
            let func = node.field("function")?;
            extract_callee_ident(&func)
        }
        "method_invocation" => node.field("name").map(|n| n.text().trim().to_string()),
        _ => None,
    }
}

fn extract_callee_ident(func: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    match func.kind().as_ref() {
        "identifier" | "simple_identifier" => Some(func.text().trim().to_string()),
        "scoped_identifier" => func.field("name").map(|n| n.text().trim().to_string()),
        "field_expression" | "selector_expression" => {
            func.field("field").map(|n| n.text().trim().to_string())
        }
        "member_expression" => func.field("property").map(|n| n.text().trim().to_string()),
        "attribute" => func.field("attribute").map(|n| n.text().trim().to_string()),
        _ => None,
    }
}

fn resolve_local_callee(
    caller: &str,
    raw: &str,
    qual_set: &BTreeSet<&str>,
    short_map: &BTreeMap<&str, Vec<&str>>,
) -> Option<String> {
    if qual_set.contains(raw) {
        return Some(raw.to_string());
    }
    if let Some((prefix, _)) = caller.rsplit_once("::") {
        let scoped = format!("{prefix}::{raw}");
        if qual_set.contains(scoped.as_str()) {
            return Some(scoped);
        }
    }
    if let Some((prefix, _)) = caller.rsplit_once('.') {
        let scoped = format!("{prefix}.{raw}");
        if qual_set.contains(scoped.as_str()) {
            return Some(scoped);
        }
    }
    short_map
        .get(raw)
        .filter(|list| list.len() == 1)
        .map(|list| list[0].to_string())
}

fn short_symbol_name(qualname: &str) -> &str {
    let after_colon = qualname.rsplit("::").next().unwrap_or(qualname);
    after_colon.rsplit('.').next().unwrap_or(after_colon)
}

/// Detects `>= 2`-hop shallow passthrough wrapper chains (`A -> B -> C`) across measured functions.
#[must_use]
pub fn detect_passthrough_chains(
    metrics: &[FunctionEntropyMetric],
    call_edges: &[(String, String)],
) -> Vec<Vec<String>> {
    let shallow_set: BTreeSet<&str> = metrics
        .iter()
        .filter(|m| m.is_shallow_wrapper)
        .map(|m| m.qualname.as_str())
        .collect();
    let mut adj: std::collections::BTreeMap<&str, Vec<&str>> = std::collections::BTreeMap::new();
    for (src, dst) in call_edges {
        if shallow_set.contains(src.as_str()) && shallow_set.contains(dst.as_str()) && src != dst {
            adj.entry(src.as_str()).or_default().push(dst.as_str());
        }
    }
    let mut chains = Vec::new();
    for &start in adj.keys() {
        let mut path = vec![start.to_string()];
        let mut cur = start;
        let mut seen = BTreeSet::from([start]);
        while let Some(nexts) = adj.get(cur) {
            let Some(&nxt) = nexts.first() else {
                break;
            };
            if !seen.insert(nxt) {
                break;
            }
            path.push(nxt.to_string());
            cur = nxt;
        }
        if path.len() >= 3 {
            chains.push(path);
        }
    }
    chains
}

struct MeasuredFunction {
    metric: FunctionEntropyMetric,
    is_public: bool,
    has_body: bool,
    forwards_args: bool,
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
        forwards_args,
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
