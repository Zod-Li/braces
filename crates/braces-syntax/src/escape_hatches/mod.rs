mod assertions;
mod cfg_pred;
mod lang_checks;
mod prod_pollution;
mod py_checks;
mod suppressions;
mod test_escapes;
mod test_isolation;
mod ts_checks;

use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, Node};
use braces_ir::{
    DiagnosticFinding, EscapeHatchKind, EscapeHatchPolicy, FindingCategory, Severity, SourceSpan,
    StableFingerprint,
};

use crate::BracesLang;
use crate::jvm_modifiers::{ParsedJvmAnnotation, parse_jvm_annotation_node};
use crate::normalize::{
    AlphaBindingCache, enclosing_symbol_qualname, normalized_subtree_blake3,
    normalized_subtree_blake3_cached,
};
use crate::type_infer::ScopedTypeEnv;

pub use self::assertions::{count_test_assertions, is_test_path};
pub use self::cfg_pred::rust_attr_is_cfg_test;
use self::lang_checks::{
    GoUnsafeBindings, check_go_escape, check_jvm_escape, check_rust_attr_escape, check_rust_escape,
    collect_go_unsafe_bindings,
};
use self::prod_pollution::{check_test_double_pollution, is_rust_test_fn};
use self::py_checks::{PyAnyAliases, check_python_escape, collect_python_any_aliases};
use self::suppressions::{
    detect_comment_suppression, detect_rust_attr_suppression, extract_comment_rationale,
};
use self::ts_checks::check_ts_escape;

pub(super) struct EscapeScanCtx<'a> {
    pub rel_path: &'a str,
    pub lang: BracesLang,
    pub policy: &'a EscapeHatchPolicy,
    pub go_unsafe: GoUnsafeBindings,
    pub py_any_aliases: PyAnyAliases,
    pub type_env: Option<&'a ScopedTypeEnv>,
    pub alpha_cache: AlphaBindingCache,
    pub out: Vec<DiagnosticFinding>,
}

pub(super) struct EscapeSpec<'a> {
    pub rule_id: &'a str,
    pub kind: EscapeHatchKind,
    pub message: &'a str,
    pub reason: Option<String>,
}

/// Scans a production source file for escape hatches across all supported languages.
#[must_use]
pub fn scan_escape_hatches(
    rel_path: &str,
    lang: BracesLang,
    root: &AstGrep<StrDoc<BracesLang>>,
    policy: &EscapeHatchPolicy,
    type_env: Option<&ScopedTypeEnv>,
) -> Vec<DiagnosticFinding> {
    if is_test_path(rel_path) {
        let mut out = test_isolation::scan_test_isolation_escapes(rel_path, lang, &root.root());
        out.extend(test_escapes::scan_test_escapes(rel_path, lang, &root.root()));
        return out;
    }
    let owned_env = type_env.is_none().then(|| ScopedTypeEnv::build(lang, root));
    let effective_env = type_env.or(owned_env.as_ref());
    let root_node = root.root();
    let go_unsafe = if lang == BracesLang::Go {
        collect_go_unsafe_bindings(&root_node)
    } else {
        GoUnsafeBindings::default()
    };
    let py_any_aliases = if lang == BracesLang::Python {
        collect_python_any_aliases(&root_node)
    } else {
        PyAnyAliases::default()
    };
    let mut ctx = EscapeScanCtx {
        rel_path,
        lang,
        policy,
        go_unsafe,
        py_any_aliases,
        type_env: effective_env,
        alpha_cache: AlphaBindingCache::default(),
        out: Vec::new(),
    };
    walk_production_escapes(&root_node, &mut ctx);
    ctx.out
}

fn walk_production_escapes(node: &Node<'_, StrDoc<BracesLang>>, ctx: &mut EscapeScanCtx<'_>) {
    if ctx.lang == BracesLang::Rust {
        if let Some(inner_attr) = find_rust_inner_cfg_test_attr(node) {
            emit_rust_cfg_test_if_forbidden(&inner_attr, ctx);
            return;
        }
        if is_rust_cfg_test_item(node) {
            emit_rust_cfg_test_if_forbidden(node, ctx);
            return;
        }
    }
    check_node_escape(node, ctx);
    for child in node.children() {
        walk_production_escapes(&child, ctx);
    }
}

fn emit_rust_cfg_test_if_forbidden(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &mut EscapeScanCtx<'_>,
) {
    if ctx.policy.should_forbid_inline_tests_and_mocks() {
        let spec = EscapeSpec {
            rule_id: "escape-prod-inline-test",
            kind: EscapeHatchKind::TestPollution,
            message: "Disallow inline `#[cfg(test)]` / `#![cfg(test)]` items in production source files; move tests into isolated `tests/` suites",
            reason: None,
        };
        let finding = build_escape_finding_cached(ctx.rel_path, ctx.lang, node, &spec, &mut ctx.alpha_cache);
        ctx.out.push(finding);
    }
}

fn find_rust_inner_cfg_test_attr<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
) -> Option<Node<'a, StrDoc<BracesLang>>> {
    let container = match node.kind().as_ref() {
        "source_file" => node.clone(),
        "mod_item" => node.children().find(|c| c.kind() == "declaration_list")?,
        _ => return None,
    };
    container
        .children()
        .find(|c| c.kind() == "inner_attribute_item" && rust_attr_is_cfg_test(&c.text()))
}

fn check_node_escape(node: &Node<'_, StrDoc<BracesLang>>, ctx: &mut EscapeScanCtx<'_>) {
    if handle_comment_or_attr_escape(node, ctx) {
        return;
    }
    if ctx.policy.should_forbid_inline_tests_and_mocks() {
        check_inline_test_pollution(node, ctx);
    }
    match ctx.lang {
        BracesLang::Python => check_python_escape(node, ctx),
        BracesLang::Rust => check_rust_escape(node, ctx),
        BracesLang::Go => check_go_escape(node, ctx),
        BracesLang::Java | BracesLang::Kotlin => check_jvm_escape(node, ctx),
        BracesLang::TypeScript | BracesLang::Tsx => check_ts_escape(node, ctx),
        BracesLang::JavaScript => check_js_escape(node, ctx),
        _ => {}
    }
}

fn check_js_escape(node: &Node<'_, StrDoc<BracesLang>>, ctx: &mut EscapeScanCtx<'_>) {
    if node.kind() == "catch_clause" && lang_checks::is_empty_brace_block_child(node) {
        let spec = EscapeSpec {
            rule_id: "escape-js-empty-catch",
            kind: EscapeHatchKind::SilentExceptionSwallow,
            message: "Disallow empty `catch` blocks silently swallowing exceptions",
            reason: None,
        };
        let finding = build_escape_finding_cached(ctx.rel_path, ctx.lang, node, &spec, &mut ctx.alpha_cache);
        ctx.out.push(finding);
    }
}

fn handle_comment_or_attr_escape(
    node: &Node<'_, StrDoc<BracesLang>>,
    ctx: &mut EscapeScanCtx<'_>,
) -> bool {
    let kind = node.kind();
    let is_attr = is_attribute_or_annotation(kind.as_ref(), ctx.lang);
    if !kind.contains("comment") && !is_attr {
        return false;
    }
    if kind.contains("comment") {
        if let Some(hit) = detect_comment_suppression(&node.text(), ctx.lang) {
            emit_suppression_hit(node, hit, ctx);
        }
        return true;
    }
    let trailing_comment = next_same_line_comment(node);
    match ctx.lang {
        BracesLang::Rust => {
            if let Some(hit) = detect_rust_attr_suppression(&node.text(), trailing_comment.as_deref())
            {
                emit_suppression_hit(node, hit, ctx);
            }
            check_rust_attr_escape(node, ctx);
        }
        BracesLang::Java | BracesLang::Kotlin => {
            check_jvm_annotation_suppression(node, trailing_comment.as_deref(), ctx);
        }
        _ => {}
    }
    true
}

fn check_jvm_annotation_suppression(
    node: &Node<'_, StrDoc<BracesLang>>,
    trailing_comment: Option<&str>,
    ctx: &mut EscapeScanCtx<'_>,
) {
    let anns = parse_jvm_annotation_node(node);
    if anns.is_empty() {
        return;
    }
    let reason = extract_jvm_ast_comment_reason(node, trailing_comment);
    let kt_subs: Vec<_> = if ctx.lang == BracesLang::Kotlin {
        node.children()
            .filter(|c| matches!(c.kind().as_ref(), "constructor_invocation" | "user_type"))
            .collect()
    } else {
        Vec::new()
    };
    for (idx, ann) in anns.iter().enumerate() {
        let Some((rule_id, kind, message)) = classify_jvm_suppression_ann(ann, ctx) else {
            continue;
        };
        let target_node = if kt_subs.len() == anns.len() && kt_subs.len() > 1 {
            &kt_subs[idx]
        } else {
            node
        };
        let spec = EscapeSpec {
            rule_id,
            kind,
            message,
            reason: reason.clone(),
        };
        ctx.out
            .push(build_escape_finding(ctx.rel_path, ctx.lang, target_node, &spec));
    }
}

fn classify_jvm_suppression_ann(
    ann: &ParsedJvmAnnotation,
    ctx: &EscapeScanCtx<'_>,
) -> Option<(&'static str, EscapeHatchKind, &'static str)> {
    let target = resolve_jvm_suppression_target_name(ann, ctx.type_env)?;
    match_standard_jvm_suppression(target.trim(), ctx.lang)
}

fn resolve_jvm_suppression_target_name(
    ann: &ParsedJvmAnnotation,
    type_env: Option<&ScopedTypeEnv>,
) -> Option<String> {
    if ann.full_name.contains('.') {
        return Some(ann.full_name.clone());
    }
    let Some(env) = type_env else {
        return Some(ann.short_name.clone());
    };
    if let Some(src) = env.imported_fn_sources.get(&ann.short_name) {
        let orig = env.dealias_symbol(&ann.short_name);
        return Some(format!("{src}.{orig}"));
    }
    let resolved = env.resolve_type_alias_chain(env.dealias_symbol(&ann.short_name));
    if resolved.contains('.') {
        return Some(resolved);
    }
    if let Some(src) = env.imported_fn_sources.get(&resolved) {
        let orig = env.dealias_symbol(&resolved);
        return Some(format!("{src}.{orig}"));
    }
    if env.local_declared_types.contains(&resolved)
        && !matches!(env.current_pkg.as_deref(), Some("java.lang" | "kotlin"))
    {
        return None;
    }
    Some(resolved)
}

fn match_standard_jvm_suppression(
    target: &str,
    lang: BracesLang,
) -> Option<(&'static str, EscapeHatchKind, &'static str)> {
    if matches!(
        target,
        "Generated"
            | "javax.annotation.Generated"
            | "jakarta.annotation.Generated"
            | "javax.annotation.processing.Generated"
            | "lombok.Generated"
    ) {
        return Some((
            "escape-mutation-skip",
            EscapeHatchKind::MutationSkip,
            "Found `@Generated` annotation bypassing PITest mutation coverage",
        ));
    }
    if target.contains('.') {
        if target == "java.lang.SuppressWarnings" {
            return Some((
                "escape-suppression-java",
                EscapeHatchKind::LintSuppression,
                "Found `@SuppressWarnings` suppression annotation",
            ));
        }
        if lang == BracesLang::Kotlin && target == "kotlin.Suppress" {
            return Some((
                "escape-suppression-kotlin",
                EscapeHatchKind::LintSuppression,
                "Found `@Suppress(...)` Kotlin suppression annotation",
            ));
        }
        return None;
    }
    if target == "SuppressWarnings" {
        return Some((
            "escape-suppression-java",
            EscapeHatchKind::LintSuppression,
            "Found `@SuppressWarnings` suppression annotation",
        ));
    }
    if lang == BracesLang::Kotlin && target == "Suppress" {
        return Some((
            "escape-suppression-kotlin",
            EscapeHatchKind::LintSuppression,
            "Found `@Suppress(...)` Kotlin suppression annotation",
        ));
    }
    None
}

fn extract_jvm_ast_comment_reason(
    node: &Node<'_, StrDoc<BracesLang>>,
    trailing_comment: Option<&str>,
) -> Option<String> {
    for desc in node.dfs() {
        if desc.kind().contains("comment")
            && let Some(reason) = extract_comment_rationale(&desc.text())
        {
            return Some(reason);
        }
    }
    trailing_comment.and_then(extract_comment_rationale)
}

fn emit_suppression_hit(
    node: &Node<'_, StrDoc<BracesLang>>,
    hit: suppressions::SuppressionHit,
    ctx: &mut EscapeScanCtx<'_>,
) {
    let spec = EscapeSpec {
        rule_id: hit.rule_id,
        kind: hit.kind,
        message: hit.message,
        reason: hit.reason,
    };
    ctx.out
        .push(build_escape_finding(ctx.rel_path, ctx.lang, node, &spec));
}

fn check_inline_test_pollution(node: &Node<'_, StrDoc<BracesLang>>, ctx: &mut EscapeScanCtx<'_>) {
    if ctx.lang == BracesLang::Rust && is_rust_test_fn(node) {
        let spec = EscapeSpec {
            rule_id: "escape-prod-inline-test",
            kind: EscapeHatchKind::TestPollution,
            message: "Disallow `#[test]` functions in production source files; move tests into isolated `tests/` suites",
            reason: None,
        };
        let finding = build_escape_finding_cached(ctx.rel_path, ctx.lang, node, &spec, &mut ctx.alpha_cache);
        ctx.out.push(finding);
    }
    check_test_double_pollution(node, ctx);
}

fn next_same_line_comment(node: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    let end_line = node.end_pos().line();
    let mut cur = node.clone();
    for _ in 0..4 {
        let mut next = cur.next();
        while let Some(sib) = next {
            if sib.start_pos().line() > end_line {
                break;
            }
            if sib.kind().contains("comment") {
                return Some(sib.text().to_string());
            }
            next = sib.next();
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent.end_pos().line() != end_line {
            break;
        }
        cur = parent;
    }
    None
}

fn is_attribute_or_annotation(kind: &str, lang: BracesLang) -> bool {
    match lang {
        BracesLang::Rust => kind == "attribute_item" || kind == "inner_attribute_item",
        BracesLang::Java | BracesLang::Kotlin => {
            matches!(kind, "marker_annotation" | "annotation" | "file_annotation")
        }
        _ => false,
    }
}

/// Returns `true` when `node` is a Rust item gated by a strictly test-only `#[cfg(...)]` attribute.
#[must_use]
pub fn is_rust_cfg_test_item(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let kind = node.kind();
    if kind == "inner_attribute_item" {
        return rust_attr_is_cfg_test(&node.text());
    }
    if matches!(kind.as_ref(), "mod_item" | "source_file")
        && find_rust_inner_cfg_test_attr(node).is_some()
    {
        return true;
    }
    if !matches!(
        kind.as_ref(),
        "mod_item"
            | "function_item"
            | "impl_item"
            | "struct_item"
            | "enum_item"
            | "trait_item"
            | "type_item"
            | "use_declaration"
            | "macro_definition"
            | "const_item"
            | "static_item"
    ) {
        return false;
    }
    let mut prev = node.prev();
    while let Some(sib) = prev {
        if sib.kind() == "attribute_item" && rust_attr_is_cfg_test(&sib.text()) {
            return true;
        }
        if !sib.kind().contains("comment") && sib.kind() != "attribute_item" {
            break;
        }
        prev = sib.prev();
    }
    false
}

pub(super) fn build_escape_finding(
    rel_path: &str,
    lang: BracesLang,
    node: &Node<'_, StrDoc<BracesLang>>,
    spec: &EscapeSpec<'_>,
) -> DiagnosticFinding {
    let ast_hash = normalized_subtree_blake3(node);
    assemble_escape_finding(rel_path, lang, node, spec, &ast_hash)
}

pub(super) fn build_escape_finding_cached(
    rel_path: &str,
    lang: BracesLang,
    node: &Node<'_, StrDoc<BracesLang>>,
    spec: &EscapeSpec<'_>,
    alpha_cache: &mut AlphaBindingCache,
) -> DiagnosticFinding {
    let ast_hash = normalized_subtree_blake3_cached(node, alpha_cache);
    assemble_escape_finding(rel_path, lang, node, spec, &ast_hash)
}

fn assemble_escape_finding(
    rel_path: &str,
    lang: BracesLang,
    node: &Node<'_, StrDoc<BracesLang>>,
    spec: &EscapeSpec<'_>,
    ast_hash: &str,
) -> DiagnosticFinding {
    let qualname = enclosing_symbol_qualname(node, lang);
    let fingerprint = StableFingerprint::compute("braces-escape", spec.rule_id, &qualname, ast_hash);
    let start = node.start_pos();
    let end = node.end_pos();
    let severity = match spec.kind {
        EscapeHatchKind::SilentExceptionSwallow
        | EscapeHatchKind::FabricatedDomainDefault
        | EscapeHatchKind::SignatureSniffing
        | EscapeHatchKind::TestPollution
        | EscapeHatchKind::TestFocusHijack => Severity::Error,
        _ => Severity::Warning,
    };
    DiagnosticFinding {
        tool: "braces-escape".to_string(),
        rule_id: spec.rule_id.to_string(),
        category: FindingCategory::EscapeHatch,
        severity,
        message: spec.message.to_string(),
        file_path: rel_path.to_string(),
        span: SourceSpan {
            start_line: u32::try_from(start.line() + 1).unwrap_or(u32::MAX),
            start_col: u32::try_from(start.column(node) + 1).unwrap_or(u32::MAX),
            end_line: u32::try_from(end.line() + 1).unwrap_or(u32::MAX),
            end_col: u32::try_from(end.column(node) + 1).unwrap_or(u32::MAX),
        },
        fingerprint,
        suppression_reason: spec.reason.clone(),
        description: None,
        proof_class: None,
        shape_metric: None,
    }
}
