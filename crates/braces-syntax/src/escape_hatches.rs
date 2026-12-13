use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, Node};
use braces_ir::{
    DiagnosticFinding, EscapeHatchKind, EscapeHatchPolicy, FindingCategory, Severity, SourceSpan,
    StableFingerprint,
};

use crate::BracesLang;
use crate::normalize::{enclosing_symbol_qualname, normalized_subtree_blake3};

/// Returns `true` when `rel_path` belongs to test code rather than production code.
#[must_use]
pub fn is_test_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    if lower.starts_with("tests/")
        || lower.contains("/tests/")
        || lower.contains("/__tests__/")
        || lower.contains("/src/test/")
    {
        return true;
    }
    is_test_filename(file_name)
}

const TEST_FILE_SUFFIXES: &[&str] = &[
    "_test.py",
    "_test.go",
    "_test.rs",
    "_tests.rs",
    "test.java",
    "tests.java",
    "test.kt",
    ".test.ts",
    ".spec.ts",
    ".test.tsx",
    ".spec.tsx",
];

fn is_test_filename(file_name: &str) -> bool {
    file_name.starts_with("test_") || TEST_FILE_SUFFIXES.iter().any(|suf| file_name.ends_with(suf))
}

/// Counts effective test assertion constructs inside a parsed test file.
#[must_use]
pub fn count_test_assertions(lang: BracesLang, root: &AstGrep<StrDoc<BracesLang>>) -> u32 {
    let mut count = 0u32;
    for node in root.root().dfs() {
        if is_assertion_node(&node, lang) {
            count = count.saturating_add(1);
        }
    }
    count
}

fn is_assertion_node(node: &Node<'_, StrDoc<BracesLang>>, lang: BracesLang) -> bool {
    let kind = node.kind();
    match lang {
        BracesLang::Python => is_python_assertion(kind.as_ref(), node),
        BracesLang::Rust => is_rust_assertion(kind.as_ref(), node),
        BracesLang::Go => {
            kind == "call_expression"
                && call_target_matches(node, &["t.Error", "t.Fatal", "assert.", "require."])
        }
        BracesLang::Java | BracesLang::Kotlin => {
            matches!(kind.as_ref(), "method_invocation" | "call_expression")
                && call_target_matches(node, &["assert", "Assertions.", "Assert.", "assertThat"])
        }
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => {
            kind == "call_expression" && call_target_matches(node, &["expect", "assert"])
        }
        _ => false,
    }
}

fn is_python_assertion(kind: &str, node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    kind == "assert_statement"
        || (kind == "call" && call_target_matches(node, &["assert", "pytest.raises", "self.assert"]))
}

fn is_rust_assertion(kind: &str, node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    kind == "macro_invocation"
        && node
            .field("macro")
            .is_some_and(|m| m.text().contains("assert"))
}

fn call_target_matches(node: &Node<'_, StrDoc<BracesLang>>, prefixes: &[&str]) -> bool {
    let text = node.text();
    let head = text.split('(').next().unwrap_or(&text).trim();
    prefixes
        .iter()
        .any(|p| head.starts_with(p) || head.contains(&format!(".{p}")))
}

struct EscapeScanCtx<'a> {
    rel_path: &'a str,
    lang: BracesLang,
    policy: &'a EscapeHatchPolicy,
    out: Vec<DiagnosticFinding>,
}

struct EscapeSpec<'a> {
    rule_id: &'a str,
    kind: EscapeHatchKind,
    message: &'a str,
    reason: Option<String>,
}

/// Scans a production source file for escape hatches across all supported languages.
#[must_use]
pub fn scan_escape_hatches(
    rel_path: &str,
    lang: BracesLang,
    root: &AstGrep<StrDoc<BracesLang>>,
    policy: &EscapeHatchPolicy,
) -> Vec<DiagnosticFinding> {
    if is_test_path(rel_path) {
        return Vec::new();
    }
    let mut ctx = EscapeScanCtx {
        rel_path,
        lang,
        policy,
        out: Vec::new(),
    };
    walk_production_escapes(&root.root(), &mut ctx);
    ctx.out
}

fn walk_production_escapes(node: &Node<'_, StrDoc<BracesLang>>, ctx: &mut EscapeScanCtx<'_>) {
    if ctx.lang == BracesLang::Rust && is_rust_cfg_test_item(node) {
        return;
    }
    check_node_escape(node, ctx);
    for child in node.children() {
        walk_production_escapes(&child, ctx);
    }
}

fn check_node_escape(node: &Node<'_, StrDoc<BracesLang>>, ctx: &mut EscapeScanCtx<'_>) {
    let kind = node.kind();
    if kind.contains("comment") || is_attribute_or_annotation(kind.as_ref(), ctx.lang) {
        if let Some((rule_id, msg, reason)) = detect_suppression(&node.text()) {
            let spec = EscapeSpec {
                rule_id,
                kind: EscapeHatchKind::LintSuppression,
                message: msg,
                reason,
            };
            ctx.out.push(build_escape_finding(ctx.rel_path, ctx.lang, node, &spec));
        }
        return;
    }
    match ctx.lang {
        BracesLang::Python => check_python_escape(node, ctx),
        BracesLang::Rust => check_rust_escape(node, ctx),
        BracesLang::Java | BracesLang::Kotlin => check_jvm_escape(node, ctx),
        BracesLang::TypeScript | BracesLang::Tsx => check_ts_escape(node, ctx),
        _ => {}
    }
}

fn is_attribute_or_annotation(kind: &str, lang: BracesLang) -> bool {
    match lang {
        BracesLang::Rust => kind == "attribute_item" || kind == "inner_attribute_item",
        BracesLang::Java | BracesLang::Kotlin => {
            kind == "marker_annotation" || kind == "annotation"
        }
        _ => false,
    }
}

fn detect_suppression(raw: &str) -> Option<(&'static str, &'static str, Option<String>)> {
    let patterns: &[(&str, &str, &str)] = &[
        ("# noqa", "escape-suppression-noqa", "发现 `# noqa` lint 抑制指令"),
        ("# type: ignore", "escape-suppression-type-ignore", "发现 `# type: ignore` 类型抑制指令"),
        ("@SuppressWarnings", "escape-suppression-java", "发现 `@SuppressWarnings` 警告抑制注解"),
        ("#[allow(", "escape-suppression-rust", "发现 `#[allow(...)]` Clippy/Rustc 抑制属性"),
        ("@ts-ignore", "escape-suppression-ts", "发现 `@ts-ignore` 类型抑制指令"),
        ("@ts-expect-error", "escape-suppression-ts", "发现 `@ts-expect-error` 类型抑制指令"),
        ("//nolint", "escape-suppression-go", "发现 `//nolint` Go lint 抑制指令"),
        ("// nolint", "escape-suppression-go", "发现 `// nolint` Go lint 抑制指令"),
        ("ast-grep-ignore", "escape-suppression-astgrep", "发现 `ast-grep-ignore` 规则抑制注释"),
    ];
    for (needle, rule_id, message) in patterns {
        if let Some(pos) = raw.find(needle) {
            let tail = &raw[pos + needle.len()..];
            let reason = extract_suppression_reason(tail);
            return Some((rule_id, message, reason));
        }
    }
    None
}

fn extract_suppression_reason(tail: &str) -> Option<String> {
    let cleaned = tail
        .trim()
        .trim_end_matches("*/")
        .trim()
        .trim_start_matches(|c: char| matches!(c, ')' | ']' | '}' | '"' | '\''))
        .trim();
    let candidate = cleaned
        .split_once("--")
        .or_else(|| cleaned.split_once("because"))
        .or_else(|| cleaned.split_once("reason:"))
        .or_else(|| cleaned.split_once(':'))
        .map(|(_, rhs)| rhs.trim());
    let text = candidate.filter(|s| !s.is_empty())?;
    if text.len() >= 4 {
        Some(text.to_string())
    } else {
        None
    }
}

fn check_python_escape(node: &Node<'_, StrDoc<BracesLang>>, ctx: &mut EscapeScanCtx<'_>) {
    let spec = match node.kind().as_ref() {
        "type" if is_python_any_type(node) => Some(EscapeSpec {
            rule_id: "escape-py-dynamic-any",
            kind: EscapeHatchKind::DynamicAny,
            message: "使用 `Any` 类型注解逃避静态类型检查",
            reason: None,
        }),
        "except_clause" if is_python_silent_pass(node) => Some(EscapeSpec {
            rule_id: "escape-py-silent-swallow",
            kind: EscapeHatchKind::SilentExceptionSwallow,
            message: "发现 `except ...: pass` 静默吞异常",
            reason: None,
        }),
        "call" if is_python_fabricated_domain_default(node, &ctx.policy.domain_default_fields) => {
            Some(EscapeSpec {
                rule_id: "escape-py-fabricated-domain-default",
                kind: EscapeHatchKind::FabricatedDomainDefault,
                message: "禁止对领域核心字段使用 `getattr(..., 字面量默认值)` 伪造默认值",
                reason: None,
            })
        }
        _ => None,
    };
    if let Some(found) = spec {
        ctx.out.push(build_escape_finding(ctx.rel_path, ctx.lang, node, &found));
    }
}

fn is_python_any_type(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    node.dfs().any(|n| n.kind() == "identifier" && n.text() == "Any")
}

fn is_python_silent_pass(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(block) = node.children().find(|c| c.kind() == "block") else {
        return false;
    };
    let stmts: Vec<_> = block
        .children()
        .filter(|c| !c.kind().contains("comment") && c.is_named())
        .collect();
    stmts.len() == 1
        && (stmts[0].kind() == "pass_statement"
            || (stmts[0].kind() == "expression_statement" && stmts[0].text().trim() == "..."))
}

fn is_python_fabricated_domain_default(
    node: &Node<'_, StrDoc<BracesLang>>,
    domain_fields: &[String],
) -> bool {
    let Some(func) = node.field("function") else {
        return false;
    };
    if func.text().trim() != "getattr" {
        return false;
    }
    let Some(args) = node.field("arguments") else {
        return false;
    };
    let named_args: Vec<_> = args
        .children()
        .filter(|c| c.is_named() && !c.kind().contains("comment"))
        .collect();
    if named_args.len() < 3 {
        return false;
    }
    let attr_raw = named_args[1].text();
    let attr = attr_raw.trim().trim_matches(|c| c == '"' || c == '\'');
    let default_val = named_args[2].text();
    let default_trim = default_val.trim();
    if default_trim == "None" {
        return false;
    }
    domain_fields.iter().any(|f| f == attr)
}

fn check_rust_escape(node: &Node<'_, StrDoc<BracesLang>>, ctx: &mut EscapeScanCtx<'_>) {
    let kind = node.kind();
    let spec = if kind == "unsafe_block" {
        Some(EscapeSpec {
            rule_id: "escape-rs-unsafe",
            kind: EscapeHatchKind::UnsafeBlock,
            message: "生产代码禁止新增 `unsafe` 代码块",
            reason: None,
        })
    } else if kind == "call_expression" && is_rust_unwrap_call(node) {
        Some(EscapeSpec {
            rule_id: "escape-rs-unwrap",
            kind: EscapeHatchKind::UnsafeBlock,
            message: "生产代码禁止 `.unwrap()` panic 逃逸；请使用 `?` 或显式错误处理",
            reason: None,
        })
    } else {
        None
    };
    if let Some(found) = spec {
        ctx.out.push(build_escape_finding(ctx.rel_path, ctx.lang, node, &found));
    }
}

fn is_rust_unwrap_call(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(func) = node.field("function") else {
        return false;
    };
    func.kind() == "field_expression"
        && func
            .field("field")
            .is_some_and(|f| f.text().trim() == "unwrap")
}

fn check_jvm_escape(node: &Node<'_, StrDoc<BracesLang>>, ctx: &mut EscapeScanCtx<'_>) {
    let kind = node.kind();
    let spec = if kind == "catch_clause" && is_empty_brace_block_child(node) {
        Some(EscapeSpec {
            rule_id: "escape-jvm-empty-catch",
            kind: EscapeHatchKind::SilentExceptionSwallow,
            message: "禁止空 `catch` 块静默吞异常",
            reason: None,
        })
    } else if matches!(kind.as_ref(), "method_invocation" | "call_expression")
        && node.text().contains("setAccessible(true)")
    {
        Some(EscapeSpec {
            rule_id: "escape-jvm-reflection-bypass",
            kind: EscapeHatchKind::ReflectionBypass,
            message: "禁止通过 `setAccessible(true)` 绕过封装边界",
            reason: None,
        })
    } else {
        None
    };
    if let Some(found) = spec {
        ctx.out.push(build_escape_finding(ctx.rel_path, ctx.lang, node, &found));
    }
}

fn check_ts_escape(node: &Node<'_, StrDoc<BracesLang>>, ctx: &mut EscapeScanCtx<'_>) {
    let kind = node.kind();
    let spec = if kind == "predefined_type"
        && node.text().trim() == "any"
        && !is_inside_as_expression(node)
    {
        Some(EscapeSpec {
            rule_id: "escape-ts-any-type",
            kind: EscapeHatchKind::DynamicAny,
            message: "禁止使用 `any` 类型注解逃避 TypeScript 类型约束",
            reason: None,
        })
    } else if kind == "catch_clause" && is_empty_brace_block_child(node) {
        Some(EscapeSpec {
            rule_id: "escape-ts-empty-catch",
            kind: EscapeHatchKind::SilentExceptionSwallow,
            message: "禁止空 `catch` 块静默吞异常",
            reason: None,
        })
    } else {
        None
    };
    if let Some(found) = spec {
        ctx.out.push(build_escape_finding(ctx.rel_path, ctx.lang, node, &found));
    }
}

fn is_inside_as_expression(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    node.parent()
        .is_some_and(|p| p.kind() == "as_expression")
}

fn is_empty_brace_block_child(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(block) = node
        .children()
        .find(|c| matches!(c.kind().as_ref(), "block" | "statement_block" | "statements"))
    else {
        return false;
    };
    !block
        .children()
        .any(|c| c.is_named() && !c.kind().contains("comment"))
}

pub(crate) fn is_rust_cfg_test_item(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    if node.kind() != "mod_item" {
        return false;
    }
    let mut prev = node.prev();
    while let Some(sib) = prev {
        if sib.kind() == "attribute_item" && sib.text().contains("cfg(test)") {
            return true;
        }
        if !sib.kind().contains("comment") && sib.kind() != "attribute_item" {
            break;
        }
        prev = sib.prev();
    }
    false
}

fn build_escape_finding(
    rel_path: &str,
    lang: BracesLang,
    node: &Node<'_, StrDoc<BracesLang>>,
    spec: &EscapeSpec<'_>,
) -> DiagnosticFinding {
    let qualname = enclosing_symbol_qualname(node, lang);
    let ast_hash = normalized_subtree_blake3(node);
    let fingerprint = StableFingerprint::compute("braces-escape", spec.rule_id, &qualname, &ast_hash);
    let start = node.start_pos();
    let end = node.end_pos();
    let severity = match spec.kind {
        EscapeHatchKind::SilentExceptionSwallow | EscapeHatchKind::FabricatedDomainDefault => {
            Severity::Error
        }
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
        fix_suggestion: None,
    }
}
