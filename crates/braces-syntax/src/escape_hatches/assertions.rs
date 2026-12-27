use ast_grep_core::tree_sitter::StrDoc;
use ast_grep_core::{AstGrep, Node};

use crate::BracesLang;
use crate::ast_utils::is_non_comment_named;
use crate::normalize::structural_subtree_blake3;

const TEST_LOWER_SUFFIXES: &[&str] = &[
    "_test.py", "_test.go", "_test.rs", "_tests.rs", ".test.ts", ".spec.ts", ".test.tsx",
    ".spec.tsx", ".test.js", ".spec.js", ".test.jsx", ".spec.jsx", ".test.mjs", ".spec.mjs",
    ".test.cjs", ".spec.cjs", ".test.mts", ".spec.mts", ".test.cts", ".spec.cts",
];

const TEST_JVM_EXACT_SUFFIXES: &[&str] = &[
    "Test.java", "Tests.java", "IT.java", "Test.kt", "Tests.kt",
];

/// Returns `true` when `rel_path` belongs to test code rather than production code.
#[must_use]
pub fn is_test_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let clean = norm.trim_start_matches("./");
    let lower = clean.to_ascii_lowercase();
    if is_in_test_dir(&lower) {
        return true;
    }
    if lower.starts_with("src/main/") || lower.contains("/src/main/") {
        return false;
    }
    let orig_fname = clean.rsplit('/').next().unwrap_or(clean);
    let lower_fname = lower.rsplit('/').next().unwrap_or(&lower);
    is_python_test_prefix(lower_fname)
        || TEST_LOWER_SUFFIXES
            .iter()
            .any(|suf| lower_fname.ends_with(suf))
        || TEST_JVM_EXACT_SUFFIXES
            .iter()
            .any(|suf| orig_fname.ends_with(suf))
}

fn is_python_test_prefix(lower_fname: &str) -> bool {
    lower_fname.starts_with("test_")
        && std::path::Path::new(lower_fname)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("py") || e.eq_ignore_ascii_case("pyi"))
}

fn is_in_test_dir(lower: &str) -> bool {
    ["tests/", "__tests__/", "src/test/"]
        .iter()
        .any(|dir| lower.starts_with(dir) || lower.contains(&format!("/{dir}")))
}

const MAX_MACRO_REPARSE_DEPTH: u8 = 4;

/// Counts effective (non-tautological) test assertion constructs inside a parsed test file,
/// excluding assertions located inside disabled/skipped test subtrees.
#[must_use]
pub fn count_test_assertions(lang: BracesLang, root: &AstGrep<StrDoc<BracesLang>>) -> u32 {
    let mut count = 0u32;
    walk_count_assertions(&root.root(), lang, 0, &mut count);
    count
}

fn walk_count_assertions(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
    macro_depth: u8,
    count: &mut u32,
) {
    if super::test_escapes::is_disabled_test_subtree(node, lang) {
        return;
    }
    if is_assertion_node(node, lang) {
        if !is_tautological_assertion(node, lang) {
            *count = count.saturating_add(1);
        }
        if lang == BracesLang::Rust {
            return;
        }
    } else if lang == BracesLang::Rust
        && macro_depth < MAX_MACRO_REPARSE_DEPTH
        && node.kind() == "macro_invocation"
        && reparse_rust_macro_assertions(node, macro_depth, count)
    {
        return;
    }
    for child in node.children() {
        walk_count_assertions(&child, lang, macro_depth, count);
    }
}

fn reparse_rust_macro_assertions(
    node: &Node<'_, StrDoc<BracesLang>>,
    macro_depth: u8,
    count: &mut u32,
) -> bool {
    const ALLOWED_TEST_MACROS: &[&str] = &[
        "proptest",
        "quickcheck",
        "rstest",
        "tokio::test",
        "async_std::test",
        "test_case",
        "cfg_if",
    ];
    let Some(mac_name) = node.field("macro").map(|m| m.text().trim().to_string()) else {
        return false;
    };
    let leaf = mac_name.rsplit("::").next().unwrap_or(&mac_name);
    if !ALLOWED_TEST_MACROS.contains(&mac_name.as_str())
        && !ALLOWED_TEST_MACROS.contains(&leaf)
    {
        return false;
    }
    let Some(tree) = node.children().find(|c| c.kind() == "token_tree") else {
        return false;
    };
    let raw = tree.text();
    let trimmed = raw.trim();
    let Some(inner) = trimmed
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .or_else(|| trimmed.strip_prefix('(').and_then(|s| s.strip_suffix(')')))
        .or_else(|| trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')))
    else {
        return false;
    };
    if !inner.contains("assert") && !inner.contains('!') {
        return false;
    }
    let parsed = AstGrep::new(inner, BracesLang::Rust);
    walk_count_assertions(&parsed.root(), BracesLang::Rust, macro_depth + 1, count);
    true
}

fn is_tautological_assertion(node: &Node<'_, StrDoc<BracesLang>>, lang: BracesLang) -> bool {
    let compact: String = node
        .text()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if is_literal_tautology(&compact) {
        return true;
    }
    if is_structural_equality_tautology(node, lang) {
        return true;
    }
    false
}

fn is_literal_tautology(compact: &str) -> bool {
    if matches!(
        compact,
        "assert!(true)"
            | "assert_eq!(true,true)"
            | "assert_eq!(false,false)"
            | "assert_eq!(1,1)"
            | "assert_eq!(0,0)"
            | "assertTrue"
            | "assertTrue(true)"
            | "Assertions.assertTrue(true)"
            | "Assert.assertTrue(true)"
            | "expect(true).toBe(true)"
            | "expect(false).toBe(false)"
            | "expect(true).toEqual(true)"
            | "expect(1).toBe(1)"
            | "expect(1).toEqual(1)"
            | "assert(true)"
            | "assertTrue(true,)"
    ) {
        return true;
    }
    if let Some(inner) = compact.strip_prefix("assert!(true,")
        && inner.ends_with(')')
    {
        return true;
    }
    false
}

fn is_structural_equality_tautology(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> bool {
    match lang {
        BracesLang::Rust => is_rust_eq_tautology(node),
        BracesLang::Python => is_python_eq_tautology(node),
        BracesLang::Java | BracesLang::Kotlin => is_jvm_eq_tautology(node),
        BracesLang::Go => is_go_eq_tautology(node),
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => {
            is_js_ts_eq_tautology(node)
        }
        _ => false,
    }
}

fn is_rust_eq_tautology(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(macro_name) = node.field("macro").map(|m| m.text().trim().to_string()) else {
        return false;
    };
    let leaf = macro_name.rsplit("::").next().unwrap_or(&macro_name);
    if !matches!(leaf, "assert_eq" | "debug_assert_eq" | "prop_assert_eq") {
        return false;
    }
    let Some(tree) = node.children().find(|c| c.kind() == "token_tree") else {
        return false;
    };
    let raw = tree.text();
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .or_else(|| trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')))
        .or_else(|| trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
        .unwrap_or(trimmed);
    let args = split_top_level_args(inner);
    if args.len() < 2 {
        return false;
    }
    parsed_exprs_structurally_equal(BracesLang::Rust, args[0], args[1])
}

fn is_python_eq_tautology(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    if node.kind() == "assert_statement" {
        if let Some(cmp) = node.children().find(|c| c.kind() == "comparison_operator") {
            let children: Vec<_> = cmp.children().collect();
            let has_eq = children.iter().any(|c| !c.is_named() && c.text().trim() == "==");
            let named: Vec<_> = children.into_iter().filter(is_non_comment_named).collect();
            if has_eq && named.len() == 2 {
                return structural_subtree_blake3(&named[0]) == structural_subtree_blake3(&named[1]);
            }
        }
        return false;
    }
    if node.kind() == "call" && call_target_matches(node, &["self.assertEqual", "assertEqual"]) {
        return two_named_args_equal(node, 0, 1);
    }
    false
}

fn is_jvm_eq_tautology(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    if call_target_matches(node, &["assertEquals", "Assertions.assertEquals", "Assert.assertEquals"]) {
        return two_named_args_equal(node, 0, 1);
    }
    false
}

fn is_go_eq_tautology(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    if call_target_matches(node, &["assert.Equal", "require.Equal"]) {
        return two_named_args_equal(node, 1, 2);
    }
    false
}

fn is_js_ts_eq_tautology(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    let Some(func) = node.field("function") else {
        return false;
    };
    if func.kind() != "member_expression" {
        return false;
    }
    let Some(prop) = func.field("property") else {
        return false;
    };
    if !matches!(prop.text().trim(), "toBe" | "toEqual" | "toStrictEqual") {
        return false;
    }
    let Some(obj) = func.field("object") else {
        return false;
    };
    if obj.kind() != "call_expression"
        || obj.field("function").is_none_or(|f| f.text().trim() != "expect")
    {
        return false;
    }
    let lhs = first_named_arg(&obj);
    let rhs = first_named_arg(node);
    match (lhs, rhs) {
        (Some(a), Some(b)) => structural_subtree_blake3(&a) == structural_subtree_blake3(&b),
        _ => false,
    }
}

fn two_named_args_equal(
    call: &Node<'_, StrDoc<BracesLang>>,
    lhs_idx: usize,
    rhs_idx: usize,
) -> bool {
    let Some(args) = call
        .field("arguments")
        .or_else(|| call.children().find(|c| c.kind().contains("argument")))
    else {
        return false;
    };
    let named: Vec<_> = args
        .children()
        .filter(is_non_comment_named)
        .collect();
    match (named.get(lhs_idx), named.get(rhs_idx)) {
        (Some(a), Some(b)) => structural_subtree_blake3(a) == structural_subtree_blake3(b),
        _ => false,
    }
}

fn first_named_arg<'a>(
    call: &Node<'a, StrDoc<BracesLang>>,
) -> Option<Node<'a, StrDoc<BracesLang>>> {
    let args = call
        .field("arguments")
        .or_else(|| call.children().find(|c| c.kind().contains("argument")))?;
    args.children()
        .find(is_non_comment_named)
}

fn parsed_exprs_structurally_equal(lang: BracesLang, lhs: &str, rhs: &str) -> bool {
    let lhs_wrap = format!("fn __t() {{ let _ = ({lhs}); }}");
    let rhs_wrap = format!("fn __t() {{ let _ = ({rhs}); }}");
    let a = AstGrep::new(&lhs_wrap, lang);
    let b = AstGrep::new(&rhs_wrap, lang);
    structural_subtree_blake3(&a.root()) == structural_subtree_blake3(&b.root())
}

fn split_top_level_args(raw: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut in_quote: Option<char> = None;
    let mut escape = false;
    let mut start = 0usize;
    for (idx, ch) in raw.char_indices() {
        if advance_delimited_char(ch, &mut in_quote, &mut escape) {
            continue;
        }
        match ch {
            '"' | '\'' => in_quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                if let Some(seg) = raw.get(start..idx) {
                    out.push(seg.trim());
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = raw.get(start..).map_or("", str::trim);
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn advance_delimited_char(ch: char, in_quote: &mut Option<char>, escape: &mut bool) -> bool {
    let Some(q) = *in_quote else {
        return false;
    };
    if *escape {
        *escape = false;
    } else if ch == '\\' {
        *escape = true;
    } else if ch == q {
        *in_quote = None;
    }
    true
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
        BracesLang::Java | BracesLang::Kotlin => is_jvm_assertion(kind.as_ref(), node),
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => {
            is_js_ts_assertion(kind.as_ref(), node)
        }
        _ => false,
    }
}

fn is_jvm_assertion(kind: &str, node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    matches!(kind, "method_invocation" | "call_expression")
        && call_target_matches(node, &["assert", "Assertions.", "Assert.", "assertThat"])
}

fn is_js_ts_assertion(kind: &str, node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    kind == "call_expression"
        && !is_chained_expect_inner(node)
        && call_target_matches(node, &["expect", "assert"])
}

fn is_chained_expect_inner(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    node.parent()
        .is_some_and(|p| p.kind() == "member_expression")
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
