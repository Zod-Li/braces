use std::path::Path;

use ast_grep_core::AstGrep;
use braces_ir::EntropyLimits;
use braces_syntax::entropy::analyze_file_entropy;
use braces_syntax::{BracesLang, GoBuildClass, peek_file_source_header, scan_source_header};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_file(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(full, content)
}

fn find_fn_shallow(
    rel_path: &str,
    lang: BracesLang,
    source: &str,
    name_suffix: &str,
) -> Result<bool, String> {
    let limits = EntropyLimits {
        enforce_shallow_wrappers: true,
        ..EntropyLimits::default()
    };
    let root = AstGrep::new(source, lang);
    let report = analyze_file_entropy(rel_path, lang, source, &root, &limits)
        .ok_or_else(|| format!("expected entropy report for {rel_path}"))?;
    let metric = report
        .functions
        .iter()
        .find(|f| f.qualname == name_suffix || f.qualname.ends_with(&format!(".{name_suffix}")))
        .ok_or_else(|| format!("missing function `{name_suffix}` in {rel_path}"))?;
    Ok(metric.is_shallow_wrapper)
}

// ============================================================================
// P0-1 — Malformed single-char Go build operators must terminate cleanly
// ============================================================================

#[test]
fn round21_p0_1_malformed_go_build_single_char_ops_terminate_cleanly() {
    for (src, expected_pkg) in [
        ("//go:build linux & darwin\n\npackage foo\n", "foo"),
        ("//go:build a | b\n\npackage bar\n", "bar"),
        ("//go:build (linux & )\n\npackage baz\n", "baz"),
    ] {
        let facts = scan_source_header(BracesLang::Go, src);
        assert_eq!(
            facts.go_build_class,
            GoBuildClass::Conditional,
            "malformed build expr `{src}` must classify as Conditional"
        );
        assert_eq!(
            facts.package_name.as_deref(),
            Some(expected_pkg),
            "must extract package `{expected_pkg}` after malformed build tag"
        );
    }
}

// ============================================================================
// P1-4 — peek_file_source_header across exact 4096-byte chunk boundaries
// ============================================================================

#[test]
fn round21_p1_4_peek_file_source_header_4096_byte_chunk_boundaries() -> TestResult {
    let tmp = TempDir::new()?;

    // Case A: `package com   ` ends exactly at byte 4096, `.example.app;` starts at byte 4096
    let prefix_a = "package com   ";
    let pad_len_a = 4096 - prefix_a.len() - "/*  */\n".len();
    let src_a = format!("/* {} */\n{prefix_a}.example.app;\nclass A {{}}\n", "x".repeat(pad_len_a));
    assert_eq!(src_a.find(".example.app;"), Some(4096));
    write_file(tmp.path(), "A.java", &src_a)?;
    let facts_a = peek_file_source_header(BracesLang::Java, &tmp.path().join("A.java"))
        .ok_or("expected header facts for A.java")?;
    assert_eq!(
        facts_a.package_name.as_deref(),
        Some("com.example.app"),
        "whitespace across 4096B boundary must not truncate package to `com`"
    );

    // Case B: comment opener `/` lands at byte index 4095, `* c */.example.app;` starts at byte 4096
    let prefix_b = "package com ";
    let pad_len_b = 4095 - prefix_b.len() - "/*  */\n".len();
    let src_b = format!(
        "/* {} */\n{prefix_b}/* c */.example.app;\nclass B {{}}\n",
        "x".repeat(pad_len_b)
    );
    assert_eq!(src_b.as_bytes()[4095], b'/');
    assert_eq!(src_b.as_bytes()[4096], b'*');
    write_file(tmp.path(), "B.java", &src_b)?;
    let facts_b = peek_file_source_header(BracesLang::Java, &tmp.path().join("B.java"))
        .ok_or("expected header facts for B.java")?;
    assert_eq!(
        facts_b.package_name.as_deref(),
        Some("com.example.app"),
        "block comment `/` split at byte 4095/4096 must not truncate package"
    );

    // Case C: `//` line comment crosses 4096B boundary before `.example.app;`
    let prefix_c = "package com // ";
    let pad_len_c = 4090 - prefix_c.len() - "/*  */\n".len();
    let src_c = format!(
        "/* {} */\n{prefix_c}crossing_boundary\n.example.app;\nclass C {{}}\n",
        "x".repeat(pad_len_c)
    );
    assert!(src_c.find("package com // ").is_some_and(|i| i < 4096));
    assert!(src_c.find(".example.app;").is_some_and(|i| i > 4096));
    write_file(tmp.path(), "C.java", &src_c)?;
    let facts_c = peek_file_source_header(BracesLang::Java, &tmp.path().join("C.java"))
        .ok_or("expected header facts for C.java")?;
    assert_eq!(
        facts_c.package_name.as_deref(),
        Some("com.example.app"),
        "line comment crossing 4096B boundary must not truncate package"
    );
    Ok(())
}

// ============================================================================
// P1-6 — Shallow wrapper parallel multi-assignment simultaneous RHS semantics
// ============================================================================

#[test]
fn round21_p1_6_shallow_wrapper_parallel_assignment_simultaneous_rhs_semantics() -> TestResult {
    let go_src = r"
package svc

func TransformParallel(a int, b int) int {
    x := a + 1
    x, y := a, x
    return inner(y, b)
}

func PureSwap(a int, b int) int {
    a, b = b, a
    return inner(a, b)
}
";
    assert!(
        !find_fn_shallow("pkg/svc.go", BracesLang::Go, go_src, "TransformParallel")?,
        "Go `x := a + 1; x, y := a, x; return inner(y, b)` passes `a + 1`, must not be shallow"
    );
    assert!(
        find_fn_shallow("pkg/svc.go", BracesLang::Go, go_src, "PureSwap")?,
        "Go `a, b = b, a; return inner(a, b)` is pure passthrough swap, must be shallow"
    );

    let py_src = r"
def transform_parallel(a: int, b: int) -> int:
    x = a + 1
    x, y = a, x
    return inner(y, b)
";
    assert!(
        !find_fn_shallow(
            "src/svc.py",
            BracesLang::Python,
            py_src,
            "transform_parallel"
        )?,
        "Python `x = a + 1; x, y = a, x; return inner(y, b)` must not be flagged shallow"
    );

    let rs_src = r"
pub fn transform_parallel(a: i32, b: i32) -> i32 {
    let x = a + 1;
    let (x, y) = (a, x);
    inner(y, b)
}
";
    assert!(
        !find_fn_shallow(
            "src/svc.rs",
            BracesLang::Rust,
            rs_src,
            "transform_parallel"
        )?,
        "Rust `let x = a + 1; let (x, y) = (a, x); inner(y, b)` must not be flagged shallow"
    );
    Ok(())
}
