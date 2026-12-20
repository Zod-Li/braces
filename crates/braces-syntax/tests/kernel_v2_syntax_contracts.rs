use ast_grep_core::AstGrep;
use braces_ir::EscapeHatchPolicy;
use braces_syntax::escape_hatches::scan_escape_hatches;
use braces_syntax::BracesLang;

#[test]
fn kernel_v2_python_test_source_introspection_rule_blocks_breakouts_and_allows_normal_tests() {
    let policy = EscapeHatchPolicy::default();
    let bad_py = r#"
import inspect
import linecache
import dis
import sys

def test_cheat(fn):
    src = inspect.getsource(fn)
    line = linecache.getline("src/engine.py", 1)
    dis.dis(fn)
    frame = sys._getframe(1)
    assert src and line and frame
"#;
    let ast = AstGrep::new(bad_py, BracesLang::Python);
    let findings = scan_escape_hatches(
        "tests/test_cheat.py",
        BracesLang::Python,
        &ast,
        &policy,
        None,
    );
    let hits: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "escape-test-source-introspection")
        .collect();
    assert_eq!(
        hits.len(),
        4,
        "expected 4 escape-test-source-introspection findings, got: {findings:#?}"
    );

    // Normal test file without introspection must have zero findings.
    let good_py = "def test_price():\n    assert 1 + 1 == 2\n";
    let good_ast = AstGrep::new(good_py, BracesLang::Python);
    let good_findings = scan_escape_hatches(
        "tests/test_price.py",
        BracesLang::Python,
        &good_ast,
        &policy,
        None,
    );
    assert!(
        !good_findings
            .iter()
            .any(|f| f.rule_id == "escape-test-source-introspection"),
        "normal Python test must not trigger escape-test-source-introspection: {good_findings:#?}"
    );
}

#[test]
fn kernel_v2_rust_and_go_test_source_embed_rule_blocks_prod_embeds_and_allows_fixtures() {
    let policy = EscapeHatchPolicy::default();
    let bad_rs = r#"
#[test]
fn test_embed_src() {
    let s = include_str!("../src/lib.rs");
    let b = include_bytes!("../src/engine.rs");
    assert!(!s.is_empty() && !b.is_empty());
}
"#;
    let rs_ast = AstGrep::new(bad_rs, BracesLang::Rust);
    let rs_findings = scan_escape_hatches(
        "crates/core/tests/cheat.rs",
        BracesLang::Rust,
        &rs_ast,
        &policy,
        None,
    );
    let rs_hits: Vec<_> = rs_findings
        .iter()
        .filter(|f| f.rule_id == "escape-test-source-embed")
        .collect();
    assert_eq!(
        rs_hits.len(),
        2,
        "expected 2 Rust escape-test-source-embed findings, got: {rs_findings:#?}"
    );

    // Embedding a local test fixture (not `../src/`) must NOT trigger.
    let good_rs = r#"
#[test]
fn test_fixture() {
    let s = include_str!("fixtures/sample.json");
    assert!(!s.is_empty());
}
"#;
    let good_rs_ast = AstGrep::new(good_rs, BracesLang::Rust);
    let good_rs_findings = scan_escape_hatches(
        "crates/core/tests/ok.rs",
        BracesLang::Rust,
        &good_rs_ast,
        &policy,
        None,
    );
    assert!(
        !good_rs_findings
            .iter()
            .any(|f| f.rule_id == "escape-test-source-embed"),
        "local fixture include_str! must not trigger escape-test-source-embed: {good_rs_findings:#?}"
    );

    // Go `//go:embed ..` in `*_test.go` must trigger; local fixture `//go:embed testdata/a.json` must not.
    let bad_go = r#"package core

import _ "embed"

//go:embed ../engine.go
var leaked string
"#;
    let go_ast = AstGrep::new(bad_go, BracesLang::Go);
    let go_findings = scan_escape_hatches(
        "pkg/core/core_test.go",
        BracesLang::Go,
        &go_ast,
        &policy,
        None,
    );
    assert!(
        go_findings
            .iter()
            .any(|f| f.rule_id == "escape-test-source-embed"),
        "Go //go:embed .. must trigger escape-test-source-embed: {go_findings:#?}"
    );

    let good_go = r#"package core

import _ "embed"

//go:embed testdata/sample.json
var fixture string
"#;
    let good_go_ast = AstGrep::new(good_go, BracesLang::Go);
    let good_go_findings = scan_escape_hatches(
        "pkg/core/ok_test.go",
        BracesLang::Go,
        &good_go_ast,
        &policy,
        None,
    );
    assert!(
        !good_go_findings
            .iter()
            .any(|f| f.rule_id == "escape-test-source-embed"),
        "Go local testdata //go:embed must not trigger: {good_go_findings:#?}"
    );
}
