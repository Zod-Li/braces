use ast_grep_core::AstGrep;
use braces_syntax::BracesLang;
use braces_syntax::escape_hatches::count_test_assertions;

#[test]
fn e13_rust_proptest_macro_token_tree_counts_nested_assertions_bounded() {
    let src = concat!(
        "proptest! {\n",
        "    #[test]\n",
        "    fn prop_sample(x in 0i32..10i32) {\n",
        "        prop_assert_eq!(x + 1, x);\n",
        "        prop_assert!(x >= 0);\n",
        "        assert_eq!(x + 0, x);\n",
        "    }\n",
        "}\n",
    );
    let root = AstGrep::new(src, BracesLang::Rust);
    let count = count_test_assertions(BracesLang::Rust, &root);
    assert!(
        count >= 3,
        "expected >= 3 assertions counted inside proptest! token_tree, got {count}"
    );

    // Deeply nested macro token_trees (> depth 4) must remain bounded and never stack-overflow.
    let deep = concat!(
        "m1! {\n",
        "  m2! {\n",
        "    m3! {\n",
        "      m4! {\n",
        "        m5! {\n",
        "          m6! {\n",
        "            assert_eq!(1, 1);\n",
        "          }\n",
        "        }\n",
        "      }\n",
        "    }\n",
        "  }\n",
        "}\n",
    );
    let deep_root = AstGrep::new(deep, BracesLang::Rust);
    let _ = count_test_assertions(BracesLang::Rust, &deep_root);
}

#[test]
fn e13_js_ts_nested_assertions_are_counted() {
    let js_src = concat!(
        "test('nested', () => {\n",
        "  assert.doesNotThrow(() => assert.equal(1 + 1, 2));\n",
        "  expect(() => expect(val).toBe(42)).not.toThrow();\n",
        "});\n",
    );
    let js_root = AstGrep::new(js_src, BracesLang::TypeScript);
    let count = count_test_assertions(BracesLang::TypeScript, &js_root);
    assert!(
        count >= 4,
        "expected >= 4 assertions for nested JS/TS assertions, got {count}"
    );
}

#[test]
fn e13_stringify_macro_not_counted_and_prop_assert_eq_tautology_rejected() {
    let fake_macro = concat!(
        "#[test]\n",
        "fn fake_counts() {\n",
        "    let _ = stringify!(assert_eq!(1, 2));\n",
        "    let _ = unknown_custom_macro!(assert_eq!(1, 2));\n",
        "}\n",
    );
    let fake_root = AstGrep::new(fake_macro, BracesLang::Rust);
    assert_eq!(
        count_test_assertions(BracesLang::Rust, &fake_root),
        0,
        "stringify! and non-allowlisted macros must not inflate assertion count"
    );

    let tautology = concat!(
        "proptest! {\n",
        "    #[test]\n",
        "    fn taut(x in 0i32..10i32) {\n",
        "        prop_assert_eq!(x, x);\n",
        "    }\n",
        "}\n",
    );
    let taut_root = AstGrep::new(tautology, BracesLang::Rust);
    assert_eq!(
        count_test_assertions(BracesLang::Rust, &taut_root),
        0,
        "tautological prop_assert_eq!(x, x) must count as 0"
    );

    let real_prop = concat!(
        "proptest! {\n",
        "    #[test]\n",
        "    fn real(x in 0i32..10i32) {\n",
        "        prop_assert_eq!(x + 1, x);\n",
        "        prop_assert!(x >= 0);\n",
        "    }\n",
        "}\n",
    );
    let real_root = AstGrep::new(real_prop, BracesLang::Rust);
    assert!(
        count_test_assertions(BracesLang::Rust, &real_root) >= 2,
        "non-tautological proptest assertions must be counted"
    );
}
