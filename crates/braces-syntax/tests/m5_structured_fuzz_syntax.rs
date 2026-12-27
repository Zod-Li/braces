use ast_grep_core::AstGrep;
use braces_ir::{EntropyLimits, EscapeHatchPolicy, ShapePolicy};
use braces_syntax::codemod::{count_tree_sitter_comments, load_codemod_spec_yaml};
use braces_syntax::entropy::analyze_file_entropy;
use braces_syntax::escape_hatches::{count_test_assertions, scan_escape_hatches};
use braces_syntax::header_lex::{scan_source_header, scan_source_header_bytes};
use braces_syntax::semantic_rules::extract_l2_rule_metadata;
use braces_syntax::shape::newtype_bypass::scan_leaky_unvalidated_newtypes;
use braces_syntax::{BracesLang, ParsedSourceUnit, ScopedTypeEnv, scan_codebase_shape_with_env};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};

fn det_cfg(cases: u32, seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases,
        max_shrink_iters: 32,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        ..ProptestConfig::default()
    }
}

const ALL_LANGS: [BracesLang; 12] = [
    BracesLang::Java,
    BracesLang::Kotlin,
    BracesLang::Python,
    BracesLang::Rust,
    BracesLang::Go,
    BracesLang::TypeScript,
    BracesLang::Tsx,
    BracesLang::JavaScript,
    BracesLang::Sql,
    BracesLang::Yaml,
    BracesLang::Json,
    BracesLang::Bash,
];

fn ext_for(lang: BracesLang) -> &'static str {
    match lang {
        BracesLang::Java => "java",
        BracesLang::Kotlin => "kt",
        BracesLang::Python => "py",
        BracesLang::Rust => "rs",
        BracesLang::Go => "go",
        BracesLang::TypeScript => "ts",
        BracesLang::Tsx => "tsx",
        BracesLang::JavaScript => "js",
        BracesLang::Sql => "sql",
        BracesLang::Yaml => "yaml",
        BracesLang::Json => "json",
        BracesLang::Bash => "sh",
    }
}

fn arb_lang_idx() -> impl Strategy<Value = usize> {
    0usize..ALL_LANGS.len()
}

fn arb_malformed_source() -> impl Strategy<Value = String> {
    let token = prop_oneof![
        Just("pub fn f(a: i32, b: bool) -> Result<Option<i32>, String> {".to_owned()),
        Just("struct S(pub i32); enum E { A, B }".to_owned()),
        Just("class C { constructor(public x: number) {} }".to_owned()),
        Just("def f(x: int = 0):\n    if x > 0:\n        return x\n".to_owned()),
        Just("if (a && b || !c) { return 0; }".to_owned()),
        Just("/* nested /* comment */ // line\n# py comment\n-- sql\n".to_owned()),
        Just("((( [[[ {{{ \"unterminated".to_owned()),
        Just("))) ]]] }}} ;;; ::: => -> ::".to_owned()),
        Just("#[allow(clippy::all)] #[cfg(test)] #[ignore]".to_owned()),
        Just("CREATE TABLE t (id BIGINT NOT NULL, x TEXT);".to_owned()),
        Just("a: &anchor\n  b: *anchor\n  c: [1, 2, {k: v}]\n".to_owned()),
        Just("{\"k\": [true, false, null, -1e99]}\n".to_owned()),
        Just("if [[ \"$x\" == \"y\" ]]; then echo $(cat /etc/passwd); fi\n".to_owned()),
        Just("\u{0000}\u{FEFF}\u{202E}🚀日本語".to_owned()),
        ".{0,48}",
    ];
    prop_oneof![
        // Mixed malformed token stream across syntax, comments, delimiters, and unicode.
        prop::collection::vec(token, 1..=24).prop_map(|parts| parts.join("\n")),
        // Deeply nested delimiters (up to 48 levels) to stress recursive AST walks.
        (1usize..=48usize, prop_oneof![Just(('(', ')')), Just(('{', '}')), Just(('[', ']'))])
            .prop_map(|(depth, (open, close))| {
                let mut s = String::with_capacity(depth * 2 + 16);
                s.push_str("fn deep() { ");
                for _ in 0..depth {
                    s.push(open);
                }
                s.push('x');
                for _ in 0..depth {
                    s.push(close);
                }
                s.push_str(" }");
                s
            }),
        // Arbitrary UTF-8 string.
        ".{0,256}",
    ]
}

fn arb_nested_yaml_input() -> impl Strategy<Value = String> {
    prop_oneof![
        ".{0,256}",
        (1usize..=64usize).prop_map(|d| {
            let mut s = String::from("id: fuzz\nlanguage: rust\nrule:\n");
            for i in 0..d {
                s.push_str(&"  ".repeat(i.min(16)));
                s.push_str("all:\n");
            }
            s.push_str("fix: x\n");
            s
        }),
        prop::collection::vec(
            prop_oneof![
                Just("id: a\n".to_owned()),
                Just("language: python\n".to_owned()),
                Just("rule:\n  pattern: $X\n".to_owned()),
                Just("fix: $X\n".to_owned()),
                Just("semantic:\n  constraints: []\n".to_owned()),
                Just("[[[[[[[[[[".to_owned()),
                Just("{{{{{{{{{{".to_owned()),
                Just("&a [ *a, *a ]\n".to_owned()),
                ".{0,32}",
            ],
            1..=12
        )
        .prop_map(|v| v.concat()),
    ]
}

proptest! {
    #![proptest_config(det_cfg(128, 0x0000_2026_5101))]

    /// Structured Fuzz Target 1:
    /// All 12 Tree-sitter languages (covering the 11+ supported languages) fed random
    /// malformed / deeply-nested / unicode sources must never panic across parsing,
    /// escape-hatch scanning, structural entropy, codebase shape, newtype analysis,
    /// comment counting, assertion counting, and header lexing.
    #[test]
    fn prop_fuzz_11_languages_ast_shape_and_entropy_never_panic(
        lang_idx in arb_lang_idx(),
        source in arb_malformed_source(),
    ) {
        let lang = ALL_LANGS[lang_idx];
        let rel_path = format!("src/fuzz_unit.{}", ext_for(lang));
        let root = AstGrep::new(&source, lang);
        let type_env = ScopedTypeEnv::default();
        let unit = ParsedSourceUnit {
            rel_path: &rel_path,
            lang,
            source: &source,
            root: &root,
            type_env: &type_env,
        };

        let _ = scan_source_header(lang, &source);
        let _ = scan_source_header_bytes(lang, source.as_bytes());
        let _ = count_tree_sitter_comments(lang, &source);
        let _ = count_test_assertions(lang, &root);

        let escape_policy = EscapeHatchPolicy::default();
        let _ = scan_escape_hatches(&rel_path, lang, &root, &escape_policy, Some(&type_env));

        let entropy_limits = EntropyLimits::default();
        if let Some(report) = analyze_file_entropy(&rel_path, lang, &source, &root, &entropy_limits) {
            let max_lines = u32::try_from(source.lines().count().saturating_add(2)).unwrap_or(u32::MAX);
            prop_assert!(report.code_loc <= max_lines);
        }

        let shape_policy = ShapePolicy::default();
        let _ = scan_codebase_shape_with_env(&unit, &shape_policy, &[]);
        let _ = scan_leaky_unvalidated_newtypes(&unit);
    }

    /// Structured Fuzz Target 1b:
    /// Random / deeply nested YAML rule & codemod specs must never panic or OOM.
    #[test]
    fn prop_fuzz_nested_yaml_rules_and_codemod_specs_never_panic(
        raw_yaml in arb_nested_yaml_input(),
    ) {
        let _ = load_codemod_spec_yaml(&raw_yaml);
        let _ = extract_l2_rule_metadata(&raw_yaml);
    }
}
