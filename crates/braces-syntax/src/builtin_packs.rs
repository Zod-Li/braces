//! Embedded built-in starter best-practice rule packs across all supported languages.

/// Single embedded rule YAML and its paired `valid`/`invalid` verification test YAML.
#[derive(Debug, Clone, Copy)]
pub struct BuiltinPackEntry {
    pub pack: &'static str,
    pub rule_yaml: &'static str,
    pub test_yaml: &'static str,
}

macro_rules! pack_entry {
    ($pack:literal, $name:literal) => {
        BuiltinPackEntry {
            pack: $pack,
            rule_yaml: include_str!(concat!("../../../packs/", $pack, "/rules/", $name, ".yml")),
            test_yaml: include_str!(concat!(
                "../../../packs/",
                $pack,
                "/rule-tests/",
                $name,
                "-test.yml"
            )),
        }
    };
}

/// Complete registry of all 74 built-in universal best-practice rules and their self-tests.
pub const BUILTIN_PACK_ENTRIES: &[BuiltinPackEntry] = &[
    // Rust (9)
    pack_entry!("rust", "rs-no-expect-in-prod"),
    pack_entry!("rust", "rs-no-dbg-macro"),
    pack_entry!("rust", "rs-no-todo-unimplemented"),
    pack_entry!("rust", "rs-no-panic-in-lib"),
    pack_entry!("rust", "rs-no-mem-forget"),
    pack_entry!("rust", "rs-no-unwrap-err"),
    pack_entry!("rust", "rs-prefer-is-empty"),
    pack_entry!("rust", "rs-no-float-equality"),
    pack_entry!("rust", "rs-no-clone-on-copy-primitive"),
    // Python (10)
    pack_entry!("python", "py-no-bare-except"),
    pack_entry!("python", "py-no-mutable-default-arg"),
    pack_entry!("python", "py-no-eval-exec"),
    pack_entry!("python", "py-no-subprocess-shell-true"),
    pack_entry!("python", "py-no-yaml-unsafe-load"),
    pack_entry!("python", "py-no-naive-utcnow"),
    pack_entry!("python", "py-no-assert-in-prod"),
    pack_entry!("python", "py-no-is-literal-comparison"),
    pack_entry!("python", "py-no-float-decimal"),
    pack_entry!("python", "py-no-float-equality"),
    // Go (9)
    pack_entry!("go", "go-no-deprecated-ioutil"),
    pack_entry!("go", "go-no-errors-new-sprintf"),
    pack_entry!("go", "go-no-insecure-tls-skip-verify"),
    pack_entry!("go", "go-no-weak-crypto-hash"),
    pack_entry!("go", "go-no-context-todo"),
    pack_entry!("go", "go-no-shell-command-exec"),
    pack_entry!("go", "go-no-defer-in-loop"),
    pack_entry!("go", "go-no-time-equality-operator"),
    pack_entry!("go", "go-no-float-equality"),
    // Java (10)
    pack_entry!("java", "java-no-bigdecimal-float-or-double"),
    pack_entry!("java", "java-no-string-equality"),
    pack_entry!("java", "java-no-typed-string-equality"),
    pack_entry!("java", "java-no-boxed-primitive-equality"),
    pack_entry!("java", "java-no-print-stack-trace"),
    pack_entry!("java", "java-no-system-out-err"),
    pack_entry!("java", "java-no-catch-throwable"),
    pack_entry!("java", "java-no-weak-hash-algorithm"),
    pack_entry!("java", "java-no-runtime-exec"),
    pack_entry!("java", "java-no-equals-null"),
    // Kotlin (6)
    pack_entry!("kotlin", "kt-no-bigdecimal-float-or-double"),
    pack_entry!("kotlin", "kt-no-double-bang"),
    pack_entry!("kotlin", "kt-no-global-scope"),
    pack_entry!("kotlin", "kt-no-run-blocking-in-prod"),
    pack_entry!("kotlin", "kt-no-println-in-prod"),
    pack_entry!("kotlin", "kt-no-todo-call"),
    // TypeScript (9)
    pack_entry!("typescript", "ts-no-as-any"),
    pack_entry!("typescript", "ts-no-non-null-assertion"),
    pack_entry!("typescript", "ts-no-loose-equality"),
    pack_entry!("typescript", "ts-no-eval"),
    pack_entry!("typescript", "ts-no-var"),
    pack_entry!("typescript", "ts-no-debugger"),
    pack_entry!("typescript", "ts-no-console-log"),
    pack_entry!("typescript", "ts-no-parseint-number"),
    pack_entry!("typescript", "ts-no-for-in-array"),
    // TSX (5)
    pack_entry!("tsx", "tsx-no-as-any"),
    pack_entry!("tsx", "tsx-no-dangerously-set-inner-html"),
    pack_entry!("tsx", "tsx-no-target-blank-unsafe"),
    pack_entry!("tsx", "tsx-no-debugger"),
    pack_entry!("tsx", "tsx-no-console-log"),
    // JavaScript (7)
    pack_entry!("javascript", "js-no-var"),
    pack_entry!("javascript", "js-no-loose-equality"),
    pack_entry!("javascript", "js-no-eval"),
    pack_entry!("javascript", "js-no-inner-html"),
    pack_entry!("javascript", "js-no-debugger"),
    pack_entry!("javascript", "js-no-empty-catch"),
    pack_entry!("javascript", "js-no-console-log"),
    // Bash (5)
    pack_entry!("bash", "sh-no-curl-pipe-shell"),
    pack_entry!("bash", "sh-no-eval"),
    pack_entry!("bash", "sh-no-rm-rf-root"),
    pack_entry!("bash", "sh-no-backticks"),
    pack_entry!("bash", "sh-no-chmod-777"),
    // SQL (4)
    pack_entry!("sql", "sql-no-delete-without-where"),
    pack_entry!("sql", "sql-no-update-without-where"),
    pack_entry!("sql", "sql-no-select-star"),
    pack_entry!("sql", "sql-no-drop-without-if-exists"),
];
