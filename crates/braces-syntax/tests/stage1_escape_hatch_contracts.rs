use ast_grep_core::AstGrep;
use braces_ir::{DiagnosticFinding, EscapeHatchPolicy, FindingCategory, Severity};
use braces_syntax::BracesLang;
use braces_syntax::escape_hatches::{count_test_assertions, scan_escape_hatches};

fn scan_with_default(rel_path: &str, lang: BracesLang, src: &str) -> Vec<DiagnosticFinding> {
    let policy = EscapeHatchPolicy::default();
    let root = AstGrep::new(src, lang);
    scan_escape_hatches(rel_path, lang, &root, &policy, None)
}

fn assert_mutation_skip_pair(
    rel_path: &str,
    lang: BracesLang,
    src: &str,
    unreasoned_line: u32,
    reasoned_line: u32,
    expected_reason_fragment: &str,
) {
    let hits: Vec<_> = scan_with_default(rel_path, lang, src)
        .into_iter()
        .filter(|f| f.rule_id == "escape-mutation-skip")
        .collect();
    assert_eq!(
        hits.len(),
        2,
        "expected 2 escape-mutation-skip findings in {rel_path}: {hits:#?}"
    );
    assert!(
        hits.iter()
            .any(|f| f.span.start_line == unreasoned_line && f.suppression_reason.is_none()),
        "expected unreasoned escape-mutation-skip on line {unreasoned_line} in {rel_path}: {hits:#?}"
    );
    assert!(
        hits.iter().any(|f| {
            f.span.start_line == reasoned_line
                && f.suppression_reason
                    .as_deref()
                    .is_some_and(|r| r.contains(expected_reason_fragment))
        }),
        "expected reasoned escape-mutation-skip containing `{expected_reason_fragment}` on line {reasoned_line} in {rel_path}: {hits:#?}"
    );
}

#[test]
fn js_ts_test_focus_hijack_detected_as_error_only_on_focus_calls() {
    let ts_src = r"
describe.only('suite', () => {
  it.only('focused it', () => {
    expect(compute(1)).toBe(2);
  });
  test.only('focused test', () => {
    expect(compute(2)).toBe(4);
  });
  fit('jasmine fit', () => {
    expect(compute(3)).toBe(6);
  });
});
fdescribe('jasmine fdescribe', () => {
  it('normal', () => {
    expect(compute(4)).toBe(8);
  });
});
";
    let findings = scan_with_default("tests/a.test.ts", BracesLang::TypeScript, ts_src);
    let focus_hits: Vec<_> = findings
        .iter()
        .filter(|f| f.rule_id == "escape-test-focus-hijack")
        .collect();

    assert_eq!(
        focus_hits.len(),
        5,
        "expected 5 focus-hijack findings (describe.only, it.only, test.only, fit, fdescribe), got: {focus_hits:#?}"
    );
    for hit in &focus_hits {
        assert_eq!(hit.severity, Severity::Error);
        assert_eq!(hit.category, FindingCategory::EscapeHatch);
    }

    let js_src = "it.only('js focus', () => { expect(fnA()).toBe(1); });\n";
    let js_hits = scan_with_default("tests/a.test.js", BracesLang::JavaScript, js_src);
    assert!(
        js_hits
            .iter()
            .any(|f| f.rule_id == "escape-test-focus-hijack" && f.severity == Severity::Error)
    );

    let clean_ts = r"
describe('normal suite', () => {
  it('runs cleanly', () => {
    const fit = computeFit(1);
    expect(fit).toBe(2);
  });
  test('also clean', () => {
    expect(fitModel(2)).toBe(4);
  });
});
";
    let clean_hits = scan_with_default("tests/clean.test.ts", BracesLang::TypeScript, clean_ts);
    assert!(
        !clean_hits
            .iter()
            .any(|f| f.rule_id == "escape-test-focus-hijack"),
        "normal tests must not trigger escape-test-focus-hijack: {clean_hits:#?}"
    );
}

#[test]
fn disabled_tests_detected_in_rust_go_and_jsts() {
    let rs_src = r"
#[test]
#[ignore]
fn ignored_one() { assert_eq!(work(1), 2); }

#[cfg(false)]
#[test]
fn cfg_false_one() { assert_eq!(work(1), 2); }

#[cfg(any())]
#[test]
fn cfg_any_one() { assert_eq!(work(1), 2); }

#[test]
fn active_one() { assert_eq!(work(1), 2); }
";
    let rs_disabled: Vec<_> = scan_with_default("tests/foo.rs", BracesLang::Rust, rs_src)
        .into_iter()
        .filter(|f| f.rule_id == "escape-test-disabled")
        .collect();
    assert_eq!(rs_disabled.len(), 3, "expected 3 disabled Rust tests: {rs_disabled:#?}");

    let go_src = r#"
package pkg

import "testing"

func TestSkippedA(t *testing.T) {
    t.Skip("flaky")
}

func TestSkippedB(t *testing.T) {
    t.SkipNow()
}

func TestActive(t *testing.T) {
    if work(1) != 2 { t.Fatalf("bad") }
}
"#;
    let go_disabled: Vec<_> = scan_with_default("pkg/a_test.go", BracesLang::Go, go_src)
        .into_iter()
        .filter(|f| f.rule_id == "escape-test-disabled")
        .collect();
    assert_eq!(go_disabled.len(), 2, "expected 2 disabled Go tests: {go_disabled:#?}");

    let ts_src = r"
it.skip('skipped it', () => { expect(work(1)).toBe(2); });
test.todo('unimplemented test');
xit('skipped xit', () => { expect(work(1)).toBe(2); });
it('active', () => { expect(work(1)).toBe(2); });
";
    let ts_disabled: Vec<_> = scan_with_default("tests/a.test.ts", BracesLang::TypeScript, ts_src)
        .into_iter()
        .filter(|f| f.rule_id == "escape-test-disabled")
        .collect();
    assert_eq!(ts_disabled.len(), 3, "expected 3 disabled TS tests: {ts_disabled:#?}");
}

#[test]
fn disabled_tests_detected_in_java_and_kotlin() {
    let java_src = r"
class ATest {
    @Disabled
    @Test
    void disabledTest() { assertEquals(2, work(1)); }

    @Ignore
    @Test
    void ignoredTest() { assertEquals(2, work(1)); }

    @Test
    void activeTest() { assertEquals(2, work(1)); }
}
";
    let java_disabled: Vec<_> = scan_with_default("src/test/A.java", BracesLang::Java, java_src)
        .into_iter()
        .filter(|f| f.rule_id == "escape-test-disabled")
        .collect();
    assert_eq!(
        java_disabled.len(),
        2,
        "expected 2 disabled Java tests (@Disabled, @Ignore), got: {java_disabled:#?}"
    );

    let kt_src = r#"
class ATest {
    @Disabled("pending")
    @Test
    fun disabledKt() { assertEquals(2, work(1)) }

    @Ignore
    @Test
    fun ignoredKt() { assertEquals(2, work(1)) }
}
"#;
    let kt_disabled: Vec<_> = scan_with_default("src/test/ATest.kt", BracesLang::Kotlin, kt_src)
        .into_iter()
        .filter(|f| f.rule_id == "escape-test-disabled")
        .collect();
    assert_eq!(
        kt_disabled.len(),
        2,
        "expected 2 disabled Kotlin tests (@Disabled, @Ignore), got: {kt_disabled:#?}"
    );
}

#[test]
fn python_disabled_tests_flag_skip_and_non_strict_xfail_but_allow_strict_xfail() {
    let py_disabled_src = r#"
import pytest

@pytest.mark.skip(reason="broken")
def test_skip_decorator():
    assert work(1) == 2

def test_imperative_skip():
    pytest.skip("env missing")
    assert work(1) == 2

@pytest.mark.xfail
def test_bare_xfail():
    assert work(1) == 2

@pytest.mark.xfail(reason="known bug")
def test_unstrict_xfail():
    assert work(1) == 2

@pytest.mark.xfail(strict=False)
def test_explicit_false_xfail():
    assert work(1) == 2
"#;
    let disabled_hits: Vec<_> =
        scan_with_default("tests/test_a.py", BracesLang::Python, py_disabled_src)
            .into_iter()
            .filter(|f| f.rule_id == "escape-test-disabled")
            .collect();
    assert_eq!(
        disabled_hits.len(),
        5,
        "expected 5 disabled Python tests, got: {disabled_hits:#?}"
    );

    let py_strict_xfail = r#"
import pytest

@pytest.mark.xfail(strict=True)
def test_strict_xfail_only():
    assert work(1) == 2

@pytest.mark.xfail(reason="expected failure", strict=True)
def test_strict_xfail_with_reason():
    assert work(1) == 2
"#;
    let strict_hits: Vec<_> =
        scan_with_default("tests/test_strict.py", BracesLang::Python, py_strict_xfail)
            .into_iter()
            .filter(|f| f.rule_id == "escape-test-disabled")
            .collect();
    assert!(
        strict_hits.is_empty(),
        "@pytest.mark.xfail(strict=True) must NOT trigger escape-test-disabled: {strict_hits:#?}"
    );
}

#[test]
fn count_test_assertions_skips_disabled_subtrees_in_rust_ts_and_python() {
    let rs_only_disabled = r"
#[test]
#[ignore]
fn ignored_test() {
    assert_eq!(compute(1), 2);
    assert!(is_valid(2));
}

#[cfg(false)]
#[test]
fn cfg_false_test() {
    assert_eq!(compute(2), 4);
}

#[cfg(any())]
#[test]
fn cfg_any_test() {
    assert_eq!(compute(3), 6);
}
";
    assert_eq!(
        count_test_assertions(BracesLang::Rust, &AstGrep::new(rs_only_disabled, BracesLang::Rust)),
        0
    );
    let rs_mixed = format!(
        "{rs_only_disabled}\n#[test]\nfn active() {{\n    assert_eq!(compute(4), 8);\n    assert!(is_valid(8));\n}}\n"
    );
    assert_eq!(
        count_test_assertions(BracesLang::Rust, &AstGrep::new(&rs_mixed, BracesLang::Rust)),
        2
    );

    let ts_only_disabled = "it.skip('disabled', () => { expect(compute(1)).toBe(2); });\n";
    assert_eq!(
        count_test_assertions(
            BracesLang::TypeScript,
            &AstGrep::new(ts_only_disabled, BracesLang::TypeScript)
        ),
        0
    );
    let ts_mixed = r"
it.skip('disabled', () => {
  expect(compute(1)).toBe(2);
});
xit('also disabled', () => {
  expect(compute(3)).toBe(6);
});
it('active', () => {
  expect(compute(4)).toBe(8);
});
";
    assert_eq!(
        count_test_assertions(
            BracesLang::TypeScript,
            &AstGrep::new(ts_mixed, BracesLang::TypeScript)
        ),
        1
    );

    let py_only_disabled = "@pytest.mark.skip\ndef test_disabled():\n    assert compute(1) == 2\n";
    assert_eq!(
        count_test_assertions(
            BracesLang::Python,
            &AstGrep::new(py_only_disabled, BracesLang::Python)
        ),
        0
    );
    let py_mixed = format!(
        "{py_only_disabled}\ndef test_active():\n    assert compute(2) == 4\n    assert compute(3) == 6\n"
    );
    assert_eq!(
        count_test_assertions(BracesLang::Python, &AstGrep::new(&py_mixed, BracesLang::Python)),
        2
    );
}

#[test]
fn count_test_assertions_skips_disabled_subtrees_in_java_and_go() {
    let java_only_disabled = r"
class ATest {
    @Disabled
    @Test
    void testDisabled() {
        assertEquals(2, compute(1));
    }
}
";
    assert_eq!(
        count_test_assertions(
            BracesLang::Java,
            &AstGrep::new(java_only_disabled, BracesLang::Java)
        ),
        0
    );

    let java_mixed = r"
class ATest {
    @Disabled
    @Test
    void testDisabled() {
        assertEquals(2, compute(1));
    }

    @Test
    void testActive() {
        assertEquals(4, compute(2));
    }
}
";
    assert_eq!(
        count_test_assertions(BracesLang::Java, &AstGrep::new(java_mixed, BracesLang::Java)),
        1
    );

    let go_only_disabled = r#"
package pkg

import "testing"

func TestDisabled(t *testing.T) {
    t.Skip("flaky")
    if compute(1) != 2 {
        t.Fatalf("mismatch")
    }
}
"#;
    assert_eq!(
        count_test_assertions(BracesLang::Go, &AstGrep::new(go_only_disabled, BracesLang::Go)),
        0
    );

    let go_mixed = r#"
package pkg

import "testing"

func TestDisabled(t *testing.T) {
    t.Skip("flaky")
    if compute(1) != 2 {
        t.Fatalf("mismatch")
    }
}

func TestActive(t *testing.T) {
    if compute(2) != 4 {
        t.Fatalf("mismatch")
    }
}
"#;
    assert_eq!(
        count_test_assertions(BracesLang::Go, &AstGrep::new(go_mixed, BracesLang::Go)),
        1
    );
}

#[test]
fn mutation_skip_directives_detected_in_production_paths_with_reason_extraction() {
    let rs_prod = r"
#[mutants::skip]
pub fn unreasoned_skip() -> i32 { 1 }

#[cfg_attr(test, mutants::skip)] // -- reason: pure logging helper
pub fn reasoned_cfg_skip() -> i32 { 2 }
";
    assert_mutation_skip_pair(
        "src/engine.rs",
        BracesLang::Rust,
        rs_prod,
        2,
        5,
        "pure logging helper",
    );

    let ts_prod = r"
// Stryker disable next-line
export function a(): number { return 1; }

// Stryker disable next-line -- reason: equivalent mutant
export function b(): number { return 2; }
";
    assert_mutation_skip_pair(
        "src/engine.ts",
        BracesLang::TypeScript,
        ts_prod,
        2,
        5,
        "equivalent mutant",
    );

    let py_prod = r"
def a():
    return 1  # pragma: no mutate

def b():
    return 2  # pragma: no mutate -- reason: telemetry only
";
    assert_mutation_skip_pair(
        "src/engine.py",
        BracesLang::Python,
        py_prod,
        3,
        6,
        "telemetry only",
    );

    let java_prod = r"
public class Engine {
    @Generated
    public int a() { return 1; }

    @Generated // -- reason: generated mapper
    public int b() { return 2; }
}
";
    assert_mutation_skip_pair(
        "src/Engine.java",
        BracesLang::Java,
        java_prod,
        3,
        6,
        "generated mapper",
    );
}

#[test]
fn hunter_js_ts_obfuscated_focus_skip_each_and_single_arg_fit_non_fp() {
    let focus_src = r#"
it["only"]("bracket focus", () => { expect(work(1)).toBe(2); });
test.only.each([[1]])("t", fn);
it/*c*/.only("comment focus", () => { expect(work(2)).toBe(4); });
"#;
    let focus_hits: Vec<_> =
        scan_with_default("tests/hunter.test.ts", BracesLang::TypeScript, focus_src)
            .into_iter()
            .filter(|f| f.rule_id == "escape-test-focus-hijack")
            .collect();
    assert_eq!(
        focus_hits.len(),
        3,
        "expected 3 obfuscated JS/TS focus-hijack hits, got: {focus_hits:#?}"
    );
    assert!(focus_hits.iter().all(|f| f.severity == Severity::Error));

    let skip_each_src = r#"
describe.skip.each([[1]])("s", () => {
  it("inner", () => {
    expect(work(3)).toBe(6);
  });
});
"#;
    let skip_hits: Vec<_> =
        scan_with_default("tests/skip_each.test.ts", BracesLang::TypeScript, skip_each_src)
            .into_iter()
            .filter(|f| f.rule_id == "escape-test-disabled")
            .collect();
    assert!(
        !skip_hits.is_empty(),
        "describe.skip.each must be flagged as escape-test-disabled"
    );
    assert_eq!(
        count_test_assertions(
            BracesLang::TypeScript,
            &AstGrep::new(skip_each_src, BracesLang::TypeScript)
        ),
        0
    );

    let single_arg_fit = r"
it('fits curve', () => {
  const result = fit(data);
  expect(result).toBe(expected);
});
";
    let fit_hits: Vec<_> =
        scan_with_default("tests/fit_non_fp.test.ts", BracesLang::TypeScript, single_arg_fit)
            .into_iter()
            .filter(|f| f.rule_id == "escape-test-focus-hijack")
            .collect();
    assert!(
        fit_hits.is_empty(),
        "single-arg fit(data) must not false-positive escape-test-focus-hijack: {fit_hits:#?}"
    );
}

#[test]
fn hunter_rust_cfg_attr_ignore_prelude_stmt_cfg_and_root_mutants_skip() {
    let rs_disabled_src = r"
#[cfg_attr(all(), ignore)]
#[test]
fn t_cfg_attr_ignore() { assert_eq!(work(1), 2); }

#[core::prelude::v1::ignore]
#[test]
fn t_prelude_ignore() { assert_eq!(work(2), 4); }

#[cfg(not(all()))]
#[test]
fn t_cfg_not_all() { assert_eq!(work(3), 6); }

#[cfg(all(false))]
#[test]
fn t_cfg_all_false() { assert_eq!(work(4), 8); }

#[test]
fn t_stmt_cfg_false() {
    #[cfg(false)]
    assert_eq!(a, b);
}
";
    let disabled_hits: Vec<_> =
        scan_with_default("tests/hunter_rs.rs", BracesLang::Rust, rs_disabled_src)
            .into_iter()
            .filter(|f| f.rule_id == "escape-test-disabled")
            .collect();
    assert_eq!(
        disabled_hits.len(),
        5,
        "expected 5 Rust disabled-test hits across cfg_attr/prelude/cfg/stmt forms, got: {disabled_hits:#?}"
    );
    assert_eq!(
        count_test_assertions(
            BracesLang::Rust,
            &AstGrep::new(rs_disabled_src, BracesLang::Rust)
        ),
        0
    );

    let rs_with_active = format!(
        "{rs_disabled_src}\n#[test]\nfn t_active_sibling() {{\n    #[cfg(false)]\n    assert_eq!(a, b);\n    assert_eq!(work(5), 10);\n}}\n"
    );
    assert_eq!(
        count_test_assertions(
            BracesLang::Rust,
            &AstGrep::new(&rs_with_active, BracesLang::Rust)
        ),
        1
    );

    let rs_mutants = "#[::mutants::skip]\npub fn compute() -> i32 { 42 }\n";
    let mutant_hits: Vec<_> = scan_with_default("src/engine.rs", BracesLang::Rust, rs_mutants)
        .into_iter()
        .filter(|f| f.rule_id == "escape-mutation-skip")
        .collect();
    assert_eq!(
        mutant_hits.len(),
        1,
        "#[::mutants::skip] must be intercepted as escape-mutation-skip: {mutant_hits:#?}"
    );
}

#[test]
fn hunter_python_xfail_string_decoy_multiline_strict_and_multispace_mutation_skip() {
    let py_decoy = r"
import pytest

@pytest.mark.xfail(reason='broken, strict=True, todo')
def test_decoy_strict_in_string():
    assert work(1) == 2
";
    let decoy_hits: Vec<_> =
        scan_with_default("tests/test_decoy.py", BracesLang::Python, py_decoy)
            .into_iter()
            .filter(|f| f.rule_id == "escape-test-disabled")
            .collect();
    assert_eq!(
        decoy_hits.len(),
        1,
        "single-quoted strict=True decoy inside reason must still flag escape-test-disabled: {decoy_hits:#?}"
    );

    let py_multiline_strict = r"
import pytest

@pytest.mark.xfail(
    strict=True # ok
)
def test_multiline_strict():
    assert work(1) == 2
";
    let multiline_hits: Vec<_> = scan_with_default(
        "tests/test_multiline_strict.py",
        BracesLang::Python,
        py_multiline_strict,
    )
    .into_iter()
    .filter(|f| f.rule_id == "escape-test-disabled")
    .collect();
    assert!(
        multiline_hits.is_empty(),
        "multiline strict=True with inline comment must not false-positive: {multiline_hits:#?}"
    );

    let py_multispace_mutate = "def f():\n    return 1  # pragma:   no   mutate\n";
    let py_mut_hits: Vec<_> =
        scan_with_default("src/engine.py", BracesLang::Python, py_multispace_mutate)
            .into_iter()
            .filter(|f| f.rule_id == "escape-mutation-skip")
            .collect();
    assert_eq!(py_mut_hits.len(), 1, "multi-space pragma no mutate must be flagged");

    let ts_multispace_stryker = "// Stryker   disable\nexport function f(): number { return 1; }\n";
    let ts_mut_hits: Vec<_> = scan_with_default(
        "src/engine.ts",
        BracesLang::TypeScript,
        ts_multispace_stryker,
    )
    .into_iter()
    .filter(|f| f.rule_id == "escape-mutation-skip")
    .collect();
    assert_eq!(ts_mut_hits.len(), 1, "multi-space Stryker disable must be flagged");
}

#[test]
fn hunter_go_non_testing_receiver_skip_non_fp_and_conditional_t_skip() {
    let go_non_t_skip = r#"
package pkg

import "testing"

func TestIterSkip(t *testing.T) {
    iter := newIter()
    iter.Skip(2)
    if iter.Value() != 3 {
        t.Fatalf("unexpected value")
    }
}
"#;
    let non_t_hits: Vec<_> = scan_with_default("pkg/iter_test.go", BracesLang::Go, go_non_t_skip)
        .into_iter()
        .filter(|f| f.rule_id == "escape-test-disabled")
        .collect();
    assert!(
        non_t_hits.is_empty(),
        "non-testing.T iter.Skip(2) must not trigger escape-test-disabled: {non_t_hits:#?}"
    );
    assert_eq!(
        count_test_assertions(BracesLang::Go, &AstGrep::new(go_non_t_skip, BracesLang::Go)),
        1
    );

    let go_cond_skip = r#"
package pkg

import "testing"

func TestConditionalSkip(t *testing.T) {
    if true {
        t.Skip("reason: flaky env")
    }
    if work(1) != 2 {
        t.Fatalf("unexpected")
    }
}
"#;
    let cond_hits: Vec<_> = scan_with_default("pkg/cond_test.go", BracesLang::Go, go_cond_skip)
        .into_iter()
        .filter(|f| f.rule_id == "escape-test-disabled")
        .collect();
    assert_eq!(
        cond_hits.len(),
        1,
        "conditional t.Skip must trigger escape-test-disabled: {cond_hits:#?}"
    );
    assert_eq!(
        count_test_assertions(BracesLang::Go, &AstGrep::new(go_cond_skip, BracesLang::Go)),
        0
    );
}

#[test]
fn hunter_jvm_custom_fqn_ignore_non_fp_and_kotlin_object_java_interface_disabled() {
    let java_custom = r"
class CustomTest {
    @com.acme.Ignore
    @Test
    void runsNormally() {
        assertEquals(2, work(1));
    }
}
";
    let java_custom_hits: Vec<_> =
        scan_with_default("src/test/CustomTest.java", BracesLang::Java, java_custom)
            .into_iter()
            .filter(|f| f.rule_id == "escape-test-disabled")
            .collect();
    assert!(
        java_custom_hits.is_empty(),
        "@com.acme.Ignore must not false-positive escape-test-disabled: {java_custom_hits:#?}"
    );

    let kt_custom = r"
class CustomTest {
    @com.acme.Ignore
    @Test
    fun runsNormally() {
        assertEquals(2, work(1))
    }
}
";
    let kt_custom_hits: Vec<_> =
        scan_with_default("src/test/CustomTest.kt", BracesLang::Kotlin, kt_custom)
            .into_iter()
            .filter(|f| f.rule_id == "escape-test-disabled")
            .collect();
    assert!(
        kt_custom_hits.is_empty(),
        "Kotlin @com.acme.Ignore must not false-positive: {kt_custom_hits:#?}"
    );

    let kt_ignored_object = r"
@Ignore
object SuiteTests {
    @Test
    fun skippedMember() {
        assertEquals(2, work(1))
    }
}
";
    assert_eq!(
        count_test_assertions(
            BracesLang::Kotlin,
            &AstGrep::new(kt_ignored_object, BracesLang::Kotlin)
        ),
        0
    );

    let java_disabled_iface = r"
@Disabled
interface ContractTests {
    @Test
    default void skippedDefault() {
        assertEquals(2, work(1));
    }
}
";
    assert_eq!(
        count_test_assertions(
            BracesLang::Java,
            &AstGrep::new(java_disabled_iface, BracesLang::Java)
        ),
        0
    );
}
