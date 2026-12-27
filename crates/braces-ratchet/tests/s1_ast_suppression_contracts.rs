use braces_ir::{WaiverFile, WaiverRecord};
use braces_ratchet::{scan_inline_suppressions, validate_inline_waivers};

fn single_waiver(id: &str, rule: &str) -> WaiverFile {
    WaiverFile {
        waivers: vec![WaiverRecord {
            id: id.to_owned(),
            rule: rule.to_owned(),
            path_glob: "crates/**".to_owned(),
            owner: "@sec".to_owned(),
            expires: "2099-12-31".to_owned(),
            reason: "scoped exception".to_owned(),
        }],
    }
}

#[test]
fn e11_same_line_dual_allow_attributes_are_isolated_with_distinct_cols() {
    let src = "#[allow(dead_code)] #[allow(clippy::all)] // waiver:W-DC\npub fn f() {}\n";
    let sups = scan_inline_suppressions("crates/core/src/lib.rs", src);
    assert_eq!(sups.len(), 2, "expected 2 independent attributes");
    assert_eq!(sups[0].line, 1);
    assert_eq!(sups[1].line, 1);
    assert!(
        sups[0].col < sups[1].col,
        "distinct columns required: {:?} vs {:?}",
        sups[0].col,
        sups[1].col
    );
    assert_eq!(sups[0].lint_tokens, vec!["dead_code"]);
    assert_eq!(sups[1].lint_tokens, vec!["clippy::all"]);

    let wf = single_waiver("W-DC", "dead_code");
    let findings = validate_inline_waivers(&wf, &sups, "2026-12-26");
    assert_eq!(findings.len(), 1, "second attribute must NOT be waived");
    assert_eq!(findings[0].rule_id, "waiver-rule-mismatch");
    assert_eq!(findings[0].span.start_col, sups[1].col);
}

#[test]
fn e11_same_line_dual_allow_with_attr_reason_waiver_blocks_unwaived_sibling() {
    let src = concat!(
        "#[allow(dead_code, reason = \"waiver:W-DC\")] #[allow(unused_variables)]\n",
        "pub fn g() {}\n",
    );
    let sups = scan_inline_suppressions("crates/core/src/lib.rs", src);
    assert_eq!(sups.len(), 2);
    assert_eq!(sups[0].waiver_id.as_deref(), Some("W-DC"));
    assert_eq!(sups[1].waiver_id, None);
    assert_ne!(sups[0].col, sups[1].col);

    let wf = single_waiver("W-DC", "dead_code");
    let findings = validate_inline_waivers(&wf, &sups, "2026-12-26");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "waiver-missing-id");
    assert_eq!(findings[0].span.start_col, sups[1].col);
}

#[test]
fn e12_rust_lifetime_with_same_line_waiver_passes_and_does_not_corrupt_ast() {
    let src = concat!(
        "pub fn borrow<'a>(x: &'a str) -> &'a str { x }\n",
        "#[allow(dead_code)] pub fn helper<'a>(s: &'a str) -> &'a str { s } // waiver:W-LIFE\n",
        "pub fn benign<'a, 'b>(a: &'a str, _b: &'b str) -> &'a str { a }\n",
    );
    let sups = scan_inline_suppressions("crates/core/src/lib.rs", src);
    assert_eq!(sups.len(), 1);
    assert_eq!(sups[0].line, 2);
    assert_eq!(sups[0].col, 1);
    assert_eq!(sups[0].lint_tokens, vec!["dead_code"]);
    assert_eq!(sups[0].waiver_id.as_deref(), Some("W-LIFE"));

    let wf = single_waiver("W-LIFE", "dead_code");
    let findings = validate_inline_waivers(&wf, &sups, "2026-12-26");
    assert!(
        findings.is_empty(),
        "valid waiver alongside Rust lifetimes must pass: {findings:?}"
    );
}

#[test]
fn ast_scanner_extracts_col_and_lint_tokens_across_languages() {
    let go_src = "package p\nfunc f() {} //nolint:errcheck,unused waiver:W-GO\n";
    let go_sups = scan_inline_suppressions("crates/pkg/a.go", go_src);
    assert_eq!(go_sups.len(), 1);
    assert_eq!(go_sups[0].lint_tokens, vec!["errcheck", "unused"]);
    assert!(go_sups[0].col > 1);

    let java_src = "class A { @SuppressWarnings(\"unchecked\") void m() {} }\n";
    let java_sups = scan_inline_suppressions("crates/jvm/A.java", java_src);
    assert_eq!(java_sups.len(), 1);
    assert_eq!(java_sups[0].lint_tokens, vec!["unchecked"]);
    assert!(java_sups[0].col > 1);

    let kt_src = "class K { @Suppress(\"UNCHECKED_CAST\", \"unused\") fun m() {} }\n";
    let kt_sups = scan_inline_suppressions("crates/jvm/K.kt", kt_src);
    assert_eq!(kt_sups.len(), 1);
    assert_eq!(kt_sups[0].lint_tokens, vec!["UNCHECKED_CAST", "unused"]);
    assert!(kt_sups[0].col > 1);
}
