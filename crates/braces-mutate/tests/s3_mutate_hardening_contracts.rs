use std::path::Path;

use braces_ir::{MutationReportFormat, WaiverFile, WaiverRecord};
use braces_mutate::{
    AuditedSkipContext, DiffFileHunk, IngestOptions, evaluate_mutation_report_with_skips,
    ingest_mutation_report,
};

#[test]
fn e17_empty_report_fails_closed_on_mutable_diff_by_default() {
    let hunks = [DiffFileHunk {
        file_path: "src/pricing.rs".to_owned(),
        added_lines: vec![1, 2],
        stmt_ranges: Vec::new(),
        deleted_anchors: Vec::new(),
        has_mutable_ast: true,
    }];
    let opts = IngestOptions {
        format: MutationReportFormat::BracesJsonl,
        min_kill_ratio: 0.85,
        hunks: &hunks,
        require_non_empty_on_mutable_diff: true,
    };
    let res = ingest_mutation_report("", &opts);
    assert!(
        res.is_err(),
        "empty mutation report on mutable diff must fail closed: {res:?}"
    );
}

#[test]
fn e17_skip_audit_fails_closed_on_empty_or_invalid_path_glob() {
    let tmp = tempfile::tempdir();
    let Ok(dir) = tmp else {
        return;
    };
    let src_dir = dir.path().join("src");
    let _ = std::fs::create_dir_all(&src_dir);
    let _ = std::fs::write(
        src_dir.join("pricing.rs"),
        "// braces:mutate-skip waiver:W-BAD\npub fn p() -> i32 { 1 }\n",
    );
    let hunks = [DiffFileHunk {
        file_path: "src/pricing.rs".to_owned(),
        added_lines: vec![1, 2],
        stmt_ranges: Vec::new(),
        deleted_anchors: Vec::new(),
        has_mutable_ast: true,
    }];
    let opts = IngestOptions {
        format: MutationReportFormat::BracesJsonl,
        min_kill_ratio: 1.0,
        hunks: &hunks,
        require_non_empty_on_mutable_diff: true,
    };
    let raw = r#"{"mutant_id":"m1","file_path":"src/pricing.rs","line":2,"description":"d","status":"survived"}"#;
    for bad_glob in ["", "   ", "[unclosed"] {
        let wf = WaiverFile {
            waivers: vec![WaiverRecord {
                id: "W-BAD".to_owned(),
                rule: "mutant-skip".to_owned(),
                path_glob: bad_glob.to_owned(),
                owner: "@sec".to_owned(),
                expires: "2099-12-31".to_owned(),
                reason: "invalid glob must fail closed".to_owned(),
            }],
        };
        let ctx = AuditedSkipContext {
            repo_root: Path::new(dir.path()),
            waivers: Some(&wf),
            today_iso: "2026-12-26",
            require_waiver_ids: true,
        };
        let rep = evaluate_mutation_report_with_skips(raw, &opts, &ctx);
        assert!(
            !rep.is_ok_and(|r| r.passed),
            "invalid waiver path_glob `{bad_glob}` must not waive surviving mutant"
        );
    }
}
