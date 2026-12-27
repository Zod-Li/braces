use std::fs;
use std::path::Path;
use std::process::Command;

use braces_ir::{
    DaemonConfig, MutationConfig, MutationReportFormat, WaiverFile, WaiverRecord,
    is_valid_iso_date,
};
use braces_mutate::{
    AuditedSkipContext, IngestOptions, MutantStatus, MutationExecCtx,
    augment_native_in_diff_args, build_production_diff_bundle, evaluate_mutation_report_with_skips,
    ingest_mutation_report, run_external_mutation_gate, today_iso_date_utc,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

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

fn run_git(repo: &Path, args: &[&str]) -> Result<(), String> {
    let out = Command::new("git")
        .current_dir(repo)
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

fn init_git(repo: &Path) -> Result<(), String> {
    run_git(repo, &["init", "-q"])?;
    run_git(repo, &["config", "user.email", "tdd@braces.dev"])?;
    run_git(repo, &["config", "user.name", "Blind TDD"])?;
    Ok(())
}

fn write_rel(repo: &Path, rel: &str, content: &str) -> Result<(), String> {
    let full = repo.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(full, content).map_err(|e| e.to_string())
}

fn build_multiline_guard_source(
    clause_count: usize,
    mutated_idx: Option<usize>,
    skip_header_line: Option<&str>,
) -> (String, u32) {
    let mut lines = Vec::new();
    let mut guard_start_line: u32 = 2;
    if let Some(skip) = skip_header_line {
        lines.push(skip.to_owned());
        guard_start_line = 3;
    }
    lines.push("pub fn check_guard(x: i32) -> bool {".to_owned());
    for i in 0..clause_count {
        let i_val = i32::try_from(i).unwrap_or(0);
        let rhs = if mutated_idx == Some(i) {
            i_val + 900
        } else {
            i_val + 1
        };
        if i == 0 {
            lines.push(format!("    if x > {rhs}"));
        } else if i + 1 == clause_count {
            lines.push(format!("        && x != {rhs}"));
            lines.push("    {".to_owned());
        } else {
            lines.push(format!("        && x != {rhs}"));
        }
    }
    lines.push("        true".to_owned());
    lines.push("    } else {".to_owned());
    lines.push("        false".to_owned());
    lines.push("    }".to_owned());
    lines.push("}".to_owned());
    (format!("{}\n", lines.join("\n")), guard_start_line)
}

proptest! {
    #![proptest_config(det_cfg(24, 0x0000_2026_5001))]

    #[test]
    fn prop_mutate_multiline_guard_never_drops_surviving_mutant(
        clause_count in 6usize..=25usize,
        edit_offset in 0usize..100usize,
        suppressed_tag in prop_oneof![Just("ignored"), Just("skipped")],
    ) {
        let target_idx = edit_offset % clause_count;
        let ws = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let root = ws.path();
        init_git(root).map_err(TestCaseError::fail)?;

        let (base_src, guard_start_line) = build_multiline_guard_source(clause_count, None, None);
        write_rel(root, "src/guard.rs", &base_src).map_err(TestCaseError::fail)?;
        run_git(root, &["add", "."]).map_err(TestCaseError::fail)?;
        run_git(root, &["commit", "-m", "base"]).map_err(TestCaseError::fail)?;

        let (edited_src, _) = build_multiline_guard_source(clause_count, Some(target_idx), None);
        write_rel(root, "src/guard.rs", &edited_src).map_err(TestCaseError::fail)?;

        let bundle = build_production_diff_bundle(root, &[], None, None)
            .map_err(|e| TestCaseError::fail(format!("diff bundle failed: {e}")))?;
        prop_assert!(
            bundle.has_any_mutable_ast,
            "6..25 line guard edit must produce mutable diff"
        );

        let raw_survived = format!(
            r#"{{"mutant_id":"m-guard","file_path":"src/guard.rs","line":{guard_start_line},"description":"replace && with ||","status":"Survived"}}"#
        );
        let opts = IngestOptions {
            format: MutationReportFormat::BracesJsonl,
            min_kill_ratio: 0.85,
            hunks: &bundle.hunks,
            require_non_empty_on_mutable_diff: true,
        };
        let report_plain = ingest_mutation_report(&raw_survived, &opts)
            .map_err(|e| TestCaseError::fail(format!("ingest failed: {e}")))?;
        prop_assert_eq!(
            report_plain.total_viable,
            1,
            "surviving mutant anchored at guard start line must never be dropped for {}-line guard (edited clause {})",
            clause_count,
            target_idx
        );
        prop_assert_eq!(report_plain.survived, 1);
        prop_assert!(!report_plain.passed);

        let skip_ctx_none = AuditedSkipContext {
            repo_root: root,
            waivers: None,
            today_iso: "2026-12-26",
            require_waiver_ids: false,
        };
        let report_audited = evaluate_mutation_report_with_skips(&raw_survived, &opts, &skip_ctx_none)
            .map_err(|e| TestCaseError::fail(format!("evaluate with skips failed: {e}")))?;
        prop_assert_eq!(report_audited.survived, 1);
        prop_assert!(!report_audited.passed);

        // Suppressed (`ignored` / `skipped`) MUST map to MutantStatus::Suppressed, count in total_viable (NOT Unviable), and fail closed.
        let raw_suppressed = format!(
            r#"{{"mutant_id":"m-sup","file_path":"src/guard.rs","line":{guard_start_line},"description":"skip guard","status":"{suppressed_tag}"}}"#
        );
        let sup_report = evaluate_mutation_report_with_skips(&raw_suppressed, &opts, &skip_ctx_none)
            .map_err(|e| TestCaseError::fail(format!("suppressed evaluate failed: {e}")))?;
        prop_assert_eq!(sup_report.unviable, 0);
        prop_assert_eq!(sup_report.suppressed, 1);
        prop_assert_eq!(sup_report.total_viable, 1);
        prop_assert!(!sup_report.passed);
        prop_assert!(
            sup_report
                .outcomes
                .iter()
                .all(|o| o.status == MutantStatus::Suppressed)
        );
    }
}

#[test]
fn m5_audited_skip_waiver_allows_valid_unexpired_and_blocks_expired_or_unreasoned() -> TestResult {
    let ws = TempDir::new()?;
    let root = ws.path();
    init_git(root)?;

    let (base_src, _) = build_multiline_guard_source(8, None, None);
    write_rel(root, "src/guard.rs", &base_src)?;
    run_git(root, &["add", "."])?;
    run_git(root, &["commit", "-m", "base"])?;

    // Case 1: valid unexpired `#[mutants::skip] // waiver:W-MUT-1` paired with `WaiverFile` passes.
    let (waived_src, guard_start) =
        build_multiline_guard_source(8, Some(5), Some("#[mutants::skip] // waiver:W-MUT-1"));
    write_rel(root, "src/guard.rs", &waived_src)?;
    let bundle = build_production_diff_bundle(root, &[], None, None)?;
    let opts = IngestOptions {
        format: MutationReportFormat::BracesJsonl,
        min_kill_ratio: 0.85,
        hunks: &bundle.hunks,
        require_non_empty_on_mutable_diff: true,
    };
    let raw_suppressed = format!(
        r#"{{"mutant_id":"m-waived","file_path":"src/guard.rs","line":{guard_start},"description":"guard skip","status":"ignored"}}"#
    );

    let valid_waivers = WaiverFile {
        waivers: vec![WaiverRecord {
            id: "W-MUT-1".to_owned(),
            rule: "mutant-skip".to_owned(),
            path_glob: "src/**".to_owned(),
            owner: "@sec".to_owned(),
            expires: "2099-12-31".to_owned(),
            reason: "equivalent guard branch verified by formal proof".to_owned(),
        }],
    };
    let valid_ctx = AuditedSkipContext {
        repo_root: root,
        waivers: Some(&valid_waivers),
        today_iso: "2026-12-26",
        require_waiver_ids: false,
    };
    let ok_report = evaluate_mutation_report_with_skips(&raw_suppressed, &opts, &valid_ctx)?;
    assert!(
        ok_report.passed,
        "valid unexpired waiver must pass audited skip: {ok_report:?}"
    );
    assert_eq!(ok_report.waived_skips, 1);

    // Case 2: expired waiver MUST fail closed.
    let expired_waivers = WaiverFile {
        waivers: vec![WaiverRecord {
            id: "W-MUT-1".to_owned(),
            rule: "mutant-skip".to_owned(),
            path_glob: "src/**".to_owned(),
            owner: "@sec".to_owned(),
            expires: "2025-01-01".to_owned(),
            reason: "expired justification".to_owned(),
        }],
    };
    let expired_ctx = AuditedSkipContext {
        repo_root: root,
        waivers: Some(&expired_waivers),
        today_iso: "2026-12-26",
        require_waiver_ids: false,
    };
    let expired_report =
        evaluate_mutation_report_with_skips(&raw_suppressed, &opts, &expired_ctx)?;
    assert!(
        !expired_report.passed,
        "expired waiver must fail closed: {expired_report:?}"
    );
    assert_eq!(expired_report.waived_skips, 0);

    // Case 3: bare `#[mutants::skip]` without waiver/reason MUST fail closed when no active
    // L1 waiver covers `src/guard.rs` (both with `waivers: None` and with a waiver for another path).
    let (unreasoned_src, unreasoned_start) =
        build_multiline_guard_source(8, Some(5), Some("#[mutants::skip]"));
    write_rel(root, "src/guard.rs", &unreasoned_src)?;
    let bare_bundle = build_production_diff_bundle(root, &[], None, None)?;
    let bare_opts = IngestOptions {
        format: MutationReportFormat::BracesJsonl,
        min_kill_ratio: 0.85,
        hunks: &bare_bundle.hunks,
        require_non_empty_on_mutable_diff: true,
    };
    let raw_bare = format!(
        r#"{{"mutant_id":"m-bare","file_path":"src/guard.rs","line":{unreasoned_start},"description":"bare skip","status":"skipped"}}"#
    );
    let other_path_waivers = WaiverFile {
        waivers: vec![WaiverRecord {
            id: "W-MUT-OTHER".to_owned(),
            rule: "mutant-skip".to_owned(),
            path_glob: "src/unrelated.rs".to_owned(),
            owner: "@sec".to_owned(),
            expires: "2099-12-31".to_owned(),
            reason: "only covers src/unrelated.rs".to_owned(),
        }],
    };
    let other_path_ctx = AuditedSkipContext {
        repo_root: root,
        waivers: Some(&other_path_waivers),
        today_iso: "2026-12-26",
        require_waiver_ids: false,
    };
    let bare_report =
        evaluate_mutation_report_with_skips(&raw_bare, &bare_opts, &other_path_ctx)?;
    assert!(
        !bare_report.passed,
        "unreasoned #[mutants::skip] outside waiver path_glob must fail closed: {bare_report:?}"
    );
    assert_eq!(bare_report.waived_skips, 0);

    let bare_no_waiver_ctx = AuditedSkipContext {
        repo_root: root,
        waivers: None,
        today_iso: "2026-12-26",
        require_waiver_ids: false,
    };
    let bare_no_waiver =
        evaluate_mutation_report_with_skips(&raw_bare, &bare_opts, &bare_no_waiver_ctx)?;
    assert!(
        !bare_no_waiver.passed && bare_no_waiver.waived_skips == 0,
        "unreasoned #[mutants::skip] with no waivers must fail closed: {bare_no_waiver:?}"
    );

    // Case 4: inline `// braces:mutant-skip waiver:W-MUT-1` passes with valid waiver and fails when missing waiver.
    let (inline_src, inline_start) = build_multiline_guard_source(
        8,
        Some(5),
        Some("// braces:mutant-skip waiver:W-MUT-1"),
    );
    write_rel(root, "src/guard.rs", &inline_src)?;
    let inline_bundle = build_production_diff_bundle(root, &[], None, None)?;
    let inline_opts = IngestOptions {
        format: MutationReportFormat::BracesJsonl,
        min_kill_ratio: 0.85,
        hunks: &inline_bundle.hunks,
        require_non_empty_on_mutable_diff: true,
    };
    let raw_inline = format!(
        r#"{{"mutant_id":"m-inline","file_path":"src/guard.rs","line":{inline_start},"description":"inline skip","status":"Survived"}}"#
    );
    let inline_ok = evaluate_mutation_report_with_skips(&raw_inline, &inline_opts, &valid_ctx)?;
    assert!(
        inline_ok.passed,
        "inline braces:mutant-skip with valid waiver must pass: {inline_ok:?}"
    );
    let no_waiver_ctx = AuditedSkipContext {
        repo_root: root,
        waivers: None,
        today_iso: "2026-12-26",
        require_waiver_ids: false,
    };
    let inline_missing =
        evaluate_mutation_report_with_skips(&raw_inline, &inline_opts, &no_waiver_ctx)?;
    assert!(
        !inline_missing.passed,
        "inline braces:mutant-skip referencing unknown waiver must fail closed: {inline_missing:?}"
    );

    Ok(())
}

#[test]
fn m5_augment_native_in_diff_args_injects_tool_specific_diff_flags() {
    let changed = vec!["src/a.rs".to_owned(), "src/b.rs".to_owned()];

    let mut cargo_args = vec!["mutants".to_owned()];
    augment_native_in_diff_args("cargo", &mut cargo_args, "/tmp/d.patch", &changed);
    assert!(cargo_args.iter().any(|a| a == "--in-diff"));
    assert!(cargo_args.iter().any(|a| a == "/tmp/d.patch"));

    let mut stryker_args = vec!["run".to_owned()];
    augment_native_in_diff_args("stryker", &mut stryker_args, "/tmp/d.patch", &changed);
    assert!(stryker_args.iter().any(|a| a == "--mutate"));

    let mut pit_args = vec!["org.pitest:pitest-maven:mutationCoverage".to_owned()];
    augment_native_in_diff_args("mvn", &mut pit_args, "/tmp/d.patch", &changed);
    assert!(pit_args.iter().any(|a| a.contains("scmMutationCoverage")));

    let mut mutmut_args = vec!["run".to_owned()];
    augment_native_in_diff_args("mutmut", &mut mutmut_args, "/tmp/d.patch", &changed);
    assert!(
        mutmut_args
            .iter()
            .any(|a| a.starts_with("--paths-to-mutate"))
    );
    assert!(is_valid_iso_date(&today_iso_date_utc()));
}

proptest! {
    #![proptest_config(det_cfg(16, 0x0000_2026_5005))]

    /// M5-fix1 skip_audit hardening invariants:
    /// 1. Cross-rule waiver laundering (`rule = "rs-no-unwrap"` etc.) MUST fail closed.
    /// 2. Invalid Gregorian calendar dates (`2099-02-31`, `2025-04-31`, `2100-02-29`) MUST fail closed.
    /// 3. Inline `braces:mutant-skip reason:... expires:...` without `braces_waivers.toml`
    ///    MUST fail closed whenever `require_waiver_ids = true`, while passing when `false`.
    #[test]
    fn prop_skip_audit_blocks_cross_rule_waiver_invalid_date_and_inline_when_waiver_ids_required(
        unrelated_rule in prop_oneof![
            Just("rs-no-unwrap"),
            Just("py-no-eval"),
            Just("dag-layer-violation"),
            Just("escape-allow-lint"),
        ],
        bad_date in prop_oneof![
            Just("2099-02-31"),
            Just("2025-02-29"),
            Just("2100-02-29"),
            Just("2025-04-31"),
            Just("2026-13-01"),
        ],
    ) {
        let ws = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let root = ws.path();
        init_git(root).map_err(TestCaseError::fail)?;

        let (base_src, _) = build_multiline_guard_source(7, None, None);
        write_rel(root, "src/guard.rs", &base_src).map_err(TestCaseError::fail)?;
        run_git(root, &["add", "."]).map_err(TestCaseError::fail)?;
        run_git(root, &["commit", "-m", "base"]).map_err(TestCaseError::fail)?;

        // 1. Cross-rule waiver laundering MUST be blocked.
        let (launder_src, launder_start) = build_multiline_guard_source(
            7,
            Some(4),
            Some("// braces:mutant-skip waiver:W-OTHER"),
        );
        write_rel(root, "src/guard.rs", &launder_src).map_err(TestCaseError::fail)?;
        let bundle = build_production_diff_bundle(root, &[], None, None)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let opts = IngestOptions {
            format: MutationReportFormat::BracesJsonl,
            min_kill_ratio: 0.85,
            hunks: &bundle.hunks,
            require_non_empty_on_mutable_diff: true,
        };
        let raw_survived = format!(
            r#"{{"mutant_id":"m-cross","file_path":"src/guard.rs","line":{launder_start},"description":"guard flip","status":"Survived"}}"#
        );
        let wrong_rule_waivers = WaiverFile {
            waivers: vec![WaiverRecord {
                id: "W-OTHER".to_owned(),
                rule: unrelated_rule.to_owned(),
                path_glob: "src/**".to_owned(),
                owner: "@dev".to_owned(),
                expires: "2099-12-31".to_owned(),
                reason: "waiver for another lint rule only".to_owned(),
            }],
        };
        let cross_ctx = AuditedSkipContext {
            repo_root: root,
            waivers: Some(&wrong_rule_waivers),
            today_iso: "2026-12-26",
            require_waiver_ids: true,
        };
        let cross_rep = evaluate_mutation_report_with_skips(&raw_survived, &opts, &cross_ctx)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            !cross_rep.passed && cross_rep.waived_skips == 0,
            "cross-rule waiver `{}` must NOT launder surviving mutant: {:?}",
            unrelated_rule,
            cross_rep
        );

        // 2. Invalid calendar date in inline skip MUST fail closed.
        let bad_inline_comment =
            format!("// braces:mutant-skip reason:proved expires:{bad_date}");
        let (bad_date_src, bad_date_start) =
            build_multiline_guard_source(7, Some(4), Some(&bad_inline_comment));
        write_rel(root, "src/guard.rs", &bad_date_src).map_err(TestCaseError::fail)?;
        let bad_bundle = build_production_diff_bundle(root, &[], None, None)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let bad_opts = IngestOptions {
            format: MutationReportFormat::BracesJsonl,
            min_kill_ratio: 0.85,
            hunks: &bad_bundle.hunks,
            require_non_empty_on_mutable_diff: true,
        };
        let raw_bad_date = format!(
            r#"{{"mutant_id":"m-baddate","file_path":"src/guard.rs","line":{bad_date_start},"description":"guard flip","status":"Survived"}}"#
        );
        let relaxed_ctx = AuditedSkipContext {
            repo_root: root,
            waivers: None,
            today_iso: "2026-12-26",
            require_waiver_ids: false,
        };
        let bad_date_rep =
            evaluate_mutation_report_with_skips(&raw_bad_date, &bad_opts, &relaxed_ctx)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            !bad_date_rep.passed && bad_date_rep.waived_skips == 0,
            "invalid calendar date `{}` must fail closed: {:?}",
            bad_date,
            bad_date_rep
        );

        // 3. Valid inline self-exemption passes when `require_waiver_ids = false`,
        //    but MUST fail closed when `require_waiver_ids = true`.
        let (valid_inline_src, valid_inline_start) = build_multiline_guard_source(
            7,
            Some(4),
            Some("// braces:mutant-skip reason:equivalent-branch expires:2099-12-31"),
        );
        write_rel(root, "src/guard.rs", &valid_inline_src).map_err(TestCaseError::fail)?;
        let inline_bundle = build_production_diff_bundle(root, &[], None, None)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let inline_opts = IngestOptions {
            format: MutationReportFormat::BracesJsonl,
            min_kill_ratio: 0.85,
            hunks: &inline_bundle.hunks,
            require_non_empty_on_mutable_diff: true,
        };
        let raw_inline = format!(
            r#"{{"mutant_id":"m-self","file_path":"src/guard.rs","line":{valid_inline_start},"description":"guard flip","status":"Survived"}}"#
        );
        let ok_when_relaxed =
            evaluate_mutation_report_with_skips(&raw_inline, &inline_opts, &relaxed_ctx)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(ok_when_relaxed.passed && ok_when_relaxed.waived_skips == 1);

        let strict_ctx = AuditedSkipContext {
            repo_root: root,
            waivers: None,
            today_iso: "2026-12-26",
            require_waiver_ids: true,
        };
        let blocked_when_strict =
            evaluate_mutation_report_with_skips(&raw_inline, &inline_opts, &strict_ctx)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(
            !blocked_when_strict.passed && blocked_when_strict.waived_skips == 0,
            "inline self-exemption must fail closed when require_waiver_ids=true: {:?}",
            blocked_when_strict
        );
    }
}

#[cfg(unix)]
#[test]
fn m5_mutate_rejects_symlink_waivers_report_and_diff_without_oom() -> TestResult {
    use std::os::unix::fs::symlink;

    let outer = TempDir::new()?;
    let root = outer.path().join("repo");
    fs::create_dir_all(&root)?;
    init_git(&root)?;

    write_rel(&root, "src/lib.rs", "pub fn calc(x: i32) -> i32 { x + 1 }\n")?;
    run_git(&root, &["add", "."])?;
    run_git(&root, &["commit", "-m", "base"])?;
    write_rel(&root, "src/lib.rs", "pub fn calc(x: i32) -> i32 { x + 2 }\n")?;

    // 1. Symlinked explicit_diff pointing outside repo MUST fail closed.
    let ext_diff = outer.path().join("outside.patch");
    fs::write(&ext_diff, "diff --git a/src/lib.rs b/src/lib.rs\n")?;
    let sym_diff = root.join("diff.patch");
    symlink(&ext_diff, &sym_diff)?;
    let diff_res = build_production_diff_bundle(&root, &[], Some(&sym_diff), None);
    assert!(
        diff_res.is_err(),
        "symlinked explicit_diff must fail closed: {diff_res:?}"
    );
    fs::remove_file(&sym_diff)?;

    // 2. Symlinked report_path pointing to an outside passing report MUST fail closed.
    let ext_report = outer.path().join("outside_report.jsonl");
    fs::write(
        &ext_report,
        r#"{"mutant_id":"m1","file_path":"src/lib.rs","line":1,"description":"d","status":"Killed"}"#,
    )?;
    let sym_report = root.join("rep.jsonl");
    symlink(&ext_report, &sym_report)?;
    let cfg = MutationConfig {
        command: vec!["/bin/sh".to_owned(), "-c".to_owned(), "true".to_owned()],
        report_path: "rep.jsonl".to_owned(),
        report_format: MutationReportFormat::BracesJsonl,
        min_kill_ratio: 0.85,
        timeout_secs: 30,
        idle_timeout_secs: 15,
    };
    let daemon = DaemonConfig::default();
    let ctx = MutationExecCtx {
        repo_root: &root,
        cfg: &cfg,
        daemon: &daemon,
        ignores: &[],
        sources_merkle: "merkle-test",
        explicit_diff: None,
        base_ref: None,
        use_cache: false,
    };
    let rep_res = run_external_mutation_gate(&ctx);
    assert!(
        rep_res.is_err(),
        "symlinked report_path must fail closed: {rep_res:?}"
    );
    fs::remove_file(&sym_report)?;

    // 3. Symlinked `config/braces_waivers.toml` pointing to a 6 GiB sparse file MUST fail closed
    //    immediately without reading the 6 GiB file into memory (zero OOM).
    let sparse_path = outer.path().join("sparse_6gib.toml");
    let sparse_file = fs::File::create(&sparse_path)?;
    sparse_file.set_len(6 * 1024 * 1024 * 1024)?;
    drop(sparse_file);
    fs::create_dir_all(root.join("config"))?;
    symlink(&sparse_path, root.join("config/braces_waivers.toml"))?;

    let valid_rep_cfg = MutationConfig {
        command: vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            r#"printf '{"mutant_id":"m1","file_path":"src/lib.rs","line":1,"description":"d","status":"Killed"}\n' > rep_ok.jsonl"#.to_owned(),
        ],
        report_path: "rep_ok.jsonl".to_owned(),
        report_format: MutationReportFormat::BracesJsonl,
        min_kill_ratio: 0.85,
        timeout_secs: 30,
        idle_timeout_secs: 15,
    };
    let sparse_ctx = MutationExecCtx {
        repo_root: &root,
        cfg: &valid_rep_cfg,
        daemon: &daemon,
        ignores: &[],
        sources_merkle: "merkle-sparse",
        explicit_diff: None,
        base_ref: None,
        use_cache: false,
    };
    let start = std::time::Instant::now();
    let sparse_res = run_external_mutation_gate(&sparse_ctx);
    let elapsed = start.elapsed();
    assert!(
        sparse_res.is_err(),
        "symlinked 6 GiB sparse config/braces_waivers.toml must fail closed: {sparse_res:?}"
    );
    assert!(
        elapsed.as_secs() < 5,
        "symlinked 6 GiB sparse waivers must fail immediately without hashing 6 GiB, took {elapsed:?}"
    );
    Ok(())
}
