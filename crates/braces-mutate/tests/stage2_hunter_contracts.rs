use std::fs;
use std::path::Path;
use std::process::Command;

use braces_ir::{
    CallerOwnerKind, DaemonConfig, FileSemanticFacts, MutationConfig, MutationReportFormat,
    ScopedCallerRefs, SymbolDef, SymbolKind,
};
use braces_mutate::{
    DiffFileHunk, IngestOptions, LineRange, MutantOutcome, MutantStatus, MutateError,
    MutationExecCtx, MutationReport, build_production_diff_bundle, ingest_mutation_report,
    parse_unified_diff, project_blind_tdd_summary, run_external_mutation_gate,
};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn write_rel(root: &Path, rel: &str, content: &str) -> Result<(), std::io::Error> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(full, content)
}

fn run_git(root: &Path, args: &[&str]) -> TestResult {
    let out = Command::new("git").args(args).current_dir(root).output()?;
    if !out.status.success() {
        return Err(format!(
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(())
}

fn init_git(root: &Path) -> TestResult {
    run_git(root, &["init"])?;
    run_git(root, &["config", "user.email", "hunter@example.com"])?;
    run_git(root, &["config", "user.name", "Hunter Test"])?;
    Ok(())
}

fn make_hunk(path: &str, lines: Vec<u32>, ranges: Vec<LineRange>) -> DiffFileHunk {
    DiffFileHunk {
        file_path: path.to_owned(),
        added_lines: lines,
        stmt_ranges: ranges,
        deleted_anchors: Vec::new(),
        has_mutable_ast: true,
    }
}

#[test]
fn hunter_base_ref_rejects_git_option_injection_and_handles_unborn_head_staged_files()
-> TestResult {
    let ws = TempDir::new()?;
    init_git(ws.path())?;
    write_rel(ws.path(), "src/staged.rs", "pub fn add(a: i32) -> i32 { a + 1 }\n")?;
    run_git(ws.path(), &["add", "src/staged.rs"])?;

    // Unborn HEAD with staged production file MUST be captured against empty tree OID.
    let bundle = build_production_diff_bundle(ws.path(), &[], None, None)?;
    assert!(bundle.has_any_mutable_ast);
    assert!(bundle.hunks.iter().any(|h| h.file_path == "src/staged.rs"));

    // Option-like or whitespace base_ref MUST fail closed.
    for bad_ref in ["--output=/tmp/pwn", "--stat", "-n", "HEAD --stat", "HEAD\n--stat"] {
        let res = build_production_diff_bundle(ws.path(), &[], None, Some(bad_ref));
        assert!(
            matches!(res, Err(MutateError::GitDiff(_))),
            "bad base_ref `{bad_ref}` must return MutateError::GitDiff, got: {res:?}"
        );
    }
    Ok(())
}

#[test]
fn hunter_diff_parser_resists_hunk_body_header_decoy_and_strips_timestamps() -> TestResult {
    let diff = concat!(
        "--- a/src/first.rs\t2026-01-01 00:00:00 +0000\n",
        "+++ b/src/first.rs\t2026-01-01 00:00:01 +0000\n",
        "@@ -1,1 +1,3 @@\n",
        " pub fn a() -> &'static str {\n",
        "++++ tests/x.rs\n",
        "+    \"ok\"\n",
        "--- a/src/second.rs\t2026-01-01 00:00:00 +0000\n",
        "+++ b/src/second.rs\t2026-01-01 00:00:01 +0000\n",
        "@@ -1,0 +1,2 @@\n",
        "+pub fn b(x: i32) -> i32 {\n",
        "+    x + 1\n",
    );
    let hunks = parse_unified_diff(diff);
    assert_eq!(hunks.len(), 2, "hunk-body decoy must not swallow second file: {hunks:?}");
    let first = hunks
        .iter()
        .find(|h| h.file_path == "src/first.rs")
        .ok_or("missing src/first.rs")?;
    assert_eq!(first.added_lines, vec![2, 3]);
    let second = hunks
        .iter()
        .find(|h| h.file_path == "src/second.rs")
        .ok_or("missing src/second.rs")?;
    assert_eq!(second.added_lines, vec![1, 2]);
    Ok(())
}

#[test]
fn hunter_strict_ast_mutability_covers_implicit_ret_assign_unary_deletions_and_side_effect_logs()
-> TestResult {
    let ws = TempDir::new()?;
    let root = ws.path();
    init_git(root)?;
    write_rel(
        root,
        "src/ops.rs",
        concat!(
            "pub fn implicit_ret(x: i32) -> i32 { x + 1 }\n",
            "pub fn accum(mut total: i32, d: i32) -> i32 { total += d; total }\n",
            "pub fn invert(flag: bool) -> bool { flag }\n",
            "pub fn guarded(x: i32) -> i32 {\n",
            "    if x < 0 { return 0; }\n",
            "    x\n",
            "}\n",
            "pub fn side_log(v: i32) { tracing::info!(\"pure literal\"); let _ = v; }\n",
            "pub fn non_log_append(log: &mut Vec<bool>, a: i32, b: i32) { let _ = (log, a, b); }\n",
        ),
    )?;
    run_git(root, &["add", "."])?;
    run_git(root, &["commit", "-m", "base"])?;

    // 1. Pure code deletion of guard branch -> deleted_anchors non-empty & has_mutable_ast = true.
    write_rel(
        root,
        "src/ops.rs",
        concat!(
            "pub fn implicit_ret(x: i32) -> i32 { x + 1 }\n",
            "pub fn accum(mut total: i32, d: i32) -> i32 { total += d; total }\n",
            "pub fn invert(flag: bool) -> bool { flag }\n",
            "pub fn guarded(x: i32) -> i32 {\n",
            "    x\n",
            "}\n",
            "pub fn side_log(v: i32) { tracing::info!(\"pure literal\"); let _ = v; }\n",
            "pub fn non_log_append(log: &mut Vec<bool>, a: i32, b: i32) { let _ = (log, a, b); }\n",
        ),
    )?;
    let del_bundle = build_production_diff_bundle(root, &[], None, None)?;
    assert!(del_bundle.has_any_mutable_ast);
    assert_ne!(del_bundle.hunks[0].deleted_anchors.len(), 0);

    // 2. Side-effect log call, non-log append, unary !, compound +=, implicit return -> all mutable.
    let cases = [
        "pub fn f(x: i32) -> i32 {\n    x + 2\n}\n",
        "pub fn f(mut t: i32, d: i32) -> i32 {\n    t += d;\n    t\n}\n",
        "pub fn f(flag: bool) -> bool {\n    !flag\n}\n",
        "pub fn f() {\n    tracing::info!(ok = mutate_state());\n}\n",
        "pub fn f(log: &mut Vec<bool>, a: i32, b: i32) {\n    log.append(a > b);\n}\n",
    ];
    for (idx, body) in cases.iter().enumerate() {
        let rel = format!("src/case_{idx}.rs");
        write_rel(root, &rel, body)?;
    }
    let bundle = build_production_diff_bundle(root, &[], None, None)?;
    for idx in 0..cases.len() {
        let rel = format!("src/case_{idx}.rs");
        let hunk = bundle
            .hunks
            .iter()
            .find(|h| h.file_path == rel)
            .ok_or_else(|| format!("missing hunk for {rel}"))?;
        assert!(hunk.has_mutable_ast, "{rel} must be mutable AST: {hunk:?}");
    }
    Ok(())
}

#[test]
fn hunter_stmt_ranges_include_fn_header_without_swallowing_huge_branch_blocks() -> TestResult {
    let ws = TempDir::new()?;
    let root = ws.path();
    init_git(root)?;

    let mut lines = vec![
        "pub fn classify(x: i32) -> i32 {".to_owned(),
        "    if x > 0 {".to_owned(),
    ];
    for idx in 1..=12 {
        lines.push(format!("        let v{idx} = x + {idx};"));
    }
    lines.push("        v1 + v12".to_owned());
    lines.push("    } else {".to_owned());
    lines.push("        0".to_owned());
    lines.push("    }".to_owned());
    lines.push("}".to_owned());
    let base_src = format!("{}\n", lines.join("\n"));
    write_rel(root, "src/big.rs", &base_src)?;
    run_git(root, &["add", "."])?;
    run_git(root, &["commit", "-m", "base"])?;

    // Modify only line 14 (`let v12 = x + 12;` -> `let v12 = x + 99;`).
    let updated_src = base_src.replace("x + 12;", "x + 99;");
    write_rel(root, "src/big.rs", &updated_src)?;

    let bundle = build_production_diff_bundle(root, &[], None, None)?;
    let hunk = bundle
        .hunks
        .iter()
        .find(|h| h.file_path == "src/big.rs")
        .ok_or("missing src/big.rs")?;
    assert!(
        hunk.stmt_ranges.iter().any(|r| r.start == 1),
        "stmt_ranges must include enclosing fn header line 1 for FnValue mutants: {:?}",
        hunk.stmt_ranges
    );
    // Line 4 (`let v2 = x + 2;`) inside the huge `if` block must NOT be pulled into stmt_ranges.
    assert!(
        !hunk.stmt_ranges.iter().any(|r| r.start <= 4 && 4 <= r.end),
        "stmt_ranges must not swallow entire large if-block (line 4): {:?}",
        hunk.stmt_ranges
    );
    Ok(())
}

#[test]
fn hunter_ingest_rejects_bad_ratio_failed_baseline_unknown_status_and_unrecognized_json()
-> TestResult {
    let hunks = vec![make_hunk(
        "src/risk.rs",
        vec![10],
        vec![LineRange { start: 8, end: 15 }],
    )];

    // 1. Invalid min_kill_ratio -> ReportParse.
    let valid_line = r#"{"mutant_id":"m1","file_path":"src/risk.rs","line":10,"description":"d","status":"Killed"}"#;
    for bad_ratio in [0.0, -0.5, 1.01, f64::NAN, f64::INFINITY] {
        let err = ingest_mutation_report(
            valid_line,
            &IngestOptions {
                format: MutationReportFormat::Auto,
                min_kill_ratio: bad_ratio,
                hunks: &hunks,
                require_non_empty_on_mutable_diff: true,
            },
        );
        assert!(
            matches!(err, Err(MutateError::ReportParse(_))),
            "bad min_kill_ratio `{bad_ratio}` must fail with ReportParse, got: {err:?}"
        );
    }

    // 2. Single-object braces-jsonl works in Auto mode.
    let single = ingest_mutation_report(
        valid_line,
        &IngestOptions {
            format: MutationReportFormat::Auto,
            min_kill_ratio: 0.85,
            hunks: &hunks,
            require_non_empty_on_mutable_diff: true,
        },
    )?;
    assert_eq!(single.killed, 1);
    assert!(single.passed);

    // 3. Unrecognized JSON objects (`{}` and `{"error":"x"}`) -> ReportParse.
    for bogus in ["{}", r#"{"error":"x"}"#] {
        let err = ingest_mutation_report(
            bogus,
            &IngestOptions {
                format: MutationReportFormat::Auto,
                min_kill_ratio: 0.85,
                hunks: &hunks,
                require_non_empty_on_mutable_diff: true,
            },
        );
        assert!(
            matches!(err, Err(MutateError::ReportParse(_))),
            "unrecognized JSON `{bogus}` must fail with ReportParse, got: {err:?}"
        );
    }

    // 4. Failed or TimedOut cargo-mutants Baseline -> ReportParse.
    for baseline_status in ["Failure", "Timeout"] {
        let failed_base = format!(
            r#"{{"outcomes":[{{"scenario":"Baseline","summary":"{baseline_status}"}},{{"scenario":{{"Mutant":{{"file":"src/risk.rs","line":10}}}},"summary":"CaughtMutant"}}]}}"#
        );
        let err = ingest_mutation_report(
            &failed_base,
            &IngestOptions {
                format: MutationReportFormat::CargoMutants,
                min_kill_ratio: 0.85,
                hunks: &hunks,
                require_non_empty_on_mutable_diff: true,
            },
        );
        assert!(
            matches!(err, Err(MutateError::ReportParse(_))),
            "Baseline `{baseline_status}` must fail closed with ReportParse, got: {err:?}"
        );
    }

    // 5. Unknown or empty mutant status -> ReportParse.
    for unknown in [
        r#"{"mutant_id":"u1","file_path":"src/risk.rs","line":10,"description":"d","status":"WeirdUnknown"}"#,
        r#"{"mutant_id":"u2","file_path":"src/risk.rs","line":10,"description":"d","status":""}"#,
    ] {
        let err = ingest_mutation_report(
            unknown,
            &IngestOptions {
                format: MutationReportFormat::BracesJsonl,
                min_kill_ratio: 0.85,
                hunks: &hunks,
                require_non_empty_on_mutable_diff: true,
            },
        );
        assert!(
            matches!(err, Err(MutateError::ReportParse(_))),
            "unknown status `{unknown}` must fail with ReportParse, got: {err:?}"
        );
    }
    Ok(())
}

#[test]
fn hunter_ingest_aligns_abs_paths_and_parses_multiline_pitest_xml() -> TestResult {
    let rs_hunks = vec![make_hunk(
        "src/risk.rs",
        vec![10],
        vec![LineRange { start: 10, end: 10 }],
    )];
    let abs_jsonl = r#"{"mutant_id":"a1","file_path":"/workspace/repo/src/risk.rs","line":10,"description":"d","status":"Killed"}"#;
    let abs_rep = ingest_mutation_report(
        abs_jsonl,
        &IngestOptions {
            format: MutationReportFormat::BracesJsonl,
            min_kill_ratio: 0.85,
            hunks: &rs_hunks,
            require_non_empty_on_mutable_diff: true,
        },
    )?;
    assert_eq!(abs_rep.killed, 1);
    assert!(abs_rep.passed);

    let java_hunks = vec![make_hunk(
        "src/main/java/com/acme/Engine.java",
        vec![12],
        vec![LineRange { start: 10, end: 15 }],
    )];
    let multiline_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<mutations>
  <mutation
    detected="true"
    status="KILLED">
    <sourceFile>Engine.java</sourceFile>
    <mutatedClass>com.acme.Engine</mutatedClass>
    <lineNumber>12</lineNumber>
    <mutator>MathMutator</mutator>
  </mutation>
</mutations>"#;
    let xml_rep = ingest_mutation_report(
        multiline_xml,
        &IngestOptions {
            format: MutationReportFormat::PitestXml,
            min_kill_ratio: 0.85,
            hunks: &java_hunks,
            require_non_empty_on_mutable_diff: true,
        },
    )?;
    assert_eq!(xml_rep.killed, 1);
    assert!(xml_rep.passed);
    Ok(())
}

#[test]
fn hunter_exec_rejects_crash_exit_codes_stale_reports_and_unsafe_paths() -> TestResult {
    let ws = TempDir::new()?;
    let obs = TempDir::new()?;
    init_git(ws.path())?;
    write_rel(ws.path(), "src/calc.rs", "pub fn f(x: i32) -> i32 { x + 1 }\n")?;
    run_git(ws.path(), &["add", "."])?;
    run_git(ws.path(), &["commit", "-m", "base"])?;
    write_rel(ws.path(), "src/calc.rs", "pub fn f(x: i32) -> i32 { x + 2 }\n")?;

    let daemon = DaemonConfig::default();

    // 1. Relative executable and `/dev/shm` rejected with UnsafeExecutable.
    for bad_bin in ["./evil.sh", "/dev/shm/evil_mutator"] {
        let cfg = MutationConfig {
            command: vec![bad_bin.to_owned()],
            report_path: "{out_dir}/outcomes.jsonl".to_owned(),
            report_format: MutationReportFormat::BracesJsonl,
            min_kill_ratio: 0.85,
            timeout_secs: 30,
            idle_timeout_secs: 15,
        };
        let err = run_external_mutation_gate(&MutationExecCtx {
            repo_root: ws.path(),
            cfg: &cfg,
            daemon: &daemon,
            ignores: &[],
            sources_merkle: "m1",
            explicit_diff: None,
            base_ref: None,
            use_cache: false,
        });
        assert!(
            matches!(err, Err(MutateError::UnsafeExecutable(_))),
            "expected UnsafeExecutable for `{bad_bin}`, got: {err:?}"
        );
    }

    // 2. Exit codes 1 and 4 fail closed with CommandFailed even when report is written.
    let crash_script = obs.path().join("crash.py");
    fs::write(
        &crash_script,
        r#"import json, sys
from pathlib import Path
out_dir, code = sys.argv[1], int(sys.argv[2])
rec = {"mutant_id":"m1","file_path":"src/calc.rs","line":1,"description":"d","status":"Killed"}
Path(out_dir, "outcomes.jsonl").write_text(json.dumps(rec) + "\n")
sys.exit(code)
"#,
    )?;
    for crash_code in [1i32, 4] {
        let cfg = MutationConfig {
            command: vec![
                "python3".to_owned(),
                crash_script.to_string_lossy().into_owned(),
                "{out_dir}".to_owned(),
                crash_code.to_string(),
            ],
            report_path: "{out_dir}/outcomes.jsonl".to_owned(),
            report_format: MutationReportFormat::BracesJsonl,
            min_kill_ratio: 0.85,
            timeout_secs: 30,
            idle_timeout_secs: 15,
        };
        let err = run_external_mutation_gate(&MutationExecCtx {
            repo_root: ws.path(),
            cfg: &cfg,
            daemon: &daemon,
            ignores: &[],
            sources_merkle: "m1",
            explicit_diff: None,
            base_ref: None,
            use_cache: false,
        });
        assert!(
            matches!(err, Err(MutateError::CommandFailed { code, .. }) if code == crash_code),
            "crash code {crash_code} must return CommandFailed, got: {err:?}"
        );
    }

    // 3. Stale static report file not rewritten by this run MUST be rejected.
    let stale_report = ws.path().join("stale_outcomes.jsonl");
    fs::write(
        &stale_report,
        r#"{"mutant_id":"old","file_path":"src/calc.rs","line":1,"description":"d","status":"Killed"}"#,
    )?;
    let noop_cfg = MutationConfig {
        command: vec!["python3".to_owned(), "-c".to_owned(), "pass".to_owned()],
        report_path: "stale_outcomes.jsonl".to_owned(),
        report_format: MutationReportFormat::BracesJsonl,
        min_kill_ratio: 0.85,
        timeout_secs: 30,
        idle_timeout_secs: 15,
    };
    let stale_err = run_external_mutation_gate(&MutationExecCtx {
        repo_root: ws.path(),
        cfg: &noop_cfg,
        daemon: &daemon,
        ignores: &[],
        sources_merkle: "m1",
        explicit_diff: None,
        base_ref: None,
        use_cache: false,
    });
    assert!(
        stale_err.is_err(),
        "stale pre-existing report not updated during run must fail closed: {stale_err:?}"
    );
    Ok(())
}

#[test]
fn hunter_slot_cache_invalidates_on_test_file_config_and_format_changes() -> TestResult {
    let ws = TempDir::new()?;
    let obs = TempDir::new()?;
    init_git(ws.path())?;
    write_rel(ws.path(), "src/calc.rs", "pub fn f(x: i32) -> i32 { x + 1 }\n")?;
    write_rel(ws.path(), "tests/calc_test.rs", "#[test] fn t() { assert_eq!(1, 1); }\n")?;
    write_rel(ws.path(), "mutants.toml", "timeout = 30\n")?;
    run_git(ws.path(), &["add", "."])?;
    run_git(ws.path(), &["commit", "-m", "base"])?;
    write_rel(ws.path(), "src/calc.rs", "pub fn f(x: i32) -> i32 { x + 2 }\n")?;

    let runner = obs.path().join("ok_runner.py");
    fs::write(
        &runner,
        r#"import json, sys
from pathlib import Path
rec = {"mutant_id":"m1","file_path":"src/calc.rs","line":1,"description":"d","status":"Killed"}
Path(sys.argv[1], "outcomes.jsonl").write_text(json.dumps(rec) + "\n")
"#,
    )?;
    let daemon = DaemonConfig {
        enabled: true,
        idle_timeout_secs: 60,
        cache_dir: Some(obs.path().join("cache").to_string_lossy().into_owned()),
    };
    let mut cfg = MutationConfig {
        command: vec![
            "python3".to_owned(),
            runner.to_string_lossy().into_owned(),
            "{out_dir}".to_owned(),
        ],
        report_path: "{out_dir}/outcomes.jsonl".to_owned(),
        report_format: MutationReportFormat::BracesJsonl,
        min_kill_ratio: 0.85,
        timeout_secs: 30,
        idle_timeout_secs: 15,
    };

    let run = |c: &MutationConfig| {
        run_external_mutation_gate(&MutationExecCtx {
            repo_root: ws.path(),
            cfg: c,
            daemon: &daemon,
            ignores: &[],
            sources_merkle: "same-src-merkle",
            explicit_diff: None,
            base_ref: None,
            use_cache: true,
        })
    };

    assert!(!run(&cfg)?.cache_hit);
    assert!(run(&cfg)?.cache_hit);

    // Modifying a test file MUST invalidate cache.
    write_rel(ws.path(), "tests/calc_test.rs", "#[test] fn t() { assert_eq!(2, 2); }\n")?;
    assert!(!run(&cfg)?.cache_hit);
    assert!(run(&cfg)?.cache_hit);

    // Modifying `mutants.toml` MUST invalidate cache.
    write_rel(ws.path(), "mutants.toml", "timeout = 60\n")?;
    assert!(!run(&cfg)?.cache_hit);
    assert!(run(&cfg)?.cache_hit);

    // Changing `report_format` MUST invalidate cache.
    cfg.report_format = MutationReportFormat::Auto;
    assert!(!run(&cfg)?.cache_hit);
    Ok(())
}

fn make_owned_sym(
    pkg: &str,
    name: &str,
    qualname: &str,
    line: u32,
    is_public: bool,
    owner: Option<&str>,
) -> SymbolDef {
    SymbolDef {
        name: name.to_owned(),
        qualname: qualname.to_owned(),
        file_path: "src/engine.rs".to_owned(),
        package: pkg.to_owned(),
        line,
        kind: SymbolKind::Method,
        is_public,
        is_entrypoint: false,
        is_in_seam: is_public,
        owner_type: owner.map(ToOwned::to_owned),
        deprecated_note: None,
        reexport_target: None,
    }
}

#[test]
fn hunter_projection_supports_qualified_inherent_trait_impl_and_timed_out_status() {
    let mut engine_type = make_owned_sym("core", "Engine", "core::Engine", 1, true, None);
    engine_type.kind = SymbolKind::Type;
    let facts = vec![FileSemanticFacts {
        file_path: "src/engine.rs".to_owned(),
        language: "rust".to_owned(),
        package: "core".to_owned(),
        symbols: vec![
            engine_type,
            make_owned_sym("core", "execute", "core::Engine::execute", 10, true, Some("Engine")),
            make_owned_sym("core", "aux", "core::Engine::aux", 30, false, Some("Engine")),
            make_owned_sym("core", "internal_step", "core::Engine::internal_step", 50, false, Some("Engine")),
        ],
        scoped_refs: vec![
            ScopedCallerRefs {
                caller: CallerOwnerKind::InherentType("Engine".to_owned()),
                identifiers: Vec::new(),
                qualified: vec!["Engine::aux".to_owned()],
                unresolved_methods: Vec::new(),
            },
            ScopedCallerRefs {
                caller: CallerOwnerKind::Symbol("core::Engine::aux".to_owned()),
                identifiers: Vec::new(),
                qualified: Vec::new(),
                unresolved_methods: vec!["Engine?internal_step".to_owned()],
            },
        ],
        ..FileSemanticFacts::default()
    }];

    let report = MutationReport {
        skipped_no_mutable_ast: false,
        cache_hit: false,
        total_viable: 1,
        killed: 0,
        survived: 0,
        no_coverage: 0,
        timed_out: 1,
        unviable: 0,
        kill_ratio: 0.0,
        passed: false,
        outcomes: vec![MutantOutcome {
            mutant_id: "t1".to_owned(),
            file_path: "src/engine.rs".to_owned(),
            line: 53,
            description: "infinite loop mutant".to_owned(),
            status: MutantStatus::TimedOut,
        }],
    };

    let summary = project_blind_tdd_summary(&report, &facts);
    assert!(!summary.passed);
    assert!(
        summary.under_tested_public_symbols.iter().any(|g| {
            (g.pub_qualname == "core::Engine" || g.pub_qualname == "core::Engine::execute")
                && g.survived_mutants >= 1
        }),
        "TimedOut in Engine::internal_step must fold via unresolved_methods + qualified + InherentType to public Engine surface: {summary:?}"
    );
}
