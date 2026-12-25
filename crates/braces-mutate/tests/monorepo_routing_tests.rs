use std::fs;
use std::path::Path;
use std::process::Command;

use braces_ir::{
    CallerOwnerKind, DaemonConfig, FileSemanticFacts, MutationConfig, MutationReportFormat,
    ScopedCallerRefs, SymbolDef, SymbolKind,
};
use braces_mutate::{
    MutantOutcome, MutantStatus, MutateError, MutationExecCtx, MutationReport,
    project_blind_tdd_summary, run_external_mutation_gate,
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
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(())
}

fn setup_mutable_git_repo() -> Result<TempDir, Box<dyn std::error::Error>> {
    let ws = TempDir::new()?;
    let root = ws.path();
    run_git(root, &["init"])?;
    run_git(root, &["config", "user.email", "test@example.com"])?;
    run_git(root, &["config", "user.name", "Braces Test"])?;
    write_rel(
        root,
        "src/pricing.rs",
        "pub fn price_ok(p: i64) -> bool {\n    p > 0\n}\n",
    )?;
    run_git(root, &["add", "."])?;
    run_git(root, &["commit", "-m", "init"])?;
    write_rel(
        root,
        "src/pricing.rs",
        "pub fn price_ok(p: i64) -> bool {\n    p > 0 && p < 500\n}\n",
    )?;
    Ok(ws)
}

#[test]
fn external_mutation_gate_fails_closed_on_missing_command_and_tmp_executable() -> TestResult {
    let ws = setup_mutable_git_repo()?;
    let daemon = DaemonConfig::default();

    // 1. Empty command on mutable diff -> MissingCommand.
    let empty_cfg = MutationConfig::default();
    let missing_err = run_external_mutation_gate(&MutationExecCtx {
        repo_root: ws.path(),
        cfg: &empty_cfg,
        daemon: &daemon,
        ignores: &[],
        sources_merkle: "merkle-1",
        explicit_diff: None,
        base_ref: None,
        use_cache: false,
    });
    assert!(
        matches!(missing_err, Err(MutateError::MissingCommand)),
        "expected MissingCommand, got: {missing_err:?}"
    );

    // 2. Direct /tmp executable -> UnsafeExecutable.
    let tmp_cfg = MutationConfig {
        command: vec!["/tmp/untrusted_mutator".to_owned(), "{diff_file}".to_owned()],
        report_path: "{out_dir}/outcomes.jsonl".to_owned(),
        report_format: MutationReportFormat::BracesJsonl,
        min_kill_ratio: 0.85,
        timeout_secs: 30,
        idle_timeout_secs: 15,
    };
    let unsafe_err = run_external_mutation_gate(&MutationExecCtx {
        repo_root: ws.path(),
        cfg: &tmp_cfg,
        daemon: &daemon,
        ignores: &[],
        sources_merkle: "merkle-1",
        explicit_diff: None,
        base_ref: None,
        use_cache: false,
    });
    assert!(
        matches!(unsafe_err, Err(MutateError::UnsafeExecutable(_))),
        "expected UnsafeExecutable for /tmp binary, got: {unsafe_err:?}"
    );
    Ok(())
}

fn write_fake_mutator_script(
    script: &Path,
    count_file: &Path,
    env_file: &Path,
    status_file: &Path,
) -> Result<(), std::io::Error> {
    let py_code = format!(
        r#"import json, os, sys
from pathlib import Path
diff_arg, out_dir = sys.argv[1], sys.argv[2]
cnt_p = Path({cnt:?})
cnt = int(cnt_p.read_text()) + 1 if cnt_p.exists() else 1
cnt_p.write_text(str(cnt))
Path({env:?}).write_text(json.dumps({{
    "diff_arg": diff_arg,
    "out_dir": out_dir,
    "env_diff": os.environ.get("BRACES_MUTATE_DIFF_FILE", ""),
    "env_out": os.environ.get("BRACES_MUTATE_OUT_DIR", ""),
    "env_files": os.environ.get("BRACES_MUTATE_CHANGED_FILES", ""),
}}))
status = Path({mode:?}).read_text().strip()
rec = {{"mutant_id":"m1","file_path":"src/pricing.rs","line":2,"description":"flip","status":status}}
Path(out_dir, "outcomes.jsonl").write_text(json.dumps(rec) + "\n")
"#,
        cnt = count_file.to_string_lossy(),
        env = env_file.to_string_lossy(),
        mode = status_file.to_string_lossy(),
    );
    fs::write(script, py_code)
}

fn run_cached_gate(
    repo_root: &Path,
    cfg: &MutationConfig,
    daemon: &DaemonConfig,
    merkle: &str,
) -> Result<MutationReport, MutateError> {
    run_external_mutation_gate(&MutationExecCtx {
        repo_root,
        cfg,
        daemon,
        ignores: &[],
        sources_merkle: merkle,
        explicit_diff: None,
        base_ref: None,
        use_cache: true,
    })
}

#[test]
fn external_mutation_gate_injects_protocol_env_and_caches_passing_runs_only() -> TestResult {
    let ws = setup_mutable_git_repo()?;
    let obs = TempDir::new()?;
    let count_file = obs.path().join("invocations.txt");
    let env_file = obs.path().join("env_capture.json");
    let runner_script = obs.path().join("fake_mutator.py");
    let status_file = obs.path().join("mode.txt");
    fs::write(&status_file, "Killed")?;
    write_fake_mutator_script(&runner_script, &count_file, &env_file, &status_file)?;

    let cache_dir = obs.path().join("redb_cache");
    let daemon = DaemonConfig {
        enabled: true,
        idle_timeout_secs: 60,
        cache_dir: Some(cache_dir.to_string_lossy().into_owned()),
    };
    let cfg = MutationConfig {
        command: vec![
            "python3".to_owned(),
            runner_script.to_string_lossy().into_owned(),
            "{diff_file}".to_owned(),
            "{out_dir}".to_owned(),
        ],
        report_path: "{out_dir}/outcomes.jsonl".to_owned(),
        report_format: MutationReportFormat::BracesJsonl,
        min_kill_ratio: 0.85,
        timeout_secs: 30,
        idle_timeout_secs: 15,
    };

    let first = run_cached_gate(ws.path(), &cfg, &daemon, "merkle-pass-v1")?;
    assert!(first.passed);
    assert!(!first.cache_hit);
    assert_eq!(first.killed, 1);
    assert_eq!(fs::read_to_string(&count_file)?, "1");

    let env_json: serde_json::Value = serde_json::from_str(&fs::read_to_string(&env_file)?)?;
    assert_eq!(env_json.get("diff_arg"), env_json.get("env_diff"));
    assert_eq!(env_json.get("out_dir"), env_json.get("env_out"));
    assert!(
        env_json
            .get("env_files")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| s.contains("src/pricing.rs"))
    );

    // Second run with same inputs MUST hit SlotCache without re-executing subprocess.
    let second = run_cached_gate(ws.path(), &cfg, &daemon, "merkle-pass-v1")?;
    assert!(second.passed);
    assert!(second.cache_hit);
    assert_eq!(fs::read_to_string(&count_file)?, "1");

    // Failing run (Survived) MUST NOT be cached.
    fs::write(&status_file, "Survived")?;
    let fail_one = run_cached_gate(ws.path(), &cfg, &daemon, "merkle-fail-v2")?;
    assert!(!fail_one.passed);
    assert!(!fail_one.cache_hit);
    assert_eq!(fs::read_to_string(&count_file)?, "2");

    let fail_two = run_cached_gate(ws.path(), &cfg, &daemon, "merkle-fail-v2")?;
    assert!(!fail_two.passed);
    assert!(!fail_two.cache_hit);
    assert_eq!(fs::read_to_string(&count_file)?, "3");
    Ok(())
}

fn make_sym(name: &str, line: u32, is_public: bool) -> SymbolDef {
    SymbolDef {
        name: name.to_owned(),
        qualname: format!("risk::{name}"),
        file_path: "src/private_impl.rs".to_owned(),
        package: "risk".to_owned(),
        line,
        kind: SymbolKind::Function,
        is_public,
        is_entrypoint: false,
        is_in_seam: is_public,
        owner_type: None,
        deprecated_note: None,
        reexport_target: None,
    }
}

#[test]
fn project_blind_tdd_summary_folds_private_helpers_to_public_symbols_with_zero_leakage()
-> TestResult {
    let facts = vec![FileSemanticFacts {
        file_path: "src/private_impl.rs".to_owned(),
        language: "rust".to_owned(),
        package: "risk".to_owned(),
        symbols: vec![
            make_sym("evaluate_order", 10, true),
            make_sym("mid_helper", 30, false),
            make_sym("leaf_secret_check", 50, false),
            make_sym("direct_public", 70, true),
        ],
        scoped_refs: vec![
            ScopedCallerRefs {
                caller: CallerOwnerKind::Symbol("risk::evaluate_order".to_owned()),
                identifiers: vec!["mid_helper".to_owned()],
                qualified: Vec::new(),
                unresolved_methods: Vec::new(),
            },
            ScopedCallerRefs {
                caller: CallerOwnerKind::Symbol("risk::mid_helper".to_owned()),
                identifiers: vec!["leaf_secret_check".to_owned()],
                qualified: Vec::new(),
                unresolved_methods: Vec::new(),
            },
        ],
        ..FileSemanticFacts::default()
    }];

    let report = MutationReport {
        skipped_no_mutable_ast: false,
        cache_hit: false,
        total_viable: 3,
        killed: 0,
        survived: 2,
        no_coverage: 1,
        timed_out: 0,
        unviable: 0,
        kill_ratio: 0.0,
        passed: false,
        outcomes: vec![
            MutantOutcome {
                mutant_id: "m1".to_owned(),
                file_path: "src/private_impl.rs".to_owned(),
                line: 55,
                description: "replace secret_threshold > 42 with >=".to_owned(),
                status: MutantStatus::Survived,
            },
            MutantOutcome {
                mutant_id: "m2".to_owned(),
                file_path: "src/private_impl.rs".to_owned(),
                line: 58,
                description: "delete guard_secret_branch".to_owned(),
                status: MutantStatus::NoCoverage,
            },
            MutantOutcome {
                mutant_id: "m3".to_owned(),
                file_path: "src/private_impl.rs".to_owned(),
                line: 74,
                description: "flip direct_flag".to_owned(),
                status: MutantStatus::Survived,
            },
        ],
    };

    let summary = project_blind_tdd_summary(&report, &facts);
    assert!(!summary.passed);
    assert_eq!(summary.under_tested_public_symbols.len(), 2);

    let eval_gap = summary
        .under_tested_public_symbols
        .iter()
        .find(|g| g.pub_qualname == "risk::evaluate_order")
        .ok_or("expected private leaf gaps folded up to risk::evaluate_order")?;
    assert_eq!(eval_gap.survived_mutants, 1);
    assert_eq!(eval_gap.uncovered_branches, 1);

    let direct_gap = summary
        .under_tested_public_symbols
        .iter()
        .find(|g| g.pub_qualname == "risk::direct_public")
        .ok_or("expected risk::direct_public gap")?;
    assert_eq!(direct_gap.survived_mutants, 1);
    assert_eq!(direct_gap.uncovered_branches, 0);

    let json = serde_json::to_string(&summary)?;
    for forbidden in [
        "private_impl.rs",
        "leaf_secret_check",
        "mid_helper",
        "secret_threshold",
        "guard_secret_branch",
        "flip direct_flag",
        "55",
        "58",
    ] {
        assert!(
            !json.contains(forbidden),
            "BlindMutationSummary leaked forbidden detail `{forbidden}`: {json}"
        );
    }
    Ok(())
}
