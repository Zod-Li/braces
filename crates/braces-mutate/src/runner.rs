use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use braces_ir::{FileSemanticFacts, MutationConfig};
use braces_syntax::is_test_path;
use serde::{Deserialize, Serialize};
use tempfile::TempDir;

use crate::MutateError;
use crate::mutator::AstMutant;

/// Execution outcome of a single AST mutant against the impacted test slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MutantStatus {
    Killed,
    Survived,
    TimedOut,
    BuildError,
}

/// Per-mutant execution record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutantOutcome {
    pub mutant_id: String,
    pub file_path: String,
    pub line: u32,
    pub description: String,
    pub status: MutantStatus,
    pub duration_ms: u64,
}

/// Summary report emitted by `braces mutate`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MutationReport {
    pub mutants_generated: usize,
    pub killed: usize,
    pub survived: usize,
    pub timed_out: usize,
    pub kill_ratio: f64,
    pub passed: bool,
    pub impacted_tests: Vec<String>,
    pub outcomes: Vec<MutantOutcome>,
}

/// Selects minimal impacted test files referencing symbols or packages from `changed_files`.
#[must_use]
pub fn select_impacted_tests(
    facts: &[FileSemanticFacts],
    changed_files: &[String],
) -> Vec<String> {
    let changed_set: BTreeSet<String> = changed_files
        .iter()
        .map(|s| s.replace('\\', "/"))
        .collect();
    let exported_syms: BTreeSet<&str> = facts
        .iter()
        .filter(|f| changed_set.contains(&f.file_path))
        .flat_map(|f| f.symbols.iter().map(|s| s.name.as_str()))
        .collect();
    let changed_pkgs: BTreeSet<&str> = facts
        .iter()
        .filter(|f| changed_set.contains(&f.file_path))
        .map(|f| f.package.as_str())
        .collect();

    let mut tests = BTreeSet::new();
    for f in facts {
        if !is_test_path(&f.file_path) {
            continue;
        }
        let hits_sym = f
            .referenced_identifiers
            .iter()
            .any(|id| exported_syms.contains(id.as_str()));
        let hits_pkg = f
            .imports
            .iter()
            .any(|edge| changed_pkgs.contains(edge.target_package.as_str()));
        if hits_sym || hits_pkg {
            tests.insert(f.file_path.clone());
        }
    }
    tests.into_iter().collect()
}

/// Runs all generated mutants inside an isolated temporary workspace copy and enforces kill-ratio gate.
pub fn run_mutation_campaign(
    repo_root: &Path,
    cfg: &MutationConfig,
    mutants: &[AstMutant],
    facts: &[FileSemanticFacts],
) -> Result<MutationReport, MutateError> {
    let changed_files: Vec<String> = mutants.iter().map(|m| m.file_path.clone()).collect();
    let impacted_tests = select_impacted_tests(facts, &changed_files);
    if mutants.is_empty() {
        return Ok(MutationReport {
            mutants_generated: 0,
            killed: 0,
            survived: 0,
            timed_out: 0,
            kill_ratio: 1.0,
            passed: true,
            impacted_tests,
            outcomes: Vec::new(),
        });
    }

    let temp_ws = TempDir::new()?;
    copy_workspace_shallow(repo_root, temp_ws.path())?;
    let test_cmd = resolve_test_command(repo_root, cfg)?;

    let mut outcomes = Vec::with_capacity(mutants.len());
    let timeout = Duration::from_secs(cfg.timeout_secs.max(1));
    let campaign_start = Instant::now();

    for mutant in mutants {
        if campaign_start.elapsed() >= timeout {
            outcomes.push(MutantOutcome {
                mutant_id: mutant.id.clone(),
                file_path: mutant.file_path.clone(),
                line: mutant.line,
                description: mutant.description.clone(),
                status: MutantStatus::TimedOut,
                duration_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            });
            continue;
        }
        let outcome = evaluate_single_mutant(repo_root, temp_ws.path(), mutant, &test_cmd, timeout)?;
        outcomes.push(outcome);
    }

    Ok(summarize_outcomes(mutants.len(), impacted_tests, outcomes, cfg.min_kill_ratio))
}

fn evaluate_single_mutant(
    orig_root: &Path,
    ws_root: &Path,
    mutant: &AstMutant,
    test_cmd: &[String],
    timeout: Duration,
) -> Result<MutantOutcome, MutateError> {
    let target_file = ws_root.join(&mutant.file_path);
    let backup = fs::read_to_string(&target_file)?;
    fs::write(&target_file, &mutant.mutated_source)?;

    let started = Instant::now();
    let status = run_command_with_timeout(orig_root, ws_root, test_cmd, timeout)?;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    fs::write(&target_file, backup)?;
    Ok(MutantOutcome {
        mutant_id: mutant.id.clone(),
        file_path: mutant.file_path.clone(),
        line: mutant.line,
        description: mutant.description.clone(),
        status,
        duration_ms,
    })
}

fn run_command_with_timeout(
    orig_root: &Path,
    ws_root: &Path,
    test_cmd: &[String],
    timeout: Duration,
) -> Result<MutantStatus, MutateError> {
    let Some(program) = test_cmd.first() else {
        return Err(MutateError::Runner("empty mutation test command".into()));
    };
    let mut cmd = Command::new(program);
    cmd.args(&test_cmd[1..])
        .current_dir(ws_root)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if program == "cargo" {
        cmd.env("CARGO_TARGET_DIR", orig_root.join("target"));
    }
    let mut child = cmd.spawn()?;
    let started = Instant::now();
    loop {
        if let Some(exit) = child.try_wait()? {
            return Ok(if exit.success() {
                MutantStatus::Survived
            } else {
                MutantStatus::Killed
            });
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(MutantStatus::TimedOut);
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn resolve_test_command(repo_root: &Path, cfg: &MutationConfig) -> Result<Vec<String>, MutateError> {
    if let Some(cmd) = &cfg.test_command
        && !cmd.is_empty()
    {
        return Ok(cmd.clone());
    }
    if repo_root.join("Cargo.toml").is_file() {
        return Ok(vec!["cargo".to_string(), "test".to_string(), "-q".to_string()]);
    }
    if repo_root.join("pyproject.toml").is_file() || repo_root.join("pytest.ini").is_file() {
        return Ok(vec!["python3".to_string(), "-m".to_string(), "pytest".to_string(), "-q".to_string()]);
    }
    if repo_root.join("go.mod").is_file() {
        return Ok(vec!["go".to_string(), "test".to_string(), "./...".to_string()]);
    }
    if repo_root.join("package.json").is_file() {
        return Ok(vec!["npm".to_string(), "test".to_string()]);
    }
    Err(MutateError::Runner(
        "could not infer test command; set `[mutation].test_command` in braces.toml".into(),
    ))
}

fn copy_workspace_shallow(src: &Path, dst: &Path) -> Result<(), MutateError> {
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(name_str.as_ref(), ".git" | "target" | "node_modules" | ".venv" | "dist") {
            continue;
        }
        let target = dst.join(&name);
        if entry.file_type()?.is_dir() {
            fs::create_dir_all(&target)?;
            copy_workspace_shallow(&entry.path(), &target)?;
        } else if entry.file_type()?.is_file() {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

fn summarize_outcomes(
    mutants_generated: usize,
    impacted_tests: Vec<String>,
    outcomes: Vec<MutantOutcome>,
    min_kill_ratio: f64,
) -> MutationReport {
    let killed = outcomes.iter().filter(|o| o.status == MutantStatus::Killed).count();
    let survived = outcomes.iter().filter(|o| o.status == MutantStatus::Survived).count();
    let timed_out = outcomes.iter().filter(|o| o.status == MutantStatus::TimedOut).count();
    let denom = killed + survived;
    let kill_ratio = if denom == 0 {
        1.0
    } else {
        let k_f = f64::from(u32::try_from(killed).unwrap_or(u32::MAX));
        let d_f = f64::from(u32::try_from(denom).unwrap_or(u32::MAX));
        k_f / d_f
    };
    let passed = survived == 0 || kill_ratio >= min_kill_ratio;
    MutationReport {
        mutants_generated,
        killed,
        survived,
        timed_out,
        kill_ratio,
        passed,
        impacted_tests,
        outcomes,
    }
}
