use std::fs;
use std::path::Path;

use braces_formal::{
    WriteDiskMode, load_invariant_suite, project_machine, verify_jsonl_traces,
};
use braces_mutate::{
    DiffFileHunk, collect_git_diff_hunks, normalize_external_mutation_report, parse_unified_diff,
    run_mutation_campaign, scaffold_metamorphic_oracle, synthesize_diff_mutants,
};

use crate::cli_args::{FormalAction, MutateAction};
use crate::commands::{EXIT_ERROR, EXIT_GATE_VIOLATION, EXIT_OK, load_manifest_ok};
use crate::pipeline::run_full_pipeline;

pub fn cmd_mutate(action: MutateAction, repo_root: &Path, config_opt: Option<&Path>) -> u8 {
    match action {
        MutateAction::ScaffoldOracle { kind, lang, subject } => {
            match scaffold_metamorphic_oracle(kind.into(), &lang, &subject) {
                Ok(snippet) => { println!("{snippet}"); EXIT_OK }
                Err(err) => { eprintln!("[braces mutate] {err}"); EXIT_ERROR }
            }
        }
        MutateAction::Diff { diff_file, base } => {
            let base_opt = (!base.is_empty()).then_some(base.as_str());
            run_mutate_diff(repo_root, config_opt, diff_file.as_deref(), base_opt)
        }
        MutateAction::Files { files } => {
            let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
                return EXIT_ERROR;
            };
            let hunks: Vec<DiffFileHunk> = files
                .into_iter()
                .map(|file_path| DiffFileHunk { file_path, added_lines: Vec::new() })
                .collect();
            execute_mutation(repo_root, &manifest, &hunks)
        }
        MutateAction::ImportReport { report } => run_mutate_import(repo_root, config_opt, &report),
    }
}

fn run_mutate_import(repo_root: &Path, config_opt: Option<&Path>, report_path: &Path) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    let Ok(raw) = fs::read_to_string(report_path).map_err(|e| eprintln!("[braces mutate] {e}")) else {
        return EXIT_ERROR;
    };
    match normalize_external_mutation_report(&raw, manifest.mutation.min_kill_ratio) {
        Ok(rep) => {
            if let Ok(json) = serde_json::to_string_pretty(&rep) {
                println!("{json}");
            }
            if rep.passed { EXIT_OK } else { EXIT_GATE_VIOLATION }
        }
        Err(err) => {
            eprintln!("[braces mutate] {err}");
            EXIT_ERROR
        }
    }
}

fn run_mutate_diff(
    repo_root: &Path,
    config_opt: Option<&Path>,
    diff_file: Option<&Path>,
    base: Option<&str>,
) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    let hunks = match diff_file {
        Some(path) => match fs::read_to_string(path) {
            Ok(raw) => parse_unified_diff(&raw),
            Err(err) => { eprintln!("[braces mutate] {err}"); return EXIT_ERROR; }
        },
        None => match collect_git_diff_hunks(repo_root, base) {
            Ok(h) => h,
            Err(err) => { eprintln!("[braces mutate] {err}"); return EXIT_ERROR; }
        },
    };
    execute_mutation(repo_root, &manifest, &hunks)
}

fn execute_mutation(
    repo_root: &Path,
    manifest: &braces_ir::BracesManifest,
    hunks: &[DiffFileHunk],
) -> u8 {
    let Ok(mutants) = synthesize_diff_mutants(repo_root, hunks, manifest.mutation.max_mutants)
        .map_err(|e| eprintln!("[braces mutate] {e}")) else {
        return EXIT_ERROR;
    };
    let Ok((_, facts)) = run_full_pipeline(repo_root, manifest, true)
        .map_err(|e| eprintln!("[braces mutate] {e}")) else {
        return EXIT_ERROR;
    };
    match run_mutation_campaign(repo_root, &manifest.mutation, &mutants, &facts) {
        Ok(rep) => {
            if let Ok(json) = serde_json::to_string_pretty(&rep) { println!("{json}"); }
            if rep.passed { EXIT_OK } else { EXIT_GATE_VIOLATION }
        }
        Err(err) => { eprintln!("[braces mutate] {err}"); EXIT_ERROR }
    }
}

pub fn cmd_formal(action: FormalAction, repo_root: &Path, config_opt: Option<&Path>) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    match action {
        FormalAction::Project { spec, out_dir, preview } => {
            run_formal_project(repo_root, &manifest, &spec, out_dir.as_deref(), preview)
        }
        FormalAction::VerifyTraces { spec, machine, traces, tlc_jar } => {
            run_formal_verify_traces(&manifest, &spec, machine.as_deref(), &traces, tlc_jar.as_deref())
        }
    }
}

fn run_formal_project(
    repo_root: &Path,
    manifest: &braces_ir::BracesManifest,
    spec: &Path,
    out_dir: Option<&Path>,
    preview: bool,
) -> u8 {
    let Ok(suite) = load_invariant_suite(spec).map_err(|e| eprintln!("[braces formal] {e}")) else {
        return EXIT_ERROR;
    };
    let out = out_dir.map_or_else(|| repo_root.join(&manifest.formal.output_dir), Path::to_path_buf);
    let mode = if preview { WriteDiskMode::Preview } else { WriteDiskMode::Write };
    for machine in suite.machines.values() {
        match project_machine(machine, &out, mode) {
            Ok(bundle) => {
                for art in &bundle.artifacts {
                    println!("[braces formal] {} -> {}", bundle.machine_name, art.file_name);
                }
            }
            Err(err) => { eprintln!("[braces formal] {err}"); return EXIT_ERROR; }
        }
    }
    EXIT_OK
}

fn run_formal_verify_traces(
    manifest: &braces_ir::BracesManifest,
    spec: &Path,
    machine: Option<&str>,
    traces: &Path,
    tlc_jar: Option<&Path>,
) -> u8 {
    let Ok(suite) = load_invariant_suite(spec).map_err(|e| eprintln!("[braces formal] {e}")) else {
        return EXIT_ERROR;
    };
    let target = match machine {
        Some(name) => suite.machines.get(name),
        None => suite.machines.values().next(),
    };
    let Some(machine_spec) = target else {
        eprintln!("[braces formal] no matching state machine in {}", spec.display());
        return EXIT_ERROR;
    };
    let Ok(raw_trace) = fs::read_to_string(traces).map_err(|e| eprintln!("[braces formal] {e}")) else {
        return EXIT_ERROR;
    };
    let cfg_jar = manifest.formal.tlc_jar.as_deref().map(Path::new);
    match verify_jsonl_traces(machine_spec, &raw_trace, tlc_jar.or(cfg_jar)) {
        Ok(rep) => {
            if let Ok(json) = serde_json::to_string_pretty(&rep) { println!("{json}"); }
            if rep.passed { EXIT_OK } else { EXIT_GATE_VIOLATION }
        }
        Err(err) => { eprintln!("[braces formal] {err}"); EXIT_ERROR }
    }
}
