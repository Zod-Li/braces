use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::str::FromStr;

use braces_ir::{BracesManifest, Severity};
use braces_ratchet::init_baseline;
use braces_sandbox::{SyncWriteMode, sync_agent_configs};
use braces_syntax::{BracesLang, RuleSummary, collect_target_files, load_rule_suite, verify_rule_suite};

use crate::cli_args::OutputFormat;
use crate::commands::gate_cmds::{GateRunOptions, evaluate_workspace_gate};
use crate::commands::{
    EXIT_ERROR, EXIT_GATE_VIOLATION, EXIT_OK, load_manifest_ok, resolve_baseline_path,
};
use crate::pipeline::run_full_pipeline_with_suite;

/// CLI arguments for `braces onboard`.
pub struct OnboardCliArgs<'a> {
    pub repo_root: &'a Path,
    pub force: bool,
    pub dry_run: bool,
}

pub fn cmd_list_rules(
    repo_root: &Path,
    config_opt: Option<&Path>,
    lang_opt: Option<&str>,
    format: OutputFormat,
) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    let filter_lang = match parse_lang_filter(lang_opt) {
        Ok(lang) => lang,
        Err(msg) => {
            eprintln!("[braces list-rules] {msg}");
            return EXIT_ERROR;
        }
    };
    let Ok(suite) = load_rule_suite(repo_root, &manifest)
        .map_err(|e| eprintln!("[braces list-rules] failed to load rules: {e}"))
    else {
        return EXIT_ERROR;
    };
    let summaries: Vec<RuleSummary> = suite
        .active_rule_summaries()
        .into_iter()
        .filter(|s| filter_lang.is_none_or(|l| s.language == l.canonical_name()))
        .collect();

    if format == OutputFormat::Json {
        print_rules_json(&summaries);
    } else {
        print_rules_text(&summaries);
    }
    EXIT_OK
}

pub fn cmd_init(repo_root: &Path, force: bool) -> u8 {
    let target = repo_root.join("braces.toml");
    if target.exists() && !force {
        eprintln!(
            "[braces init] {} already exists (pass --force to overwrite)",
            target.display()
        );
        return EXIT_ERROR;
    }
    if let Err(err) = fs::create_dir_all(repo_root) {
        eprintln!("[braces init] failed to prepare {}: {err}", repo_root.display());
        return EXIT_ERROR;
    }
    let detected = detect_repo_languages(repo_root);
    let project_name = infer_project_name(repo_root);
    let content = render_starter_manifest(&project_name, &detected);
    if let Err(err) = fs::write(&target, content) {
        eprintln!("[braces init] failed to write {}: {err}", target.display());
        return EXIT_ERROR;
    }
    let langs_str = if detected.is_empty() {
        "none".to_string()
    } else {
        detected.iter().cloned().collect::<Vec<_>>().join(", ")
    };
    println!(
        "[braces init] wrote {} (detected_languages=[{langs_str}], builtin_packs=true)",
        target.display()
    );
    println!("[braces init] tip: run `braces onboard` for one-command baseline + zero-trust agent runtime setup");
    EXIT_OK
}

/// Turnkey one-command onboarding: `braces.toml` + monotonic baseline + 5-agent zero-trust runtime + live gate verification.
pub fn cmd_onboard(args: &OnboardCliArgs<'_>) -> u8 {
    let manifest_path = args.repo_root.join("braces.toml");
    let detected = detect_repo_languages(args.repo_root);
    if args.dry_run {
        return run_onboard_dry_run(args.repo_root, &manifest_path, &detected, args.force);
    }
    if let Err(code) = ensure_onboard_manifest(args.repo_root, &manifest_path, &detected, args.force) {
        return code;
    }
    let Ok((manifest, base_dir)) = load_manifest_ok(args.repo_root, None) else {
        return EXIT_ERROR;
    };
    let Ok(suite) = load_and_verify_onboard_rules(args.repo_root, &manifest) else {
        return EXIT_GATE_VIOLATION;
    };
    let baseline_path = resolve_baseline_path(&base_dir, &manifest);
    if (!baseline_path.is_file() || args.force)
        && let Err(code) = snapshot_onboard_baseline(args.repo_root, &manifest, &suite, &baseline_path)
    {
        return code;
    }
    let Ok(synced) = sync_agent_configs(args.repo_root, &manifest, SyncWriteMode::Apply)
        .map_err(|e| eprintln!("[braces onboard] sync-agents failed: {e}"))
    else {
        return EXIT_ERROR;
    };
    finalize_onboard_gate(args.repo_root, &manifest, &base_dir, synced.len())
}

fn load_and_verify_onboard_rules(
    repo_root: &Path,
    manifest: &BracesManifest,
) -> Result<braces_syntax::LoadedRuleSuite, ()> {
    let suite = load_rule_suite(repo_root, manifest)
        .map_err(|e| eprintln!("[braces onboard] failed to load rules: {e}"))?;
    let rule_rep = verify_rule_suite(&suite);
    if rule_rep.is_ok() {
        return Ok(suite);
    }
    for fail in &rule_rep.failures {
        eprintln!(
            "[braces onboard] rule self-test FAIL `{}`: {}",
            fail.rule_id, fail.reason
        );
    }
    Err(())
}

fn finalize_onboard_gate(
    repo_root: &Path,
    manifest: &BracesManifest,
    base_dir: &Path,
    synced_count: usize,
) -> u8 {
    let opts = GateRunOptions {
        run_toolchain: false,
        use_cache: true,
    };
    match evaluate_workspace_gate(repo_root, manifest, base_dir, &opts) {
        Ok(gate) if gate.passed => {
            println!(
                "[braces onboard] READY: rules={}, runtime_files={}, test_assertions={}, gate=PASS",
                gate.rules_verified, synced_count, gate.test_assertions
            );
            EXIT_OK
        }
        Ok(gate) => {
            for line in &gate.failures {
                eprintln!("{line}");
            }
            eprintln!(
                "[braces onboard] gate FAIL after bootstrap: {} violation(s)",
                gate.failures.len()
            );
            EXIT_GATE_VIOLATION
        }
        Err(msg) => {
            eprintln!("[braces onboard] gate check error: {msg}");
            EXIT_ERROR
        }
    }
}

fn run_onboard_dry_run(
    repo_root: &Path,
    manifest_path: &Path,
    detected: &BTreeSet<String>,
    force: bool,
) -> u8 {
    let manifest_action = if !manifest_path.is_file() || force {
        "write"
    } else {
        "keep"
    };
    let manifest = if manifest_path.is_file() {
        load_manifest_ok(repo_root, None).map_or_else(|_| BracesManifest::default(), |(m, _)| m)
    } else {
        let project_name = infer_project_name(repo_root);
        let raw = render_starter_manifest(&project_name, detected);
        BracesManifest::parse_toml(&raw).unwrap_or_default()
    };
    let baseline_path = resolve_baseline_path(repo_root, &manifest);
    let baseline_action = if !baseline_path.is_file() || force {
        "init"
    } else {
        "keep"
    };
    println!(
        "[braces onboard --dry-run] manifest={} ({manifest_action}), baseline={} ({baseline_action}), detected_languages={:?}",
        manifest_path.display(),
        baseline_path.display(),
        detected
    );
    match sync_agent_configs(repo_root, &manifest, SyncWriteMode::DryRun) {
        Ok(files) => {
            for item in &files {
                println!("[braces onboard --dry-run] {} -> {}", item.agent, item.rel_path);
            }
            EXIT_OK
        }
        Err(err) => {
            eprintln!("[braces onboard] {err}");
            EXIT_ERROR
        }
    }
}

fn ensure_onboard_manifest(
    repo_root: &Path,
    target: &Path,
    detected: &BTreeSet<String>,
    force: bool,
) -> Result<(), u8> {
    if target.is_file() && !force {
        println!("[braces onboard] keeping existing {}", target.display());
        return Ok(());
    }
    fs::create_dir_all(repo_root).map_err(|err| {
        eprintln!("[braces onboard] failed to prepare {}: {err}", repo_root.display());
        EXIT_ERROR
    })?;
    let project_name = infer_project_name(repo_root);
    let content = render_starter_manifest(&project_name, detected);
    fs::write(target, content).map_err(|err| {
        eprintln!("[braces onboard] failed to write {}: {err}", target.display());
        EXIT_ERROR
    })?;
    println!("[braces onboard] wrote {}", target.display());
    Ok(())
}

fn snapshot_onboard_baseline(
    repo_root: &Path,
    manifest: &BracesManifest,
    suite: &braces_syntax::LoadedRuleSuite,
    baseline_path: &Path,
) -> Result<(), u8> {
    let (report, _) = run_full_pipeline_with_suite(repo_root, manifest, true, suite).map_err(|m| {
        eprintln!("[braces onboard] initial scan failed: {m}");
        EXIT_ERROR
    })?;
    let baseline = init_baseline(&report, &manifest.ratchet.entropy);
    baseline.save(baseline_path).map_err(|err| {
        eprintln!("[braces onboard] failed to save baseline: {err}");
        EXIT_ERROR
    })?;
    println!(
        "[braces onboard] initialized baseline `{}`: fingerprints={}, test_assertions={}",
        baseline_path.display(),
        baseline.fingerprints.len(),
        baseline.total_test_assertions
    );
    Ok(())
}

fn parse_lang_filter(lang_opt: Option<&str>) -> Result<Option<BracesLang>, String> {
    let Some(raw) = lang_opt else {
        return Ok(None);
    };
    BracesLang::from_str(raw).map(Some)
}

fn print_rules_json(summaries: &[RuleSummary]) {
    if let Ok(json) = serde_json::to_string_pretty(summaries) {
        println!("{json}");
    }
}

fn print_rules_text(summaries: &[RuleSummary]) {
    println!("[braces] active rules: {}", summaries.len());
    let mut current_lang = "";
    for item in summaries {
        if item.language != current_lang {
            current_lang = &item.language;
            let count = summaries.iter().filter(|s| s.language == current_lang).count();
            println!("\n{current_lang} ({count}):");
        }
        let sev = format_severity(item.severity);
        println!("  - {} [{sev}] {}", item.id, item.message);
        if !item.description.is_empty() {
            println!("      why: {}", item.description);
        }
    }
}

const fn format_severity(sev: Severity) -> &'static str {
    match sev {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Note => "note",
    }
}

fn detect_repo_languages(repo_root: &Path) -> BTreeSet<String> {
    let defaults = BracesManifest::default();
    let Ok(files) = collect_target_files(repo_root, &defaults.project.ignores) else {
        return BTreeSet::new();
    };
    files
        .into_iter()
        .map(|(_, _, lang)| lang.canonical_name().to_string())
        .collect()
}

fn infer_project_name(repo_root: &Path) -> String {
    let resolved = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    resolved
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("braces-project")
        .to_string()
}

fn render_starter_manifest(project_name: &str, detected: &BTreeSet<String>) -> String {
    let lang_hints = render_language_hints(detected);
    format!(
        r#"schema_version = "2.0"

[project]
name = {project_name:?}
profiles = ["starter"]
prompt_max_lines = {{ "AGENTS.md" = 80 }}
ignores = [
    ".git/**",
    ".githooks/**",
    ".claude/**",
    ".agents/**",
    ".cursor/**",
    ".codex/**",
    "target/**",
    "node_modules/**",
    "dist/**",
    "build/**",
    ".venv/**",
    "__pycache__/**",
    "vendor/**",
    "**/*.min.js",
]

[ratchet]
baseline_file = "config/braces_fingerprints.json"

[ratchet.entropy]
max_cyclomatic = 10
max_cognitive = 12
max_params = 5
max_func_loc = 60
max_file_loc = 600
passthrough_ratio = 0.80
enforce_shallow_wrappers = true
enforce_boolean_traps = true

[ratchet.escape_hatches]
forbid_new_without_reason = true
max_assertion_net_drop = 0

[rules]
dirs = ["lint/rules"]
test_dirs = ["lint/rule-tests"]
use_builtin_packs = true
disabled_rules = []
{lang_hints}"#
    )
}

fn render_language_hints(detected: &BTreeSet<String>) -> String {
    if detected.is_empty() {
        return "\n# Disable any built-in language pack via:\n# [languages.python]\n# enabled = false\n".to_string();
    }
    let mut out = String::from("\n# Detected language packs (set enabled = false to opt out):\n");
    for lang in detected {
        let _ = writeln!(out, "# [languages.{lang}]\n# enabled = true");
    }
    out
}
