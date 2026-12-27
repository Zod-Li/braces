use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::str::FromStr;

use braces_ir::{AgentKind, BracesManifest, Severity, SkillKind};
use braces_ratchet::init_baseline;
use braces_sandbox::{SyncWriteMode, sync_agent_configs};
use braces_syntax::{BracesLang, RuleSummary, collect_target_files, load_rule_suite, verify_rule_suite};

use crate::cli_args::OutputFormat;
use crate::commands::gate_cmds::{GateRunOptions, evaluate_workspace_gate};
use crate::commands::{
    EXIT_ERROR, EXIT_GATE_VIOLATION, EXIT_OK, load_manifest_ok, resolve_baseline_path,
};
use crate::pipeline::run_full_pipeline_with_suite;

const BUILTIN_PACK_LANGS: &[&str] = &[
    "rust",
    "python",
    "go",
    "java",
    "kotlin",
    "typescript",
    "tsx",
    "javascript",
    "bash",
    "sql",
];

/// CLI arguments for `braces onboard`.
pub struct OnboardCliArgs<'a> {
    pub repo_root: &'a Path,
    pub force: bool,
    pub dry_run: bool,
    pub agents: Option<&'a str>,
    pub skills: Option<&'a str>,
    pub languages: Option<&'a str>,
}

#[derive(Default)]
struct OnboardSelection {
    agents: Option<Vec<AgentKind>>,
    skip_agents: bool,
    skills: Option<Vec<SkillKind>>,
    languages: Option<BTreeSet<String>>,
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
    let content = render_starter_manifest(&project_name, &detected, &OnboardSelection::default());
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
    let selection = match parse_onboard_selection(args) {
        Ok(sel) => sel,
        Err(msg) => {
            eprintln!("[braces onboard] {msg}");
            return EXIT_ERROR;
        }
    };
    let manifest_path = args.repo_root.join("braces.toml");
    let detected = detect_repo_languages(args.repo_root);
    if args.dry_run {
        return run_onboard_dry_run(args, &manifest_path, &detected, &selection);
    }
    if let Err(code) = ensure_onboard_manifest(args, &manifest_path, &detected, &selection) {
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
    let synced_count = if selection.skip_agents {
        0
    } else {
        let Ok(synced) = sync_agent_configs(args.repo_root, &manifest, SyncWriteMode::Apply)
            .map_err(|e| eprintln!("[braces onboard] sync-agents failed: {e}"))
        else {
            return EXIT_ERROR;
        };
        synced.len()
    };
    finalize_onboard_gate(args.repo_root, &manifest, &base_dir, synced_count)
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
    args: &OnboardCliArgs<'_>,
    manifest_path: &Path,
    detected: &BTreeSet<String>,
    selection: &OnboardSelection,
) -> u8 {
    let manifest_action = if !manifest_path.is_file() || args.force { "write" } else { "keep" };
    let manifest = load_dry_run_manifest(args, manifest_path, detected, selection);
    let baseline_path = resolve_baseline_path(args.repo_root, &manifest);
    let baseline_action = if !baseline_path.is_file() || args.force { "init" } else { "keep" };
    println!(
        "[braces onboard --dry-run] manifest={} ({manifest_action}), baseline={} ({baseline_action}), detected_languages={:?}",
        manifest_path.display(),
        baseline_path.display(),
        detected
    );
    if selection.skip_agents {
        println!("[braces onboard --dry-run] agent runtime sync skipped (--agents none)");
        return EXIT_OK;
    }
    print_dry_run_agent_files(args.repo_root, &manifest)
}

fn load_dry_run_manifest(
    args: &OnboardCliArgs<'_>,
    manifest_path: &Path,
    detected: &BTreeSet<String>,
    selection: &OnboardSelection,
) -> BracesManifest {
    if manifest_path.is_file() && !args.force {
        return load_manifest_ok(args.repo_root, None)
            .map_or_else(|_| BracesManifest::default(), |(m, _)| m);
    }
    let project_name = infer_project_name(args.repo_root);
    let raw = render_starter_manifest(&project_name, detected, selection);
    BracesManifest::parse_toml(&raw).unwrap_or_default()
}

fn print_dry_run_agent_files(repo_root: &Path, manifest: &BracesManifest) -> u8 {
    match sync_agent_configs(repo_root, manifest, SyncWriteMode::DryRun) {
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
    args: &OnboardCliArgs<'_>,
    target: &Path,
    detected: &BTreeSet<String>,
    selection: &OnboardSelection,
) -> Result<(), u8> {
    if target.is_file() && !args.force {
        println!("[braces onboard] keeping existing {}", target.display());
        return Ok(());
    }
    fs::create_dir_all(args.repo_root).map_err(|err| {
        eprintln!("[braces onboard] failed to prepare {}: {err}", args.repo_root.display());
        EXIT_ERROR
    })?;
    let project_name = infer_project_name(args.repo_root);
    let content = render_starter_manifest(&project_name, detected, selection);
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

fn parse_onboard_selection(args: &OnboardCliArgs<'_>) -> Result<OnboardSelection, String> {
    let (agents, skip_agents) = parse_agents_arg(args.agents)?;
    let skills = parse_skills_arg(args.skills)?;
    let languages = parse_languages_arg(args.languages)?;
    Ok(OnboardSelection {
        agents,
        skip_agents,
        skills,
        languages,
    })
}

fn parse_agents_arg(raw_opt: Option<&str>) -> Result<(Option<Vec<AgentKind>>, bool), String> {
    let Some(raw) = raw_opt else {
        return Ok((None, false));
    };
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("none") {
        return Ok((Some(Vec::new()), true));
    }
    let parsed = parse_csv_items(trimmed, "--agents", AgentKind::from_str)?;
    Ok((Some(parsed), false))
}

fn parse_skills_arg(raw_opt: Option<&str>) -> Result<Option<Vec<SkillKind>>, String> {
    let Some(raw) = raw_opt else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("none") {
        return Ok(Some(Vec::new()));
    }
    parse_csv_items(trimmed, "--skills", SkillKind::from_str).map(Some)
}

fn parse_languages_arg(raw_opt: Option<&str>) -> Result<Option<BTreeSet<String>>, String> {
    let Some(raw) = raw_opt else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("none") {
        return Ok(Some(BTreeSet::new()));
    }
    let parsed = parse_csv_items(trimmed, "--languages", parse_builtin_pack_lang)?;
    Ok(Some(parsed.into_iter().collect()))
}

fn parse_builtin_pack_lang(tok: &str) -> Result<String, String> {
    let lang = BracesLang::from_str(tok)?;
    let canon = lang.canonical_name();
    if BUILTIN_PACK_LANGS.contains(&canon) {
        return Ok(canon.to_string());
    }
    Err(format!(
        "language `{tok}` has no built-in rule pack (expected: {})",
        BUILTIN_PACK_LANGS.join(", ")
    ))
}

fn parse_csv_items<T: Eq, F: Fn(&str) -> Result<T, String>>(
    raw: &str,
    flag: &str,
    parse: F,
) -> Result<Vec<T>, String> {
    if raw.is_empty() {
        return Err(format!("{flag} must not be empty (pass `none` to disable)"));
    }
    let mut out = Vec::new();
    for part in raw.split(',') {
        let tok = part.trim();
        if tok.is_empty() {
            return Err(format!("{flag} contains an empty item in `{raw}`"));
        }
        let item = parse(tok)?;
        if !out.contains(&item) {
            out.push(item);
        }
    }
    Ok(out)
}

fn render_starter_manifest(
    project_name: &str,
    detected: &BTreeSet<String>,
    selection: &OnboardSelection,
) -> String {
    let project_select = render_project_selection_lines(selection);
    let use_builtin = selection.languages.as_ref().is_none_or(|langs| !langs.is_empty());
    let lang_section = render_language_section(detected, selection.languages.as_ref());
    format!(
        r#"schema_version = "2.0"

[project]
name = {project_name:?}
profiles = ["starter"]
{project_select}prompt_max_lines = {{ "AGENTS.md" = 80 }}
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
use_builtin_packs = {use_builtin}
disabled_rules = []
{lang_section}"#
    )
}

fn render_project_selection_lines(selection: &OnboardSelection) -> String {
    let mut out = String::new();
    if let Some(agents) = &selection.agents
        && !agents.is_empty()
    {
        let items: Vec<String> = agents.iter().map(|a| format!("{:?}", a.as_str())).collect();
        let _ = writeln!(out, "agents = [{}]", items.join(", "));
    }
    if let Some(skills) = &selection.skills {
        let items: Vec<String> = skills.iter().map(|s| format!("{:?}", s.as_str())).collect();
        let _ = writeln!(out, "skills = [{}]", items.join(", "));
    }
    out
}

fn render_language_section(
    detected: &BTreeSet<String>,
    selected_opt: Option<&BTreeSet<String>>,
) -> String {
    let Some(selected) = selected_opt else {
        return render_language_hints(detected);
    };
    if selected.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    for lang in BUILTIN_PACK_LANGS {
        let enabled = selected.contains(*lang);
        let _ = writeln!(out, "\n[languages.{lang}]\nenabled = {enabled}");
    }
    out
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
