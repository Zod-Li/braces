use std::fs;
use std::path::Path;
use std::str::FromStr;

use braces_ir::Severity;
use braces_learn::{
    LearnRequest, WriteRuleMode, backtest_and_persist_rule, synthesize_rule_from_pair,
};
use braces_syntax::{BracesLang, collect_target_files};
use braces_wasm_host::{evaluate_release_window, execute_wasm_plugin, generate_ci_pipeline};

use crate::cli_args::CiProviderArg;
use crate::commands::{EXIT_ERROR, EXIT_GATE_VIOLATION, EXIT_OK, load_manifest_ok};

pub struct LearnCliArgs<'a> {
    pub rule_id: &'a str,
    pub lang_str: &'a str,
    pub before: &'a Path,
    pub after: &'a Path,
    pub message: &'a str,
    pub write: bool,
    pub repo_root: &'a Path,
    pub config_opt: Option<&'a Path>,
}

pub fn cmd_learn(args: &LearnCliArgs<'_>) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(args.repo_root, args.config_opt) else {
        return EXIT_ERROR;
    };
    let Ok(lang) = BracesLang::from_str(args.lang_str).map_err(|_| eprintln!("[braces learn] unsupported language `{}`", args.lang_str)) else {
        return EXIT_ERROR;
    };
    let Ok(bad_snippet) = fs::read_to_string(args.before).map_err(|e| eprintln!("[braces learn] {e}")) else {
        return EXIT_ERROR;
    };
    let Ok(good_snippet) = fs::read_to_string(args.after).map_err(|e| eprintln!("[braces learn] {e}")) else {
        return EXIT_ERROR;
    };
    let req = LearnRequest {
        rule_id: args.rule_id.to_string(),
        lang,
        bad_snippet,
        good_snippet,
        message: args.message.to_string(),
        severity: Severity::Error,
    };
    let Ok(bundle) = synthesize_rule_from_pair(&req).map_err(|e| eprintln!("[braces learn] {e}")) else {
        return EXIT_ERROR;
    };
    let mode = if args.write { WriteRuleMode::WriteToRepo } else { WriteRuleMode::PreviewOnly };
    match backtest_and_persist_rule(args.repo_root, &manifest, &bundle, mode) {
        Ok(rep) => {
            if let Ok(json) = serde_json::to_string_pretty(&rep) { println!("{json}"); }
            EXIT_OK
        }
        Err(err) => { eprintln!("[braces learn] {err}"); EXIT_ERROR }
    }
}

pub fn cmd_plugin(plugin: &Path, repo_root: &Path, config_opt: Option<&Path>) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    let Ok(files) = collect_target_files(repo_root, &manifest.project.ignores).map_err(|e| eprintln!("[braces plugin] {e}")) else {
        return EXIT_ERROR;
    };
    let mut loaded = Vec::new();
    for (abs, rel, lang) in files {
        if let Ok(src) = fs::read_to_string(&abs) {
            loaded.push((rel, lang.canonical_name().to_string(), src));
        }
    }
    let refs: Vec<(&str, &str, &str)> = loaded
        .iter()
        .map(|(p, l, s)| (p.as_str(), l.as_str(), s.as_str()))
        .collect();
    match execute_wasm_plugin(plugin, &refs, manifest.plugins.fuel_limit) {
        Ok(rep) => {
            if let Ok(json) = serde_json::to_string_pretty(&rep) { println!("{json}"); }
            if rep.findings.is_empty() { EXIT_OK } else { EXIT_GATE_VIOLATION }
        }
        Err(err) => { eprintln!("[braces plugin] {err}"); EXIT_ERROR }
    }
}

pub fn cmd_init_ci(provider: CiProviderArg, out: Option<&Path>) -> u8 {
    let content = generate_ci_pipeline(provider.into());
    if let Some(target) = out {
        if let Some(parent) = target.parent() && !parent.as_os_str().is_empty() && fs::create_dir_all(parent).is_err() {
            return EXIT_ERROR;
        }
        if fs::write(target, &content).is_err() {
            return EXIT_ERROR;
        }
        println!("[braces init-ci] wrote {}", target.display());
    } else {
        print!("{content}");
    }
    EXIT_OK
}

pub fn cmd_release_window(
    hour_utc: u8,
    override_receipt: Option<&Path>,
    repo_root: &Path,
    config_opt: Option<&Path>,
) -> u8 {
    let Ok((manifest, _)) = load_manifest_ok(repo_root, config_opt) else {
        return EXIT_ERROR;
    };
    match evaluate_release_window(&manifest.plugins.release_freeze_windows, hour_utc, override_receipt) {
        Ok(verdict) => {
            if let Ok(json) = serde_json::to_string_pretty(&verdict) { println!("{json}"); }
            if verdict.allowed { EXIT_OK } else { EXIT_GATE_VIOLATION }
        }
        Err(err) => { eprintln!("[braces check-release-window] {err}"); EXIT_ERROR }
    }
}
