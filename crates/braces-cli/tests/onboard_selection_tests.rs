#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use braces_ir::{AgentKind, BracesManifest, SkillKind};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ALL_BUILTIN_LANGS: [&str; 10] = [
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

fn run_braces(args: &[&str]) -> Result<Output, std::io::Error> {
    Command::new(env!("CARGO_BIN_EXE_braces"))
        .env_remove("BRACES_AGENT_CONTEXT")
        .env_remove("BRACES_ROLE")
        .args(args)
        .output()
}

fn path_arg(path: &Path) -> Result<&str, Box<dyn std::error::Error>> {
    path.to_str()
        .ok_or_else(|| "non-utf8 temp directory path".into())
}

#[test]
fn onboard_selective_agents_skills_and_languages_generates_exact_artifacts() -> TestResult {
    let dir = TempDir::new()?;
    let root = path_arg(dir.path())?;

    let out = run_braces(&[
        "onboard",
        "--path",
        root,
        "--agents",
        "claude-code,cursor",
        "--skills",
        "blind-tdd,code-review",
        "--languages",
        "rust,typescript",
    ])?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "onboard failed: {stderr}");

    let toml_raw = fs::read_to_string(dir.path().join("braces.toml"))?;
    let manifest = BracesManifest::parse_toml(&toml_raw)?;

    assert_eq!(
        manifest.project.agents,
        vec![AgentKind::ClaudeCode, AgentKind::Cursor]
    );
    assert_eq!(
        manifest.project.skills,
        Some(vec![SkillKind::BlindTdd, SkillKind::CodeReview])
    );
    assert!(manifest.rules.use_builtin_packs);
    assert_language_selection(&manifest, &["rust", "typescript"]);
    assert_selected_agent_files(dir.path());
    Ok(())
}

fn assert_language_selection(manifest: &BracesManifest, enabled_langs: &[&str]) {
    for lang in ALL_BUILTIN_LANGS {
        let should_enable = enabled_langs.contains(&lang);
        let cfg = manifest.languages.get(lang);
        assert!(cfg.is_some(), "missing language config for {lang}");
        if let Some(pack) = cfg {
            assert_eq!(
                pack.enabled, should_enable,
                "unexpected enabled state for language {lang}"
            );
        }
    }
}

fn assert_selected_agent_files(root: &Path) {
    assert!(root.join(".claude/settings.json").is_file());
    assert!(root.join(".cursor/hooks.json").is_file());
    assert!(root.join(".cursor/mcp.json").is_file());
    assert!(root.join(".claude/skills/blind-tdd/SKILL.md").is_file());
    assert!(root.join(".claude/skills/code-review/SKILL.md").is_file());

    assert!(!root.join(".claude/skills/retro-learn/SKILL.md").exists());
    assert!(!root.join(".claude/skills/tla-model-check/SKILL.md").exists());
    assert!(!root.join(".claude/skills/zen-architecture/SKILL.md").exists());
    assert!(!root.join(".codex/config.toml").exists());
    assert!(!root.join("opencode.json").exists());
}

#[test]
fn onboard_accepts_language_aliases() -> TestResult {
    let dir = TempDir::new()?;
    let root = path_arg(dir.path())?;

    let out = run_braces(&[
        "onboard",
        "--path",
        root,
        "--agents",
        "none",
        "--languages",
        "rs,py,ts",
    ])?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "onboard failed with aliases: {stderr}");

    let toml_raw = fs::read_to_string(dir.path().join("braces.toml"))?;
    let manifest = BracesManifest::parse_toml(&toml_raw)?;
    assert!(manifest.rules.use_builtin_packs);
    assert_language_selection(&manifest, &["rust", "python", "typescript"]);
    Ok(())
}

#[test]
fn onboard_agents_none_skips_agent_sync_but_creates_manifest_and_baseline() -> TestResult {
    let dir = TempDir::new()?;
    let root = path_arg(dir.path())?;

    let out = run_braces(&["onboard", "--path", root, "--agents", "none"])?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "onboard --agents none failed: {stderr}");

    assert!(dir.path().join("braces.toml").is_file());
    assert!(dir.path().join("config/braces_fingerprints.json").is_file());
    assert!(!dir.path().join(".claude").exists());
    assert!(!dir.path().join(".agents").exists());
    assert!(!dir.path().join(".cursor").exists());
    assert!(!dir.path().join(".codex").exists());
    assert!(!dir.path().join("opencode.json").exists());
    Ok(())
}

#[test]
fn onboard_skills_none_emits_hooks_without_skills() -> TestResult {
    let dir = TempDir::new()?;
    let root = path_arg(dir.path())?;

    let out = run_braces(&[
        "onboard",
        "--path",
        root,
        "--agents",
        "claude-code",
        "--skills",
        "none",
    ])?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "onboard --skills none failed: {stderr}");

    let toml_raw = fs::read_to_string(dir.path().join("braces.toml"))?;
    let manifest = BracesManifest::parse_toml(&toml_raw)?;
    assert_eq!(manifest.project.skills, Some(Vec::new()));
    assert!(dir.path().join(".claude/settings.json").is_file());
    assert!(!dir.path().join(".claude/skills").exists());
    Ok(())
}

#[test]
fn onboard_languages_none_disables_builtin_packs() -> TestResult {
    let dir = TempDir::new()?;
    let root = path_arg(dir.path())?;

    let out = run_braces(&[
        "onboard",
        "--path",
        root,
        "--agents",
        "none",
        "--languages",
        "none",
    ])?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "onboard --languages none failed: {stderr}"
    );

    let toml_raw = fs::read_to_string(dir.path().join("braces.toml"))?;
    let manifest = BracesManifest::parse_toml(&toml_raw)?;
    assert!(!manifest.rules.use_builtin_packs);
    Ok(())
}

#[test]
fn onboard_invalid_or_empty_selection_flags_fail_closed_with_exit_code_2() -> TestResult {
    let cases: [&[&str]; 6] = [
        &["--agents", "foo"],
        &["--skills", "bar"],
        &["--languages", "cobol"],
        &["--agents", ""],
        &["--skills", ""],
        &["--languages", ""],
    ];

    for flags in cases {
        let dir = TempDir::new()?;
        let root = path_arg(dir.path())?;
        let mut args = vec!["onboard", "--path", root];
        args.extend_from_slice(flags);

        let out = run_braces(&args)?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit code 2 for flags {flags:?}, got {:?} (stderr: {})",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !dir.path().join("braces.toml").exists(),
            "failed onboard must not write braces.toml for flags {flags:?}"
        );
    }
    Ok(())
}

#[test]
fn onboard_dry_run_with_selection_flags_writes_nothing_and_prints_preview() -> TestResult {
    let dir = TempDir::new()?;
    let root = path_arg(dir.path())?;

    let out = run_braces(&[
        "onboard",
        "--path",
        root,
        "--dry-run",
        "--agents",
        "claude-code,cursor",
        "--skills",
        "blind-tdd",
        "--languages",
        "rust",
    ])?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "onboard --dry-run failed: {stderr}");

    let combined = format!("{stdout}\n{stderr}");
    assert!(
        !combined.trim().is_empty(),
        "dry-run must print a preview to output"
    );
    assert!(combined.contains("braces.toml") || combined.contains("dry-run") || combined.contains("claude-code"));

    let entries: Vec<_> = fs::read_dir(dir.path())?.collect();
    assert!(
        entries.is_empty(),
        "onboard --dry-run must not write any files, found {} entries",
        entries.len()
    );
    Ok(())
}
