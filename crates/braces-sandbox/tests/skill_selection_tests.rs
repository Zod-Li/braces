#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use braces_ir::{AgentKind, BracesManifest, SkillKind};
use braces_sandbox::{GeneratedAgentFile, SyncWriteMode, sync_agent_configs};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn manifest_with(agents: Vec<AgentKind>, skills: Option<Vec<SkillKind>>) -> BracesManifest {
    let mut manifest = BracesManifest::default();
    manifest.project.agents = agents;
    manifest.project.skills = skills;
    manifest
}

fn rel_paths(files: &[GeneratedAgentFile]) -> BTreeSet<String> {
    files.iter().map(|f| f.rel_path.clone()).collect()
}

#[test]
fn sync_agent_configs_none_skills_emits_all_five_for_claude_and_agents_runtimes() -> TestResult {
    let dir = TempDir::new()?;
    let manifest = manifest_with(
        vec![
            AgentKind::ClaudeCode,
            AgentKind::Antigravity,
            AgentKind::Codex,
            AgentKind::OpenCode,
        ],
        None,
    );

    let generated = sync_agent_configs(dir.path(), &manifest, SyncWriteMode::Apply)?;
    let paths = rel_paths(&generated);

    for skill in SkillKind::all() {
        let claude_skill = format!(".claude/skills/{}/SKILL.md", skill.as_str());
        let shared_skill = format!(".agents/skills/{}/SKILL.md", skill.as_str());
        assert!(paths.contains(&claude_skill), "missing {claude_skill}");
        assert!(paths.contains(&shared_skill), "missing {shared_skill}");
        assert!(dir.path().join(&claude_skill).is_file());
        assert!(dir.path().join(&shared_skill).is_file());
    }
    assert!(dir.path().join(".githooks/pre-commit").is_file());
    Ok(())
}

#[test]
fn sync_agent_configs_subset_skills_emits_only_selected_skills() -> TestResult {
    let dir = TempDir::new()?;
    let selected = vec![SkillKind::BlindTdd, SkillKind::CodeReview];
    let manifest = manifest_with(
        vec![AgentKind::ClaudeCode, AgentKind::Antigravity],
        Some(selected),
    );

    let generated = sync_agent_configs(dir.path(), &manifest, SyncWriteMode::Apply)?;
    let paths = rel_paths(&generated);

    for expected in ["blind-tdd", "code-review"] {
        let claude_rel = format!(".claude/skills/{expected}/SKILL.md");
        let agents_rel = format!(".agents/skills/{expected}/SKILL.md");
        assert!(paths.contains(&claude_rel), "expected {claude_rel}");
        assert!(paths.contains(&agents_rel), "expected {agents_rel}");
        assert!(dir.path().join(&claude_rel).is_file());
        assert!(dir.path().join(&agents_rel).is_file());
    }

    for omitted in ["retro-learn", "tla-model-check", "zen-architecture"] {
        let claude_rel = format!(".claude/skills/{omitted}/SKILL.md");
        let agents_rel = format!(".agents/skills/{omitted}/SKILL.md");
        assert!(!paths.contains(&claude_rel), "unexpected {claude_rel}");
        assert!(!paths.contains(&agents_rel), "unexpected {agents_rel}");
        assert!(!dir.path().join(&claude_rel).exists());
        assert!(!dir.path().join(&agents_rel).exists());
    }
    Ok(())
}

#[test]
fn sync_agent_configs_empty_skills_skips_all_skills_but_keeps_hooks_and_mcp() -> TestResult {
    let dir = TempDir::new()?;
    let manifest = manifest_with(
        vec![
            AgentKind::ClaudeCode,
            AgentKind::Cursor,
            AgentKind::Codex,
            AgentKind::OpenCode,
            AgentKind::Antigravity,
        ],
        Some(Vec::new()),
    );

    let generated = sync_agent_configs(dir.path(), &manifest, SyncWriteMode::Apply)?;
    let paths = rel_paths(&generated);

    for path in &paths {
        assert!(
            !path.ends_with("SKILL.md"),
            "no SKILL.md should be emitted when skills = [], found {path}"
        );
    }

    assert!(dir.path().join(".claude/settings.json").is_file());
    assert!(dir.path().join(".cursor/hooks.json").is_file());
    assert!(dir.path().join(".cursor/mcp.json").is_file());
    assert!(dir.path().join(".codex/config.toml").is_file());
    assert!(dir.path().join("opencode.json").is_file());
    assert!(dir.path().join(".githooks/pre-commit").is_file());
    assert!(!dir.path().join(".claude/skills").exists());
    assert!(!dir.path().join(".agents/skills").exists());
    Ok(())
}

#[test]
fn sync_agent_configs_dry_run_filters_skills_without_writing_files() -> TestResult {
    let dir = TempDir::new()?;
    let manifest = manifest_with(
        vec![AgentKind::ClaudeCode],
        Some(vec![SkillKind::TlaModelCheck]),
    );

    let generated = sync_agent_configs(dir.path(), &manifest, SyncWriteMode::DryRun)?;
    let paths = rel_paths(&generated);

    assert!(paths.contains(".claude/skills/tla-model-check/SKILL.md"));
    assert!(!paths.contains(".claude/skills/blind-tdd/SKILL.md"));
    assert!(!dir.path().join(".claude").exists());
    assert!(!dir.path().join(".githooks").exists());
    Ok(())
}
