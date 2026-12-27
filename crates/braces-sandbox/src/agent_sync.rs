use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use braces_ir::{AgentKind, BracesManifest, SkillKind};
use serde_json::json;

use crate::SandboxError;
pub use crate::agent_merge::GeneratedAgentFile;
use crate::agent_merge::reconcile_with_existing;
use crate::embedded_skills::BUILTIN_SKILLS;

const MANAGED_GIT_HOOK_MARKER: &str = "# Managed by braces";
const PRE_COMMIT_SCRIPT: &str = "#!/usr/bin/env bash\n# Managed by braces — deterministic pre-commit gate\nset -euo pipefail\nif { [ -f lefthook.yml ] || [ -f lefthook.yaml ]; } && command -v lefthook >/dev/null 2>&1; then\n  exec lefthook run pre-commit \"$@\"\nfi\nexec braces gate --path .\n";

/// Controls whether `sync_agent_configs` writes files to disk or renders a preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncWriteMode {
    Apply,
    DryRun,
}

/// Generates zero-trust native hook, MCP, embedded skill, and Git pre-commit artifacts from `braces.toml`.
pub fn sync_agent_configs(
    repo_root: &Path,
    manifest: &BracesManifest,
    mode: SyncWriteMode,
) -> Result<Vec<GeneratedAgentFile>, SandboxError> {
    let agents: Vec<AgentKind> = if manifest.project.agents.is_empty() {
        AgentKind::all().to_vec()
    } else {
        manifest.project.agents.clone()
    };

    let mut generated = Vec::new();
    let mut seen_paths = BTreeSet::new();
    let selected_skills = manifest.project.skills.as_deref();
    for agent in agents {
        for item in render_agent_files(agent, selected_skills)? {
            if seen_paths.insert(item.rel_path.clone())
                && let Some(merged) = reconcile_with_existing(repo_root, item)?
            {
                generated.push(merged);
            }
        }
    }
    let git_hook = render_git_pre_commit_file();
    if seen_paths.insert(git_hook.rel_path.clone()) {
        generated.push(git_hook);
    }

    if mode == SyncWriteMode::Apply {
        write_generated_files(repo_root, &generated)?;
        install_live_git_pre_commit(repo_root)?;
    }
    Ok(generated)
}

fn write_generated_files(
    repo_root: &Path,
    files: &[GeneratedAgentFile],
) -> Result<(), SandboxError> {
    for item in files {
        let target = repo_root.join(&item.rel_path);
        if let Some(parent) = target.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(&target, format!("{}\n", item.content.trim_end()))?;
        if item.executable {
            mark_executable(&target)?;
        }
    }
    Ok(())
}

fn install_live_git_pre_commit(repo_root: &Path) -> Result<(), SandboxError> {
    let Some(dirs) = crate::session::resolve_git_dirs(repo_root) else {
        return Ok(());
    };
    let hook_path = dirs.common_dir.join("hooks").join("pre-commit");
    if hook_path.exists() {
        let existing = fs::read_to_string(&hook_path).unwrap_or_default();
        if !existing.contains(MANAGED_GIT_HOOK_MARKER) {
            return Ok(());
        }
    }
    if let Some(parent) = hook_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&hook_path, PRE_COMMIT_SCRIPT)?;
    mark_executable(&hook_path)?;
    Ok(())
}

#[cfg(unix)]
fn mark_executable(path: &Path) -> Result<(), SandboxError> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms)?;
    Ok(())
}

#[cfg(not(unix))]
fn mark_executable(_path: &Path) -> Result<(), SandboxError> {
    Ok(())
}

fn render_agent_files(
    agent: AgentKind,
    selected_skills: Option<&[SkillKind]>,
) -> Result<Vec<GeneratedAgentFile>, SandboxError> {
    let label = agent.as_str();
    match agent {
        AgentKind::ClaudeCode => render_claude_files(label, selected_skills),
        AgentKind::Antigravity => render_antigravity_files(label, selected_skills),
        AgentKind::Cursor => render_cursor_files(label),
        AgentKind::OpenCode => render_opencode_files(label, selected_skills),
        AgentKind::Codex => Ok(render_codex_files(label, selected_skills)),
    }
}

fn render_claude_files(
    agent: &str,
    selected_skills: Option<&[SkillKind]>,
) -> Result<Vec<GeneratedAgentFile>, SandboxError> {
    let mut out = vec![GeneratedAgentFile {
        agent: agent.to_string(),
        rel_path: ".claude/settings.json".to_string(),
        content: pretty_json(&json!({
            "hooks": {
                "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "braces hook pre-tool --agent claude-code"}]}],
                "PostToolUse": [{"matcher": "Write|Edit|MultiEdit|NotebookEdit", "hooks": [{"type": "command", "command": "braces hook post-tool --agent claude-code"}]}],
                "Stop": [{"hooks": [{"type": "command", "command": "braces hook stop --agent claude-code"}]}]
            },
            "mcpServers": {
                "braces": {"command": "braces", "args": ["mcp", "serve"]}
            }
        }))?,
        executable: false,
    }];
    out.extend(render_skills_under(agent, ".claude/skills", selected_skills));
    Ok(out)
}

fn render_antigravity_files(
    agent: &str,
    selected_skills: Option<&[SkillKind]>,
) -> Result<Vec<GeneratedAgentFile>, SandboxError> {
    let mut out = vec![
        GeneratedAgentFile {
            agent: agent.to_string(),
            rel_path: ".agents/hooks.json".to_string(),
            content: pretty_json(&json!({
                "braces": {
                    "PreToolUse": [
                        {
                            "matcher": "*",
                            "hooks": [{"type": "command", "command": "braces hook pre-tool --agent antigravity"}]
                        }
                    ],
                    "PostToolUse": [
                        {
                            "matcher": "write_file|write_to_file|edit_file|replace_file_content|multi_replace_file_content",
                            "hooks": [{"type": "command", "command": "braces hook post-tool --agent antigravity"}]
                        }
                    ],
                    "Stop": [
                        {"type": "command", "command": "braces hook stop --agent antigravity", "timeout": 180}
                    ]
                }
            }))?,
            executable: false,
        },
        GeneratedAgentFile {
            agent: agent.to_string(),
            rel_path: ".agents/plugins/braces/plugin.json".to_string(),
            content: pretty_json(&json!({ "name": "braces" }))?,
            executable: false,
        },
        GeneratedAgentFile {
            agent: agent.to_string(),
            rel_path: ".agents/plugins/braces/mcp_config.json".to_string(),
            content: pretty_json(&json!({
                "mcpServers": {
                    "braces": {"command": "braces", "args": ["mcp", "serve"]}
                }
            }))?,
            executable: false,
        },
    ];
    out.extend(render_skills_under(agent, ".agents/skills", selected_skills));
    Ok(out)
}

fn render_cursor_files(agent: &str) -> Result<Vec<GeneratedAgentFile>, SandboxError> {
    Ok(vec![
        GeneratedAgentFile {
            agent: agent.to_string(),
            rel_path: ".cursor/hooks.json".to_string(),
            content: pretty_json(&json!({
                "version": 1,
                "hooks": {
                    "beforeReadFile": [{"command": "braces hook pre-tool --agent cursor", "failClosed": true}],
                    "beforeShellExecution": [{"command": "braces hook pre-tool --agent cursor", "failClosed": true}],
                    "beforeMCPExecution": [{"command": "braces hook pre-tool --agent cursor", "failClosed": true}],
                    "afterFileEdit": [{"command": "braces hook post-tool --agent cursor"}],
                    "stop": [{"command": "braces hook stop --agent cursor"}]
                }
            }))?,
            executable: false,
        },
        GeneratedAgentFile {
            agent: agent.to_string(),
            rel_path: ".cursor/mcp.json".to_string(),
            content: pretty_json(&json!({
                "mcpServers": {
                    "braces": {"command": "braces", "args": ["mcp", "serve"]}
                }
            }))?,
            executable: false,
        },
    ])
}

fn render_opencode_files(
    agent: &str,
    selected_skills: Option<&[SkillKind]>,
) -> Result<Vec<GeneratedAgentFile>, SandboxError> {
    let mut out = vec![GeneratedAgentFile {
        agent: agent.to_string(),
        rel_path: "opencode.json".to_string(),
        content: pretty_json(&json!({
            "mcp": {
                "braces": {"type": "local", "command": ["braces", "mcp", "serve"]}
            },
            "instructions": ["AGENTS.md"]
        }))?,
        executable: false,
    }];
    out.extend(render_skills_under(agent, ".agents/skills", selected_skills));
    Ok(out)
}

fn render_codex_files(
    agent: &str,
    selected_skills: Option<&[SkillKind]>,
) -> Vec<GeneratedAgentFile> {
    let mut out = vec![GeneratedAgentFile {
        agent: agent.to_string(),
        rel_path: ".codex/config.toml".to_string(),
        content: [
            "# Generated by braces sync-agents",
            "sandbox_mode = \"workspace-write\"",
            "",
            "[mcp_servers.braces]",
            "command = \"braces\"",
            "args = [\"mcp\", \"serve\"]",
        ]
        .join("\n"),
        executable: false,
    }];
    out.extend(render_skills_under(agent, ".agents/skills", selected_skills));
    out
}

fn render_skills_under(
    agent: &str,
    base_dir: &str,
    selected_skills: Option<&[SkillKind]>,
) -> Vec<GeneratedAgentFile> {
    BUILTIN_SKILLS
        .iter()
        .filter(|skill| is_skill_selected(skill.name, selected_skills))
        .map(|skill| GeneratedAgentFile {
            agent: agent.to_string(),
            rel_path: format!("{base_dir}/{}/SKILL.md", skill.name),
            content: skill.content.to_string(),
            executable: false,
        })
        .collect()
}

fn is_skill_selected(name: &str, selected_skills: Option<&[SkillKind]>) -> bool {
    match selected_skills {
        None => true,
        Some(list) => list.iter().any(|kind| kind.as_str() == name),
    }
}

fn render_git_pre_commit_file() -> GeneratedAgentFile {
    GeneratedAgentFile {
        agent: "git".to_string(),
        rel_path: ".githooks/pre-commit".to_string(),
        content: PRE_COMMIT_SCRIPT.to_string(),
        executable: true,
    }
}

fn pretty_json(value: &serde_json::Value) -> Result<String, SandboxError> {
    Ok(serde_json::to_string_pretty(value)?)
}
