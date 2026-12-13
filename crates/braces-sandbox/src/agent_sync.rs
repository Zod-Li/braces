use std::fs;
use std::path::Path;

use braces_ir::BracesManifest;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::SandboxError;

/// Controls whether `sync_agent_configs` writes files to disk or renders a preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncWriteMode {
    Apply,
    DryRun,
}

/// Generated native hook/MCP configuration artifact for one coding agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedAgentFile {
    pub agent: String,
    pub rel_path: String,
    pub content: String,
}

/// Generates native hook and MCP configurations for configured coding agents from `braces.toml`.
pub fn sync_agent_configs(
    repo_root: &Path,
    manifest: &BracesManifest,
    mode: SyncWriteMode,
) -> Result<Vec<GeneratedAgentFile>, SandboxError> {
    let agents: Vec<String> = if manifest.project.agents.is_empty() {
        vec![
            "claude-code".to_string(),
            "antigravity".to_string(),
            "cursor".to_string(),
            "codex".to_string(),
            "opencode".to_string(),
        ]
    } else {
        manifest.project.agents.clone()
    };

    let mut generated = Vec::new();
    for agent in agents {
        generated.extend(render_agent_files(&agent)?);
    }

    if mode == SyncWriteMode::Apply {
        for item in &generated {
            let target = repo_root.join(&item.rel_path);
            if let Some(parent) = target.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            fs::write(target, format!("{}\n", item.content.trim_end()))?;
        }
    }
    Ok(generated)
}

fn render_agent_files(agent: &str) -> Result<Vec<GeneratedAgentFile>, SandboxError> {
    match agent {
        "claude-code" => render_claude_files(agent),
        "antigravity" => render_antigravity_files(agent),
        "cursor" => render_cursor_files(agent),
        "opencode" => render_opencode_files(agent),
        "codex" => Ok(render_codex_files(agent)),
        other => Err(SandboxError::UnsupportedAgent(other.to_string())),
    }
}

fn render_claude_files(agent: &str) -> Result<Vec<GeneratedAgentFile>, SandboxError> {
    Ok(vec![GeneratedAgentFile {
        agent: agent.to_string(),
        rel_path: ".claude/settings.json".to_string(),
        content: pretty_json(&json!({
            "hooks": {
                "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "braces hook pre-tool --agent claude-code"}]}],
                "PostToolUse": [{"matcher": "Write|Edit|MultiEdit", "hooks": [{"type": "command", "command": "braces hook post-tool --agent claude-code"}]}],
                "Stop": [{"hooks": [{"type": "command", "command": "braces hook stop --agent claude-code"}]}]
            },
            "mcpServers": {
                "braces": {"command": "braces", "args": ["mcp", "serve"]}
            }
        }))?,
    }])
}

fn render_antigravity_files(agent: &str) -> Result<Vec<GeneratedAgentFile>, SandboxError> {
    Ok(vec![GeneratedAgentFile {
        agent: agent.to_string(),
        rel_path: ".agents/hooks/braces_hooks.json".to_string(),
        content: pretty_json(&json!({
            "schema_version": "1.0",
            "managed_by": "braces",
            "hooks": {
                "pre_tool_use": "braces hook pre-tool --agent antigravity",
                "post_tool_use": "braces hook post-tool --agent antigravity",
                "stop": "braces hook stop --agent antigravity"
            },
            "mcp": {"command": "braces", "args": ["mcp", "serve"]}
        }))?,
    }])
}

fn render_cursor_files(agent: &str) -> Result<Vec<GeneratedAgentFile>, SandboxError> {
    Ok(vec![
        GeneratedAgentFile {
            agent: agent.to_string(),
            rel_path: ".cursor/hooks.json".to_string(),
            content: pretty_json(&json!({
                "version": 1,
                "hooks": {
                    "beforeShellExecution": [{"command": "braces hook pre-tool --agent cursor"}],
                    "afterFileEdit": [{"command": "braces hook post-tool --agent cursor"}],
                    "stop": [{"command": "braces hook stop --agent cursor"}]
                }
            }))?,
        },
        GeneratedAgentFile {
            agent: agent.to_string(),
            rel_path: ".cursor/mcp.json".to_string(),
            content: pretty_json(&json!({
                "mcpServers": {
                    "braces": {"command": "braces", "args": ["mcp", "serve"]}
                }
            }))?,
        },
    ])
}

fn render_opencode_files(agent: &str) -> Result<Vec<GeneratedAgentFile>, SandboxError> {
    Ok(vec![GeneratedAgentFile {
        agent: agent.to_string(),
        rel_path: "opencode.json".to_string(),
        content: pretty_json(&json!({
            "mcp": {
                "braces": {"type": "local", "command": ["braces", "mcp", "serve"]}
            },
            "instructions": ["AGENTS.md"]
        }))?,
    }])
}

fn render_codex_files(agent: &str) -> Vec<GeneratedAgentFile> {
    vec![GeneratedAgentFile {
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
    }]
}

fn pretty_json(value: &serde_json::Value) -> Result<String, SandboxError> {
    Ok(serde_json::to_string_pretty(value)?)
}
